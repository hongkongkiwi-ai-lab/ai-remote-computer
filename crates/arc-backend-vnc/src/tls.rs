//! TLS for the RFB handshake: VeNCrypt (security type 19) and anonymous TLS (type 18).
//!
//! VeNCrypt sub-type numbers are those of the RFB protocol registry, which x11vnc
//! and libvncserver use. The TLS-prefixed sub-types and type 18 leave the server
//! unauthenticated; x11vnc runs them on anonymous Diffie-Hellman, which `rustls`
//! cannot negotiate.

use std::fmt;
use std::sync::{Arc, Mutex};

use arc_core::{
    SecretString,
    error::{Error, Result},
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

use crate::auth::{self, Authentication, RfbVersion, SecurityPreference};
use crate::client::{BoxReader, BoxWriter, Connected, client_init, exchange_version};
use crate::rfb::Reader;

const VENCRYPT: u8 = 19;
const ANONYMOUS_TLS: u8 = 18;

/// How a device uses TLS (`tls`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Never; the handshake stays the plain one.
    Off,
    /// Use TLS when the server offers a kind this client can carry the credentials
    /// over, otherwise connect in the clear.
    Auto,
    /// Fail rather than connect in the clear.
    Required,
}

/// How the server's certificate is checked (`tls-verify`, `tls-pin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verify {
    /// Accept any certificate and log its subject and fingerprint.
    AcceptUntrusted,
    /// Require a chain to a system root and a matching host name.
    Strict,
    /// Accept only a leaf certificate with this SHA-256 digest.
    Pin([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) mode: Mode,
    pub(crate) verify: Verify,
}

impl Settings {
    /// Reads the `tls`, `tls-verify` and `tls-pin` options. A pin replaces the other
    /// verification modes.
    pub(crate) fn parse(
        tls: Option<&str>,
        verify: Option<&str>,
        pin: Option<&str>,
    ) -> Result<Self> {
        let mode = match tls {
            None | Some("auto") => Mode::Auto,
            Some("off") => Mode::Off,
            Some("required") => Mode::Required,
            Some(other) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown vnc tls option {other:?} (off, auto or required)"
                )));
            }
        };
        let verify = match (pin, verify) {
            (Some(pin), _) => Verify::Pin(parse_pin(pin)?),
            (None, None | Some("accept-untrusted")) => Verify::AcceptUntrusted,
            (None, Some("strict")) => Verify::Strict,
            (None, Some(other)) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown vnc tls-verify option {other:?} (accept-untrusted or strict)"
                )));
            }
        };
        Ok(Self { mode, verify })
    }
}

/// A VeNCrypt sub-type that runs over TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Subtype {
    TlsNone = 257,
    TlsVnc = 258,
    TlsPlain = 259,
    X509None = 260,
    X509Vnc = 261,
    X509Plain = 262,
}

/// What is sent once the TLS handshake is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Credentials {
    None,
    Vnc,
    Plain,
}

impl Subtype {
    fn from_u32(value: u32) -> Option<Self> {
        Some(match value {
            257 => Subtype::TlsNone,
            258 => Subtype::TlsVnc,
            259 => Subtype::TlsPlain,
            260 => Subtype::X509None,
            261 => Subtype::X509Vnc,
            262 => Subtype::X509Plain,
            _ => return None,
        })
    }

    /// Whether the server presents a certificate that `strict` or a pin can check.
    fn certified(self) -> bool {
        matches!(
            self,
            Subtype::X509None | Subtype::X509Vnc | Subtype::X509Plain
        )
    }

    fn credentials(self) -> Credentials {
        match self {
            Subtype::TlsNone | Subtype::X509None => Credentials::None,
            Subtype::TlsVnc | Subtype::X509Vnc => Credentials::Vnc,
            Subtype::TlsPlain | Subtype::X509Plain => Credentials::Plain,
        }
    }
}

impl fmt::Display for Subtype {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Subtype::TlsNone => "TLSNone",
            Subtype::TlsVnc => "TLSVNC",
            Subtype::TlsPlain => "TLSPlain",
            Subtype::X509None => "X509None",
            Subtype::X509Vnc => "X509VNC",
            Subtype::X509Plain => "X509Plain",
        })
    }
}

impl fmt::Display for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Credentials::None => "no authentication",
            Credentials::Vnc => "VNC Authentication",
            Credentials::Plain => "a username and password",
        })
    }
}

/// The credentials a VeNCrypt sub-type may carry for this device, or why none may be used.
pub(crate) fn wanted(
    security: SecurityPreference,
    username: Option<&str>,
    password: Option<&SecretString>,
) -> std::result::Result<Credentials, &'static str> {
    let password = password.filter(|p| !p.is_empty());
    match security {
        // Apple's logins and RealVNC RSA-AES are not carried by any VeNCrypt sub-type.
        security @ (SecurityPreference::Ard
        | SecurityPreference::Rsa
        | SecurityPreference::Srp
        | SecurityPreference::Ra2
        | SecurityPreference::Ra2ne) => Err(match security {
            SecurityPreference::Ard => {
                "security=ard asks for Apple's authentication, which no VeNCrypt sub-type carries"
            }
            SecurityPreference::Rsa => {
                "security=rsa asks for Apple's authentication, which no VeNCrypt sub-type carries"
            }
            SecurityPreference::Ra2 | SecurityPreference::Ra2ne => {
                "security=ra2/ra2ne asks for RealVNC RSA-AES, which no VeNCrypt sub-type carries"
            }
            _ => "security=srp asks for Apple's authentication, which no VeNCrypt sub-type carries",
        }),
        SecurityPreference::None => Ok(Credentials::None),
        SecurityPreference::VncAuth => password
            .map(|_| Credentials::Vnc)
            .ok_or("security=vnc needs a password"),
        SecurityPreference::Auto if username.is_some() && password.is_some() => {
            Ok(Credentials::Plain)
        }
        SecurityPreference::Auto if password.is_some() => Ok(Credentials::Vnc),
        SecurityPreference::Auto => Ok(Credentials::None),
    }
}

/// Picks the sub-type for `credentials` from what the server offers: the one that comes
/// with a certificate first, then the anonymous one unless `strict` verification is set.
pub(crate) fn select(
    offered: &[u32],
    credentials: Credentials,
    verify: Verify,
) -> std::result::Result<Subtype, String> {
    let (certified, anonymous) = match credentials {
        Credentials::None => (Subtype::X509None, Subtype::TlsNone),
        Credentials::Vnc => (Subtype::X509Vnc, Subtype::TlsVnc),
        Credentials::Plain => (Subtype::X509Plain, Subtype::TlsPlain),
    };
    if offered.contains(&(certified as u32)) {
        return Ok(certified);
    }
    if offered.contains(&(anonymous as u32)) {
        // A pin or strict verification is a statement about the server's
        // certificate: an offer without one must not end in a plain connection.
        return if verify == Verify::AcceptUntrusted {
            Ok(anonymous)
        } else {
            Err(format!(
                "tls-verify=strict and tls-pin refuse {anonymous}, which offers no server authentication; use tls-verify=accept-untrusted or a server with an X509 sub-type"
            ))
        };
    }
    Err(format!(
        "the server has no sub-type that carries {credentials} ({certified}, {anonymous})"
    ))
}

/// The VeNCrypt version to answer a server that offers `major.minor`, or `None` when
/// there is none in common. This client speaks 0.2, and 0.1 for servers that stopped there.
pub(crate) fn answer_version(major: u8, minor: u8) -> Option<(u8, u8)> {
    match (major, minor) {
        (0, 0) => None,
        (0, 1) => Some((0, 1)),
        _ => Some((0, 2)),
    }
}

/// A security type that starts TLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    VeNCrypt,
    AnonTls,
}

/// Which TLS security type to take from a server's list, if any.
pub(crate) fn pick(offered: &[u8], verify: Verify) -> Option<Kind> {
    if offered.contains(&VENCRYPT) {
        Some(Kind::VeNCrypt)
    } else if offered.contains(&ANONYMOUS_TLS) && verify == Verify::AcceptUntrusted {
        Some(Kind::AnonTls)
    } else {
        None
    }
}

/// Why `tls=required` cannot be met by a server that offers these security types.
pub(crate) fn no_tls(offered: &[u8]) -> String {
    if offered.contains(&ANONYMOUS_TLS) {
        "the server only offers anonymous TLS (security type 18), which is not used with tls-verify=strict or tls-pin because it does not authenticate the server".into()
    } else {
        format!(
            "the server offers no TLS security type (types: {})",
            offered
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }
}

/// Reads `tls-pin`.
pub(crate) fn parse_pin(value: &str) -> Result<[u8; 32]> {
    parse_digest(value, "tls-pin")
}

/// Reads a pin option: `sha256:` and 64 hex digits, case and colons free.
pub(crate) fn parse_digest(value: &str, option: &str) -> Result<[u8; 32]> {
    let text = value.trim().to_ascii_lowercase();
    let digits: String = text
        .strip_prefix("sha256:")
        .unwrap_or(&text)
        .chars()
        .filter(|c| *c != ':')
        .collect();
    let invalid = || {
        Error::InvalidArgument(format!(
            "vnc option {option} must look like sha256:{}",
            hex(&[0xab; 32])
        ))
    };
    if digits.len() != 64 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut digest = [0u8; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(digest)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// What a user needs to recognise the server's certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Certificate {
    /// The distinguished name, e.g. `CN=x11vnc, O=lab`, when the certificate could be read.
    pub(crate) subject: Option<String>,
    pub(crate) sha256: [u8; 32],
}

impl Certificate {
    fn of(der: &CertificateDer<'_>) -> Self {
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&Sha256::digest(der.as_ref()));
        Self {
            subject: subject_name(der.as_ref()),
            sha256,
        }
    }

    /// The value for `tls-pin`.
    pub(crate) fn pin(&self) -> String {
        format!("sha256:{}", hex(&self.sha256))
    }

    /// `certificate <subject>, <pin>` for log lines, error messages and `describe()`.
    pub(crate) fn label(&self) -> String {
        match &self.subject {
            Some(subject) => format!("certificate {subject}, {}", self.pin()),
            None => format!("certificate {}", self.pin()),
        }
    }
}

/// Reads one DER record: its tag, its content and what follows it.
fn der_record(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        short if short < 0x80 => (usize::from(short), rest),
        long => {
            let width = usize::from(long & 0x7f);
            if width == 0 || width > 4 || rest.len() < width {
                return None;
            }
            let (bytes, rest) = rest.split_at(width);
            let length = bytes.iter().try_fold(0usize, |value, &byte| {
                value
                    .checked_mul(256)
                    .and_then(|value| value.checked_add(usize::from(byte)))
            })?;
            (length, rest)
        }
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// Iterates the records inside a constructed DER value.
fn der_children(content: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    let mut rest = content;
    std::iter::from_fn(move || {
        let (tag, value, tail) = der_record(rest)?;
        rest = tail;
        Some((tag, value))
    })
}

/// A DER OBJECT IDENTIFIER in dotted form.
fn oid_dotted(content: &[u8]) -> String {
    let mut arcs = Vec::new();
    let mut value = 0u32;
    for &byte in content {
        value = value.wrapping_mul(128).wrapping_add(u32::from(byte & 0x7f));
        if byte & 0x80 == 0 {
            if arcs.is_empty() {
                // The first subidentifier packs the first two arcs, 40 at most in the second.
                arcs.extend([value / 40, value % 40]);
            } else {
                arcs.push(value);
            }
            value = 0;
        }
    }
    arcs.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn attribute_name(oid: &[u8]) -> String {
    const NAMES: [(&str, &str); 9] = [
        ("2.5.4.3", "CN"),
        ("2.5.4.5", "serialNumber"),
        ("2.5.4.6", "C"),
        ("2.5.4.7", "L"),
        ("2.5.4.8", "ST"),
        ("2.5.4.10", "O"),
        ("2.5.4.11", "OU"),
        ("1.2.840.113549.1.9.1", "emailAddress"),
        ("0.9.2342.19200300.100.1.25", "DC"),
    ];
    let dotted = oid_dotted(oid);
    NAMES
        .iter()
        .find(|(code, _)| *code == dotted)
        .map_or(dotted, |(_, name)| (*name).to_string())
}

fn attribute_value(tag: u8, value: &[u8]) -> String {
    match tag {
        // UTF8String, PrintableString and IA5String.
        0x0c | 0x13 | 0x16 => String::from_utf8_lossy(value).into_owned(),
        // TeletexString holds Latin-1.
        0x14 => value.iter().map(|&byte| char::from(byte)).collect(),
        // BMPString holds big-endian UCS-2.
        0x1e => String::from_utf16_lossy(
            &value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect::<Vec<_>>(),
        ),
        _ => format!("#{}", hex(value)),
    }
}

/// The subject of an X.509 certificate as `CN=host, O=lab`, or `None` when it does not parse.
pub(crate) fn subject_name(certificate: &[u8]) -> Option<String> {
    let (_, tbs, _) = der_record(der_record(certificate)?.1)?;
    let fields: Vec<(u8, &[u8])> = der_children(tbs).collect();
    // serialNumber, signature, issuer and validity precede the subject; version comes first in v3.
    let skip = if fields.first()?.0 == 0xa0 { 5 } else { 4 };
    let (tag, subject) = *fields.get(skip)?;
    if tag != 0x30 {
        return None;
    }
    let mut parts = Vec::new();
    // Each RDN is a SET OF AttributeTypeAndValue, each of those a SEQUENCE of an OID and a value.
    for (_, rdn) in der_children(subject) {
        for (_, attribute) in der_children(rdn) {
            let mut parts_of_attribute = der_children(attribute);
            let (_, oid) = parts_of_attribute.next()?;
            let (tag, value) = parts_of_attribute.next()?;
            parts.push(format!(
                "{}={}",
                attribute_name(oid),
                attribute_value(tag, value)
            ));
        }
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// How the server's certificate is judged.
#[derive(Debug)]
enum Policy {
    AcceptAny,
    Pin([u8; 32]),
    Trusted(Arc<WebPkiServerVerifier>),
}

/// Applies the device's verification mode and remembers the certificate the server presented.
#[derive(Debug)]
struct Verifier {
    policy: Policy,
    algorithms: WebPkiSupportedAlgorithms,
    presented: Mutex<Option<Certificate>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let certificate = Certificate::of(end_entity);
        let pinned = matches!(&self.policy, Policy::Pin(digest) if *digest == certificate.sha256);
        // A poisoned lock only costs the log line and the hint in an error message.
        if let Ok(mut slot) = self.presented.lock() {
            *slot = Some(certificate);
        }
        match &self.policy {
            Policy::AcceptAny => Ok(ServerCertVerified::assertion()),
            Policy::Pin(_) if pinned => Ok(ServerCertVerified::assertion()),
            Policy::Pin(_) => Err(rustls::Error::General(
                "the certificate does not match tls-pin".into(),
            )),
            Policy::Trusted(verifier) => verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        match &self.policy {
            Policy::Trusted(verifier) => verifier.verify_tls12_signature(message, cert, dss),
            _ => verify_tls12_signature(message, cert, dss, &self.algorithms),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        match &self.policy {
            Policy::Trusted(verifier) => verifier.verify_tls13_signature(message, cert, dss),
            _ => verify_tls13_signature(message, cert, dss, &self.algorithms),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        match &self.policy {
            Policy::Trusted(verifier) => verifier.supported_verify_schemes(),
            _ => self.algorithms.supported_schemes(),
        }
    }
}

pub(crate) fn custom_verifier(verify: Verify) -> Result<Arc<dyn ServerCertVerifier>> {
    let (_config, verifier) = client_config(verify)?;
    Ok(verifier)
}

fn client_config(verify: Verify) -> Result<(Arc<rustls::ClientConfig>, Arc<Verifier>)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let policy = match verify {
        Verify::AcceptUntrusted => Policy::AcceptAny,
        Verify::Pin(digest) => Policy::Pin(digest),
        Verify::Strict => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            if roots.is_empty() {
                return Err(Error::Backend(
                    "tls-verify=strict needs system root certificates, but none could be loaded"
                        .into(),
                ));
            }
            let verifier =
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| Error::Backend(format!("tls-verify=strict: {e}")))?;
            Policy::Trusted(verifier)
        }
    };
    let verifier = Arc::new(Verifier {
        policy,
        algorithms: provider.signature_verification_algorithms,
        presented: Mutex::new(None),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::Backend(format!("TLS configuration: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    Ok((Arc::new(config), verifier))
}

/// Says a failed TLS handshake the way a user needs to read it.
fn handshake_error(
    error: std::io::Error,
    verifier: &Verifier,
    verify: Verify,
    host: &str,
    port: u16,
    anonymous: bool,
) -> Error {
    let at = format!("{host}:{port}");
    let presented = verifier.presented.lock().ok().and_then(|slot| slot.clone());
    if let (Verify::Pin(pinned), Some(certificate)) = (verify, &presented)
        && certificate.sha256 != pinned
    {
        return Error::AuthFailed(format!(
            "the certificate of {at} does not match tls-pin: the server presented {}",
            certificate.label()
        ));
    }
    let cause = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>());
    if let Some(rustls::Error::InvalidCertificate(reason)) = cause {
        // webpki reports a self-signed leaf as an opaque error; name what it means.
        let why = match reason {
            rustls::CertificateError::UnknownIssuer | rustls::CertificateError::Other(_) => {
                "no certificate the system trusts signed it".to_string()
            }
            _ => reason.to_string(),
        };
        let hint = presented
            .map(|certificate| {
                format!(
                    "; pin it with tls-pin={} or set tls-verify=accept-untrusted to accept it",
                    certificate.pin()
                )
            })
            .unwrap_or_default();
        return Error::AuthFailed(format!(
            "the certificate of {at} is not trusted: {why}{hint}"
        ));
    }
    let kind = if anonymous {
        ". The server may offer only anonymous Diffie-Hellman for this security type, which this client does not support"
    } else {
        ""
    };
    Error::ConnectionClosed(format!("TLS handshake with {at} failed: {error}{kind}"))
}

/// Why the TLS-capable handshake did not produce a session.
pub(crate) enum Stopped {
    /// The server offers TLS this client cannot use. Nothing secret has crossed the
    /// connection, so `tls=auto` may connect again in the clear.
    Unusable(String),
    Failed(Error),
}

fn io(error: std::io::Error) -> Stopped {
    Stopped::Failed(Error::from_io(error))
}

/// The device's settings and credentials for one handshake.
struct Session<'a> {
    settings: Settings,
    host: &'a str,
    port: u16,
    username: Option<&'a str>,
    password: Option<&'a SecretString>,
    authentication: Authentication,
}

impl Session<'_> {
    /// `tls=required`, or a pin or strict verification, turns an unusable offer
    /// into an error; otherwise `tls=auto` reports it for a retry without TLS.
    fn stopped(&self, reason: String) -> Stopped {
        let Settings { mode, verify } = self.settings;
        if mode == Mode::Auto && verify == Verify::AcceptUntrusted {
            Stopped::Unusable(reason)
        } else {
            let mode = match mode {
                Mode::Off => "off",
                Mode::Auto => "auto",
                Mode::Required => "required",
            };
            Stopped::Failed(Error::InvalidArgument(format!("tls={mode} but {reason}")))
        }
    }
}

/// The TCP connection while the handshake decides whether it turns into TLS.
struct Wire<'a> {
    reader: Reader<ReadHalf<&'a mut TcpStream>>,
    writer: WriteHalf<&'a mut TcpStream>,
}

impl Wire<'_> {
    async fn send(&mut self, bytes: &[u8]) -> std::result::Result<(), Stopped> {
        self.writer.write_all(bytes).await.map_err(io)?;
        self.writer.flush().await.map_err(io)
    }

    async fn u8(&mut self) -> std::result::Result<u8, Stopped> {
        self.reader.u8().await.map_err(Stopped::Failed)
    }

    async fn u32(&mut self) -> std::result::Result<u32, Stopped> {
        self.reader.u32().await.map_err(Stopped::Failed)
    }
}

/// Runs the security handshake on a new connection, over TLS when the device asks for
/// it and the server offers it.
pub(crate) async fn handshake(
    stream: TcpStream,
    settings: Settings,
    host: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&SecretString>,
    authentication: Authentication,
) -> std::result::Result<Connected, Stopped> {
    let session = Session {
        settings,
        host,
        port,
        username,
        password,
        authentication,
    };
    let mut stream = stream;
    let (read, write) = tokio::io::split(&mut stream);
    let mut wire = Wire {
        reader: Reader::new(read),
        writer: write,
    };
    let version = exchange_version(&mut wire.reader, &mut wire.writer)
        .await
        .map_err(Stopped::Failed)?;
    // RFB 3.3 lets the server pick one security type, so there is nothing to choose from.
    let offered = if version == RfbVersion::V3_3 {
        Vec::new()
    } else {
        read_security_types(&mut wire, version).await?
    };
    let kind = if settings.mode == Mode::Off {
        None
    } else {
        pick(&offered, settings.verify)
    };
    match kind {
        Some(Kind::AnonTls) => {
            // No SecurityResult comes first: x11vnc and libvncclient start the TLS
            // handshake right after the type byte, then inside TLS the server offers
            // its security types again and the normal handshake continues.
            wire.send(&[ANONYMOUS_TLS]).await?;
            drop(wire);
            let (mut reader, mut writer, certificate) = start_tls(&session, stream, true).await?;
            let (chosen, wrap_key) = auth::negotiate_with(
                &mut reader,
                &mut writer,
                version,
                session.username,
                session.password,
                session.authentication,
            )
            .await
            .map_err(Stopped::Failed)?;
            let method = format!("{} over anonymous TLS", chosen.name());
            let init = client_init(&mut reader, &mut writer)
                .await
                .map_err(Stopped::Failed)?;
            Ok(Connected {
                reader,
                writer,
                version,
                method,
                certificate,
                wrap_key,
                init,
            })
        }
        Some(Kind::VeNCrypt) => {
            let subtype = choose_vencrypt(&mut wire, &session).await?;
            drop(wire);
            let (mut reader, mut writer, certificate) =
                start_tls(&session, stream, !subtype.certified()).await?;
            authenticate(&mut reader, &mut writer, subtype, &session)
                .await
                .map_err(Stopped::Failed)?;
            security_result(&mut reader, version, subtype)
                .await
                .map_err(Stopped::Failed)?;
            let wrap_key = None;
            let method = format!("{} over VeNCrypt {subtype}", subtype.credentials());
            let init = client_init(&mut reader, &mut writer)
                .await
                .map_err(Stopped::Failed)?;
            Ok(Connected {
                reader,
                writer,
                version,
                method,
                certificate,
                wrap_key,
                init,
            })
        }
        None if settings.mode == Mode::Required => {
            let why = if offered.is_empty() {
                "the server speaks RFB 3.3, which cannot negotiate TLS".to_string()
            } else {
                no_tls(&offered)
            };
            Err(Stopped::Failed(Error::InvalidArgument(format!(
                "tls=required but {why}"
            ))))
        }
        None => {
            // Hand the list back; the plain negotiation chooses from it.
            if !offered.is_empty() {
                let mut again = Vec::with_capacity(1 + offered.len());
                again.push(offered.len() as u8);
                again.extend_from_slice(&offered);
                wire.reader.unread(&again);
            }
            let (chosen, wrap_key) = auth::negotiate_with(
                &mut wire.reader,
                &mut wire.writer,
                version,
                session.username,
                session.password,
                session.authentication,
            )
            .await
            .map_err(Stopped::Failed)?;
            let init = client_init(&mut wire.reader, &mut wire.writer)
                .await
                .map_err(Stopped::Failed)?;
            drop(wire);
            let (read, write) = stream.into_split();
            let read: BoxReader = Box::new(read);
            let writer: BoxWriter = Box::new(write);
            Ok(Connected {
                reader: Reader::new(read),
                writer,
                version,
                method: chosen.name().to_string(),
                certificate: None,
                wrap_key,
                init,
            })
        }
    }
}

/// The security types an RFB 3.7+ server offers.
async fn read_security_types(
    wire: &mut Wire<'_>,
    version: RfbVersion,
) -> std::result::Result<Vec<u8>, Stopped> {
    let count = wire.u8().await?;
    let mut offered = Vec::with_capacity(usize::from(count));
    wire.reader
        .read_into(usize::from(count), &mut offered)
        .await
        .map_err(Stopped::Failed)?;
    if count == 0 {
        let reason = auth::read_reason(&mut wire.reader, version)
            .await
            .map_err(Stopped::Failed)?;
        return Err(Stopped::Failed(Error::ConnectionClosed(format!(
            "server refused the connection: {reason}"
        ))));
    }
    Ok(offered)
}

/// Selects VeNCrypt and its sub-type: versions, the server's list, our choice, its acknowledgement.
async fn choose_vencrypt(
    wire: &mut Wire<'_>,
    session: &Session<'_>,
) -> std::result::Result<Subtype, Stopped> {
    wire.send(&[VENCRYPT]).await?;
    let major = wire.u8().await?;
    let minor = wire.u8().await?;
    let answered = answer_version(major, minor).ok_or_else(|| {
        Stopped::Failed(Error::Protocol(format!(
            "server's VeNCrypt version {major}.{minor} is not supported"
        )))
    })?;
    wire.send(&[answered.0, answered.1]).await?;
    let ack = wire.u8().await?;
    if ack != 0 {
        return Err(Stopped::Failed(Error::ConnectionClosed(format!(
            "server refused VeNCrypt version {}.{}",
            answered.0, answered.1
        ))));
    }
    let count = wire.u8().await?;
    let mut offered = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        offered.push(wire.u32().await?);
    }
    let refused = |why: &str| {
        session.stopped(format!(
            "none of the VeNCrypt sub-types the server offers ({}) is usable: {why}",
            describe_subtypes(&offered)
        ))
    };
    let credentials = wanted(
        session.authentication.preference,
        session.username,
        session.password,
    )
    .map_err(refused)?;
    let subtype =
        select(&offered, credentials, session.settings.verify).map_err(|why| refused(&why))?;
    wire.send(&(subtype as u32).to_be_bytes()).await?;
    // Missing from the registry text, but every implementation sends it: 1 once the
    // server has accepted the sub-type, just before the TLS handshake.
    let ack = wire.u8().await?;
    if ack != 1 {
        return Err(Stopped::Failed(Error::Protocol(format!(
            "server refused VeNCrypt sub-type {subtype} (ack {ack})"
        ))));
    }
    Ok(subtype)
}

/// The sub-type's authentication, once TLS is up.
async fn authenticate<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    subtype: Subtype,
    session: &Session<'_>,
) -> Result<()>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let username = session.username.unwrap_or_default();
    let password = session
        .password
        .map(SecretString::expose)
        .unwrap_or_default();
    match subtype.credentials() {
        Credentials::None => {}
        Credentials::Vnc => {
            let mut challenge = [0u8; 16];
            reader.exact(&mut challenge).await?;
            let response = auth::vnc_auth_response(&challenge, password.as_bytes())?;
            writer.write_all(&response).await.map_err(Error::from_io)?;
        }
        Credentials::Plain => {
            // Both lengths, then both strings.
            let mut plain = Vec::with_capacity(8 + username.len() + password.len());
            for field in [username, password] {
                let len = u32::try_from(field.len()).map_err(|_| {
                    Error::InvalidArgument("VeNCrypt credentials are too long".into())
                })?;
                plain.extend_from_slice(&len.to_be_bytes());
            }
            for field in [username, password] {
                plain.extend_from_slice(field.as_bytes());
            }
            let sent = writer.write_all(&plain).await.map_err(Error::from_io);
            plain.zeroize();
            sent?;
        }
    }
    writer.flush().await.map_err(Error::from_io)
}

/// The SecurityResult that ends every VeNCrypt sub-type.
async fn security_result<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
    version: RfbVersion,
    subtype: Subtype,
) -> Result<()> {
    let status = reader.u32().await?;
    if status > 2 {
        return Err(Error::Protocol(format!("invalid security result {status}")));
    }
    if status != 0 {
        let reason = auth::read_reason(reader, version).await.unwrap_or_default();
        return Err(Error::AuthFailed(if reason.is_empty() {
            format!("VeNCrypt {subtype} rejected the credentials")
        } else {
            reason
        }));
    }
    Ok(())
}

fn describe_subtypes(offered: &[u32]) -> String {
    offered
        .iter()
        .map(|value| {
            Subtype::from_u32(*value).map_or_else(|| value.to_string(), |sub| sub.to_string())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Replaces the TCP connection with a TLS connection to the same server.
async fn start_tls(
    session: &Session<'_>,
    stream: TcpStream,
    anonymous: bool,
) -> std::result::Result<(Reader<BoxReader>, BoxWriter, Option<Certificate>), Stopped> {
    let Settings { mode, verify } = session.settings;
    let server_name = ServerName::try_from(session.host.to_string()).map_err(|e| {
        Stopped::Failed(Error::InvalidArgument(format!(
            "vnc host {:?} is not a valid TLS server name: {e}",
            session.host
        )))
    })?;
    let (config, verifier) = client_config(verify).map_err(Stopped::Failed)?;
    let attempt = TlsConnector::from(config)
        .connect(server_name, stream)
        .await;
    let presented = verifier.presented.lock().ok().and_then(|slot| slot.clone());
    let tls = match attempt {
        Ok(tls) => tls,
        // This path authenticates nobody, so a server whose anonymous TLS this client
        // cannot negotiate is no reason for `tls=auto` to fail.
        Err(error) if anonymous && mode == Mode::Auto && verify == Verify::AcceptUntrusted => {
            return Err(Stopped::Unusable(format!(
                "the server's anonymous TLS could not be established: {error}"
            )));
        }
        Err(error) => {
            return Err(Stopped::Failed(handshake_error(
                error,
                &verifier,
                verify,
                session.host,
                session.port,
                anonymous,
            )));
        }
    };
    if verify == Verify::AcceptUntrusted
        && let Some(certificate) = &presented
    {
        tracing::info!(
            subject = certificate.subject.as_deref().unwrap_or("unreadable"),
            fingerprint = %certificate.pin(),
            "accepting the untrusted TLS certificate of {}:{}; pin it with tls-pin={} or set tls-verify=strict to require one the system trusts",
            session.host,
            session.port,
            certificate.pin()
        );
    }
    let (read, write) = tokio::io::split(tls);
    let read: BoxReader = Box::new(read);
    let write: BoxWriter = Box::new(write);
    Ok((Reader::new(read), write, presented))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn untrusted() -> std::io::Error {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        )
    }

    fn verifier(policy: Policy, presented: Option<Certificate>) -> Verifier {
        Verifier {
            policy,
            algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
            presented: Mutex::new(presented),
        }
    }

    fn certificate(sha256: [u8; 32]) -> Certificate {
        Certificate {
            subject: Some("CN=x11vnc".into()),
            sha256,
        }
    }

    #[test]
    fn tls_options_default_to_the_rdp_ones() {
        assert_eq!(
            Settings::parse(None, None, None).unwrap(),
            Settings {
                mode: Mode::Auto,
                verify: Verify::AcceptUntrusted
            }
        );
        assert_eq!(
            Settings::parse(Some("off"), None, None).unwrap().mode,
            Mode::Off
        );
        assert_eq!(
            Settings::parse(Some("required"), None, None).unwrap().mode,
            Mode::Required
        );
        assert_eq!(
            Settings::parse(None, Some("strict"), None).unwrap().verify,
            Verify::Strict
        );
        // A pin replaces the other verification modes.
        assert_eq!(
            Settings::parse(None, Some("strict"), Some(&"ab".repeat(32)))
                .unwrap()
                .verify,
            Verify::Pin([0xab; 32])
        );
        let error = Settings::parse(Some("always"), None, None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unknown vnc tls option \"always\" (off, auto or required)"),
            "{error}"
        );
        let error = Settings::parse(None, Some("yes"), None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unknown vnc tls-verify option \"yes\" (accept-untrusted or strict)"),
            "{error}"
        );
    }

    #[test]
    fn pins_are_sha256_digests_in_any_hex_notation() {
        let digest = std::array::from_fn(|i| i as u8);
        assert_eq!(
            parse_pin(&format!("sha256:{}", hex(&digest))).unwrap(),
            digest
        );
        assert_eq!(
            parse_pin(&format!(
                "SHA256:{}",
                (0..32)
                    .map(|i| format!("{i:02X}"))
                    .collect::<Vec<_>>()
                    .join(":")
            ))
            .unwrap(),
            digest
        );
        assert_eq!(parse_pin(&hex(&digest)).unwrap(), digest);
        assert!(parse_pin("sha256:00").is_err());
        assert!(parse_pin("md5:abcd").is_err());
        assert!(parse_pin(&"g".repeat(64)).is_err());
    }

    #[test]
    fn vencrypt_versions_are_answered_with_the_highest_common_one() {
        assert_eq!(answer_version(0, 2), Some((0, 2)));
        assert_eq!(answer_version(0, 9), Some((0, 2)));
        assert_eq!(answer_version(1, 0), Some((0, 2)));
        assert_eq!(answer_version(0, 1), Some((0, 1)));
        assert_eq!(answer_version(0, 0), None);
    }

    #[test]
    fn vencrypt_subtypes_follow_the_configured_credentials() {
        // x11vnc with a password lists TLSVNC before X509VNC; the certified one wins.
        assert_eq!(
            select(&[258, 261], Credentials::Vnc, Verify::AcceptUntrusted),
            Ok(Subtype::X509Vnc)
        );
        assert_eq!(
            select(&[258, 261], Credentials::Vnc, Verify::Strict),
            Ok(Subtype::X509Vnc)
        );
        assert_eq!(
            select(&[257, 260], Credentials::None, Verify::AcceptUntrusted),
            Ok(Subtype::X509None)
        );
        assert_eq!(
            select(&[259, 262], Credentials::Plain, Verify::Pin([0; 32])),
            Ok(Subtype::X509Plain)
        );
        // Without the certified sub-type the anonymous one is taken only with
        // `accept-untrusted`: a pin or strict verification says why it refuses.
        assert_eq!(
            select(&[258], Credentials::Vnc, Verify::AcceptUntrusted),
            Ok(Subtype::TlsVnc)
        );
        let refused = select(&[258, 257], Credentials::Vnc, Verify::Strict).unwrap_err();
        assert!(
            refused.contains("refuse TLSVNC, which offers no server authentication"),
            "{refused}"
        );
        assert!(select(&[258], Credentials::Vnc, Verify::Pin([0; 32])).is_err());
        // Plain (256) sends credentials unencrypted and is never chosen, like any
        // sub-type that carries other credentials than configured.
        assert!(select(&[256, 1, 2, 300], Credentials::Vnc, Verify::AcceptUntrusted).is_err());
        assert!(select(&[261], Credentials::Plain, Verify::AcceptUntrusted).is_err());
    }

    #[test]
    fn wanted_credentials_follow_the_security_option() {
        let password = SecretString::new("secret");
        assert_eq!(
            wanted(SecurityPreference::Auto, None, Some(&password)),
            Ok(Credentials::Vnc)
        );
        assert_eq!(
            wanted(SecurityPreference::Auto, Some("alice"), Some(&password)),
            Ok(Credentials::Plain)
        );
        assert_eq!(
            wanted(SecurityPreference::Auto, Some("alice"), None),
            Ok(Credentials::None)
        );
        let empty = SecretString::new("");
        assert_eq!(
            wanted(SecurityPreference::Auto, None, Some(&empty)),
            Ok(Credentials::None)
        );
        assert_eq!(
            wanted(SecurityPreference::None, Some("alice"), Some(&password)),
            Ok(Credentials::None)
        );
        assert_eq!(
            wanted(SecurityPreference::VncAuth, Some("alice"), Some(&password)),
            Ok(Credentials::Vnc)
        );
        assert_eq!(
            wanted(SecurityPreference::VncAuth, None, None),
            Err("security=vnc needs a password")
        );
        assert!(wanted(SecurityPreference::Ard, Some("alice"), Some(&password)).is_err());
    }

    #[test]
    fn tls_is_taken_from_the_offered_security_types() {
        assert_eq!(
            pick(&[2, 19, 18], Verify::AcceptUntrusted),
            Some(Kind::VeNCrypt)
        );
        assert_eq!(pick(&[2, 18], Verify::AcceptUntrusted), Some(Kind::AnonTls));
        assert_eq!(pick(&[2, 18], Verify::Strict), None);
        assert_eq!(pick(&[2, 18], Verify::Pin([0; 32])), None);
        assert_eq!(pick(&[1, 2, 30], Verify::AcceptUntrusted), None);
        assert!(no_tls(&[2, 18]).contains("only offers anonymous TLS"));
        assert!(no_tls(&[1, 2]).contains("types: 1, 2"));
    }

    fn der(tag: u8, content: &[u8]) -> Vec<u8> {
        assert!(content.len() < 128);
        let mut out = vec![tag, content.len() as u8];
        out.extend_from_slice(content);
        out
    }

    fn sequence(parts: &[Vec<u8>]) -> Vec<u8> {
        der(0x30, &parts.concat())
    }

    /// A Name made of `(oid, tag, value)` attributes, one per RDN.
    fn name(attributes: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let rdns: Vec<Vec<u8>> = attributes
            .iter()
            .map(|(oid, tag, value)| der(0x31, &sequence(&[der(0x06, oid), der(*tag, value)])))
            .collect();
        sequence(&rdns)
    }

    #[test]
    fn certificate_subjects_read_as_distinguished_names() {
        let tbs = sequence(&[
            der(0xa0, &der(0x02, &[2])),
            der(0x02, &[1]),
            sequence(&[]),
            name(&[]),
            sequence(&[]),
            name(&[
                (&[0x55, 0x04, 0x03], 0x13, b"x11vnc"),
                (&[0x55, 0x04, 0x0a], 0x0c, "lab".as_bytes()),
            ]),
        ]);
        let certificate = sequence(&[tbs, sequence(&[]), der(0x03, &[0])]);
        assert_eq!(subject_name(&certificate).unwrap(), "CN=x11vnc, O=lab");

        // A v1 certificate has no version field; unknown OIDs, BMPString and
        // non-string values still print.
        let bmp: Vec<u8> = "中".encode_utf16().flat_map(u16::to_be_bytes).collect();
        let tbs = sequence(&[
            der(0x02, &[1]),
            sequence(&[]),
            name(&[]),
            sequence(&[]),
            name(&[
                (&[0x55, 0x04, 0x06], 0x13, b"HK"),
                (
                    &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19],
                    0x16,
                    b"example",
                ),
                (&[0x2a, 0x03, 0x04], 0x1e, &bmp),
                (&[0x55, 0x04, 0x05], 0x17, b"0101"),
            ]),
        ]);
        assert_eq!(
            subject_name(&sequence(&[tbs])).unwrap(),
            "C=HK, DC=example, 1.2.3.4=中, serialNumber=#30313031"
        );
        assert!(subject_name(&[0, 1, 2]).is_none());
        assert!(subject_name(&sequence(&[der(0x02, &[1])])).is_none());
    }

    #[test]
    fn certificate_fingerprints_are_sha256_of_the_der_encoding() {
        let empty = Certificate::of(&CertificateDer::from(&[][..]));
        assert_eq!(empty.subject, None);
        assert_eq!(
            empty.pin(),
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            empty.label(),
            "certificate sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            certificate([0xab; 32]).label(),
            "certificate CN=x11vnc, sha256:abababababababababababababababababababababababababababababababab"
        );
    }

    #[test]
    fn the_verifier_judges_the_certificate_as_the_device_asked() {
        let server = ServerName::try_from("host".to_string()).unwrap();
        let leaf = CertificateDer::from(&[1, 2, 3][..]);
        let judge = |policy: Policy| {
            verifier(policy, None)
                .verify_server_cert(&leaf, &[], &server, &[], UnixTime::now())
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        assert_eq!(judge(Policy::AcceptAny), Ok(()));
        assert_eq!(judge(Policy::Pin(Sha256::digest([1, 2, 3]).into())), Ok(()));
        let mismatch = judge(Policy::Pin([0; 32])).unwrap_err();
        assert!(mismatch.contains("tls-pin"), "{mismatch}");
        // The presented certificate is remembered for the log line and the error message.
        let verifier = verifier(Policy::Pin([0; 32]), None);
        let _ = verifier.verify_server_cert(&leaf, &[], &server, &[], UnixTime::now());
        assert_eq!(
            verifier
                .presented
                .lock()
                .unwrap()
                .as_ref()
                .map(Certificate::pin),
            Some(
                "sha256:039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81"
                    .to_string()
            )
        );
    }

    #[test]
    fn untrusted_certificates_explain_how_to_pin_or_accept_them() {
        let error = handshake_error(
            untrusted(),
            &verifier(Policy::AcceptAny, Some(certificate([9; 32]))),
            Verify::Strict,
            "host",
            5900,
            false,
        );
        let text = error.to_string();
        assert!(matches!(error, Error::AuthFailed(_)), "{text}");
        assert!(
            text.contains(
                "the certificate of host:5900 is not trusted: no certificate the system trusts signed it; pin it with tls-pin=sha256:0909"
            ),
            "{text}"
        );
        let error = handshake_error(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidForName),
            ),
            &verifier(Policy::AcceptAny, Some(certificate([9; 32]))),
            Verify::Strict,
            "host",
            5900,
            false,
        );
        assert!(
            error
                .to_string()
                .contains("is not trusted: NotValidForName;"),
            "{error}"
        );
    }

    #[test]
    fn a_mismatched_pin_names_the_presented_certificate() {
        let error = handshake_error(
            std::io::Error::other("closed"),
            &verifier(Policy::Pin([7; 32]), Some(certificate([9; 32]))),
            Verify::Pin([7; 32]),
            "host",
            5900,
            false,
        );
        let text = error.to_string();
        assert!(matches!(error, Error::AuthFailed(_)), "{text}");
        assert!(
            text.contains(
                "does not match tls-pin: the server presented certificate CN=x11vnc, sha256:0909"
            ),
            "{text}"
        );
    }

    #[test]
    fn handshake_failures_that_are_not_about_certificates_stay_connection_errors() {
        let error = handshake_error(
            std::io::Error::other("eof"),
            &verifier(Policy::AcceptAny, None),
            Verify::AcceptUntrusted,
            "host",
            5900,
            true,
        );
        let text = error.to_string();
        assert!(matches!(error, Error::ConnectionClosed(_)), "{text}");
        assert!(
            text.contains("TLS handshake with host:5900 failed: eof. The server may offer only anonymous Diffie-Hellman"),
            "{text}"
        );
    }
}
