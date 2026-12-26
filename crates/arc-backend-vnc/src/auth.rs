//! Security handshake: None, VNC Authentication (DES) and Apple's logins for macOS Screen
//! Sharing: the "ARD" Diffie-Hellman user/password scheme (security type 30), the RSA envelope
//! (33) and SRP (36), which live in the `apple` module.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use arc_core::error::{Error, Result};
use des::cipher::Array as DesArray;
use md5::{Digest, Md5};
use num_bigint::BigUint;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroize;

use crate::rfb::Reader;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityType {
    None = 1,
    VncAuth = 2,
    Ard = 30,
    Rsa = 33,
    Srp = 36,
    Ra2 = 129,
    Ra2ne = 130,
}

impl SecurityType {
    pub(crate) fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(SecurityType::None),
            2 => Some(SecurityType::VncAuth),
            30 => Some(SecurityType::Ard),
            33 => Some(SecurityType::Rsa),
            36 => Some(SecurityType::Srp),
            129 => Some(SecurityType::Ra2),
            130 => Some(SecurityType::Ra2ne),
            _ => None,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            SecurityType::None => "no authentication",
            SecurityType::VncAuth => "VNC Authentication",
            SecurityType::Ard => "Apple Remote Desktop authentication",
            SecurityType::Rsa => "Apple RSA authentication",
            SecurityType::Srp => "Apple SRP authentication",
            SecurityType::Ra2 => "RealVNC RSA-AES (RA2)",
            SecurityType::Ra2ne => "RealVNC RSA-AES (RA2ne)",
        }
    }
}

/// Which security type to pick from the server's list.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SecurityPreference {
    /// Apple's RSA login when a user name is configured (with SRP inside when the server
    /// offers it), then Apple's SRP login, ARD, VNC Authentication; `none` as a last resort.
    /// Without a user name: VNC Authentication, ARD, `none`.
    #[default]
    Auto,
    None,
    VncAuth,
    Ard,
    /// Apple's RSA envelope (security type 33).
    Rsa,
    /// Apple's SRP login (security type 36).
    Srp,
    /// RealVNC RSA-AES encrypted session (security type 129).
    Ra2,
    /// RealVNC RSA-AES unencrypted session (security type 130).
    Ra2ne,
}

impl SecurityPreference {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(SecurityPreference::Auto),
            "none" => Ok(SecurityPreference::None),
            "vnc" | "vncauth" | "vnc-auth" | "password" => Ok(SecurityPreference::VncAuth),
            "ard" | "dh" | "mac" | "username" => Ok(SecurityPreference::Ard),
            "rsa" => Ok(SecurityPreference::Rsa),
            "srp" => Ok(SecurityPreference::Srp),
            "ra2" | "aes" | "rsa-aes" => Ok(SecurityPreference::Ra2),
            "ra2ne" => Ok(SecurityPreference::Ra2ne),
            other => Err(Error::InvalidArgument(format!(
                "unknown vnc security {other:?} (auto, none, vnc, ard, rsa, srp, ra2 or ra2ne)"
            ))),
        }
    }

    fn order(self, has_user_credentials: bool) -> &'static [SecurityType] {
        match (self, has_user_credentials) {
            (SecurityPreference::Auto, true) => &[
                SecurityType::Rsa,
                SecurityType::Srp,
                SecurityType::Ra2,
                SecurityType::Ard,
                SecurityType::VncAuth,
                SecurityType::None,
            ],
            (SecurityPreference::Auto, false) => &[
                SecurityType::Ra2,
                SecurityType::VncAuth,
                SecurityType::Ard,
                SecurityType::None,
            ],
            (SecurityPreference::None, _) => &[SecurityType::None],
            (SecurityPreference::VncAuth, _) => &[SecurityType::VncAuth],
            (SecurityPreference::Ard, _) => &[SecurityType::Ard],
            (SecurityPreference::Rsa, _) => &[SecurityType::Rsa],
            (SecurityPreference::Srp, _) => &[SecurityType::Srp],
            (SecurityPreference::Ra2, _) => &[SecurityType::Ra2],
            (SecurityPreference::Ra2ne, _) => &[SecurityType::Ra2ne],
        }
    }

    pub(crate) fn describe(self) -> &'static str {
        match self {
            SecurityPreference::Auto => "auto",
            SecurityPreference::None => "none",
            SecurityPreference::VncAuth => "vnc",
            SecurityPreference::Ard => "ard",
            SecurityPreference::Rsa => "rsa",
            SecurityPreference::Srp => "srp",
            SecurityPreference::Ra2 => "ra2",
            SecurityPreference::Ra2ne => "ra2ne",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfbVersion {
    V3_3,
    V3_7,
    V3_8,
}

impl RfbVersion {
    pub fn parse(hello: &[u8; 12]) -> Result<Self> {
        let text = std::str::from_utf8(hello)
            .map_err(|_| Error::Protocol("server greeting is not ASCII".into()))?;
        let digits =
            |range: std::ops::Range<usize>| text.get(range).and_then(|s| s.parse::<u32>().ok());
        let (major, minor) = (digits(4..7), digits(8..11));
        if !text.starts_with("RFB ") || !text.ends_with('\n') {
            return Err(Error::Protocol(format!(
                "not an RFB server greeting: {text:?}"
            )));
        }
        match (major, minor) {
            (Some(3), Some(3)) => Ok(RfbVersion::V3_3),
            (Some(3), Some(7)) => Ok(RfbVersion::V3_7),
            // TigerVNC advertises 3.889 to mean "3.8 or later".
            (Some(3), Some(n)) if n >= 8 => Ok(RfbVersion::V3_8),
            _ => Err(Error::Protocol(format!("unsupported RFB version {text:?}"))),
        }
    }

    pub(crate) fn greeting(self) -> &'static [u8] {
        match self {
            RfbVersion::V3_3 => b"RFB 003.003\n",
            RfbVersion::V3_7 => b"RFB 003.007\n",
            RfbVersion::V3_8 => b"RFB 003.008\n",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            RfbVersion::V3_3 => "3.3",
            RfbVersion::V3_7 => "3.7",
            RfbVersion::V3_8 => "3.8",
        }
    }
}

pub(crate) fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|e| Error::Backend(format!("random source unavailable: {e}")))
}

/// The DES key VNC Authentication derives from a password: the first 8 bytes,
/// zero padded, each byte bit-reversed.
pub(crate) fn vnc_des_key(password: &[u8]) -> [u8; 8] {
    let mut key = [0u8; 8];
    for (slot, byte) in key.iter_mut().zip(password.iter().take(8)) {
        *slot = byte.reverse_bits();
    }
    key
}

/// Answers a 16-byte VNC Authentication challenge: DES-ECB with the password key.
pub(crate) fn vnc_auth_response(challenge: &[u8], password: &[u8]) -> Result<[u8; 16]> {
    if challenge.len() != 16 {
        return Err(Error::Protocol(
            "VNC Authentication challenge is not 16 bytes".into(),
        ));
    }
    let cipher = des::Des::new(&DesArray::from(vnc_des_key(password)));
    let mut response = [0u8; 16];
    let (blocks, _) = challenge.as_chunks::<8>();
    let (outputs, _) = response.as_chunks_mut::<8>();
    for (src, dst) in blocks.iter().zip(outputs) {
        let mut block = DesArray::from(*src);
        cipher.encrypt_block(&mut block);
        *dst = block.0;
    }
    Ok(response)
}

pub(crate) struct ArdCredentials {
    pub(crate) encrypted: Vec<u8>,
    pub(crate) client_public: Vec<u8>,
}

/// Left-pads a big-endian integer to `len` bytes.
pub(crate) fn padded(bytes: Vec<u8>, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes);
    out
}

/// Apple ARD credentials: a 128-byte block (username in the first 64 bytes,
/// password in the next 64, each NUL-terminated, random padding elsewhere)
/// encrypted with AES-128-ECB under `MD5(sharedSecret)`, plus our DH public key.
///
/// # Panics
/// Never; all input lengths are validated first.
pub(crate) fn ard_credentials(
    generator: u16,
    prime: &[u8],
    server_public: &[u8],
    username: &str,
    password: &str,
) -> Result<ArdCredentials> {
    // 512-bit to 4096-bit groups; macOS Screen Sharing sends 4096-bit ones.
    const MIN_KEY_BYTES: usize = 64;
    const MAX_KEY_BYTES: usize = 512;
    if prime.len() < MIN_KEY_BYTES
        || prime.len() > MAX_KEY_BYTES
        || server_public.len() != prime.len()
    {
        return Err(Error::Protocol(format!(
            "ARD key length {} is out of range",
            prime.len()
        )));
    }
    let p = BigUint::from_bytes_be(prime);
    let g = BigUint::from(generator);
    let b = BigUint::from_bytes_be(server_public);
    let two = BigUint::from(2u32);
    if p <= two || g < two || g >= p || b < two || b >= &p - BigUint::from(1u32) {
        return Err(Error::Protocol(
            "ARD Diffie-Hellman parameters are invalid".into(),
        ));
    }
    // One byte shorter than the modulus, so the private exponent is always below it.
    let mut secret_bytes = vec![0u8; prime.len() - 1];
    random(&mut secret_bytes)?;
    let secret = BigUint::from_bytes_be(&secret_bytes);
    secret_bytes.zeroize();
    let client_public = padded(g.modpow(&secret, &p).to_bytes_be(), prime.len());
    let mut shared = padded(b.modpow(&secret, &p).to_bytes_be(), prime.len());
    let key = Md5::digest(&shared);
    shared.zeroize();

    let mut plain = vec![0u8; 128];
    random(&mut plain)?;
    put_field(&mut plain[0..64], username);
    put_field(&mut plain[64..128], password);
    let cipher = aes::Aes128::new(&key);
    for block in plain.as_chunks_mut::<16>().0 {
        let mut buffer = Array::from(*block);
        cipher.encrypt_block(&mut buffer);
        *block = buffer.0;
    }
    Ok(ArdCredentials {
        encrypted: plain,
        client_public,
    })
}

/// Copies at most 63 bytes of `value`, cut at a character boundary, and NUL-terminates.
pub(crate) fn put_field(dst: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let mut end = bytes.len().min(63);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    dst[..end].copy_from_slice(&bytes[..end]);
    dst[end] = 0;
}

/// How a device wants to authenticate: the `security` option and the `rsa-pin` digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Authentication {
    pub(crate) preference: SecurityPreference,
    /// Only Apple's RSA login can check it, so nothing else is accepted while it is set.
    pub(crate) rsa_pin: Option<[u8; 32]>,
}

/// Runs the security handshake. Returns the security type that was agreed.
pub async fn negotiate<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    version: RfbVersion,
    username: Option<&str>,
    password: Option<&arc_core::SecretString>,
    preference: SecurityPreference,
) -> Result<SecurityType>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    negotiate_with(
        reader,
        writer,
        version,
        username,
        password,
        Authentication {
            preference,
            rsa_pin: None,
        },
    )
    .await
    .map(|(chosen, _)| chosen)
}

/// [`negotiate`] with the device's `rsa-pin` too, which only Apple's RSA login can check.
/// Returns the security type agreed and, for Apple's RSA and SRP logins, the key the
/// session's record layer wraps its rekey under (`record`).
pub(crate) async fn negotiate_with<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    version: RfbVersion,
    username: Option<&str>,
    password: Option<&arc_core::SecretString>,
    authentication: Authentication,
) -> Result<(SecurityType, Option<[u8; 16]>)>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let Authentication {
        preference,
        rsa_pin,
    } = authentication;
    let (chosen, srp_offered) = match version {
        RfbVersion::V3_3 => {
            let raw = reader.u32().await?;
            let chosen = u8::try_from(raw)
                .ok()
                .and_then(SecurityType::from_u8)
                .ok_or_else(|| {
                    Error::AuthFailed(format!(
                        "server requires security type {raw}, which is not supported"
                    ))
                })?;
            (chosen, false)
        }
        RfbVersion::V3_7 | RfbVersion::V3_8 => {
            let count = reader.u8().await?;
            if count == 0 {
                let reason = read_reason(reader, version).await?;
                return Err(Error::ConnectionClosed(format!(
                    "server refused the connection: {reason}"
                )));
            }
            let mut offered = Vec::with_capacity(usize::from(count.min(32)));
            for _ in 0..count {
                if let Some(kind) = SecurityType::from_u8(reader.u8().await?) {
                    offered.push(kind);
                }
            }
            let has_user_credentials =
                username.is_some() && password.is_some_and(|p| !p.is_empty());
            let chosen = preference
                .order(has_user_credentials)
                .iter()
                .copied()
                .find(|candidate| offered.contains(candidate))
                .ok_or_else(|| {
                    Error::AuthFailed(format!(
                        "server offers {} but this device is configured for {}",
                        describe_types(&offered),
                        preference.describe()
                    ))
                })?;
            (chosen, offered.contains(&SecurityType::Srp))
        }
    };
    if rsa_pin.is_some() && chosen != SecurityType::Rsa {
        return Err(Error::InvalidArgument(format!(
            "rsa-pin is set, which only Apple's RSA login (security type 33) can check; this connection would use {}",
            chosen.name()
        )));
    }
    if chosen != SecurityType::None && password.is_none() {
        return Err(Error::InvalidArgument(format!(
            "the server requires {} but the device has no password",
            chosen.name()
        )));
    }
    if matches!(chosen, SecurityType::Rsa | SecurityType::Srp) && username.is_none() {
        return Err(Error::InvalidArgument(format!(
            "the server requires {} but the device has no user name",
            chosen.name()
        )));
    }
    // Apple's RSA and SRP logins send the type byte in one write with their first message
    // (`apple`): `screensharingd` misreads a first message that arrives on its own.
    if !matches!(chosen, SecurityType::Rsa | SecurityType::Srp) {
        writer
            .write_all(&[chosen as u8])
            .await
            .map_err(Error::from_io)?;
        writer.flush().await.map_err(Error::from_io)?;
    }

    let mut wrap_key = None;
    match chosen {
        SecurityType::None => {}
        SecurityType::VncAuth => {
            let mut challenge = [0u8; 16];
            reader.exact(&mut challenge).await?;
            let password = password.map(|p| p.expose().as_bytes()).unwrap_or_default();
            let response = vnc_auth_response(&challenge, password)?;
            writer.write_all(&response).await.map_err(Error::from_io)?;
            writer.flush().await.map_err(Error::from_io)?;
        }
        SecurityType::Ard => {
            let generator = reader.u16().await?;
            let key_len = usize::from(reader.u16().await?);
            let mut prime = Vec::new();
            reader.read_into(key_len, &mut prime).await?;
            let mut server_public = Vec::new();
            reader.read_into(key_len, &mut server_public).await?;
            let credentials = ard_credentials(
                generator,
                &prime,
                &server_public,
                username.unwrap_or_default(),
                password.map(|p| p.expose()).unwrap_or_default(),
            )?;
            prime.zeroize();
            writer
                .write_all(&credentials.encrypted)
                .await
                .map_err(Error::from_io)?;
            writer
                .write_all(&credentials.client_public)
                .await
                .map_err(Error::from_io)?;
            writer.flush().await.map_err(Error::from_io)?;
        }
        SecurityType::Rsa => {
            let (username, password) = account(username, password)?;
            wrap_key =
                crate::apple::rsa_login(reader, writer, username, password, srp_offered, rsa_pin)
                    .await?;
        }
        SecurityType::Ra2 | SecurityType::Ra2ne => {
            let encrypted_session = chosen == SecurityType::Ra2;
            let (_rx, _tx) =
                crate::ra2::ra2_handshake(reader, writer, encrypted_session, username, password)
                    .await?;
        }
        SecurityType::Srp => {
            let (username, password) = account(username, password)?;
            wrap_key = crate::apple::srp_login(reader, writer, username, password).await?;
        }
    }

    if version == RfbVersion::V3_8 || chosen != SecurityType::None {
        let status = reader.u32().await?;
        if status > 2 {
            // RFB 3.7 servers differ on whether VNC Authentication gets a
            // SecurityResult; a value this large is a ServerInit width/height.
            if version == RfbVersion::V3_7 {
                reader.unread(&status.to_be_bytes());
                return Ok((chosen, wrap_key));
            }
            return Err(Error::Protocol(format!("invalid security result {status}")));
        }
        if status != 0 {
            // RFB 3.8 promises a reason string; servers that close without one
            // still rejected the credentials.
            let reason = read_reason(reader, version).await.unwrap_or_default();
            return Err(Error::AuthFailed(if reason.is_empty() {
                format!("{} rejected the credentials", chosen.name())
            } else {
                reason
            }));
        }
    }
    Ok((chosen, wrap_key))
}

/// The user name and password of Apple's RSA and SRP logins, which are account logins.
fn account<'a>(
    username: Option<&'a str>,
    password: Option<&'a arc_core::SecretString>,
) -> Result<(&'a str, &'a arc_core::SecretString)> {
    match (username, password) {
        (Some(username), Some(password)) => Ok((username, password)),
        _ => Err(Error::InvalidArgument(
            "Apple's RSA and SRP logins need a user name and a password".into(),
        )),
    }
}

pub(crate) async fn read_reason<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
    version: RfbVersion,
) -> Result<String> {
    if version != RfbVersion::V3_8 {
        return Ok(String::new());
    }
    let len = reader.u32().await?.min(4096) as usize;
    let mut bytes = Vec::new();
    reader.read_into(len, &mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes)
        .trim_end_matches('\0')
        .trim()
        .to_string())
}

fn describe_types(types: &[SecurityType]) -> String {
    let names: Vec<&str> = types.iter().map(|t| t.name()).collect();
    if names.is_empty() {
        "no supported authentication".into()
    } else {
        names.join(", ")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn vnc_key_is_bit_reversed_and_zero_padded() {
        assert_eq!(vnc_des_key(b"abc"), [0x86, 0x46, 0xc6, 0, 0, 0, 0, 0]);
        assert_eq!(
            vnc_des_key(b"123456789"),
            [0x8c, 0x4c, 0xcc, 0x2c, 0xac, 0x6c, 0xec, 0x1c]
        );
    }

    #[test]
    fn des_challenge_matches_the_nist_known_answer() {
        // NIST SP 800-67 TDES known-answer test: key 133457799BBCDFF1, plaintext
        // 0123456789ABCDEF encrypts to 85E813540F0AB405. VNC bit-reverses each key
        // byte, so the password is the bit-reversal of that key.
        let password = [0x13u8, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1].map(|b| b.reverse_bits());
        let challenge = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef].repeat(2);
        let response = vnc_auth_response(&challenge, &password).unwrap();
        assert_eq!(
            response,
            [
                0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a, 0xb4, 0x05, 0x85, 0xe8, 0x13, 0x54, 0x0f, 0x0a,
                0xb4, 0x05
            ]
        );
    }

    #[test]
    fn versions_parse_and_tiger_vnc_alias_maps_to_38() {
        assert_eq!(
            RfbVersion::parse(b"RFB 003.008\n").unwrap(),
            RfbVersion::V3_8
        );
        assert_eq!(
            RfbVersion::parse(b"RFB 003.889\n").unwrap(),
            RfbVersion::V3_8
        );
        assert_eq!(
            RfbVersion::parse(b"RFB 003.007\n").unwrap(),
            RfbVersion::V3_7
        );
        assert!(RfbVersion::parse(b"RFB 004.001\n").is_err());
        assert!(RfbVersion::parse(b"SSH-2.0-10\r\n").is_err());
    }

    #[test]
    fn security_option_names_apples_later_logins_too() {
        assert_eq!(
            SecurityPreference::parse("rsa").unwrap(),
            SecurityPreference::Rsa
        );
        assert_eq!(
            SecurityPreference::parse("SRP").unwrap(),
            SecurityPreference::Srp
        );
        assert_eq!(
            SecurityPreference::parse("ard").unwrap(),
            SecurityPreference::Ard
        );
        let error = SecurityPreference::parse("tls").unwrap_err().to_string();
        assert!(
            error.contains("(auto, none, vnc, ard, rsa, srp, ra2 or ra2ne)"),
            "{error}"
        );
        // With an account, Screen Sharing's order: the RSA envelope, SRP, RA2, Diffie-Hellman.
        assert_eq!(
            SecurityPreference::Auto.order(true),
            [
                SecurityType::Rsa,
                SecurityType::Srp,
                SecurityType::Ra2,
                SecurityType::Ard,
                SecurityType::VncAuth,
                SecurityType::None
            ]
        );
        assert_eq!(
            SecurityPreference::Auto.order(false),
            [
                SecurityType::Ra2,
                SecurityType::VncAuth,
                SecurityType::Ard,
                SecurityType::None
            ]
        );
    }

    #[test]
    fn ard_credentials_decrypt_with_the_shared_secret() {
        use aes::cipher::BlockCipherDecrypt;
        // RFC 2409 group 2 (1024-bit MODP), a prime every implementation agrees on.
        let prime_hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC7420BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
        let prime = (0..prime_hex.len() / 2)
            .map(|i| u8::from_str_radix(&prime_hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect::<Vec<u8>>();
        let p = BigUint::from_bytes_be(&prime);
        let g = BigUint::from(2u32);
        let server_secret = BigUint::from(0x0123_4567_89ab_cdefu64);
        let server_public = g.modpow(&server_secret, &p).to_bytes_be();

        let creds = ard_credentials(
            2,
            &prime,
            &padded(server_public, prime.len()),
            "alice",
            "s3cret",
        )
        .unwrap();
        assert_eq!(creds.encrypted.len(), 128);
        assert_eq!(creds.client_public.len(), prime.len());

        let client_public = BigUint::from_bytes_be(&creds.client_public);
        let shared = client_public.modpow(&server_secret, &p).to_bytes_be();
        let key = Md5::digest(padded(shared, prime.len()));
        let cipher = aes::Aes128::new(&key);
        let mut plain = creds.encrypted.clone();
        for block in plain.as_chunks_mut::<16>().0 {
            let mut buffer = Array::from(*block);
            cipher.decrypt_block(&mut buffer);
            *block = buffer.0;
        }
        let field = |slice: &[u8]| {
            String::from_utf8_lossy(&slice[..slice.iter().position(|&b| b == 0).unwrap()])
                .into_owned()
        };
        assert_eq!(field(&plain[0..64]), "alice");
        assert_eq!(field(&plain[64..128]), "s3cret");
    }

    #[test]
    fn ard_rejects_degenerate_parameters() {
        let prime = vec![0xffu8; 128];
        assert!(ard_credentials(2, &prime, &[0u8; 128], "a", "b").is_err());
        assert!(ard_credentials(2, &prime[..32], &[1u8; 32], "a", "b").is_err());
    }

    #[test]
    fn ard_accepts_the_groups_macos_screen_sharing_sends() {
        // A Mac with Screen Sharing on sends a 512-byte (4096-bit) group.
        let prime = vec![0xffu8; 512];
        let server_public = vec![0x03u8; 512];
        let credentials = ard_credentials(2, &prime, &server_public, "alice", "s3cret").unwrap();
        assert_eq!(credentials.client_public.len(), 512);
        assert!(ard_credentials(2, &vec![0xffu8; 1024], &vec![3u8; 1024], "a", "b").is_err());
    }
}
