//! Apple's account logins for macOS Screen Sharing: the RSA envelope (security type 33) and
//! SRP (security type 36).
//!
//! Security types 30 to 36 are Apple's own in the RFB registry; none is one of the RSA-AES
//! security types (5, 6, 13 and their 256-bit forms), which a Mac does not offer. Type 33 wraps
//! each login message in an envelope encrypted to the Mac's RSA key, type 36 sends the same
//! messages in the clear. With a name and a password Screen Sharing.app takes 33 and runs SRP
//! inside the envelope when the Mac also lists 36, and sends the type-30 credential block under
//! a key of its own, wrapped in the envelope, otherwise. SRP proves the server as well: the Mac
//! answers with a proof that needs the account's verifier. The plain form proves nothing, so
//! `rsa-pin` is the way to know the key is the Mac's.
//!
//! Both logins also leave a key for the session's record layer (`record`), which the Mac's
//! rekey to it is wrapped under: with SRP the first 16 bytes of SHA-256 of the session key,
//! with the plain form the AES key of ours that wrapped the credentials.

use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use arc_core::SecretString;
use arc_core::error::{Error, Result};
use num_bigint::BigUint;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, PublicKey, pkcs1::DecodeRsaPublicKey, pkcs8::DecodePublicKey};
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroize;

use crate::auth::{padded, put_field, random};
use crate::rfb::Reader;
use crate::tls;

/// The security types on the wire, which each login writes with its first message.
const SELECTOR_RSA: u8 = crate::auth::SecurityType::Rsa as u8;
const SELECTOR_SRP: u8 = crate::auth::SecurityType::Srp as u8;
/// The kinds of client envelope: ask for the Mac's key, send credentials, carry SRP.
const ASK_KEY: u16 = 0;
const PASSWORD: u16 = 1;
const SRP: u16 = 2;
/// Smallest RSA key accepted from the server, in bytes (2048 bits).
const MIN_KEY_BYTES: usize = 256;
/// Largest `u32`-prefixed message read from the server.
const MAX_MESSAGE: u32 = 64 << 10;
/// SRP groups accepted, as the byte length of the modulus: 2048 to 8192 bits.
const MIN_GROUP_BYTES: usize = 256;
const MAX_GROUP_BYTES: usize = 1024;
/// Most PBKDF2 rounds a challenge may ask for: the work is the server's to choose.
const MAX_ROUNDS: u32 = 10_000_000;
/// Screen Sharing.app pads the bodies of its SRP envelopes to this size.
const PADDED_BODY: usize = 1068;
/// Length of the password PBKDF2 stretches before SRP hashes it.
const STRETCHED_LEN: usize = 128;
/// Length of SRP's proofs, which are SHA-512 hashes.
const PROOF_LEN: usize = 64;

/// Reads `rsa-pin`: the same `sha256:<digest>` form as `tls-pin`.
pub(crate) fn parse_pin(value: &str) -> Result<[u8; 32]> {
    tls::parse_digest(value, "rsa-pin")
}

/// Logs in with security type 36, SRP in the clear. Returns the record layer's wrap key once
/// the Mac's proof checked out.
pub(crate) async fn srp_login<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    username: &str,
    password: &SecretString,
) -> Result<Option<[u8; 16]>>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut first = vec![SELECTOR_SRP];
    first.extend_from_slice(&framed(&identity(username)?));
    send(writer, &first).await?;
    srp_exchange(reader, writer, Carrier::Bare, password).await
}

/// Logs in with security type 33, Apple's RSA envelope. With `srp_offered` (the server lists 36)
/// SRP runs inside the envelope, as Screen Sharing.app does it; otherwise the type-30 credential
/// block travels under a random AES key wrapped to the server's key. `pin` must match the
/// SHA-256 of the key the server presents.
///
/// Both logins write the security type in the same write as their first message, as Screen
/// Sharing.app does: `screensharingd` misreads a first message that arrives on its own.
/// Returns the record layer's wrap key once the Mac accepted the login.
pub(crate) async fn rsa_login<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    username: &str,
    password: &SecretString,
    srp_offered: bool,
    pin: Option<[u8; 32]>,
) -> Result<Option<[u8; 16]>>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut first = vec![SELECTOR_RSA];
    first.extend_from_slice(&envelope(ASK_KEY, &[0, 0]));
    send(writer, &first).await?;
    let reply = read_frame(reader)
        .await?
        .ok_or_else(|| Error::Protocol("the server sent no RSA key".into()))?;
    let key = ServerKey::parse(key_reply(&reply)?.to_vec())?;
    let fingerprint = key.fingerprint();
    match pin {
        Some(digest) if digest != key.sha256 => {
            return Err(Error::AuthFailed(format!(
                "the server's RSA key does not match rsa-pin: the server presented {fingerprint}"
            )));
        }
        Some(_) => {
            tracing::debug!(fingerprint = %fingerprint, "the server's RSA key matches rsa-pin");
        }
        None => {
            tracing::info!(
                fingerprint = %fingerprint,
                "accepting the RSA key the server presented without verifying it; pin it with rsa-pin={fingerprint}"
            );
        }
    }

    if srp_offered {
        let ciphertext = key.encrypt(&sized(&identity(username)?))?;
        let mut body = Vec::with_capacity(2 + ciphertext.len() + 384);
        body.extend_from_slice(
            &u16::try_from(ciphertext.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        body.extend_from_slice(&ciphertext);
        body.resize(body.len() + 384, 0);
        send(writer, &envelope(SRP, &body)).await?;
        return srp_exchange(reader, writer, Carrier::Envelope, password).await;
    }

    let mut wrap_key = [0u8; 16];
    random(&mut wrap_key)?;
    let mut block = credential_block(username, password)?;
    let cipher = aes::Aes128::new(&Array::from(wrap_key));
    for chunk in block.as_chunks_mut::<16>().0 {
        let mut buffer = Array::from(*chunk);
        cipher.encrypt_block(&mut buffer);
        *chunk = buffer.0;
    }
    let ciphertext = key.encrypt(&wrap_key)?;
    let mut body = block;
    body.extend_from_slice(
        &u16::try_from(ciphertext.len())
            .unwrap_or(u16::MAX)
            .to_le_bytes(),
    );
    body.extend_from_slice(&ciphertext);
    send(writer, &envelope(PASSWORD, &body)).await?;
    let status = reader.u32().await?;
    if status != 0 {
        return Err(Error::Protocol(format!(
            "the server did not accept the RSA envelope (answered {status})"
        )));
    }
    Ok(Some(wrap_key))
}

/// The Mac's RSA public key, as it presented it.
struct ServerKey {
    /// SHA-256 of the DER the server sent, which is what `rsa-pin` holds.
    sha256: [u8; 32],
    public: PublicKey,
}

impl ServerKey {
    fn parse(der: Vec<u8>) -> Result<Self> {
        // A Mac sends its key as PKCS#1 or as a SubjectPublicKeyInfo.
        let public = PublicKey::from_pkcs1_der(&der)
            .or_else(|_| PublicKey::from_public_key_der(&der))
            .map_err(|e| {
                Error::Protocol(format!("the server's RSA public key cannot be read: {e}"))
            })?;
        if public.size() < MIN_KEY_BYTES {
            let bits = public.size() * 8;
            return Err(Error::Protocol(format!(
                "the server's RSA key is {bits} bits; {} or more are required",
                MIN_KEY_BYTES * 8
            )));
        }
        Ok(Self {
            sha256: Sha256::digest(&der).into(),
            public,
        })
    }

    fn fingerprint(&self) -> String {
        format!("sha256:{}", tls::hex(&self.sha256))
    }

    /// PKCS#1 v1.5 encryption, which is what the Mac decrypts.
    fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.public
            .encrypt(&mut getrandom::SysRng, Pkcs1v15Encrypt, message)
            .map_err(|e| match e {
                rsa::Error::MessageTooLong => Error::InvalidArgument(
                    "the user name is too long for the server's RSA key".into(),
                ),
                e => Error::Backend(format!("cannot encrypt for the server's RSA key: {e}")),
            })
    }
}

/// Where SRP's messages travel: bare on the wire (type 36) or inside the RSA envelope (type 33).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Carrier {
    Bare,
    Envelope,
}

/// SRP from the challenge on; the caller has sent the first message its own way. Ends before
/// the SecurityResult, which the caller reads, also when the server refused the proof (then
/// no key comes back).
async fn srp_exchange<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    carrier: Carrier,
    password: &SecretString,
) -> Result<Option<[u8; 16]>>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let Some(fields) = read_fields(reader, carrier).await? else {
        return Ok(None);
    };
    let challenge = parse_challenge(&fields)?;
    // PBKDF2 and the group arithmetic take a moment; keep them off the runtime's thread.
    let response = match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            let secret = password.clone();
            runtime
                .spawn_blocking(move || respond(&challenge, &secret))
                .await
                .map_err(|e| Error::Backend(format!("the SRP computation did not finish: {e}")))?
        }
        // Called from outside a Tokio runtime, which has no threads to spare.
        Err(_) => respond(&challenge, password),
    }?;
    let message = match carrier {
        Carrier::Bare => framed(&response.fields),
        Carrier::Envelope => {
            // The envelope's `u16` counts the `u32` and the fields, as the server's replies do.
            let mut body = (4 + response.fields.len() as u16).to_be_bytes().to_vec();
            body.extend_from_slice(&sized(&response.fields));
            body.resize(PADDED_BODY.max(body.len()), 0);
            envelope(SRP, &body)
        }
    };
    send(writer, &message).await?;
    let Some(proof) = read_fields(reader, carrier).await? else {
        return Ok(None);
    };
    let proof = Fields(&proof).opaque()?;
    if !same(proof, &response.expected_proof) {
        return Err(Error::AuthFailed(
            "the server's SRP proof does not match: it does not hold the account's verifier, so it is not the Mac, or something sits in between".into(),
        ));
    }
    Ok(Some(response.wrap_key))
}

/// A cursor over one of Apple's length-prefixed field lists: a big number has a `u16` length,
/// an opaque value a `u8` length and a string a `u16` length.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| Error::Protocol("the server's SRP message is truncated".into()))?;
        self.0 = rest;
        Ok(head)
    }

    fn uint(&mut self, len: usize) -> Result<u64> {
        Ok(self
            .take(len)?
            .iter()
            .fold(0u64, |value, &byte| value << 8 | u64::from(byte)))
    }

    fn sized(&mut self, prefix: usize) -> Result<&'a [u8]> {
        let len = self.uint(prefix)? as usize;
        self.take(len)
    }

    fn number(&mut self) -> Result<BigUint> {
        Ok(BigUint::from_bytes_be(self.sized(2)?))
    }

    fn opaque(&mut self) -> Result<&'a [u8]> {
        self.sized(1)
    }

    fn text(&mut self) -> Result<&'a [u8]> {
        self.sized(2)
    }
}

/// The server's SRP challenge.
struct Challenge {
    /// The modulus as the server sent it; every number is padded to its length before hashing.
    modulus_bytes: Vec<u8>,
    modulus: BigUint,
    generator: BigUint,
    salt: Vec<u8>,
    server_public: BigUint,
    iterations: u32,
    /// The options the server insists on; our proof echoes them.
    options: Vec<u8>,
}

/// Our answer to the challenge: SRP's third message as bare fields, the proof the server
/// must answer with, and the key its record-layer rekey will be wrapped under.
struct Response {
    fields: Vec<u8>,
    expected_proof: Vec<u8>,
    wrap_key: [u8; 16],
}

fn parse_challenge(fields: &[u8]) -> Result<Challenge> {
    let mut cursor = Fields(fields);
    // A fresh exchange starts with a zero byte; anything else would resume a session.
    if cursor.uint(1)? != 0 {
        return Err(Error::Protocol(
            "the server's SRP challenge offers to resume a session".into(),
        ));
    }
    let modulus_bytes = cursor.sized(2)?.to_vec();
    let generator = cursor.number()?;
    let salt = cursor.opaque()?.to_vec();
    let server_public = cursor.number()?;
    let iterations = u32::try_from(cursor.uint(8)?).unwrap_or(u32::MAX);
    let options = cursor.text()?.to_vec();
    let modulus = BigUint::from_bytes_be(&modulus_bytes);
    let bits = modulus_bytes.len() * 8;
    let problem = if !(MIN_GROUP_BYTES..=MAX_GROUP_BYTES).contains(&modulus_bytes.len()) {
        format!("a {bits}-bit group, where 2048 to 8192 bits are accepted")
    } else if generator < BigUint::from(2u32) || generator >= modulus {
        "a generator outside 2 to N - 1".to_string()
    } else if server_public.bits() == 0 || server_public >= modulus {
        "a server value outside 1 to N - 1".to_string()
    } else if salt.is_empty() {
        "an empty salt".to_string()
    } else if iterations == 0 || iterations > MAX_ROUNDS {
        format!("{iterations} PBKDF2 rounds, where 1 to {MAX_ROUNDS} are accepted")
    } else if !offers(&options, b"mda=sha-512") || !offers(&options, b"kdf=salted-sha512-pbkdf2") {
        format!(
            "options {:?}, which do not name SHA-512 with SALTED-SHA512-PBKDF2",
            String::from_utf8_lossy(&options)
                .chars()
                .take(80)
                .collect::<String>()
        )
    } else {
        return Ok(Challenge {
            modulus_bytes,
            modulus,
            generator,
            salt,
            server_public,
            iterations,
            options,
        });
    };
    Err(Error::Protocol(format!(
        "the server's SRP challenge is unacceptable: {problem}"
    )))
}

fn offers(options: &[u8], option: &[u8]) -> bool {
    options
        .split(|&byte| byte == b',')
        .any(|field| field.eq_ignore_ascii_case(option))
}

/// SRP-6a with SHA-512, as `screensharingd` computes it: the password is stretched with
/// PBKDF2 first, the user name is left out of the hash, and numbers are padded to the modulus.
fn respond(challenge: &Challenge, password: &SecretString) -> Result<Response> {
    let n = &challenge.modulus;
    let width = challenge.modulus_bytes.len();
    let pad = |value: BigUint| padded(value.to_bytes_be(), width);
    let mut stretched = vec![0u8; STRETCHED_LEN];
    pbkdf2::pbkdf2_hmac::<Sha512>(
        password.expose().as_bytes(),
        &challenge.salt,
        challenge.iterations,
        &mut stretched,
    );
    let x = BigUint::from_bytes_be(&hash(&[&challenge.salt, &hash(&[b":", &stretched])]));
    stretched.zeroize();
    let k = BigUint::from_bytes_be(&hash(&[
        &challenge.modulus_bytes,
        &pad(challenge.generator.clone()),
    ]));

    let mut secret = [0u8; 64];
    random(&mut secret)?;
    let private = BigUint::from_bytes_be(&secret);
    secret.zeroize();
    let client_public = pad(challenge.generator.modpow(&private, n));
    let server_public = pad(challenge.server_public.clone());
    let u = BigUint::from_bytes_be(&hash(&[&client_public, &server_public]));
    if u.bits() == 0 {
        return Err(Error::Protocol(
            "the SRP exchange is degenerate: the scrambling parameter is zero".into(),
        ));
    }

    // S = (B - k * g^x) ^ (a + u * x) mod N
    let base = (&challenge.server_public + n - (k * challenge.generator.modpow(&x, n)) % n) % n;
    let mut shared = pad(base.modpow(&(private + u * x), n));
    let mut key = hash(&[&shared]);
    let mixed = hash(&[&challenge.modulus_bytes])
        .into_iter()
        .zip(hash(&[&pad(challenge.generator.clone())]))
        .map(|(left, right)| left ^ right)
        .collect::<Vec<u8>>();
    let proof = hash(&[
        &mixed,
        &hash(&[]),
        &challenge.salt,
        &client_public,
        &server_public,
        &key,
    ]);
    let expected_proof = hash(&[&client_public, &proof, &key]);
    let digest = Sha256::digest(&key);
    let mut wrap_key = [0u8; 16];
    wrap_key.copy_from_slice(&digest[..16]);
    key.zeroize();
    shared.zeroize();

    let mut fields = Vec::with_capacity(5 + 2 * width + PROOF_LEN + challenge.options.len() + 17);
    put_number(&mut fields, &client_public);
    fields.push(PROOF_LEN as u8);
    fields.extend_from_slice(&proof);
    put_text(&mut fields, &challenge.options);
    fields.push(16);
    let mut nonce = [0u8; 16];
    random(&mut nonce)?;
    fields.extend_from_slice(&nonce);
    Ok(Response {
        fields,
        expected_proof,
        wrap_key,
    })
}

fn hash(parts: &[&[u8]]) -> Vec<u8> {
    let mut digest = Sha512::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().to_vec()
}

/// Compares two proofs without showing where they differ.
fn same(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// SRP's first message as bare fields. The account name is both the authentication and the
/// authorization identity, as a Mac needs.
fn identity(username: &str) -> Result<Vec<u8>> {
    let name = username.as_bytes();
    let mut fields = Vec::with_capacity(5 + 2 * name.len());
    for _ in 0..2 {
        put_text(&mut fields, name);
    }
    fields.extend_from_slice(&[0, 0, 0]);
    Ok(fields)
}

/// A field list with its own `u32` length, which is what the RSA envelope carries.
fn sized(fields: &[u8]) -> Vec<u8> {
    let mut out = (fields.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(fields);
    out
}

/// A field list with both lengths the wire carries in the clear: the outer one counts the
/// inner one too.
fn framed(fields: &[u8]) -> Vec<u8> {
    let mut out = (4 + fields.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&(fields.len() as u32).to_be_bytes());
    out.extend_from_slice(fields);
    out
}

/// The fields of a bare SRP message: a `u32` with its own length, then the fields.
fn bare(buffer: &[u8]) -> Result<&[u8]> {
    let mut cursor = Fields(buffer);
    let len = cursor.uint(4)? as usize;
    let fields = cursor.take(len)?;
    if !cursor.0.is_empty() {
        return Err(Error::Protocol(format!(
            "the server's SRP buffer holds {len} of {} bytes",
            len + cursor.0.len()
        )));
    }
    Ok(fields)
}

/// The SRP buffer inside a reply to the RSA envelope, or `None` for the empty envelope the
/// server sends before its result word once it has refused the proof.
fn carried(reply: &[u8]) -> Result<Option<&[u8]>> {
    let short = || {
        Error::Protocol(format!(
            "the server's RSA envelope reply is {} bytes, want at least 10",
            reply.len()
        ))
    };
    if reply.len() < 10 {
        if reply.len() == 6 && reply[4..6] == [0, 0] {
            return Ok(None);
        }
        return Err(short());
    }
    let mut cursor = Fields(reply);
    let _header = cursor.take(4)?;
    let len = usize::from(u16::try_from(cursor.uint(2)?).unwrap_or(u16::MAX));
    Ok(Some(cursor.take(len)?))
}

fn carrier_fields(carrier: Carrier, buffer: &[u8]) -> Result<Option<&[u8]>> {
    match carrier {
        Carrier::Bare => Ok(Some(buffer)),
        Carrier::Envelope => carried(buffer),
    }
}

/// The fields of the server's next SRP message, or `None` when it refused the proof.
async fn read_fields<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
    carrier: Carrier,
) -> Result<Option<Vec<u8>>> {
    let Some(buffer) = read_frame(reader).await? else {
        return Ok(None);
    };
    match carrier_fields(carrier, &buffer)? {
        Some(fields) => Ok(Some(bare(fields)?.to_vec())),
        None => Ok(None),
    }
}

/// The DER of the server's key inside its reply to the key request.
fn key_reply(reply: &[u8]) -> Result<&[u8]> {
    let mut cursor = Fields(reply);
    let _header = cursor.take(4)?;
    cursor.sized(2)
}

/// The type-30 credential block: 128 random bytes holding the user name at 0 and the password
/// at 64, each NUL-terminated.
fn credential_block(username: &str, password: &SecretString) -> Result<Vec<u8>> {
    let mut block = vec![0u8; 128];
    random(&mut block)?;
    put_field(&mut block[0..64], username);
    put_field(&mut block[64..128], password.expose());
    Ok(block)
}

/// Apple's client-to-server envelope: a `u32` length, version 1, `RSA1`, the kind and the body.
fn envelope(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + body.len());
    out.extend_from_slice(&(8 + body.len() as u32).to_be_bytes());
    out.extend_from_slice(&[1, 0, b'R', b'S', b'A', b'1']);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// A `u32`-prefixed message. `None` when the server wrote its SecurityResult instead, as it
/// does after refusing SRP's proof; the word is left in place for the caller to read.
async fn read_frame<R: AsyncReadExt + Unpin>(reader: &mut Reader<R>) -> Result<Option<Vec<u8>>> {
    let size = reader.u32().await?;
    // A message carries at least a `u32` length of its own; a result word is 0 to 2.
    if size < 4 {
        reader.unread(&size.to_be_bytes());
        return Ok(None);
    }
    if size > MAX_MESSAGE {
        return Err(Error::Protocol(format!(
            "the server sent a {size}-byte message, over the {MAX_MESSAGE}-byte limit"
        )));
    }
    let mut body = Vec::new();
    reader.read_into(size as usize, &mut body).await?;
    Ok(Some(body))
}

async fn send<W: AsyncWriteExt + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<()> {
    writer.write_all(bytes).await.map_err(Error::from_io)?;
    writer.flush().await.map_err(Error::from_io)
}

fn put_number(out: &mut Vec<u8>, number: &[u8]) {
    out.extend_from_slice(&(number.len() as u16).to_be_bytes());
    out.extend_from_slice(number);
}

fn put_text(out: &mut Vec<u8>, text: &[u8]) {
    out.extend_from_slice(&(text.len() as u16).to_be_bytes());
    out.extend_from_slice(text);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_and_messages_have_apples_framing() {
        assert_eq!(
            envelope(ASK_KEY, &[0, 0]),
            [0, 0, 0, 10, 1, 0, b'R', b'S', b'A', b'1', 0, 0, 0, 0]
        );
        // The account name twice, an empty session id and an empty client nonce.
        assert_eq!(
            identity("alice").unwrap(),
            [
                0, 5, b'a', b'l', b'i', b'c', b'e', 0, 5, b'a', b'l', b'i', b'c', b'e', 0, 0, 0
            ]
        );
        assert_eq!(framed(&[9, 9]), [0, 0, 0, 6, 0, 0, 0, 2, 9, 9]);
        assert_eq!(sized(&[9, 9]), [0, 0, 0, 2, 9, 9]);
        assert_eq!(bare(&[0, 0, 0, 2, 9, 9]).unwrap(), [9, 9]);
        assert!(bare(&[0, 0, 0, 1, 9, 9]).is_err());
        // The key follows a four-byte header and its `u16` length.
        assert_eq!(key_reply(&[0, 1, 0, 0, 0, 2, 9, 9, 0]).unwrap(), [9, 9]);
        assert!(key_reply(&[0, 1, 0, 0, 0, 9, 9]).is_err());
        // An SRP buffer in an envelope reply: the `u16` counts the buffer's own `u32`.
        let reply = [0, 0, 0, 2, 0, 6, 0, 0, 0, 2, 9, 9];
        assert_eq!(carried(&reply).unwrap().unwrap(), [0, 0, 0, 2, 9, 9]);
        assert_eq!(carried(&[0; 6]).unwrap(), None);
        assert!(carried(&[0; 5]).is_err());
    }

    #[test]
    fn a_challenge_must_name_the_arithmetic_this_client_speaks() {
        let challenge =
            |group: usize, generator: &[u8], salt: &[u8], rounds: u64, options: &[u8]| {
                let mut fields = vec![0];
                put_number(&mut fields, &vec![0xff; group]);
                put_number(&mut fields, generator);
                fields.push(salt.len() as u8);
                fields.extend_from_slice(salt);
                put_number(&mut fields, &vec![3; group]);
                fields.extend_from_slice(&rounds.to_be_bytes());
                put_text(&mut fields, options);
                fields
            };
        const OPTIONS: &[u8] = b"mda=SHA-512,replay_detection,kdf=SALTED-SHA512-PBKDF2";
        assert!(parse_challenge(&challenge(256, &[2], &[1, 2, 3, 4], 156_250, OPTIONS)).is_ok());
        let refused = |fields: &[u8], expected: &str| {
            let Some(error) = parse_challenge(fields).err() else {
                panic!("challenge accepted: {fields:?}")
            };
            let error = error.to_string();
            assert!(error.contains(expected), "{error}");
        };
        refused(
            &challenge(64, &[2], &[1], 1, OPTIONS),
            "a 512-bit group, where 2048 to 8192 bits are accepted",
        );
        refused(
            &challenge(256, &[1], &[1], 1, OPTIONS),
            "a generator outside 2 to N - 1",
        );
        refused(&challenge(256, &[2], &[], 1, OPTIONS), "an empty salt");
        refused(
            &challenge(256, &[2], &[1], 0, OPTIONS),
            "0 PBKDF2 rounds, where 1 to 10000000 are accepted",
        );
        refused(
            &challenge(256, &[2], &[1], 1, b"mda=SHA-256,kdf=SALTED-SHA512-PBKDF2"),
            "do not name SHA-512 with SALTED-SHA512-PBKDF2",
        );
        let mut resuming = challenge(256, &[2], &[1], 1, OPTIONS);
        resuming[0] = 1;
        refused(&resuming, "offers to resume a session");
        refused(&challenge(256, &[2], &[1], 1, OPTIONS)[..40], "truncated");
    }
}
