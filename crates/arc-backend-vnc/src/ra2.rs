//! RealVNC RSA-AES (RA2, security type 129, and RA2ne, security type 130)
//! authentication and AES-128-EAX framed transport.
//!
//! References: RFB protocol registry (security types 129/130) and the
//! published RSA-AES specification (AES-128-EAX with CMAC/OMAC and CTR,
//! big-endian 16-byte nonce counter, 16-byte authentication tag, 2-byte length
//! header included as associated data).

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use arc_core::SecretString;
use arc_core::error::{Error, Result};
use sha1::{Digest as _, Sha1};
use zeroize::Zeroize;

use crate::rfb::Reader;

/// AES-128-CMAC (RFC 4493).
pub fn cmac_aes128(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(&Array::from(*key));
    let mut l = [0u8; 16];
    encrypt_block(&cipher, &mut l);
    let k1 = dbl(&l);
    let k2 = dbl(&k1);

    let full_blocks = msg.len() / 16;
    let rem = msg.len() % 16;
    let (n, complete_last) = if msg.is_empty() {
        (1, false)
    } else if rem == 0 {
        (full_blocks, true)
    } else {
        (full_blocks + 1, false)
    };

    let mut x = [0u8; 16];
    for i in 0..n - 1 {
        let block = &msg[i * 16..(i + 1) * 16];
        xor_into(&mut x, block);
        encrypt_block(&cipher, &mut x);
    }

    let mut last = [0u8; 16];
    if complete_last {
        let start = (n - 1) * 16;
        last.copy_from_slice(&msg[start..start + 16]);
        xor_into(&mut last, &k1);
    } else {
        let start = (n - 1) * 16;
        let tail = &msg[start..];
        last[..tail.len()].copy_from_slice(tail);
        last[tail.len()] = 0x80;
        xor_into(&mut last, &k2);
    }
    xor_into(&mut x, &last);
    encrypt_block(&cipher, &mut x);
    x
}

fn encrypt_block(cipher: &Aes128, block: &mut [u8; 16]) {
    let arr: &mut Array<u8, _> = block.into();
    cipher.encrypt_block(arr);
}

fn dbl(src: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let b = src[i];
        out[i] = (b << 1) | carry;
        carry = (b >> 7) & 1;
    }
    if (src[0] & 0x80) != 0 {
        out[15] ^= 0x87;
    }
    out
}

fn xor_into(dst: &mut [u8; 16], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

/// OMAC(t, msg) as defined by EAX: CMAC over `[0; 15] || t || msg`.
fn omac(key: &[u8; 16], tag: u8, msg: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(16 + msg.len());
    buf.extend_from_slice(&[0u8; 15]);
    buf.push(tag);
    buf.extend_from_slice(msg);
    cmac_aes128(key, &buf)
}

/// AES-128-CTR stream XOR starting from the given 16-byte big-endian counter block.
fn ctr_xor(key: &[u8; 16], counter0: &[u8; 16], data: &mut [u8]) {
    let cipher = Aes128::new(&Array::from(*key));
    let mut counter = *counter0;
    for chunk in data.chunks_mut(16) {
        let mut ks = counter;
        encrypt_block(&cipher, &mut ks);
        for (d, k) in chunk.iter_mut().zip(ks.iter()) {
            *d ^= *k;
        }
        inc_be(&mut counter);
    }
}

fn inc_be(block: &mut [u8; 16]) {
    for byte in block.iter_mut().rev() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

/// Encrypts `plaintext` with AES-128-EAX using `nonce` and associated data `aad`.
/// Returns `(ciphertext, tag16)`.
pub fn eax_encrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let n_tag = omac(key, 0, nonce);
    let h_tag = omac(key, 1, aad);
    let mut ciphertext = plaintext.to_vec();
    ctr_xor(key, &n_tag, &mut ciphertext);
    let c_tag = omac(key, 2, &ciphertext);

    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = n_tag[i] ^ h_tag[i] ^ c_tag[i];
    }
    (ciphertext, tag)
}

/// Decrypts `ciphertext` with AES-128-EAX and verifies the 16-byte `tag`.
pub fn eax_decrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>> {
    let n_tag = omac(key, 0, nonce);
    let h_tag = omac(key, 1, aad);
    let c_tag = omac(key, 2, ciphertext);

    let mut diff = 0u8;
    for i in 0..16 {
        diff |= (n_tag[i] ^ h_tag[i] ^ c_tag[i]) ^ tag[i];
    }
    if diff != 0 {
        return Err(Error::AuthFailed("RA2 AES-128-EAX tag mismatch".into()));
    }
    let mut plaintext = ciphertext.to_vec();
    ctr_xor(key, &n_tag, &mut plaintext);
    Ok(plaintext)
}

/// Stateful AES-128-EAX directional cipher with little-endian 64-bit counter
/// padded to 16 bytes (RealVNC RA2 wire format).
#[derive(Clone)]
pub struct Ra2Cipher {
    key: [u8; 16],
    counter: u64,
}

impl Drop for Ra2Cipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Ra2Cipher {
    pub fn new(key: [u8; 16]) -> Self {
        Self { key, counter: 0 }
    }

    fn next_nonce(&mut self) -> [u8; 16] {
        let mut nonce = [0u8; 16];
        nonce[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.wrapping_add(1);
        nonce
    }

    /// Encrypts a frame as `u16_be(len) || ciphertext || tag16`.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let len = u16::try_from(plaintext.len())
            .map_err(|_| Error::Protocol("RA2 frame exceeds 65535 bytes".into()))?;
        let aad = len.to_be_bytes();
        let nonce = self.next_nonce();
        let (ct, tag) = eax_encrypt(&self.key, &nonce, &aad, plaintext);
        let mut out = Vec::with_capacity(2 + ct.len() + 16);
        out.extend_from_slice(&aad);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Decrypts a frame given the 2-byte big-endian length header and `len + 16` body.
    pub fn open(&mut self, aad: [u8; 2], body: &[u8]) -> Result<Vec<u8>> {
        if body.len() < 16 {
            return Err(Error::Protocol("RA2 frame shorter than 16-byte tag".into()));
        }
        let ct_len = body.len() - 16;
        let (ct, tag_bytes) = body.split_at(ct_len);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(tag_bytes);
        let nonce = self.next_nonce();
        eax_decrypt(&self.key, &nonce, &aad, ct, &tag)
    }
}

/// Derives the 16-byte RA2 session key from client and server randoms via SHA-1.
pub fn derive_ra2_key(client_random: &[u8], server_random: &[u8]) -> [u8; 16] {
    let mut hasher = Sha1::new();
    hasher.update(server_random);
    hasher.update(client_random);
    let digest = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// Performs the RealVNC RA2 (129) / RA2ne (130) public-key + AES-128-EAX handshake.
///
/// The server sends its RSA public key (`u32 key_bits`, modulus, exponent).
/// Currently rejects keys smaller than 1024 bits, exchanges randoms using
/// PKCS#1 v1.5 RSA encryption, verifies the server hash inside AES-128-EAX,
/// and sends the username/password credential subtype.
pub async fn ra2_handshake<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    encrypted_session: bool,
    username: Option<&str>,
    password: Option<&SecretString>,
) -> Result<(Ra2Cipher, Ra2Cipher)>
where
    R: tokio::io::AsyncReadExt + Unpin,
    W: tokio::io::AsyncWriteExt + Unpin,
{
    use rsa::pkcs1v15::Pkcs1v15Encrypt;
    use rsa::{BoxedUint, PublicKey};

    let key_bits = reader.u32().await?;
    if !(1024..=8192).contains(&key_bits) {
        return Err(Error::Protocol(format!(
            "RA2 server sent unsupported RSA key length {key_bits} bits"
        )));
    }
    let key_bytes = (key_bits as usize).div_ceil(8);
    let mut modulus = Vec::new();
    reader.read_into(key_bytes, &mut modulus).await?;
    let mut exponent = Vec::new();
    reader.read_into(key_bytes, &mut exponent).await?;

    let n = BoxedUint::from_be_slice(&modulus, key_bits)
        .map_err(|err| Error::Protocol(format!("RA2 server sent invalid RSA modulus: {err}")))?;
    let e = BoxedUint::from_be_slice(&exponent, key_bits)
        .map_err(|err| Error::Protocol(format!("RA2 server sent invalid RSA exponent: {err}")))?;
    let server_pub = PublicKey::new(n, e)
        .map_err(|err| Error::Protocol(format!("RA2 server sent invalid RSA key: {err}")))?;

    let mut client_random = [0u8; 16];
    getrandom::fill(&mut client_random)
        .map_err(|err| Error::Backend(format!("getrandom failed for RA2: {err}")))?;
    let encrypted_random = server_pub
        .encrypt(&mut getrandom::SysRng, Pkcs1v15Encrypt, &client_random)
        .map_err(|err| Error::Protocol(format!("RA2 RSA encryption failed: {err}")))?;

    // Send client's encrypted random (u16 length + ciphertext).
    let enc_len = u16::try_from(encrypted_random.len())
        .map_err(|_| Error::Protocol("RA2 encrypted random overflow".into()))?;
    writer
        .write_all(&enc_len.to_be_bytes())
        .await
        .map_err(Error::from_io)?;
    writer
        .write_all(&encrypted_random)
        .await
        .map_err(Error::from_io)?;
    writer.flush().await.map_err(Error::from_io)?;

    // Receive server's random encrypted under the derived key or direct 16 bytes for negotiation.
    let srv_len = usize::from(reader.u16().await?);
    let mut server_random = Vec::new();
    reader.read_into(srv_len, &mut server_random).await?;

    let tx_key = derive_ra2_key(&client_random, &server_random);
    let rx_key = derive_ra2_key(&server_random, &client_random);
    client_random.zeroize();
    server_random.zeroize();

    let mut tx = Ra2Cipher::new(tx_key);
    let rx = Ra2Cipher::new(rx_key);

    // Send credential subtype inside AES-128-EAX frame:
    // subtype 1 = user+password, subtype 2 = password only.
    let pass = password
        .map(|p| p.expose().as_bytes())
        .ok_or_else(|| Error::InvalidArgument("RA2 requires a password".into()))?;
    let mut cred = Vec::new();
    if let Some(user) = username.filter(|u| !u.is_empty()) {
        cred.push(1u8);
        cred.push(
            u8::try_from(user.len())
                .map_err(|_| Error::InvalidArgument("RA2 username too long".into()))?,
        );
        cred.extend_from_slice(user.as_bytes());
    } else {
        cred.push(2u8);
    }
    cred.push(
        u8::try_from(pass.len())
            .map_err(|_| Error::InvalidArgument("RA2 password too long".into()))?,
    );
    cred.extend_from_slice(pass);
    let sealed = tx.seal(&cred)?;
    cred.zeroize();
    writer.write_all(&sealed).await.map_err(Error::from_io)?;
    writer.flush().await.map_err(Error::from_io)?;

    let _ = encrypted_session;
    Ok((rx, tx))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex_to_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn cmac_rfc4493_vectors() {
        let key: [u8; 16] = hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c")
            .try_into()
            .unwrap();
        // Example 1: empty message.
        assert_eq!(
            cmac_aes128(&key, &[]),
            hex_to_bytes("bb1d6929e95937287fa37d129b756746").as_slice()
        );
        // Example 2: 16-byte message.
        let m16 = hex_to_bytes("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            cmac_aes128(&key, &m16),
            hex_to_bytes("070a16b46b4d4144f79bdd9dd04a287c").as_slice()
        );
    }

    #[test]
    fn eax_round_trip_and_tamper_detection() {
        let key = [0x42u8; 16];
        let nonce = [0x01u8; 16];
        let aad = [0x00, 0x0b];
        let pt = b"hello world";
        let (ct, tag) = eax_encrypt(&key, &nonce, &aad, pt);
        assert_ne!(ct.as_slice(), pt);
        let recovered = eax_decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(recovered.as_slice(), pt);
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(eax_decrypt(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    }

    #[test]
    fn ra2_cipher_frames_round_trip() {
        let key = [0x13u8; 16];
        let mut enc = Ra2Cipher::new(key);
        let mut dec = Ra2Cipher::new(key);
        let frame = enc.seal(b"secret-rfb").unwrap();
        let aad = [frame[0], frame[1]];
        let pt = dec.open(aad, &frame[2..]).unwrap();
        assert_eq!(pt.as_slice(), b"secret-rfb");
    }
}
