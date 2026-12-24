//! Apple's encrypted record layer for macOS Screen Sharing sessions.
//!
//! After a login that leaves both sides a key (Apple's RSA and SRP logins), the viewer asks
//! for encryption with two `SetEncryption` messages (0x12) in the clear. The Mac answers with
//! a rekey: a framebuffer update whose one rectangle has encoding `0x44f` and a 36-byte body,
//! a generation followed by the record key and the record IV, each wrapped in one AES block
//! under the login's key. From then on everything is a record:
//!
//! ```text
//! u16 length
//! AES-128-CBC(u16 body length || body || filler || SHA-1(sequence number || the plaintext before the checksum))
//! ```
//!
//! Each direction keeps one CBC chain, starting from the rekey's IV and never reset, and a
//! sequence number counting from zero. A record holds at most 65,520 bytes of ciphertext;
//! filler, which is not checked, pads the plaintext to whole blocks. A message may span
//! records, so the bodies are simply concatenated. The format is the one the reverse-engineering
//! notes of the Marionette project, zDesk's `apple-vnc-889.md` and the iShareScreen RFC
//! describe, and they agree with one another.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use arc_core::error::{Error, Result};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

use crate::rfb::{ENC_APPLE_REKEY, MSG_APPLE_MISC_STATUS, MSG_FRAMEBUFFER_UPDATE, Reader};

/// Most ciphertext one record holds: a `u16` length cannot say more and stay whole blocks.
const MAX_RECORD: usize = 65_520;
/// Least ciphertext one record holds: the length, the checksum and the padding to a block.
const MIN_RECORD: usize = 32;
const CHECKSUM: usize = 20;
/// Most body bytes one record carries.
const MAX_BODY: usize = MAX_RECORD - 2 - CHECKSUM;
const REKEY_BODY: usize = 36;

/// `SetEncryption` command 1 (draw a key and send it: a `u16`, a count of 1 and the one
/// method, 1) and command 2 (decrypt what arrives from now on), as Screen Sharing.app and
/// zDesk send them: in the clear, back to back.
const SET_ENCRYPTION: [u8; 20] = [
    0x12, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 1, //
    0x12, 0, 0, 2, 0, 1, 0, 0,
];

/// Whether a session with a Mac runs in Apple's encrypted record layer (`encryption`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encryption {
    /// Whenever the login leaves a key. A server that does not confirm it ends the session.
    Required,
    /// Never: the session stays in the clear, and its description says so.
    Off,
}

impl Encryption {
    pub(crate) fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "required" | "on" => Ok(Encryption::Required),
            "off" => Ok(Encryption::Off),
            other => Err(Error::InvalidArgument(format!(
                "unknown vnc encryption option {other:?} (required or off)"
            ))),
        }
    }
}

/// A record key, and the IV that both directions' CBC chains start from.
#[derive(Clone, Copy)]
pub struct RecordKeys {
    key: [u8; 16],
    iv: [u8; 16],
}

impl RecordKeys {
    pub fn new(key: [u8; 16], iv: [u8; 16]) -> Self {
        Self { key, iv }
    }

    pub fn into_parts(self) -> ([u8; 16], [u8; 16]) {
        (self.key, self.iv)
    }
}

/// Reads the rekey rectangle's body: a generation, then the key and the IV, each wrapped in
/// one AES block under the login's key.
pub fn unwrap_rekey(body: &[u8], wrap_key: &[u8; 16]) -> Result<RecordKeys> {
    let short = || {
        Error::Protocol(format!(
            "the server's rekey body is {} bytes, want {REKEY_BODY}",
            body.len()
        ))
    };
    if body.len() != REKEY_BODY {
        return Err(short());
    }
    let cipher = aes::Aes128::new(&Array::from(*wrap_key));
    let unwrap = |range: std::ops::Range<usize>| -> Result<[u8; 16]> {
        let wrapped = <&[u8; 16]>::try_from(&body[range]).map_err(|_| short())?;
        let mut block = Array::from(*wrapped);
        cipher.decrypt_block(&mut block);
        Ok(block.0)
    };
    Ok(RecordKeys {
        key: unwrap(4..20)?,
        iv: unwrap(20..36)?,
    })
}

/// AES-128 in a CBC chain that runs on from record to record.
struct Chain {
    cipher: aes::Aes128,
    previous: [u8; 16],
}

impl Chain {
    fn new(RecordKeys { key, iv }: RecordKeys) -> Self {
        Self {
            cipher: aes::Aes128::new(&Array::from(key)),
            previous: iv,
        }
    }

    fn decrypt(&mut self, data: &mut [u8]) {
        for block in data.as_chunks_mut::<16>().0 {
            let mut buffer = Array::from(*block);
            self.cipher.decrypt_block(&mut buffer);
            for (byte, previous) in buffer.iter_mut().zip(self.previous) {
                *byte ^= previous;
            }
            self.previous = *block;
            *block = buffer.0;
        }
    }

    fn encrypt(&mut self, data: &mut [u8]) {
        for block in data.as_chunks_mut::<16>().0 {
            for (byte, previous) in block.iter_mut().zip(self.previous) {
                *byte ^= previous;
            }
            let mut buffer = Array::from(*block);
            self.cipher.encrypt_block(&mut buffer);
            *block = buffer.0;
            self.previous = *block;
        }
    }
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Wraps what the client sends.
pub struct Sealer {
    chain: Chain,
    sequence: u32,
}

impl Sealer {
    pub fn new(keys: RecordKeys) -> Self {
        Self {
            chain: Chain::new(keys),
            sequence: 0,
        }
    }

    /// Appends the records that carry `body`: one per message up to 65,498 bytes, more for
    /// a longer one.
    pub fn seal(&mut self, body: &[u8], wire: &mut Vec<u8>) {
        for part in body.chunks(MAX_BODY) {
            let size = (2 + part.len() + CHECKSUM).div_ceil(16) * 16;
            let start = wire.len();
            wire.resize(start + 2 + size, 0);
            wire[start..start + 2].copy_from_slice(&(size as u16).to_be_bytes());
            let plain = &mut wire[start + 2..start + 2 + size];
            plain[..2].copy_from_slice(&(part.len() as u16).to_be_bytes());
            plain[2..2 + part.len()].copy_from_slice(part);
            let checksum = Sha1::new()
                .chain_update(self.sequence.to_be_bytes())
                .chain_update(&plain[..size - CHECKSUM])
                .finalize();
            plain[size - CHECKSUM..].copy_from_slice(&checksum);
            self.chain.encrypt(plain);
            self.sequence = self.sequence.wrapping_add(1);
        }
    }
}

/// Unwraps the server's records: checks each one and keeps the bodies until they are read.
pub struct Opener {
    chain: Chain,
    sequence: u32,
    /// The record being read: `have` of its two length bytes, then `filled` of its ciphertext.
    header: [u8; 2],
    have: usize,
    ciphertext: Vec<u8>,
    filled: usize,
    /// Bodies of the records unwrapped so far, handed out up to `delivered`.
    plain: Vec<u8>,
    delivered: usize,
}

impl Opener {
    pub fn new(keys: RecordKeys) -> Self {
        Self {
            chain: Chain::new(keys),
            sequence: 0,
            header: [0; 2],
            have: 0,
            ciphertext: Vec::with_capacity(MAX_RECORD),
            filled: 0,
            plain: Vec::new(),
            delivered: 0,
        }
    }

    /// Whether an unwrapped body is waiting to be read.
    pub fn pending(&self) -> bool {
        self.delivered < self.plain.len()
    }

    /// Whether the stream would end between two records rather than inside one.
    pub fn between_records(&self) -> bool {
        self.have == 0
    }

    /// Copies as much as fits of the waiting bodies into `out` and says how much.
    pub fn deliver(&mut self, out: &mut [u8]) -> usize {
        let end = out.len().min(self.plain.len() - self.delivered);
        out[..end].copy_from_slice(&self.plain[self.delivered..self.delivered + end]);
        self.delivered += end;
        if self.delivered == self.plain.len() {
            self.plain.clear();
            self.delivered = 0;
        }
        end
    }

    /// Unwraps the complete records at the start of `input` and keeps the start of a record
    /// that is still incomplete. Every fault is an error: the stream cannot be resynchronised.
    pub fn push(&mut self, input: &mut &[u8]) -> io::Result<()> {
        loop {
            if self.have < 2 {
                let n = (2 - self.have).min(input.len());
                self.header[self.have..self.have + n].copy_from_slice(&input[..n]);
                self.have += n;
                *input = &input[n..];
                if self.have < 2 {
                    return Ok(());
                }
            }
            if self.ciphertext.is_empty() {
                let size = usize::from(u16::from_be_bytes(self.header));
                if size < MIN_RECORD || size % 16 != 0 {
                    return Err(invalid(format!(
                        "record of {size} bytes, want at least {MIN_RECORD} and a multiple of 16"
                    )));
                }
                self.ciphertext.resize(size, 0);
            }
            let n = (self.ciphertext.len() - self.filled).min(input.len());
            self.ciphertext[self.filled..self.filled + n].copy_from_slice(&input[..n]);
            self.filled += n;
            *input = &input[n..];
            if self.filled < self.ciphertext.len() {
                return Ok(());
            }
            self.open()?;
        }
    }

    fn open(&mut self) -> io::Result<()> {
        self.chain.decrypt(&mut self.ciphertext);
        let (record, checksum) = self.ciphertext.split_at(self.ciphertext.len() - CHECKSUM);
        let expected = Sha1::new()
            .chain_update(self.sequence.to_be_bytes())
            .chain_update(record)
            .finalize();
        if checksum != expected.as_slice() {
            return Err(invalid(format!(
                "checksum mismatch in record {}",
                self.sequence
            )));
        }
        let body = usize::from(u16::from_be_bytes([record[0], record[1]]));
        if 2 + body > record.len() {
            return Err(invalid(format!(
                "record body of {body} bytes in a {} byte record",
                self.ciphertext.len()
            )));
        }
        self.plain.extend_from_slice(&record[2..2 + body]);
        self.sequence = self.sequence.wrapping_add(1);
        self.have = 0;
        self.filled = 0;
        self.ciphertext.clear();
        Ok(())
    }
}

/// The server's side of the session once encryption is on: reads records from the stream
/// and hands out their bodies.
pub struct RecordReader<R> {
    inner: R,
    opener: Opener,
    chunk: Vec<u8>,
}

impl<R> RecordReader<R> {
    pub fn new(inner: R, keys: RecordKeys) -> Self {
        Self {
            inner,
            opener: Opener::new(keys),
            chunk: vec![0u8; 16 * 1024],
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for RecordReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.opener.pending() {
                let delivered = this.opener.deliver(buf.initialize_unfilled());
                buf.advance(delivered);
                return Poll::Ready(Ok(()));
            }
            let mut chunk = ReadBuf::new(this.chunk.as_mut_slice());
            match Pin::new(&mut this.inner).poll_read(cx, &mut chunk) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let filled = chunk.filled();
                    if filled.is_empty() {
                        return if this.opener.between_records() {
                            Poll::Ready(Ok(()))
                        } else {
                            Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "the encrypted stream ended inside a record",
                            )))
                        };
                    }
                    let mut input = filled;
                    if let Err(error) = this.opener.push(&mut input) {
                        return Poll::Ready(Err(error));
                    }
                }
            }
        }
    }
}

/// Asks for the record layer and waits for the Mac's key. Both `SetEncryption` messages go
/// out in the clear, back to back in one write, as Screen Sharing.app sends them; the Mac
/// answers with the rekey and from then on encrypts what it sends and expects records back.
/// Anything else it sends first is refused: a session must not drift on in the clear.
pub(crate) async fn enable<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
    wrap_key: &[u8; 16],
) -> Result<RecordKeys>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    writer
        .write_all(&SET_ENCRYPTION)
        .await
        .map_err(Error::from_io)?;
    writer.flush().await.map_err(Error::from_io)?;
    let in_clear = |what: String| {
        Error::Protocol(format!(
            "the server sent {what} in the clear instead of starting session encryption"
        ))
    };
    loop {
        match reader.u8().await? {
            MSG_APPLE_MISC_STATUS => reader.skip(7).await?,
            MSG_FRAMEBUFFER_UPDATE => {
                let _padding = reader.u8().await?;
                let rectangles = reader.u16().await?;
                if rectangles != 1 {
                    return Err(in_clear(format!(
                        "a framebuffer update of {rectangles} rectangles"
                    )));
                }
                let mut geometry = [0u16; 4];
                for side in &mut geometry {
                    *side = reader.u16().await?;
                }
                let encoding = reader.i32().await?;
                if encoding != ENC_APPLE_REKEY || geometry != [0; 4] {
                    return Err(in_clear(format!(
                        "a framebuffer update with encoding {encoding}"
                    )));
                }
                let mut body = [0u8; REKEY_BODY];
                reader.exact(&mut body).await?;
                return unwrap_rekey(&body, wrap_key);
            }
            other => return Err(in_clear(format!("message type {other}"))),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use aes::cipher::BlockCipherEncrypt;
    use tokio::io::AsyncReadExt;

    use super::*;

    const WRAP: [u8; 16] = [0x11; 16];

    fn keys() -> RecordKeys {
        RecordKeys::new([0x22; 16], [0x33; 16])
    }

    /// A rekey rectangle's body as a Mac builds it, by hand: each of the key and the IV
    /// encrypted as one AES block under the login's key.
    fn rekey(keys: RecordKeys, generation: u32) -> Vec<u8> {
        let (key, iv) = keys.into_parts();
        let cipher = aes::Aes128::new(&Array::from(WRAP));
        let wrap = |bytes: [u8; 16]| {
            let mut block = Array::from(bytes);
            cipher.encrypt_block(&mut block);
            block.0
        };
        let mut body = generation.to_be_bytes().to_vec();
        body.extend(wrap(key));
        body.extend(wrap(iv));
        body
    }

    /// Reads the whole of `stream` as the session would.
    async fn opened(keys: RecordKeys, stream: &[u8]) -> io::Result<Vec<u8>> {
        let mut reader = RecordReader::new(stream, keys);
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await?;
        Ok(out)
    }

    /// Feeds `stream` to an opener in slices of `slice` bytes.
    fn pushed(keys: RecordKeys, stream: &[u8], slice: usize) -> io::Result<Vec<u8>> {
        let mut opener = Opener::new(keys);
        let mut rest = stream;
        while !rest.is_empty() {
            let n = rest.len().min(slice);
            let mut piece = &rest[..n];
            opener.push(&mut piece)?;
            assert!(piece.is_empty(), "a complete piece is always consumed");
            rest = &rest[n..];
        }
        assert!(opener.between_records());
        let mut out = vec![0u8; opener.plain.len()];
        assert_eq!(opener.deliver(&mut out), out.len());
        Ok(out)
    }

    #[test]
    fn records_round_trip_whatever_way_the_bytes_arrive() {
        let mut sealer = Sealer::new(keys());
        let mut wire = Vec::new();
        // Every size around the block edges, then more than one record's worth.
        for len in [0usize, 1, 10, 11, 12, 26, 27, 28, 1000] {
            let body: Vec<u8> = (0..len).map(|i| (i * 7 % 251) as u8).collect();
            sealer.seal(&body, &mut wire);
        }
        sealer.seal(&vec![9u8; MAX_BODY + 50_000], &mut wire);
        let expected: Vec<u8> = [0usize, 1, 10, 11, 12, 26, 27, 28, 1000]
            .into_iter()
            .flat_map(|len| (0..len).map(move |i| (i * 7 % 251) as u8))
            .chain([9u8; MAX_BODY + 50_000])
            .collect();
        let plaintext = pushed(keys(), &wire, 1).unwrap();
        assert_eq!(plaintext, expected);
        assert_eq!(pushed(keys(), &wire, 3).unwrap(), expected);
        assert_eq!(pushed(keys(), &wire, 1 << 16).unwrap(), expected);
        // The length counts the ciphertext, which is whole blocks.
        let mut rest = wire.as_slice();
        let records = std::iter::from_fn(|| {
            let (head, tail) = rest.split_first_chunk::<2>()?;
            let size = usize::from(u16::from_be_bytes(*head));
            let (record, tail) = tail.split_at_checked(size)?;
            rest = tail;
            Some((size, record.len()))
        })
        .count();
        // Eight messages of a byte or more, each in its own record, and the long one in two.
        assert_eq!(records, 10);
    }

    /// Records built outside this code, with OpenSSL's AES-128-CBC over the layout in the
    /// module notes: key 10 11 .. 1f and IV 20 .. 2f for "hello", then "second record".
    const OPENSSL_HELLO: &str =
        "00207c94ae22a17233f4239ce32a132dd6877ee95f8c55465b207c33e50c3b7c8432";
    const OPENSSL_SECOND: &str = "00304f3e1b8fb454bbfa6abd28bb0c81c56c5077a5aebec92965ac4e1162be3e1f9bd65e421dc8279f9b99b30e2cb7ef0ab2";
    /// The shape Marionette's tests fix: a 4-byte body, 6 bytes of filler, 32 bytes of record,
    /// under their key and IV.
    const MARIONETTE_FOUR: &str =
        "002085922cb12e2d1bf3205e798be646c3b1428f473677157f0f76b51df1a9c438fe";

    #[test]
    fn records_match_ones_built_by_other_implementations() {
        let hex = |text: &str| {
            (0..text.len() / 2)
                .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let keys = RecordKeys::new(
            std::array::from_fn(|i| 0x10 + i as u8),
            std::array::from_fn(|i| 0x20 + i as u8),
        );
        let mut sealer = Sealer::new(keys);
        let mut wire = Vec::new();
        sealer.seal(b"hello", &mut wire);
        assert_eq!(wire, hex(OPENSSL_HELLO));
        sealer.seal(b"second record", &mut wire);
        assert_eq!(wire[OPENSSL_HELLO.len() / 2..], hex(OPENSSL_SECOND));
        assert_eq!(pushed(keys, &wire, 7).unwrap(), b"hellosecond record");

        let keys = RecordKeys::new(
            hex("00112233445566778899aabbccddeeff").try_into().unwrap(),
            hex("0f0e0d0c0b0a09080706050403020100").try_into().unwrap(),
        );
        let mut wire = Vec::new();
        Sealer::new(keys).seal(&[0x0a, 0, 0, 1], &mut wire);
        assert_eq!(wire, hex(MARIONETTE_FOUR));
        assert_eq!(pushed(keys, &wire, 1).unwrap(), [0x0a, 0, 0, 1]);
    }

    #[tokio::test]
    async fn the_reader_hands_out_bodies_and_reports_how_the_stream_ends() {
        let mut sealer = Sealer::new(keys());
        let mut wire = Vec::new();
        sealer.seal(b"hello", &mut wire);
        sealer.seal(b"world", &mut wire);
        assert_eq!(opened(keys(), &wire).await.unwrap(), b"helloworld");
        // The stream ending between records is an ordinary end; inside one it is an error.
        let error = opened(keys(), &wire[..wire.len() - 5]).await.unwrap_err();
        assert!(
            error.to_string().contains("ended inside a record"),
            "{error}"
        );
        assert!(opened(keys(), &[]).await.unwrap().is_empty());
    }

    #[test]
    fn tampered_and_misframed_records_are_refused() {
        let mut sealer = Sealer::new(keys());
        let mut wire = Vec::new();
        sealer.seal(b"a record of some length", &mut wire);
        let refuse = |stream: &[u8], expected: &str| {
            let error = match pushed(keys(), stream, 1 << 16) {
                Err(error) => error.to_string(),
                Ok(out) => panic!("accepted {stream:?} as {out:?}, want {expected}"),
            };
            assert!(error.contains(expected), "{error}");
        };
        // A flipped bit anywhere in the ciphertext fails the checksum.
        for at in 2..wire.len() {
            let mut tampered = wire.clone();
            tampered[at] ^= 1;
            refuse(&tampered, "checksum mismatch in record 0");
        }
        // Lengths that are not whole blocks or too short.
        for bad in [0u16, 16, 30, 33, 47] {
            let mut misframed = wire.clone();
            misframed[..2].copy_from_slice(&bad.to_be_bytes());
            refuse(&misframed, &format!("record of {bad} bytes"));
        }
        // A body length that runs into the checksum, behind a checksum of its own that matches.
        let size = (2 + 10 + CHECKSUM).div_ceil(16) * 16;
        let mut lying = 32u16.to_be_bytes().to_vec();
        let start = lying.len();
        lying.resize(start + size, 0);
        lying[start..start + 2].copy_from_slice(&u16::MAX.to_be_bytes());
        lying[start + 2..start + 12].copy_from_slice(b"short body");
        let checksum = Sha1::new()
            .chain_update(0u32.to_be_bytes())
            .chain_update(&lying[start..start + size - CHECKSUM])
            .finalize();
        lying[start + size - CHECKSUM..].copy_from_slice(&checksum);
        Chain::new(keys()).encrypt(&mut lying[start..]);
        refuse(
            &lying,
            &format!("record body of {} bytes in a {size} byte record", u16::MAX),
        );
        // Records out of order: the second one's checksum names its sequence number.
        let mut other = Vec::new();
        sealer.seal(b"second", &mut other);
        let mut swapped = other.clone();
        swapped.extend(&wire);
        refuse(&swapped, "checksum mismatch in record 0");
    }

    #[test]
    fn a_rekey_is_read_under_the_login_key_and_nothing_shorter() {
        let wanted = keys();
        let body = rekey(wanted, 1);
        let (generation, wrapped) = body.split_at_checked(4).unwrap();
        assert_eq!(generation, 1u32.to_be_bytes());
        assert_ne!(&wrapped[..16], &wanted.into_parts().0[..]);
        assert_eq!(unwrap_rekey(&body, &WRAP).unwrap().key, wanted.key);
        assert_eq!(unwrap_rekey(&body, &WRAP).unwrap().iv, wanted.iv);
        let error = unwrap_rekey(&body[..35], &WRAP)
            .err()
            .expect("a short body is refused");
        assert!(
            error
                .to_string()
                .contains("rekey body is 35 bytes, want 36"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn enabling_sends_both_switches_and_takes_only_the_rekey_in_the_clear() {
        let mut written = Vec::new();
        // A status notice may come first; its command is not looked at.
        let mut stream = vec![MSG_APPLE_MISC_STATUS, 0, 0, 4, 0, 1, 0, 12];
        stream.extend([MSG_FRAMEBUFFER_UPDATE, 0, 0, 1]);
        stream.extend([0, 0, 0, 0, 0, 0, 0, 0]);
        stream.extend(ENC_APPLE_REKEY.to_be_bytes());
        stream.extend(rekey(keys(), 1));
        let got = enable(&mut Reader::new(&stream[..]), &mut written, &WRAP)
            .await
            .unwrap();
        assert_eq!(got.key, keys().key);
        assert_eq!(written, SET_ENCRYPTION);

        // Anything else in the clear is refused.
        async fn refused(stream: &[u8], expected: &str) {
            let error = enable(&mut Reader::new(stream), &mut Vec::new(), &WRAP)
                .await
                .err()
                .expect("refused");
            assert!(error.to_string().contains(expected), "{error}");
        }
        refused(&[crate::rfb::MSG_BELL], "message type 2 in the clear").await;
        refused(
            &[
                MSG_FRAMEBUFFER_UPDATE,
                0,
                0,
                2,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            "a framebuffer update of 2 rectangles",
        )
        .await;
        let mut picture = vec![MSG_FRAMEBUFFER_UPDATE, 0, 0, 1, 0, 0, 0, 0, 0, 8, 0, 4];
        picture.extend(0i32.to_be_bytes());
        refused(&picture, "a framebuffer update with encoding 0").await;
        // The stream ending before the rekey is an ordinary end of stream.
        let error = enable(&mut Reader::new(&[][..]), &mut Vec::new(), &WRAP)
            .await
            .err()
            .expect("an empty stream is an error");
        assert!(matches!(error, Error::ConnectionClosed(_)), "{error}");
    }
}
