//! End-to-end protocol tests against an in-process RFB server.
//!
//! The mock speaks RFB 3.8 on a loopback socket, logs every client message and
//! lets a test queue rectangles in any encoding. Like a real server it only
//! answers an incremental request once something changed. Its side of Apple's
//! logins for macOS Screen Sharing (security types 30, 33 and 36) follows the
//! descriptions of `screensharingd` that the Marionette project and the
//! open-screen-sharing client checked against real Macs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use arc_core::Protocol;
use arc_core::SecretString;
use arc_core::backend::{ClipboardOp, Endpoint, SessionBackend};
use arc_core::error::Error;
use arc_core::frame::Frame;
use arc_core::input::{ButtonState, InputEvent, Key, PointerButton};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use md5::{Digest, Md5};
use num_bigint::BigUint;
use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPublicKey};
use rsa::pkcs8::EncodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, PrivateKey};
use sha1::Sha1;
use sha2::Sha512;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::auth::vnc_auth_response;
use crate::client::VncBackend;
use crate::record;
use crate::rfb::{
    CLIP_ACTION_CAPS, CLIP_ACTION_NOTIFY, CLIP_ACTION_PROVIDE, CLIP_ACTION_REQUEST,
    CLIP_FORMAT_TEXT, ENC_APPLE_REKEY, ENC_COPYRECT, ENC_DESKTOP_SIZE, ENC_EXT_CLIPBOARD,
    ENC_EXT_DESKTOP_SIZE, ENC_HEXTILE, ENC_LAST_RECT, ENC_RAW, ENC_TIGHT, ENC_ZLIB, ENC_ZRLE,
    MASK_LEFT, MASK_RIGHT, MASK_WHEEL_UP,
};

const W: u16 = 8;
const H: u16 = 4;

#[derive(Debug, Clone, PartialEq)]
enum Logged {
    Pointer {
        mask: u8,
        x: u16,
        y: u16,
    },
    Key {
        down: bool,
        keysym: u32,
    },
    CutText(Vec<u8>),
    CutTextExtended(Vec<u8>),
    UpdateRequest {
        incremental: bool,
    },
    Encodings(Vec<i32>),
    /// The screen content used for full frames was replaced.
    Screen,
    /// A VeNCrypt exchange: the client's version and the sub-type it selected, 0 when it
    /// hung up because it could use none.
    Vencrypt {
        version: [u8; 2],
        subtype: u32,
    },
    /// The client started the TLS handshake right after choosing anonymous TLS: whether
    /// the first bytes were a TLS handshake record.
    AnonTls(bool),
    /// One of Apple's account logins, which the mock served.
    AppleLogin(AppleLogin),
    /// The client's `SetEncryption` message, by command: 1 asks for keys, 2 for decryption.
    SetEncryption(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppleLogin {
    /// Security type 33 with SRP inside the RSA envelope.
    RsaSrp,
    /// Security type 33 with the credential block under a key wrapped in the envelope.
    RsaPassword,
    /// Security type 36, SRP in the clear.
    Srp,
}

#[derive(Debug, Clone)]
struct TestRect {
    x: u16,
    y: u16,
    w: u16,
    h: u16,
    enc: i32,
    data: Vec<u8>,
}

#[derive(Debug)]
enum Script {
    /// Deliver these rectangles with the next update request.
    Rects(Vec<TestRect>),
    /// Send raw bytes right away, in records once the record layer is on.
    Bytes(Vec<u8>),
    /// Write to the socket as it is, records or not.
    Wire(Vec<u8>),
    /// Announce a DesktopSize pseudo-rectangle and switch the full-frame size.
    Resize(u16, u16),
    /// Same through ExtendedDesktopSize with one screen.
    ResizeExtended(u16, u16),
    /// Replace the screen content used for full frames.
    Screen(Vec<u8>),
    Close,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Rekey {
    /// Send the rekey and switch to records, as a Mac does.
    #[default]
    Confirm,
    /// Send nothing back: the session must not then go on in the clear.
    Never,
    /// Send a rekey wrapped for another key, as something between the two would.
    Miswrapped,
}

#[derive(Debug, Default)]
struct ServerConfig {
    security: Vec<u8>,
    password: Option<Vec<u8>>,
    reject_reason: Option<String>,
    /// `(username, password)` of the macOS account the Apple logins (30, 33 and 36) accept.
    ard: Option<(String, String)>,
    /// Serve the mock's RSA key as a SubjectPublicKeyInfo rather than PKCS#1.
    spki_key: bool,
    /// Answer a correct SRP proof with a wrong one, as something posing as the Mac would.
    forges_proof: bool,
    /// What the mock does when the client asks for the record layer.
    rekey: Rekey,
    /// Send a status notice in the clear between the client's switches and the rekey, as a
    /// Mac may.
    status_before_rekey: bool,
    extended_clipboard: bool,
    /// VeNCrypt sub-types offered when the client selects security type 19.
    vencrypt: Vec<u32>,
}

struct MockServer {
    addr: SocketAddr,
    script: mpsc::UnboundedSender<Script>,
    log: Arc<Mutex<Vec<Logged>>>,
}

impl MockServer {
    fn log(&self) -> Vec<Logged> {
        self.log.lock().unwrap().clone()
    }

    fn send(&self, script: Script) {
        self.script.send(script).expect("mock server alive");
    }

    /// Sends `bytes` and waits until the client has produced `count` more log entries.
    async fn send_and_wait_for(&self, bytes: Vec<u8>, count: usize) -> Vec<Logged> {
        let before = self.log().len();
        self.send(Script::Bytes(bytes));
        wait_until(|| self.log().len() >= before + count).await;
        self.log()[before..].to_vec()
    }
}

async fn wait_until(condition: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("condition met in time");
}

fn rect(x: u16, y: u16, w: u16, h: u16, enc: i32, data: Vec<u8>) -> TestRect {
    TestRect {
        x,
        y,
        w,
        h,
        enc,
        data,
    }
}

fn update(rects: &[TestRect]) -> Vec<u8> {
    let mut out = vec![0, 0];
    out.extend_from_slice(&(rects.len() as u16).to_be_bytes());
    for r in rects {
        out.extend_from_slice(
            &[
                r.x.to_be_bytes(),
                r.y.to_be_bytes(),
                r.w.to_be_bytes(),
                r.h.to_be_bytes(),
            ]
            .concat(),
        );
        out.extend_from_slice(&r.enc.to_be_bytes());
        out.extend_from_slice(&r.data);
    }
    out
}

/// An RGBX `w x h` buffer where pixel (x, y) is `[x * 16, y * 16, 128]`.
fn pattern(w: u16, h: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(usize::from(w) * usize::from(h) * 4);
    for y in 0..h {
        for x in 0..w {
            out.extend_from_slice(&[(x * 16) as u8, (y * 16) as u8, 128, 0]);
        }
    }
    out
}

fn cut_text(text: &[u8]) -> Vec<u8> {
    let mut out = vec![3, 0, 0, 0];
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(text);
    out
}

fn cut_text_extended(body: &[u8]) -> Vec<u8> {
    let mut out = vec![3, 0, 0, 0];
    out.extend_from_slice(&(body.len() as i32).wrapping_neg().to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn zlib(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// ZRLE data: one raw (`sub = 0`) 64x64 tile per tile of the rectangle.
fn zrle_raw(rect_w: u16, rect_h: u16, pixel: impl Fn(u16, u16) -> [u8; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    for ty in 0..rect_h.div_ceil(64) {
        for tx in 0..rect_w.div_ceil(64) {
            let tw = (rect_w - tx * 64).min(64);
            let th = (rect_h - ty * 64).min(64);
            out.push(0);
            for y in 0..th {
                for x in 0..tw {
                    out.extend_from_slice(&pixel(tx * 64 + x, ty * 64 + y));
                }
            }
        }
    }
    out
}

/// Hextile data made of raw 16x16 tiles.
fn hextile_raw(rect_w: u16, rect_h: u16, pixel: impl Fn(u16, u16) -> [u8; 3]) -> Vec<u8> {
    let mut out = Vec::new();
    for ty in 0..rect_h.div_ceil(16) {
        for tx in 0..rect_w.div_ceil(16) {
            let tw = (rect_w - tx * 16).min(16);
            let th = (rect_h - ty * 16).min(16);
            out.push(1);
            for y in 0..th {
                for x in 0..tw {
                    let p = pixel(tx * 16 + x, ty * 16 + y);
                    out.extend_from_slice(&[p[0], p[1], p[2], 0]);
                }
            }
        }
    }
    out
}

fn length_prefixed(data: &[u8]) -> Vec<u8> {
    let mut out = (data.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(data);
    out
}

const TIGHT_COPY: u8 = 0;
const TIGHT_PALETTE: u8 = 1;
const TIGHT_GRADIENT: u8 = 2;

/// A small Tight encoder for the tests, written from the registry's description of the
/// encoding and independent of the decoder. It keeps four deflate streams as a server does;
/// a pixel is `R, G, B`.
struct TightEncoder {
    streams: [Option<ZlibEncoder<Vec<u8>>>; 4],
}

impl TightEncoder {
    fn new() -> Self {
        Self {
            streams: [None, None, None, None],
        }
    }

    /// A rectangle of one colour.
    fn fill(&self, colour: [u8; 3]) -> Vec<u8> {
        let mut out = vec![0x80];
        out.extend(colour);
        out
    }

    /// A rectangle of rows `width` pixels wide, sent through `filter` on zlib stream `stream`.
    /// `reset` sets that stream's reset bit for the decoder and starts the encoder's over.
    fn rectangle(
        &mut self,
        pixels: &[u8],
        width: usize,
        filter: u8,
        stream: usize,
        reset: bool,
    ) -> Vec<u8> {
        let mut out = vec![(stream as u8) << 4 | if filter != TIGHT_COPY { 0x40 } else { 0 }];
        if reset {
            out[0] |= 1 << stream;
        }
        if filter != TIGHT_COPY {
            out.push(filter);
        }
        let data = match filter {
            TIGHT_PALETTE => {
                let (palette, indices) = tight_palette(pixels, width);
                out.push(palette.len() as u8 - 1);
                for colour in &palette {
                    out.extend(colour);
                }
                indices
            }
            TIGHT_GRADIENT => tight_gradient(pixels, width),
            _ => pixels.to_vec(),
        };
        if reset {
            self.streams[stream] = None;
        }
        // Under twelve bytes the filtered data is sent as it is.
        if data.len() < 12 {
            out.extend(data);
            return out;
        }
        let encoder = self.streams[stream]
            .get_or_insert_with(|| ZlibEncoder::new(Vec::new(), Compression::default()));
        encoder.write_all(&data).unwrap();
        encoder.flush().unwrap();
        let chunk = std::mem::take(encoder.get_mut());
        out.extend(tight_length(chunk.len()));
        out.extend(chunk);
        out
    }
}

/// The length before compressed data: seven bits per byte, a set top bit meaning one more.
fn tight_length(mut len: usize) -> Vec<u8> {
    let mut out = vec![(len & 0x7f) as u8];
    len >>= 7;
    if len > 0 {
        out[0] |= 0x80;
        out.push((len & 0x7f) as u8);
        len >>= 7;
        if len > 0 {
            out[1] |= 0x80;
            out.push(len as u8);
        }
    }
    out
}

fn tight_colour(pixels: &[u8], n: usize) -> [u8; 3] {
    let pixel = &pixels[n * 3..n * 3 + 3];
    [pixel[0], pixel[1], pixel[2]]
}

/// The palette of a rectangle, in order of first appearance, and the indices into it: one
/// bit per pixel for two colours, else one byte.
fn tight_palette(pixels: &[u8], width: usize) -> (Vec<[u8; 3]>, Vec<u8>) {
    let count = pixels.len() / 3;
    let mut colours: Vec<[u8; 3]> = Vec::new();
    for n in 0..count {
        let colour = tight_colour(pixels, n);
        if !colours.contains(&colour) {
            colours.push(colour);
        }
    }
    let indices = if colours.len() == 2 {
        // The leftmost pixel is the top bit, and each row starts on a byte.
        let row_bytes = width.div_ceil(8);
        let mut bits = vec![0u8; row_bytes * (count / width)];
        for n in 0..count {
            if colours[1] == tight_colour(pixels, n) {
                let (row, column) = (n / width, n % width);
                bits[row * row_bytes + column / 8] |= 1 << (7 - column % 8);
            }
        }
        bits
    } else {
        (0..count)
            .map(|n| {
                colours
                    .iter()
                    .position(|colour| *colour == tight_colour(pixels, n))
                    .unwrap() as u8
            })
            .collect()
    };
    (colours, indices)
}

/// Each pixel's difference from its prediction: the pixel to the left plus the one above,
/// less the one above-left, with zeros outside the rectangle, clamped.
fn tight_gradient(pixels: &[u8], width: usize) -> Vec<u8> {
    let count = pixels.len() / 3;
    let mut out = Vec::with_capacity(pixels.len());
    for n in 0..count {
        let (x, y) = (n % width, n / width);
        for c in 0..3 {
            let at = |x: usize, y: usize| i16::from(pixels[(y * width + x) * 3 + c]);
            let predicted = match (x, y) {
                (0, 0) => 0,
                (0, _) => at(x, y - 1),
                (_, 0) => at(x - 1, y),
                _ => (at(x - 1, y) + at(x, y - 1) - at(x - 1, y - 1)).clamp(0, 255),
            };
            out.push((i16::from(pixels[n * 3 + c]) - predicted) as u8);
        }
    }
    out
}

/// Row `y` of a picture eight pixels wide, with something different in every pixel, so
/// that copy and gradient data do not shrink to nothing.
fn tight_row(y: usize) -> Vec<u8> {
    (0..8)
        .flat_map(|x| {
            [
                (x * 29 + y * 7) as u8,
                (y * 53 + x * 3) as u8,
                (200 - x * 11 - y * 5) as u8,
            ]
        })
        .collect()
}

/// Eight pixels in two alternating colours.
fn tight_checker() -> Vec<u8> {
    (0..8)
        .flat_map(|x| if x % 2 == 0 { [0, 0, 255] } else { [255, 0, 0] })
        .collect()
}

async fn start(config: ServerConfig) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (script, receiver) = mpsc::unbounded_channel();
    let log = Arc::new(Mutex::new(Vec::new()));
    tokio::spawn(serve(listener, config, receiver, log.clone()));
    MockServer { addr, script, log }
}

/// Left-pads a big-endian integer to the modulus length.
fn padded(bytes: Vec<u8>, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len - bytes.len()];
    out.extend(bytes);
    out
}

const PRIME_HEX: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC7420BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

fn prime() -> Vec<u8> {
    (0..PRIME_HEX.len() / 2)
        .map(|i| u8::from_str_radix(&PRIME_HEX[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

/// A throwaway 2048-bit RSA key in PKCS#1 DER, generated for these tests only.
const TEST_RSA_KEY: &str = concat!(
    "308204a202010002820101009acbb33b457351acfec59b7fb6904a03a3cfe6f7eeec9cab086ece5b7211b89e765aafc0",
    "7d0a8ca2b43de164381a73b203e31f315f75f94901921dbf9001da32853a7389e6d4ec538d05c852e599395bfd917e33",
    "a01a5e9bfdd3c55f36df8af22273b3ff1d8a4ff0e55a47118bcaf7a348cd525530a472c32cb3050f8c78cdff2879e529",
    "d4842b85265e32ecc47e28d24f33652f367609cc57fb5de749d0bad0aac2babe831ec526d58fc630957870859480738e",
    "ff25c01a847aca605ac6b2153527a8078579af89cc70c329c9e83c9427abf4ac1f0b8ffe89c40a9a1c83ca46e6e75843",
    "a3b746fe9f6be9d565252c8b302230f34aa274d22580c22a569e2a49020301000102820100070c4f54db8caca35bd653",
    "863521ccbcedb081abb84d3db4ebe55faffa39a45652bd3e535d5e259922ebce5f69ce8a86087746ec5094668d546cfa",
    "bdc628cf6e8d7263e05b8a4658678b63dba2689f9bf8a7af3f5a82d8dbf16abb09e2cdbadddb83b9265c89f7a9d8478c",
    "04d8809d55e9f2af5501a9fb2fb7d14ee1ae5bb1c56249a2b1c7b479563ef07c5c7b6480da723f3687787bbbf6d865ff",
    "277f10bf0c8a789a1a59305fc4298ea3c3455dafb0d76a26fa6820cf8ec7225e641c835b0d27190a80e9aa5547b815c0",
    "81e5b0a0d0fe1be2408aca9a9dd3771fa2b4ba7ae8fe2179bfe80ed34a1cda36a3551960a70505791fe3c3103504f4d2",
    "8c334e112102818100c65bb67a7e73173f73be17cefd65fe4982e04108d686acff11361b23f6fdee585436c8f5a517bb",
    "9ea8bbb68cf267fab747b476dcf4318fec02fb1eb6134f099611718f038151d6f150db53a9a7b67f73a7bd7d45052ce0",
    "7f48db4fea8254da22280fb11a50704bb14af9505a856a17f9e8f458a456306cadcb7de75bf3e5684702818100c7c747",
    "1982d3e81d2e45e9f5fdea811a08944694459462c1ebc28dc9a7388971582a17f7414fb4b97a24975e3899fa64aeaf4c",
    "9ac8ca59658634630b7d0bf134253d2ab14ca0bae8529efe4961ce59787119ac8e79af8d24d2ac1101964e8a44e9de86",
    "c9159ddba68a4bdda30bf01ed40d24653b518857100151237817b7b0ef0281800df897b9b8fe523cdde21dbb2e8de883",
    "34fca69800c42b9b2b932c0634775e3a4a7431635be578098cc8ebeab1883158876c6692d980442ad36aec96d67552af",
    "873b005fb6d414d79a62585a32bddfec3d7c533e7146dfe917309b486135a8c78f1acbd696a3d231029edcd203639d9c",
    "b493c14a91e78740167d1fb6924f2e3102818006ec39e3816c146c067177c505727ddcc8155348ca0c754ba0fed1e8fd",
    "f97091d3eb497f50ed1127283b625f6a78b37b8fae156a7bb0bf5e4c433e776472e87dd518848536518f88836c6d055f",
    "f545966ddce4e4df049d507c5868127501edbaab9c0171b06512fa776a5f98c9ce1d535dcd3810d1277754dfa6cf22d7",
    "378f530281800134b30fc241be3557cfb6243bcdc632fc386df60a3f3c03ad80706d08e01936c8173dcfd68d88b7532c",
    "6c8c20e646f068097a411145f69efbb8f73d04e8f27a0ed598587174687b7b1d8c4d1a3be94173336eb4f11345a1643f",
    "d1d8e647405cebad77e77ada607b2af9a3e756dd380adb1ea3bab98e6bb73e27950d2e32508c"
);

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

fn test_key() -> PrivateKey {
    PrivateKey::from_pkcs1_der(&from_hex(TEST_RSA_KEY)).unwrap()
}

/// The SHA-256 of the DER the mock serves, which is what `rsa-pin` holds.
fn test_key_pin() -> String {
    let der = test_key().to_public_key().to_pkcs1_der().unwrap();
    format!(
        "sha256:{}",
        crate::tls::hex(&sha2::Sha256::digest(der.as_bytes()))
    )
}

fn credential(field: &[u8]) -> String {
    let end = field.iter().position(|&byte| byte == 0).unwrap_or(64);
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn aes_ecb_decrypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = aes::Aes128::new(&Array::from(<[u8; 16]>::try_from(key).unwrap()));
    let mut plain = data.to_vec();
    for block in plain.as_chunks_mut::<16>().0 {
        let mut buffer = Array::from(*block);
        cipher.decrypt_block(&mut buffer);
        *block = buffer.0;
    }
    plain
}

/// A cursor over one of Apple's length-prefixed field lists.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        head
    }

    fn uint(&mut self, len: usize) -> u64 {
        self.take(len)
            .iter()
            .fold(0u64, |value, &byte| value << 8 | u64::from(byte))
    }

    /// What a `u32`-prefixed field list holds, and what follows it.
    fn split(&self, prefix: usize) -> (&'a [u8], &'a [u8]) {
        let mut cursor = Fields(self.0);
        let len = cursor.uint(prefix) as usize;
        (cursor.take(len), cursor.0)
    }

    fn number(&mut self) -> &'a [u8] {
        self.sized(2)
    }

    fn text(&mut self) -> &'a [u8] {
        self.sized(2)
    }

    fn opaque(&mut self) -> &'a [u8] {
        self.sized(1)
    }

    fn sized(&mut self, prefix: usize) -> &'a [u8] {
        let len = self.uint(prefix) as usize;
        self.take(len)
    }
}

fn push_number(out: &mut Vec<u8>, number: &[u8]) {
    out.extend_from_slice(&(number.len() as u16).to_be_bytes());
    out.extend_from_slice(number);
}

fn push_text(out: &mut Vec<u8>, text: &[u8]) {
    push_number(out, text);
}

/// A field list with its own `u32` length, as the RSA envelope carries.
fn sized(fields: &[u8]) -> Vec<u8> {
    let mut out = (fields.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(fields);
    out
}

fn framed(fields: &[u8]) -> Vec<u8> {
    let mut out = (4 + fields.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&sized(fields));
    out
}

/// The Mac's reply inside the RSA envelope: the kind, a `u16` counting the buffer's own length
/// and its fields, then the buffer.
fn carried_reply(fields: &[u8]) -> Vec<u8> {
    let mut reply = vec![0, 0, 0, 2];
    reply.extend_from_slice(&(4 + fields.len() as u16).to_be_bytes());
    reply.extend_from_slice(&sized(fields));
    sized(&reply)
}

async fn read_sized<S: AsyncReadExt + Unpin>(stream: &mut S) -> Vec<u8> {
    let size = stream.read_u32().await.unwrap() as usize;
    let mut body = vec![0u8; size];
    stream.read_exact(&mut body).await.unwrap();
    body
}

/// One of the client's RSA envelopes: its kind and body.
async fn read_envelope<S: AsyncReadExt + Unpin>(stream: &mut S) -> (u16, Vec<u8>) {
    let envelope = read_sized(stream).await;
    assert_eq!(&envelope[..6], [1, 0, b'R', b'S', b'A', b'1']);
    let kind = u16::from_be_bytes([envelope[6], envelope[7]]);
    (kind, envelope[8..].to_vec())
}
/// RFC 5054's 4096-bit group with generator 5, which a Mac sends.
const SRP_PRIME_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234",
    "C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6",
    "F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE6",
    "49286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804",
    "F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28F",
    "B5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A",
    "8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619D",
    "CEE3D2261AD2EE6BF12FFA06D98A0864",
    "D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E2",
    "08E24FA074E5AB3143DB5BFCE0FD108E",
    "4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C",
    "1A946834B6150BDA2583E9CA2AD44CE8",
    "DBBBC2DB04DE8EF92E8EFC141FBECAA6",
    "287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AF",
    "B81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F",
    "4DF435C934063199FFFFFFFFFFFFFFFF"
);

fn sha512(parts: &[&[u8]]) -> Vec<u8> {
    let mut digest = Sha512::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().to_vec()
}

/// The options a Mac insists on, which the client echoes with its proof.
const SRP_OPTIONS: &[u8] =
    b"mda=SHA-512,replay_detection,conf+int=ChaCha20-Poly1305,kdf=SALTED-SHA512-PBKDF2";
/// A Mac asks for six figures of PBKDF2 rounds; fewer keep the tests quick.
const SRP_ROUNDS: u32 = 4096;

/// The server side of Apple's SRP: the holder of the account's verifier.
struct SrpServer {
    verifier: BigUint,
    /// The mock's private exponent and the public value it sends.
    secret: BigUint,
    public: BigUint,
    salt: Vec<u8>,
    /// Answer a correct proof with a wrong one.
    forged: bool,
}

impl SrpServer {
    fn new(password: &[u8], forged: bool) -> Self {
        let modulus = BigUint::from_bytes_be(&from_hex(SRP_PRIME_HEX));
        let generator = BigUint::from(5u32);
        let generator_bytes = padded(vec![5], 512);
        let mut salt = vec![0u8; 16];
        getrandom::fill(&mut salt).unwrap();
        let mut stretched = vec![0u8; 128];
        pbkdf2::pbkdf2_hmac::<Sha512>(password, &salt, SRP_ROUNDS, &mut stretched);
        let x = BigUint::from_bytes_be(&sha512(&[&salt, &sha512(&[b":", &stretched])]));
        let verifier = generator.modpow(&x, &modulus);
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).unwrap();
        bytes[0] |= 1;
        let secret = BigUint::from_bytes_be(&bytes);
        let k = BigUint::from_bytes_be(&sha512(&[&from_hex(SRP_PRIME_HEX), &generator_bytes]));
        let public = (k * &verifier + generator.modpow(&secret, &modulus)) % &modulus;
        Self {
            verifier,
            secret,
            public,
            salt,
            forged,
        }
    }

    /// SRP's second message as fields.
    fn challenge(&self) -> Vec<u8> {
        let mut fields = vec![0];
        push_number(&mut fields, &from_hex(SRP_PRIME_HEX));
        push_number(&mut fields, &[5]);
        fields.push(self.salt.len() as u8);
        fields.extend_from_slice(&self.salt);
        push_number(&mut fields, &padded(self.public.to_bytes_be(), 512));
        fields.extend_from_slice(&u64::from(SRP_ROUNDS).to_be_bytes());
        push_text(&mut fields, SRP_OPTIONS);
        fields
    }

    /// Checks the client's proof and makes the server's, with the key the record layer's
    /// rekey is wrapped under (the first 16 bytes of SHA-256 of the session key); `None` when
    /// the proof is wrong.
    fn settle(&self, client_public: &[u8], proof: &[u8]) -> Option<(Vec<u8>, [u8; 16])> {
        let modulus = BigUint::from_bytes_be(&from_hex(SRP_PRIME_HEX));
        let server_public = padded(self.public.to_bytes_be(), 512);
        let u = BigUint::from_bytes_be(&sha512(&[client_public, &server_public]));
        let premaster =
            BigUint::from_bytes_be(client_public) * self.verifier.modpow(&u, &modulus) % &modulus;
        let shared = padded(premaster.modpow(&self.secret, &modulus).to_bytes_be(), 512);
        let key = sha512(&[&shared]);
        let mixed = sha512(&[&from_hex(SRP_PRIME_HEX)])
            .into_iter()
            .zip(sha512(&[&padded(vec![5], 512)]))
            .map(|(left, right)| left ^ right)
            .collect::<Vec<u8>>();
        let expected = sha512(&[
            &mixed,
            &sha512(&[]),
            &self.salt,
            client_public,
            &server_public,
            &key,
        ]);
        if proof != expected.as_slice() {
            return None;
        }
        let mut server_proof = sha512(&[client_public, proof, &key]);
        if self.forged {
            server_proof[0] ^= 0xff;
        }
        let mut wrap_key = [0u8; 16];
        wrap_key.copy_from_slice(&sha2::Sha256::digest(&key)[..16]);
        Some((server_proof, wrap_key))
    }
}

/// SRP from the client's first message on. `carried` is the RSA envelope's framing (security
/// type 33) instead of the bare one (36). Returns whether the proof was accepted and, then,
/// the record layer's wrap key; the caller sends the result word.
async fn serve_srp<S>(
    stream: &mut S,
    carried: bool,
    identity: &[u8],
    account: &(String, String),
    forged: bool,
) -> (bool, Option<[u8; 16]>)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut cursor = Fields(identity);
    let _authentication_id = cursor.text();
    let name = cursor.text();
    let srp = SrpServer::new(account.1.as_bytes(), forged);
    let challenge = srp.challenge();
    let message = if carried {
        carried_reply(&challenge)
    } else {
        framed(&challenge)
    };
    stream.write_all(&message).await.unwrap();
    let fields: Vec<u8> = if carried {
        // The client's envelope: a `u16` counting the buffer's own `u32` and its fields.
        let (kind, body) = read_envelope(stream).await;
        assert_eq!(kind, 2);
        let n = usize::from(u16::from_be_bytes([body[0], body[1]]));
        body[6..2 + n].to_vec()
    } else {
        read_sized(stream).await[4..].to_vec()
    };
    let mut cursor = Fields(&fields);
    let client_public = cursor.number().to_vec();
    let proof = cursor.opaque().to_vec();
    let settled = (name == account.0.as_bytes() && cursor.text() == SRP_OPTIONS)
        .then(|| srp.settle(&client_public, &proof))
        .flatten();
    if let Some((server_proof, _)) = &settled {
        let mut reply = vec![64];
        reply.extend_from_slice(server_proof);
        reply.push(16);
        reply.extend_from_slice(&[7; 16]);
        reply.extend_from_slice(&[0; 6]);
        let message = if carried {
            carried_reply(&reply)
        } else {
            framed(&reply)
        };
        stream.write_all(&message).await.unwrap();
    } else if carried {
        // A refused proof ends the exchange with an empty envelope.
        stream.write_all(&sized(&[0; 6])).await.unwrap();
    }
    (settled.is_some(), settled.map(|(_, wrap_key)| wrap_key))
}

/// The mock's sealing of what it sends: a `u16` length, then AES-128-CBC over the body
/// length, the body, zero filler and SHA-1 of the sequence number and everything before it,
/// with one chain for the whole session. Written here from the notes, independent of the
/// client's sealer.
struct MockRecords {
    key: [u8; 16],
    chain: [u8; 16],
    sequence: u32,
}

impl MockRecords {
    fn new(keys: record::RecordKeys) -> Self {
        let (key, iv) = keys.into_parts();
        Self {
            key,
            chain: iv,
            sequence: 0,
        }
    }

    fn seal(&mut self, body: &[u8], wire: &mut Vec<u8>) {
        for part in body.chunks(65_498) {
            let size = (22 + part.len()).div_ceil(16) * 16;
            let mut plain = vec![0u8; size];
            plain[..2].copy_from_slice(&(part.len() as u16).to_be_bytes());
            plain[2..2 + part.len()].copy_from_slice(part);
            let hashed: Vec<u8> = self
                .sequence
                .to_be_bytes()
                .iter()
                .chain(&plain[..size - 20])
                .copied()
                .collect();
            plain[size - 20..].copy_from_slice(&Sha1::digest(hashed));
            let cipher = aes::Aes128::new(&Array::from(self.key));
            for block in plain.as_chunks_mut::<16>().0 {
                for (byte, previous) in block.iter_mut().zip(self.chain) {
                    *byte ^= previous;
                }
                let mut buffer = Array::from(<[u8; 16]>::try_from(&block[..]).unwrap());
                cipher.encrypt_block(&mut buffer);
                block.copy_from_slice(&buffer);
                self.chain.copy_from_slice(block);
            }
            wire.extend_from_slice(&(size as u16).to_be_bytes());
            wire.extend_from_slice(&plain);
            self.sequence += 1;
        }
    }
}

/// The mock's connection after the login: the socket itself until the rekey, then the record
/// layer over it. The mock seals what it sends itself and reads what the client sends with
/// the client's own opener.
struct Link {
    socket: WriteHalf<TcpStream>,
    /// The socket itself, read while the session is in the clear; it moves into the
    /// record reader once that is up.
    plain: Option<ReadHalf<TcpStream>>,
    login_key: Option<[u8; 16]>,
    rekey: Rekey,
    status_before_rekey: bool,
    records: Option<MockRecords>,
    reader: Option<record::RecordReader<ReadHalf<TcpStream>>>,
}

impl Link {
    fn clear(
        socket: TcpStream,
        login_key: Option<[u8; 16]>,
        rekey: Rekey,
        status_before_rekey: bool,
    ) -> Self {
        let (plain, socket) = tokio::io::split(socket);
        Self {
            socket,
            plain: Some(plain),
            login_key,
            rekey,
            status_before_rekey,
            records: None,
            reader: None,
        }
    }

    /// Writes, in records once the record layer is on.
    async fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let Some(records) = &mut self.records else {
            return self.socket.write_all(bytes).await;
        };
        let mut wire = Vec::new();
        records.seal(bytes, &mut wire);
        self.socket.write_all(&wire).await
    }

    /// The rekey, in the clear, then records both ways.
    async fn rekey(&mut self, wrap: [u8; 16]) {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 16];
        getrandom::fill(&mut key).unwrap();
        getrandom::fill(&mut iv).unwrap();
        let keys = record::RecordKeys::new(key, iv);
        let wrap = if self.rekey == Rekey::Miswrapped {
            let mut other = wrap;
            other[0] ^= 0xff;
            other
        } else {
            wrap
        };
        let cipher = aes::Aes128::new(&Array::from(wrap));
        let mut body = 1u32.to_be_bytes().to_vec();
        for block in [key, iv] {
            let mut wrapped = Array::from(block);
            cipher.encrypt_block(&mut wrapped);
            body.extend(wrapped);
        }
        if self.status_before_rekey {
            let status = vec![0x14, 0, 0, 4, 0, 1, 0, 12];
            self.socket.write_all(&status).await.unwrap();
        }
        let update = update(&[rect(0, 0, 0, 0, ENC_APPLE_REKEY, body)]);
        self.socket.write_all(&update).await.unwrap();
        self.reader = Some(record::RecordReader::new(self.plain.take().unwrap(), keys));
        self.records = Some(MockRecords::new(keys));
    }
}

impl AsyncRead for Link {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(reader) = &mut this.reader {
            return Pin::new(reader).poll_read(cx, buf);
        }
        Pin::new(this.plain.as_mut().unwrap()).poll_read(cx, buf)
    }
}

async fn serve(
    listener: TcpListener,
    config: ServerConfig,
    mut script: mpsc::UnboundedReceiver<Script>,
    log: Arc<Mutex<Vec<Logged>>>,
) {
    let push = |entry: Logged| log.lock().unwrap().push(entry);
    let security = if config.security.is_empty() {
        vec![1, 2, 30]
    } else {
        config.security.clone()
    };
    let Some((mut stream, chosen)) = admit(&listener, &config, &security, &log).await else {
        return;
    };

    let mut rejected = config.reject_reason.is_some();
    // The key the record layer's rekey is wrapped under, for the logins that leave one.
    let mut login_key = None;
    match chosen {
        1 => {}
        2 => {
            let challenge: Vec<u8> = (0u8..16).collect();
            stream.write_all(&challenge).await.unwrap();
            let mut response = [0u8; 16];
            stream.read_exact(&mut response).await.unwrap();
            let expected =
                vnc_auth_response(&challenge, config.password.as_deref().unwrap_or_default())
                    .unwrap();
            rejected |= response != expected;
        }
        30 => {
            let Some((username, password)) = config.ard.clone() else {
                panic!("ARD requested but not configured");
            };
            let prime = prime();
            let p = BigUint::from_bytes_be(&prime);
            let secret = BigUint::from(0x0fed_cba9_8765_4321u64);
            let server_public = padded(
                BigUint::from(2u32).modpow(&secret, &p).to_bytes_be(),
                prime.len(),
            );
            let mut offer = 2u16.to_be_bytes().to_vec();
            offer.extend_from_slice(&(prime.len() as u16).to_be_bytes());
            offer.extend_from_slice(&prime);
            offer.extend_from_slice(&server_public);
            stream.write_all(&offer).await.unwrap();
            let mut credentials = [0u8; 128];
            stream.read_exact(&mut credentials).await.unwrap();
            let mut client_public = vec![0u8; prime.len()];
            stream.read_exact(&mut client_public).await.unwrap();
            let shared = padded(
                BigUint::from_bytes_be(&client_public)
                    .modpow(&secret, &p)
                    .to_bytes_be(),
                prime.len(),
            );
            let cipher = aes::Aes128::new(&Md5::digest(&shared));
            for block in credentials.as_chunks_mut::<16>().0 {
                let mut buffer = Array::from(*block);
                cipher.decrypt_block(&mut buffer);
                *block = buffer.0;
            }
            let field = |slice: &[u8]| {
                String::from_utf8_lossy(&slice[..slice.iter().position(|&b| b == 0).unwrap_or(63)])
                    .into_owned()
            };
            rejected |=
                field(&credentials[0..64]) != username || field(&credentials[64..128]) != password;
        }
        33 => {
            let Some(account) = config.ard.clone() else {
                panic!("Apple's RSA login requested but no account is configured");
            };
            let key = test_key();
            // The key request, then the key in the form the test asks for.
            let (kind, body) = read_envelope(&mut stream).await;
            assert_eq!((kind, body.as_slice()), (0, [0, 0].as_slice()));
            let public = key.to_public_key();
            let der = if config.spki_key {
                public.to_public_key_der().unwrap()
            } else {
                public.to_pkcs1_der().unwrap()
            };
            let mut reply = vec![0, 1, 0, 0];
            reply.extend_from_slice(&(der.as_bytes().len() as u16).to_be_bytes());
            reply.extend_from_slice(der.as_bytes());
            reply.push(0);
            stream.write_all(&sized(&reply)).await.unwrap();

            let (kind, body) = read_envelope(&mut stream).await;
            match kind {
                1 => {
                    let wrapped = &body[130..];
                    assert_eq!(body.len(), 130 + key.size());
                    assert_eq!(&body[128..130], &(wrapped.len() as u16).to_le_bytes());
                    // The viewer's key that wrapped the credentials is the login key.
                    let login = key.decrypt(Pkcs1v15Encrypt, wrapped).unwrap();
                    let plain = aes_ecb_decrypt(&login, &body[..128]);
                    rejected |= credential(&plain[0..64]) != account.0
                        || credential(&plain[64..128]) != account.1;
                    login_key = Some(<[u8; 16]>::try_from(&login[..]).unwrap());
                    stream.write_all(&0u32.to_be_bytes()).await.unwrap();
                    push(Logged::AppleLogin(AppleLogin::RsaPassword));
                }
                2 => {
                    // SRP's first message, encrypted to the mock's key.
                    let len = usize::from(u16::from_be_bytes([body[0], body[1]]));
                    let identity = key.decrypt(Pkcs1v15Encrypt, &body[2..2 + len]).unwrap();
                    let (identity, _) = Fields(&identity).split(4);
                    let (accepted, wrap_key) =
                        serve_srp(&mut stream, true, identity, &account, config.forges_proof).await;
                    rejected |= !accepted;
                    login_key = wrap_key;
                    push(Logged::AppleLogin(AppleLogin::RsaSrp));
                }
                other => panic!("unexpected RSA envelope kind {other}"),
            }
        }
        36 => {
            let Some(account) = config.ard.clone() else {
                panic!("Apple's SRP login requested but no account is configured");
            };
            // The type byte went out in one write with the first message.
            let first = read_sized(&mut stream).await;
            let (identity, _) = Fields(&first).split(4);
            let (accepted, wrap_key) =
                serve_srp(&mut stream, false, identity, &account, config.forges_proof).await;
            rejected |= !accepted;
            login_key = wrap_key;
            push(Logged::AppleLogin(AppleLogin::Srp));
        }
        _ => {}
    }
    if rejected {
        let reason = config.reject_reason.unwrap_or_default();
        let mut bytes = 1u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(&(reason.len() as u32).to_be_bytes());
        bytes.extend_from_slice(reason.as_bytes());
        stream.write_all(&bytes).await.unwrap();
        return;
    }
    stream.write_all(&0u32.to_be_bytes()).await.unwrap();
    let mut link = Link::clear(stream, login_key, config.rekey, config.status_before_rekey);
    let mut shared = [0u8; 1];
    link.read_exact(&mut shared).await.unwrap();

    let (mut width, mut height) = (W, H);
    let mut screen = pattern(W, H);
    let mut init = [W.to_be_bytes(), H.to_be_bytes()].concat();
    // A 16-bpp server format, to prove the client overrides it with its own.
    init.extend_from_slice(&[16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0]);
    init.extend_from_slice(&4u32.to_be_bytes());
    init.extend_from_slice(b"mock");
    link.send(&init).await.unwrap();

    let full_frame = |screen: &[u8], width: u16, height: u16| {
        update(&[rect(0, 0, width, height, ENC_RAW, screen.to_vec())])
    };
    let mut queued: VecDeque<TestRect> = VecDeque::new();
    // Like real servers, an incremental request is answered only once something changed.
    let mut incremental_pending = false;
    loop {
        tokio::select! {
            message = script.recv() => match message {
                None | Some(Script::Close) => break,
                Some(Script::Bytes(bytes)) => {
                    if link.send(&bytes).await.is_err() {
                        break;
                    }
                }
                Some(Script::Wire(bytes)) => {
                    if link.socket.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Some(Script::Rects(rects)) => {
                    queued.extend(rects);
                    if incremental_pending {
                        incremental_pending = false;
                        let rects: Vec<TestRect> = queued.drain(..).collect();
                        if link.send(&update(&rects)).await.is_err() {
                            break;
                        }
                    }
                }
                Some(Script::Screen(pixels)) => {
                    screen = pixels;
                    push(Logged::Screen);
                }
                Some(Script::Resize(w, h)) => {
                    (width, height) = (w, h);
                    screen = pattern(w, h);
                    let bytes = update(&[rect(0, 0, w, h, ENC_DESKTOP_SIZE, Vec::new())]);
                    if link.send(&bytes).await.is_err() {
                        break;
                    }
                }
                Some(Script::ResizeExtended(w, h)) => {
                    (width, height) = (w, h);
                    screen = pattern(w, h);
                    // number-of-screens, padding, then one 16-byte SCREEN (id, x, y, w, h, flags).
                    let screen = [1u32.to_be_bytes().to_vec(), vec![0; 4], w.to_be_bytes().to_vec(), h.to_be_bytes().to_vec(), vec![0; 4]].concat();
                    let data = [vec![1, 0, 0, 0], screen].concat();
                    let bytes = update(&[rect(0, 0, w, h, ENC_EXT_DESKTOP_SIZE, data)]);
                    if link.send(&bytes).await.is_err() {
                        break;
                    }
                }
            },
            kind = link.read_u8() => {
                let Ok(kind) = kind else { break; };
                let mut rest = [0u8; 1024];
                match kind {
                    0 => {
                        if link.read_exact(&mut rest[..19]).await.is_err() {
                            break;
                        }
                    }
                    2 => {
                        if link.read_exact(&mut rest[..3]).await.is_err() {
                            break;
                        }
                        let n = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
                        if link.read_exact(&mut rest[..n * 4]).await.is_err() {
                            break;
                        }
                        let list: Vec<i32> = rest[..n * 4].as_chunks::<4>().0.iter().map(|b| i32::from_be_bytes(*b)).collect();
                        push(Logged::Encodings(list.clone()));
                        if config.extended_clipboard && list.contains(&ENC_EXT_CLIPBOARD) {
                            let mut caps_body = (CLIP_ACTION_CAPS | CLIP_FORMAT_TEXT).to_be_bytes().to_vec();
                            caps_body.extend_from_slice(&(1u32 << 20).to_be_bytes());
                            let caps = cut_text_extended(&caps_body);
                            if link.send(&caps).await.is_err() {
                                break;
                            }
                        }
                    }
                    3 => {
                        if link.read_exact(&mut rest[..9]).await.is_err() {
                            break;
                        }
                        let incremental = rest[0] != 0;
                        push(Logged::UpdateRequest { incremental });
                        let bytes = if incremental {
                            if queued.is_empty() {
                                incremental_pending = true;
                                continue;
                            }
                            update(&queued.drain(..).collect::<Vec<_>>())
                        } else {
                            full_frame(&screen, width, height)
                        };
                        if link.send(&bytes).await.is_err() {
                            break;
                        }
                    }
                    4 => {
                        // down-flag, two padding bytes, then a 32-bit keysym.
                        if link.read_exact(&mut rest[..7]).await.is_err() {
                            break;
                        }
                        push(Logged::Key { down: rest[0] != 0, keysym: u32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]) });
                    }
                    5 => {
                        if link.read_exact(&mut rest[..5]).await.is_err() {
                            break;
                        }
                        push(Logged::Pointer { mask: rest[0], x: u16::from_be_bytes([rest[1], rest[2]]), y: u16::from_be_bytes([rest[3], rest[4]]) });
                    }
                    6 => {
                        if link.read_exact(&mut rest[..7]).await.is_err() {
                            break;
                        }
                        let raw = i32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]);
                        let mut data = vec![0u8; raw.unsigned_abs() as usize];
                        if link.read_exact(&mut data).await.is_err() {
                            break;
                        }
                        push(if raw >= 0 { Logged::CutText(data) } else { Logged::CutTextExtended(data) });
                    }
                    0x12 => {
                        // SetEncryption: a pad byte, the command, then its words.
                        if link.read_exact(&mut rest[..3]).await.is_err() {
                            break;
                        }
                        let command = u16::from_be_bytes([rest[1], rest[2]]);
                        // Command 1 names one method in 8 bytes; command 2 says "on" in 4.
                        let words = if command == 1 { 8 } else { 4 };
                        if link.read_exact(&mut rest[..words]).await.is_err() {
                            break;
                        }
                        let expected: &[u8] = if command == 1 {
                            &[0, 1, 0, 1, 0, 0, 0, 1]
                        } else {
                            &[0, 1, 0, 0]
                        };
                        assert_eq!(&rest[..words], expected, "SetEncryption {command}");
                        push(Logged::SetEncryption(command));
                        if command == 2
                            && link.rekey != Rekey::Never
                            && let Some(wrap) = link.login_key
                        {
                            link.rekey(wrap).await;
                        }
                    }
                    _ => break,
                }
            }
        }
    }
}

/// Greets clients until one selects a plain security type. A client that gives up during
/// the security handshake (it found no TLS it can use) comes back on a new connection.
/// The mock has no TLS: VeNCrypt is answered up to the client's sub-type choice, then the
/// connection is dropped.
async fn admit(
    listener: &TcpListener,
    config: &ServerConfig,
    security: &[u8],
    log: &Arc<Mutex<Vec<Logged>>>,
) -> Option<(TcpStream, u8)> {
    loop {
        let (mut stream, _) = listener.accept().await.ok()?;
        let chosen = async {
            stream.write_all(b"RFB 003.008\n").await.ok()?;
            let mut hello = [0u8; 12];
            stream.read_exact(&mut hello).await.ok()?;
            stream.write_all(&[security.len() as u8]).await.ok()?;
            stream.write_all(security).await.ok()?;
            stream.read_u8().await.ok()
        }
        .await;
        let Some(chosen) = chosen else {
            continue;
        };
        if chosen == 18 {
            let hello = async {
                let mut head = [0u8; 5];
                let _ = stream.read_exact(&mut head).await;
                Some(Logged::AnonTls(head[0] == 0x16 && head[1] == 0x03))
            };
            tokio::pin!(hello);
            // A client that waits for something before its ClientHello leaves the mock waiting.
            let seen = match tokio::time::timeout(Duration::from_secs(3), hello).await {
                Ok(entry) => entry,
                Err(_) => Some(Logged::AnonTls(false)),
            };
            if let Some(entry) = seen {
                log.lock().unwrap().push(entry);
            }
            continue;
        }
        if chosen != 19 {
            return Some((stream, chosen));
        }
        let list = std::iter::once(config.vencrypt.len() as u8)
            .chain(
                config
                    .vencrypt
                    .iter()
                    .flat_map(|subtype| subtype.to_be_bytes()),
            )
            .collect::<Vec<u8>>();
        let exchange = async {
            stream.write_all(&[0, 2]).await.ok()?;
            let mut version = [0u8; 2];
            stream.read_exact(&mut version).await.ok()?;
            stream.write_all(&[0]).await.ok()?;
            stream.write_all(&list).await.ok()?;
            let mut selection = [0u8; 4];
            let selected = stream.read_exact(&mut selection).await.is_ok();
            Some(Logged::Vencrypt {
                version,
                subtype: if selected {
                    u32::from_be_bytes(selection)
                } else {
                    0
                },
            })
        }
        .await;
        if let Some(entry) = exchange {
            log.lock().unwrap().push(entry);
        }
    }
}

fn endpoint(server: &MockServer, password: Option<&str>, username: Option<&str>) -> Endpoint {
    let mut endpoint = Endpoint::new(Protocol::Vnc, "127.0.0.1".to_string());
    endpoint.port = Some(server.addr.port());
    endpoint.password = password.map(SecretString::new);
    endpoint.username = username.map(str::to_string);
    endpoint
}

async fn connect(
    server: &MockServer,
    password: Option<&str>,
    username: Option<&str>,
) -> VncBackend {
    connect_endpoint(&endpoint(server, password, username)).await
}

async fn connect_endpoint(endpoint: &Endpoint) -> VncBackend {
    let backend = VncBackend::new(endpoint).unwrap();
    backend.connect().await.expect("connect");
    backend
}

fn pixel(frame: &Frame, x: u32, y: u32) -> [u8; 3] {
    let p = frame.pixel(x, y).unwrap();
    [p[0], p[1], p[2]]
}

#[tokio::test]
async fn connects_without_auth_and_receives_the_first_full_frame() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let frame = backend.frame().expect("frame");
    assert_eq!((frame.width, frame.height), (u32::from(W), u32::from(H)));
    assert_eq!(pixel(&frame, 3, 2), [48, 32, 128]);
    assert_eq!(frame.pixel(0, 0).unwrap()[3], 255);
    assert!(
        backend.describe().starts_with("vnc://127.0.0.1:"),
        "{}",
        backend.describe()
    );
    assert!(
        backend.describe().contains("RFB 3.8"),
        "{}",
        backend.describe()
    );
    assert!(backend.capabilities().clipboard);
    let log = server.log();
    assert!(log.contains(&Logged::Encodings(vec![
        ENC_ZRLE,
        ENC_TIGHT,
        ENC_HEXTILE,
        ENC_COPYRECT,
        ENC_ZLIB,
        ENC_RAW,
        ENC_DESKTOP_SIZE,
        ENC_EXT_DESKTOP_SIZE,
        ENC_LAST_RECT,
        ENC_EXT_CLIPBOARD,
    ])));
    backend.disconnect().await;
}

#[tokio::test]
async fn vnc_authentication_verifies_the_password() {
    let server = start(ServerConfig {
        security: vec![2],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    connect(&server, Some("secret"), None)
        .await
        .disconnect()
        .await;

    let server = start(ServerConfig {
        security: vec![2],
        password: Some(b"secret".to_vec()),
        reject_reason: Some("too many attempts".into()),
        ..ServerConfig::default()
    })
    .await;
    let backend = VncBackend::new(&endpoint(&server, Some("wrong"), None)).unwrap();
    let err = backend.connect().await.err().expect("rejected");
    assert!(
        matches!(err, Error::AuthFailed(ref reason) if reason == "too many attempts"),
        "{err}"
    );
    assert!(matches!(backend.last_error(), Some(Error::AuthFailed(_))));
}

#[tokio::test]
async fn ard_authentication_encrypts_user_and_password() {
    let start_ard = |password: &'static str| async move {
        start(ServerConfig {
            security: vec![30],
            ard: Some(("alice".into(), password.into())),
            ..ServerConfig::default()
        })
        .await
    };
    let server = start_ard("s3cret").await;
    connect(&server, Some("s3cret"), Some("alice"))
        .await
        .disconnect()
        .await;

    let server = start_ard("s3cret").await;
    let backend = VncBackend::new(&endpoint(&server, Some("nope"), Some("alice"))).unwrap();
    let err = backend.connect().await.err().expect("rejected");
    assert!(matches!(err, Error::AuthFailed(_)), "{err}");
}

#[tokio::test]
async fn reports_servers_with_no_common_authentication() {
    let server = start(ServerConfig {
        security: vec![16],
        ..ServerConfig::default()
    })
    .await;
    let backend = VncBackend::new(&endpoint(&server, Some("x"), None)).unwrap();
    let err = backend.connect().await.err().expect("refused");
    assert!(matches!(err, Error::AuthFailed(_)), "{err}");
}

#[tokio::test]
async fn refresh_returns_new_screen_content() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let mut red = pattern(W, H);
    red[0..4].copy_from_slice(&[255, 0, 0, 0]);
    server.send(Script::Screen(red));
    wait_until(|| server.log().contains(&Logged::Screen)).await;
    let frame = backend
        .refresh(Duration::from_secs(5))
        .await
        .expect("refresh");
    assert_eq!(pixel(&frame, 0, 0), [255, 0, 0]);
    assert!(frame.generation > 1);
    backend.disconnect().await;
}

#[tokio::test]
async fn queued_rectangles_in_every_encoding_are_applied() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let generation = backend.frame().unwrap().generation;
    // Each compressed rectangle is the first of its own zlib stream.
    let rects = vec![
        // Copies pattern pixel (3, 2) to (0, 0).
        rect(
            0,
            0,
            2,
            1,
            ENC_COPYRECT,
            [3u16.to_be_bytes(), 2u16.to_be_bytes()].concat(),
        ),
        rect(
            4,
            0,
            4,
            2,
            ENC_HEXTILE,
            hextile_raw(4, 2, |x, y| [(x * 10) as u8, (y * 20) as u8, 200]),
        ),
        rect(0, 2, 4, 2, ENC_ZLIB, length_prefixed(&zlib(&pattern(4, 2)))),
        rect(
            4,
            2,
            4,
            2,
            ENC_ZRLE,
            length_prefixed(&zlib(&zrle_raw(4, 2, |x, y| [x as u8, 255, y as u8]))),
        ),
    ];
    server.send(Script::Rects(rects));
    let Some(frame) = backend
        .frame_after(generation, Duration::from_secs(5))
        .await
        .unwrap()
    else {
        panic!("update not delivered: {:?}", backend.last_error());
    };
    assert_eq!(frame.generation, generation + 1);
    assert_eq!(pixel(&frame, 0, 0), [48, 32, 128]);
    assert_eq!(pixel(&frame, 7, 1), [30, 20, 200]);
    assert_eq!(pixel(&frame, 1, 2), [16, 0, 128]);
    assert_eq!(pixel(&frame, 5, 3), [1, 255, 1]);
    backend.disconnect().await;
}

#[tokio::test]
async fn input_events_reach_the_server_in_rfb_format() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let before = server.log().len();
    backend
        .input(&[
            InputEvent::Move { x: 2, y: 1 },
            InputEvent::Button {
                button: PointerButton::Left,
                state: ButtonState::Down,
            },
            InputEvent::Key {
                key: Key::Char('A'),
                state: ButtonState::Down,
            },
            InputEvent::Key {
                key: Key::Char('A'),
                state: ButtonState::Up,
            },
            InputEvent::Wheel {
                horizontal: 0,
                vertical: -1,
            },
            InputEvent::Button {
                button: PointerButton::Left,
                state: ButtonState::Up,
            },
        ])
        .await
        .unwrap();
    wait_until(|| {
        server.log()[before..]
            .iter()
            .filter(|e| matches!(e, Logged::Pointer { .. } | Logged::Key { .. }))
            .count()
            >= 9
    })
    .await;
    let log = server.log()[before..].to_vec();
    let expected = [
        Logged::Pointer {
            mask: 0,
            x: 2,
            y: 1,
        },
        Logged::Pointer {
            mask: MASK_LEFT,
            x: 2,
            y: 1,
        },
        Logged::Key {
            down: true,
            keysym: 0xffe1,
        },
        Logged::Key {
            down: true,
            keysym: u32::from(b'a'),
        },
        Logged::Key {
            down: false,
            keysym: u32::from(b'a'),
        },
        Logged::Key {
            down: false,
            keysym: 0xffe1,
        },
        Logged::Pointer {
            mask: MASK_LEFT | MASK_WHEEL_UP,
            x: 2,
            y: 1,
        },
        Logged::Pointer {
            mask: MASK_LEFT,
            x: 2,
            y: 1,
        },
        Logged::Pointer {
            mask: 0,
            x: 2,
            y: 1,
        },
    ];
    let input_only: Vec<_> = log
        .iter()
        .filter(|e| matches!(e, Logged::Pointer { .. } | Logged::Key { .. }))
        .cloned()
        .collect();
    assert_eq!(input_only, expected);
    backend.disconnect().await;
}

#[tokio::test]
async fn classic_clipboard_round_trips_latin1() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    server.send(Script::Bytes(cut_text(b"caf\xe9")));
    let text = async {
        loop {
            if let Some(text) = backend.clipboard(ClipboardOp::Get).await.unwrap() {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), text)
            .await
            .unwrap(),
        "café"
    );
    backend
        .clipboard(ClipboardOp::Set {
            text: "naïve".into(),
        })
        .await
        .unwrap();
    wait_until(|| {
        server
            .log()
            .contains(&Logged::CutText(b"na\xefve".to_vec()))
    })
    .await;
    backend.disconnect().await;
}

#[tokio::test]
async fn extended_clipboard_requests_and_provides_utf8_text() {
    let server = start(ServerConfig {
        security: vec![1],
        extended_clipboard: true,
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    // Let the client's standing incremental update request reach the server first.
    wait_until(|| {
        server
            .log()
            .iter()
            .any(|e| matches!(e, Logged::UpdateRequest { incremental: true }))
    })
    .await;
    // A notify announces new text; the client must ask for it.
    let answers = server
        .send_and_wait_for(
            cut_text_extended(&(CLIP_ACTION_NOTIFY | CLIP_FORMAT_TEXT).to_be_bytes()),
            1,
        )
        .await;
    assert_eq!(
        answers,
        vec![Logged::CutTextExtended(
            (CLIP_ACTION_REQUEST | CLIP_FORMAT_TEXT)
                .to_be_bytes()
                .to_vec()
        )]
    );

    let text = "héllo\0";
    let mut inflated = (text.len() as u32).to_be_bytes().to_vec();
    inflated.extend_from_slice(text.as_bytes());
    let mut body = (CLIP_ACTION_PROVIDE | CLIP_FORMAT_TEXT)
        .to_be_bytes()
        .to_vec();
    body.extend_from_slice(&zlib(&inflated));
    server.send(Script::Bytes(cut_text_extended(&body)));
    let text = async {
        loop {
            if backend
                .clipboard(ClipboardOp::Get)
                .await
                .unwrap()
                .as_deref()
                == Some("héllo")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), text)
        .await
        .unwrap();

    backend
        .clipboard(ClipboardOp::Set {
            text: "日本".into(),
        })
        .await
        .unwrap();
    wait_until(|| server.log().iter().any(|e| matches!(e, Logged::CutTextExtended(data) if data.first() == Some(&((CLIP_ACTION_PROVIDE >> 24) as u8))))).await;
    let sent: Vec<u8> = server
        .log()
        .into_iter()
        .filter_map(|e| match e {
            Logged::CutTextExtended(data)
                if data.first() == Some(&((CLIP_ACTION_PROVIDE >> 24) as u8)) =>
            {
                Some(data)
            }
            _ => None,
        })
        .next()
        .expect("extended cut text");
    let mut inflated = Vec::new();
    flate2::read::ZlibDecoder::new(&sent[4..])
        .read_to_end(&mut inflated)
        .unwrap();
    let mut expected = (7u32).to_be_bytes().to_vec();
    expected.extend_from_slice("日本\0".as_bytes());
    assert_eq!(inflated, expected);
    assert_eq!(
        &sent[..4],
        &(CLIP_ACTION_PROVIDE | CLIP_FORMAT_TEXT).to_be_bytes()
    );
    backend.disconnect().await;
}

#[tokio::test]
async fn desktop_resize_changes_the_frame_size() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let generation = backend.frame().unwrap().generation;
    server.send(Script::Resize(10, 6));
    let frame = backend
        .frame_after(generation, Duration::from_secs(5))
        .await
        .unwrap()
        .expect("resized");
    assert_eq!((frame.width, frame.height), (10, 6));
    // The client asks for a full frame at the new size and the server delivers it.
    wait_until(|| pixel(&backend.frame().unwrap(), 9, 5) == [144, 80, 128]).await;
    backend.disconnect().await;
}

#[tokio::test]
async fn extended_desktop_size_also_resizes() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let generation = backend.frame().unwrap().generation;
    server.send(Script::ResizeExtended(12, 5));
    let frame = backend
        .frame_after(generation, Duration::from_secs(5))
        .await
        .unwrap()
        .expect("resized");
    assert_eq!((frame.width, frame.height), (12, 5));
    wait_until(|| pixel(&backend.frame().unwrap(), 11, 4) == [176, 64, 128]).await;
    backend.disconnect().await;
}

#[tokio::test]
async fn disconnect_releases_held_keys_and_buttons() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    let before = server.log().len();
    backend
        .input(&[
            InputEvent::Move { x: 1, y: 1 },
            InputEvent::Button {
                button: PointerButton::Right,
                state: ButtonState::Down,
            },
            InputEvent::Key {
                key: Key::ControlLeft,
                state: ButtonState::Down,
            },
        ])
        .await
        .unwrap();
    backend.disconnect().await;
    // The button and the key are released in separate messages; wait for both.
    wait_until(|| {
        server.log()[before..].contains(&Logged::Pointer {
            mask: 0,
            x: 1,
            y: 1,
        }) && server.log()[before..]
            .iter()
            .any(|e| matches!(e, Logged::Key { down: false, .. }))
    })
    .await;
    let log = server.log()[before..].to_vec();
    assert!(log.contains(&Logged::Pointer {
        mask: MASK_RIGHT,
        x: 1,
        y: 1
    }));
    let released: Vec<_> = log
        .iter()
        .filter_map(|e| match e {
            Logged::Key {
                down: false,
                keysym,
            } => Some(*keysym),
            _ => None,
        })
        .collect();
    assert_eq!(released, [0xffe3]);
    assert!(matches!(
        backend.last_error(),
        Some(Error::ConnectionClosed(_))
    ));
}

#[tokio::test]
async fn server_closing_the_socket_ends_the_session() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    server.send(Script::Close);
    tokio::time::timeout(Duration::from_secs(5), backend.wait_until_closed())
        .await
        .expect("closes");
    assert!(matches!(
        backend.last_error(),
        Some(Error::ConnectionClosed(_))
    ));
    assert!(backend.refresh(Duration::from_secs(1)).await.is_err());
    assert!(backend.frame().is_some(), "the last frame stays readable");
}

#[tokio::test]
async fn unreachable_servers_fail_with_a_connection_error() {
    // Port 1 on loopback is never a VNC server.
    let mut endpoint = Endpoint::new(Protocol::Vnc, "127.0.0.1");
    endpoint.port = Some(1);
    let backend = VncBackend::new(&endpoint).unwrap();
    let err = backend.connect().await.err().expect("refused");
    assert!(matches!(err, Error::ConnectionClosed(_)), "{err}");
}

fn with_tls(mut endpoint: Endpoint, tls: &str) -> Endpoint {
    endpoint.options.insert("tls".into(), tls.into());
    endpoint
}

/// Connects with `endpoint`; the mock has no TLS, so a handshake that reaches for it fails.
async fn connect_error(endpoint: &Endpoint) -> Error {
    VncBackend::new(endpoint)
        .unwrap()
        .connect()
        .await
        .expect_err("the mock cannot complete this handshake")
}

#[tokio::test]
async fn tls_required_fails_when_the_server_offers_no_tls() {
    let server = start(ServerConfig {
        security: vec![1, 2],
        ..ServerConfig::default()
    })
    .await;
    let endpoint = with_tls(endpoint(&server, Some("secret"), None), "required");
    let error = connect_error(&endpoint).await.to_string();
    assert!(
        error.contains("tls=required but the server offers no TLS security type (types: 1, 2)"),
        "{error}"
    );
    assert!(server.log().is_empty(), "nothing was chosen");
}

#[tokio::test]
async fn vencrypt_answers_version_0_2_and_picks_the_certified_sub_type() {
    // x11vnc with a password offers TLSVNC before X509VNC.
    let server = start(ServerConfig {
        security: vec![2, 19, 18],
        vencrypt: vec![258, 261],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    let endpoint = with_tls(endpoint(&server, Some("secret"), None), "required");
    let error = connect_error(&endpoint).await;
    // The mock hangs up where the TLS handshake would start.
    assert!(matches!(error, Error::ConnectionClosed(_)), "{error}");
    assert_eq!(
        server.log(),
        vec![Logged::Vencrypt {
            version: [0, 2],
            subtype: 261
        }]
    );
}

#[tokio::test]
async fn tls_off_keeps_to_the_plain_handshake() {
    let server = start(ServerConfig {
        security: vec![2, 19, 18],
        vencrypt: vec![258, 261],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    let endpoint = with_tls(endpoint(&server, Some("secret"), None), "off");
    let backend = VncBackend::new(&endpoint).unwrap();
    backend.connect().await.expect("connect");
    assert_eq!(pixel(&backend.frame().unwrap(), 3, 2), [48, 32, 128]);
    assert!(
        backend
            .describe()
            .contains("RFB 3.8, VNC Authentication, no session encryption)"),
        "{}",
        backend.describe()
    );
    assert!(
        !server
            .log()
            .iter()
            .any(|entry| matches!(entry, Logged::Vencrypt { .. })),
        "VeNCrypt was never selected: {:?}",
        server.log()
    );
}

#[tokio::test]
async fn auto_connects_again_in_the_clear_when_vencrypt_has_no_usable_sub_type() {
    // X509Plain needs a username; this device has only a password.
    let server = start(ServerConfig {
        security: vec![19, 2],
        vencrypt: vec![262],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, Some("secret"), None).await;
    assert_eq!(pixel(&backend.frame().unwrap(), 3, 2), [48, 32, 128]);
    assert!(
        backend
            .describe()
            .contains("VNC Authentication, no session encryption)"),
        "{}",
        backend.describe()
    );
    let log = server.log();
    assert_eq!(
        log.first(),
        Some(&Logged::Vencrypt {
            version: [0, 2],
            subtype: 0
        }),
        "the first connection gave up on VeNCrypt: {log:?}"
    );
}

#[tokio::test]
async fn strict_verification_refuses_vencrypt_sub_types_without_a_certificate() {
    let server = start(ServerConfig {
        security: vec![19],
        vencrypt: vec![258],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    let mut endpoint = with_tls(endpoint(&server, Some("secret"), None), "required");
    endpoint
        .options
        .insert("tls-verify".into(), "strict".into());
    let error = connect_error(&endpoint).await.to_string();
    assert!(
        error.contains(
            "tls=required but none of the VeNCrypt sub-types the server offers (TLSVNC) is usable: tls-verify=strict and tls-pin refuse TLSVNC, which offers no server authentication"
        ),
        "{error}"
    );
    // The mock notices the hang-up after the client has given up.
    wait_until(|| !server.log().is_empty()).await;
    assert_eq!(
        server.log(),
        vec![Logged::Vencrypt {
            version: [0, 2],
            subtype: 0
        }]
    );
}

#[tokio::test]
async fn a_pin_or_strict_verification_never_falls_back_to_a_plain_connection() {
    // The server also offers plain VNC authentication, so a fallback would connect.
    let server = start(ServerConfig {
        security: vec![19, 2],
        vencrypt: vec![258],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    for (key, value) in [
        ("tls-verify", "strict"),
        (
            "tls-pin",
            "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ] {
        let mut endpoint = with_tls(endpoint(&server, Some("secret"), None), "auto");
        endpoint.options.insert(key.into(), value.into());
        let error = connect_error(&endpoint).await.to_string();
        assert!(
            error.contains("tls=auto but none of the VeNCrypt sub-types"),
            "{key}: {error}"
        );
    }
}

#[tokio::test]
async fn tls_options_are_checked_when_the_backend_is_built() {
    let server = start(ServerConfig::default()).await;
    for (option, value, expected) in [
        ("tls", "always", "unknown vnc tls option"),
        ("tls-verify", "yes", "unknown vnc tls-verify option"),
        ("tls-pin", "sha256:zz", "tls-pin must look like sha256:"),
    ] {
        let mut endpoint = endpoint(&server, None, None);
        endpoint.options.insert(option.into(), value.into());
        let error = VncBackend::new(&endpoint)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains(expected), "{option}={value}: {error}");
    }
}

#[tokio::test]
async fn anonymous_tls_starts_the_handshake_right_after_the_type() {
    // x11vnc waits for the ClientHello once it reads the type byte; a client that
    // first waits for a SecurityResult hangs until the server times out.
    let server = start(ServerConfig {
        security: vec![2, 18],
        password: Some(b"secret".to_vec()),
        ..ServerConfig::default()
    })
    .await;
    let endpoint = with_tls(endpoint(&server, Some("secret"), None), "required");
    let error = connect_error(&endpoint).await;
    // The mock has no TLS, so the handshake ends when it closes the connection.
    assert!(matches!(error, Error::ConnectionClosed(_)), "{error}");
    wait_until(|| !server.log().is_empty()).await;
    assert_eq!(server.log(), vec![Logged::AnonTls(true)]);
}

/// How a session's description ends when Apple's record layer is on.
const ENCRYPTED_RSA: &str =
    "Apple RSA authentication, session encryption: Apple record layer (AES-128-CBC))";
const ENCRYPTED_SRP: &str =
    "Apple SRP authentication, session encryption: Apple record layer (AES-128-CBC))";

fn with(mut endpoint: Endpoint, key: &str, value: &str) -> Endpoint {
    endpoint.options.insert(key.into(), value.into());
    endpoint
}

/// A Mac with the given security types and an account `alice` / `s3cret` for its Apple logins.
fn mac(security: Vec<u8>) -> ServerConfig {
    ServerConfig {
        security,
        ard: Some(("alice".into(), "s3cret".into())),
        ..ServerConfig::default()
    }
}

/// Which Apple login the mock served.
fn apple_login(server: &MockServer) -> Option<AppleLogin> {
    server.log().into_iter().find_map(|entry| match entry {
        Logged::AppleLogin(login) => Some(login),
        _ => None,
    })
}

#[tokio::test]
async fn the_rsa_login_carries_srp_when_the_server_offers_it() {
    // A Mac's own list; Screen Sharing.app takes 33 and runs SRP inside it.
    let server = start(mac(vec![30, 33, 36, 35])).await;
    let backend = connect(&server, Some("s3cret"), Some("alice")).await;
    assert_eq!(pixel(&backend.frame().unwrap(), 3, 2), [48, 32, 128]);
    assert!(
        backend.describe().contains(ENCRYPTED_RSA),
        "{}",
        backend.describe()
    );
    assert_eq!(apple_login(&server), Some(AppleLogin::RsaSrp));
    // The Mac took both switches in the clear, sent its key, and everything after that
    // came in records: the encodings, the frame request, and what the input below is.
    let log = server.log();
    let at = |entry: &dyn Fn(&Logged) -> bool| log.iter().position(entry);
    let login = at(&|e| matches!(e, Logged::AppleLogin(_))).unwrap();
    let first = at(&|e| e == &Logged::SetEncryption(1)).unwrap();
    let second = at(&|e| e == &Logged::SetEncryption(2)).unwrap();
    let encodings = at(&|e| matches!(e, Logged::Encodings(_))).unwrap();
    let request = at(&|e| matches!(e, Logged::UpdateRequest { .. })).unwrap();
    assert!(
        login < first && first < second && second < encodings && encodings < request,
        "{log:?}"
    );
    // The session runs as after any other login.
    backend
        .input(&[InputEvent::Move { x: 2, y: 1 }])
        .await
        .unwrap();
    wait_until(|| {
        server
            .log()
            .iter()
            .any(|entry| matches!(entry, Logged::Pointer { x: 2, y: 1, .. }))
    })
    .await;
    backend.disconnect().await;
}

#[tokio::test]
async fn the_rsa_login_wraps_the_credentials_when_the_server_offers_no_srp() {
    let server = start(mac(vec![30, 33, 35])).await;
    let backend = connect(&server, Some("s3cret"), Some("alice")).await;
    assert_eq!(pixel(&backend.frame().unwrap(), 3, 2), [48, 32, 128]);
    assert!(
        backend.describe().contains(ENCRYPTED_RSA),
        "{}",
        backend.describe()
    );
    assert_eq!(apple_login(&server), Some(AppleLogin::RsaPassword));
    backend.disconnect().await;
}

#[tokio::test]
async fn the_rsa_login_reads_the_key_as_a_subject_public_key_info_too() {
    let server = start(ServerConfig {
        spki_key: true,
        ..mac(vec![33])
    })
    .await;
    connect(&server, Some("s3cret"), Some("alice"))
        .await
        .disconnect()
        .await;
    assert_eq!(apple_login(&server), Some(AppleLogin::RsaPassword));
}

#[tokio::test]
async fn the_srp_login_sends_its_first_message_with_the_type_byte() {
    // The mock reads the type byte and message 1 together, as a Mac does.
    let server = start(mac(vec![30, 36])).await;
    let backend = connect(&server, Some("s3cret"), Some("alice")).await;
    assert_eq!(pixel(&backend.frame().unwrap(), 3, 2), [48, 32, 128]);
    assert!(
        backend.describe().contains(ENCRYPTED_SRP),
        "{}",
        backend.describe()
    );
    assert_eq!(apple_login(&server), Some(AppleLogin::Srp));
    backend.disconnect().await;
}

#[tokio::test]
async fn apple_logins_refuse_a_wrong_password() {
    for (security, login) in [
        (vec![30, 33, 36, 35], AppleLogin::RsaSrp),
        (vec![30, 33, 35], AppleLogin::RsaPassword),
        (vec![30, 36], AppleLogin::Srp),
    ] {
        let server = start(mac(security)).await;
        let backend = VncBackend::new(&endpoint(&server, Some("nope"), Some("alice"))).unwrap();
        let error = backend.connect().await.err().expect("rejected");
        assert!(matches!(error, Error::AuthFailed(_)), "{error}");
        assert_eq!(apple_login(&server), Some(login), "{login:?}");
    }
}

#[tokio::test]
async fn apple_logins_refuse_a_server_whose_proof_does_not_match() {
    // Something posing as the Mac answers a correct proof with a wrong one.
    for security in [vec![33, 36], vec![36]] {
        let server = start(ServerConfig {
            forges_proof: true,
            ..mac(security.clone())
        })
        .await;
        let error = connect_error(&endpoint(&server, Some("s3cret"), Some("alice"))).await;
        let text = error.to_string();
        assert!(
            text.contains("the server's SRP proof does not match"),
            "{security:?}: {text}"
        );
    }
}

#[tokio::test]
async fn rsa_pin_accepts_only_the_pinned_key() {
    let pin = test_key_pin();
    // Each mock takes one connection.
    let device = |server: &MockServer, password: &str, pin: &str| {
        with(
            endpoint(server, Some(password), Some("alice")),
            "rsa-pin",
            pin,
        )
    };

    // The right pin connects; SRP runs inside the envelope because 36 is offered.
    let server = start(mac(vec![30, 33, 36, 2])).await;
    connect_endpoint(&device(&server, "s3cret", &pin))
        .await
        .disconnect()
        .await;
    assert_eq!(apple_login(&server), Some(AppleLogin::RsaSrp));

    // The same pin for the login's other form, where the key is all it has: SRP
    // proves the server in the first form, nothing does in this one.
    let plain = start(mac(vec![30, 33])).await;
    connect_endpoint(&device(&plain, "s3cret", &pin))
        .await
        .disconnect()
        .await;
    assert_eq!(apple_login(&plain), Some(AppleLogin::RsaPassword));

    // A pin that differs in one digit is refused and names the key the server presented.
    let mut other = pin.clone();
    other.replace_range(
        7..8,
        if pin.starts_with("sha256:0") {
            "1"
        } else {
            "0"
        },
    );
    let server = start(mac(vec![30, 33, 36, 2])).await;
    let error = connect_error(&device(&server, "s3cret", &other)).await;
    let text = error.to_string();
    assert!(matches!(error, Error::AuthFailed(_)), "{text}");
    assert!(
        text.contains(&format!(
            "the server's RSA key does not match rsa-pin: the server presented {pin}"
        )),
        "{text}"
    );
    // Refused before any credential left: no login reached the mock.
    assert_eq!(apple_login(&server), None, "{:?}", server.log());

    // Another encoding of the same key is another fingerprint.
    let spki = start(ServerConfig {
        spki_key: true,
        ..mac(vec![33])
    })
    .await;
    let error = connect_error(&device(&spki, "s3cret", &pin))
        .await
        .to_string();
    assert!(error.contains("does not match rsa-pin"), "{error}");

    // The password is still checked under the pinned key.
    let server = start(mac(vec![30, 33, 36, 2])).await;
    let error = connect_error(&device(&server, "nope", &pin)).await;
    assert!(matches!(error, Error::AuthFailed(_)), "{error}");
    assert!(!error.to_string().contains("rsa-pin"), "{error}");

    // A pin is a statement about the server's key, so a server without the RSA login
    // is refused rather than connected to another way.
    let no_rsa = start(mac(vec![30, 2])).await;
    let error = connect_error(&device(&no_rsa, "s3cret", &pin))
        .await
        .to_string();
    assert!(
        error.contains(
            "rsa-pin is set, which only Apple's RSA login (security type 33) can check; this connection would use Apple Remote Desktop authentication",
        ),
        "{error}"
    );
}

#[tokio::test]
async fn rsa_pin_needs_the_rsa_login_and_an_account() {
    let pin = test_key_pin();
    let server = start(mac(vec![30, 33, 36])).await;
    let account = || endpoint(&server, Some("s3cret"), Some("alice"));
    // Only Apple's RSA login reads the server's key, and it is an account login.
    for (device, expected) in [
        (
            with(endpoint(&server, None, None), "rsa-pin", pin.as_str()),
            "rsa-pin needs a user name and a password: Apple's RSA login is an account login",
        ),
        (
            with(with(account(), "security", "ard"), "rsa-pin", pin.as_str()),
            "rsa-pin needs security=rsa or auto; security=ard never reads the server's RSA key",
        ),
        (
            with(with(account(), "security", "srp"), "rsa-pin", pin.as_str()),
            "security=srp never reads the server's RSA key",
        ),
        (
            with(account(), "rsa-pin", "sha256:zz"),
            "rsa-pin must look like sha256:",
        ),
    ] {
        let error = VncBackend::new(&device)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(error.contains(expected), "want {expected:?}, got {error}");
    }
    // With an account, the pin is for `security=rsa` and for `auto`, which takes the
    // RSA login first.
    VncBackend::new(&with(account(), "rsa-pin", &pin)).unwrap();
    VncBackend::new(&with(with(account(), "security", "rsa"), "rsa-pin", &pin)).unwrap();
}

#[tokio::test]
async fn apple_logins_are_chosen_in_screen_sharings_order() {
    // What the server offers, the device's user name and password, its `security`
    // option, and what `describe()` must then say.
    type Case<'a> = (
        Vec<u8>,
        Option<&'a str>,
        Option<&'a str>,
        Option<&'a str>,
        &'a str,
    );
    let cases: [Case; 14] = [
        (
            vec![30, 33, 36, 35],
            Some("alice"),
            Some("s3cret"),
            None,
            "Apple RSA authentication",
        ),
        (
            vec![30, 33, 35],
            Some("alice"),
            Some("s3cret"),
            None,
            "Apple RSA authentication",
        ),
        (
            vec![30, 36],
            Some("alice"),
            Some("s3cret"),
            None,
            "Apple SRP authentication",
        ),
        // Without the new types the order is what it always was.
        (
            vec![30, 2],
            Some("alice"),
            Some("s3cret"),
            None,
            "Apple Remote Desktop authentication",
        ),
        (
            vec![2, 30, 33, 36],
            None,
            Some("s3cret"),
            None,
            "VNC Authentication",
        ),
        (vec![1, 33, 36], None, None, None, "no authentication"),
        (
            vec![30, 33, 36],
            Some("alice"),
            Some("s3cret"),
            Some("ard"),
            "Apple Remote Desktop authentication",
        ),
        (
            vec![33, 36],
            Some("alice"),
            Some("s3cret"),
            Some("rsa"),
            "Apple RSA authentication",
        ),
        (
            vec![33, 2],
            Some("alice"),
            Some("s3cret"),
            Some("rsa"),
            "Apple RSA authentication",
        ),
        (
            vec![36, 30],
            Some("alice"),
            Some("s3cret"),
            Some("srp"),
            "Apple SRP authentication",
        ),
        (
            vec![2, 30, 33, 36],
            None,
            Some("s3cret"),
            Some("vnc"),
            "VNC Authentication",
        ),
        (
            vec![1, 33, 36],
            None,
            None,
            Some("none"),
            "no authentication",
        ),
        (
            vec![30],
            Some("alice"),
            Some("s3cret"),
            Some("rsa"),
            "configured for rsa",
        ),
        (
            vec![30],
            Some("alice"),
            Some("s3cret"),
            Some("srp"),
            "configured for srp",
        ),
    ];
    for (security, username, password, option, expected) in cases {
        let server = start(mac(security.clone())).await;
        let mut endpoint = endpoint(&server, password, username);
        if let Some(option) = option {
            endpoint.options.insert("security".into(), option.into());
        }
        let backend = VncBackend::new(&endpoint).unwrap();
        let outcome = backend.connect().await;
        let seen = match &outcome {
            Ok(()) => backend.describe(),
            Err(error) => error.to_string(),
        };
        assert!(
            seen.contains(expected),
            "{security:?} {:?} {:?}: {seen}",
            endpoint.username,
            endpoint.options
        );
        backend.disconnect().await;
    }
}

#[tokio::test]
async fn apple_logins_need_an_account() {
    let server = start(mac(vec![36, 33])).await;
    let error = connect_error(&with(
        endpoint(&server, Some("s3cret"), None),
        "security",
        "srp",
    ))
    .await
    .to_string();
    assert!(
        error.contains(
            "the server requires Apple SRP authentication but the device has no user name"
        ),
        "{error}"
    );
    let error = connect_error(&with(
        endpoint(&server, None, Some("alice")),
        "security",
        "srp",
    ))
    .await
    .to_string();
    assert!(
        error.contains(
            "the server requires Apple SRP authentication but the device has no password"
        ),
        "{error}"
    );
}

/// Checks that the published frame shows `rows`, one eight-pixel row of `R, G, B` per index.
fn assert_rows(frame: &Frame, rows: &[Vec<u8>]) {
    for (y, row) in rows.iter().enumerate() {
        for x in 0..8 {
            assert_eq!(
                pixel(frame, x as u32, y as u32),
                [row[x * 3], row[x * 3 + 1], row[x * 3 + 2]],
                "pixel {x},{y}"
            );
        }
    }
}

#[tokio::test]
async fn tight_rectangles_decode_through_every_stream_and_filter() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let mut encoder = TightEncoder::new();
    let backend = connect(&server, None, None).await;
    // The first frame came as Raw: 128 bytes of pixels and a 12-byte rectangle header.
    assert_eq!(backend.traffic(), [(ENC_RAW, 1, 140)]);
    // Traffic is listed in the client's order of preference, where Tight comes before Raw.

    // One frame in four rectangles, a row each: every filter, and three of the four streams.
    let rows: Vec<Vec<u8>> = (0..4).map(tight_row).collect();
    let data = [
        encoder.rectangle(&rows[0], 8, TIGHT_COPY, 0, false),
        encoder.rectangle(&tight_checker(), 8, TIGHT_PALETTE, 1, false),
        encoder.rectangle(&rows[2], 8, TIGHT_GRADIENT, 2, false),
        encoder.fill([9, 8, 7]),
    ];
    let bytes: u64 = data.iter().map(|data| data.len() as u64 + 12).sum();

    server.send(Script::Rects(vec![
        rect(0, 0, 8, 1, ENC_TIGHT, data[0].clone()),
        rect(0, 1, 8, 1, ENC_TIGHT, data[1].clone()),
        rect(0, 2, 8, 1, ENC_TIGHT, data[2].clone()),
        rect(0, 3, 8, 1, ENC_TIGHT, data[3].clone()),
    ]));
    let generation = backend.frame().unwrap().generation;
    let frame = backend
        .frame_after(generation, Duration::from_secs(5))
        .await
        .unwrap();
    let frame = match frame {
        Some(frame) => frame,
        None => panic!("update delivered: {:?}", backend.last_error()),
    };
    assert_rows(
        &frame,
        &[
            rows[0].clone(),
            tight_checker(),
            rows[2].clone(),
            [9, 8, 7].repeat(8),
        ],
    );
    assert_eq!(
        backend.traffic(),
        [(ENC_TIGHT, 4, bytes), (ENC_RAW, 1, 140)]
    );

    // Another frame: stream 0 is reset first, stream 1 gets its first zlib chunk, stream 2
    // is left alone and stream 3 is used for the first time.
    let next: Vec<Vec<u8>> = (4..8).map(tight_row).collect();
    let palette = next[2].clone();
    let data = [
        encoder.rectangle(&next[0], 8, TIGHT_COPY, 0, true),
        encoder.rectangle(&next[1], 8, TIGHT_COPY, 1, false),
        encoder.rectangle(&palette, 8, TIGHT_PALETTE, 2, false),
        encoder.rectangle(&next[3], 8, TIGHT_GRADIENT, 3, false),
    ];
    let more: u64 = data.iter().map(|data| data.len() as u64 + 12).sum();
    server.send(Script::Rects(vec![
        rect(0, 0, 8, 1, ENC_TIGHT, data[0].clone()),
        rect(0, 1, 8, 1, ENC_TIGHT, data[1].clone()),
        rect(0, 2, 8, 1, ENC_TIGHT, data[2].clone()),
        rect(0, 3, 8, 1, ENC_TIGHT, data[3].clone()),
    ]));
    let generation = backend.frame().unwrap().generation;
    let frame = backend
        .frame_after(generation, Duration::from_secs(5))
        .await
        .unwrap()
        .expect("update delivered");
    assert_rows(&frame, &next);
    assert_eq!(
        backend.traffic(),
        [(ENC_TIGHT, 8, bytes + more), (ENC_RAW, 1, 140)]
    );
    backend.disconnect().await;
}

#[tokio::test]
async fn broken_tight_rectangles_end_the_session_with_a_reason() {
    let chunk = TightEncoder::new().rectangle(&[1u8; 12], 2, TIGHT_COPY, 0, false);
    let mut lying = chunk.clone();
    lying[2] += 1;
    lying.push(0xff);
    for (data, size, reason) in [
        // More colours in the palette than the rectangle has pixels.
        (
            vec![0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1],
            (2, 1),
            "Tight palette of 3 colours in a 2x1 rectangle",
        ),
        // JPEG, which this client never asks a quality level for.
        (vec![0x90, 0], (2, 2), "JPEG in a Tight rectangle"),
        // A compressed length that does not match its chunk.
        (lying, (2, 2), "Tight zlib stream 0 is corrupt"),
    ] {
        let server = start(ServerConfig {
            security: vec![1],
            ..ServerConfig::default()
        })
        .await;
        let backend = connect(&server, None, None).await;
        server.send(Script::Bytes(update(&[rect(
            0, 0, size.0, size.1, ENC_TIGHT, data,
        )])));
        tokio::time::timeout(Duration::from_secs(5), backend.wait_until_closed())
            .await
            .expect("closes");
        let error = backend.last_error().expect("an error").to_string();
        assert!(error.contains(reason), "{error}");
    }

    // Truncated input: the rectangle promises 127 compressed bytes, and the wire ends.
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let backend = connect(&server, None, None).await;
    server.send(Script::Bytes(update(&[rect(
        0,
        0,
        2,
        2,
        ENC_TIGHT,
        vec![0x40, 0, 80],
    )])));
    server.send(Script::Close);
    tokio::time::timeout(Duration::from_secs(5), backend.wait_until_closed())
        .await
        .expect("closes");
    assert!(
        matches!(backend.last_error(), Some(Error::ConnectionClosed(_))),
        "{:?}",
        backend.last_error()
    );
}

#[tokio::test]
async fn the_encodings_option_decides_what_is_advertised() {
    let server = start(ServerConfig {
        security: vec![1],
        ..ServerConfig::default()
    })
    .await;
    let mut device = endpoint(&server, None, None);
    device
        .options
        .insert("encodings".into(), "tight, raw".into());
    let backend = VncBackend::new(&device).unwrap();
    backend.connect().await.expect("connect");
    assert_eq!(
        server.log()[0],
        Logged::Encodings(vec![
            ENC_TIGHT,
            ENC_RAW,
            ENC_DESKTOP_SIZE,
            ENC_EXT_DESKTOP_SIZE,
            ENC_LAST_RECT,
            ENC_EXT_CLIPBOARD,
        ])
    );
    backend.disconnect().await;
    let error = VncBackend::new(&with(device, "encodings", "jpeg"))
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(
        error.contains(
            "unknown vnc encoding \"jpeg\" (zrle, tight, hextile, copyrect, zlib or raw)"
        ),
        "{error}"
    );
}

#[tokio::test]
async fn the_diffie_hellman_login_stays_in_the_clear_and_says_so() {
    let server = start(mac(vec![30, 33, 36])).await;
    let device = with(
        endpoint(&server, Some("s3cret"), Some("alice")),
        "security",
        "ard",
    );
    let backend = connect_endpoint(&device).await;
    assert!(
        backend.describe().contains(
            "Apple Remote Desktop authentication, no session encryption (Diffie-Hellman login))"
        ),
        "{}",
        backend.describe()
    );
    // Nothing asked for the record layer, and input and updates go on in the clear.
    backend
        .input(&[InputEvent::Move { x: 2, y: 1 }])
        .await
        .unwrap();
    wait_until(|| {
        server
            .log()
            .iter()
            .any(|entry| matches!(entry, Logged::Pointer { x: 2, y: 1, .. }))
    })
    .await;
    assert!(
        server
            .log()
            .iter()
            .all(|entry| !matches!(entry, Logged::SetEncryption(_)))
    );
    backend.disconnect().await;
}

#[tokio::test]
async fn encryption_off_leaves_an_rsa_session_in_the_clear_and_says_so() {
    let server = start(mac(vec![33, 36])).await;
    let device = with(
        endpoint(&server, Some("s3cret"), Some("alice")),
        "encryption",
        "off",
    );
    let backend = connect_endpoint(&device).await;
    assert!(
        backend
            .describe()
            .contains("Apple RSA authentication, no session encryption (encryption=off))"),
        "{}",
        backend.describe()
    );
    assert_eq!(pixel(&backend.frame().unwrap(), 3, 2), [48, 32, 128]);
    backend
        .input(&[InputEvent::Move { x: 2, y: 1 }])
        .await
        .unwrap();
    wait_until(|| {
        server
            .log()
            .iter()
            .any(|entry| matches!(entry, Logged::Pointer { x: 2, y: 1, .. }))
    })
    .await;
    assert!(
        server
            .log()
            .iter()
            .all(|entry| !matches!(entry, Logged::SetEncryption(_)))
    );
    backend.disconnect().await;
    // Anything but `required` or `off` is refused when the backend is built.
    let error = VncBackend::new(&with(
        endpoint(&server, None, None),
        "encryption",
        "sometimes",
    ))
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(
        error.contains("unknown vnc encryption option \"sometimes\" (required or off)"),
        "{error}"
    );
}

#[tokio::test]
async fn a_server_that_does_not_confirm_encryption_ends_the_session() {
    let server = start(ServerConfig {
        rekey: Rekey::Never,
        ..mac(vec![33, 36])
    })
    .await;
    let backend = VncBackend::new(&endpoint(&server, Some("s3cret"), Some("alice"))).unwrap();
    let error = backend.connect().await.err().expect("refused");
    assert!(matches!(error, Error::Timeout(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("timed out waiting for session encryption to start"),
        "{error}"
    );
    // The mock saw the two switches and nothing else: no encodings, no frame request and
    // no frame went on in the clear.
    let log = server.log();
    assert_eq!(
        log.iter()
            .filter(|entry| matches!(entry, Logged::SetEncryption(_)))
            .count(),
        2
    );
    assert!(
        log.iter()
            .all(|entry| matches!(entry, Logged::AppleLogin(_) | Logged::SetEncryption(_))),
        "{log:?}"
    );
    // Nothing was drawn: the framebuffer is still the blank one from the handshake.
    assert_eq!(backend.frame().unwrap().generation, 0);
    assert!(backend.traffic().is_empty());
}

#[tokio::test]
async fn records_that_do_not_verify_end_the_session() {
    let server = start(mac(vec![33, 36])).await;
    let backend = connect(&server, Some("s3cret"), Some("alice")).await;
    let shown = backend.frame().unwrap().generation;
    // A record sealed with other keys, as something between the two would send after a
    // rekey of its own: the checksum does not check out and the session ends.
    let other = record::RecordKeys::new([7; 16], [9; 16]);
    let mut wire = Vec::new();
    record::Sealer::new(other).seal(b"a frame that is not the Mac's", &mut wire);
    server.send(Script::Wire(wire));
    tokio::time::timeout(Duration::from_secs(5), backend.wait_until_closed())
        .await
        .expect("closes");
    let error = backend.last_error().expect("an error").to_string();
    assert!(error.contains("checksum mismatch in record 1"), "{error}");
    // The last frame stays what it was, and nothing more is asked for.
    assert_eq!(backend.frame().unwrap().generation, shown);
    assert!(backend.refresh(Duration::from_secs(1)).await.is_err());
}

#[tokio::test]
async fn a_rekey_wrapped_for_another_key_ends_the_session_without_a_frame() {
    // The rekey carries no proof of its own, so a wrong wrap key only shows once the
    // records do not check out: the session ends either way, before anything is shown.
    let server = start(ServerConfig {
        rekey: Rekey::Miswrapped,
        ..mac(vec![36])
    })
    .await;
    let backend = VncBackend::new(&endpoint(&server, Some("s3cret"), Some("alice"))).unwrap();
    let error = backend.connect().await.err().expect("refused");
    assert!(
        matches!(
            error,
            Error::ConnectionClosed(_) | Error::Io(_) | Error::Protocol(_)
        ),
        "{error}"
    );
    assert_eq!(backend.frame().unwrap().generation, 0);
    assert!(backend.traffic().is_empty());
}

#[tokio::test]
async fn anything_but_records_after_the_rekey_ends_the_session() {
    for (wire, expected) in [
        // A length that is not a whole block.
        (vec![0, 5, 0, 0, 0], "record of 5 bytes"),
        // A frame in the clear: its first two bytes read as a record of length 0.
        (vec![0, 0, 0, 1, 0, 0], "record of 0 bytes"),
    ] {
        let server = start(mac(vec![33, 36])).await;
        let backend = connect(&server, Some("s3cret"), Some("alice")).await;
        let shown = backend.frame().unwrap().generation;
        // The mock stays up: the refusal itself must end the session, and the client hangs
        // up. (Closing the socket here as well would race the refusal: a socket closed with
        // data of ours unread on the mock side reaches Windows as a reset, which discards
        // the bytes the error text is about.)
        server.send(Script::Wire(wire.clone()));
        tokio::time::timeout(Duration::from_secs(5), backend.wait_until_closed())
            .await
            .expect("closes");
        let error = backend.last_error().expect("an error").to_string();
        assert!(error.contains(expected), "{wire:?}: {error}");
        // The last frame stays what it was, and no request goes on in the clear.
        assert_eq!(backend.frame().unwrap().generation, shown);
        assert!(
            backend.refresh(Duration::from_secs(1)).await.is_err(),
            "{wire:?}"
        );
    }

    // A record that does not arrive whole is waited for; the stream ending inside one ends
    // the session. Only the kind is checked: the mock closes its socket with answers of ours
    // unread, which Windows turns into a reset before the end-of-file could be read.
    let server = start(mac(vec![33, 36])).await;
    let backend = connect(&server, Some("s3cret"), Some("alice")).await;
    server.send(Script::Wire(vec![0, 32, 1, 2, 3]));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(backend.last_error().is_none(), "waits for the rest");
    server.send(Script::Close);
    tokio::time::timeout(Duration::from_secs(5), backend.wait_until_closed())
        .await
        .expect("closes");
    assert!(
        matches!(backend.last_error(), Some(Error::ConnectionClosed(_))),
        "{:?}",
        backend.last_error()
    );
}

#[tokio::test]
async fn status_notices_are_stepped_over_in_and_out_of_the_record_layer() {
    // A Mac may send one in the clear between the switches and the rekey, and sends its
    // heartbeat inside the record layer.
    let server = start(ServerConfig {
        status_before_rekey: true,
        ..mac(vec![36])
    })
    .await;
    let backend = connect(&server, Some("s3cret"), Some("alice")).await;
    assert!(backend.describe().contains(ENCRYPTED_SRP));
    server.send(Script::Bytes(vec![0x14, 0, 0, 4, 0, 1, 0, 4]));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(backend.last_error().is_none(), "still connected");
    backend
        .refresh(Duration::from_secs(5))
        .await
        .expect("the session is still up");
    backend.disconnect().await;
}
