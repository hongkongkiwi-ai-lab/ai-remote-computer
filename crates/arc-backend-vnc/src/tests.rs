//! End-to-end protocol tests against an in-process RFB server.
//!
//! The mock speaks RFB 3.8 on a loopback socket, logs every client message and
//! lets a test queue rectangles in any encoding. Like a real server it only
//! answers an incremental request once something changed.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes::cipher::{Array, BlockCipherDecrypt, KeyInit};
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use crate::auth::vnc_auth_response;
use crate::client::VncBackend;
use crate::rfb::{
    CLIP_ACTION_CAPS, CLIP_ACTION_NOTIFY, CLIP_ACTION_PROVIDE, CLIP_ACTION_REQUEST,
    CLIP_FORMAT_TEXT, ENC_COPYRECT, ENC_DESKTOP_SIZE, ENC_EXT_CLIPBOARD, ENC_EXT_DESKTOP_SIZE,
    ENC_HEXTILE, ENC_LAST_RECT, ENC_RAW, ENC_ZLIB, ENC_ZRLE, MASK_LEFT, MASK_RIGHT, MASK_WHEEL_UP,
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
    /// Send raw bytes right away.
    Bytes(Vec<u8>),
    /// Announce a DesktopSize pseudo-rectangle and switch the full-frame size.
    Resize(u16, u16),
    /// Same through ExtendedDesktopSize with one screen.
    ResizeExtended(u16, u16),
    /// Replace the screen content used for full frames.
    Screen(Vec<u8>),
    Close,
}

#[derive(Debug, Default)]
struct ServerConfig {
    security: Vec<u8>,
    password: Option<Vec<u8>>,
    reject_reason: Option<String>,
    /// `(username, password)` accepted by ARD authentication.
    ard: Option<(String, String)>,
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
    let mut shared = [0u8; 1];
    stream.read_exact(&mut shared).await.unwrap();

    let (mut width, mut height) = (W, H);
    let mut screen = pattern(W, H);
    let mut init = [W.to_be_bytes(), H.to_be_bytes()].concat();
    // A 16-bpp server format, to prove the client overrides it with its own.
    init.extend_from_slice(&[16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0]);
    init.extend_from_slice(&4u32.to_be_bytes());
    init.extend_from_slice(b"mock");
    stream.write_all(&init).await.unwrap();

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
                    if stream.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Some(Script::Rects(rects)) => {
                    queued.extend(rects);
                    if incremental_pending {
                        incremental_pending = false;
                        let rects: Vec<TestRect> = queued.drain(..).collect();
                        if stream.write_all(&update(&rects)).await.is_err() {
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
                    if stream.write_all(&bytes).await.is_err() {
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
                    if stream.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
            },
            kind = stream.read_u8() => {
                let Ok(kind) = kind else { break; };
                let mut rest = [0u8; 1024];
                match kind {
                    0 => {
                        if stream.read_exact(&mut rest[..19]).await.is_err() {
                            break;
                        }
                    }
                    2 => {
                        if stream.read_exact(&mut rest[..3]).await.is_err() {
                            break;
                        }
                        let n = usize::from(u16::from_be_bytes([rest[1], rest[2]]));
                        if stream.read_exact(&mut rest[..n * 4]).await.is_err() {
                            break;
                        }
                        let list: Vec<i32> = rest[..n * 4].as_chunks::<4>().0.iter().map(|b| i32::from_be_bytes(*b)).collect();
                        push(Logged::Encodings(list.clone()));
                        if config.extended_clipboard && list.contains(&ENC_EXT_CLIPBOARD) {
                            let mut caps_body = (CLIP_ACTION_CAPS | CLIP_FORMAT_TEXT).to_be_bytes().to_vec();
                            caps_body.extend_from_slice(&(1u32 << 20).to_be_bytes());
                            let caps = cut_text_extended(&caps_body);
                            if stream.write_all(&caps).await.is_err() {
                                break;
                            }
                        }
                    }
                    3 => {
                        if stream.read_exact(&mut rest[..9]).await.is_err() {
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
                        if stream.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                    4 => {
                        // down-flag, two padding bytes, then a 32-bit keysym.
                        if stream.read_exact(&mut rest[..7]).await.is_err() {
                            break;
                        }
                        push(Logged::Key { down: rest[0] != 0, keysym: u32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]) });
                    }
                    5 => {
                        if stream.read_exact(&mut rest[..5]).await.is_err() {
                            break;
                        }
                        push(Logged::Pointer { mask: rest[0], x: u16::from_be_bytes([rest[1], rest[2]]), y: u16::from_be_bytes([rest[3], rest[4]]) });
                    }
                    6 => {
                        if stream.read_exact(&mut rest[..7]).await.is_err() {
                            break;
                        }
                        let raw = i32::from_be_bytes([rest[3], rest[4], rest[5], rest[6]]);
                        let mut data = vec![0u8; raw.unsigned_abs() as usize];
                        if stream.read_exact(&mut data).await.is_err() {
                            break;
                        }
                        push(if raw >= 0 { Logged::CutText(data) } else { Logged::CutTextExtended(data) });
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
    let backend = VncBackend::new(&endpoint(server, password, username)).unwrap();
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
        backend.describe().contains("RFB 3.8, VNC Authentication)"),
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
        backend.describe().contains("VNC Authentication)"),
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
