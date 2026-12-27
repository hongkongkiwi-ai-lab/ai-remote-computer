//! [`SessionBackend`] for VNC and macOS Screen Sharing.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use arc_core::Protocol;
use arc_core::SecretString;
use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::coords::Point;
use arc_core::error::{Error, Result};
use arc_core::frame::{Frame, buffer_len};
use arc_core::input::{ButtonState, InputEvent, PointerButton};
use async_trait::async_trait;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

use crate::apple;
use crate::auth::{self, Authentication, RfbVersion, SecurityPreference, SecurityType};
use crate::decode::{self, RectSink};
use crate::keysym;
use crate::record::{self, Encryption};
use crate::rfb::{
    CLIENT_FORMAT, CLIP_ACTION_CAPS, CLIP_ACTION_NOTIFY, CLIP_ACTION_PROVIDE, CLIP_ACTION_REQUEST,
    CLIP_FORMAT_TEXT, ClientMsg, ENC_COPYRECT, ENC_CURSOR, ENC_DESKTOP_SIZE, ENC_EXT_DESKTOP_SIZE,
    ENC_HEXTILE, ENC_LAST_RECT, ENC_RAW, ENC_TIGHT, ENC_ZLIB, ENC_ZRLE, MASK_LEFT, MASK_MIDDLE,
    MASK_RIGHT, MASK_WHEEL_DOWN, MASK_WHEEL_LEFT, MASK_WHEEL_RIGHT, MASK_WHEEL_UP,
    MAX_FRAMEBUFFER_PIXELS, MSG_APPLE_MISC_STATUS, MSG_BELL, MSG_FRAMEBUFFER_UPDATE,
    MSG_SERVER_CUT_TEXT, MSG_SET_COLOUR_MAP_ENTRIES, PIXEL_ENCODINGS, PixelFormat, Reader,
    client_encodings_with_cursor, parse_encodings,
};
use crate::tight::Tight;
use crate::tls;
use crate::ws;

/// Longest wait for the remote to deliver a complete frame after a request.
const FRAME_TIMEOUT: Duration = Duration::from_secs(15);
/// Clipboard text larger than this is ignored.
const CLIPBOARD_MAX_TEXT: usize = 4 << 20;
/// Unsolicited clipboard pushes we let the server send (bytes).
const ADVERTISED_CLIPBOARD_MAX: u32 = 1 << 20;
/// Wheel notches accepted in one input batch.
const MAX_WHEEL_NOTCHES: i32 = 200;

/// Decoded cursor pseudo-encoding (RFB encoding `-239`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorShape {
    pub hotspot_x: u16,
    pub hotspot_y: u16,
    pub width: u16,
    pub height: u16,
    /// RGBA8888 pixels with alpha set from the 1-bit transparency bitmask.
    pub rgba: Vec<u8>,
}

pub struct Shared {
    pub fb: Mutex<Framebuffer>,
    /// Bumped for every published frame.
    pub generation: watch::Sender<u64>,
    /// Bumped whenever a FramebufferUpdate finishes.
    pub updates: watch::Sender<u64>,
    pub clipboard: watch::Sender<Option<Arc<String>>>,
    /// Latest server cursor shape if encoding `-239` was sent.
    pub cursor: Mutex<Option<CursorShape>>,
    /// `Some` once the connection has ended.
    pub closed: watch::Sender<Option<Error>>,
    pub clipboard_caps: Mutex<ClipboardCaps>,
    pub writer: AsyncMutex<Option<SessionWriter>>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ClipboardCaps {
    /// The server answered our advertisement, so it speaks the extended format.
    supported: bool,
    text: bool,
}

pub struct Framebuffer {
    width: u32,
    height: u32,
    /// Pixels being decoded into; swapped with the published frame after every update.
    back: Arc<[u8]>,
    published: Option<Arc<Frame>>,
    generation: u64,
    /// Frame area received since the last full request (or the last completed full frame).
    covered: u64,
    /// How many times the remote delivered a complete frame.
    full_frames: u64,
    /// Update requests sent but not yet answered.
    requests_outstanding: u8,
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Result<Self> {
        let blank: Arc<[u8]> = Arc::from(vec![0u8; buffer_len(width, height)?]);
        Ok(Self {
            width,
            height,
            back: Arc::from(vec![0u8; blank.len()]),
            published: Some(Arc::new(Frame::new(width, height, 0, blank)?)),
            generation: 0,
            covered: 0,
            full_frames: 0,
            requests_outstanding: 0,
        })
    }

    fn total_area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }

    fn stride(&self) -> usize {
        self.width as usize * 4
    }

    fn decode_buffer(&mut self) -> Result<&mut [u8]> {
        Arc::get_mut(&mut self.back)
            .ok_or_else(|| Error::Backend("frame scratch buffer is still in use".into()))
    }

    /// Publishes the decoded pixels as the newest frame.
    ///
    /// Incremental updates are decoded on top of the current frame, so the
    /// decode buffer must keep holding the newest pixels. When nobody else holds
    /// the published frame its pixels are updated in place; otherwise a new frame
    /// takes the decoded buffer and the decode buffer is refilled with a copy.
    fn publish(&mut self) {
        self.generation += 1;
        if let Some(frame) = self.published.as_mut().and_then(Arc::get_mut)
            && let Some(buffer) = Arc::get_mut(&mut frame.pixels)
        {
            buffer.copy_from_slice(&self.back);
            frame.generation = self.generation;
            frame.captured_at = SystemTime::now();
            return;
        }
        let fresh: Arc<[u8]> = Arc::from(vec![0u8; self.back.len()]);
        let pixels = std::mem::replace(&mut self.back, fresh);
        if let Some(buffer) = Arc::get_mut(&mut self.back) {
            buffer.copy_from_slice(&pixels);
        }
        self.published = Some(Arc::new(Frame {
            width: self.width,
            height: self.height,
            generation: self.generation,
            captured_at: SystemTime::now(),
            pixels,
        }));
    }
}

fn lock<'a, T>(mutex: &'a Mutex<T>, what: &str) -> Result<MutexGuard<'a, T>> {
    mutex
        .lock()
        .map_err(|_| Error::Backend(format!("{what} lock poisoned")))
}

impl Shared {
    fn lock_fb(&self) -> Result<MutexGuard<'_, Framebuffer>> {
        lock(&self.fb, "framebuffer")
    }

    async fn send_many(&self, msgs: &[ClientMsg]) -> Result<()> {
        if msgs.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(msgs.len() * 16);
        for msg in msgs {
            msg.encode(&mut buf);
        }
        let mut writer = self.writer.lock().await;
        writer
            .as_mut()
            .ok_or_else(|| Error::NotConnected("disconnected".into()))?
            .send(&buf)
            .await
            .map_err(Error::from_io)
    }

    /// Asks for a complete, non-incremental frame. Returns the number of full
    /// frames delivered so far; [`Shared::wait_full`] resolves once that grows.
    async fn request_full(&self) -> Result<u64> {
        let (width, height, delivered) = {
            let mut fb = self.lock_fb()?;
            fb.covered = 0;
            fb.requests_outstanding = fb.requests_outstanding.saturating_add(1);
            (fb.width as u16, fb.height as u16, fb.full_frames)
        };
        self.send_many(&[ClientMsg::UpdateRequest {
            incremental: false,
            width,
            height,
        }])
        .await?;
        Ok(delivered)
    }

    /// Waits until the remote has delivered a complete frame since `baseline`.
    async fn wait_full(&self, baseline: u64, timeout: Duration) -> Result<()> {
        let mut updates = self.updates.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let fb = self.lock_fb()?;
                if fb.full_frames > baseline {
                    return Ok(());
                }
            }
            if let Some(error) = self.closed.borrow().clone() {
                return Err(Error::ConnectionClosed(format!(
                    "no frame from the server: {error}"
                )));
            }
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero() {
                return Err(Error::Timeout(
                    "a complete frame from the VNC server".into(),
                ));
            }
            let _ = tokio::time::timeout(budget, updates.changed()).await;
        }
    }

    fn blit(&self, x: usize, y: usize, width: usize, height: usize, rgba: &[u8]) -> Result<()> {
        let mut fb = self.lock_fb()?;
        let stride = fb.stride();
        let row_len = width * 4;
        let buf = fb.decode_buffer()?;
        for (row, src) in rgba.chunks_exact(row_len).take(height).enumerate() {
            let start = (y + row) * stride + x * 4;
            let dst = buf
                .get_mut(start..start + row_len)
                .ok_or_else(|| Error::Protocol("rectangle lies outside the framebuffer".into()))?;
            dst.copy_from_slice(src);
        }
        Ok(())
    }

    fn copy_rect(
        &self,
        sx: usize,
        sy: usize,
        dx: usize,
        dy: usize,
        width: usize,
        height: usize,
    ) -> Result<()> {
        let mut fb = self.lock_fb()?;
        let (fw, fh, stride) = (fb.width as usize, fb.height as usize, fb.stride());
        let outside = sx.saturating_add(width) > fw
            || sy.saturating_add(height) > fh
            || dx.saturating_add(width) > fw
            || dy.saturating_add(height) > fh;
        if outside {
            return Err(Error::Protocol(
                "CopyRect rectangle lies outside the framebuffer".into(),
            ));
        }
        let buf = fb.decode_buffer()?;
        let row_len = width * 4;
        // Copy away from the overlap so overlapping regions do not smear.
        let bottom_up = sy < dy;
        for i in 0..height {
            let row = if bottom_up { height - 1 - i } else { i };
            let src = (sy + row) * stride + sx * 4;
            let dst = (dy + row) * stride + dx * 4;
            buf.copy_within(src..src + row_len, dst);
        }
        Ok(())
    }

    /// Resizes the framebuffer. Returns `true` when the size actually changed.
    fn resize(&self, width: u32, height: u32) -> Result<bool> {
        let mut fb = self.lock_fb()?;
        if (width, height) == (fb.width, fb.height) {
            return Ok(false);
        }
        if width == 0
            || height == 0
            || u64::from(width) * u64::from(height) > MAX_FRAMEBUFFER_PIXELS
        {
            return Err(Error::Protocol(format!(
                "server announced an unsupported framebuffer size {width}x{height}"
            )));
        }
        let delivered = fb.full_frames;
        *fb = Framebuffer::new(width, height)?;
        fb.full_frames = delivered;
        fb.publish();
        Ok(true)
    }

    pub async fn handle_update<R: AsyncReadExt + Unpin>(
        &self,
        reader: &mut Reader<R>,
        streams: &mut ZlibStreams,
        scratch: &mut Scratch,
        traffic: &Traffic,
    ) -> Result<()> {
        let _padding = reader.u8().await?;
        let count = reader.u16().await?;
        let mut area = 0u64;
        let mut changed = false;
        let mut resized = false;
        for _ in 0..count {
            let start = reader.consumed();
            let x = usize::from(reader.u16().await?);
            let y = usize::from(reader.u16().await?);
            let width = usize::from(reader.u16().await?);
            let height = usize::from(reader.u16().await?);
            let encoding = reader.i32().await?;
            if std::env::var_os("ARC_DEBUG_HANDSHAKE").is_some() {
                eprintln!("RECT {x},{y} {width}x{height} enc {encoding}");
            }
            if encoding == ENC_LAST_RECT {
                break;
            }
            if encoding == ENC_DESKTOP_SIZE {
                resized |= self.resize(width as u32, height as u32)?;
                continue;
            }
            // ExtendedDesktopSize: screen count, padding, then 16 bytes per screen.
            // The rectangle itself carries the new framebuffer size, and it is
            // also sent in answer to a non-incremental request, so only ask for
            // a full frame again when the size really changed (RFC 6143 §7.8.4).
            if encoding == ENC_EXT_DESKTOP_SIZE {
                let screens = reader.u8().await?;
                reader.skip(3 + 16 * usize::from(screens)).await?;
                resized |= self.resize(width as u32, height as u32)?;
                continue;
            }
            // Cursor pseudo-encoding (-239): x/y hold hotspot, width/height hold cursor size.
            // Payload is w*h pixels in CLIENT_FORMAT followed by ceil(w/8)*h bitmask bytes.
            if encoding == ENC_CURSOR {
                let pixel_bytes = width
                    .saturating_mul(height)
                    .saturating_mul(CLIENT_FORMAT.bytes_per_pixel());
                let mask_stride = width.div_ceil(8);
                let mask_bytes = mask_stride.saturating_mul(height);
                if width > 512 || height > 512 {
                    return Err(Error::Protocol(format!(
                        "cursor pseudo-encoding too large: {width}x{height}"
                    )));
                }
                let mut pixels = vec![0u8; pixel_bytes];
                reader.exact(&mut pixels).await?;
                let mut mask = vec![0u8; mask_bytes];
                reader.exact(&mut mask).await?;
                for row in 0..height {
                    for col in 0..width {
                        let bit = (mask[row * mask_stride + col / 8] >> (7 - (col % 8))) & 1;
                        let idx = (row * width + col) * 4;
                        if idx + 3 < pixels.len() {
                            pixels[idx + 3] = if bit == 1 { 255 } else { 0 };
                        }
                    }
                }
                if let Ok(mut cursor) = self.cursor.lock() {
                    *cursor = Some(CursorShape {
                        hotspot_x: x as u16,
                        hotspot_y: y as u16,
                        width: width as u16,
                        height: height as u16,
                        rgba: pixels,
                    });
                }
                continue;
            }
            let (fb_w, fb_h) = {
                let fb = self.lock_fb()?;
                (fb.width as usize, fb.height as usize)
            };
            if x.saturating_add(width) > fb_w || y.saturating_add(height) > fb_h {
                return Err(Error::Protocol(format!(
                    "rectangle at {x},{y} of size {width}x{height} lies outside the {fb_w}x{fb_h} framebuffer"
                )));
            }
            if width == 0 || height == 0 {
                continue;
            }
            let expected = width * height * 4;
            match encoding {
                ENC_RAW => {
                    scratch.rect.resize(expected, 0);
                    decode::raw_from_stream(reader, &mut scratch.rect, CLIENT_FORMAT).await?;
                    self.blit(x, y, width, height, &scratch.rect)?;
                }
                ENC_COPYRECT => {
                    let sx = usize::from(reader.u16().await?);
                    let sy = usize::from(reader.u16().await?);
                    self.copy_rect(sx, sy, x, y, width, height)?;
                }
                ENC_HEXTILE => {
                    scratch.rect.resize(expected, 0);
                    decode::hextile(
                        reader,
                        &mut RectSink::new(&mut scratch.rect, width, height, CLIENT_FORMAT)?,
                        CLIENT_FORMAT,
                    )
                    .await?;
                    self.blit(x, y, width, height, &scratch.rect)?;
                }
                ENC_ZLIB | ENC_ZRLE => {
                    let len = usize::try_from(reader.u32().await?)
                        .map_err(|_| Error::Protocol("zlib rectangle length overflow".into()))?;
                    reader.read_into(len, &mut scratch.wire).await?;
                    {
                        let stream = if encoding == ENC_ZLIB {
                            &mut streams.zlib
                        } else {
                            &mut streams.zrle
                        };
                        let tiles = width.div_ceil(64) * height.div_ceil(64);
                        let (minimum, bound) = if encoding == ENC_ZLIB {
                            (expected, expected)
                        } else {
                            (1, expected + tiles)
                        };
                        inflate(stream, &scratch.wire, &mut scratch.plain, minimum, bound)?;
                    }
                    scratch.rect.resize(expected, 0);
                    if encoding == ENC_ZLIB {
                        decode::raw_from_slice(&scratch.plain, &mut scratch.rect, CLIENT_FORMAT)?;
                    } else {
                        decode::zrle(
                            &scratch.plain,
                            &mut RectSink::new(&mut scratch.rect, width, height, CLIENT_FORMAT)?,
                            CLIENT_FORMAT,
                        )?;
                    }
                    self.blit(x, y, width, height, &scratch.rect)?;
                }
                ENC_TIGHT => {
                    scratch.rect.resize(expected, 0);
                    streams
                        .tight
                        .decode(
                            reader,
                            &mut RectSink::new(&mut scratch.rect, width, height, CLIENT_FORMAT)?,
                            CLIENT_FORMAT,
                        )
                        .await?;
                    self.blit(x, y, width, height, &scratch.rect)?;
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "server sent encoding {other}, which the client did not request"
                    )));
                }
            }
            traffic.record(encoding, reader.consumed() - start);
            area += (width * height) as u64;
            changed = true;
        }
        self.finish_update(area, changed, resized).await
    }

    async fn finish_update(&self, area: u64, changed: bool, resized: bool) -> Result<()> {
        let (generation, (width, height), want_incremental) = {
            let mut fb = self.lock_fb()?;
            fb.covered += area;
            if changed || resized {
                fb.publish();
            }
            // An update that covers the whole framebuffer answers every pending
            // request; any other update answers exactly one.
            if fb.covered >= fb.total_area() {
                fb.full_frames += 1;
                fb.covered = 0;
                fb.requests_outstanding = 0;
            } else {
                fb.requests_outstanding = fb.requests_outstanding.saturating_sub(1);
            }
            let want = fb.requests_outstanding == 0;
            if want {
                fb.requests_outstanding = 1;
            }
            (fb.generation, (fb.width as u16, fb.height as u16), want)
        };
        let _ = self.generation.send_replace(generation);
        self.updates.send_modify(|n| *n += 1);
        // Keep exactly one incremental request outstanding so the server pushes
        // every change as it happens.
        if want_incremental {
            self.send_many(&[ClientMsg::UpdateRequest {
                incremental: true,
                width,
                height,
            }])
            .await?;
        }
        if resized {
            self.request_full().await?;
        }
        Ok(())
    }

    pub async fn handle_cut_text<R: AsyncReadExt + Unpin>(
        &self,
        reader: &mut Reader<R>,
        body: &mut Vec<u8>,
    ) -> Result<()> {
        reader.skip(3).await?;
        let raw_len = reader.i32().await?;
        if raw_len >= 0 {
            reader.read_into(raw_len as usize, body).await?;
            let text: String = body.iter().map(|&b| char::from(b)).collect();
            let _ = self
                .clipboard
                .send_replace(Some(Arc::new(text.trim_end_matches('\0').to_string())));
            return Ok(());
        }
        reader
            .read_into(raw_len.unsigned_abs() as usize, body)
            .await?;
        let flags = body
            .first_chunk::<4>()
            .map(|b| u32::from_be_bytes(*b))
            .ok_or_else(|| Error::Protocol("extended clipboard message is too short".into()))?;
        let rest = &body[4..];
        match flags & 0xff00_0000 {
            CLIP_ACTION_CAPS => {
                let mut caps = lock(&self.clipboard_caps, "clipboard")?;
                caps.supported = true;
                let mut at = 0;
                for bit in 0..16 {
                    if flags & (1 << bit) != 0 {
                        if body.len() < 4 + at + 4 {
                            break;
                        }
                        let size = u32::from_be_bytes([
                            body[4 + at],
                            body[5 + at],
                            body[6 + at],
                            body[7 + at],
                        ]);
                        if bit == 0 {
                            caps.text = true;
                            let _ = size;
                        }
                        at += 4;
                    }
                }
            }
            CLIP_ACTION_NOTIFY if flags & CLIP_FORMAT_TEXT != 0 => {
                self.send_many(&[ClientMsg::CutTextExtended(
                    (CLIP_ACTION_REQUEST | CLIP_FORMAT_TEXT)
                        .to_be_bytes()
                        .to_vec(),
                )])
                .await?;
            }
            CLIP_ACTION_PROVIDE if flags & CLIP_FORMAT_TEXT != 0 => {
                let mut inflated = Vec::new();
                ZlibDecoder::new(rest)
                    .take((CLIPBOARD_MAX_TEXT + 16) as u64)
                    .read_to_end(&mut inflated)
                    .map_err(|e| {
                        Error::Protocol(format!("extended clipboard payload is corrupt: {e}"))
                    })?;
                if let Some(size) = inflated.first_chunk::<4>() {
                    let len = usize::try_from(u32::from_be_bytes(*size))
                        .unwrap_or(usize::MAX)
                        .min(CLIPBOARD_MAX_TEXT);
                    let text =
                        String::from_utf8_lossy(inflated.get(4..4 + len).unwrap_or_default())
                            .trim_end_matches('\0')
                            .to_string();
                    let _ = self.clipboard.send_replace(Some(Arc::new(text)));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Decompresses one rectangle from a persistent zlib stream into `out`.
///
/// Servers flush after every rectangle, so the length-prefixed input of a
/// rectangle expands to that rectangle and nothing else. `minimum` is the exact
/// size for the Zlib encoding and 1 for ZRLE (tile headers and 3-byte pixels
/// make its size unpredictable); `bound` caps how much is kept.
fn inflate(
    stream: &mut Option<Decompress>,
    input: &[u8],
    out: &mut Vec<u8>,
    minimum: usize,
    bound: usize,
) -> Result<()> {
    let decompress = stream.get_or_insert_with(|| Decompress::new(true));
    out.clear();
    out.reserve(bound);
    decompress
        .decompress_vec(input, out, FlushDecompress::None)
        .map_err(|e| Error::Protocol(format!("zlib stream is corrupt: {e}")))?;
    if out.len() < minimum {
        return Err(Error::Protocol(format!(
            "zlib data expanded to {} bytes, expected at least {minimum}",
            out.len()
        )));
    }
    Ok(())
}

#[derive(Default)]
pub struct ZlibStreams {
    pub zlib: Option<Decompress>,
    pub zrle: Option<Decompress>,
    pub tight: Tight,
}

/// What the server sent on the connection, per pixel encoding: how many rectangles, and how
/// many bytes they took on the wire, rectangle headers included.
#[derive(Debug, Default)]
pub struct Traffic {
    rectangles: [AtomicU64; PIXEL_ENCODINGS.len()],
    bytes: [AtomicU64; PIXEL_ENCODINGS.len()],
}

impl Traffic {
    fn reset(&self) {
        for slot in 0..PIXEL_ENCODINGS.len() {
            self.rectangles[slot].store(0, Ordering::Relaxed);
            self.bytes[slot].store(0, Ordering::Relaxed);
        }
    }

    fn record(&self, encoding: i32, bytes: u64) {
        if let Some(slot) = PIXEL_ENCODINGS.iter().position(|&known| known == encoding) {
            self.rectangles[slot].fetch_add(1, Ordering::Relaxed);
            self.bytes[slot].fetch_add(bytes, Ordering::Relaxed);
        }
    }

    /// `(encoding number, rectangles, bytes)` for each encoding the server used, in the
    /// client's order of preference.
    fn entries(&self) -> Vec<(i32, u64, u64)> {
        PIXEL_ENCODINGS
            .iter()
            .enumerate()
            .filter_map(|(slot, &encoding)| {
                let rectangles = self.rectangles[slot].load(Ordering::Relaxed);
                (rectangles > 0).then(|| {
                    (
                        encoding,
                        rectangles,
                        self.bytes[slot].load(Ordering::Relaxed),
                    )
                })
            })
            .collect()
    }
}

pub struct Scratch {
    pub rect: Vec<u8>,
    pub wire: Vec<u8>,
    pub plain: Vec<u8>,
}

async fn read_messages<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
    shared: &Shared,
    traffic: &Traffic,
) -> Result<()> {
    let mut streams = ZlibStreams::default();
    let mut scratch = Scratch {
        rect: Vec::new(),
        wire: Vec::new(),
        plain: Vec::new(),
    };
    loop {
        match reader.u8().await? {
            MSG_FRAMEBUFFER_UPDATE => {
                shared
                    .handle_update(reader, &mut streams, &mut scratch, traffic)
                    .await?
            }
            MSG_SET_COLOUR_MAP_ENTRIES => {
                reader.skip(2).await?;
                let colours = usize::from(reader.u16().await?);
                reader.skip(colours * 6).await?;
            }
            MSG_BELL => {}
            // macOS Screen Sharing's status notices, its heartbeat among them: nothing here
            // acts on one.
            MSG_APPLE_MISC_STATUS => reader.skip(7).await?,
            MSG_SERVER_CUT_TEXT => {
                let mut body = Vec::new();
                shared.handle_cut_text(reader, &mut body).await?;
            }
            other => {
                return Err(Error::Protocol(format!(
                    "unsupported server message type {other}"
                )));
            }
        }
    }
}

async fn reader_loop<R: AsyncReadExt + Unpin>(
    mut reader: Reader<R>,
    shared: Arc<Shared>,
    traffic: Arc<Traffic>,
) {
    let outcome = read_messages(&mut reader, &shared, &traffic).await;
    let error = outcome
        .err()
        .unwrap_or_else(|| Error::ConnectionClosed("VNC session ended".into()));
    shared.closed.send_replace(Some(error));
    *shared.writer.lock().await = None;
}

struct Pressed {
    keys: HashSet<u32>,
    /// The key for which we pressed Shift on the caller's behalf.
    buttons: u8,
    x: u16,
    y: u16,
}

/// VNC / macOS Screen Sharing backend.
pub struct VncBackend {
    host: String,
    port: u16,
    protocol: Protocol,
    tls: tls::Settings,
    authentication: Authentication,
    /// Pixel encodings to offer, in the order to prefer them.
    encodings: Vec<i32>,
    encryption: Encryption,
    username: Option<String>,
    password: Option<SecretString>,
    ws: Option<ws::WsConfig>,
    shared: Arc<Shared>,
    traffic: Arc<Traffic>,
    reader_task: AsyncMutex<Option<JoinHandle<()>>>,
    pressed: Mutex<Pressed>,
    description: Mutex<String>,
}

impl VncBackend {
    /// Builds an unconnected backend from a device endpoint.
    pub fn new(endpoint: &Endpoint) -> Result<Self> {
        let port = endpoint
            .effective_port()
            .ok_or_else(|| Error::InvalidArgument("vnc devices need a port".into()))?;
        let encodings = match endpoint.option("encodings") {
            Some(value) => parse_encodings(value)?,
            None => PIXEL_ENCODINGS.to_vec(),
        };
        let encryption = match endpoint.option("encryption") {
            Some(value) => Encryption::parse(value)?,
            None => Encryption::Required,
        };
        let security = match endpoint.option("security") {
            Some(value) => SecurityPreference::parse(value)?,
            None => SecurityPreference::Auto,
        };
        let tls = tls::Settings::parse(
            endpoint.option("tls"),
            endpoint.option("tls-verify"),
            endpoint.option("tls-pin"),
        )?;
        let rsa_pin = match endpoint.option("rsa-pin") {
            Some(value) => Some(apple::parse_pin(value)?),
            None => None,
        };
        // Apple's RSA login is an account login, and the only one that reads the server's key.
        if rsa_pin.is_some()
            && (endpoint.username.is_none()
                || endpoint.password.as_ref().is_none_or(|p| p.is_empty()))
        {
            return Err(Error::InvalidArgument(
                "vnc option rsa-pin needs a user name and a password: Apple's RSA login is an account login".into(),
            ));
        }
        if rsa_pin.is_some()
            && !matches!(security, SecurityPreference::Auto | SecurityPreference::Rsa)
        {
            return Err(Error::InvalidArgument(format!(
                "vnc option rsa-pin needs security=rsa or auto; security={} never reads the server's RSA key",
                security.describe()
            )));
        }
        let ws = ws::WsConfig::from_endpoint(
            &endpoint.host,
            port,
            endpoint.option("ws"),
            endpoint.option("ws-path"),
            endpoint.option("ticket"),
            endpoint.option("origin"),
            tls.mode,
        )?;
        let blank: Arc<[u8]> = Arc::from(vec![0u8; 0]);
        Ok(Self {
            host: endpoint.host.clone(),
            port,
            protocol: endpoint.protocol,
            tls,
            authentication: Authentication {
                preference: security,
                rsa_pin,
            },
            encodings,
            encryption,
            username: endpoint.username.clone(),
            password: endpoint.password.clone(),
            ws,
            shared: Arc::new(Shared {
                fb: Mutex::new(Framebuffer {
                    width: 0,
                    height: 0,
                    back: Arc::from(Vec::new()),
                    published: Some(Arc::new(Frame::new(0, 0, 0, blank)?)),
                    generation: 0,
                    covered: 0,
                    full_frames: 0,
                    requests_outstanding: 0,
                }),
                generation: watch::channel(0).0,
                updates: watch::channel(0).0,
                clipboard: watch::channel(None).0,
                cursor: Mutex::new(None),
                closed: watch::channel(Some(Error::ConnectionClosed("not connected".into()))).0,
                clipboard_caps: Mutex::new(ClipboardCaps::default()),
                writer: AsyncMutex::new(None),
            }),
            traffic: Arc::new(Traffic::default()),
            reader_task: AsyncMutex::new(None),
            pressed: Mutex::new(Pressed {
                keys: HashSet::new(),
                buttons: 0,
                x: 0,
                y: 0,
            }),
            description: Mutex::new(String::new()),
        })
    }

    /// What the server sent on this connection, per pixel encoding: `(encoding number,
    /// rectangles, bytes on the wire)`, in the client's order of preference. Cleared when the
    /// backend connects again.
    pub fn traffic(&self) -> Vec<(i32, u64, u64)> {
        self.traffic.entries()
    }

    async fn teardown(&self) {
        if let Some(task) = self.reader_task.lock().await.take() {
            task.abort();
            let _ = task.await;
        }
        *self.shared.writer.lock().await = None;
    }

    async fn open_socket(&self) -> Result<TcpStream> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| {
                Error::ConnectionClosed(format!("cannot reach {}:{}: {e}", self.host, self.port))
            })?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }

    /// The plain RFB handshake over any AsyncRead/AsyncWrite stream (TCP or WebSocket).
    async fn stream_handshake(&self, read: BoxReader, mut writer: BoxWriter) -> Result<Connected> {
        let mut reader = Reader::new(read);

        let mut hello = [0u8; 12];
        reader.exact(&mut hello).await?;
        let version = RfbVersion::parse(&hello)?;
        writer
            .write_all(version.greeting())
            .await
            .map_err(Error::from_io)?;
        writer.flush().await.map_err(Error::from_io)?;

        let (method, wrap_key) = auth::negotiate_with(
            &mut reader,
            &mut writer,
            version,
            self.username.as_deref(),
            self.password.as_ref(),
            self.authentication,
        )
        .await?;

        // ClientInit: ask for a session shared with other viewers.
        writer.write_all(&[1]).await.map_err(Error::from_io)?;
        writer.flush().await.map_err(Error::from_io)?;

        let init = read_server_init(&mut reader).await?;
        Ok(Connected {
            reader,
            writer,
            version,
            method: method.name().to_string(),
            certificate: None,
            wrap_key,
            init,
        })
    }

    /// The plain handshake, unchanged for `tls=off`.
    async fn plain_handshake(&self, stream: TcpStream) -> Result<Connected> {
        let (read, write) = stream.into_split();
        self.stream_handshake(Box::new(read), Box::new(write)).await
    }

    /// Connects and runs the security handshake. With `tls=auto`, a server whose TLS
    /// this client cannot use gets a second connection without TLS.
    async fn connect_handshake(&self) -> Result<Connected> {
        if let Some(ref ws_cfg) = self.ws {
            let stream = ws::connect(ws_cfg, self.tls).await?;
            let (read, write) = tokio::io::split(stream);
            return self.stream_handshake(Box::new(read), Box::new(write)).await;
        }
        let mut settings = self.tls;
        loop {
            let stream = self.open_socket().await?;
            if settings.mode == tls::Mode::Off {
                return self.plain_handshake(stream).await;
            }
            match tls::handshake(
                stream,
                settings,
                &self.host,
                self.port,
                self.username.as_deref(),
                self.password.as_ref(),
                self.authentication,
            )
            .await
            {
                Ok(connected) => return Ok(connected),
                Err(tls::Stopped::Failed(error)) => return Err(error),
                Err(tls::Stopped::Unusable(reason)) => {
                    tracing::warn!(
                        "the server offers TLS this client cannot use ({reason}); connecting without TLS"
                    );
                    settings.mode = tls::Mode::Off;
                }
            }
        }
    }

    async fn connect_once(&self) -> Result<()> {
        self.teardown().await;
        self.traffic.reset();
        let _ = self.shared.closed.send_replace(None);
        let connected = self.connect_handshake().await?;
        let Connected {
            reader,
            writer,
            version,
            method,
            certificate,
            wrap_key,
            init,
        } = connected;
        if init.width == 0
            || init.height == 0
            || u64::from(init.width) * u64::from(init.height) > MAX_FRAMEBUFFER_PIXELS
        {
            return Err(Error::Protocol(format!(
                "server announced an unsupported screen size {}x{}",
                init.width, init.height
            )));
        }
        *self.shared.lock_fb()? = Framebuffer::new(init.width, init.height)?;
        *lock(&self.shared.clipboard_caps, "clipboard")? = ClipboardCaps::default();

        // A login that left a key turns on Apple's record layer, and a server that does not
        // confirm it ends the session here rather than let it run on in the clear.
        let mut reader = reader;
        let mut writer = SessionWriter {
            inner: writer,
            sealer: None,
            records: Vec::new(),
        };
        let encrypted = match wrap_key.filter(|_| self.encryption == Encryption::Required) {
            None => false,
            Some(wrap_key) => {
                let keys = tokio::time::timeout(
                    FRAME_TIMEOUT,
                    record::enable(&mut reader, &mut writer.inner, &wrap_key),
                )
                .await
                .map_err(|_| Error::Timeout("session encryption to start".into()))??;
                let (stream, pushed_back) = reader.into_parts();
                reader = Reader::new(Box::new(record::RecordReader::new(stream, keys)));
                reader.unread(&pushed_back);
                writer.sealer = Some(record::Sealer::new(keys));
                true
            }
        };
        *self
            .description
            .lock()
            .map_err(|_| Error::Backend("description lock poisoned".into()))? = format!(
            "{}://{}:{} (RFB {}, {}{})",
            self.protocol,
            self.host,
            self.port,
            version.label(),
            method,
            describe_security(encrypted, wrap_key.is_some(), &method, &certificate)
        );
        *self.shared.writer.lock().await = Some(writer);

        let apple = self.protocol == Protocol::Ard;
        let mut setup = vec![
            ClientMsg::SetPixelFormat(CLIENT_FORMAT),
            ClientMsg::SetEncodings(client_encodings_with_cursor(&self.encodings, apple, true)),
        ];
        if !apple {
            setup.push(ClientMsg::CutTextExtended(clipboard_caps_payload()));
        }
        self.shared.send_many(&setup).await?;
        let task = tokio::spawn(reader_loop(
            reader,
            self.shared.clone(),
            self.traffic.clone(),
        ));
        *self.reader_task.lock().await = Some(task);
        let baseline = self.shared.request_full().await?;
        self.shared.wait_full(baseline, FRAME_TIMEOUT).await
    }

    fn release_messages(&self) -> Result<Vec<ClientMsg>> {
        let mut pressed = lock(&self.pressed, "pressed-key")?;
        let mut msgs: Vec<ClientMsg> = pressed
            .keys
            .drain()
            .map(|keysym| ClientMsg::KeyEvent {
                down: false,
                keysym,
            })
            .collect();
        if pressed.buttons != 0 {
            pressed.buttons = 0;
            msgs.push(ClientMsg::PointerEvent {
                mask: 0,
                x: pressed.x,
                y: pressed.y,
            });
        }
        Ok(msgs)
    }

    fn encode_input(&self, events: &[InputEvent]) -> Result<Vec<ClientMsg>> {
        let mut msgs = Vec::with_capacity(events.len());
        let mut pressed = lock(&self.pressed, "pressed-key")?;
        let (fb_w, fb_h) = {
            let fb = self.shared.lock_fb()?;
            (fb.width, fb.height)
        };
        let pointer = |pressed: &Pressed| ClientMsg::PointerEvent {
            mask: pressed.buttons,
            x: pressed.x,
            y: pressed.y,
        };
        for event in events {
            match *event {
                InputEvent::Move { x, y } => {
                    let (cx, cy) = Point { x, y }.clamp_to(fb_w, fb_h);
                    pressed.x = cx;
                    pressed.y = cy;
                    msgs.push(pointer(&pressed));
                }
                InputEvent::Button { button, state } if button.is_wheel() => {
                    if state == ButtonState::Down {
                        self.push_wheel(&mut pressed, button, 1, &mut msgs)?;
                    }
                }
                InputEvent::Button { button, state } => {
                    let bit = match button {
                        PointerButton::Left => MASK_LEFT,
                        PointerButton::Middle => MASK_MIDDLE,
                        PointerButton::Right => MASK_RIGHT,
                        PointerButton::Back | PointerButton::Forward => {
                            return Err(Error::Unsupported(
                                "vnc",
                                "back and forward mouse buttons".into(),
                            ));
                        }
                        PointerButton::WheelUp
                        | PointerButton::WheelDown
                        | PointerButton::WheelLeft
                        | PointerButton::WheelRight => unreachable!("wheel buttons handled above"),
                    };
                    if state == ButtonState::Down {
                        pressed.buttons |= bit;
                    } else {
                        pressed.buttons &= !bit;
                    }
                    msgs.push(pointer(&pressed));
                }
                InputEvent::Wheel {
                    horizontal,
                    vertical,
                } => {
                    let vertical = vertical.clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES);
                    let horizontal = horizontal.clamp(-MAX_WHEEL_NOTCHES, MAX_WHEEL_NOTCHES);
                    if vertical != 0 {
                        let button = if vertical > 0 {
                            PointerButton::WheelDown
                        } else {
                            PointerButton::WheelUp
                        };
                        self.push_wheel(&mut pressed, button, vertical.unsigned_abs(), &mut msgs)?;
                    }
                    if horizontal != 0 {
                        let button = if horizontal > 0 {
                            PointerButton::WheelRight
                        } else {
                            PointerButton::WheelLeft
                        };
                        self.push_wheel(
                            &mut pressed,
                            button,
                            horizontal.unsigned_abs(),
                            &mut msgs,
                        )?;
                    }
                }
                InputEvent::Key { key, state } => match state {
                    ButtonState::Down => {
                        for (down, keysym) in keysym::press(key) {
                            pressed.keys.insert(keysym);
                            msgs.push(ClientMsg::KeyEvent { down, keysym });
                        }
                    }
                    ButtonState::Up => {
                        for (down, keysym) in keysym::release(key) {
                            pressed.keys.remove(&keysym);
                            msgs.push(ClientMsg::KeyEvent { down, keysym });
                        }
                    }
                },
            }
        }
        Ok(msgs)
    }

    fn push_wheel(
        &self,
        pressed: &mut Pressed,
        button: PointerButton,
        notches: u32,
        msgs: &mut Vec<ClientMsg>,
    ) -> Result<()> {
        let bit = match button {
            PointerButton::WheelUp => MASK_WHEEL_UP,
            PointerButton::WheelDown => MASK_WHEEL_DOWN,
            PointerButton::WheelLeft => MASK_WHEEL_LEFT,
            PointerButton::WheelRight => MASK_WHEEL_RIGHT,
            other => {
                return Err(Error::Unsupported(
                    "vnc",
                    format!("{other:?} is not a wheel button"),
                ));
            }
        };
        for _ in 0..notches {
            msgs.push(ClientMsg::PointerEvent {
                mask: pressed.buttons | bit,
                x: pressed.x,
                y: pressed.y,
            });
            msgs.push(ClientMsg::PointerEvent {
                mask: pressed.buttons,
                x: pressed.x,
                y: pressed.y,
            });
        }
        Ok(())
    }
}

fn clipboard_caps_payload() -> Vec<u8> {
    let mut payload = (CLIP_ACTION_CAPS
        | CLIP_ACTION_REQUEST
        | CLIP_ACTION_NOTIFY
        | CLIP_ACTION_PROVIDE
        | CLIP_FORMAT_TEXT)
        .to_be_bytes()
        .to_vec();
    payload.extend_from_slice(&ADVERTISED_CLIPBOARD_MAX.to_be_bytes());
    payload
}

fn clipboard_provide_payload(text: &str) -> Result<Vec<u8>> {
    let mut inflated = Vec::with_capacity(text.len() + 5);
    let bytes = text.as_bytes();
    inflated.extend_from_slice(
        &u32::try_from(bytes.len() + 1)
            .map_err(|_| Error::InvalidArgument("clipboard text is too long".into()))?
            .to_be_bytes(),
    );
    inflated.extend_from_slice(bytes);
    inflated.push(0);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
    encoder
        .write_all(&inflated)
        .map_err(|e| Error::Backend(format!("clipboard compression failed: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| Error::Backend(format!("clipboard compression failed: {e}")))?;
    let mut payload = (CLIP_ACTION_PROVIDE | CLIP_FORMAT_TEXT)
        .to_be_bytes()
        .to_vec();
    payload.extend_from_slice(&compressed);
    Ok(payload)
}

/// The session's byte streams: TCP, or TLS over it.
pub(crate) type BoxReader = Box<dyn AsyncRead + Unpin + Send>;
pub(crate) type BoxWriter = Box<dyn AsyncWrite + Unpin + Send>;

/// The session's writer: the byte stream, sealing what goes out once the server has
/// confirmed session encryption.
pub struct SessionWriter {
    inner: BoxWriter,
    sealer: Option<record::Sealer>,
    records: Vec<u8>,
}

impl SessionWriter {
    async fn send(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let Some(sealer) = &mut self.sealer else {
            self.inner.write_all(bytes).await?;
            return self.inner.flush().await;
        };
        self.records.clear();
        sealer.seal(bytes, &mut self.records);
        self.inner.write_all(&self.records).await?;
        self.inner.flush().await
    }
}

/// The security clauses of a session's description, after the login: the TLS certificate,
/// then whether the session itself is encrypted.
fn describe_security(
    encrypted: bool,
    could_encrypt: bool,
    method: &str,
    certificate: &Option<tls::Certificate>,
) -> String {
    let mut details = String::new();
    if let Some(certificate) = certificate {
        details.push_str(&format!(", TLS {}", certificate.label()));
    }
    if encrypted {
        details.push_str(", session encryption: Apple record layer (AES-128-CBC)");
    } else if certificate.is_none() {
        details.push_str(", no session encryption");
        if could_encrypt {
            details.push_str(" (encryption=off)");
        } else if method == SecurityType::Ard.name() {
            details.push_str(" (Diffie-Hellman login)");
        }
    }
    details
}

/// A finished security handshake: the streams the session runs on and how to describe it.
pub(crate) struct Connected {
    pub(crate) reader: Reader<BoxReader>,
    pub(crate) writer: BoxWriter,
    pub(crate) version: RfbVersion,
    /// The authentication step, and the TLS kind when the session runs over TLS.
    pub(crate) method: String,
    /// The server's certificate when the session runs over TLS.
    pub(crate) certificate: Option<tls::Certificate>,
    /// The key Apple's record layer wraps its rekey under, when the login left one.
    pub(crate) wrap_key: Option<[u8; 16]>,
    pub(crate) init: ServerInit,
}

pub struct ServerInit {
    pub width: u32,
    pub height: u32,
}

pub async fn read_server_init<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
) -> Result<ServerInit> {
    let width = reader.u16().await?;
    let height = reader.u16().await?;
    let mut format = [0u8; 16];
    reader.exact(&mut format).await?;
    PixelFormat::parse(format)?;
    let name_len = reader.u32().await?.min(64 * 1024) as usize;
    let mut name = Vec::new();
    reader.read_into(name_len, &mut name).await?;
    Ok(ServerInit {
        width: u32::from(width),
        height: u32::from(height),
    })
}

/// Agrees on the RFB version: the server's greeting, then ours.
pub(crate) async fn exchange_version<R, W>(
    reader: &mut Reader<R>,
    writer: &mut W,
) -> Result<RfbVersion>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let mut hello = [0u8; 12];
    reader.exact(&mut hello).await?;
    let version = RfbVersion::parse(&hello)?;
    writer
        .write_all(version.greeting())
        .await
        .map_err(Error::from_io)?;
    writer.flush().await.map_err(Error::from_io)?;
    Ok(version)
}

/// ClientInit, asking for a session shared with other viewers, then ServerInit.
pub(crate) async fn client_init<R, W>(reader: &mut Reader<R>, writer: &mut W) -> Result<ServerInit>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    writer.write_all(&[1]).await.map_err(Error::from_io)?;
    writer.flush().await.map_err(Error::from_io)?;
    read_server_init(reader).await
}

#[async_trait]
impl SessionBackend for VncBackend {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            clipboard: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        lock(&self.description, "description")
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    async fn connect(&self) -> Result<()> {
        match self.connect_once().await {
            Ok(()) => Ok(()),
            Err(error) => {
                let _ = self.shared.closed.send_replace(Some(error.clone()));
                self.teardown().await;
                Err(error)
            }
        }
    }

    async fn wait_until_closed(&self) {
        let mut closed = self.shared.closed.subscribe();
        loop {
            if closed.borrow_and_update().is_some() {
                return;
            }
            if closed.changed().await.is_err() {
                return;
            }
        }
    }

    fn last_error(&self) -> Option<Error> {
        self.shared.closed.borrow().clone()
    }

    fn frame(&self) -> Option<Frame> {
        self.shared.lock_fb().ok()?.published.as_deref().cloned()
    }

    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        let mut generation = self.shared.generation.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if *generation.borrow_and_update() > after {
                return Ok(self.frame());
            }
            if self.shared.closed.borrow().is_some() {
                return Ok(None);
            }
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero()
                || tokio::time::timeout(budget, generation.changed())
                    .await
                    .is_err()
            {
                return Ok(None);
            }
        }
    }

    async fn refresh(&self, timeout: Duration) -> Result<Frame> {
        if self.shared.closed.borrow().is_some() {
            return Err(Error::NotConnected("disconnected".into()));
        }
        let baseline = self.shared.request_full().await?;
        self.shared.wait_full(baseline, timeout).await?;
        self.frame()
            .ok_or_else(|| Error::NotConnected("disconnected".into()))
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let fb = self.shared.lock_fb()?;
        Ok(vec![DisplayInfo {
            x: 0,
            y: 0,
            id: 0,
            width: fb.width,
            height: fb.height,
            name: "0".into(),
            primary: true,
        }])
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        if self.shared.closed.borrow().is_some() {
            return Err(Error::NotConnected("disconnected".into()));
        }
        let msgs = self.encode_input(events)?;
        self.shared.send_many(&msgs).await
    }

    async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
        match op {
            ClipboardOp::Get => Ok(self.shared.clipboard.borrow().as_deref().cloned()),
            ClipboardOp::Set { text } => {
                if self.shared.closed.borrow().is_some() {
                    return Err(Error::NotConnected("disconnected".into()));
                }
                let extended = lock(&self.shared.clipboard_caps, "clipboard")?.supported;
                let msg = if extended {
                    ClientMsg::CutTextExtended(clipboard_provide_payload(&text)?)
                } else {
                    if text.len() > CLIPBOARD_MAX_TEXT {
                        return Err(Error::InvalidArgument("clipboard text is too long".into()));
                    }
                    let latin1: Vec<u8> = text
                        .chars()
                        .map(|c| if (c as u32) <= 0xff { c as u8 } else { b'?' })
                        .collect();
                    ClientMsg::CutText(latin1)
                };
                self.shared.send_many(&[msg]).await?;
                let _ = self.shared.clipboard.send_replace(Some(Arc::new(text)));
                Ok(None)
            }
        }
    }

    async fn disconnect(&self) {
        if self.shared.writer.lock().await.is_some() {
            let msgs = self.release_messages().unwrap_or_default();
            let _ = self.shared.send_many(&msgs).await;
        }
        self.teardown().await;
        let _ = self.shared.closed.send_if_modified(|closed| {
            if closed.is_none() {
                *closed = Some(Error::ConnectionClosed("session closed".into()));
                true
            } else {
                false
            }
        });
    }
}

/// Creates VNC backends. Register the same factory for [`Protocol::Ard`] too.
pub struct VncFactory;

#[async_trait]
impl BackendFactory for VncFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Vnc
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        Ok(Arc::new(VncBackend::new(endpoint)?))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn vnc_backend_maps_ws_origin_and_ticket_without_swapping() {
        let mut endpoint = Endpoint::new(Protocol::Vnc, "ws://127.0.0.1:6080/websockify");
        endpoint
            .options
            .insert("origin".into(), "https://console.example.com".into());
        endpoint.options.insert("ticket".into(), "tok-123".into());
        let backend = VncBackend::new(&endpoint).unwrap();
        let ws = backend.ws.unwrap();
        assert_eq!(ws.origin.as_deref(), Some("https://console.example.com"));
        assert!(ws.url.contains("vncticket=tok-123"), "url was {}", ws.url);
        assert!(
            !ws.url.contains("console.example.com"),
            "origin leaked into url: {}",
            ws.url
        );
    }
}
