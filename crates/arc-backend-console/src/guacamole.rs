//! Minimal Apache Guacamole WebSocket protocol client (`ws://` / `wss://`).
//!
//! Implements the length-prefixed instruction codec (`len.value,...;`), a
//! layer-0 RGBA framebuffer updated by `size` / `img` / `blob` / `end` / `copy`
//! instructions, `sync` acknowledgements, clipboard text streams, and mouse/key
//! input events.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_backend_vnc::keysym::keysym;
use arc_core::Protocol;
use arc_core::backend::{BackendCapabilities, ClipboardOp, DisplayInfo, SessionBackend};
use arc_core::error::{Error, Result};
use arc_core::frame::Frame;
use arc_core::input::{ButtonState, InputEvent, Key, PointerButton};
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

const GUAC_SUBPROTOCOL: &str = "guacamole";
const MAX_CANVAS_DIM: u32 = 8192;
const MAX_CANVAS_PIXELS: u64 = 64 * 1024 * 1024;
const CLIPBOARD_MAX_BYTES: usize = 256 * 1024;

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type WsSink = SplitSink<WsStream, Message>;

/// Encodes one Guacamole instruction using Unicode scalar lengths.
pub fn encode_instruction(opcode: &str, args: &[&str]) -> String {
    let mut out = String::new();
    let push_elem = |buf: &mut String, s: &str| {
        buf.push_str(&s.chars().count().to_string());
        buf.push('.');
        buf.push_str(s);
    };
    push_elem(&mut out, opcode);
    for arg in args {
        out.push(',');
        push_elem(&mut out, arg);
    }
    out.push(';');
    out
}

/// Decodes all complete `;`-terminated Guacamole instructions from `buf`,
/// leaving any incomplete trailing instruction in `buf`.
pub fn decode_instructions(buf: &mut String) -> Result<Vec<Vec<String>>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    let bytes = buf.as_bytes();

    'inst: loop {
        if cursor >= bytes.len() {
            break;
        }
        let mut elems = Vec::new();
        let mut pos = cursor;

        loop {
            let dot_rel = match buf[pos..].find('.') {
                Some(idx) => idx,
                None => break 'inst,
            };
            let len_str = &buf[pos..pos + dot_rel];
            if len_str.is_empty() || !len_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::Protocol(format!(
                    "invalid guacamole element length {len_str:?}"
                )));
            }
            let char_len: usize = len_str.parse().map_err(|_| {
                Error::Protocol(format!("guacamole element length overflow: {len_str:?}"))
            })?;
            let val_start = pos + dot_rel + 1;

            // Advance by `char_len` Unicode scalar values.
            let mut val_end = val_start;
            let mut count = 0usize;
            for ch in buf[val_start..].chars() {
                if count == char_len {
                    break;
                }
                val_end += ch.len_utf8();
                count += 1;
            }
            if count < char_len || val_end >= bytes.len() {
                // Incomplete element value or missing delimiter.
                break 'inst;
            }
            elems.push(buf[val_start..val_end].to_owned());
            let delim = bytes[val_end];
            pos = val_end + 1;
            match delim {
                b',' => continue,
                b';' => {
                    out.push(elems);
                    cursor = pos;
                    break;
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "invalid guacamole delimiter byte 0x{other:02x}"
                    )));
                }
            }
        }
    }

    if cursor > 0 {
        buf.drain(..cursor);
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct PendingImage {
    layer: i32,
    x: i32,
    y: i32,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct PendingClipboard {
    data: Vec<u8>,
}

/// In-memory RGBA canvas and stream assembler for Guacamole sessions.
pub struct GuacState {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
    generation: u64,
    images: HashMap<String, PendingImage>,
    clipboards: HashMap<String, PendingClipboard>,
    pub clipboard: Option<String>,
    pub last_error: Option<Error>,
}

impl Default for GuacState {
    fn default() -> Self {
        Self::new()
    }
}

impl GuacState {
    pub fn new() -> Self {
        Self {
            width: 0,
            height: 0,
            pixels: Vec::new(),
            generation: 0,
            images: HashMap::new(),
            clipboards: HashMap::new(),
            clipboard: None,
            last_error: None,
        }
    }

    pub fn frame(&self) -> Option<Frame> {
        if self.width == 0 || self.height == 0 || self.pixels.is_empty() {
            return None;
        }
        Frame::new(
            self.width,
            self.height,
            self.generation,
            Arc::from(self.pixels.clone()),
        )
        .ok()
    }

    fn ensure_size(&mut self, width: u32, height: u32) -> Result<()> {
        if width == 0 || height == 0 {
            return Ok(());
        }
        if width > MAX_CANVAS_DIM
            || height > MAX_CANVAS_DIM
            || (width as u64) * (height as u64) > MAX_CANVAS_PIXELS
        {
            return Err(Error::Protocol(format!(
                "guacamole canvas size {width}x{height} exceeds limit"
            )));
        }
        if self.width == width && self.height == height && !self.pixels.is_empty() {
            return Ok(());
        }
        let mut next = vec![0u8; (width as usize) * (height as usize) * 4];
        let copy_w = self.width.min(width) as usize;
        let copy_h = self.height.min(height) as usize;
        for row in 0..copy_h {
            let src_off = row * (self.width as usize) * 4;
            let dst_off = row * (width as usize) * 4;
            let len = copy_w * 4;
            if src_off + len <= self.pixels.len() && dst_off + len <= next.len() {
                next[dst_off..dst_off + len].copy_from_slice(&self.pixels[src_off..src_off + len]);
            }
        }
        self.width = width;
        self.height = height;
        self.pixels = next;
        Ok(())
    }

    fn blit_rgba(&mut self, x: i32, y: i32, src_w: u32, src_h: u32, src: &[u8]) {
        if self.width == 0 || self.height == 0 {
            return;
        }
        let dst_w = self.width as i64;
        let dst_h = self.height as i64;
        for row in 0..src_h as i64 {
            let dy = y as i64 + row;
            if dy < 0 || dy >= dst_h {
                continue;
            }
            for col in 0..src_w as i64 {
                let dx = x as i64 + col;
                if dx < 0 || dx >= dst_w {
                    continue;
                }
                let s_off = ((row as usize) * (src_w as usize) + (col as usize)) * 4;
                let d_off = ((dy as usize) * (self.width as usize) + (dx as usize)) * 4;
                if s_off + 4 <= src.len() && d_off + 4 <= self.pixels.len() {
                    self.pixels[d_off..d_off + 4].copy_from_slice(&src[s_off..s_off + 4]);
                }
            }
        }
    }

    fn copy_rect(&mut self, src_x: i32, src_y: i32, w: u32, h: u32, dst_x: i32, dst_y: i32) {
        if self.width == 0 || self.height == 0 || w == 0 || h == 0 {
            return;
        }
        let mut temp = vec![0u8; (w as usize) * (h as usize) * 4];
        for row in 0..h as i64 {
            let sy = src_y as i64 + row;
            if sy < 0 || sy >= self.height as i64 {
                continue;
            }
            for col in 0..w as i64 {
                let sx = src_x as i64 + col;
                if sx < 0 || sx >= self.width as i64 {
                    continue;
                }
                let s_off = ((sy as usize) * (self.width as usize) + (sx as usize)) * 4;
                let t_off = ((row as usize) * (w as usize) + (col as usize)) * 4;
                temp[t_off..t_off + 4].copy_from_slice(&self.pixels[s_off..s_off + 4]);
            }
        }
        self.blit_rgba(dst_x, dst_y, w, h, &temp);
    }

    /// Applies one decoded Guacamole instruction. Returns optional wire replies
    /// (e.g. `sync` ack) and `true` when a new frame is ready to publish.
    pub fn apply(&mut self, inst: &[String]) -> Result<(Vec<String>, bool)> {
        let Some(opcode) = inst.first().map(String::as_str) else {
            return Ok((Vec::new(), false));
        };
        let mut replies = Vec::new();
        let mut dirty = false;

        match opcode {
            "size" if inst.len() >= 4 => {
                let layer: i32 = inst[1].parse().unwrap_or(-1);
                if layer == 0 {
                    let w: u32 = inst[2].parse().unwrap_or(0);
                    let h: u32 = inst[3].parse().unwrap_or(0);
                    self.ensure_size(w, h)?;
                }
            }
            "img" if inst.len() >= 7 => {
                // img,stream,mask,layer,mimetype,x,y
                let stream = inst[1].clone();
                let layer: i32 = inst[3].parse().unwrap_or(-1);
                let x: i32 = inst[5].parse().unwrap_or(0);
                let y: i32 = inst[6].parse().unwrap_or(0);
                if layer == 0 {
                    self.images.insert(
                        stream.clone(),
                        PendingImage {
                            layer,
                            x,
                            y,
                            data: Vec::new(),
                        },
                    );
                }
                replies.push(encode_instruction("ack", &[&stream, "OK", "0"]));
            }
            "clipboard" if inst.len() >= 3 => {
                let stream = inst[1].clone();
                let mime = &inst[2];
                if mime.starts_with("text/") {
                    self.clipboards
                        .insert(stream.clone(), PendingClipboard { data: Vec::new() });
                }
                replies.push(encode_instruction("ack", &[&stream, "OK", "0"]));
            }
            "blob" if inst.len() >= 3 => {
                let stream = &inst[1];
                let decoded = BASE64
                    .decode(inst[2].as_bytes())
                    .map_err(|e| Error::Protocol(format!("invalid guacamole blob base64: {e}")))?;
                if let Some(img) = self.images.get_mut(stream) {
                    img.data.extend_from_slice(&decoded);
                } else if let Some(clip) = self.clipboards.get_mut(stream) {
                    let room = CLIPBOARD_MAX_BYTES.saturating_sub(clip.data.len());
                    clip.data
                        .extend_from_slice(&decoded[..decoded.len().min(room)]);
                }
            }
            "end" if inst.len() >= 2 => {
                let stream = &inst[1];
                if let Some(img) = self.images.remove(stream) {
                    if img.layer == 0 && !img.data.is_empty() {
                        let decoded = image::load_from_memory(&img.data).map_err(|e| {
                            Error::Protocol(format!("invalid guacamole image payload: {e}"))
                        })?;
                        let rgba = decoded.to_rgba8();
                        let (iw, ih) = rgba.dimensions();
                        let need_w = (img.x.max(0) as u32).saturating_add(iw);
                        let need_h = (img.y.max(0) as u32).saturating_add(ih);
                        if need_w > self.width || need_h > self.height {
                            self.ensure_size(need_w.max(self.width), need_h.max(self.height))?;
                        }
                        self.blit_rgba(img.x, img.y, iw, ih, rgba.as_raw());
                        self.generation = self.generation.saturating_add(1);
                        dirty = true;
                    }
                } else if let Some(clip) = self.clipboards.remove(stream) {
                    self.clipboard = Some(String::from_utf8_lossy(&clip.data).into_owned());
                }
            }
            "copy" if inst.len() >= 10 => {
                // copy,src_layer,src_x,src_y,w,h,mask,dst_layer,dst_x,dst_y
                let src_layer: i32 = inst[1].parse().unwrap_or(-1);
                let dst_layer: i32 = inst[7].parse().unwrap_or(-1);
                if src_layer == 0 && dst_layer == 0 {
                    let sx: i32 = inst[2].parse().unwrap_or(0);
                    let sy: i32 = inst[3].parse().unwrap_or(0);
                    let w: u32 = inst[4].parse().unwrap_or(0);
                    let h: u32 = inst[5].parse().unwrap_or(0);
                    let dx: i32 = inst[8].parse().unwrap_or(0);
                    let dy: i32 = inst[9].parse().unwrap_or(0);
                    self.copy_rect(sx, sy, w, h, dx, dy);
                    self.generation = self.generation.saturating_add(1);
                    dirty = true;
                }
            }
            "sync" if inst.len() >= 2 => {
                replies.push(encode_instruction("sync", &[&inst[1]]));
                if self.width > 0 && self.height > 0 {
                    self.generation = self.generation.saturating_add(1);
                    dirty = true;
                }
            }
            "error" => {
                let msg = inst
                    .get(1)
                    .cloned()
                    .unwrap_or_else(|| "guacamole error".into());
                let code = inst.get(2).cloned().unwrap_or_default();
                let err = if code.is_empty() {
                    Error::Backend(format!("guacamole server error: {msg}"))
                } else {
                    Error::Backend(format!("guacamole server error ({code}): {msg}"))
                };
                self.last_error = Some(err.clone());
                return Err(err);
            }
            "disconnect" => {
                return Err(Error::ConnectionClosed(
                    "guacamole server disconnected".into(),
                ));
            }
            _ => {}
        }

        Ok((replies, dirty))
    }
}

fn button_bit(button: PointerButton) -> u32 {
    match button {
        PointerButton::Left => 1,
        PointerButton::Middle => 2,
        PointerButton::Right => 4,
        PointerButton::WheelUp => 8,
        PointerButton::WheelDown => 16,
        _ => 0,
    }
}

/// Converts a slice of [`InputEvent`]s into Guacamole wire instructions,
/// updating pointer coordinates and button mask in place.
pub fn input_instructions(
    events: &[InputEvent],
    pointer_x: &mut i32,
    pointer_y: &mut i32,
    button_mask: &mut u32,
) -> Vec<String> {
    let mut out = Vec::new();
    for event in events {
        match event {
            InputEvent::Move { x, y } => {
                *pointer_x = *x;
                *pointer_y = *y;
                out.push(encode_instruction(
                    "mouse",
                    &[
                        &pointer_x.to_string(),
                        &pointer_y.to_string(),
                        &button_mask.to_string(),
                    ],
                ));
            }
            InputEvent::Button { button, state } => {
                let bit = button_bit(*button);
                if bit != 0 {
                    match state {
                        ButtonState::Down => *button_mask |= bit,
                        ButtonState::Up => *button_mask &= !bit,
                    }
                    out.push(encode_instruction(
                        "mouse",
                        &[
                            &pointer_x.to_string(),
                            &pointer_y.to_string(),
                            &button_mask.to_string(),
                        ],
                    ));
                }
            }
            InputEvent::Wheel { vertical, .. } => {
                let bit = if *vertical > 0 {
                    8
                } else if *vertical < 0 {
                    16
                } else {
                    0
                };
                if bit != 0 {
                    for _ in 0..vertical.unsigned_abs().min(20) {
                        let pressed = *button_mask | bit;
                        out.push(encode_instruction(
                            "mouse",
                            &[
                                &pointer_x.to_string(),
                                &pointer_y.to_string(),
                                &pressed.to_string(),
                            ],
                        ));
                        out.push(encode_instruction(
                            "mouse",
                            &[
                                &pointer_x.to_string(),
                                &pointer_y.to_string(),
                                &button_mask.to_string(),
                            ],
                        ));
                    }
                }
            }
            InputEvent::Key { key, state } => {
                if let Some(ks) = keysym(*key) {
                    let pressed = match state {
                        ButtonState::Down => "1",
                        ButtonState::Up => "0",
                    };
                    out.push(encode_instruction("key", &[&ks.to_string(), pressed]));
                } else if *key == Key::Enter {
                    let pressed = match state {
                        ButtonState::Down => "1",
                        ButtonState::Up => "0",
                    };
                    out.push(encode_instruction("key", &["65293", pressed]));
                }
            }
        }
    }
    out
}

/// Live [`SessionBackend`] talking the Apache Guacamole WebSocket protocol.
pub struct GuacamoleBackend {
    ws_url: String,
    origin: Option<String>,
    state: Arc<Mutex<GuacState>>,
    sink: Arc<AsyncMutex<Option<WsSink>>>,
    pointer: Mutex<(i32, i32, u32)>,
    gen_tx: watch::Sender<u64>,
    closed_tx: watch::Sender<Option<Error>>,
    task: AsyncMutex<Option<JoinHandle<()>>>,
    next_stream: Mutex<u32>,
}

impl GuacamoleBackend {
    pub fn new(ws_url: String, origin: Option<String>) -> Self {
        let (gen_tx, _) = watch::channel(0);
        let (closed_tx, _) = watch::channel(None);
        Self {
            ws_url,
            origin,
            state: Arc::new(Mutex::new(GuacState::new())),
            sink: Arc::new(AsyncMutex::new(None)),
            pointer: Mutex::new((0, 0, 0)),
            gen_tx,
            closed_tx,
            task: AsyncMutex::new(None),
            next_stream: Mutex::new(1),
        }
    }

    async fn send_all(&self, instructions: Vec<String>) -> Result<()> {
        let mut guard = self.sink.lock().await;
        let sink = guard
            .as_mut()
            .ok_or_else(|| Error::NotConnected("guacamole session not connected".into()))?;
        for inst in instructions {
            sink.send(Message::Text(inst.into()))
                .await
                .map_err(|e| Error::ConnectionClosed(format!("guacamole send failed: {e}")))?;
        }
        Ok(())
    }

    fn alloc_stream(&self) -> String {
        let mut id = self.next_stream.lock().unwrap_or_else(|e| e.into_inner());
        let cur = *id;
        *id = id.wrapping_add(1);
        cur.to_string()
    }
}

#[async_trait]
impl SessionBackend for GuacamoleBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Console
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            clipboard: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        format!(
            "console (guacamole) {}",
            arc_core::redact_secrets(&self.ws_url)
        )
    }

    async fn connect(&self) -> Result<()> {
        let mut req = self.ws_url.clone().into_client_request().map_err(|e| {
            Error::InvalidArgument(format!(
                "invalid guacamole URL: {}",
                arc_core::redact_secrets(&e.to_string())
            ))
        })?;
        let proto = GUAC_SUBPROTOCOL
            .parse()
            .map_err(|e| Error::Backend(format!("invalid guacamole subprotocol: {e}")))?;
        req.headers_mut().insert("Sec-WebSocket-Protocol", proto);
        if let Some(origin) = &self.origin {
            let val = origin
                .parse()
                .map_err(|e| Error::InvalidArgument(format!("invalid origin header: {e}")))?;
            req.headers_mut().insert("Origin", val);
        }

        let (ws, _) = connect_async(req).await.map_err(|e| {
            Error::ConnectionClosed(format!(
                "guacamole connect failed: {}",
                arc_core::redact_secrets(&e.to_string())
            ))
        })?;
        let (sink, mut stream) = ws.split();
        *self.sink.lock().await = Some(sink);
        let _ = self.closed_tx.send(None);

        let state = self.state.clone();
        let sink_ref = self.sink.clone();
        let gen_tx = self.gen_tx.clone();
        let closed_tx = self.closed_tx.clone();

        let handle = tokio::spawn(async move {
            let mut buf = String::new();
            let mut close_err: Option<Error> = None;

            while let Some(msg) = stream.next().await {
                let text = match msg {
                    Ok(Message::Text(t)) => t.to_string(),
                    Ok(Message::Binary(b)) => String::from_utf8_lossy(&b).into_owned(),
                    Ok(Message::Close(_)) => {
                        close_err = Some(Error::ConnectionClosed("guacamole closed".into()));
                        break;
                    }
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
                    Err(e) => {
                        close_err = Some(Error::ConnectionClosed(format!(
                            "guacamole recv failed: {e}"
                        )));
                        break;
                    }
                };
                buf.push_str(&text);
                let insts = match decode_instructions(&mut buf) {
                    Ok(i) => i,
                    Err(e) => {
                        close_err = Some(e);
                        break;
                    }
                };
                let mut replies = Vec::new();
                let mut publish_gen = None;
                {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    for inst in &insts {
                        match guard.apply(inst) {
                            Ok((r, dirty)) => {
                                replies.extend(r);
                                if dirty {
                                    publish_gen = Some(guard.generation);
                                }
                            }
                            Err(e) => {
                                guard.last_error = Some(e.clone());
                                close_err = Some(e);
                                break;
                            }
                        }
                    }
                }
                if !replies.is_empty() {
                    let mut s = sink_ref.lock().await;
                    if let Some(ws_sink) = s.as_mut() {
                        for r in replies {
                            if ws_sink.send(Message::Text(r.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                if let Some(g) = publish_gen {
                    let _ = gen_tx.send(g);
                }
                if close_err.is_some() {
                    break;
                }
            }
            *sink_ref.lock().await = None;
            let _ = closed_tx.send(
                close_err
                    .or_else(|| Some(Error::ConnectionClosed("guacamole session ended".into()))),
            );
        });

        *self.task.lock().await = Some(handle);
        Ok(())
    }

    async fn wait_until_closed(&self) {
        let mut rx = self.closed_tx.subscribe();
        while rx.borrow().is_none() {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    fn last_error(&self) -> Option<Error> {
        self.closed_tx
            .borrow()
            .clone()
            .or_else(|| self.state.lock().ok().and_then(|s| s.last_error.clone()))
    }

    fn frame(&self) -> Option<Frame> {
        self.state.lock().ok().and_then(|s| s.frame())
    }

    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        let mut rx = self.gen_tx.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if *rx.borrow() > after {
                return Ok(self.frame());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            if tokio::time::timeout(remaining, rx.changed()).await.is_err() {
                return Ok(None);
            }
        }
    }

    async fn refresh(&self, timeout: Duration) -> Result<Frame> {
        if let Some(frame) = self.frame() {
            return Ok(frame);
        }
        self.frame_after(0, timeout)
            .await?
            .ok_or_else(|| Error::Timeout("no guacamole frame received yet".into()))
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let (w, h) = self
            .state
            .lock()
            .map(|s| (s.width, s.height))
            .unwrap_or((0, 0));
        Ok(vec![DisplayInfo {
            id: 0,
            x: 0,
            y: 0,
            width: w,
            height: h,
            name: "guacamole".into(),
            primary: true,
        }])
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        let insts = {
            let mut ptr = self.pointer.lock().unwrap_or_else(|e| e.into_inner());
            let (px, py, mask) = &mut *ptr;
            input_instructions(events, px, py, mask)
        };
        if !insts.is_empty() {
            self.send_all(insts).await?;
        }
        Ok(())
    }

    async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
        match op {
            ClipboardOp::Get => Ok(self.state.lock().ok().and_then(|s| s.clipboard.clone())),
            ClipboardOp::Set { text } => {
                if text.len() > CLIPBOARD_MAX_BYTES {
                    return Err(Error::InvalidArgument(format!(
                        "clipboard text exceeds {CLIPBOARD_MAX_BYTES} bytes"
                    )));
                }
                let stream = self.alloc_stream();
                let encoded = BASE64.encode(text.as_bytes());
                self.send_all(vec![
                    encode_instruction("clipboard", &[&stream, "text/plain"]),
                    encode_instruction("blob", &[&stream, &encoded]),
                    encode_instruction("end", &[&stream]),
                ])
                .await?;
                if let Ok(mut s) = self.state.lock() {
                    s.clipboard = Some(text);
                }
                Ok(None)
            }
        }
    }

    async fn disconnect(&self) {
        let _ = self
            .send_all(vec![encode_instruction("disconnect", &[])])
            .await;
        if let Some(handle) = self.task.lock().await.take() {
            handle.abort();
        }
        *self.sink.lock().await = None;
        let _ = self.closed_tx.send(Some(Error::ConnectionClosed(
            "guacamole session closed".into(),
        )));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_decode_instructions_with_utf8() {
        let a = encode_instruction("clipboard", &["1", "text/plain"]);
        let b = encode_instruction("key", &["65", "1"]);
        let c = encode_instruction("blob", &["1", "héllo"]);
        assert_eq!(a, "9.clipboard,1.1,10.text/plain;");
        assert_eq!(b, "3.key,2.65,1.1;");
        assert_eq!(c, "4.blob,1.1,5.héllo;");

        let mut buf = format!("{a}{b}{c}4.sync");
        let parsed = decode_instructions(&mut buf).unwrap();
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0], vec!["clipboard", "1", "text/plain"]);
        assert_eq!(parsed[1], vec!["key", "65", "1"]);
        assert_eq!(parsed[2], vec!["blob", "1", "héllo"]);
        assert_eq!(buf, "4.sync");
    }

    #[test]
    fn decode_rejects_malformed_length() {
        let mut buf = "x.abc;".to_string();
        assert!(decode_instructions(&mut buf).is_err());
    }

    #[test]
    fn canvas_decodes_png_copy_and_clipboard() {
        let mut img = image::RgbaImage::new(2, 2);
        img.put_pixel(0, 0, image::Rgba([255, 0, 0, 255]));
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(img)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let b64 = BASE64.encode(&png);

        let mut state = GuacState::new();
        state
            .apply(&["size".into(), "0".into(), "4".into(), "4".into()])
            .unwrap();
        let (replies, _) = state
            .apply(&[
                "img".into(),
                "1".into(),
                "14".into(),
                "0".into(),
                "image/png".into(),
                "1".into(),
                "1".into(),
            ])
            .unwrap();
        assert_eq!(replies, vec!["3.ack,1.1,2.OK,1.0;"]);
        state.apply(&["blob".into(), "1".into(), b64]).unwrap();
        let (_, dirty) = state.apply(&["end".into(), "1".into()]).unwrap();
        assert!(dirty);
        let frame = state.frame().unwrap();
        assert_eq!(frame.width, 4);
        assert_eq!(frame.height, 4);
        assert_eq!(frame.pixel(1, 1), Some([255, 0, 0, 255]));

        state
            .apply(&[
                "copy".into(),
                "0".into(),
                "1".into(),
                "1".into(),
                "1".into(),
                "1".into(),
                "14".into(),
                "0".into(),
                "3".into(),
                "3".into(),
            ])
            .unwrap();
        assert_eq!(state.frame().unwrap().pixel(3, 3), Some([255, 0, 0, 255]));

        state
            .apply(&["clipboard".into(), "2".into(), "text/plain".into()])
            .unwrap();
        state
            .apply(&["blob".into(), "2".into(), BASE64.encode(b"copied")])
            .unwrap();
        state.apply(&["end".into(), "2".into()]).unwrap();
        assert_eq!(state.clipboard.as_deref(), Some("copied"));
    }

    #[test]
    fn input_instructions_encode_mouse_and_keys() {
        let mut x = 0;
        let mut y = 0;
        let mut mask = 0;
        let insts = input_instructions(
            &[
                InputEvent::Move { x: 10, y: 20 },
                InputEvent::Button {
                    button: PointerButton::Left,
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key: Key::Char('a'),
                    state: ButtonState::Down,
                },
                InputEvent::Key {
                    key: Key::Char('a'),
                    state: ButtonState::Up,
                },
            ],
            &mut x,
            &mut y,
            &mut mask,
        );
        assert_eq!(insts[0], "5.mouse,2.10,2.20,1.0;");
        assert_eq!(insts[1], "5.mouse,2.10,2.20,1.1;");
        assert_eq!(insts[2], "3.key,2.97,1.1;");
        assert_eq!(insts[3], "3.key,2.97,1.0;");
    }
}
