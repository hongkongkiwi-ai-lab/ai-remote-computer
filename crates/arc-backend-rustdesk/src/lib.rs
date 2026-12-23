//! RustDesk backend that drives an external `headless-client` sidecar over its
//! loopback WebSocket API.
//!
//! The sidecar (built from the `rustdesk-ai-remote` RustDesk fork) owns the
//! RustDesk protocol and exposes a request/response JSON API tagged by `type`:
//! `screenshot`, `status`, `screensize`, `mousemove`, `mousedown`, `mouseup`,
//! `click`, `scroll`, `keydown`, `keyup`, `type`, `hotkey`, `release_all`. It
//! has no push channel, so this backend takes a screenshot whenever a fresh
//! frame is requested.
//!
//! The sidecar's WebSocket has no authentication of its own, so it is bound to
//! loopback and this process is its only client.

use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_core::Protocol;
use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::error::{Error, Result};
use arc_core::frame::Frame;
use arc_core::input::{ButtonState, InputEvent, Key, PointerButton};
use async_trait::async_trait;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

/// How long the sidecar gets to reach the `connected` state and show a frame
/// (relay handshakes are slow).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
/// How often to ask again for a screenshot the sidecar has no frame for yet.
const NO_FRAME_POLL: Duration = Duration::from_millis(200);
/// What the sidecar answers a screenshot with before the peer sent a frame.
const NO_FRAME_YET: &str = "No frame yet";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
/// Interval between `status` polls while watching for a drop.
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_PNG_BYTES: usize = 64 << 20;

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;

struct Sidecar {
    child: Child,
    socket: AsyncMutex<Socket>,
}

impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct State {
    sidecar: AsyncMutex<Option<Sidecar>>,
    /// Newest screenshot; each capture bumps `generation`.
    frame: Mutex<Option<Arc<Frame>>>,
    last_error: Mutex<Option<Error>>,
    /// Position of the last `mousemove` sent; button and wheel events carry it too.
    pointer: Mutex<(i32, i32)>,
    closed: tokio::sync::Notify,
    watcher: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// RustDesk backend through the `headless-client` sidecar.
pub struct RustdeskBackend {
    id: String,
    server: String,
    key: Option<String>,
    password: Option<arc_core::SecretString>,
    binary: PathBuf,
    state: Arc<State>,
}

impl RustdeskBackend {
    /// Builds an unconnected backend. `endpoint.host` is the RustDesk ID,
    /// `options.server` the rendezvous server (`host:port`), `options.binary`
    /// the sidecar executable and `options.key` the server key.
    pub fn new(endpoint: &Endpoint) -> Result<Self> {
        let id = endpoint.host.trim().to_string();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::InvalidArgument(format!(
                "rustdesk device host must be the numeric RustDesk ID, got {id:?}"
            )));
        }
        let server = endpoint
            .option("server")
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "rustdesk devices need option `server` (rendezvous host:port)".into(),
                )
            })?
            .to_string();
        let binary = endpoint
            .option("binary")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("ARC_RUSTDESK_CLIENT").map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from("headless-client"));
        let state = Arc::new(State {
            sidecar: AsyncMutex::new(None),
            frame: Mutex::new(None),
            last_error: Mutex::new(None),
            pointer: Mutex::new((0, 0)),
            closed: tokio::sync::Notify::new(),
            watcher: Mutex::new(None),
        });
        Ok(Self {
            id,
            server,
            key: endpoint.option("key").map(str::to_string),
            password: endpoint.password.clone(),
            binary,
            state,
        })
    }

    async fn request(&self, request: Value) -> Result<Value> {
        let guard = self.state.sidecar.lock().await;
        let sidecar = guard
            .as_ref()
            .ok_or_else(|| Error::NotConnected("sidecar is not running".into()))?;
        let mut socket = sidecar.socket.lock().await;
        socket
            .send(Message::Text(request.to_string().into()))
            .await
            .map_err(|error| Error::ConnectionClosed(error.to_string()))?;
        let reply = timeout(REQUEST_TIMEOUT, async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Text(text))) => {
                        break serde_json::from_str::<Value>(text.as_str()).map_err(|e| {
                            Error::Protocol(format!("sidecar sent invalid JSON: {e}"))
                        });
                    }
                    Some(Ok(Message::Binary(_)))
                    | Some(Ok(Message::Ping(_)))
                    | Some(Ok(Message::Pong(_)))
                    | Some(Ok(Message::Frame(_))) => continue,
                    Some(Ok(Message::Close(_))) | None => {
                        break Err(Error::ConnectionClosed(
                            "sidecar closed its WebSocket".into(),
                        ));
                    }
                    Some(Err(error)) => break Err(Error::ConnectionClosed(error.to_string())),
                }
            }
        })
        .await;
        let value = match reply {
            Ok(Ok(value)) => value,
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(Error::Timeout("sidecar reply".into())),
        };
        if value["type"] == "error" {
            return Err(self.sidecar_error(&value));
        }
        Ok(value)
    }

    async fn status(&self) -> Result<Value> {
        self.request(json!({"type": "status"})).await
    }

    async fn capture(&self) -> Result<Frame> {
        let reply = self
            .request(json!({"type": "screenshot", "max_width": 0, "format": "png"}))
            .await?;
        let data = reply["data"]
            .as_str()
            .ok_or_else(|| Error::Protocol(format!("unexpected screenshot reply: {reply}")))?;
        let png = decode_base64(data)?;
        let image = image::load_from_memory_with_format(&png, image::ImageFormat::Png)
            .map_err(|e| Error::Protocol(format!("sidecar sent an undecodable PNG: {e}")))?;
        let mut rgba = image.to_rgba8();
        // Screens are opaque; frames promise an alpha of 255.
        for pixel in rgba.pixels_mut() {
            pixel.0[3] = 255;
        }
        let (width, height) = (rgba.width(), rgba.height());
        let generation = self.generation() + 1;
        let frame = Frame::new(width, height, generation, Arc::from(rgba.into_raw()))?;
        *self
            .state
            .frame
            .lock()
            .map_err(|_| Error::Backend("frame lock poisoned".into()))? =
            Some(Arc::new(frame.clone()));
        Ok(frame)
    }

    /// Takes a screenshot, asking again while the sidecar has no frame yet: it
    /// reports `connected` before the peer sent its first frame.
    async fn capture_until(&self, deadline: tokio::time::Instant) -> Result<Frame> {
        loop {
            let attempt = self.capture().await;
            let waiting =
                matches!(&attempt, Err(Error::Timeout(reason)) if reason.contains(NO_FRAME_YET));
            if !waiting || tokio::time::Instant::now() >= deadline {
                return attempt;
            }
            tokio::time::sleep(NO_FRAME_POLL).await;
        }
    }

    fn generation(&self) -> u64 {
        self.state
            .frame
            .lock()
            .ok()
            .and_then(|frame| frame.as_ref().map(|frame| frame.generation))
            .unwrap_or(0)
    }

    fn pointer(&self) -> Result<(i32, i32)> {
        self.state
            .pointer
            .lock()
            .map(|pointer| *pointer)
            .map_err(|_| Error::Backend("pointer lock poisoned".into()))
    }

    fn set_pointer(&self, pointer: (i32, i32)) -> Result<()> {
        *self
            .state
            .pointer
            .lock()
            .map_err(|_| Error::Backend("pointer lock poisoned".into()))? = pointer;
        Ok(())
    }

    fn sidecar_error(&self, reply: &Value) -> Error {
        let message = reply["message"]
            .as_str()
            .unwrap_or("unknown sidecar error")
            .to_string();
        if message.contains("No active session") {
            Error::ConnectionClosed(message)
        } else if message.contains(NO_FRAME_YET) {
            Error::Timeout(format!("headless-client: {message}"))
        } else {
            Error::Backend(format!("headless-client: {message}"))
        }
    }

    /// Waits until the sidecar reports `connected`, or fails when the session ends first.
    async fn wait_connected(&self, deadline: tokio::time::Instant) -> Result<()> {
        loop {
            let status = self.status().await?;
            let state = status["state"].as_str().unwrap_or_default();
            if state == "connected" {
                return Ok(());
            }
            // After a refused login the sidecar waits in `awaiting_accept` for a
            // password it is never given, so there is nothing to wait for.
            if let Some(reason) = status["login_error"].as_str().filter(|r| !r.is_empty()) {
                return Err(Error::AuthFailed(reason.to_string()));
            }
            if state == "disconnected" {
                let reason = status["disconnect_reason"]
                    .as_str()
                    .or_else(|| status["login_error"].as_str())
                    .unwrap_or("the RustDesk session ended");
                return Err(Error::ConnectionClosed(reason.to_string()));
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(Error::Timeout(format!(
                    "RustDesk session to leave state {state:?}"
                )));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Starts the sidecar on a fresh loopback port and connects to its WebSocket.
    /// Retries with another port when the sidecar exits at once (the port was
    /// taken between our probe and its bind).
    async fn spawn_sidecar(&self) -> Result<Sidecar> {
        let mut last_failure = "headless-client could not start".to_string();
        for _ in 0..3 {
            let port = free_port()?;
            let mut command = Command::new(&self.binary);
            command
                .arg("--id")
                .arg(&self.id)
                .arg("-s")
                .arg(&self.server)
                .arg("--ws-bind")
                .arg("127.0.0.1")
                .arg("--ws-port")
                .arg(port.to_string())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            if let Some(key) = &self.key {
                command.arg("-k").arg(key);
            }
            command.stdin(if self.password.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
            if self.password.is_some() {
                command.arg("--password-stdin");
            }
            let mut child = command.spawn().map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Error::Unsupported(
                        "rustdesk",
                        format!(
                            "sidecar {} not found; set options.binary or ARC_RUSTDESK_CLIENT",
                            self.binary.display()
                        ),
                    )
                } else {
                    Error::from_io(error)
                }
            })?;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin
                    .write_all(
                        self.password
                            .as_ref()
                            .map(|p| p.expose())
                            .unwrap_or_default()
                            .as_bytes(),
                    )
                    .await;
                let _ = stdin.write_all(b"\n").await;
            }
            let url = format!("ws://{}:{port}", Ipv4Addr::LOCALHOST);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut exited_early = false;
            while tokio::time::Instant::now() < deadline {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let _ = child.kill().await;
                        last_failure = format!("headless-client exited with {status}");
                        exited_early = true;
                        break;
                    }
                    Ok(None) => {}
                    Err(error) => return Err(Error::from_io(error)),
                }
                if let Ok((socket, _)) = connect_async(&url).await {
                    return Ok(Sidecar {
                        child,
                        socket: AsyncMutex::new(socket),
                    });
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !exited_early {
                let _ = child.kill().await;
                return Err(Error::Backend(format!(
                    "headless-client did not open its WebSocket on port {port}"
                )));
            }
        }
        Err(Error::Backend(last_failure))
    }

    /// The sidecar takes the pointer position with every button and wheel
    /// event, so `pointer` is the position of the last move.
    fn input_json(&self, events: &[InputEvent], pointer: &mut (i32, i32)) -> Vec<Value> {
        let mut out = Vec::with_capacity(events.len());
        let button = |button: PointerButton| match button {
            PointerButton::Left
            | PointerButton::WheelUp
            | PointerButton::WheelDown
            | PointerButton::WheelLeft
            | PointerButton::WheelRight => "left",
            PointerButton::Middle => "middle",
            PointerButton::Right | PointerButton::Back | PointerButton::Forward => "right",
        };
        for event in events {
            match *event {
                InputEvent::Move { x, y } => {
                    *pointer = (x, y);
                    out.push(json!({"type": "mousemove", "x": x, "y": y}))
                }
                InputEvent::Button { button: b, state } if b.is_wheel() => {
                    if state == ButtonState::Down {
                        let (vertical, horizontal) = match b {
                            PointerButton::WheelUp => (-1, 0),
                            PointerButton::WheelDown => (1, 0),
                            PointerButton::WheelLeft => (0, -1),
                            _ => (0, 1),
                        };
                        out.push(json!({"type": "scroll", "x": pointer.0, "y": pointer.1, "dx": horizontal, "dy": vertical}));
                    }
                }
                InputEvent::Button { button: b, state } => {
                    let kind = if state == ButtonState::Down {
                        "mousedown"
                    } else {
                        "mouseup"
                    };
                    out.push(
                        json!({"type": kind, "x": pointer.0, "y": pointer.1, "button": button(b)}),
                    );
                }
                InputEvent::Wheel {
                    horizontal,
                    vertical,
                } => {
                    if vertical != 0 || horizontal != 0 {
                        out.push(json!({"type": "scroll", "x": pointer.0, "y": pointer.1, "dx": horizontal, "dy": vertical}));
                    }
                }
                // Characters are typed as text; named keys go through key down/up events.
                InputEvent::Key {
                    key: Key::Char(c),
                    state: ButtonState::Down,
                } => out.push(json!({"type": "type", "text": c.to_string()})),
                InputEvent::Key {
                    key: Key::Char(_),
                    state: ButtonState::Up,
                } => {}
                InputEvent::Key { key, state } => {
                    let kind = if state == ButtonState::Down {
                        "keydown"
                    } else {
                        "keyup"
                    };
                    out.push(json!({"type": kind, "key": key.to_string()}));
                }
            }
        }
        out
    }
}

fn free_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(Error::from_io)?;
    Ok(listener.local_addr().map_err(Error::from_io)?.port())
}

fn decode_base64(text: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    if text.len() > MAX_PNG_BYTES * 2 {
        return Err(Error::Protocol("sidecar screenshot is too large".into()));
    }
    base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .map_err(|_| Error::Protocol("sidecar screenshot is not base64".into()))
}

/// Asks the sidecar for its state. `None` when it can no longer answer.
async fn probe(state: &State) -> Option<Value> {
    let mut guard = state.sidecar.lock().await;
    let sidecar = guard.as_mut()?;
    if matches!(sidecar.child.try_wait(), Ok(Some(_))) {
        return None;
    }
    let mut socket = sidecar.socket.lock().await;
    socket
        .send(Message::Text(json!({"type": "status"}).to_string().into()))
        .await
        .ok()?;
    match timeout(REQUEST_TIMEOUT, socket.next()).await {
        Ok(Some(Ok(Message::Text(text)))) => serde_json::from_str(text.as_str()).ok(),
        _ => None,
    }
}

/// Polls `status` until the session ends or the sidecar exits.
async fn watch(state: Arc<State>) {
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let ended = match probe(&state).await {
            Some(status) => status["state"] == "disconnected",
            None => true,
        };
        if ended {
            if let Ok(mut error) = state.last_error.lock() {
                *error = Some(Error::ConnectionClosed("RustDesk session ended".into()));
            }
            state.closed.notify_waiters();
            return;
        }
    }
}

#[async_trait]
impl SessionBackend for RustdeskBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Rustdesk
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            multi_display: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        format!(
            "rustdesk://{} via {} on {}",
            self.id,
            self.server,
            self.binary.display()
        )
    }

    async fn connect(&self) -> Result<()> {
        self.disconnect().await;
        *self
            .state
            .last_error
            .lock()
            .map_err(|_| Error::Backend("error lock poisoned".into()))? = None;
        let sidecar = self.spawn_sidecar().await?;
        *self.state.sidecar.lock().await = Some(sidecar);
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        self.wait_connected(deadline).await?;
        self.capture_until(deadline).await?;
        *self
            .state
            .watcher
            .lock()
            .map_err(|_| Error::Backend("watcher lock poisoned".into()))? =
            Some(tokio::spawn(watch(self.state.clone())));
        Ok(())
    }

    async fn wait_until_closed(&self) {
        loop {
            let notified = self.state.closed.notified();
            tokio::pin!(notified);
            tokio::select! {
                _ = &mut notified => return,
                _ = tokio::time::sleep(POLL_INTERVAL) => {
                    if self.last_error().is_some() {
                        return;
                    }
                }
            }
        }
    }

    fn last_error(&self) -> Option<Error> {
        self.state
            .last_error
            .lock()
            .ok()
            .and_then(|error| error.clone())
    }

    fn frame(&self) -> Option<Frame> {
        self.state
            .frame
            .lock()
            .ok()
            .and_then(|frame| frame.as_deref().cloned())
    }

    async fn refresh(&self, timeout: Duration) -> Result<Frame> {
        if self.last_error().is_some() {
            return Err(Error::NotConnected("disconnected".into()));
        }
        self.capture_until(tokio::time::Instant::now() + timeout)
            .await
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let reply = self.request(json!({"type": "screensize"})).await?;
        let sizes = reply["sizes"]
            .as_array()
            .ok_or_else(|| Error::Protocol(format!("unexpected screensize reply: {reply}")))?;
        let mut displays = Vec::with_capacity(sizes.len());
        for (index, size) in sizes.iter().enumerate() {
            let mut values = size.as_array().into_iter().flatten().map(Value::as_u64);
            let (Some(Some(id)), Some(Some(width)), Some(Some(height))) =
                (values.next(), values.next(), values.next())
            else {
                return Err(Error::Protocol(format!(
                    "unexpected screensize entry: {size}"
                )));
            };
            displays.push(DisplayInfo {
                x: 0,
                y: 0,
                id: u32::try_from(id).unwrap_or(u32::MAX),
                width: u32::try_from(width).unwrap_or(u32::MAX),
                height: u32::try_from(height).unwrap_or(u32::MAX),
                name: id.to_string(),
                primary: index == 0,
            });
        }
        Ok(displays)
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        let mut pointer = self.pointer()?;
        // One event at a time, so the pointer only advances for requests the
        // sidecar took.
        for event in events {
            for request in self.input_json(std::slice::from_ref(event), &mut pointer) {
                self.request(request).await?;
                self.set_pointer(pointer)?;
            }
        }
        Ok(())
    }

    async fn clipboard(&self, _: ClipboardOp) -> Result<Option<String>> {
        Err(Error::Unsupported(
            "rustdesk",
            "clipboard access through the sidecar".into(),
        ))
    }

    async fn disconnect(&self) {
        if let Some(mut sidecar) = self.state.sidecar.lock().await.take() {
            let _ = sidecar
                .socket
                .lock()
                .await
                .send(Message::Text(
                    json!({"type": "release_all"}).to_string().into(),
                ))
                .await;
            let _ = sidecar.child.kill().await;
        }
        self.state.closed.notify_waiters();
        if let Some(watcher) = self
            .state
            .watcher
            .lock()
            .ok()
            .and_then(|mut watcher| watcher.take())
        {
            watcher.abort();
        }
    }
}

/// Creates RustDesk backends.
pub struct RustdeskFactory;

#[async_trait]
impl BackendFactory for RustdeskFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Rustdesk
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        Ok(Arc::new(RustdeskBackend::new(endpoint)?))
    }
}

/// Builds the endpoint options the CLI stores for a RustDesk device.
pub fn endpoint_options(
    server: &str,
    key: Option<&str>,
    binary: Option<&str>,
) -> std::collections::BTreeMap<String, String> {
    let mut options = std::collections::BTreeMap::new();
    options.insert("server".to_string(), server.to_string());
    if let Some(key) = key.filter(|k| !k.is_empty()) {
        options.insert("key".to_string(), key.to_string());
    }
    if let Some(binary) = binary.filter(|b| !b.is_empty()) {
        options.insert("binary".to_string(), binary.to_string());
    }
    options
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    /// A 1x1 opaque PNG.
    const PNG_1X1: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";

    /// A mock that answers `status` with `status` and the first `no_frame`
    /// screenshots with the sidecar's `No frame yet`.
    async fn mock_sidecar(
        status: Value,
        mut no_frame: usize,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<Value>,
    ) {
        use tokio::sync::mpsc;
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket =
                tokio_tungstenite::accept_hdr_async(stream, |_: &Request, response: Response| {
                    Ok(response)
                })
                .await
                .unwrap();
            loop {
                let message = match socket.next().await {
                    Some(Ok(message)) => message,
                    _ => break,
                };
                let Message::Text(text) = message else {
                    break;
                };
                let request: Value = serde_json::from_str(&text).unwrap();
                let _ = tx.send(request.clone());
                let reply = match request["type"].as_str().unwrap_or_default() {
                    "status" => status.clone(),
                    "screenshot" if no_frame > 0 => {
                        no_frame -= 1;
                        json!({"type": "error", "message": "Frame decode failed: No frame yet"})
                    }
                    "screenshot" => {
                        json!({"type": "screenshot", "format": "png", "width": 1, "height": 1, "age_ms": 0, "data": PNG_1X1})
                    }
                    "screensize" => {
                        json!({"type": "screensize", "sizes": [[0, 640, 480], [1, 1280, 720]]})
                    }
                    "release_all" => json!({"type": "ok"}),
                    "bogus" => json!({"type": "error", "message": "Invalid: bogus"}),
                    _ => json!({"type": "ok"}),
                };
                if socket
                    .send(Message::Text(reply.to_string().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        (addr, rx)
    }

    fn backend(addr: std::net::SocketAddr) -> RustdeskBackend {
        let _ = addr;
        RustdeskBackend {
            id: "123456789".into(),
            server: "127.0.0.1:21116".into(),
            key: None,
            password: None,
            binary: PathBuf::from("headless-client"),
            state: Arc::new(State {
                sidecar: AsyncMutex::new(None),
                frame: Mutex::new(None),
                last_error: Mutex::new(None),
                pointer: Mutex::new((0, 0)),
                closed: tokio::sync::Notify::new(),
                watcher: Mutex::new(None),
            }),
        }
    }

    #[tokio::test]
    async fn request_reply_and_input_translation() {
        let (addr, mut requests) = mock_sidecar(
            json!({"type": "status", "state": "connected", "screen": [640, 480]}),
            0,
        )
        .await;
        let backend = backend(addr);
        let (stream, _) = connect_async(format!("ws://{addr}")).await.unwrap();
        *backend.state.sidecar.lock().await = Some(Sidecar {
            child: spawn_sleeper(),
            socket: AsyncMutex::new(stream),
        });
        assert_eq!(backend.status().await.unwrap()["state"], "connected");

        let frame = backend.capture().await.unwrap();
        assert_eq!((frame.width, frame.height, frame.generation), (1, 1, 1));
        assert_eq!(frame.pixel(0, 0).unwrap(), [255, 0, 0, 255]);

        let displays = backend.displays().await.unwrap();
        assert_eq!((displays.len(), displays[1].width), (2, 1280));

        while requests.try_recv().is_ok() {}
        backend
            .input(&[
                InputEvent::Move { x: 10, y: 20 },
                InputEvent::Button {
                    button: PointerButton::Left,
                    state: ButtonState::Down,
                },
                InputEvent::Wheel {
                    horizontal: 0,
                    vertical: -2,
                },
                InputEvent::Key {
                    key: Key::ControlLeft,
                    state: ButtonState::Down,
                },
            ])
            .await
            .unwrap();
        let mut sent = Vec::new();
        for _ in 0..4 {
            sent.push(requests.recv().await.unwrap());
        }
        // The sidecar wants the pointer position with button and wheel events.
        assert_eq!(
            sent,
            vec![
                json!({"type": "mousemove", "x": 10, "y": 20}),
                json!({"type": "mousedown", "x": 10, "y": 20, "button": "left"}),
                json!({"type": "scroll", "x": 10, "y": 20, "dx": 0, "dy": -2}),
                json!({"type": "keydown", "key": "ctrl"}),
            ]
        );
        // A button on its own goes to where the pointer was last moved.
        backend
            .input(&[InputEvent::Button {
                button: PointerButton::Left,
                state: ButtonState::Up,
            }])
            .await
            .unwrap();
        assert_eq!(
            requests.recv().await.unwrap(),
            json!({"type": "mouseup", "x": 10, "y": 20, "button": "left"})
        );

        let err = backend
            .request(json!({"type": "bogus"}))
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::Backend(_)), "{err}");
        backend.disconnect().await;
    }

    /// A child that outlives the test unless killed; `sleep` does not exist on Windows.
    fn spawn_sleeper() -> Child {
        #[cfg(windows)]
        return Command::new("cmd")
            .args(["/C", "ping", "-n", "30", "127.0.0.1"])
            .spawn()
            .unwrap();
        #[cfg(not(windows))]
        Command::new("sleep").arg("30").spawn().unwrap()
    }

    /// A backend whose sidecar socket answers `status` with `status` and the
    /// first `no_frame` screenshots with `No frame yet`.
    async fn backend_with_status(status: Value, no_frame: usize) -> RustdeskBackend {
        let (addr, _requests) = mock_sidecar(status, no_frame).await;
        let backend = backend(addr);
        let (stream, _) = connect_async(format!("ws://{addr}")).await.unwrap();
        *backend.state.sidecar.lock().await = Some(Sidecar {
            child: spawn_sleeper(),
            socket: AsyncMutex::new(stream),
        });
        backend
    }

    fn connect_deadline() -> tokio::time::Instant {
        tokio::time::Instant::now() + CONNECT_TIMEOUT
    }

    #[tokio::test]
    async fn asks_again_while_the_sidecar_has_no_frame_yet() {
        // The sidecar reports `connected` before the peer sent its first frame.
        let backend = backend_with_status(json!({"type": "status", "state": "connected"}), 2).await;
        let frame = backend
            .capture_until(tokio::time::Instant::now() + Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!((frame.width, frame.height), (1, 1));
        // Past the deadline the sidecar's answer is the error.
        let backend =
            backend_with_status(json!({"type": "status", "state": "connected"}), usize::MAX).await;
        let error = backend
            .capture_until(tokio::time::Instant::now())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(error, Error::Timeout(ref reason) if reason.contains("No frame yet")),
            "{error}"
        );
    }

    #[tokio::test]
    async fn refused_login_is_auth_failed_and_an_ended_session_says_why() {
        // After a refused login the sidecar stays in `awaiting_accept` and only
        // `login_error` tells; a failed connection reports `disconnect_reason`.
        let backend = backend_with_status(
            json!({
                "type": "status",
                "state": "awaiting_accept",
                "login_error": "Wrong Password",
                "target_id": "123456789",
            }),
            0,
        )
        .await;
        let err = backend
            .wait_connected(connect_deadline())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::AuthFailed(ref reason) if reason == "Wrong Password"),
            "{err}"
        );

        let backend = backend_with_status(
            json!({
                "type": "status",
                "state": "disconnected",
                "disconnect_reason": "Connection failed: Key mismatch",
            }),
            0,
        )
        .await;
        let err = backend
            .wait_connected(connect_deadline())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(err, Error::ConnectionClosed(ref reason) if reason == "Connection failed: Key mismatch"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn missing_sidecar_binary_is_reported_as_unsupported() {
        let mut endpoint = Endpoint::new(Protocol::Rustdesk, "123456789");
        endpoint
            .options
            .insert("server".into(), "127.0.0.1:21116".into());
        endpoint
            .options
            .insert("binary".into(), "/nonexistent/headless-client".into());
        let backend = RustdeskBackend::new(&endpoint).unwrap();
        let err = backend.connect().await.err().unwrap();
        assert!(matches!(err, Error::Unsupported(_, _)), "{err}");
        let _ = backend;
        let mut bad = Endpoint::new(Protocol::Rustdesk, "not-an-id");
        bad.options.insert("server".into(), "x".into());
        assert!(RustdeskBackend::new(&bad).is_err());
    }
}
