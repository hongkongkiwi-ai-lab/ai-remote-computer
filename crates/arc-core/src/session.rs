//! Session supervision: connect timeouts, automatic reconnects, screenshots and input.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};
use tracing::{debug, info};

use crate::backend::{BackendRegistry, ClipboardOp, DisplayInfo, Endpoint, SessionBackend};
use crate::coords::{Point, Rect};
use crate::error::{Error, Result};
use crate::frame::Frame;
use crate::image;
use crate::input::{Action, Command, CoordSpace, InputEvent, InputOptions};
use crate::protocol::Protocol;

/// How long a single connection attempt may take before it is abandoned.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Reconnect attempts after an established session drops.
pub const DEFAULT_MAX_RECONNECTS: u32 = 5;
pub const DEFAULT_MAX_SESSIONS: usize = 8;
/// Upper bound on asking the remote for a complete fresh frame.
pub const REFRESH_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ImageFormat {
    #[default]
    Png,
    Jpeg,
}

impl ImageFormat {
    fn mime(self) -> &'static str {
        match self {
            ImageFormat::Png => "image/png",
            ImageFormat::Jpeg => "image/jpeg",
        }
    }
}

/// Overlay a `cols` x `rows` grid to make positions easier to describe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GridSpec {
    pub cols: u32,
    pub rows: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScreenshotOptions {
    /// Downscale so the image is at most this many pixels wide (saves tokens).
    #[serde(default)]
    pub max_width: Option<u32>,
    #[serde(default)]
    pub format: ImageFormat,
    /// 1..=100, JPEG only.
    #[serde(default = "default_jpeg_quality")]
    pub jpeg_quality: u8,
    /// Only return this region, in frame pixels.
    #[serde(default)]
    pub crop: Option<Rect>,
    #[serde(default)]
    pub grid: Option<GridSpec>,
    /// Return `unchanged` when the frame generation still equals this value.
    #[serde(default)]
    pub if_changed_since: Option<u64>,
    /// Ask the remote for a complete fresh frame first (default `true`).
    #[serde(default = "default_true")]
    pub refresh: bool,
}

fn default_jpeg_quality() -> u8 {
    80
}

fn default_true() -> bool {
    true
}

impl Default for ScreenshotOptions {
    fn default() -> Self {
        Self {
            max_width: None,
            format: ImageFormat::Png,
            jpeg_quality: default_jpeg_quality(),
            crop: None,
            grid: None,
            if_changed_since: None,
            refresh: true,
        }
    }
}

/// An encoded image derived from a [`Frame`].
#[derive(Debug, Clone)]
pub struct CapturedImage {
    /// The frame the image was rendered from.
    pub frame: Frame,
    pub data: Vec<u8>,
    pub mime: &'static str,
    pub width: u32,
    pub height: u32,
    /// Maps image pixels back to frame pixels.
    pub map: ImageMap,
}

/// Where an image pixel lands in the frame it was rendered from.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ImageMap {
    pub origin_x: f64,
    pub origin_y: f64,
    /// Frame pixels per image pixel.
    pub scale_x: f64,
    pub scale_y: f64,
}

impl ImageMap {
    pub fn identity() -> Self {
        Self {
            origin_x: 0.0,
            origin_y: 0.0,
            scale_x: 1.0,
            scale_y: 1.0,
        }
    }

    pub fn frame_point(&self, x: i32, y: i32) -> Point {
        Point {
            x: (self.origin_x + f64::from(x) * self.scale_x).round() as i32,
            y: (self.origin_y + f64::from(y) * self.scale_y).round() as i32,
        }
    }
}

impl CapturedImage {
    /// A PNG of the whole frame at native resolution.
    pub fn png(frame: Frame) -> Result<Self> {
        let width = frame.width;
        let height = frame.height;
        let data = image::encode_png(&frame)?;
        Ok(Self {
            frame,
            data,
            mime: "image/png",
            width,
            height,
            map: ImageMap::identity(),
        })
    }

    /// Renders a frame according to `opts`. Image pixel (0, 0) is the top-left
    /// corner of `opts.crop` (or of the frame).
    pub fn render(frame: Frame, opts: &ScreenshotOptions) -> Result<Self> {
        let (origin_x, origin_y) = match opts.crop {
            Some(rect) => (
                f64::from(rect.x.min(frame.width.saturating_sub(1))),
                f64::from(rect.y.min(frame.height.saturating_sub(1))),
            ),
            None => (0.0, 0.0),
        };
        let source = frame.clone();
        let frame = match opts.crop {
            Some(rect) => image::crop(&frame, rect)?,
            None => frame,
        };
        let (cropped_w, cropped_h) = (frame.width, frame.height);
        let frame = match opts.max_width {
            Some(max) => image::fit_width(&frame, max)?,
            None => frame,
        };
        let mut pixels: Vec<u8> = frame.pixels.to_vec();
        if let Some(grid) = opts.grid {
            image::draw_grid(&mut pixels, frame.width, frame.height, grid.cols, grid.rows);
        }
        let width = frame.width;
        let height = frame.height;
        let rendered = Frame::new(width, height, frame.generation, pixels.into())?;
        let data = match opts.format {
            ImageFormat::Png => image::encode_png(&rendered)?,
            ImageFormat::Jpeg => image::encode_jpeg(&rendered, opts.jpeg_quality)?,
        };
        Ok(Self {
            frame: source,
            data,
            mime: opts.format.mime(),
            width,
            height,
            map: ImageMap {
                origin_x,
                origin_y,
                scale_x: f64::from(cropped_w) / f64::from(width.max(1)),
                scale_y: f64::from(cropped_h) / f64::from(height.max(1)),
            },
        })
    }
}

#[derive(Debug, Clone)]
pub enum Capture {
    /// The frame generation matched `if_changed_since`; nothing was encoded.
    Unchanged {
        generation: u64,
    },
    Image(CapturedImage),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionState {
    Connecting,
    Connected,
    Reconnecting,
    Disconnected,
    Failed { reason: String },
}

impl SessionState {
    pub fn is_connected(&self) -> bool {
        matches!(self, SessionState::Connected)
    }

    fn is_active(&self) -> bool {
        matches!(
            self,
            SessionState::Connecting | SessionState::Connected | SessionState::Reconnecting
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            SessionState::Connecting => "connecting",
            SessionState::Connected => "connected",
            SessionState::Reconnecting => "reconnecting",
            SessionState::Disconnected => "disconnected",
            SessionState::Failed { .. } => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FrameInfo {
    pub width: u32,
    pub height: u32,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SessionSummary {
    pub id: String,
    pub protocol: Protocol,
    /// `host:port`, or the RustDesk ID.
    pub endpoint: String,
    #[serde(flatten)]
    pub state: SessionState,
    pub frame: Option<FrameInfo>,
    pub backend: String,
}

/// Owns every live session and enforces the global session limit.
pub struct SessionManager {
    backends: Arc<BackendRegistry>,
    connect_timeout: Duration,
    max_reconnects: u32,
    max_sessions: usize,
    sessions: Mutex<BTreeMap<String, Arc<SessionHandle>>>,
}

impl SessionManager {
    pub fn new(backends: Arc<BackendRegistry>) -> Self {
        Self {
            backends,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_reconnects: DEFAULT_MAX_RECONNECTS,
            max_sessions: DEFAULT_MAX_SESSIONS,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn with_limits(
        mut self,
        max_sessions: usize,
        connect_timeout: Duration,
        max_reconnects: u32,
    ) -> Self {
        self.max_sessions = max_sessions.max(1);
        self.connect_timeout = connect_timeout;
        self.max_reconnects = max_reconnects;
        self
    }

    pub fn backends(&self) -> &BackendRegistry {
        &self.backends
    }

    /// Creates a session, connects it and waits for the first frame.
    ///
    /// On failure the error names the session id and the session stays listed as
    /// `failed` (until the next connect), so agents can read the reason with
    /// `session_status`.
    pub async fn connect(&self, endpoint: Endpoint) -> Result<Arc<SessionHandle>> {
        let backend = self.backends.create(&endpoint).await?;
        {
            let mut sessions = self.lock_sessions()?;
            sessions.retain(|_, h| !matches!(h.state(), SessionState::Failed { .. }));
            if sessions.values().filter(|h| h.state().is_active()).count() >= self.max_sessions {
                return Err(Error::TooManySessions(self.max_sessions));
            }
        }
        let handle = Arc::new(SessionHandle::new(new_session_id()?, endpoint, backend));
        let (first, receiver) = oneshot::channel();
        let task = tokio::spawn(run_session(
            handle.clone(),
            first,
            self.connect_timeout,
            self.max_reconnects,
        ));
        *handle
            .task
            .lock()
            .map_err(|_| Error::Backend("session task lock poisoned".into()))? = Some(task);
        self.lock_sessions()?
            .insert(handle.id.clone(), handle.clone());
        match receiver.await {
            Ok(Ok(())) => {
                info!(session = %handle.id, protocol = %handle.endpoint.protocol, endpoint = %handle.endpoint.address(), "session connected");
                Ok(handle)
            }
            Ok(Err(error)) => {
                debug!(session = %handle.id, error = %error, "session failed to connect");
                Err(Error::ConnectFailed {
                    session: handle.id.clone(),
                    reason: error.to_string(),
                })
            }
            Err(_) => Err(Error::Backend(
                "session supervisor exited before reporting".into(),
            )),
        }
    }

    pub fn get(&self, id: &str) -> Result<Arc<SessionHandle>> {
        self.lock_sessions()?
            .get(id)
            .cloned()
            .ok_or_else(|| Error::SessionNotFound(id.to_string()))
    }

    pub fn list(&self) -> Vec<SessionSummary> {
        match self.lock_sessions() {
            Ok(sessions) => sessions.values().map(|handle| handle.summary()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Closes a session and removes it from the list.
    pub async fn close(&self, id: &str) -> Result<()> {
        let handle = self
            .lock_sessions()?
            .remove(id)
            .ok_or_else(|| Error::SessionNotFound(id.to_string()))?;
        info!(session = %id, "session closed");
        handle.close().await;
        Ok(())
    }

    pub async fn close_all(&self) {
        let handles: Vec<_> = self
            .lock_sessions()
            .map(|mut s| std::mem::take(&mut *s).into_values().collect())
            .unwrap_or_default();
        for handle in handles {
            handle.close().await;
        }
    }

    /// Connects a closed or failed session again, keeping its id.
    pub async fn reconnect(&self, id: &str) -> Result<Arc<SessionHandle>> {
        let handle = self.get(id)?;
        if handle.state().is_active() {
            return Ok(handle);
        }
        handle.stop_supervisor().await;
        let (first, receiver) = oneshot::channel();
        let task = tokio::spawn(run_session(
            handle.clone(),
            first,
            self.connect_timeout,
            self.max_reconnects,
        ));
        *handle
            .task
            .lock()
            .map_err(|_| Error::Backend("session task lock poisoned".into()))? = Some(task);
        match receiver.await {
            Ok(Ok(())) => Ok(handle),
            Ok(Err(error)) => Err(Error::ConnectFailed {
                session: id.to_string(),
                reason: error.to_string(),
            }),
            Err(_) => Err(Error::Backend(
                "session supervisor exited before reporting".into(),
            )),
        }
    }

    fn lock_sessions(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, Arc<SessionHandle>>>> {
        self.sessions
            .lock()
            .map_err(|_| Error::Backend("session list lock poisoned".into()))
    }
}

/// A supervised session. Cheap to clone; the supervisor task keeps it connected
/// while the session is in the manager's list.
pub struct SessionHandle {
    pub id: String,
    pub endpoint: Endpoint,
    backend: Arc<dyn SessionBackend>,
    state: watch::Sender<SessionState>,
    /// Bumped to tell the supervisor to stop.
    stop: watch::Sender<u64>,
    pointer: Mutex<Point>,
    last_image: Mutex<Option<ImageMap>>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl fmt::Debug for SessionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHandle")
            .field("id", &self.id)
            .field("endpoint", &self.endpoint)
            .finish()
    }
}

impl SessionHandle {
    fn new(id: String, endpoint: Endpoint, backend: Arc<dyn SessionBackend>) -> Self {
        Self {
            id,
            endpoint,
            backend,
            state: watch::channel(SessionState::Connecting).0,
            stop: watch::channel(0).0,
            pointer: Mutex::new(Point::default()),
            last_image: Mutex::new(None),
            task: Mutex::new(None),
        }
    }

    pub fn backend(&self) -> &Arc<dyn SessionBackend> {
        &self.backend
    }

    pub fn state(&self) -> SessionState {
        self.state.borrow().clone()
    }

    pub fn watch_state(&self) -> watch::Receiver<SessionState> {
        self.state.subscribe()
    }

    pub fn summary(&self) -> SessionSummary {
        let frame = self.backend.frame().map(|f| FrameInfo {
            width: f.width,
            height: f.height,
            generation: f.generation,
        });
        SessionSummary {
            id: self.id.clone(),
            protocol: self.endpoint.protocol,
            endpoint: self.endpoint.address(),
            state: self.state(),
            frame,
            backend: self.backend.describe(),
        }
    }

    /// Newest frame, even if the session has since dropped.
    pub fn frame(&self) -> Option<Frame> {
        self.backend.frame()
    }

    pub async fn screenshot(&self, opts: &ScreenshotOptions) -> Result<Capture> {
        self.require_connected()?;
        let frame = if opts.refresh {
            self.backend.refresh(REFRESH_TIMEOUT).await?
        } else {
            self.backend.frame().ok_or_else(|| self.not_connected())?
        };
        if opts.if_changed_since == Some(frame.generation) {
            return Ok(Capture::Unchanged {
                generation: frame.generation,
            });
        }
        let image = CapturedImage::render(frame, opts)?;
        *self
            .last_image
            .lock()
            .map_err(|_| Error::Backend("session image lock poisoned".into()))? = Some(image.map);
        Ok(Capture::Image(image))
    }

    /// Waits until no new frame has arrived for `quiet`, but at most `max`.
    /// Returns the frame generation observed last.
    pub async fn settle(&self, quiet: Duration, max: Duration) -> u64 {
        let mut generation = self.frame().map_or(0, |frame| frame.generation);
        let deadline = tokio::time::Instant::now() + max;
        loop {
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero() {
                return generation;
            }
            match self
                .backend
                .frame_after(generation, quiet.min(budget))
                .await
            {
                Ok(Some(frame)) => generation = frame.generation,
                Ok(None) | Err(_) => return generation,
            }
        }
    }

    /// Runs commands in order. Returns the frame generation observed after the
    /// optional settle wait.
    pub async fn input(&self, commands: &[Command], opts: &InputOptions) -> Result<u64> {
        self.require_connected()?;
        let map = match opts.coord_space {
            CoordSpace::Frame => ImageMap::identity(),
            CoordSpace::Image => self
                .last_image
                .lock()
                .map_err(|_| Error::Backend("session image lock poisoned".into()))?
                .ok_or_else(|| {
                    Error::InvalidArgument(
                        "coord_space=image needs a screenshot of this session first".into(),
                    )
                })?,
        };
        let mut pointer = *self
            .pointer
            .lock()
            .map_err(|_| Error::Backend("pointer lock poisoned".into()))?;
        let mut batch: Vec<InputEvent> = Vec::new();
        let mut actions = Vec::new();
        for command in commands {
            actions.clear();
            let command = command.mapped(|x, y| map.frame_point(x, y));
            pointer = command.expand(pointer, &mut actions);
            for action in &actions {
                match *action {
                    Action::Event(InputEvent::Move { x, y }) => {
                        pointer = Point { x, y };
                        batch.push(InputEvent::Move { x, y });
                    }
                    Action::Event(event) => batch.push(event),
                    Action::Sleep(duration) => {
                        self.flush_input(&mut batch).await?;
                        tokio::time::sleep(duration).await;
                    }
                }
            }
        }
        self.flush_input(&mut batch).await?;
        *self
            .pointer
            .lock()
            .map_err(|_| Error::Backend("pointer lock poisoned".into()))? = pointer;
        let generation = self.backend.frame().map_or(0, |f| f.generation);
        match opts.wait_settle_ms.filter(|ms| *ms > 0) {
            Some(settle) => self.settle_after_input(settle).await,
            None => Ok(generation),
        }
    }

    async fn flush_input(&self, batch: &mut Vec<InputEvent>) -> Result<()> {
        if !batch.is_empty() {
            self.backend.input(batch).await?;
            batch.clear();
        }
        Ok(())
    }

    /// Like [`SessionHandle::settle`], with errors passed through.
    async fn settle_after_input(&self, settle_ms: u64) -> Result<u64> {
        let quiet = Duration::from_millis(settle_ms.min(5_000));
        Ok(self.settle(quiet, quiet * 4 + Duration::from_secs(2)).await)
    }

    /// Waits for a frame that differs from the newest frame at call time in at
    /// least `min_change_ratio` of its pixels. `Ok(None)` means the timeout elapsed.
    pub async fn wait_for_change(
        &self,
        timeout: Duration,
        min_change_ratio: Option<f64>,
    ) -> Result<Option<Frame>> {
        self.require_connected()?;
        let baseline = self.backend.frame().ok_or_else(|| self.not_connected())?;
        let threshold = min_change_ratio.unwrap_or(0.0).clamp(0.0, 1.0);
        let mut candidate = baseline.clone();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let budget = deadline.saturating_duration_since(tokio::time::Instant::now());
            if budget.is_zero() {
                return Ok(None);
            }
            match self.backend.frame_after(candidate.generation, budget).await {
                Ok(Some(frame)) => {
                    candidate = frame;
                    if threshold == 0.0
                        || image::diff(&baseline, &candidate).changed_ratio >= threshold
                    {
                        return Ok(Some(candidate));
                    }
                }
                Ok(None) => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    pub async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
        self.require_connected()?;
        self.backend.clipboard(op).await
    }

    pub async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        self.require_connected()?;
        self.backend.displays().await
    }

    fn not_connected(&self) -> Error {
        Error::NotConnected(self.state().label().to_string())
    }

    fn require_connected(&self) -> Result<()> {
        if self.state().is_connected() {
            Ok(())
        } else {
            Err(self.not_connected())
        }
    }

    /// Releases pressed keys, closes the connection and stops the supervisor.
    pub async fn close(&self) {
        self.stop_supervisor().await;
        let _ = self.state.send_if_modified(|s| {
            if matches!(s, SessionState::Failed { .. } | SessionState::Disconnected) {
                false
            } else {
                *s = SessionState::Disconnected;
                true
            }
        });
    }

    async fn stop_supervisor(&self) {
        self.stop.send_modify(|epoch| *epoch += 1);
        self.backend.disconnect().await;
        if let Some(task) = self.task.lock().ok().and_then(|mut t| t.take()) {
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
        }
    }
}

/// One supervised lifetime: connects, reports the first outcome, reconnects on
/// transient failures, and stops when the handle is closed.
async fn run_session(
    handle: Arc<SessionHandle>,
    first: oneshot::Sender<Result<()>>,
    connect_timeout: Duration,
    max_reconnects: u32,
) {
    let mut first = Some(first);
    let mut stop = handle.stop.subscribe();
    let mut attempt = 0u32;
    loop {
        let _ = handle.state.send_replace(if attempt == 0 {
            SessionState::Connecting
        } else {
            SessionState::Reconnecting
        });
        let failure = tokio::select! {
            _ = stop.changed() => break,
            failure = attempt_connection(&handle, connect_timeout, &mut first, handle.stop.subscribe()) => match failure {
                Some(failure) => failure,
                None => break,
            },
        };
        if let Some(tx) = first.take() {
            let _ = tx.send(Err(failure.clone()));
        }
        attempt += 1;
        if attempt > max_reconnects || !failure.is_retryable() {
            let _ = handle.state.send_replace(SessionState::Failed {
                reason: failure.to_string(),
            });
            break;
        }
        let backoff = Duration::from_secs(1u64 << attempt.min(4));
        tokio::select! {
            _ = stop.changed() => break,
            _ = tokio::time::sleep(backoff) => {}
        }
    }
    let _ = handle.state.send_if_modified(|s| {
        if s.is_active() {
            *s = SessionState::Disconnected;
            true
        } else {
            false
        }
    });
    handle.backend.disconnect().await;
}

/// Connects once and then waits for the connection to end. `None` means the
/// session was asked to stop while connected.
async fn attempt_connection(
    handle: &SessionHandle,
    connect_timeout: Duration,
    first: &mut Option<oneshot::Sender<Result<()>>>,
    mut stop: watch::Receiver<u64>,
) -> Option<Error> {
    match tokio::time::timeout(connect_timeout, handle.backend.connect()).await {
        Err(_) => Some(Error::Timeout("first frame from the remote display".into())),
        Ok(Err(error)) => Some(error),
        Ok(Ok(())) => {
            let _ = handle.state.send_replace(SessionState::Connected);
            if let Some(tx) = first.take() {
                let _ = tx.send(Ok(()));
            }
            tokio::select! {
                _ = stop.changed() => None,
                _ = handle.backend.wait_until_closed() => Some(
                    handle
                        .backend
                        .last_error()
                        .unwrap_or_else(|| Error::ConnectionClosed("the remote display closed the connection".into())),
                ),
            }
        }
    }
}

fn new_session_id() -> Result<String> {
    let mut bytes = [0u8; 6];
    getrandom::fill(&mut bytes)
        .map_err(|e| Error::Backend(format!("random source unavailable: {e}")))?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("s-{hex}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use async_trait::async_trait;
    use tokio::sync::Notify;

    use super::*;
    use crate::backend::{BackendCapabilities, BackendFactory};
    use crate::input::{ButtonState, PointerButton};

    /// A backend whose frames are driven by the test. Everything it receives is
    /// appended to the shared `log`.
    struct FakeBackend {
        up: bool,
        generation: AtomicU64,
        frame: Mutex<Option<Frame>>,
        closed: Notify,
        log: Arc<Mutex<Vec<InputEvent>>>,
    }

    impl FakeBackend {
        fn publish(&self, pixel: [u8; 4]) {
            let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
            let frame = Frame::new(4, 4, generation, Arc::from(pixel.repeat(16))).unwrap();
            *self.frame.lock().unwrap() = Some(frame);
        }
    }

    #[async_trait]
    impl SessionBackend for FakeBackend {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities::default()
        }
        fn describe(&self) -> String {
            "fake".into()
        }
        async fn connect(&self) -> Result<()> {
            if !self.up {
                return Err(Error::AuthFailed("bad password".into()));
            }
            if self.frame.lock().unwrap().is_none() {
                self.publish([0, 0, 0, 255]);
            }
            Ok(())
        }
        async fn wait_until_closed(&self) {
            self.closed.notified().await;
        }
        fn last_error(&self) -> Option<Error> {
            None
        }
        fn frame(&self) -> Option<Frame> {
            self.frame.lock().unwrap().clone()
        }
        async fn refresh(&self, _: Duration) -> Result<Frame> {
            self.frame
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| Error::NotConnected("down".into()))
        }
        async fn displays(&self) -> Result<Vec<DisplayInfo>> {
            Ok(vec![DisplayInfo {
                id: 0,
                width: 4,
                height: 4,
                name: "0".into(),
                primary: true,
            }])
        }
        async fn input(&self, events: &[InputEvent]) -> Result<()> {
            self.log.lock().unwrap().extend_from_slice(events);
            Ok(())
        }
        async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
            Ok(match op {
                ClipboardOp::Get => None,
                ClipboardOp::Set { text } => Some(text),
            })
        }
        async fn disconnect(&self) {}
    }

    struct FakeFactory {
        up: Arc<AtomicBool>,
        log: Arc<Mutex<Vec<InputEvent>>>,
    }

    #[async_trait]
    impl BackendFactory for FakeFactory {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        async fn create(&self, _: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
            Ok(Arc::new(FakeBackend {
                up: self.up.load(Ordering::SeqCst),
                generation: AtomicU64::new(0),
                frame: Mutex::new(None),
                closed: Notify::new(),
                log: self.log.clone(),
            }))
        }
    }

    fn manager(up: bool) -> (SessionManager, Arc<Mutex<Vec<InputEvent>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut registry = BackendRegistry::new();
        registry.register(
            Arc::new(FakeFactory {
                up: Arc::new(AtomicBool::new(up)),
                log: log.clone(),
            }),
            &[],
        );
        (SessionManager::new(Arc::new(registry)), log)
    }

    fn endpoint() -> Endpoint {
        Endpoint::new(Protocol::Vnc, "127.0.0.1")
    }

    #[tokio::test]
    async fn connect_reports_failure_and_keeps_the_reason() {
        let (manager, _) = manager(false);
        let err = manager.connect(endpoint()).await.err().expect("refused");
        assert!(matches!(err, Error::ConnectFailed { .. }), "{err}");
        let sessions = manager.list();
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            sessions[0].state,
            SessionState::Failed {
                reason: "authentication failed: bad password".into()
            }
        );
        assert!(manager.close(&sessions[0].id).await.is_ok());
        assert!(manager.list().is_empty());
    }

    #[tokio::test]
    async fn screenshot_tracks_generation_and_scaling() {
        let (manager, _) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        assert_eq!(session.state(), SessionState::Connected);
        let Capture::Image(image) = session
            .screenshot(&ScreenshotOptions {
                max_width: Some(2),
                ..ScreenshotOptions::default()
            })
            .await
            .unwrap()
        else {
            panic!("expected an image");
        };
        assert_eq!((image.width, image.height), (2, 2));
        assert_eq!(image.map.scale_x, 2.0);
        assert!(matches!(
            session
                .screenshot(&ScreenshotOptions {
                    if_changed_since: Some(1),
                    ..ScreenshotOptions::default()
                })
                .await
                .unwrap(),
            Capture::Unchanged { generation: 1 }
        ));
    }

    #[tokio::test]
    async fn input_uses_frame_coordinates_by_default() {
        let (manager, log) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        let click: Command = serde_json::from_str(r#"{"type":"click","x":3,"y":1}"#).unwrap();
        session
            .input(&[click], &InputOptions::default())
            .await
            .unwrap();
        let log = log.lock().unwrap();
        assert_eq!(log[0], InputEvent::Move { x: 3, y: 1 });
        assert_eq!(
            log[1],
            InputEvent::Button {
                button: PointerButton::Left,
                state: ButtonState::Down
            }
        );
    }

    #[tokio::test]
    async fn input_maps_image_coordinates_back_to_the_frame() {
        let (manager, log) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        // A 4x4 frame rendered at 2x2: one image pixel spans two frame pixels.
        session
            .screenshot(&ScreenshotOptions {
                max_width: Some(2),
                ..ScreenshotOptions::default()
            })
            .await
            .unwrap();
        let click: Command = serde_json::from_str(r#"{"type":"click","x":1,"y":0}"#).unwrap();
        session
            .input(
                &[click],
                &InputOptions {
                    coord_space: CoordSpace::Image,
                    ..InputOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(log.lock().unwrap()[0], InputEvent::Move { x: 2, y: 0 });
    }

    #[tokio::test]
    async fn image_coordinates_need_a_screenshot_first() {
        let (manager, _) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        let err = session
            .input(
                &[],
                &InputOptions {
                    coord_space: CoordSpace::Image,
                    ..InputOptions::default()
                },
            )
            .await;
        assert!(matches!(err, Err(Error::InvalidArgument(_))), "{err:?}");
    }

    #[tokio::test]
    async fn close_stops_a_connected_session() {
        let (manager, _) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        assert!(
            session
                .wait_for_change(Duration::from_millis(30), None)
                .await
                .unwrap()
                .is_none()
        );
        session.close().await;
        assert_eq!(session.state(), SessionState::Disconnected);
        assert!(
            session
                .screenshot(&ScreenshotOptions::default())
                .await
                .is_err()
        );
    }
}
