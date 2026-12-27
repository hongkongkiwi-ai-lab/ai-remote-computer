//! Session supervision: connect timeouts, automatic reconnects, screenshots and input.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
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
    /// Only this display, as listed by `SessionBackend::displays`.
    #[serde(default)]
    pub display: Option<u32>,
    /// Crop to the pixels that changed since the frame with this generation
    /// (a generation returned by an earlier `screenshot`). `unchanged` when
    /// nothing changed.
    #[serde(default)]
    pub changed_since: Option<u64>,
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
            display: None,
            changed_since: None,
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
    /// Set when the image was cropped to a change (`changed_since`).
    pub changed: Option<ChangedRegion>,
}

/// Pixels that differ between two frames.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ChangedRegion {
    pub bounds: Rect,
    /// Fraction of pixels that differ.
    pub ratio: f64,
}

/// One recorded action of a session, for `session_history`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StepRecord {
    pub seq: u64,
    /// Unix time in milliseconds.
    pub at_ms: u64,
    /// `connect`, `input`, `screenshot`, `clipboard` or `close`.
    pub action: String,
    pub summary: String,
    pub generation_before: Option<u64>,
    pub generation_after: Option<u64>,
    pub changed_ratio: Option<f64>,
    pub duration_ms: u64,
    pub warning: Option<String>,
}

/// What an input call did to the screen.
#[derive(Debug, Clone, PartialEq)]
pub struct InputOutcome {
    pub generation: u64,
    /// Fraction of pixels that differ between the frames before and after the
    /// input, when a settle wait was requested.
    pub changed_ratio: Option<f64>,
    /// Set when the same commands were sent several times without any effect.
    pub warning: Option<String>,
}

const HISTORY_LIMIT: usize = 64;
/// Screenshots whose frames stay available for `changed_since`.
const SERVED_LIMIT: usize = 8;
/// Creates `dir` with its parents, readable by the owner only where the
/// platform has file modes.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Leaves a recording file readable by its owner only, where the platform has
/// file modes.
fn make_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(path = %path.display(), %error, "cannot restrict the recording file");
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Identical input batches with no effect before a warning is raised.
const LOOP_THRESHOLD: usize = 3;
/// Smallest share of changed pixels that counts as an input having had an
/// effect. Below it only a caret, a clock or another animation moved.
const MIN_EFFECT_RATIO: f64 = 0.0002;

#[derive(Default)]
struct Trace {
    steps: VecDeque<StepRecord>,
    next_seq: u64,
    /// The last input batches and whether the screen changed after each.
    recent_inputs: VecDeque<(String, bool)>,
    recording: Option<Recording>,
}

struct Recording {
    dir: PathBuf,
    files: u32,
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
            changed: None,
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
            changed: None,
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

    pub fn is_active(&self) -> bool {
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
                handle
                    .record(
                        "connect",
                        handle.endpoint.address(),
                        (None, handle.backend.frame().map(|f| f.generation)),
                        None,
                        None,
                        std::time::Instant::now(),
                    )
                    .await;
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
    /// Frames handed out by `screenshot`, newest last.
    served: Mutex<VecDeque<Arc<Frame>>>,
    trace: Mutex<Trace>,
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
            served: Mutex::new(VecDeque::new()),
            trace: Mutex::new(Trace::default()),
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
        self.render_frame(frame, opts).await
    }

    /// Waits for the newest frame and returns it as is, so that a reader such
    /// as OCR looks at the screen without changing what the agent was last shown.
    pub async fn fresh_frame(&self) -> Result<Frame> {
        self.require_connected()?;
        self.backend.refresh(REFRESH_TIMEOUT).await
    }

    /// Renders a frame the caller already holds (for example one it drew
    /// markers on) with the crop, display, change and scale options applied.
    pub async fn render_frame(&self, frame: Frame, opts: &ScreenshotOptions) -> Result<Capture> {
        self.require_connected()?;
        if opts.if_changed_since == Some(frame.generation) {
            return Ok(Capture::Unchanged {
                generation: frame.generation,
            });
        }
        let started = std::time::Instant::now();
        let mut crop = opts.crop;
        if let Some(display) = opts.display {
            let region = self.display_region(display).await?;
            crop = crop.map_or(Some(region), |c| c.intersection(region));
        }
        let mut changed = None;
        if let Some(since) = opts.changed_since {
            let base = self.served_frame(since).ok_or_else(|| {
                Error::InvalidArgument(format!(
                    "generation {since} is no longer retained; use the generation of a recent screenshot"
                ))
            })?;
            let diff = image::diff(&base, &frame);
            let Some(bounds) = diff.bounds else {
                return Ok(Capture::Unchanged {
                    generation: frame.generation,
                });
            };
            crop = crop.map_or(Some(bounds), |c| c.intersection(bounds));
            if crop.is_none() {
                return Ok(Capture::Unchanged {
                    generation: frame.generation,
                });
            }
            changed = Some(ChangedRegion {
                bounds,
                ratio: diff.changed_ratio,
            });
        }
        let mut image = CapturedImage::render(
            frame,
            &ScreenshotOptions {
                crop,
                ..opts.clone()
            },
        )?;
        image.changed = changed;
        *self
            .last_image
            .lock()
            .map_err(|_| Error::Backend("session image lock poisoned".into()))? = Some(image.map);
        {
            let mut served = self
                .served
                .lock()
                .map_err(|_| Error::Backend("served frames lock poisoned".into()))?;
            served.push_back(Arc::new(image.frame.clone()));
            while served.len() > SERVED_LIMIT {
                served.pop_front();
            }
        }
        self.record(
            "screenshot",
            format!("{}x{} image", image.width, image.height),
            (None, Some(image.frame.generation)),
            None,
            None,
            started,
        )
        .await;
        if let Some(dir) = self.recording_dir() {
            self.write_recording(&dir, "screenshot", &image.data, image.mime)
                .await;
        }
        Ok(Capture::Image(image))
    }

    async fn display_region(&self, display: u32) -> Result<Rect> {
        let info = self
            .backend
            .displays()
            .await?
            .into_iter()
            .find(|info| info.id == display)
            .ok_or_else(|| Error::InvalidArgument(format!("session has no display {display}")))?;
        Ok(Rect {
            x: info.x,
            y: info.y,
            width: info.width,
            height: info.height,
        })
    }

    fn served_frame(&self, generation: u64) -> Option<Frame> {
        self.served
            .lock()
            .ok()?
            .iter()
            .find(|frame| frame.generation == generation)
            .map(|frame| (**frame).clone())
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
        Ok(self.input_traced(commands, opts).await?.generation)
    }

    /// Like [`SessionHandle::input`], also reporting whether the screen changed
    /// and whether the same input is being repeated without effect.
    pub async fn input_traced(
        &self,
        commands: &[Command],
        opts: &InputOptions,
    ) -> Result<InputOutcome> {
        self.require_connected()?;
        let started = std::time::Instant::now();
        let recording = self.recording_dir().is_some();
        let before = if opts.wait_settle_ms.is_some_and(|ms| ms > 0) || recording {
            self.backend.frame()
        } else {
            None
        };
        let fingerprint = serde_json::to_string(commands).unwrap_or_default();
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
        let generation = match opts.wait_settle_ms.filter(|ms| *ms > 0) {
            Some(settle) => self.settle_after_input(settle).await?,
            None => generation,
        };
        let after = self.backend.frame();
        let changed_ratio = match (&before, &after) {
            (Some(before), Some(after)) if after.generation != before.generation => {
                Some(image::diff(before, after).changed_ratio)
            }
            _ => None,
        };
        let effect = match (&before, &after) {
            (Some(before), Some(after)) if after.generation != before.generation => {
                changed_ratio.is_none_or(|ratio| ratio >= MIN_EFFECT_RATIO)
            }
            // Without a frame from before the input there is nothing to compare.
            (None, Some(_)) => true,
            _ => false,
        };
        let warning = self
            .trace
            .lock()
            .map_err(|_| Error::Backend("trace lock poisoned".into()))
            .ok()
            .and_then(|mut trace| {
                trace.recent_inputs.push_back((fingerprint.clone(), effect));
                while trace.recent_inputs.len() > SERVED_LIMIT {
                    trace.recent_inputs.pop_front();
                }
                let repeats = trace
                    .recent_inputs
                    .iter()
                    .rev()
                    .take_while(|(seen, effect)| seen == &fingerprint && !effect)
                    .count();
                (repeats >= LOOP_THRESHOLD).then(|| {
                    format!(
                        "no visible effect after {repeats} identical attempts; the input may be going to another window, or the coordinates are off"
                    )
                })
            });
        let summary = format!("{} command(s)", commands.len());
        self.record(
            "input",
            summary,
            (before.as_ref().map(|f| f.generation), Some(generation)),
            changed_ratio,
            warning.clone(),
            started,
        )
        .await;
        if let Some(dir) = self.recording_dir() {
            let commands = serde_json::to_string(&commands).unwrap_or_default();
            let before = before.filter(|_| recording);
            let after = after.filter(|_| recording);
            self.write_recording(&dir, "input", commands.as_bytes(), "application/json")
                .await;
            if let Some(frame) = &before {
                self.write_recording(&dir, "before", &image::encode_png(frame)?, "image/png")
                    .await;
            }
            if let Some(frame) = &after {
                self.write_recording(&dir, "after", &image::encode_png(frame)?, "image/png")
                    .await;
            }
        }
        Ok(InputOutcome {
            generation,
            changed_ratio,
            warning,
        })
    }

    /// The session's recent actions, oldest first.
    pub fn history(&self) -> Vec<StepRecord> {
        self.trace
            .lock()
            .map(|trace| trace.steps.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Starts, or restarts, a recording of before/after screenshots and input
    /// commands under `dir`, or a fresh directory by default. Returns the
    /// directory and whether a recording was already running. A `dir` that
    /// holds files is refused: recordings never overwrite earlier ones.
    pub fn start_recording(&self, dir: Option<PathBuf>) -> Result<(PathBuf, bool)> {
        let dir = dir.unwrap_or_else(|| {
            std::env::temp_dir()
                .join("arc-recordings")
                .join(format!("{}-{}", self.id, unix_ms()))
        });
        if dir.exists()
            && std::fs::read_dir(&dir)
                .map_err(Error::from_io)?
                .next()
                .is_some()
        {
            return Err(Error::InvalidArgument(format!(
                "recording directory {} is not empty; recordings never overwrite earlier files",
                dir.display()
            )));
        }
        create_private_dir(&dir).map_err(Error::from_io)?;
        let mut trace = self
            .trace
            .lock()
            .map_err(|_| Error::Backend("trace lock poisoned".into()))?;
        let was_running = trace
            .recording
            .replace(Recording {
                dir: dir.clone(),
                files: 0,
            })
            .is_some();
        Ok((dir, was_running))
    }

    /// Stops recording and returns its directory.
    pub fn stop_recording(&self) -> Option<PathBuf> {
        self.trace
            .lock()
            .ok()?
            .recording
            .take()
            .map(|recording| recording.dir)
    }

    fn recording_dir(&self) -> Option<PathBuf> {
        self.trace
            .lock()
            .ok()?
            .recording
            .as_ref()
            .map(|r| r.dir.clone())
    }

    async fn record(
        &self,
        action: &str,
        summary: String,
        // Frame generations before and after the step.
        generations: (Option<u64>, Option<u64>),
        changed_ratio: Option<f64>,
        warning: Option<String>,
        started: std::time::Instant,
    ) {
        let Ok(mut trace) = self.trace.lock() else {
            return;
        };
        let seq = trace.next_seq + 1;
        trace.next_seq = seq;
        trace.steps.push_back(StepRecord {
            seq,
            at_ms: unix_ms(),
            action: action.to_string(),
            summary,
            generation_before: generations.0,
            generation_after: generations.1,
            changed_ratio,
            duration_ms: started.elapsed().as_millis() as u64,
            warning,
        });
        while trace.steps.len() > HISTORY_LIMIT {
            trace.steps.pop_front();
        }
    }

    async fn write_recording(&self, dir: &Path, label: &str, data: &[u8], mime: &str) {
        let index = self.trace.lock().ok().and_then(|mut trace| {
            let recording = trace.recording.as_mut()?;
            recording.files += 1;
            Some(recording.files)
        });
        let Some(index) = index else {
            return;
        };
        let extension = mime.rsplit('/').next().unwrap_or("bin");
        let path = dir.join(format!("{index:04}-{label}.{extension}"));
        match tokio::fs::write(&path, data).await {
            Ok(()) => make_private(&path),
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "cannot write recording file");
            }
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
        let started = std::time::Instant::now();
        let action = match op {
            ClipboardOp::Get => "get",
            ClipboardOp::Set { .. } => "set",
        };
        let result = self.backend.clipboard(op).await;
        self.record(
            "clipboard",
            action.to_string(),
            (None, None),
            None,
            None,
            started,
        )
        .await;
        result
    }

    pub async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        self.require_connected()?;
        self.backend.displays().await
    }

    /// Runs one command directly on the backend (e.g. WinRM).
    pub async fn terminal(
        &self,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<crate::backend::BackendCommandOutput> {
        self.require_connected()?;
        self.backend
            .terminal(command, timeout, max_output_bytes)
            .await
    }

    /// Uploads raw file bytes directly to the backend (e.g. WinRM).
    pub async fn file_upload(&self, remote: &str, bytes: &[u8]) -> Result<u64> {
        self.require_connected()?;
        self.backend.file_upload(remote, bytes).await
    }

    /// Downloads raw file bytes directly from the backend (e.g. WinRM).
    pub async fn file_download(&self, remote: &str, max_bytes: u64) -> Result<Vec<u8>> {
        self.require_connected()?;
        self.backend.file_download(remote, max_bytes).await
    }

    /// Performs a file management operation directly on the backend (e.g. WinRM).
    pub async fn file_manage(
        &self,
        path: &str,
        op: crate::backend::BackendFileOp,
    ) -> Result<crate::backend::BackendFileResult> {
        self.require_connected()?;
        self.backend.file_manage(path, op).await
    }

    /// Queries DOM elements matching a CSS selector (e.g. CDP).
    pub async fn dom_query(&self, selector: &str) -> Result<serde_json::Value> {
        self.require_connected()?;
        self.backend.dom_query(selector).await
    }

    /// Captures a simplified accessibility / DOM tree snapshot (e.g. CDP).
    pub async fn ax_snapshot(&self) -> Result<Vec<crate::backend::DomNode>> {
        self.require_connected()?;
        self.backend.ax_snapshot().await
    }

    /// Navigates the active page to a URL (e.g. CDP).
    pub async fn dom_navigate(&self, url: &str) -> Result<serde_json::Value> {
        self.require_connected()?;
        self.backend.dom_navigate(url).await
    }

    /// Evaluates a JavaScript expression in the active page context (e.g. CDP).
    pub async fn dom_eval(
        &self,
        expression: &str,
        await_promise: bool,
    ) -> Result<serde_json::Value> {
        self.require_connected()?;
        self.backend.dom_eval(expression, await_promise).await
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

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use tokio::sync::Notify;

    use super::*;
    use crate::backend::{BackendCapabilities, BackendFactory};
    use crate::input::{ButtonState, PointerButton};

    /// The newest frame, shared between a test and the backend it drives.
    type SharedFrame = Arc<Mutex<Option<Frame>>>;

    /// A backend whose frames are driven by the test through a `SharedFrame`.
    struct FakeBackend {
        up: bool,
        frame: SharedFrame,
        closed: Notify,
        log: Arc<Mutex<Vec<InputEvent>>>,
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
            Ok(vec![
                DisplayInfo {
                    x: 0,
                    y: 0,
                    id: 0,
                    width: 2,
                    height: 4,
                    name: "0".into(),
                    primary: true,
                },
                DisplayInfo {
                    x: 2,
                    y: 0,
                    id: 1,
                    width: 2,
                    height: 4,
                    name: "1".into(),
                    primary: false,
                },
            ])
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

    /// Publishes a 4x4 frame filled with `pixel(x, y)` and a new generation.
    fn publish(frame: &SharedFrame, pixel: impl Fn(u32, u32) -> [u8; 4]) -> Frame {
        let generation = frame.lock().unwrap().as_ref().map_or(0, |f| f.generation) + 1;
        let mut pixels = Vec::with_capacity(64);
        for y in 0..4u32 {
            for x in 0..4u32 {
                pixels.extend_from_slice(&pixel(x, y));
            }
        }
        let next = Frame::new(4, 4, generation, Arc::from(pixels)).unwrap();
        *frame.lock().unwrap() = Some(next.clone());
        next
    }

    struct FakeFactory {
        up: Arc<AtomicBool>,
        frame: SharedFrame,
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
                frame: self.frame.clone(),
                closed: Notify::new(),
                log: self.log.clone(),
            }))
        }
    }

    /// A manager whose backend frames live in the returned `SharedFrame`.
    fn manager(up: bool) -> (SessionManager, Arc<Mutex<Vec<InputEvent>>>, SharedFrame) {
        let frame: SharedFrame = Arc::new(Mutex::new(None));
        publish(&frame, |_, _| [0, 0, 0, 255]);
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut registry = BackendRegistry::new();
        registry.register(
            Arc::new(FakeFactory {
                up: Arc::new(AtomicBool::new(up)),
                frame: frame.clone(),
                log: log.clone(),
            }),
            &[],
        );
        (SessionManager::new(Arc::new(registry)), log, frame)
    }

    fn endpoint() -> Endpoint {
        Endpoint::new(Protocol::Vnc, "127.0.0.1")
    }

    async fn image(session: &SessionHandle, options: &ScreenshotOptions) -> CapturedImage {
        match session.screenshot(options).await.unwrap() {
            Capture::Image(image) => image,
            Capture::Unchanged { generation } => {
                panic!("expected an image, got unchanged generation {generation}")
            }
        }
    }

    #[tokio::test]
    async fn connect_reports_failure_and_keeps_the_reason() {
        let (manager, _, _) = manager(false);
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
        let (manager, _, _) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        assert_eq!(session.state(), SessionState::Connected);
        let image = image(
            &session,
            &ScreenshotOptions {
                max_width: Some(2),
                ..ScreenshotOptions::default()
            },
        )
        .await;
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
            Capture::Unchanged { generation } if generation == 1
        ));
    }

    #[tokio::test]
    async fn input_uses_frame_coordinates_by_default() {
        let (manager, log, _) = manager(true);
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
        let (manager, log, _) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        // A 4x4 frame rendered at 2x2: one image pixel spans two frame pixels.
        image(
            &session,
            &ScreenshotOptions {
                max_width: Some(2),
                ..ScreenshotOptions::default()
            },
        )
        .await;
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
        let (manager, _, _) = manager(true);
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
        let (manager, _, _) = manager(true);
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

    #[tokio::test]
    async fn screenshot_of_one_display_is_cropped_to_it() {
        let (manager, _, _) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        let shot = image(
            &session,
            &ScreenshotOptions {
                display: Some(1),
                ..ScreenshotOptions::default()
            },
        )
        .await;
        assert_eq!((shot.width, shot.height), (2, 4));
        assert_eq!((shot.map.origin_x, shot.map.scale_x), (2.0, 1.0));
        assert!(shot.changed.is_none());
        // Coordinates in that image map back to the display's part of the frame.
        let Point { x, y } = shot.map.frame_point(1, 3);
        assert_eq!((x, y), (3, 3));
        let err = session
            .screenshot(&ScreenshotOptions {
                display: Some(7),
                ..ScreenshotOptions::default()
            })
            .await
            .err()
            .expect("no such display");
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
    }

    #[tokio::test]
    async fn screenshot_cropped_to_what_changed_since_an_earlier_one() {
        let (manager, _, frame) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        let first = image(&session, &ScreenshotOptions::default()).await;
        let err = session
            .screenshot(&ScreenshotOptions {
                changed_since: Some(first.frame.generation + 5),
                ..ScreenshotOptions::default()
            })
            .await
            .err()
            .expect("unknown generation");
        assert!(matches!(err, Error::InvalidArgument(_)), "{err}");
        // Nothing changed since the first screenshot.
        assert!(matches!(
            session
                .screenshot(&ScreenshotOptions {
                    changed_since: Some(first.frame.generation),
                    ..ScreenshotOptions::default()
                })
                .await
                .unwrap(),
            Capture::Unchanged { generation } if generation == first.frame.generation
        ));
        // One pixel changes: the next screenshot is just that pixel.
        publish(&frame, |x, y| {
            if (x, y) == (3, 3) {
                [255, 0, 0, 255]
            } else {
                [0, 0, 0, 255]
            }
        });
        let changed = image(
            &session,
            &ScreenshotOptions {
                changed_since: Some(first.frame.generation),
                ..ScreenshotOptions::default()
            },
        )
        .await;
        assert_eq!((changed.width, changed.height), (1, 1));
        assert_eq!(changed.map.frame_point(0, 0), Point { x: 3, y: 3 });
        let region = changed.changed.expect("changed region");
        assert_eq!(
            region.bounds,
            Rect {
                x: 3,
                y: 3,
                width: 1,
                height: 1
            }
        );
        assert!((region.ratio - 1.0 / 16.0).abs() < 1e-9);
        // Combined with a display crop the change lies outside of, nothing is returned.
        assert!(matches!(
            session
                .screenshot(&ScreenshotOptions {
                    display: Some(0),
                    changed_since: Some(first.frame.generation),
                    ..ScreenshotOptions::default()
                })
                .await
                .unwrap(),
            Capture::Unchanged { generation } if generation == changed.frame.generation
        ));
    }

    #[tokio::test]
    async fn history_and_loop_warning() {
        let (manager, _, frame) = manager(true);
        let session = manager.connect(endpoint()).await.unwrap();
        let history = session.history();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].action, "connect");
        assert_eq!(history[0].summary, "127.0.0.1:5900");

        // The same click three times while the screen never changes: a warning.
        let click: Command = serde_json::from_str(r#"{"type":"click","x":1,"y":1}"#).unwrap();
        let options = InputOptions {
            wait_settle_ms: Some(20),
            ..InputOptions::default()
        };
        let first = session
            .input_traced(std::slice::from_ref(&click), &options)
            .await
            .unwrap();
        assert!(first.warning.is_none());
        assert!(first.changed_ratio.is_none());
        session
            .input_traced(std::slice::from_ref(&click), &options)
            .await
            .unwrap();
        let third = session
            .input_traced(std::slice::from_ref(&click), &options)
            .await
            .unwrap();
        assert!(
            third
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("3 identical attempts")),
            "{third:?}"
        );

        // A different command, with the screen changing while it settles, clears the streak.
        let later = frame.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            publish(&later, |_, _| [90, 90, 90, 255]);
        });
        let move_cmd: Command = serde_json::from_str(r#"{"type":"move","x":0,"y":0}"#).unwrap();
        let changed = session.input_traced(&[move_cmd], &options).await.unwrap();
        assert!(changed.warning.is_none());
        assert_eq!(changed.changed_ratio, Some(1.0));

        let history = session.history();
        let actions: Vec<&str> = history.iter().map(|step| step.action.as_str()).collect();
        assert_eq!(actions, ["connect", "input", "input", "input", "input"]);
        assert_eq!(history[1].changed_ratio, None);
        assert_eq!(history[4].changed_ratio, Some(1.0));
        assert!(history[1].warning.is_none());
    }

    #[tokio::test]
    async fn recording_writes_before_and_after_frames() {
        let (manager, _, frame) = manager(true);
        let dir = tempfile::tempdir().unwrap();
        let session = manager.connect(endpoint()).await.unwrap();
        assert!(session.recording_dir().is_none());
        let (recording, was_running) = session
            .start_recording(Some(dir.path().join("qa")))
            .unwrap();
        assert!(!was_running);
        publish(&frame, |_, _| [1, 2, 3, 255]);
        let click: Command = serde_json::from_str(r#"{"type":"click","x":1,"y":1}"#).unwrap();
        session
            .input(
                &[click],
                &InputOptions {
                    wait_settle_ms: Some(10),
                    ..InputOptions::default()
                },
            )
            .await
            .unwrap();
        publish(&frame, |_, _| [4, 5, 6, 255]);
        image(&session, &ScreenshotOptions::default()).await;
        assert_eq!(session.stop_recording(), Some(recording.clone()));
        assert!(session.recording_dir().is_none());
        let mut names: Vec<String> = std::fs::read_dir(&recording)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "0001-input.json",
                "0002-before.png",
                "0003-after.png",
                "0004-screenshot.png"
            ]
        );
        let before =
            ::image::load_from_memory(&std::fs::read(recording.join("0002-before.png")).unwrap())
                .unwrap()
                .to_rgba8();
        assert_eq!(before.get_pixel(0, 0).0, [1, 2, 3, 255]);
        let after =
            ::image::load_from_memory(&std::fs::read(recording.join("0003-after.png")).unwrap())
                .unwrap()
                .to_rgba8();
        // The after frame is the screen right after the input, not the later screenshot.
        assert_eq!(after.get_pixel(0, 0).0, [1, 2, 3, 255]);
        let shot = ::image::load_from_memory(
            &std::fs::read(recording.join("0004-screenshot.png")).unwrap(),
        )
        .unwrap()
        .to_rgba8();
        assert_eq!(shot.get_pixel(0, 0).0, [4, 5, 6, 255]);
        let commands: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(recording.join("0001-input.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(commands[0]["type"], "click");
    }
}
