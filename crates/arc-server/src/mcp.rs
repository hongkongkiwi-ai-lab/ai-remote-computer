//! MCP tool handlers. One handler instance serves one agent over one transport.

use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_core::Error;
use arc_core::backend::{ClipboardOp, Endpoint};
use arc_core::input::{Command, CoordSpace, InputOptions, PointerButton};
use arc_core::{
    Capture, DisplayInfo, ScreenshotOptions, SessionHandle, SessionSummary, StepRecord,
};
use arc_policy::Capability;
use arc_ssh::Direction;
use arc_store::DeviceSummary;
use base64::Engine;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{
    CallToolResult, ContentBlock, Implementation, ListResourceTemplatesResult, ListResourcesResult,
    PaginatedRequestParams, ProgressNotificationParam, ReadResourceRequestParams,
    ReadResourceResponse, ReadResourceResult, Resource, ResourceContents, ResourceTemplate,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::{
    Agent, App, ChangeReport, Expectation, ExpectationReport, FileAction, FileReport, FileRequest,
    HandoffState, ScreenDigest, TerminalJobReport, TextMatch, TextMatches,
};

/// A repeated command that had no effect this many times is flagged.
const DEFAULT_SETTLE_MS: u64 = 250;
/// Output kept from each stream of a terminal command.
const DEFAULT_TERMINAL_OUTPUT: usize = 16 * 1024;
/// Longest terminal command run.
const MAX_TERMINAL_SECONDS: f64 = 120.0;
/// Longest lifetime of a background terminal job.
const MAX_JOB_SECONDS: f64 = 86_400.0;

#[derive(Clone)]
pub struct ArcMcp {
    app: Arc<App>,
    agent: Agent,
    /// `mcp-stdio` or `mcp-http`, for the audit log.
    transport: &'static str,
    tool_router: ToolRouter<Self>,
}

impl ArcMcp {
    /// A handler for the stdio transport.
    pub fn new(app: Arc<App>, agent: Agent) -> Self {
        Self::for_transport(app, agent, "mcp-stdio")
    }

    /// A handler for the Streamable HTTP transport.
    pub fn for_http(app: Arc<App>, agent: Agent) -> Self {
        Self::for_transport(app, agent, "mcp-http")
    }

    fn for_transport(app: Arc<App>, agent: Agent, transport: &'static str) -> Self {
        Self {
            app,
            agent,
            transport,
            tool_router: Self::tool_router(),
        }
    }

    fn session(&self, id: &str, capability: Capability) -> Result<Arc<SessionHandle>, McpError> {
        self.app
            .check_session(&self.agent, id, capability)
            .map_err(mcp_error)
    }

    fn render(&self, capture: Capture) -> CallToolResult {
        match capture {
            Capture::Unchanged { generation } => CallToolResult::success(vec![ContentBlock::text(
                json!({ "unchanged": true, "generation": generation }).to_string(),
            )]),
            Capture::Image(image) => {
                let mut meta = json!({
                    "unchanged": false,
                    "generation": image.frame.generation,
                    "width": image.width,
                    "height": image.height,
                    "frame_width": image.frame.width,
                    "frame_height": image.frame.height,
                    "mime": image.mime,
                    // Multiply image coordinates by these to get frame pixels.
                    "scale_x": image.map.scale_x,
                    "scale_y": image.map.scale_y,
                    "origin_x": image.map.origin_x,
                    "origin_y": image.map.origin_y,
                });
                if let Some(changed) = &image.changed {
                    meta["changed"] = json!({
                        "x": changed.bounds.x, "y": changed.bounds.y,
                        "width": changed.bounds.width, "height": changed.bounds.height,
                        "ratio": changed.ratio,
                    });
                }
                let data = base64::engine::general_purpose::STANDARD.encode(&image.data);
                CallToolResult::success(vec![
                    ContentBlock::text(meta.to_string()),
                    ContentBlock::image(data, image.mime),
                ])
            }
        }
    }

    async fn audit(&self, action: &str, target: &str, error: Option<&str>, started: Instant) {
        self.app
            .audit(self.transport, &self.agent, action, target, error, started)
            .await;
    }

    async fn typed<T>(
        &self,
        action: &str,
        target: &str,
        started: Instant,
        result: Result<T, McpError>,
    ) -> Result<T, McpError> {
        match &result {
            Ok(_) => self.audit(action, target, None, started).await,
            Err(error) => {
                self.audit(action, target, Some(&error.to_string()), started)
                    .await
            }
        }
        result
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ConnectArgs {
    /// Name of a saved device (see `list_devices`).
    pub device: Option<String>,
    /// Connect without a saved device. Only allowed when the policy does not limit this agent to named devices.
    pub endpoint: Option<Endpoint>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct SessionArgs {
    /// Session id returned by `connect`.
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ScreenshotArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Downscale so the image is at most this many pixels wide (saves tokens).
    #[serde(default)]
    pub max_width: Option<u32>,
    /// `png` (lossless, default) or `jpeg` (much smaller, good for photos and UI).
    #[serde(default)]
    pub format: arc_core::ImageFormat,
    /// JPEG quality 1-100 (default 80).
    #[serde(default)]
    pub jpeg_quality: Option<u8>,
    /// Only capture this region of the remote display, in frame pixels.
    #[serde(default)]
    pub crop: Option<arc_core::coords::Rect>,
    /// Draw a numbered marker on every occurrence of this text (needs OCR); the markers are listed in the metadata.
    #[serde(default)]
    pub find: Option<String>,
    /// Match `find` as a whole word or phrase instead of a substring.
    #[serde(default)]
    pub exact: Option<bool>,
    /// Overlay a reference grid with this many columns and rows.
    #[serde(default)]
    pub grid: Option<arc_core::GridSpec>,
    /// Return `unchanged` if the frame generation still equals this value.
    #[serde(default)]
    pub if_changed_since: Option<u64>,
    /// Only capture this display, as listed by `displays`.
    #[serde(default)]
    pub display: Option<u32>,
    /// Crop to the pixels that changed since the frame with this generation (from an earlier screenshot). Returns `unchanged` when nothing changed.
    #[serde(default)]
    pub changed_since: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WaitArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Maximum seconds to wait (default 10, at most 300).
    #[serde(default = "default_wait_s")]
    pub timeout_s: Option<f64>,
    /// Fraction of pixels (0-1) that must change; 0 means any change (default).
    #[serde(default)]
    pub min_change_ratio: Option<f64>,
}

fn default_wait_s() -> Option<f64> {
    Some(10.0)
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InputArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Commands run in order, for example `[{"type":"click","x":400,"y":300},{"type":"type","text":"hello"}]`.
    pub commands: Vec<Command>,
    /// `frame` (default): coordinates are remote display pixels. `image`: coordinates refer to the last screenshot returned to this session.
    #[serde(default)]
    pub coord_space: CoordSpace,
    /// After sending, wait until the screen stops changing for this many milliseconds (default 250, at most 5000).
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
    /// Also return a screenshot taken after the input.
    #[serde(default)]
    pub return_screenshot: Option<bool>,
    /// Postconditions checked after the input ran; a failed one is reported in `expectation`.
    #[serde(default)]
    pub expect: Option<Expectation>,
    /// Optional key: repeating the call with the same key replays the first result without sending input again.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClipboardArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// `get` reads the remote clipboard, `set` writes `text` to it.
    pub action: ClipboardAction,
    /// Text to place on the remote clipboard (`set` only).
    #[serde(default)]
    pub text: Option<String>,
    /// Optional key: repeating a `set` with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClipboardAction {
    Get,
    Set,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct InputReport {
    /// Frame generation observed after the input.
    pub generation: u64,
    /// Commands that were sent.
    pub commands: usize,
    /// Fraction of pixels that differ between the frames before and after the input.
    pub changed_ratio: Option<f64>,
    /// Set when the same commands were sent several times without any visible effect.
    pub warning: Option<String>,
    /// Result of the `expect` postconditions, when one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expectation: Option<ExpectationReport>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClipboardReport {
    /// Remote clipboard text (`get` only).
    pub text: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct FindTextArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Text to look for, case-insensitive.
    pub query: String,
    /// Match a whole word or phrase instead of a substring.
    #[serde(default)]
    pub exact: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ClickTextArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Text to click, case-insensitive.
    pub query: String,
    /// Match a whole word or phrase instead of a substring.
    #[serde(default)]
    pub exact: Option<bool>,
    /// Which occurrence when there are several, counting from 0 top to bottom, left to right.
    #[serde(default)]
    pub nth: Option<usize>,
    /// Mouse button (default left).
    #[serde(default)]
    pub button: Option<PointerButton>,
    /// 1 for a single click (default), 2 for a double click, 3 for a triple click.
    #[serde(default)]
    pub count: Option<u8>,
    /// After clicking, wait until the screen stops changing for this many milliseconds (default 500).
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
    /// Postconditions checked after the click ran; a failed one is reported in `expectation`.
    #[serde(default)]
    pub expect: Option<Expectation>,
    /// Optional key: repeating the call with the same key replays the first result without clicking again.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct WaitForTextArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Text to wait for, case-insensitive.
    pub query: String,
    /// Match a whole word or phrase instead of a substring.
    #[serde(default)]
    pub exact: Option<bool>,
    /// Maximum seconds to wait (default 20, at most 300).
    #[serde(default = "default_text_wait_s")]
    pub timeout_s: Option<f64>,
}

fn default_text_wait_s() -> Option<f64> {
    Some(20.0)
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ClickTextReport {
    /// The match that was clicked.
    pub clicked: TextMatch,
    /// Frame generation observed after the click.
    pub generation: u64,
    /// Fraction of pixels that changed after the click.
    pub changed_ratio: Option<f64>,
    pub warning: Option<String>,
    /// Result of the `expect` postconditions, when one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expectation: Option<ExpectationReport>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordingArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Subdirectory of the recordings directory for the files (default: a new one there).
    #[serde(default)]
    pub dir: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct RecordingReport {
    /// Directory holding `NNNN-input.json`, `NNNN-before.png`, `NNNN-after.png` and `NNNN-screenshot.png` files.
    pub dir: String,
    /// `true` right after recording started, `false` when it was already running.
    pub started: bool,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TerminalArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// The command line to run on the device, through its login shell.
    pub command: String,
    /// Seconds before the command is killed (default 30, at most 120).
    #[serde(default)]
    pub timeout_s: Option<f64>,
    /// Bytes kept from each of stdout and stderr (default 16384).
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// Optional key: repeating the call with the same key replays the first result without running the command again.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TerminalStartArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// The command line to run on the device, through its login shell.
    pub command: String,
    /// Seconds before the background job is killed (default 3600, at most 86400).
    #[serde(default)]
    pub timeout_s: Option<f64>,
    /// Bytes kept from each of stdout and stderr (default 16384).
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct TerminalJobArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Job id returned by `terminal_start`.
    pub job_id: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct TerminalReport {
    pub command: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    /// `true` when stdout or stderr was longer than the limit.
    pub truncated: bool,
    /// `true` when the command hit the time limit and was killed.
    pub timed_out: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct FileTransferArgs {
    /// Session id returned by `connect`.
    pub id: String,
    pub direction: TransferDirection,
    /// File name inside the gateway's transfer directory; relative paths create subdirectories on download.
    pub local: String,
    /// Path on the device.
    pub remote: String,
    /// Optional key: repeating the call with the same key replays the first result without transferring again.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TransferDirection {
    /// Copy from the gateway to the device.
    Upload,
    /// Copy from the device to the gateway.
    Download,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct FileManageArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// What to do: `list`, `stat`, `read`, `write`, `mkdir`, `remove` (file/symlink/empty directory, never recursive) or `rename`.
    pub action: FileAction,
    /// Remote path on the device.
    pub path: String,
    /// New path for `rename`.
    #[serde(default)]
    pub to: Option<String>,
    /// Text for `write` (at most 256 KiB, no NUL bytes).
    #[serde(default)]
    pub text: Option<String>,
    /// Bytes kept by `read` (default 65536, at most 1 MiB).
    #[serde(default)]
    pub max_bytes: Option<usize>,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct TransferReport {
    pub direction: TransferDirection,
    /// The local file that was sent, or where the downloaded file was stored.
    pub local: String,
    pub remote: String,
    pub bytes: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CloseReport {
    /// Session id returned by `connect`.
    pub id: String,
    pub closed: bool,
}

fn mcp_error(error: arc_core::Error) -> McpError {
    use arc_core::Error as E;
    match error {
        E::InvalidArgument(_) | E::AccessDenied { .. } | E::AuthFailed(_) | E::Unsupported(..) => {
            McpError::invalid_params(error.to_string(), None)
        }
        E::SessionNotFound(_) | E::DeviceNotFound(_) => {
            McpError::invalid_params(error.to_string(), None)
        }
        other => McpError::internal_error(other.to_string(), None),
    }
}

fn summary(handle: &SessionHandle) -> SessionSummary {
    handle.summary()
}

/// One line describing what a batch of commands would do, for approvals and logs.
fn summarize(commands: &[Command]) -> String {
    commands
        .iter()
        .map(|command| match command {
            Command::Move { x, y } => format!("move to ({x},{y})"),
            Command::Button { button, state } => format!("{state:?} {button:?} button"),
            Command::Click {
                x,
                y,
                button,
                count,
            } => {
                let button = button.map_or("left", |b| match b {
                    PointerButton::Left => "left",
                    PointerButton::Middle => "middle",
                    PointerButton::Right => "right",
                    _ => "other",
                });
                let at = match (x, y) {
                    (Some(x), Some(y)) => format!(" at ({x},{y})"),
                    _ => String::new(),
                };
                format!("{button} click{at} x{}", count.unwrap_or(1))
            }
            Command::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                ..
            } => {
                format!("drag ({from_x},{from_y}) to ({to_x},{to_y})")
            }
            Command::Wheel {
                horizontal,
                vertical,
                ..
            } => {
                format!("scroll {horizontal} across, {vertical} down")
            }
            Command::KeyDown { key } => format!("hold {key}"),
            Command::KeyUp { key } => format!("release {key}"),
            Command::Press { key } => format!("press {key}"),
            Command::Hotkey { keys } => {
                let keys: Vec<String> = keys.iter().map(ToString::to_string).collect();
                format!("hotkey {}", keys.join("+"))
            }
            Command::Type { text } => {
                let mut text: String = text.chars().take(80).collect();
                if text.chars().count() == 80 {
                    text.push('…');
                }
                format!("type {text:?}")
            }
            Command::Wait { ms } => format!("wait {ms} ms"),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// The first 80 characters of a text, for summaries and approvals.
fn excerpt(text: &str) -> String {
    let mut head: String = text.chars().take(80).collect();
    if head.chars().count() < text.chars().count() {
        head.push('…');
    }
    head
}

fn settle(ms: Option<u64>, default: u64) -> InputOptions {
    InputOptions {
        coord_space: CoordSpace::Frame,
        wait_settle_ms: Some(ms.unwrap_or(default).min(5_000)),
    }
}

#[tool_router(router = tool_router)]
impl ArcMcp {
    #[tool(
        name = "list_devices",
        description = "List the saved remote devices this agent may connect to, with protocol and address but no secrets.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn list_devices(&self) -> Result<Json<Vec<DeviceSummary>>, McpError> {
        let started = Instant::now();
        let result = Ok(Json(self.app.visible_devices(&self.agent)));
        self.typed("list_devices", "-", started, result).await
    }

    #[tool(
        name = "connect",
        description = "Open a remote desktop session to a saved device and wait until it is connected. Returns the session id used by every other tool. Calling it again for a live session returns that session.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn connect(
        &self,
        Parameters(args): Parameters<ConnectArgs>,
    ) -> Result<Json<SessionSummary>, McpError> {
        let started = Instant::now();
        let result = async {
            self.app
                .check(&self.agent, args.device.as_deref(), Capability::Connect)
                .map_err(mcp_error)?;
            let handle = self
                .app
                .connect(&self.agent, args.device.as_deref(), args.endpoint)
                .await
                .map_err(mcp_error)?;
            Ok(Json(summary(&handle)))
        }
        .await;
        self.typed(
            "connect",
            args.device.as_deref().unwrap_or("-"),
            started,
            result,
        )
        .await
    }

    #[tool(
        name = "list_sessions",
        description = "List this agent's open sessions and their state.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn list_sessions(&self) -> Result<Json<Vec<SessionSummary>>, McpError> {
        let started = Instant::now();
        let result = Ok(Json(self.app.sessions_of(&self.agent)));
        self.typed("list_sessions", "-", started, result).await
    }

    #[tool(
        name = "session_status",
        description = "State (connecting, connected, reconnecting, disconnected, failed) and frame size of one session.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn session_status(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<SessionSummary>, McpError> {
        let started = Instant::now();
        let result = async {
            let handle = self.session(&args.id, Capability::Screenshot)?;
            Ok(Json(summary(&handle)))
        }
        .await;
        self.typed("session_status", &args.id, started, result)
            .await
    }

    #[tool(
        name = "screenshot",
        description = "Capture the remote screen as an image (PNG or JPEG). Optionally downscale, crop to a display or to what changed, overlay a grid, or mark every occurrence of a text. The text block before the image carries the frame generation, the scale to convert image pixels back to display pixels, and any text markers.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn screenshot(
        &self,
        Parameters(args): Parameters<ScreenshotArgs>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let result = async {
            let handle = self.session(&args.id, Capability::Screenshot)?;
            // Text markers are found on the full frame before anything is cropped.
            let found = match &args.find {
                Some(query) => Some(
                    self.app
                        .find_text(&self.agent, &args.id, query, args.exact.unwrap_or(false))
                        .await
                        .map_err(mcp_error)?,
                ),
                None => None,
            };
            let options = ScreenshotOptions {
                max_width: args.max_width,
                format: args.format,
                jpeg_quality: args.jpeg_quality.unwrap_or(80),
                crop: args.crop,
                grid: args.grid,
                if_changed_since: args.if_changed_since,
                refresh: true,
                display: args.display,
                changed_since: args.changed_since,
            };
            let capture = match &found {
                Some(found) => {
                    let marked = arc_core::Frame::new(
                        found.frame.width,
                        found.frame.height,
                        found.frame.generation,
                        marked_pixels(&found.frame, &found.matches.matches).map_err(mcp_error)?,
                    )
                    .map_err(mcp_error)?;
                    handle.render_frame(marked, &options).await.map_err(mcp_error)?
                }
                None => handle.screenshot(&options).await.map_err(mcp_error)?,
            };
            let mut result = self.render(capture);
            if let Some(found) = found {
                let markers: Vec<Value> = found
                    .matches
                    .matches
                    .iter()
                    .enumerate()
                    .map(|(index, found)| {
                        json!({
                            "mark": index + 1,
                            "text": found.text,
                            "confidence": found.confidence,
                            "x": found.x,
                            "y": found.y,
                            "rect": {"x": found.rect.x, "y": found.rect.y, "width": found.rect.width, "height": found.rect.height},
                        })
                    })
                    .collect();
                if let Some(ContentBlock::Text(text)) = result.content.first()
                    && let Ok(mut meta) = serde_json::from_str::<Value>(&text.text)
                {
                    meta["markers"] = Value::Array(markers);
                    result.content[0] = ContentBlock::text(meta.to_string());
                }
            }
            Ok(result)
        }
        .await;
        self.typed("screenshot", &args.id, started, result).await
    }

    #[tool(
        name = "wait_for_screen_change",
        description = "Block until the remote screen changes (optionally by at least a fraction of pixels) or the timeout elapses. Useful after input or while waiting for an app to load.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn wait_for_screen_change(
        &self,
        Parameters(args): Parameters<WaitArgs>,
    ) -> Result<Json<ChangeReport>, McpError> {
        let started = Instant::now();
        let result = async {
            let timeout = Duration::from_secs_f64(args.timeout_s.unwrap_or(10.0).clamp(0.0, 300.0));
            let report = self
                .app
                .wait_for_change(&self.agent, &args.id, timeout, args.min_change_ratio)
                .await
                .map_err(mcp_error)?;
            Ok(Json(report))
        }
        .await;
        self.typed("wait_for_screen_change", &args.id, started, result)
            .await
    }

    #[tool(
        name = "input",
        description = "Send mouse and keyboard input to the remote display: move, click, double click, drag, scroll, key press, hotkey, type text, wait. Commands run in order.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn input(
        &self,
        Parameters(args): Parameters<InputArgs>,
    ) -> Result<CallToolResult, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(&self.agent, "mcp.input", &args.id, key.as_deref(), async {
                let handle = self
                    .app
                    .check_session(&self.agent, &args.id, Capability::Input)?;
                self.app.check_not_paused(&self.agent, &args.id)?;
                if let Some(expect) = &args.expect {
                    self.app
                        .validate_expectation(&self.agent, &args.id, expect)?;
                }
                let target = self.app.target(&args.id);
                self.app
                    .approve(
                        &self.agent,
                        &target,
                        Capability::Input,
                        &summarize(&args.commands),
                        "input",
                        &serde_json::to_value(&args.commands).unwrap_or_default(),
                    )
                    .await?;
                let options = InputOptions {
                    coord_space: args.coord_space,
                    wait_settle_ms: Some(
                        args.wait_settle_ms.unwrap_or(DEFAULT_SETTLE_MS).min(5_000),
                    ),
                };
                let outcome = handle.input_traced(&args.commands, &options).await?;
                let expectation = match &args.expect {
                    Some(expect) => Some(
                        self.app
                            .satisfy_expectation(
                                &self.agent,
                                &args.id,
                                expect,
                                outcome.changed_ratio,
                            )
                            .await?,
                    ),
                    None => None,
                };
                let report = InputReport {
                    generation: outcome.generation,
                    commands: args.commands.len(),
                    changed_ratio: outcome.changed_ratio,
                    warning: outcome.warning,
                    expectation,
                };
                if args.return_screenshot.unwrap_or(false) {
                    let capture = handle.screenshot(&ScreenshotOptions::default()).await?;
                    let mut result = self.render(capture);
                    result.content.insert(
                        0,
                        ContentBlock::text(serde_json::to_string(&report).unwrap_or_default()),
                    );
                    return Ok(result);
                }
                Ok(CallToolResult::success(vec![ContentBlock::text(
                    serde_json::to_string(&report).unwrap_or_default(),
                )]))
            })
            .await
            .map_err(mcp_error);
        self.typed("input", &args.id, started, result).await
    }

    #[tool(
        name = "clipboard",
        description = "Read or replace the remote clipboard text.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn clipboard(
        &self,
        Parameters(args): Parameters<ClipboardArgs>,
    ) -> Result<Json<ClipboardReport>, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(
                &self.agent,
                "mcp.clipboard",
                &args.id,
                key.as_deref(),
                async {
                    let handle =
                        self.app
                            .check_session(&self.agent, &args.id, Capability::Clipboard)?;
                    let text = match args.action {
                        ClipboardAction::Get => handle.clipboard(ClipboardOp::Get).await?,
                        ClipboardAction::Set => {
                            self.app.check_not_paused(&self.agent, &args.id)?;
                            let text =
                                args.text.filter(|text| !text.is_empty()).ok_or_else(|| {
                                    Error::InvalidArgument(
                                        "`text` is required for action `set`".into(),
                                    )
                                })?;
                            let target = self.app.target(&args.id);
                            self.app
                                .approve(
                                    &self.agent,
                                    &target,
                                    Capability::Clipboard,
                                    &format!("set the clipboard to {:?}", excerpt(&text)),
                                    "clipboard",
                                    &json!({ "action": "set", "text": text }),
                                )
                                .await?;
                            handle.clipboard(ClipboardOp::Set { text }).await?
                        }
                    };
                    Ok(ClipboardReport { text })
                },
            )
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("clipboard", &args.id, started, result).await
    }

    #[tool(
        name = "displays",
        description = "List the remote displays (RDP and multi-head VNC servers can have several) and where each starts inside the frame.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn displays(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<Vec<DisplayInfo>>, McpError> {
        let started = Instant::now();
        let result = async {
            let handle = self.session(&args.id, Capability::Displays)?;
            Ok(Json(handle.displays().await.map_err(mcp_error)?))
        }
        .await;
        self.typed("displays", &args.id, started, result).await
    }

    #[tool(
        name = "find_text",
        description = "Read the screen with OCR and locate a word or phrase. Returns each occurrence with its centre in display pixels, ready for `input` or `click_text`. Needs tesseract on the gateway.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn find_text(
        &self,
        Parameters(args): Parameters<FindTextArgs>,
    ) -> Result<Json<TextMatches>, McpError> {
        let started = Instant::now();
        let result = async {
            let found = self
                .app
                .find_text(
                    &self.agent,
                    &args.id,
                    &args.query,
                    args.exact.unwrap_or(false),
                )
                .await
                .map_err(mcp_error)?;
            Ok(Json(found.matches))
        }
        .await;
        self.typed("find_text", &args.id, started, result).await
    }

    #[tool(
        name = "screen_digest",
        description = "Read the screen with OCR and return every line of text, its centre in display pixels and its confidence, without an image. Saves tokens compared with a screenshot; use the coordinates with `input`. Needs tesseract on the gateway.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = false
        )
    )]
    async fn screen_digest(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<ScreenDigest>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .screen_digest(&self.agent, &args.id)
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("screen_digest", &args.id, started, result).await
    }

    #[tool(
        name = "click_text",
        description = "Find text on screen with OCR and click its centre. Returns the match clicked and how much the screen changed afterwards.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn click_text(
        &self,
        Parameters(args): Parameters<ClickTextArgs>,
    ) -> Result<Json<ClickTextReport>, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(
                &self.agent,
                "mcp.click_text",
                &args.id,
                key.as_deref(),
                async {
                    let handle =
                        self.app
                            .check_session(&self.agent, &args.id, Capability::Input)?;
                    self.app.check_not_paused(&self.agent, &args.id)?;
                    if let Some(expect) = &args.expect {
                        self.app
                            .validate_expectation(&self.agent, &args.id, expect)?;
                    }
                    let found = self
                        .app
                        .find_text(
                            &self.agent,
                            &args.id,
                            &args.query,
                            args.exact.unwrap_or(false),
                        )
                        .await?;
                    let nth = args.nth.unwrap_or(0);
                    let target = found.matches.matches.get(nth).cloned().ok_or_else(|| {
                        Error::InvalidArgument(format!(
                            "match {nth} of {:?} not found; {} occurrence(s) on screen",
                            args.query,
                            found.matches.matches.len()
                        ))
                    })?;
                    let device = self.app.target(&args.id);
                    self.app
                        .approve(
                            &self.agent,
                            &device,
                            Capability::Input,
                            &format!("click \"{}\" at ({},{})", target.text, target.x, target.y),
                            "click_text",
                            &json!({ "query": args.query, "nth": nth }),
                        )
                        .await?;
                    let options = settle(args.wait_settle_ms, 500);
                    let outcome = handle
                        .input_traced(
                            &[Command::Click {
                                x: Some(target.x),
                                y: Some(target.y),
                                button: args.button,
                                count: args.count.map(|count| count.clamp(1, 3)),
                            }],
                            &options,
                        )
                        .await?;
                    let expectation = match &args.expect {
                        Some(expect) => Some(
                            self.app
                                .satisfy_expectation(
                                    &self.agent,
                                    &args.id,
                                    expect,
                                    outcome.changed_ratio,
                                )
                                .await?,
                        ),
                        None => None,
                    };
                    Ok(ClickTextReport {
                        clicked: target,
                        generation: outcome.generation,
                        changed_ratio: outcome.changed_ratio,
                        warning: outcome.warning,
                        expectation,
                    })
                },
            )
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("click_text", &args.id, started, result).await
    }

    #[tool(
        name = "wait_for_text",
        description = "Poll the screen with OCR until a word or phrase appears, or the timeout elapses. Returns its matches, or `found: false`.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn wait_for_text(
        &self,
        Parameters(args): Parameters<WaitForTextArgs>,
    ) -> Result<Json<Value>, McpError> {
        let started = Instant::now();
        let result = async {
            let timeout = Duration::from_secs_f64(args.timeout_s.unwrap_or(20.0).clamp(0.0, 300.0));
            let found = self
                .app
                .wait_for_text(&self.agent, &args.id, &args.query, args.exact.unwrap_or(false), timeout)
                .await
                .map_err(mcp_error)?;
            Ok(Json(match found {
                Some(found) => json!({ "found": true, "generation": found.matches.generation, "matches": found.matches.matches }),
                None => json!({ "found": false, "matches": [] }),
            }))
        }
        .await;
        self.typed("wait_for_text", &args.id, started, result).await
    }

    #[tool(
        name = "session_history",
        description = "The session's recent actions (connect, input, screenshot, clipboard): what was sent, which frame generations came before and after, and how much of the screen changed.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn session_history(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<Vec<StepRecord>>, McpError> {
        let started = Instant::now();
        let result = async {
            self.app
                .history(&self.agent, &args.id)
                .map(Json)
                .map_err(mcp_error)
        }
        .await;
        self.typed("session_history", &args.id, started, result)
            .await
    }

    #[tool(
        name = "recording_start",
        description = "Start a QA recording: before/after screenshots of every input call and a copy of every screenshot, written to a directory.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn recording_start(
        &self,
        Parameters(args): Parameters<RecordingArgs>,
    ) -> Result<Json<RecordingReport>, McpError> {
        let started = Instant::now();
        let result = async {
            let (dir, was_running) = self
                .app
                .start_recording(
                    &self.agent,
                    &args.id,
                    args.dir.map(std::path::PathBuf::from),
                )
                .map_err(mcp_error)?;
            Ok(Json(RecordingReport {
                dir: dir.display().to_string(),
                started: !was_running,
            }))
        }
        .await;
        self.typed("recording_start", &args.id, started, result)
            .await
    }

    #[tool(
        name = "recording_stop",
        description = "Stop the QA recording and return its directory.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn recording_stop(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<Option<String>>, McpError> {
        let started = Instant::now();
        let result = async {
            Ok(Json(
                self.app
                    .stop_recording(&self.agent, &args.id)
                    .map_err(mcp_error)?
                    .map(|dir| dir.display().to_string()),
            ))
        }
        .await;
        self.typed("recording_stop", &args.id, started, result)
            .await
    }

    #[tool(
        name = "terminal",
        description = "Run one command on the device over its SSH connection (the device needs an `ssh` setting) and return stdout, stderr and the exit code. Subject to policy approval when configured.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn terminal(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<TerminalArgs>,
    ) -> Result<Json<TerminalReport>, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(
                &self.agent,
                "mcp.terminal",
                &args.id,
                key.as_deref(),
                async {
                    self.app
                        .check_terminal(&self.agent, &args.id, &args.command)?;
                    self.app.check_not_paused(&self.agent, &args.id)?;
                    let target = self.app.target(&args.id);
                    self.app
                        .approve(
                            &self.agent,
                            &target,
                            Capability::Terminal,
                            &format!("run `{}`", args.command),
                            "terminal",
                            &json!({ "command": args.command }),
                        )
                        .await?;
                    notify_progress(&context, 0.0, Some(1.0), Some("starting command")).await;
                    let output = self
                        .app
                        .terminal(
                            &self.agent,
                            &args.id,
                            &args.command,
                            Duration::from_secs_f64(
                                args.timeout_s
                                    .unwrap_or(30.0)
                                    .clamp(1.0, MAX_TERMINAL_SECONDS),
                            ),
                            args.max_output_bytes
                                .unwrap_or(DEFAULT_TERMINAL_OUTPUT)
                                .min(1 << 20),
                        )
                        .await?;
                    notify_progress(&context, 1.0, Some(1.0), Some("command complete")).await;
                    Ok(TerminalReport {
                        command: output.command,
                        exit_code: output.exit_code,
                        stdout: output.stdout,
                        stderr: output.stderr,
                        truncated: output.truncated,
                        timed_out: output.timed_out,
                        duration_ms: output.duration_ms,
                    })
                },
            )
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("terminal", &args.id, started, result).await
    }

    #[tool(
        name = "file_transfer",
        description = "Copy one file between the gateway's transfer directory and the device over SSH (the device needs an `ssh` setting). Downloads land in the transfer directory on the gateway, not on the agent's machine. Subject to policy approval when configured.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn file_transfer(
        &self,
        context: RequestContext<RoleServer>,
        Parameters(args): Parameters<FileTransferArgs>,
    ) -> Result<Json<TransferReport>, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(
                &self.agent,
                "mcp.file_transfer",
                &args.id,
                key.as_deref(),
                async {
                    self.app
                        .check_file(&self.agent, &args.id, &args.remote)?;
                    self.app.check_not_paused(&self.agent, &args.id)?;
                    let direction = match args.direction {
                        TransferDirection::Upload => Direction::Upload,
                        TransferDirection::Download => Direction::Download,
                    };
                    let target = self.app.target(&args.id);
                    self.app
                        .approve(
                            &self.agent,
                            &target,
                            Capability::FileTransfer,
                            &format!(
                                "{:?} {} {:?}",
                                args.direction, args.local, args.remote
                            ),
                            "file_transfer",
                            &json!({ "direction": args.direction, "local": args.local, "remote": args.remote }),
                        )
                        .await?;
                    notify_progress(&context, 0.0, Some(1.0), Some("starting file transfer")).await;
                    let transfer = self
                        .app
                        .file_transfer(
                            &self.agent,
                            &args.id,
                            direction,
                            &args.local,
                            &args.remote,
                        )
                        .await?;
                    notify_progress(&context, 1.0, Some(1.0), Some("file transfer complete")).await;
                    Ok(TransferReport {
                        direction: args.direction,
                        local: transfer.local.display().to_string(),
                        remote: transfer.remote,
                        bytes: transfer.bytes,
                    })
                },
            )
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("file_transfer", &args.id, started, result).await
    }

    #[tool(
        name = "terminal_start",
        description = "Start a long-running command on the device over its SSH connection without waiting for it to finish. Returns a job id and the first snapshot; poll with terminal_status and stop with terminal_cancel. The job is killed when cancelled, after timeout_s (default 3600), or when the session closes.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn terminal_start(
        &self,
        Parameters(args): Parameters<TerminalStartArgs>,
    ) -> Result<Json<TerminalJobReport>, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(
                &self.agent,
                "mcp.terminal_start",
                &args.id,
                key.as_deref(),
                async {
                    self.app
                        .check_terminal(&self.agent, &args.id, &args.command)?;
                    self.app.check_not_paused(&self.agent, &args.id)?;
                    let timeout = args.timeout_s.unwrap_or(3600.0).clamp(1.0, MAX_JOB_SECONDS);
                    let max_bytes = args
                        .max_output_bytes
                        .unwrap_or(DEFAULT_TERMINAL_OUTPUT)
                        .min(1 << 20);
                    let target = self.app.target(&args.id);
                    self.app
                        .approve(
                            &self.agent,
                            &target,
                            Capability::Terminal,
                            &format!("run `{}` in the background", args.command),
                            "terminal_start",
                            &json!({
                                "command": args.command,
                                "timeout_s": timeout,
                                "max_output_bytes": max_bytes,
                            }),
                        )
                        .await?;
                    self.app
                        .terminal_start(
                            &self.agent,
                            &args.id,
                            &args.command,
                            Duration::from_secs_f64(timeout),
                            max_bytes,
                        )
                        .await
                },
            )
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("terminal_start", &args.id, started, result)
            .await
    }

    #[tool(
        name = "terminal_status",
        description = "Poll a background terminal job started with terminal_start: whether it is running, its exit code, the stdout/stderr kept so far, truncation, timeout, cancellation and elapsed time.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn terminal_status(
        &self,
        Parameters(args): Parameters<TerminalJobArgs>,
    ) -> Result<Json<TerminalJobReport>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .terminal_status(&self.agent, &args.id, &args.job_id)
            .map(Json)
            .map_err(mcp_error);
        self.typed("terminal_status", &args.id, started, result)
            .await
    }

    #[tool(
        name = "terminal_cancel",
        description = "Stop a background terminal job started with terminal_start and return its final snapshot. Cancelling a finished job returns its last result.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = true
        )
    )]
    async fn terminal_cancel(
        &self,
        Parameters(args): Parameters<TerminalJobArgs>,
    ) -> Result<Json<TerminalJobReport>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .terminal_cancel(&self.agent, &args.id, &args.job_id)
            .map(Json)
            .map_err(mcp_error);
        self.typed("terminal_cancel", &args.id, started, result)
            .await
    }

    #[tool(
        name = "file_manage",
        description = "Manage a remote path over the device's SSH connection (an `ssh` device or a device with an `ssh` option): list a directory, stat a path, read or write text (at most 256 KiB), make a directory, remove a file, symlink or empty directory (never recursive), or rename. File policy globs apply to every path; mutating actions can require approval.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn file_manage(
        &self,
        Parameters(args): Parameters<FileManageArgs>,
    ) -> Result<Json<FileReport>, McpError> {
        let started = Instant::now();
        let key = args.idempotency_key.clone();
        let result = self
            .app
            .idempotent(
                &self.agent,
                "mcp.file_manage",
                &args.id,
                key.as_deref(),
                async {
                    let path = args.path.trim();
                    if path.is_empty() {
                        return Err(Error::InvalidArgument("`path` must not be empty".into()));
                    }
                    self.app.check_file(&self.agent, &args.id, path)?;
                    if let Some(to) = args.to.as_deref().map(str::trim) {
                        if args.action == FileAction::Rename && to.is_empty() {
                            return Err(Error::InvalidArgument(
                                "`to` must not be empty for rename".into(),
                            ));
                        }
                        if !to.is_empty() {
                            self.app.check_file(&self.agent, &args.id, to)?;
                        }
                    }
                    if args.action.is_mutating() {
                        self.app.check_not_paused(&self.agent, &args.id)?;
                        let target = self.app.target(&args.id);
                        let mut summary = format!("{} {path}", args.action.label());
                        if let Some(to) = args.to.as_deref().filter(|to| !to.is_empty()) {
                            summary.push_str(&format!(" to {to}"));
                        }
                        if let Some(text) = args.text.as_deref() {
                            summary.push_str(&format!(" with {:?}", excerpt(text)));
                        }
                        self.app
                            .approve(
                                &self.agent,
                                &target,
                                Capability::FileTransfer,
                                &summary,
                                "file_manage",
                                &json!({
                                    "action": args.action,
                                    "path": path,
                                    "to": args.to,
                                    "text": args.text,
                                }),
                            )
                            .await?;
                    }
                    self.app
                        .file_manage(
                            &self.agent,
                            &args.id,
                            FileRequest {
                                action: args.action,
                                path: path.to_owned(),
                                to: args.to.clone(),
                                text: args.text.clone(),
                                max_bytes: args.max_bytes,
                            },
                        )
                        .await
                },
            )
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("file_manage", &args.id, started, result).await
    }

    #[tool(
        name = "reconnect",
        description = "Connect a closed or failed session again, keeping its id.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = true
        )
    )]
    async fn reconnect(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<SessionSummary>, McpError> {
        let started = Instant::now();
        let result = async {
            let summary = self
                .app
                .reconnect(&self.agent, &args.id)
                .await
                .map_err(mcp_error)?;
            Ok(Json(summary))
        }
        .await;
        self.typed("reconnect", &args.id, started, result).await
    }

    #[tool(
        name = "close_session",
        description = "Release pressed keys and close a session.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn close_session(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<CloseReport>, McpError> {
        let started = Instant::now();
        let id = args.id.clone();
        let result = async {
            self.app
                .close(&self.agent, &args.id)
                .await
                .map_err(mcp_error)?;
            Ok(Json(CloseReport {
                id: args.id,
                closed: true,
            }))
        }
        .await;
        self.typed("close_session", &id, started, result).await
    }

    #[tool(
        name = "handoff_status",
        description = "Check whether a session is currently paused for human handoff.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn handoff_status(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<HandoffState>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .handoff_status(&self.agent, &args.id)
            .map(Json)
            .map_err(mcp_error);
        self.typed("handoff_status", &args.id, started, result)
            .await
    }

    #[tool(
        name = "request_handoff",
        description = "Pause agent input, terminal, and file-mutation actions on a session so a human operator can take over safely via live view.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn request_handoff(
        &self,
        Parameters(args): Parameters<HandoffRequestArgs>,
    ) -> Result<Json<HandoffState>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .request_handoff(&self.agent, &args.id, args.reason)
            .map(Json)
            .map_err(mcp_error);
        self.typed("request_handoff", &args.id, started, result)
            .await
    }

    #[tool(
        name = "resume_handoff",
        description = "Clear a human handoff pause so the agent can resume acting on the session.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn resume_handoff(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<HandoffState>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .resume_handoff(&self.agent, &args.id)
            .map(Json)
            .map_err(mcp_error);
        self.typed("resume_handoff", &args.id, started, result)
            .await
    }

    #[tool(
        name = "dom_query",
        description = "Query DOM elements matching a CSS selector (CDP backend).",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn dom_query(
        &self,
        Parameters(args): Parameters<DomQueryArgs>,
    ) -> Result<Json<Value>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .dom_query(&self.agent, &args.id, &args.selector)
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("dom_query", &args.id, started, result).await
    }

    #[tool(
        name = "ax_snapshot",
        description = "Capture a simplified accessibility / DOM tree snapshot (CDP backend).",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn ax_snapshot(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<Vec<arc_core::backend::DomNode>>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .ax_snapshot(&self.agent, &args.id)
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("ax_snapshot", &args.id, started, result).await
    }

    #[tool(
        name = "dom_navigate",
        description = "Navigate the active page to a URL (CDP backend).",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn dom_navigate(
        &self,
        Parameters(args): Parameters<DomNavigateArgs>,
    ) -> Result<Json<Value>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .dom_navigate(&self.agent, &args.id, &args.url)
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("dom_navigate", &args.id, started, result).await
    }

    #[tool(
        name = "dom_eval",
        description = "Evaluate a JavaScript expression in the active page (CDP backend).",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = true
        )
    )]
    async fn dom_eval(
        &self,
        Parameters(args): Parameters<DomEvalArgs>,
    ) -> Result<Json<Value>, McpError> {
        let started = Instant::now();
        let result = self
            .app
            .dom_eval(&self.agent, &args.id, &args.expression, args.await_promise)
            .await
            .map(Json)
            .map_err(mcp_error);
        self.typed("dom_eval", &args.id, started, result).await
    }

    #[tool(
        name = "close_all_sessions",
        description = "Close every session this agent opened.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn close_all_sessions(&self) -> Result<Json<usize>, McpError> {
        let started = Instant::now();
        let result = Ok(Json(self.app.close_all(&self.agent).await));
        self.typed("close_all_sessions", "-", started, result).await
    }
}

/// Arguments for `dom_query`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomQueryArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// CSS selector to match.
    pub selector: String,
}

/// Arguments for `dom_navigate`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomNavigateArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Destination URL.
    pub url: String,
}

/// Arguments for `dom_eval`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomEvalArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// JavaScript expression to evaluate.
    pub expression: String,
    /// Whether to await if the expression returns a Promise.
    #[serde(default)]
    pub await_promise: bool,
}

/// Arguments for `request_handoff`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct HandoffRequestArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Optional reason why control is being handed to a human operator.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Sends an MCP progress notification when the client supplied a progress token.
async fn notify_progress(
    context: &RequestContext<RoleServer>,
    progress: f64,
    total: Option<f64>,
    message: Option<&str>,
) {
    let Some(token) = context.meta.get_progress_token() else {
        return;
    };
    let mut param = ProgressNotificationParam::new(token, progress);
    if let Some(total) = total {
        param = param.with_total(total);
    }
    if let Some(message) = message {
        param = param.with_message(message);
    }
    let _ = context.peer.notify_progress(param).await;
}

/// Draws the numbered markers for OCR matches onto a copy of the frame.
fn marked_pixels(
    frame: &arc_core::Frame,
    matches: &[TextMatch],
) -> Result<Arc<[u8]>, arc_core::Error> {
    let mut pixels = frame.pixels.to_vec();
    let rects: Vec<arc_core::coords::Rect> = matches.iter().map(|found| found.rect).collect();
    arc_ocr::draw_marks(frame.width, frame.height, &mut pixels, &rects);
    Ok(Arc::from(pixels))
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for ArcMcp {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .build();
        ServerConfig::new(capabilities)
            .with_server_info(Implementation::new(
                "ai-remote-computer",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Remote desktop control for AI agents. Typical flow: list_devices, connect (returns a session id), screenshot, input (click, type, hotkey), wait_for_screen_change, screenshot again, close_session. find_text, click_text and wait_for_text read the screen with OCR and address text by its display coordinates; screenshot can mark every occurrence of a text with numbered markers. Coordinates for input are pixels of the remote display unless coord_space is image, which refers to the last screenshot returned to this session. Sessions stay connected between calls; close them when done. terminal and file_transfer use the device's SSH companion when it has one. Resources expose arc://devices, arc://sessions, and per-session arc://sessions/{id}/status, /screenshot, /history, and /handoff.",
            )
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let mut resources = vec![
            Resource::new("arc://devices", "devices")
                .with_title("Configured devices")
                .with_mime_type("application/json"),
            Resource::new("arc://sessions", "sessions")
                .with_title("Active sessions")
                .with_mime_type("application/json"),
        ];
        for session in self.app.sessions_of(&self.agent) {
            let id = &session.id;
            resources.push(
                Resource::new(
                    format!("arc://sessions/{id}/status"),
                    format!("{id}-status"),
                )
                .with_title(format!("Session {id} status"))
                .with_mime_type("application/json"),
            );
            resources.push(
                Resource::new(
                    format!("arc://sessions/{id}/screenshot"),
                    format!("{id}-screenshot"),
                )
                .with_title(format!("Session {id} screenshot"))
                .with_mime_type("image/png"),
            );
            resources.push(
                Resource::new(
                    format!("arc://sessions/{id}/history"),
                    format!("{id}-history"),
                )
                .with_title(format!("Session {id} history"))
                .with_mime_type("application/json"),
            );
            resources.push(
                Resource::new(
                    format!("arc://sessions/{id}/handoff"),
                    format!("{id}-handoff"),
                )
                .with_title(format!("Session {id} handoff state"))
                .with_mime_type("application/json"),
            );
        }
        Ok(ListResourcesResult::with_all_items(resources))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let templates = vec![
            ResourceTemplate::new("arc://sessions/{id}/status", "session-status")
                .with_title("Session status")
                .with_mime_type("application/json"),
            ResourceTemplate::new("arc://sessions/{id}/screenshot", "session-screenshot")
                .with_title("Session screenshot")
                .with_mime_type("image/png"),
            ResourceTemplate::new("arc://sessions/{id}/history", "session-history")
                .with_title("Session history")
                .with_mime_type("application/json"),
            ResourceTemplate::new("arc://sessions/{id}/handoff", "session-handoff")
                .with_title("Session handoff state")
                .with_mime_type("application/json"),
        ];
        Ok(ListResourceTemplatesResult::with_all_items(templates))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let uri = request.uri.as_str();
        let contents = if uri == "arc://devices" {
            let devices = self.app.visible_devices(&self.agent);
            let text = serde_json::to_string_pretty(&devices)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            ResourceContents::text(text, uri).with_mime_type("application/json")
        } else if uri == "arc://sessions" {
            let sessions = self.app.sessions_of(&self.agent);
            let text = serde_json::to_string_pretty(&sessions)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            ResourceContents::text(text, uri).with_mime_type("application/json")
        } else if let Some(rest) = uri.strip_prefix("arc://sessions/") {
            let (id, kind) = rest.split_once('/').ok_or_else(|| {
                McpError::resource_not_found(format!("unknown resource {uri}"), None)
            })?;
            match kind {
                "status" => {
                    let handle = self
                        .app
                        .check_session(&self.agent, id, Capability::Displays)
                        .map_err(mcp_error)?;
                    let text = serde_json::to_string_pretty(&handle.summary())
                        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                    ResourceContents::text(text, uri).with_mime_type("application/json")
                }
                "screenshot" => {
                    let handle = self
                        .app
                        .check_session(&self.agent, id, Capability::Screenshot)
                        .map_err(mcp_error)?;
                    let capture = handle
                        .screenshot(&ScreenshotOptions::default())
                        .await
                        .map_err(mcp_error)?;
                    let Capture::Image(image) = capture else {
                        return Err(McpError::internal_error(
                            "unexpected unchanged screenshot",
                            None,
                        ));
                    };
                    let data = base64::engine::general_purpose::STANDARD.encode(&image.data);
                    ResourceContents::blob(data, uri).with_mime_type(image.mime)
                }
                "history" => {
                    let handle = self
                        .app
                        .check_session(&self.agent, id, Capability::Displays)
                        .map_err(mcp_error)?;
                    let history = handle.history();
                    let text = serde_json::to_string_pretty(&history)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                    ResourceContents::text(text, uri).with_mime_type("application/json")
                }
                "handoff" => {
                    let state = self
                        .app
                        .handoff_status(&self.agent, id)
                        .map_err(mcp_error)?;
                    let text = serde_json::to_string_pretty(&state)
                        .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                    ResourceContents::text(text, uri).with_mime_type("application/json")
                }
                _ => {
                    return Err(McpError::resource_not_found(
                        format!("unknown resource {uri}"),
                        None,
                    ));
                }
            }
        } else {
            return Err(McpError::resource_not_found(
                format!("unknown resource {uri}"),
                None,
            ));
        };
        Ok(ReadResourceResponse::Complete(ReadResourceResult::new(
            vec![contents],
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_effect_tools_declare_open_world_hint() {
        let tools = ArcMcp::tool_router().list_all();
        for name in [
            "connect",
            "reconnect",
            "input",
            "clipboard",
            "click_text",
            "terminal",
            "terminal_start",
            "file_transfer",
            "file_manage",
            "dom_navigate",
            "dom_eval",
        ] {
            let tool = tools
                .iter()
                .find(|t| t.name.as_ref() == name)
                .unwrap_or_else(|| panic!("tool {name} missing"));
            let open_world = tool.annotations.as_ref().and_then(|a| a.open_world_hint);
            assert_eq!(
                open_world,
                Some(true),
                "expected open_world_hint=Some(true) on tool {name}"
            );
        }
    }
}
