//! MCP tool handlers. One handler instance serves one agent.

use std::sync::Arc;
use std::time::{Duration, Instant};

use arc_core::backend::{ClipboardOp, Endpoint};
use arc_core::image;
use arc_core::input::{Command, CoordSpace, InputOptions};
use arc_core::{Capture, DisplayInfo, ScreenshotOptions, SessionHandle, SessionSummary};
use arc_policy::Capability;
use arc_store::DeviceSummary;
use base64::Engine;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::handler::server::{router::tool::ToolRouter, wrapper::Json};
use rmcp::model::{CallToolResult, ContentBlock};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{Agent, App};

/// Minutes a `wait_for_screen_change` call may block at most.
const MAX_WAIT: Duration = Duration::from_secs(300);

/// MCP server bound to one agent. Cheap to clone.
#[derive(Clone)]
pub struct ArcMcp {
    app: Arc<App>,
    agent: Agent,
    tool_router: ToolRouter<Self>,
}

impl ArcMcp {
    pub fn new(app: Arc<App>, agent: Agent) -> Self {
        Self {
            app,
            agent,
            tool_router: Self::tool_router(),
        }
    }

    fn check(&self, device: Option<&str>, capability: Capability) -> Result<(), McpError> {
        self.app
            .check(&self.agent, device, capability)
            .map_err(mcp_error)
    }

    fn session(&self, id: &str, capability: Capability) -> Result<Arc<SessionHandle>, McpError> {
        let handle = self.app.session(&self.agent, id).map_err(mcp_error)?;
        self.check(Some(&handle.endpoint.host), capability)?;
        Ok(handle)
    }

    fn render(&self, capture: Capture) -> CallToolResult {
        match capture {
            Capture::Unchanged { generation } => CallToolResult::success(vec![ContentBlock::text(
                json!({"unchanged": true, "generation": generation}).to_string(),
            )]),
            Capture::Image(image) => {
                let meta = json!({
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
                let data = base64::engine::general_purpose::STANDARD.encode(&image.data);
                CallToolResult::success(vec![
                    ContentBlock::text(meta.to_string()),
                    ContentBlock::image(data, image.mime),
                ])
            }
        }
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

#[derive(Debug, Clone, Deserialize, JsonSchema)]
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
    /// Draw a labelled-free reference grid with this many columns and rows.
    #[serde(default)]
    pub grid: Option<arc_core::GridSpec>,
    /// Return `unchanged` if the frame generation still equals this value.
    #[serde(default)]
    pub if_changed_since: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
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

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct InputArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// Commands run in order, for example `[{"type":"click","x":400,"y":300},{"type":"type","text":"hello"}]`.
    pub commands: Vec<Command>,
    /// `frame` (default): coordinates are remote display pixels. `image`: coordinates refer to the last screenshot returned to this session.
    #[serde(default)]
    pub coord_space: CoordSpace,
    /// After sending, wait until the screen stops changing for this many milliseconds (at most 5000).
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
    /// Also return a screenshot taken after the input.
    #[serde(default)]
    pub return_screenshot: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ClipboardArgs {
    /// Session id returned by `connect`.
    pub id: String,
    /// `get` reads the remote clipboard, `set` writes `text` to it.
    pub action: ClipboardAction,
    /// Text to place on the remote clipboard (`set` only).
    #[serde(default)]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ClipboardAction {
    Get,
    Set,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InputReport {
    /// Frame generation observed after the input.
    pub generation: u64,
    /// Commands that were sent.
    pub commands: usize,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ChangeReport {
    /// `true` when the screen changed within the timeout.
    pub changed: bool,
    /// Generation of the newest frame.
    pub generation: u64,
    /// Fraction of pixels that differ from the frame at the start of the wait.
    pub changed_ratio: Option<f64>,
    /// Bounding box of the changed pixels, in frame pixels.
    pub bounds: Option<arc_core::coords::Rect>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ClipboardReport {
    /// Remote clipboard text (`get` only).
    pub text: Option<String>,
}

fn mcp_error(error: arc_core::Error) -> McpError {
    use arc_core::Error as E;
    match error {
        E::InvalidArgument(reason) => McpError::invalid_params(reason, None),
        E::SessionNotFound(_) | E::DeviceNotFound(_) => {
            McpError::invalid_params(error.to_string(), None)
        }
        E::AccessDenied { .. } => McpError::invalid_params(error.to_string(), None),
        E::AuthFailed(_) => McpError::invalid_params(error.to_string(), None),
        other => McpError::internal_error(other.to_string(), None),
    }
}

fn summary(handle: &SessionHandle) -> SessionSummary {
    handle.summary()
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
        Ok(Json(self.app.visible_devices(&self.agent)))
    }

    #[tool(
        name = "connect",
        description = "Open a remote desktop session to a saved device and wait until it is connected. Returns the session id used by every other tool. Calling it again for a live session returns that session.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn connect(
        &self,
        Parameters(args): Parameters<ConnectArgs>,
    ) -> Result<Json<SessionSummary>, McpError> {
        self.check(args.device.as_deref(), Capability::Connect)?;
        let handle = self
            .app
            .connect(&self.agent, args.device.as_deref(), args.endpoint)
            .await
            .map_err(mcp_error)?;
        Ok(Json(summary(&handle)))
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
        Ok(Json(self.app.sessions_of(&self.agent)))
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
        let handle = self.session(&args.id, Capability::Screenshot)?;
        Ok(Json(summary(&handle)))
    }

    #[tool(
        name = "screenshot",
        description = "Capture the remote screen as an image (PNG or JPEG). Optionally downscale, crop or overlay a grid. The text block before the image carries its generation and the scale to convert image pixels back to display pixels.",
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
        let handle = self.session(&args.id, Capability::Screenshot)?;
        let options = ScreenshotOptions {
            max_width: args.max_width,
            format: args.format,
            jpeg_quality: args.jpeg_quality.unwrap_or(80),
            crop: args.crop,
            grid: args.grid,
            if_changed_since: args.if_changed_since,
            refresh: true,
        };
        let capture = handle.screenshot(&options).await.map_err(mcp_error)?;
        Ok(self.render(capture))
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
        let handle = self.session(&args.id, Capability::Screenshot)?;
        let timeout = Duration::from_secs_f64(
            args.timeout_s
                .unwrap_or(10.0)
                .clamp(0.0, MAX_WAIT.as_secs_f64()),
        );
        let started = Instant::now();
        let frame = handle
            .wait_for_change(timeout, args.min_change_ratio)
            .await
            .map_err(mcp_error)?;
        let baseline = handle.frame();
        let (changed, ratio, bounds) = match (&frame, &baseline) {
            (Some(frame), Some(base)) if frame.generation > base.generation => {
                let diff = image::diff(base, frame);
                (true, Some(diff.changed_ratio), diff.bounds)
            }
            _ => (false, None, None),
        };
        Ok(Json(ChangeReport {
            changed,
            generation: frame.map_or(0, |frame| frame.generation),
            changed_ratio: ratio,
            bounds,
            elapsed_ms: started.elapsed().as_millis() as u64,
        }))
    }

    #[tool(
        name = "input",
        description = "Send mouse and keyboard input to the remote display: move, click, double click, drag, scroll, key press, hotkey, type text, wait. Commands run in order.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false
        )
    )]
    async fn input(
        &self,
        Parameters(args): Parameters<InputArgs>,
    ) -> Result<CallToolResult, McpError> {
        let handle = self.session(&args.id, Capability::Input)?;
        let options = InputOptions {
            coord_space: args.coord_space,
            wait_settle_ms: Some(args.wait_settle_ms.unwrap_or(250).min(5_000)),
        };
        let generation = handle
            .input(&args.commands, &options)
            .await
            .map_err(mcp_error)?;
        let report = InputReport {
            generation,
            commands: args.commands.len(),
        };
        if args.return_screenshot.unwrap_or(false) {
            let capture = handle
                .screenshot(&ScreenshotOptions::default())
                .await
                .map_err(mcp_error)?;
            let mut result = self.render(capture);
            result
                .content
                .insert(0, ContentBlock::text(json!(report).to_string()));
            return Ok(result);
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(
            json!(report).to_string(),
        )]))
    }

    #[tool(
        name = "clipboard",
        description = "Read or replace the remote clipboard text.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn clipboard(
        &self,
        Parameters(args): Parameters<ClipboardArgs>,
    ) -> Result<Json<ClipboardReport>, McpError> {
        let handle = self.session(&args.id, Capability::Clipboard)?;
        let text = match args.action {
            ClipboardAction::Get => handle
                .clipboard(ClipboardOp::Get)
                .await
                .map_err(mcp_error)?,
            ClipboardAction::Set => {
                let text = args.text.ok_or_else(|| {
                    McpError::invalid_params("`text` is required for action `set`", None)
                })?;
                handle
                    .clipboard(ClipboardOp::Set { text })
                    .await
                    .map_err(mcp_error)?
            }
        };
        Ok(Json(ClipboardReport { text }))
    }

    #[tool(
        name = "displays",
        description = "List the remote displays (RDP and RustDesk can have several).",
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
        Ok(Json(
            self.session(&args.id, Capability::Displays)?
                .displays()
                .await
                .map_err(mcp_error)?,
        ))
    }

    #[tool(
        name = "reconnect",
        description = "Connect a closed or failed session again, keeping its id.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true
        )
    )]
    async fn reconnect(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<Json<SessionSummary>, McpError> {
        let handle = self.session(&args.id, Capability::Manage)?;
        self.check(Some(&handle.endpoint.host), Capability::Connect)?;
        let handle = self
            .app
            .sessions
            .reconnect(&args.id)
            .await
            .map_err(mcp_error)?;
        Ok(Json(summary(&handle)))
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
    ) -> Result<Json<bool>, McpError> {
        self.session(&args.id, Capability::Manage)?;
        self.app.sessions.close(&args.id).await.map_err(mcp_error)?;
        Ok(Json(true))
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
        let ids: Vec<String> = self
            .app
            .sessions_of(&self.agent)
            .into_iter()
            .map(|summary| summary.id)
            .collect();
        for id in &ids {
            self.app.sessions.close(id).await.map_err(mcp_error)?;
        }
        Ok(Json(ids.len()))
    }
}

#[tool_handler(
    name = "ai-remote-computer",
    version = "0.1.0",
    instructions = "Remote desktop control for AI agents. Typical flow: list_devices, connect (returns a session id), screenshot, input (click, type, hotkey), wait_for_screen_change, screenshot again, close_session. Screenshots are PNG or JPEG images. Coordinates for input are pixels of the remote display unless coord_space is image, which refers to the last screenshot returned to this session. Sessions stay connected between calls; close them when done.",
    router = self.tool_router
)]
impl ServerHandler for ArcMcp {}
