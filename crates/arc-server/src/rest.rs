//! REST API and the Streamable HTTP MCP endpoints, both behind bearer tokens.
//!
//! Every `/api` route mirrors one MCP tool for an agent. Approval, policy and
//! audit logging apply exactly as for MCP.
//!
//! ```text
//! GET    /healthz
//! GET    /api/devices
//! POST   /api/sessions                       {"device": "name"} | {"endpoint": {...}}
//! GET    /api/sessions
//! GET    /api/sessions/{id}                  DELETE  |  POST /reconnect
//! GET    /api/sessions/{id}/screenshot[.png|.jpg]   ?max_width=1280&format=jpeg&crop=x,y,w,h&grid=cols,rows&display=0&changed_since=12&find=Save
//! POST   /api/sessions/{id}/input            {"commands": [...], "coord_space": "frame", "wait_settle_ms": 250}
//! GET|PUT /api/sessions/{id}/clipboard       PUT {"text": "..."}
//! GET    /api/sessions/{id}/digest           all OCR lines without an image
//! GET    /api/sessions/{id}/displays
//! GET    /api/sessions/{id}/wait_for_change  ?timeout_s=10&min_change_ratio=0.01
//! POST   /api/sessions/{id}/find_text        {"query": "Save", "exact": true}
//! POST   /api/sessions/{id}/click_text       {"query": "Save", "nth": 0}
//! POST   /api/sessions/{id}/wait_for_text    {"query": "Done", "timeout_s": 20}
//! GET    /api/sessions/{id}/history
//! POST   /api/sessions/{id}/recording        DELETE stops it
//! GET    /api/sessions/{id}/handoff          POST pauses for human | DELETE resumes
//! GET    /api/sessions/{id}/live             self-contained HTML live viewer page
//! POST   /api/sessions/{id}/terminal         {"command": "uptime"}          (device with `ssh`)
//! POST   /api/sessions/{id}/jobs             {"command": "long-job"}       background SSH job
//! GET|DELETE /api/sessions/{id}/jobs/{job_id}  poll or cancel it
//! GET    /api/sessions/{id}/jobs/{job_id}/events  SSE stream until job completes
//! POST   /api/sessions/{id}/dom/query        {"selector": "button"}           (CDP)
//! GET    /api/sessions/{id}/dom/ax           accessibility / DOM snapshot     (CDP)
//! POST   /api/sessions/{id}/dom/navigate     {"url": "https://..."}           (CDP)
//! POST   /api/sessions/{id}/dom/eval         {"expression": "1+1"}            (CDP)
//! POST   /api/sessions/{id}/files            {"direction": "download", "remote": "/etc/hosts", "local": "hosts"}
//! POST   /api/sessions/{id}/file_manage      {"action": "list", "path": "/etc"}
//! ANY    /mcp/{agent}                        MCP Streamable HTTP, token must belong to {agent}
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_core::Endpoint;
use arc_core::coords::Rect;
use arc_core::input::{Command, CoordSpace, InputOptions, PointerButton};
use arc_core::{Capture, GridSpec, ImageFormat, ScreenshotOptions, SessionSummary};
use arc_policy::Capability;
use arc_ssh::Direction;
use arc_store::DeviceSummary;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::{Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json as AxumJson, Router};
use base64::Engine;
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::app::{
    Agent, App, ChangeReport, Expectation, FileAction, FileReport, FileRequest, ScreenDigest,
    TerminalJobReport, TextMatch, TextMatches, frame_with_marks,
};
use crate::auth::Tokens;
use crate::mcp::{
    ArcMcp, ClickTextReport, InputReport, TerminalReport, TransferDirection, TransferReport,
};

const MAX_BODY: usize = 1 << 20;
/// Agent used for unauthenticated requests when no tokens are configured.
const ANONYMOUS_AGENT: &str = "anonymous";
/// Default requests per agent per minute; `0` disables the limit.
pub const DEFAULT_RATE_LIMIT: u32 = 600;
/// One minute of request history per agent.
const RATE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Clone)]
struct HttpState {
    app: Arc<App>,
    /// Requests per agent per minute; `0` disables the limit.
    rate_limit: u32,
    /// First request of the current window and how many were counted.
    windows: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

/// Builds the HTTP router. Every route except `/health` and `/healthz` requires a bearer token
/// unless none are configured (loopback only, agent `anonymous`).
pub fn router(app: Arc<App>, tokens: Arc<Tokens>, rate_limit_per_minute: u32) -> Router {
    let state = HttpState {
        app: app.clone(),
        rate_limit: rate_limit_per_minute,
        windows: Arc::new(Mutex::new(HashMap::new())),
    };
    let auth = tokens.clone();
    let mut router = Router::new()
        .route("/health", get(health))
        .route("/healthz", get(health))
        .route("/api/devices", get(list_devices))
        .route("/api/sessions", get(list_sessions).post(create_session))
        .route(
            "/api/sessions/{id}",
            get(session_status).delete(close_session),
        )
        .route("/api/sessions/{id}/screenshot", get(screenshot))
        // The extension picks the format when `format` is not given.
        .route("/api/sessions/{id}/screenshot.png", get(screenshot))
        .route("/api/sessions/{id}/screenshot.jpg", get(screenshot))
        .route("/api/sessions/{id}/input", post(input))
        .route(
            "/api/sessions/{id}/clipboard",
            get(get_clipboard).put(set_clipboard),
        )
        .route("/api/sessions/{id}/digest", get(screen_digest))
        .route("/api/sessions/{id}/displays", get(displays))
        .route("/api/sessions/{id}/wait_for_change", get(wait_for_change))
        .route("/api/sessions/{id}/reconnect", post(reconnect))
        .route("/api/sessions/{id}/find_text", post(find_text))
        .route("/api/sessions/{id}/click_text", post(click_text))
        .route("/api/sessions/{id}/wait_for_text", post(wait_for_text))
        .route("/api/sessions/{id}/history", get(history))
        .route(
            "/api/sessions/{id}/recording",
            post(recording_start).delete(recording_stop),
        )
        .route(
            "/api/sessions/{id}/handoff",
            get(get_handoff)
                .post(request_handoff)
                .delete(resume_handoff),
        )
        .route("/api/sessions/{id}/live", get(live_view))
        .route("/api/sessions/{id}/terminal", post(terminal))
        .route("/api/sessions/{id}/jobs", post(terminal_start))
        .route(
            "/api/sessions/{id}/jobs/{job_id}",
            get(terminal_status).delete(terminal_cancel),
        )
        .route(
            "/api/sessions/{id}/jobs/{job_id}/events",
            get(terminal_events),
        )
        .route("/api/sessions/{id}/dom/query", post(dom_query))
        .route("/api/sessions/{id}/dom/ax", get(dom_ax))
        .route("/api/sessions/{id}/dom/navigate", post(dom_navigate))
        .route("/api/sessions/{id}/dom/eval", post(dom_eval))
        .route("/api/sessions/{id}/files", post(file_transfer))
        .route("/api/sessions/{id}/file_manage", post(file_manage));
    let default_agent = default_mcp_agent(&auth);
    {
        let (app, agent) = (app.clone(), default_agent);
        let service = StreamableHttpService::new(
            move || Ok(ArcMcp::for_http(app.clone(), Agent::new(agent.clone()))),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        router = router.route_service("/mcp", service);
    }
    for agent in auth.agents() {
        let path = format!("/mcp/{agent}");
        let (app, agent) = (app.clone(), agent.clone());
        let service = StreamableHttpService::new(
            move || Ok(ArcMcp::for_http(app.clone(), Agent::new(agent.clone()))),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        router = router.route_service(&path, service);
    }
    let gate_state = state.clone();
    router
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::from_fn(enforce_body_limit))
        .layer(axum::middleware::from_fn_with_state(gate_state, gate))
        .layer(axum::middleware::from_fn_with_state(auth, require_token))
        .layer(axum::middleware::from_fn(validate_origin))
        .with_state(state)
}

/// The agent bound to the unprefixed `/mcp` endpoint: the first configured
/// agent alphabetically, or `anonymous` when no tokens are configured.
fn default_mcp_agent(tokens: &Tokens) -> String {
    tokens
        .agents()
        .into_iter()
        .next()
        .unwrap_or_else(|| ANONYMOUS_AGENT.to_string())
}

/// Enforces `MAX_BODY` on MCP Streamable HTTP routes (whose Tower service does
/// not inspect Axum's `DefaultBodyLimit` extension) and rejects oversized
/// `Content-Length` headers early across all routes.
async fn enforce_body_limit(request: Request, next: Next) -> Response {
    if let Some(len) = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        && len > MAX_BODY
    {
        return ApiError::payload_too_large("request body exceeds maximum allowed size");
    }
    let path = request.uri().path();
    let is_mcp_post =
        request.method() == Method::POST && (path == "/mcp" || path.starts_with("/mcp/"));
    if is_mcp_post {
        let (parts, body) = request.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
            return ApiError::payload_too_large("request body exceeds maximum allowed size");
        };
        let request = Request::from_parts(parts, axum::body::Body::from(bytes));
        return next.run(request).await;
    }
    next.run(request).await
}

/// Rejects cross-origin browser requests to `/mcp`, `/mcp/{agent}`, and `/api/*`
/// to mitigate DNS rebinding and CSRF. Requests without an `Origin` header
/// (CLI and native MCP clients) are allowed.
async fn validate_origin(request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if path == "/health" || path == "/healthz" {
        return next.run(request).await;
    }
    let Some(origin_header) = request.headers().get(header::ORIGIN) else {
        return next.run(request).await;
    };
    let Ok(origin) = origin_header.to_str() else {
        return ApiError::forbidden("disallowed Origin header");
    };
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    if !is_allowed_origin(origin, host) {
        return ApiError::forbidden("disallowed Origin header");
    }
    next.run(request).await
}

fn is_allowed_origin(origin: &str, host_header: Option<&str>) -> bool {
    let (default_port, authority) = if let Some(rest) = origin.strip_prefix("http://") {
        (80u16, rest)
    } else if let Some(rest) = origin.strip_prefix("https://") {
        (443u16, rest)
    } else {
        return false;
    };
    let Some((origin_host, origin_port)) = parse_authority(authority) else {
        return false;
    };
    if let Some(host_raw) = host_header {
        let Some((req_host, req_port)) = parse_authority(host_raw.trim()) else {
            return false;
        };
        let same_host = origin_host == req_host;
        let same_port = match (origin_port, req_port) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            (Some(a), None) => a == default_port,
            (None, Some(b)) => b == default_port,
        };
        if same_host && same_port {
            return true;
        }
        return is_loopback_host(&origin_host) && is_loopback_host(&req_host);
    }
    is_loopback_host(&origin_host)
}

fn parse_authority(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']')?;
        let ipv6 = &rest[..end];
        if ipv6.is_empty() {
            return None;
        }
        let after = &rest[end + 1..];
        let port = if after.is_empty() {
            None
        } else {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() {
                return None;
            }
            Some(port_str.parse::<u16>().ok()?)
        };
        return Some((format!("[{}]", ipv6.to_ascii_lowercase()), port));
    }
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || p.contains(':') {
                return None;
            }
            (h, Some(p.parse::<u16>().ok()?))
        }
        None => (authority, None),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Per-agent rate limit and audit trail around every `/api` request.
async fn gate(State(state): State<HttpState>, request: Request, next: Next) -> Response {
    let Some(agent) = request.extensions().get::<Agent>().cloned() else {
        return next.run(request).await;
    };
    let path = request.uri().path().to_string();
    // Every REST request counts, and so does every MCP message (a POST).
    let counted = path.starts_with("/api/")
        || ((path == "/mcp" || path.starts_with("/mcp/")) && request.method() == Method::POST);
    if counted && let Some(retry_after) = over_limit(&state, &agent.name) {
        return ApiError::rate_limited(retry_after);
    }
    let action = format!("{} {}", request.method(), path);
    let target = path
        .rsplit('/')
        .next_back()
        .unwrap_or(&path)
        .chars()
        .take(40)
        .collect::<String>();
    let started = Instant::now();
    let response = next.run(request).await;
    if path.starts_with("/api/") {
        let status = response.status();
        let error = (!status.is_success())
            .then(|| status.canonical_reason().unwrap_or("error").to_string());
        state
            .app
            .audit("rest", &agent, &action, &target, error.as_deref(), started)
            .await;
    }
    response
}

/// Counts the request and returns the seconds until the window resets when the
/// agent is over its limit.
fn over_limit(state: &HttpState, agent: &str) -> Option<u64> {
    if state.rate_limit == 0 {
        return None;
    }
    let mut windows = state
        .windows
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let (started, count) = windows
        .entry(agent.to_string())
        .or_insert((Instant::now(), 0));
    if started.elapsed() >= RATE_WINDOW {
        *started = Instant::now();
        *count = 0;
    }
    *count += 1;
    (*count > state.rate_limit).then(|| {
        RATE_WINDOW
            .saturating_sub(started.elapsed())
            .as_secs()
            .max(1)
    })
}

async fn require_token(
    State(tokens): State<Arc<Tokens>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    if path == "/healthz" || path == "/health" {
        return next.run(request).await;
    }
    let header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let agent = tokens
        .authenticate(header)
        .or_else(|| tokens.is_empty().then(|| Agent::new(ANONYMOUS_AGENT)));
    let Some(agent) = agent else {
        return ApiError::unauthorized("missing or invalid bearer token");
    };
    if path == "/mcp" {
        if agent.name != default_mcp_agent(&tokens) {
            return ApiError::forbidden("this token belongs to another agent");
        }
    } else if let Some(route_agent) = path.strip_prefix("/mcp/")
        && route_agent != agent.name
    {
        return ApiError::forbidden("this token belongs to another agent");
    }
    let mut request = request;
    request.extensions_mut().insert(agent);
    next.run(request).await
}

/// Maps [`arc_core::Error`] to HTTP statuses.
struct ApiError(arc_core::Error);

impl From<arc_core::Error> for ApiError {
    fn from(error: arc_core::Error) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        use arc_core::Error as E;
        let status = match self.0 {
            E::AccessDenied { .. } => StatusCode::FORBIDDEN,
            E::SessionNotFound(_) | E::DeviceNotFound(_) => StatusCode::NOT_FOUND,
            E::InvalidArgument(_) => StatusCode::BAD_REQUEST,
            E::NotConnected(_) | E::TooManySessions(_) => StatusCode::CONFLICT,
            E::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            E::AuthFailed(_) => StatusCode::UNPROCESSABLE_ENTITY,
            E::Unsupported(..) => StatusCode::NOT_IMPLEMENTED,
            _ => StatusCode::BAD_GATEWAY,
        };
        ApiError::body(status, &self.0.to_string())
    }
}

impl ApiError {
    fn body(status: StatusCode, message: &str) -> Response {
        (status, AxumJson(json!({ "error": message }))).into_response()
    }

    fn unauthorized(message: &str) -> Response {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            AxumJson(json!({ "error": message })),
        )
            .into_response()
    }

    fn forbidden(message: &str) -> Response {
        Self::body(StatusCode::FORBIDDEN, message)
    }

    fn payload_too_large(message: &str) -> Response {
        Self::body(StatusCode::PAYLOAD_TOO_LARGE, message)
    }

    fn rate_limited(retry_after: u64) -> Response {
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, retry_after.to_string())],
            AxumJson(json!({ "error": "rate limit exceeded, retry later", "retry_after_s": retry_after })),
        )
            .into_response()
    }
}

async fn health() -> AxumJson<Value> {
    AxumJson(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn list_devices(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
) -> AxumJson<Vec<DeviceSummary>> {
    AxumJson(state.app.visible_devices(&agent))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ConnectBody {
    /// Name of a saved device.
    pub device: Option<String>,
    /// Connection settings for a device that is not saved.
    pub endpoint: Option<Endpoint>,
}

async fn create_session(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    AxumJson(body): AxumJson<ConnectBody>,
) -> Result<AxumJson<SessionSummary>, ApiError> {
    state
        .app
        .check(&agent, body.device.as_deref(), Capability::Connect)?;
    let handle = state
        .app
        .connect(&agent, body.device.as_deref(), body.endpoint)
        .await?;
    Ok(AxumJson(handle.summary()))
}

async fn list_sessions(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
) -> AxumJson<Vec<SessionSummary>> {
    AxumJson(state.app.sessions_of(&agent))
}

async fn session_status(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<SessionSummary>, ApiError> {
    let handle = state
        .app
        .check_session(&agent, &id, Capability::Screenshot)?;
    Ok(AxumJson(handle.summary()))
}

async fn close_session(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.app.session(&agent, &id)?;
    state.app.close(&agent, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reconnect(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<SessionSummary>, ApiError> {
    Ok(AxumJson(state.app.reconnect(&agent, &id).await?))
}

#[derive(Debug, Default, Deserialize)]
pub struct ScreenshotQuery {
    pub max_width: Option<u32>,
    pub format: Option<String>,
    pub jpeg_quality: Option<u8>,
    /// `x,y,width,height` in frame pixels.
    pub crop: Option<String>,
    /// `columns,rows`: draw a reference grid over the image.
    pub grid: Option<String>,
    pub if_changed_since: Option<u64>,
    /// Only this display id (see `displays`).
    pub display: Option<u32>,
    /// Crop to the pixels that changed since this frame generation.
    pub changed_since: Option<u64>,
    /// Draw a numbered marker on every occurrence of this text (needs OCR);
    /// the markers come back in the `x-arc-markers` header.
    pub find: Option<String>,
    /// Match `find` as a whole word or phrase instead of a substring.
    pub exact: Option<bool>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct WaitQuery {
    /// Seconds to wait (default 10, at most 300).
    pub timeout_s: Option<f64>,
    /// Fraction of pixels that must change; 0 means any change.
    pub min_change_ratio: Option<f64>,
}

/// The OCR matches of a screenshot as one header value: base64 of a JSON array
/// with `mark`, `text`, `confidence`, `x`, `y` and `rect` for each, so that text
/// in any script can travel in a header.
fn markers_header(matches: &[TextMatch]) -> Result<axum::http::HeaderValue, ApiError> {
    let marks: Vec<Value> = matches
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
    let json = serde_json::to_string(&marks)
        .map_err(|error| arc_core::Error::Backend(format!("cannot encode OCR markers: {error}")))?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(json);
    Ok(axum::http::HeaderValue::from_str(&encoded)
        .unwrap_or_else(|_| axum::http::HeaderValue::from_static("W10")))
}

async fn wait_for_change(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    Query(query): Query<WaitQuery>,
) -> Result<AxumJson<ChangeReport>, ApiError> {
    let timeout = Duration::from_secs_f64(query.timeout_s.unwrap_or(10.0).clamp(0.0, 300.0));
    let report = state
        .app
        .wait_for_change(&agent, &id, timeout, query.min_change_ratio)
        .await?;
    Ok(AxumJson(report))
}

fn parse_pair(text: &str, what: &str) -> Result<[u32; 2], arc_core::Error> {
    arc_core::coords::parse_numbers::<2>(text, what)
}

fn parse_quad(text: &str, what: &str) -> Result<[u32; 4], arc_core::Error> {
    arc_core::coords::parse_numbers::<4>(text, what)
}

fn options_from_query(query: &ScreenshotQuery, uri: &Uri) -> Result<ScreenshotOptions, ApiError> {
    let [x, y, width, height] = match &query.crop {
        Some(text) => parse_quad(text, "crop")?,
        None => [0, 0, u32::MAX, u32::MAX],
    };
    let crop = Rect::new(x, y, width, height)?;
    let grid = match &query.grid {
        Some(text) => {
            let [cols, rows] = parse_pair(text, "grid")?;
            Some(GridSpec { cols, rows })
        }
        None => None,
    };
    let default_format = if uri.path().ends_with(".jpg") {
        "jpeg"
    } else {
        "png"
    };
    let format = match query
        .format
        .as_deref()
        .unwrap_or(default_format)
        .to_ascii_lowercase()
        .as_str()
    {
        "png" | "" => ImageFormat::Png,
        "jpeg" | "jpg" => ImageFormat::Jpeg,
        _ => {
            return Err(
                arc_core::Error::InvalidArgument("format must be png or jpeg".into()).into(),
            );
        }
    };
    Ok(ScreenshotOptions {
        max_width: query.max_width,
        format,
        jpeg_quality: query.jpeg_quality.unwrap_or(80),
        crop: (x != 0 || y != 0 || width != u32::MAX || height != u32::MAX).then_some(crop),
        grid,
        if_changed_since: query.if_changed_since,
        refresh: true,
        display: query.display,
        changed_since: query.changed_since,
    })
}

async fn screenshot(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    uri: Uri,
    Path(id): Path<String>,
    Query(query): Query<ScreenshotQuery>,
) -> Result<Response, ApiError> {
    let handle = state
        .app
        .check_session(&agent, &id, Capability::Screenshot)?;
    let options = options_from_query(&query, &uri)?;
    // Text markers are found on the full frame before anything is cropped.
    let found = match &query.find {
        Some(text) => Some(
            state
                .app
                .find_text(&agent, &id, text, query.exact.unwrap_or(false))
                .await?,
        ),
        None => None,
    };
    let capture = match &found {
        Some(found) => {
            let marked = frame_with_marks(&found.frame, &found.matches.matches)?;
            handle.render_frame(marked, &options).await?
        }
        None => handle.screenshot(&options).await?,
    };
    match capture {
        Capture::Unchanged { .. } => Ok(StatusCode::NOT_MODIFIED.into_response()),
        Capture::Image(image) => {
            let mut response = ([(header::CONTENT_TYPE, image.mime)], image.data).into_response();
            if let Some(found) = found
                && let Ok(value) = markers_header(&found.matches.matches)
            {
                response.headers_mut().insert("x-arc-markers", value);
            }
            if let Some(changed) = &image.changed {
                let headers = response.headers_mut();
                headers.insert(
                    "x-arc-changed-bounds",
                    format!(
                        "{},{},{},{}",
                        changed.bounds.x,
                        changed.bounds.y,
                        changed.bounds.width,
                        changed.bounds.height
                    )
                    .parse()
                    .unwrap_or(axum::http::HeaderValue::from_static("0,0,0,0")),
                );
            }
            Ok(response)
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
pub struct InputBody {
    pub commands: Vec<Command>,
    #[serde(default)]
    pub coord_space: CoordSpace,
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
    /// Postconditions checked after the input ran.
    #[serde(default)]
    pub expect: Option<Expectation>,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

async fn input(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<InputBody>,
) -> Result<AxumJson<InputReport>, ApiError> {
    let key = body.idempotency_key.clone();
    let result = state
        .app
        .idempotent::<InputReport>(&agent, "rest.input", &id, key.as_deref(), async {
            let handle = state.app.check_session(&agent, &id, Capability::Input)?;
            if let Some(expect) = &body.expect {
                state.app.validate_expectation(&agent, &id, expect)?;
            }
            let arguments = serde_json::to_value(&body).unwrap_or_default();
            state
                .app
                .approve(
                    &agent,
                    &state.app.target(&id),
                    Capability::Input,
                    &summarize(&body.commands),
                    "POST /input",
                    &arguments,
                )
                .await?;
            let options = InputOptions {
                coord_space: body.coord_space,
                wait_settle_ms: Some(body.wait_settle_ms.unwrap_or(250).min(5_000)),
            };
            let outcome = handle.input_traced(&body.commands, &options).await?;
            let expectation = match &body.expect {
                Some(expect) => Some(
                    state
                        .app
                        .satisfy_expectation(&agent, &id, expect, outcome.changed_ratio)
                        .await?,
                ),
                None => None,
            };
            Ok(InputReport {
                generation: outcome.generation,
                commands: body.commands.len(),
                changed_ratio: outcome.changed_ratio,
                warning: outcome.warning,
                expectation,
            })
        })
        .await;
    result.map(AxumJson).map_err(ApiError::from)
}

/// One line describing what a batch of commands would do, for approvals.
fn summarize(commands: &[Command]) -> String {
    commands
        .iter()
        .map(|command| match command {
            Command::Click {
                x,
                y,
                button,
                count,
            } => format!(
                "{} click{} x{}",
                button.map_or_else(|| "left".to_string(), |b| format!("{b:?}").to_lowercase()),
                match (x, y) {
                    (Some(x), Some(y)) => format!(" at ({x},{y})"),
                    _ => String::new(),
                },
                count.unwrap_or(1)
            ),
            Command::Type { text } => {
                format!("type {:?}", text.chars().take(80).collect::<String>())
            }
            Command::Hotkey { keys } => {
                let keys: Vec<String> = keys.iter().map(ToString::to_string).collect();
                format!("hotkey {}", keys.join("+"))
            }
            other => format!("{other:?}").chars().take(80).collect(),
        })
        .collect::<Vec<_>>()
        .join("; ")
}

async fn get_clipboard(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Value>, ApiError> {
    let text = clipboard(&state, &agent, &id, arc_core::backend::ClipboardOp::Get).await?;
    Ok(AxumJson(json!({ "text": text })))
}

async fn screen_digest(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<ScreenDigest>, ApiError> {
    Ok(AxumJson(state.app.screen_digest(&agent, &id).await?))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClipboardBody {
    pub text: String,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

async fn set_clipboard(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<ClipboardBody>,
) -> Result<StatusCode, ApiError> {
    let key = body.idempotency_key.clone();
    let text = body.text;
    state
        .app
        .idempotent::<()>(&agent, "rest.clipboard", &id, key.as_deref(), async {
            let handle = state
                .app
                .check_session(&agent, &id, Capability::Clipboard)?;
            state.app.check_not_paused(&agent, &id)?;
            state
                .app
                .approve(
                    &agent,
                    &state.app.target(&id),
                    Capability::Clipboard,
                    &format!(
                        "set the clipboard to {:?}",
                        text.chars().take(80).collect::<String>()
                    ),
                    "PUT /clipboard",
                    &json!({ "action": "set", "text": text }),
                )
                .await?;
            handle
                .clipboard(arc_core::backend::ClipboardOp::Set { text })
                .await?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn clipboard(
    state: &HttpState,
    agent: &Agent,
    id: &str,
    op: arc_core::backend::ClipboardOp,
) -> Result<Option<String>, ApiError> {
    let handle = state.app.check_session(agent, id, Capability::Clipboard)?;
    Ok(handle.clipboard(op).await?)
}

async fn displays(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Vec<arc_core::backend::DisplayInfo>>, ApiError> {
    let handle = state.app.check_session(&agent, &id, Capability::Displays)?;
    Ok(AxumJson(handle.displays().await?))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct QueryBody {
    /// Text to look for, case-insensitive.
    pub query: String,
    /// Match a whole word or phrase instead of a substring.
    #[serde(default)]
    pub exact: Option<bool>,
}

async fn find_text(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<QueryBody>,
) -> Result<AxumJson<TextMatches>, ApiError> {
    let found = state
        .app
        .find_text(&agent, &id, &body.query, body.exact.unwrap_or(false))
        .await?;
    Ok(AxumJson(found.matches))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClickTextBody {
    pub query: String,
    #[serde(default)]
    pub exact: Option<bool>,
    /// Which occurrence when there are several, counting from 0.
    #[serde(default)]
    pub nth: Option<usize>,
    #[serde(default)]
    pub button: Option<PointerButton>,
    /// 1 (default), 2 or 3 clicks.
    #[serde(default)]
    pub count: Option<u8>,
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
    /// Postconditions checked after the click ran.
    #[serde(default)]
    pub expect: Option<Expectation>,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

async fn click_text(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<ClickTextBody>,
) -> Result<AxumJson<ClickTextReport>, ApiError> {
    let key = body.idempotency_key.clone();
    let result = state
        .app
        .idempotent::<ClickTextReport>(&agent, "rest.click_text", &id, key.as_deref(), async {
            let handle = state.app.check_session(&agent, &id, Capability::Input)?;
            if let Some(expect) = &body.expect {
                state.app.validate_expectation(&agent, &id, expect)?;
            }
            let found = state
                .app
                .find_text(&agent, &id, &body.query, body.exact.unwrap_or(false))
                .await?;
            let nth = body.nth.unwrap_or(0);
            let target: TextMatch = found.matches.matches.get(nth).cloned().ok_or_else(|| {
                arc_core::Error::InvalidArgument(format!(
                    "match {nth} of {:?} not found; {} occurrence(s) on screen",
                    body.query,
                    found.matches.matches.len()
                ))
            })?;
            state
                .app
                .approve(
                    &agent,
                    &state.app.target(&id),
                    Capability::Input,
                    &format!("click \"{}\" at ({},{})", target.text, target.x, target.y),
                    "POST /click_text",
                    &json!({ "query": body.query, "nth": nth }),
                )
                .await?;
            let options = InputOptions {
                coord_space: CoordSpace::Frame,
                wait_settle_ms: Some(body.wait_settle_ms.unwrap_or(500).min(5_000)),
            };
            let outcome = handle
                .input_traced(
                    &[Command::Click {
                        x: Some(target.x),
                        y: Some(target.y),
                        button: body.button,
                        count: body.count.map(|count| count.clamp(1, 3)),
                    }],
                    &options,
                )
                .await?;
            let expectation = match &body.expect {
                Some(expect) => Some(
                    state
                        .app
                        .satisfy_expectation(&agent, &id, expect, outcome.changed_ratio)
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
        })
        .await;
    result.map(AxumJson).map_err(ApiError::from)
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WaitForTextBody {
    pub query: String,
    #[serde(default)]
    pub exact: Option<bool>,
    /// Seconds to wait (default 20, at most 300).
    #[serde(default)]
    pub timeout_s: Option<f64>,
}

async fn wait_for_text(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<WaitForTextBody>,
) -> Result<AxumJson<Value>, ApiError> {
    let timeout = Duration::from_secs_f64(body.timeout_s.unwrap_or(20.0).clamp(0.0, 300.0));
    let found = state
        .app
        .wait_for_text(
            &agent,
            &id,
            &body.query,
            body.exact.unwrap_or(false),
            timeout,
        )
        .await?;
    Ok(AxumJson(match found {
        Some(found) => json!({
            "found": true,
            "generation": found.matches.generation,
            "matches": found.matches.matches,
        }),
        None => json!({ "found": false, "matches": [] }),
    }))
}

async fn history(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Vec<arc_core::StepRecord>>, ApiError> {
    Ok(AxumJson(state.app.history(&agent, &id)?))
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct RecordingBody {
    /// Subdirectory of the recordings directory for the files (default: a new one there).
    #[serde(default)]
    pub dir: Option<String>,
}

async fn recording_start(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    body: Option<AxumJson<RecordingBody>>,
) -> Result<AxumJson<Value>, ApiError> {
    let dir = body
        .and_then(|body| body.0.dir)
        .map(std::path::PathBuf::from);
    let (dir, was_running) = state.app.start_recording(&agent, &id, dir)?;
    Ok(AxumJson(
        json!({ "dir": dir.display().to_string(), "started": !was_running }),
    ))
}

async fn recording_stop(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Value>, ApiError> {
    let dir = state.app.stop_recording(&agent, &id)?;
    Ok(AxumJson(
        json!({ "dir": dir.map(|dir| dir.display().to_string()) }),
    ))
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct HandoffBody {
    /// Why control is being handed to a human operator.
    #[serde(default)]
    pub reason: Option<String>,
}

async fn get_handoff(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Value>, ApiError> {
    let handoff = state.app.handoff_status(&agent, &id)?;
    Ok(AxumJson(json!(handoff)))
}

async fn request_handoff(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    body: Option<AxumJson<HandoffBody>>,
) -> Result<AxumJson<Value>, ApiError> {
    let reason = body.and_then(|AxumJson(b)| b.reason);
    let handoff = state.app.request_handoff(&agent, &id, reason)?;
    Ok(AxumJson(json!(handoff)))
}

async fn resume_handoff(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Value>, ApiError> {
    let handoff = state.app.resume_handoff(&agent, &id)?;
    Ok(AxumJson(json!(handoff)))
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

async fn live_view(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let _ = state
        .app
        .check_session(&agent, &id, Capability::Screenshot)?;
    let safe_id = escape_html(&id);
    let js_id = serde_json::to_string(&id)
        .unwrap_or_else(|_| "\"\"".to_string())
        .replace("</", "<\\/");
    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>arc live view — {safe_id}</title>
<style>
  body {{ margin: 0; font-family: system-ui, sans-serif; background: #111; color: #eee; }}
  header {{ display: flex; gap: 12px; align-items: center; padding: 10px 14px; background: #1d1f24; border-bottom: 1px solid #333; }}
  button {{ padding: 6px 12px; border-radius: 6px; border: 1px solid #555; background: #2c313a; color: #eee; cursor: pointer; }}
  button:hover {{ background: #3b4252; }}
  #token {{ padding: 5px 8px; border-radius: 6px; border: 1px solid #555; background: #111; color: #eee; width: 180px; font-size: 12px; }}
  #status {{ margin-left: auto; font-size: 13px; color: #bbb; }}
  #stage {{ padding: 12px; display: flex; justify-content: center; }}
  img {{ max-width: 100%; height: auto; border: 1px solid #333; background: #000; }}
</style>
</head>
<body>
<header>
  <strong>{safe_id}</strong>
  <input id="token" type="password" placeholder="Bearer token (optional)" aria-label="Bearer token">
  <button id="pause">Pause (handoff)</button>
  <button id="resume">Resume</button>
  <span id="status">Loading…</span>
</header>
<div id="stage"><img id="screen" alt="Live screen for {safe_id}"></div>
<script>
const sessionId = encodeURIComponent({js_id});
const statusEl = document.getElementById('status');
const imgEl = document.getElementById('screen');
const tokenEl = document.getElementById('token');
let token = localStorage.getItem('arc_token') || '';
tokenEl.value = token;
tokenEl.onchange = () => {{
  token = tokenEl.value.trim();
  if (token) localStorage.setItem('arc_token', token);
  else localStorage.removeItem('arc_token');
  refresh();
}};
function headers() {{
  return token ? {{ Authorization: 'Bearer ' + token }} : {{}};
}}
async function refresh() {{
  try {{
    const [hRes, sRes] = await Promise.all([
      fetch(`/api/sessions/${{sessionId}}/handoff`, {{ headers: headers() }}),
      fetch(`/api/sessions/${{sessionId}}/screenshot`, {{ headers: headers() }}),
    ]);
    if (hRes.ok) {{
      const h = await hRes.json();
      statusEl.textContent = h.paused ? `Paused (${{h.reason || 'human handoff'}})` : 'Agent active';
    }}
    if (sRes.ok) {{
      const blob = await sRes.blob();
      const prev = imgEl.dataset.url;
      const next = URL.createObjectURL(blob);
      imgEl.src = next;
      imgEl.dataset.url = next;
      if (prev) URL.revokeObjectURL(prev);
    }}
  }} catch (e) {{
    statusEl.textContent = String(e);
  }}
}}
document.getElementById('pause').onclick = async () => {{
  const reason = prompt('Reason for human handoff (optional):') || '';
  await fetch(`/api/sessions/${{sessionId}}/handoff`, {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', ...headers() }},
    body: JSON.stringify({{ reason }}),
  }});
  refresh();
}};
document.getElementById('resume').onclick = async () => {{
  await fetch(`/api/sessions/${{sessionId}}/handoff`, {{ method: 'DELETE', headers: headers() }});
  refresh();
}};
refresh();
setInterval(refresh, 1500);
</script>
</body>
</html>"#
    );
    Ok(([(header::CONTENT_TYPE, "text/html; charset=utf-8")], html).into_response())
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TerminalBody {
    /// The command line to run on the device, through its login shell.
    pub command: String,
    /// Seconds before the command is killed (default 30, at most 120).
    #[serde(default)]
    pub timeout_s: Option<f64>,
    /// Bytes kept from each of stdout and stderr (default 16384).
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

async fn terminal(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<TerminalBody>,
) -> Result<AxumJson<TerminalReport>, ApiError> {
    let key = body.idempotency_key.clone();
    let result = state
        .app
        .idempotent::<TerminalReport>(&agent, "rest.terminal", &id, key.as_deref(), async {
            state.app.check_terminal(&agent, &id, &body.command)?;
            state
                .app
                .approve(
                    &agent,
                    &state.app.target(&id),
                    Capability::Terminal,
                    &format!("run `{}`", body.command),
                    "POST /terminal",
                    &json!({ "command": body.command }),
                )
                .await?;
            let output = state
                .app
                .terminal(
                    &agent,
                    &id,
                    &body.command,
                    Duration::from_secs_f64(body.timeout_s.unwrap_or(30.0).clamp(1.0, 120.0)),
                    body.max_output_bytes.unwrap_or(16 * 1024).min(1 << 20),
                )
                .await?;
            Ok(TerminalReport {
                command: output.command,
                exit_code: output.exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
                truncated: output.truncated,
                timed_out: output.timed_out,
                duration_ms: output.duration_ms,
            })
        })
        .await;
    result.map(AxumJson).map_err(ApiError::from)
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TransferBody {
    /// `upload` copies from the gateway to the device, `download` the other way.
    pub direction: TransferDirection,
    /// File inside the gateway's transfer directory.
    pub local: String,
    /// Path on the device.
    pub remote: String,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TerminalStartBody {
    /// The command line to run on the device, through its login shell.
    pub command: String,
    /// Seconds before the job is killed (default 3600, at most 86400).
    #[serde(default)]
    pub timeout_s: Option<f64>,
    /// Bytes kept from each of stdout and stderr (default 16384).
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// Optional key: repeating the call with the same key replays the first result.
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

async fn terminal_start(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<TerminalStartBody>,
) -> Result<AxumJson<TerminalJobReport>, ApiError> {
    let key = body.idempotency_key.clone();
    let result = state
        .app
        .idempotent::<TerminalJobReport>(
            &agent,
            "rest.terminal_start",
            &id,
            key.as_deref(),
            async {
                state.app.check_terminal(&agent, &id, &body.command)?;
                let timeout = body.timeout_s.unwrap_or(3600.0).clamp(1.0, 86_400.0);
                let max_bytes = body.max_output_bytes.unwrap_or(16 * 1024).min(1 << 20);
                state
                    .app
                    .approve(
                        &agent,
                        &state.app.target(&id),
                        Capability::Terminal,
                        &format!("run `{}` in the background", body.command),
                        "POST /jobs",
                        &json!({
                            "command": body.command,
                            "timeout_s": timeout,
                            "max_output_bytes": max_bytes,
                        }),
                    )
                    .await?;
                state
                    .app
                    .terminal_start(
                        &agent,
                        &id,
                        &body.command,
                        Duration::from_secs_f64(timeout),
                        max_bytes,
                    )
                    .await
            },
        )
        .await;
    result.map(AxumJson).map_err(ApiError::from)
}

async fn terminal_status(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path((id, job_id)): Path<(String, String)>,
) -> Result<AxumJson<TerminalJobReport>, ApiError> {
    Ok(AxumJson(state.app.terminal_status(&agent, &id, &job_id)?))
}

async fn terminal_cancel(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path((id, job_id)): Path<(String, String)>,
) -> Result<AxumJson<TerminalJobReport>, ApiError> {
    Ok(AxumJson(state.app.terminal_cancel(&agent, &id, &job_id)?))
}

async fn terminal_events(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path((id, job_id)): Path<(String, String)>,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, std::convert::Infallible>>>, ApiError>
{
    // Validate access up front so invalid ids/sessions return HTTP 404/403 immediately.
    let initial = state.app.terminal_status(&agent, &id, &job_id)?;
    let stream = futures_util::stream::unfold(
        (state.app.clone(), agent, id, job_id, Some(initial), false),
        |(app, agent, id, job_id, first, done)| async move {
            if done {
                return None;
            }
            let report = match first {
                Some(r) => r,
                None => {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    match app.terminal_status(&agent, &id, &job_id) {
                        Ok(r) => r,
                        Err(e) => {
                            let evt = Event::default().event("error").data(
                                json!({ "error": arc_core::redact_secrets(&e.to_string()) })
                                    .to_string(),
                            );
                            return Some((Ok(evt), (app, agent, id, job_id, None, true)));
                        }
                    }
                }
            };
            let finished = !report.running;
            let event_name = if finished { "done" } else { "progress" };
            let data = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
            let evt = Event::default().event(event_name).data(data);
            Some((Ok(evt), (app, agent, id, job_id, None, finished)))
        },
    );
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomQueryBody {
    pub selector: String,
}

async fn dom_query(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<DomQueryBody>,
) -> Result<AxumJson<Value>, ApiError> {
    Ok(AxumJson(
        state.app.dom_query(&agent, &id, &body.selector).await?,
    ))
}

async fn dom_ax(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Vec<arc_core::backend::DomNode>>, ApiError> {
    Ok(AxumJson(state.app.ax_snapshot(&agent, &id).await?))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomNavigateBody {
    pub url: String,
}

async fn dom_navigate(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<DomNavigateBody>,
) -> Result<AxumJson<Value>, ApiError> {
    Ok(AxumJson(
        state.app.dom_navigate(&agent, &id, &body.url).await?,
    ))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct DomEvalBody {
    pub expression: String,
    #[serde(default)]
    pub await_promise: bool,
}

async fn dom_eval(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<DomEvalBody>,
) -> Result<AxumJson<Value>, ApiError> {
    Ok(AxumJson(
        state
            .app
            .dom_eval(&agent, &id, &body.expression, body.await_promise)
            .await?,
    ))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FileManageBody {
    pub action: FileAction,
    pub path: String,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

async fn file_manage(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<FileManageBody>,
) -> Result<AxumJson<FileReport>, ApiError> {
    let key = body.idempotency_key.clone();
    let result = state
        .app
        .idempotent::<FileReport>(&agent, "rest.file_manage", &id, key.as_deref(), async {
            let path = body.path.trim();
            if path.is_empty() {
                return Err(arc_core::Error::InvalidArgument(
                    "`path` must not be empty".into(),
                ));
            }
            state.app.check_file(&agent, &id, path)?;
            if let Some(to) = body.to.as_deref().map(str::trim) {
                if body.action == FileAction::Rename && to.is_empty() {
                    return Err(arc_core::Error::InvalidArgument(
                        "`to` must not be empty for rename".into(),
                    ));
                }
                if !to.is_empty() {
                    state.app.check_file(&agent, &id, to)?;
                }
            }
            if body.action.is_mutating() {
                let mut summary = format!("{} {path}", body.action.label());
                if let Some(to) = body.to.as_deref().filter(|to| !to.is_empty()) {
                    summary.push_str(&format!(" to {to}"));
                }
                if let Some(text) = body.text.as_deref() {
                    summary.push_str(&format!(
                        " with {:?}",
                        text.chars().take(80).collect::<String>()
                    ));
                }
                state
                    .app
                    .approve(
                        &agent,
                        &state.app.target(&id),
                        Capability::FileTransfer,
                        &summary,
                        "POST /file_manage",
                        &json!({
                            "action": body.action,
                            "path": path,
                            "to": body.to,
                            "text": body.text,
                        }),
                    )
                    .await?;
            }
            state
                .app
                .file_manage(
                    &agent,
                    &id,
                    FileRequest {
                        action: body.action,
                        path: path.to_owned(),
                        to: body.to.clone(),
                        text: body.text.clone(),
                        max_bytes: body.max_bytes,
                    },
                )
                .await
        })
        .await;
    result.map(AxumJson).map_err(ApiError::from)
}

async fn file_transfer(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<TransferBody>,
) -> Result<AxumJson<TransferReport>, ApiError> {
    let key = body.idempotency_key.clone();
    let result = state
        .app
        .idempotent::<TransferReport>(
            &agent,
            "rest.file_transfer",
            &id,
            key.as_deref(),
            async {
                state.app.check_file(&agent, &id, &body.remote)?;
                let direction = match body.direction {
                    TransferDirection::Upload => Direction::Upload,
                    TransferDirection::Download => Direction::Download,
                };
                state
                    .app
                    .approve(
                        &agent,
                        &state.app.target(&id),
                        Capability::FileTransfer,
                        &format!(
                            "{:?} {} {:?}",
                            body.direction, body.local, body.remote
                        ),
                        "POST /files",
                        &json!({ "direction": body.direction, "local": body.local, "remote": body.remote }),
                    )
                    .await?;
                let transfer = state
                    .app
                    .file_transfer(&agent, &id, direction, &body.local, &body.remote)
                    .await?;
                Ok(TransferReport {
                    direction: body.direction,
                    local: transfer.local.display().to_string(),
                    remote: transfer.remote,
                    bytes: transfer.bytes,
                })
            },
        )
        .await;
    result.map(AxumJson).map_err(ApiError::from)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;
    use arc_core::backend::{
        BackendCapabilities, BackendFactory, BackendRegistry, ClipboardOp, DisplayInfo,
        SessionBackend,
    };
    use arc_core::input::InputEvent;
    use arc_core::{Frame, Protocol};
    use async_trait::async_trait;
    use axum::body::Body;
    use tower_service::Service;

    struct Factory;

    #[async_trait]
    impl BackendFactory for Factory {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        async fn create(&self, endpoint: &Endpoint) -> arc_core::Result<Arc<dyn SessionBackend>> {
            Ok(Arc::new(Fake(endpoint.address())))
        }
    }

    struct Fake(String);

    #[async_trait]
    impl SessionBackend for Fake {
        fn protocol(&self) -> Protocol {
            Protocol::Vnc
        }
        fn capabilities(&self) -> BackendCapabilities {
            BackendCapabilities {
                clipboard: true,
                ..BackendCapabilities::default()
            }
        }
        fn describe(&self) -> String {
            self.0.clone()
        }
        async fn connect(&self) -> arc_core::Result<()> {
            Ok(())
        }
        async fn wait_until_closed(&self) {
            std::future::pending::<()>().await;
        }
        fn last_error(&self) -> Option<arc_core::Error> {
            None
        }
        fn frame(&self) -> Option<Frame> {
            Frame::new(4, 2, 3, Arc::from(vec![7u8; 32])).ok()
        }
        async fn refresh(&self, _: Duration) -> arc_core::Result<Frame> {
            self.frame()
                .ok_or_else(|| arc_core::Error::NotConnected("down".into()))
        }
        async fn displays(&self) -> arc_core::Result<Vec<DisplayInfo>> {
            Ok(vec![])
        }
        async fn input(&self, _: &[InputEvent]) -> arc_core::Result<()> {
            Ok(())
        }
        async fn clipboard(&self, op: ClipboardOp) -> arc_core::Result<Option<String>> {
            Ok(match op {
                ClipboardOp::Get => Some("remote text".into()),
                ClipboardOp::Set { text } => Some(text),
            })
        }
        async fn disconnect(&self) {}
    }

    async fn app() -> Arc<App> {
        app_with(arc_policy::Policy::default()).await
    }

    async fn app_with(policy: arc_policy::Policy) -> Arc<App> {
        let mut registry = BackendRegistry::new();
        registry.register(Arc::new(Factory), &[]);
        let dir = tempfile::tempdir().unwrap();
        let devices = arc_store::DeviceStore::open(
            dir.path().join("devices.enc"),
            &arc_store::MasterKey::random().unwrap(),
        )
        .unwrap();
        Arc::new(
            App::new(
                Arc::new(arc_core::SessionManager::new(Arc::new(registry))),
                Arc::new(devices),
                Arc::new(policy),
            )
            .with_recordings_dir(dir.path().join("recordings")),
        )
    }

    fn tokens() -> Arc<Tokens> {
        Arc::new(Tokens::from_pairs(&["tester=0123456789abcdef".to_string()]).unwrap())
    }

    async fn call(
        router: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<String>,
    ) -> (StatusCode, Vec<u8>) {
        let mut request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let body = match body {
            Some(json) => Body::from(json),
            None => Body::empty(),
        };
        let response = router
            .clone()
            .call(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, bytes.to_vec())
    }

    #[tokio::test]
    async fn rest_requires_a_token_and_serves_the_session_flow() {
        let router = router(app().await, tokens(), DEFAULT_RATE_LIMIT);
        assert_eq!(
            call(&router, "GET", "/healthz", None, None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&router, "GET", "/api/sessions", None, None).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            call(&router, "GET", "/api/sessions", Some("wrong"), None)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );

        let token = "0123456789abcdef";
        let created = call(
            &router,
            "POST",
            "/api/sessions",
            Some(token),
            Some(r#"{"endpoint":{"protocol":"vnc","host":"10.0.0.9"}}"#.into()),
        )
        .await;
        assert_eq!(created.0, StatusCode::OK);
        let summary: SessionSummary = serde_json::from_slice(&created.1).unwrap();
        assert_eq!(summary.endpoint, "10.0.0.9:5900");
        let (status, png) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/screenshot", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let (status, png) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/screenshot.png", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&png[..4], b"\x89PNG");
        let (status, jpg) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/screenshot.jpg?max_width=2", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&jpg[..2], b"\xff\xd8");
        let (status, _) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/screenshot.png?format=gif", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, grid) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/screenshot.png?grid=2,1", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "grid=cols,rows");
        assert_eq!(&grid[..4], b"\x89PNG");
        let (status, _) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/screenshot?if_changed_since=3", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        let (status, text) = call(
            &router,
            "GET",
            &format!("/api/sessions/{}/clipboard", summary.id),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&text).contains("remote text"));
        let (status, _) = call(
            &router,
            "PUT",
            &format!("/api/sessions/{}/clipboard", summary.id),
            Some(token),
            Some(r#"{"text":"x"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _) = call(
            &router,
            "POST",
            &format!("/api/sessions/{}/input", summary.id),
            Some(token),
            Some(r#"{"commands":[{"type":"click","x":1,"y":1}]}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            call(
                &router,
                "DELETE",
                &format!("/api/sessions/{}", summary.id),
                Some(token),
                None
            )
            .await
            .0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            call(
                &router,
                "GET",
                &format!("/api/sessions/{}", summary.id),
                Some(token),
                None
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn mcp_endpoint_checks_the_agent_on_the_path() {
        let mut router = router(app().await, tokens(), DEFAULT_RATE_LIMIT);
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp/someone-else")
            .header(header::AUTHORIZATION, "Bearer 0123456789abcdef")
            .body(Body::empty())
            .unwrap();
        let response = router.call(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn rest_serves_history_recording_rich_input_and_rate_limits() {
        let router = router(app().await, tokens(), 60);
        let token = "0123456789abcdef";
        let created = call(
            &router,
            "POST",
            "/api/sessions",
            Some(token),
            Some(r#"{"endpoint":{"protocol":"vnc","host":"10.0.0.9"}}"#.into()),
        )
        .await;
        assert_eq!(created.0, StatusCode::OK);
        let id = serde_json::from_slice::<SessionSummary>(&created.1)
            .unwrap()
            .id;

        // Input reports the generation and how much of the screen changed.
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/input"),
            Some(token),
            Some(r#"{"commands":[{"type":"click","x":1,"y":1},{"type":"move","x":3,"y":0}],"wait_settle_ms":20}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["commands"], 2);
        assert!(report["generation"].is_u64());
        assert!(report["warning"].is_null());

        let (status, body) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/history"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let history: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(history[0]["action"], "connect");
        assert_eq!(history.last().unwrap()["action"], "input");

        // Repeating a destructive call with the same idempotency key replays
        // its result and does not run the input again.
        let keyed = r#"{"commands":[{"type":"click","x":2,"y":2}],"wait_settle_ms":20,"idempotency_key":"click-1"}"#;
        let (status, first) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/input"),
            Some(token),
            Some(keyed.into()),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&first)
        );
        let (status, second) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/input"),
            Some(token),
            Some(keyed.into()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(first, second);
        let (_, body) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/history"),
            Some(token),
            None,
        )
        .await;
        let history: Vec<serde_json::Value> = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            history
                .iter()
                .filter(|step| step["action"] == "input")
                .count(),
            2,
            "{history:?}"
        );

        // A recording goes into a subdirectory of the recordings directory, nowhere else.
        let (status, _) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/recording"),
            Some(token),
            Some(r#"{"dir":"../../etc"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/recording"),
            Some(token),
            Some(r#"{"dir":"qa"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["started"],
            true
        );
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/recording"),
            Some(token),
            Some(r#"{"dir":"qa"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()["started"],
            false
        );
        let (status, body) = call(
            &router,
            "DELETE",
            &format!("/api/sessions/{id}/recording"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let dir = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["dir"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(dir.ends_with("qa"), "{dir}");

        // OCR and SSH features name what is missing instead of failing obscurely.
        let (status, body) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/digest"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(String::from_utf8_lossy(&body).contains("no OCR engine"));
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/find_text"),
            Some(token),
            Some(r#"{"query":"Save"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(String::from_utf8_lossy(&body).contains("no OCR engine"));
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/terminal"),
            Some(token),
            Some(r#"{"command":"uptime"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(String::from_utf8_lossy(&body).contains("no `ssh` option"));
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/files"),
            Some(token),
            Some(r#"{"direction":"download","remote":"/etc/hosts","local":"hosts"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(String::from_utf8_lossy(&body).contains("no `ssh` option"));
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/file_manage"),
            Some(token),
            Some(r#"{"action":"list","path":"/etc"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(String::from_utf8_lossy(&body).contains("no `ssh` option"));
        let (status, body) = call(
            &router,
            "POST",
            &format!("/api/sessions/{id}/jobs"),
            Some(token),
            Some(r#"{"command":"sleep 5"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
        assert!(String::from_utf8_lossy(&body).contains("no `ssh` option"));
        let (status, body) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/jobs/j-missing"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(String::from_utf8_lossy(&body).contains("terminal job"));

        // Waiting reports against the frame from before the wait.
        let (status, body) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/wait_for_change?timeout_s=0.2"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let report: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(report["changed"], false);
        assert!(report["generation"].is_u64());
        // Without OCR there is nothing to mark.
        let (status, _) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/screenshot.png?find=Save"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_IMPLEMENTED);

        // A bad crop is a client error.
        let (status, _) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/screenshot.png?crop=0,0,400"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rest_rate_limits_each_agent_per_minute() {
        let router = router(app().await, tokens(), 3);
        let token = "0123456789abcdef";
        for _ in 0..3 {
            assert_eq!(
                call(&router, "GET", "/api/devices", Some(token), None)
                    .await
                    .0,
                StatusCode::OK
            );
        }
        let (status, _) = call(&router, "GET", "/api/devices", Some(token), None).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        // Health checks are not counted; MCP messages are.
        let (status, _) = call(
            &router,
            "POST",
            "/mcp/tester",
            Some(token),
            Some("{}".into()),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            call(&router, "GET", "/healthz", None, None).await.0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn rest_asks_approval_before_replacing_the_clipboard() {
        let policy = arc_policy::Policy::from_toml("require_approval = [\"clipboard\"]\n").unwrap();
        let router = router(app_with(policy).await, tokens(), DEFAULT_RATE_LIMIT);
        let token = "0123456789abcdef";
        let created = call(
            &router,
            "POST",
            "/api/sessions",
            Some(token),
            Some(r#"{"endpoint":{"protocol":"vnc","host":"10.0.0.9"}}"#.into()),
        )
        .await;
        let id = serde_json::from_slice::<SessionSummary>(&created.1)
            .unwrap()
            .id;
        // No approval endpoint is configured, so a required approval is a refusal.
        let (status, body) = call(
            &router,
            "PUT",
            &format!("/api/sessions/{id}/clipboard"),
            Some(token),
            Some(r#"{"text":"hello"}"#.into()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&body).contains("approval"));
        // Reading the clipboard is not gated by approvals.
        let (status, _) = call(
            &router,
            "GET",
            &format!("/api/sessions/{id}/clipboard"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn mcp_root_rejects_non_default_agent_token() {
        let multi_tokens = Arc::new(
            Tokens::from_pairs(&[
                "admin=aaaaaaaaaaaaaaaa".to_string(),
                "viewer=bbbbbbbbbbbbbbbb".to_string(),
            ])
            .unwrap(),
        );
        let mut router = router(app().await, multi_tokens, DEFAULT_RATE_LIMIT);

        // `admin` is alphabetically first (the default `/mcp` agent); `viewer`
        // must be rejected on `/mcp` so it cannot assume `admin`'s identity.
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, "Bearer bbbbbbbbbbbbbbbb")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // Query parameters on `/mcp` must not bypass the check either.
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp?foo=bar")
            .header(header::AUTHORIZATION, "Bearer bbbbbbbbbbbbbbbb")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // `admin` calling `/mcp/viewer` is also rejected.
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp/viewer")
            .header(header::AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaa")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // `admin` on `/mcp` and `viewer` on `/mcp/viewer` pass authentication
        // (they reach the MCP service, not 401/403).
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(header::AUTHORIZATION, "Bearer aaaaaaaaaaaaaaaa")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_ne!(resp.status(), StatusCode::FORBIDDEN);

        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp/viewer")
            .header(header::AUTHORIZATION, "Bearer bbbbbbbbbbbbbbbb")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_ne!(resp.status(), StatusCode::UNAUTHORIZED);
        assert_ne!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn origin_validation_blocks_foreign_and_allows_loopback_or_same_host() {
        let mut router = router(app().await, tokens(), DEFAULT_RATE_LIMIT);
        let token = "Bearer 0123456789abcdef";

        // Foreign origins are rejected on /api/*, /mcp, and /mcp/{agent}.
        for (method, uri, origin) in [
            ("GET", "/api/devices", "https://evil.example"),
            ("POST", "/mcp", "https://evil.example"),
            ("POST", "/mcp/tester", "https://evil.example"),
            ("GET", "/api/devices", "http://localhost.evil.com"),
            ("GET", "/api/devices", "http://localhost@evil.com"),
            ("GET", "/api/devices", "null"),
        ] {
            let req = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .header(header::AUTHORIZATION, token)
                .header(header::ORIGIN, origin)
                .body(Body::empty())
                .unwrap();
            let resp = router.call(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {method} {uri} with Origin={origin}"
            );
        }

        // Loopback origins are allowed when targeting loopback or without Host.
        for origin in [
            "http://localhost:3000",
            "https://localhost:8443",
            "http://127.0.0.1:8787",
            "http://[::1]:8787",
        ] {
            let req = axum::http::Request::builder()
                .method("GET")
                .uri("/api/devices")
                .header(header::AUTHORIZATION, token)
                .header(header::HOST, "127.0.0.1:8787")
                .header(header::ORIGIN, origin)
                .body(Body::empty())
                .unwrap();
            let resp = router.call(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "origin={origin}");
        }

        // Same-origin matching Host is allowed; loopback Origin targeting a
        // non-loopback Host is rejected.
        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices")
            .header(header::AUTHORIZATION, token)
            .header(header::HOST, "arc.internal:8787")
            .header(header::ORIGIN, "https://arc.internal:8787")
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let req = axum::http::Request::builder()
            .method("GET")
            .uri("/api/devices")
            .header(header::AUTHORIZATION, token)
            .header(header::HOST, "arc.internal:8787")
            .header(header::ORIGIN, "http://localhost:3000")
            .body(Body::empty())
            .unwrap();
        let resp = router.call(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn body_limit_enforced_on_mcp_and_api_routes() {
        let mut router = router(app().await, tokens(), DEFAULT_RATE_LIMIT);
        let token = "Bearer 0123456789abcdef";
        let oversized = vec![b'a'; MAX_BODY + 1];

        for uri in ["/mcp", "/mcp/tester", "/api/sessions"] {
            let req = axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::AUTHORIZATION, token)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(oversized.clone()))
                .unwrap();
            let resp = router.call(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "expected 413 for oversized body on {uri}"
            );
        }
    }
}
