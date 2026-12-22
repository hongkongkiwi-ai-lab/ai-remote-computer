//! REST API and the Streamable HTTP MCP endpoints, both behind bearer tokens.
//!
//! ```text
//! GET    /healthz
//! GET    /api/devices
//! POST   /api/sessions                      {"device": "name"} | {"endpoint": {...}}
//! GET    /api/sessions
//! GET    /api/sessions/{id}                 DELETE  |  POST /reconnect
//! GET    /api/sessions/{id}/screenshot      ?max_width=1280&format=jpeg&crop=x,y,w,h&grid=cols,rows
//! POST   /api/sessions/{id}/input           {"commands": [...], "coord_space": "frame"}
//! GET|PUT /api/sessions/{id}/clipboard      PUT {"text": "..."}
//! GET    /api/sessions/{id}/displays
//! ANY    /mcp/{agent}                       MCP Streamable HTTP, token must belong to {agent}
//! ```

use std::sync::Arc;
use std::time::Duration;

use arc_core::backend::{ClipboardOp, Endpoint};
use arc_core::coords::Rect;
use arc_core::input::{Command, CoordSpace, InputOptions};
use arc_core::{Capture, GridSpec, ImageFormat, ScreenshotOptions, SessionHandle, SessionSummary};
use arc_policy::Capability;
use arc_store::DeviceSummary;
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::{StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json as AxumJson, Router};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::app::{Agent, App};
use crate::auth::Tokens;
use crate::mcp::ArcMcp;

const MAX_BODY: usize = 1 << 20;
/// Agent used for unauthenticated requests when no tokens are configured.
const ANONYMOUS_AGENT: &str = "anonymous";

#[derive(Clone)]
struct HttpState {
    app: Arc<App>,
}

/// Builds the HTTP router. Every route except `/healthz` requires a bearer token.
pub fn router(app: Arc<App>, tokens: Arc<Tokens>) -> Router {
    let state = HttpState { app: app.clone() };
    let auth = tokens.clone();
    let mut router = Router::new()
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
        .route("/api/sessions/{id}/displays", get(displays))
        .route("/api/sessions/{id}/reconnect", post(reconnect))
        .layer(DefaultBodyLimit::max(MAX_BODY));
    for agent in auth.agents() {
        let path = format!("/mcp/{agent}");
        let (app, agent) = (app.clone(), agent.clone());
        let service = StreamableHttpService::new(
            move || Ok(ArcMcp::new(app.clone(), Agent::new(agent.clone()))),
            LocalSessionManager::default().into(),
            StreamableHttpServerConfig::default(),
        );
        router = router.route_service(&path, service);
    }
    router
        .layer(axum::middleware::from_fn_with_state(auth, require_token))
        .with_state(state)
}

async fn require_token(
    State(tokens): State<Arc<Tokens>>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_string();
    if path == "/healthz" {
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
    if let Some(route_agent) = path.strip_prefix("/mcp/")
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
}

async fn health() -> AxumJson<serde_json::Value> {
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
    let handle = state.app.session(&agent, &id)?;
    state
        .app
        .check(&agent, Some(&handle.endpoint.host), Capability::Screenshot)?;
    Ok(AxumJson(handle.summary()))
}

async fn close_session(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.app.session(&agent, &id)?;
    state.app.check(&agent, None, Capability::Manage)?;
    state.app.sessions.close(&id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn reconnect(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<SessionSummary>, ApiError> {
    let handle = state.app.session(&agent, &id)?;
    state
        .app
        .check(&agent, Some(&handle.endpoint.host), Capability::Connect)?;
    let handle = state.app.sessions.reconnect(&id).await?;
    Ok(AxumJson(handle.summary()))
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
}

async fn screenshot(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    uri: Uri,
    Path(id): Path<String>,
    Query(query): Query<ScreenshotQuery>,
) -> Result<Response, ApiError> {
    let handle = state.app.session(&agent, &id)?;
    state
        .app
        .check(&agent, Some(&handle.endpoint.host), Capability::Screenshot)?;
    let crop = match &query.crop {
        Some(text) => {
            let [x, y, width, height] = arc_core::coords::parse_numbers::<4>(text, "crop")?;
            Some(Rect::new(x, y, width, height)?)
        }
        None => None,
    };
    let grid = match &query.grid {
        Some(text) => {
            let [cols, rows] = arc_core::coords::parse_numbers::<2>(text, "grid")?;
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
    let options = ScreenshotOptions {
        max_width: query.max_width,
        format,
        jpeg_quality: query.jpeg_quality.unwrap_or(80),
        crop,
        grid,
        if_changed_since: query.if_changed_since,
        refresh: true,
    };
    match handle.screenshot(&options).await? {
        Capture::Unchanged { .. } => Ok(StatusCode::NOT_MODIFIED.into_response()),
        Capture::Image(image) => {
            Ok(([(header::CONTENT_TYPE, image.mime)], image.data).into_response())
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct InputBody {
    pub commands: Vec<Command>,
    #[serde(default)]
    pub coord_space: CoordSpace,
    #[serde(default)]
    pub wait_settle_ms: Option<u64>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct InputResult {
    pub generation: u64,
}

async fn input(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<InputBody>,
) -> Result<AxumJson<InputResult>, ApiError> {
    let handle = state.app.session(&agent, &id)?;
    state
        .app
        .check(&agent, Some(&handle.endpoint.host), Capability::Input)?;
    let options = InputOptions {
        coord_space: body.coord_space,
        wait_settle_ms: Some(body.wait_settle_ms.unwrap_or(250).min(5_000)),
    };
    let generation = handle.input(&body.commands, &options).await?;
    Ok(AxumJson(InputResult { generation }))
}

async fn get_clipboard(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<serde_json::Value>, ApiError> {
    let text = clipboard(&state, &agent, &id, ClipboardOp::Get).await?;
    Ok(AxumJson(json!({ "text": text })))
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ClipboardBody {
    pub text: String,
}

async fn set_clipboard(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
    AxumJson(body): AxumJson<ClipboardBody>,
) -> Result<StatusCode, ApiError> {
    clipboard(&state, &agent, &id, ClipboardOp::Set { text: body.text }).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn clipboard(
    state: &HttpState,
    agent: &Agent,
    id: &str,
    op: ClipboardOp,
) -> Result<Option<String>, ApiError> {
    let handle: Arc<SessionHandle> = state.app.session(agent, id)?;
    state
        .app
        .check(agent, Some(&handle.endpoint.host), Capability::Clipboard)?;
    Ok(handle.clipboard(op).await?)
}

async fn displays(
    Extension(agent): Extension<Agent>,
    State(state): State<HttpState>,
    Path(id): Path<String>,
) -> Result<AxumJson<Vec<arc_core::backend::DisplayInfo>>, ApiError> {
    let handle = state.app.session(&agent, &id)?;
    state
        .app
        .check(&agent, Some(&handle.endpoint.host), Capability::Displays)?;
    Ok(AxumJson(handle.displays().await?))
}

#[allow(dead_code)]
fn assert_send<T: Send>(_: &T) {}

#[allow(dead_code)]
const MAX_SETTLE: Duration = Duration::from_secs(5);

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
        let mut registry = BackendRegistry::new();
        registry.register(Arc::new(Factory), &[]);
        let dir = tempfile::tempdir().unwrap();
        let devices = arc_store::DeviceStore::open(
            dir.path().join("devices.enc"),
            &arc_store::MasterKey::random().unwrap(),
        )
        .unwrap();
        Arc::new(App::new(
            Arc::new(arc_core::SessionManager::new(Arc::new(registry))),
            Arc::new(devices),
            Arc::new(arc_policy::Policy::default()),
        ))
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
        let router = router(app().await, tokens());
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
        let mut router = router(app().await, tokens());
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/mcp/someone-else")
            .header(header::AUTHORIZATION, "Bearer 0123456789abcdef")
            .body(Body::empty())
            .unwrap();
        let response = router.call(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
