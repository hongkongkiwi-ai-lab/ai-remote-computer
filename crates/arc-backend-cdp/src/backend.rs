//! [`SessionBackend`] adapter for Chrome DevTools Protocol (CDP).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use arc_core::Protocol;
use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::error::{Error, Result};
use arc_core::frame::Frame;
use arc_core::input::{ButtonState, InputEvent, Key, PointerButton};
use async_trait::async_trait;
use serde_json::json;
use tokio::sync::{Mutex, watch};

use crate::{CdpClient, resolve_ws_url};

const DEFAULT_CDP_PORT: u16 = 9222;

struct PointerState {
    x: f64,
    y: f64,
}

/// Remote browser session backed by Chrome DevTools Protocol.
pub struct CdpBackend {
    endpoint_url: String,
    target_id: Option<String>,
    client: Mutex<Option<Arc<CdpClient>>>,
    frame: StdMutex<Option<Frame>>,
    generation: AtomicU64,
    gen_tx: watch::Sender<u64>,
    pointer: Mutex<PointerState>,
    closed_tx: watch::Sender<Option<Error>>,
}

impl CdpBackend {
    pub fn new(endpoint: &Endpoint) -> Result<Self> {
        endpoint.validate()?;
        let port = endpoint.effective_port().unwrap_or(DEFAULT_CDP_PORT);
        let endpoint_url = if endpoint.host.starts_with("ws://")
            || endpoint.host.starts_with("wss://")
            || endpoint.host.starts_with("http://")
            || endpoint.host.starts_with("https://")
        {
            endpoint.host.clone()
        } else {
            format!("http://{}:{port}", endpoint.host)
        };
        let target_id = endpoint.option("target_id").map(str::to_string);
        let (gen_tx, _) = watch::channel(0);
        let (closed_tx, _) = watch::channel(None);
        Ok(Self {
            endpoint_url,
            target_id,
            client: Mutex::new(None),
            frame: StdMutex::new(None),
            generation: AtomicU64::new(0),
            gen_tx,
            pointer: Mutex::new(PointerState { x: 0.0, y: 0.0 }),
            closed_tx,
        })
    }

    fn publish_png(&self, png: &[u8]) -> Result<Frame> {
        let img = image::load_from_memory(png)
            .map_err(|e| Error::Protocol(format!("invalid cdp screenshot png: {e}")))?
            .to_rgba8();
        let (width, height) = img.dimensions();
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        let frame = Frame::new(width, height, generation, Arc::from(img.into_raw()))?;
        if let Ok(mut slot) = self.frame.lock() {
            *slot = Some(frame.clone());
        }
        let _ = self.gen_tx.send(generation);
        Ok(frame)
    }

    async fn active_client(&self) -> Result<Arc<CdpClient>> {
        if let Some(err) = self.closed_tx.borrow().clone() {
            return Err(err);
        }
        self.client
            .lock()
            .await
            .clone()
            .ok_or_else(|| Error::NotConnected("cdp session not connected".into()))
    }
}

fn cdp_button(button: PointerButton) -> Option<&'static str> {
    match button {
        PointerButton::Left => Some("left"),
        PointerButton::Middle => Some("middle"),
        PointerButton::Right => Some("right"),
        PointerButton::Back => Some("back"),
        PointerButton::Forward => Some("forward"),
        _ => None,
    }
}

fn cdp_key(key: Key) -> (Option<&'static str>, Option<String>) {
    match key {
        Key::Enter => (Some("Enter"), Some("\r".into())),
        Key::Tab => (Some("Tab"), Some("\t".into())),
        Key::Space => (Some(" "), Some(" ".into())),
        Key::Backspace => (Some("Backspace"), None),
        Key::Delete => (Some("Delete"), None),
        Key::Escape => (Some("Escape"), None),
        Key::ArrowLeft => (Some("ArrowLeft"), None),
        Key::ArrowRight => (Some("ArrowRight"), None),
        Key::ArrowUp => (Some("ArrowUp"), None),
        Key::ArrowDown => (Some("ArrowDown"), None),
        Key::Home => (Some("Home"), None),
        Key::End => (Some("End"), None),
        Key::PageUp => (Some("PageUp"), None),
        Key::PageDown => (Some("PageDown"), None),
        Key::Char(c) => {
            let s = c.to_string();
            (None, Some(s))
        }
        _ => (None, None),
    }
}

#[async_trait]
impl SessionBackend for CdpBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Cdp
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::default()
    }

    fn describe(&self) -> String {
        format!("cdp {}", self.endpoint_url)
    }

    async fn connect(&self) -> Result<()> {
        let url = self.endpoint_url.clone();
        let target_id = self.target_id.clone();
        let ws_url =
            tokio::task::spawn_blocking(move || resolve_ws_url(&url, target_id.as_deref()))
                .await
                .map_err(|e| Error::Backend(format!("cdp target discovery task failed: {e}")))??;

        let client = Arc::new(CdpClient::connect(&ws_url).await?);
        *self.client.lock().await = Some(client.clone());
        let png = client.screenshot_png().await?;
        self.publish_png(&png)?;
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
        self.closed_tx.borrow().clone()
    }

    fn frame(&self) -> Option<Frame> {
        self.frame.lock().ok().and_then(|slot| slot.clone())
    }

    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        let mut rx = self.gen_tx.subscribe();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if *rx.borrow_and_update() > after {
                return Ok(self.frame());
            }
            if self.closed_tx.borrow().is_some() {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() || tokio::time::timeout(remaining, rx.changed()).await.is_err() {
                return Ok(None);
            }
        }
    }

    async fn refresh(&self, timeout: Duration) -> Result<Frame> {
        let client = self.active_client().await?;
        let png = tokio::time::timeout(timeout, client.screenshot_png())
            .await
            .map_err(|_| Error::Timeout("cdp screenshot timed out".into()))??;
        self.publish_png(&png)
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let frame = self
            .frame()
            .ok_or_else(|| Error::NotConnected("no cdp frame captured yet".into()))?;
        Ok(vec![DisplayInfo {
            id: 0,
            x: 0,
            y: 0,
            width: frame.width,
            height: frame.height,
            name: "page".into(),
            primary: true,
        }])
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        let client = self.active_client().await?;
        for event in events {
            match *event {
                InputEvent::Move { x, y } => {
                    let mut ptr = self.pointer.lock().await;
                    ptr.x = f64::from(x);
                    ptr.y = f64::from(y);
                    client
                        .send(
                            "Input.dispatchMouseEvent",
                            json!({
                                "type": "mouseMoved",
                                "x": ptr.x,
                                "y": ptr.y,
                            }),
                        )
                        .await?;
                }
                InputEvent::Button { button, state } => {
                    let Some(btn) = cdp_button(button) else {
                        continue;
                    };
                    let ptr = self.pointer.lock().await;
                    let kind = match state {
                        ButtonState::Down => "mousePressed",
                        ButtonState::Up => "mouseReleased",
                    };
                    client
                        .send(
                            "Input.dispatchMouseEvent",
                            json!({
                                "type": kind,
                                "x": ptr.x,
                                "y": ptr.y,
                                "button": btn,
                                "clickCount": 1,
                            }),
                        )
                        .await?;
                }
                InputEvent::Wheel {
                    horizontal,
                    vertical,
                } => {
                    let ptr = self.pointer.lock().await;
                    client
                        .send(
                            "Input.dispatchMouseEvent",
                            json!({
                                "type": "mouseWheel",
                                "x": ptr.x,
                                "y": ptr.y,
                                "deltaX": f64::from(horizontal) * 100.0,
                                "deltaY": f64::from(vertical) * 100.0,
                            }),
                        )
                        .await?;
                }
                InputEvent::Key { key, state } => {
                    let (named, text) = cdp_key(key);
                    let kind = match state {
                        ButtonState::Down => "keyDown",
                        ButtonState::Up => "keyUp",
                    };
                    let mut params = json!({ "type": kind });
                    if let Some(k) = named {
                        params["key"] = json!(k);
                    } else if let Some(ref t) = text {
                        params["key"] = json!(t);
                    } else {
                        continue;
                    }
                    if state == ButtonState::Down
                        && let Some(ref t) = text
                    {
                        params["text"] = json!(t);
                    }
                    client.send("Input.dispatchKeyEvent", params).await?;
                }
            }
        }
        Ok(())
    }

    async fn clipboard(&self, _op: ClipboardOp) -> Result<Option<String>> {
        Err(Error::Unsupported(
            "cdp",
            "clipboard is not supported directly on the CDP backend".into(),
        ))
    }

    async fn dom_query(&self, selector: &str) -> Result<serde_json::Value> {
        let client = self.active_client().await?;
        client.query_selector_all(selector).await
    }

    async fn ax_snapshot(&self) -> Result<Vec<arc_core::DomNode>> {
        let client = self.active_client().await?;
        client.accessibility_snapshot().await
    }

    async fn dom_navigate(&self, url: &str) -> Result<serde_json::Value> {
        let client = self.active_client().await?;
        client.navigate(url).await
    }

    async fn dom_eval(&self, expression: &str, await_promise: bool) -> Result<serde_json::Value> {
        let client = self.active_client().await?;
        client.evaluate(expression, await_promise).await
    }

    async fn disconnect(&self) {
        *self.client.lock().await = None;
        let _ = self.closed_tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(Error::ConnectionClosed("cdp session closed".into()));
                true
            } else {
                false
            }
        });
    }
}

/// Factory for Chrome DevTools Protocol (`cdp`) backends.
pub struct CdpFactory;

#[async_trait]
impl BackendFactory for CdpFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Cdp
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        Ok(Arc::new(CdpBackend::new(endpoint)?))
    }
}
