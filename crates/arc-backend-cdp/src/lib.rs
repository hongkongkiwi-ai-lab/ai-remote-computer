//! Chrome DevTools Protocol (CDP) backend for browser automation and DOM/AX inspection.
//!
//! Connects to a Chromium-based browser exposing `--remote-debugging-port` over HTTP (`/json/list`)
//! and WebSocket (`ws://` or `wss://`). Supports target discovery, `Page.navigate`,
//! `Page.captureScreenshot`, `Runtime.evaluate`, `Accessibility.getFullAXTree`, and
//! `Input.dispatchMouseEvent` / `Input.dispatchKeyEvent`.

pub mod backend;
pub use backend::{CdpBackend, CdpFactory};

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use arc_core::error::{Error, Result};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

/// A debuggable browser target returned by `GET /json/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpTarget {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub web_socket_debugger_url: Option<String>,
}

/// Simplified accessibility / DOM node returned by [`CdpClient::accessibility_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomNode {
    pub id: String,
    pub role: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub backend_dom_node_id: Option<i64>,
    #[serde(default)]
    pub ignored: bool,
    #[serde(default)]
    pub children: Vec<String>,
}

/// Discovers targets from a CDP HTTP endpoint (e.g. `http://127.0.0.1:9222`).
pub fn list_targets(http_endpoint: &str) -> Result<Vec<CdpTarget>> {
    let base = http_endpoint.trim_end_matches('/');
    let url = if base.starts_with("http://") || base.starts_with("https://") {
        format!("{base}/json/list")
    } else {
        format!("http://{base}/json/list")
    };
    let mut resp = ureq::get(&url)
        .call()
        .map_err(|e| Error::Backend(format!("cdp list_targets failed ({url}): {e}")))?;
    let targets: Vec<CdpTarget> = resp
        .body_mut()
        .read_json()
        .map_err(|e| Error::Protocol(format!("invalid cdp /json/list response: {e}")))?;
    Ok(targets)
}

/// Resolves a WebSocket debugger URL from either a direct `ws://`/`wss://` URL or an HTTP base URL.
pub fn resolve_ws_url(endpoint: &str, target_id: Option<&str>) -> Result<String> {
    let trimmed = endpoint.trim();
    if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        return Ok(trimmed.to_string());
    }
    let targets = list_targets(trimmed)?;
    let chosen = if let Some(id) = target_id {
        targets.into_iter().find(|t| t.id == id)
    } else {
        targets
            .into_iter()
            .find(|t| t.kind == "page" && t.web_socket_debugger_url.is_some())
    };
    chosen
        .and_then(|t| t.web_socket_debugger_url)
        .ok_or_else(|| Error::Backend("no debuggable CDP page target found".into()))
}

/// Builds a CDP JSON-RPC command frame.
pub fn build_command(id: u64, method: &str, params: Value) -> Value {
    json!({
        "id": id,
        "method": method,
        "params": params,
    })
}

/// Parses a raw CDP `Accessibility.getFullAXTree` result into compact [`DomNode`] entries.
pub fn parse_ax_tree(result: &Value) -> Vec<DomNode> {
    let Some(nodes) = result.get("nodes").and_then(Value::as_array) else {
        return Vec::new();
    };
    nodes
        .iter()
        .filter_map(|node| {
            let id = node.get("nodeId")?.as_str()?.to_string();
            let role = node
                .get("role")
                .and_then(|v| v.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string();
            let name = node
                .get("name")
                .and_then(|v| v.get("value"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let value = node
                .get("value")
                .and_then(|v| v.get("value"))
                .map(|v| match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                });
            let backend_dom_node_id = node.get("backendDOMNodeId").and_then(Value::as_i64);
            let ignored = node
                .get("ignored")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let children = node
                .get("childIds")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            Some(DomNode {
                id,
                role,
                name,
                value,
                backend_dom_node_id,
                ignored,
                children,
            })
        })
        .collect()
}

/// Async Chrome DevTools Protocol WebSocket client.
pub struct CdpClient {
    ws: Mutex<WebSocketStream<MaybeTlsStream<TcpStream>>>,
    next_id: AtomicU64,
    pending_events: Mutex<BTreeMap<String, Vec<Value>>>,
    timeout: Duration,
}

impl CdpClient {
    /// Connects to a CDP WebSocket URL (`ws://` or `wss://`).
    pub async fn connect(ws_url: &str) -> Result<Self> {
        let (ws, _) = connect_async(ws_url)
            .await
            .map_err(|e| Error::ConnectionClosed(format!("cdp connect failed ({ws_url}): {e}")))?;
        Ok(Self {
            ws: Mutex::new(ws),
            next_id: AtomicU64::new(1),
            pending_events: Mutex::new(BTreeMap::new()),
            timeout: Duration::from_secs(15),
        })
    }

    /// Sends a CDP command and waits for its matching JSON-RPC response.
    pub async fn send(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let payload = build_command(id, method, params).to_string();
        let mut ws = self.ws.lock().await;
        ws.send(Message::Text(payload.into()))
            .await
            .map_err(|e| Error::ConnectionClosed(format!("cdp send {method} failed: {e}")))?;

        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Error::Timeout(format!("cdp command {method} timed out")));
            }
            let msg = tokio::time::timeout(remaining, ws.next())
                .await
                .map_err(|_| Error::Timeout(format!("cdp command {method} timed out")))?;
            let Some(msg) = msg else {
                return Err(Error::ConnectionClosed("cdp websocket closed".into()));
            };
            let msg = msg.map_err(|e| Error::ConnectionClosed(format!("cdp recv error: {e}")))?;
            let Message::Text(text) = msg else {
                continue;
            };
            let value: Value = serde_json::from_str(&text)
                .map_err(|e| Error::Protocol(format!("invalid cdp json: {e}")))?;
            if value.get("id").and_then(Value::as_u64) == Some(id) {
                if let Some(err) = value.get("error") {
                    return Err(Error::Backend(format!("cdp {method} error: {err}")));
                }
                return Ok(value.get("result").cloned().unwrap_or(Value::Null));
            }
            if let Some(ev_method) = value.get("method").and_then(Value::as_str) {
                let ev_params = value.get("params").cloned().unwrap_or(Value::Null);
                let mut events = self.pending_events.lock().await;
                let queue = events.entry(ev_method.to_string()).or_default();
                if queue.len() < 64 {
                    queue.push(ev_params);
                }
            }
        }
    }

    /// Navigates the attached page to `url`.
    pub async fn navigate(&self, url: &str) -> Result<Value> {
        self.send("Page.navigate", json!({ "url": url })).await
    }

    /// Evaluates a JavaScript expression in the page context and returns the result object.
    pub async fn evaluate(&self, expression: &str, await_promise: bool) -> Result<Value> {
        self.send(
            "Runtime.evaluate",
            json!({
                "expression": expression,
                "returnByValue": true,
                "awaitPromise": await_promise,
            }),
        )
        .await
    }

    /// Captures a PNG screenshot of the viewport and returns the raw PNG bytes.
    pub async fn screenshot_png(&self) -> Result<Vec<u8>> {
        let result = self
            .send("Page.captureScreenshot", json!({ "format": "png" }))
            .await?;
        let b64 = result
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Protocol("cdp screenshot missing data field".into()))?;
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| Error::Protocol(format!("invalid cdp screenshot base64: {e}")))
    }

    /// Fetches the page's accessibility tree as compact [`DomNode`] entries.
    pub async fn accessibility_snapshot(&self) -> Result<Vec<DomNode>> {
        let _ = self.send("Accessibility.enable", json!({})).await;
        let result = self.send("Accessibility.getFullAXTree", json!({})).await?;
        Ok(parse_ax_tree(&result))
    }

    /// Dispatches a mouse click at CSS viewport coordinates `(x, y)`.
    pub async fn click(&self, x: f64, y: f64, button: &str, click_count: u32) -> Result<()> {
        for kind in ["mousePressed", "mouseReleased"] {
            self.send(
                "Input.dispatchMouseEvent",
                json!({
                    "type": kind,
                    "x": x,
                    "y": y,
                    "button": button,
                    "clickCount": click_count,
                }),
            )
            .await?;
        }
        Ok(())
    }

    /// Inserts UTF-8 text into the currently focused DOM element.
    pub async fn insert_text(&self, text: &str) -> Result<()> {
        self.send("Input.insertText", json!({ "text": text }))
            .await?;
        Ok(())
    }

    /// Queries the DOM for elements matching a CSS selector, returning outer bounds and text.
    pub async fn query_selector_all(&self, selector: &str) -> Result<Value> {
        let expr = format!(
            "Array.from(document.querySelectorAll({})).map((el, i) => {{ const r = el.getBoundingClientRect(); return {{ index: i, tag: el.tagName.toLowerCase(), text: (el.innerText || el.textContent || '').trim().slice(0, 200), x: r.x, y: r.y, width: r.width, height: r.height }}; }})",
            serde_json::to_string(selector)
                .map_err(|e| Error::InvalidArgument(format!("bad selector: {e}")))?
        );
        let res = self.evaluate(&expr, false).await?;
        Ok(res
            .get("result")
            .and_then(|v| v.get("value"))
            .cloned()
            .unwrap_or_else(|| json!([])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_command_formats_json_rpc_payload() {
        let cmd = build_command(42, "Page.navigate", json!({ "url": "https://example.com" }));
        assert_eq!(cmd["id"], 42);
        assert_eq!(cmd["method"], "Page.navigate");
        assert_eq!(cmd["params"]["url"], "https://example.com");
    }

    #[test]
    fn parse_ax_tree_extracts_nodes_and_children() {
        let raw = json!({
            "nodes": [
                {
                    "nodeId": "1",
                    "role": { "value": "RootWebArea" },
                    "name": { "value": "Example" },
                    "childIds": ["2"],
                    "ignored": false
                },
                {
                    "nodeId": "2",
                    "role": { "value": "button" },
                    "name": { "value": "Submit" },
                    "value": { "value": "ok" },
                    "backendDOMNodeId": 99,
                    "childIds": [],
                    "ignored": false
                }
            ]
        });
        let nodes = parse_ax_tree(&raw);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].role, "RootWebArea");
        assert_eq!(nodes[0].children, vec!["2"]);
        assert_eq!(nodes[1].role, "button");
        assert_eq!(nodes[1].name, "Submit");
        assert_eq!(nodes[1].value.as_deref(), Some("ok"));
        assert_eq!(nodes[1].backend_dom_node_id, Some(99));
    }

    #[test]
    fn resolve_ws_url_passes_through_direct_ws_urls() {
        let url = "ws://127.0.0.1:9222/devtools/page/ABC";
        assert_eq!(resolve_ws_url(url, None).ok().as_deref(), Some(url));
    }
}
