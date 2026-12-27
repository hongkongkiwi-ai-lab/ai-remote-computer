//! The `SessionBackend` abstraction: one remote display connection behind a common API.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::frame::Frame;
use crate::input::InputEvent;
use crate::protocol::Protocol;
use crate::secret::SecretString;

/// Optional features a backend implements beyond frames and input.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendCapabilities {
    pub clipboard: bool,
    pub file_transfer: bool,
    pub terminal: bool,
    pub system_actions: bool,
    pub multi_display: bool,
    /// The remote desktop can be resized to a chosen resolution.
    pub resize: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DisplayInfo {
    pub id: u32,
    /// Where the display starts inside the frame.
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub name: String,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClipboardOp {
    Get,
    Set { text: String },
}

/// Output from a backend-native command execution (e.g. WinRM) when no SSH companion is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendCommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub duration_ms: u64,
}

/// File operation performed natively on a backend (e.g. WinRM) when no SSH companion is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendFileOp {
    List,
    Stat,
    Read { max_bytes: usize },
    Write { text: String },
    Mkdir,
    Remove,
    Rename { to: String },
}

/// Result of a backend-native file operation; only the fields for that operation are set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackendFileResult {
    pub entries: Option<Vec<String>>,
    pub kind: Option<String>,
    pub size: Option<u64>,
    pub text: Option<String>,
    pub bytes: Option<u64>,
    pub truncated: Option<bool>,
    pub to: Option<String>,
}

/// Everything a backend needs to reach one remote display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Endpoint {
    pub protocol: Protocol,
    pub host: String,
    /// `None` uses the protocol's default port.
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub username: Option<String>,
    /// VNC password, macOS account password or RDP password. Never logged.
    #[serde(default)]
    pub password: Option<SecretString>,
    /// Protocol-specific settings (`security`, `tls`, `width`, `height`, `binary`, ...).
    #[serde(default)]
    pub options: BTreeMap<String, String>,
}

impl Endpoint {
    pub fn new(protocol: Protocol, host: impl Into<String>) -> Self {
        Self {
            protocol,
            host: host.into(),
            port: None,
            username: None,
            password: None,
            options: BTreeMap::new(),
        }
    }

    pub fn effective_port(&self) -> Option<u16> {
        self.port.or_else(|| self.protocol.default_port())
    }

    /// `host:port`, or just `host` for protocols without a default port.
    pub fn address(&self) -> String {
        match self.effective_port() {
            Some(port) => format!("{}:{}", self.host, port),
            None => self.host.clone(),
        }
    }

    pub fn option(&self, key: &str) -> Option<&str> {
        self.options
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Rejects endpoints no backend could connect to.
    pub fn validate(&self) -> Result<()> {
        if self.host.trim().is_empty() {
            return Err(Error::InvalidArgument("device host is empty".into()));
        }
        if self.host.chars().any(char::is_whitespace) {
            return Err(Error::InvalidArgument(format!(
                "device host {:?} contains whitespace",
                self.host
            )));
        }
        if self.protocol == Protocol::Rdp && self.username.as_deref().is_none_or(str::is_empty) {
            return Err(Error::InvalidArgument("rdp devices need a username".into()));
        }
        Ok(())
    }
}

/// One live remote display connection.
///
/// Frames flow in one direction: the backend keeps decoding in the background
/// and publishes complete RGBA snapshots. A backend instance may be connected
/// more than once (reconnect); every method before [`SessionBackend::connect`]
/// succeeds returns [`Error::NotConnected`].
#[async_trait]
pub trait SessionBackend: Send + Sync {
    fn protocol(&self) -> Protocol;

    fn capabilities(&self) -> BackendCapabilities;

    /// Human-readable target summary for status output, without secrets.
    fn describe(&self) -> String;

    /// Connects and waits until a first complete frame is available.
    async fn connect(&self) -> Result<()>;

    /// Resolves when the connection ends. Never resolves before a successful `connect`.
    async fn wait_until_closed(&self);

    /// Why the last connection ended, once it has.
    fn last_error(&self) -> Option<Error>;

    /// The newest decoded frame, possibly stale.
    fn frame(&self) -> Option<Frame>;

    /// Waits for the next frame with `generation > after`. `Ok(None)` means the timeout elapsed.
    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(frame) = self.frame().filter(|f| f.generation > after) {
                return Ok(Some(frame));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Requests a complete fresh frame from the remote and returns it.
    async fn refresh(&self, timeout: Duration) -> Result<Frame>;

    async fn displays(&self) -> Result<Vec<DisplayInfo>>;

    /// Sends a batch of events in order. Coordinates are frame pixels and may be
    /// out of range; the backend clamps them.
    async fn input(&self, events: &[InputEvent]) -> Result<()>;

    async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>>;

    /// Runs one command directly on the backend (e.g. WinRM) when no SSH companion is attached.
    async fn terminal(
        &self,
        _command: &str,
        _timeout: Duration,
        _max_output_bytes: usize,
    ) -> Result<BackendCommandOutput> {
        Err(Error::Unsupported(
            "terminal",
            "this backend does not provide native command execution".into(),
        ))
    }

    /// Uploads raw file bytes directly to `remote` on the backend (e.g. WinRM).
    async fn file_upload(&self, _remote: &str, _bytes: &[u8]) -> Result<u64> {
        Err(Error::Unsupported(
            "file_transfer",
            "this backend does not provide native file transfer".into(),
        ))
    }

    /// Downloads raw file bytes directly from `remote` on the backend (e.g. WinRM).
    async fn file_download(&self, _remote: &str, _max_bytes: u64) -> Result<Vec<u8>> {
        Err(Error::Unsupported(
            "file_transfer",
            "this backend does not provide native file transfer".into(),
        ))
    }

    /// Performs a file management operation directly on the backend (e.g. WinRM).
    async fn file_manage(&self, _path: &str, _op: BackendFileOp) -> Result<BackendFileResult> {
        Err(Error::Unsupported(
            "file_manage",
            "this backend does not provide native file management".into(),
        ))
    }

    /// Queries DOM elements matching a CSS selector (e.g. CDP).
    async fn dom_query(&self, _selector: &str) -> Result<serde_json::Value> {
        Err(Error::Unsupported(
            "dom",
            "this backend does not provide DOM/AX inspection".into(),
        ))
    }

    /// Captures a simplified accessibility / DOM tree snapshot (e.g. CDP).
    async fn ax_snapshot(&self) -> Result<Vec<DomNode>> {
        Err(Error::Unsupported(
            "dom",
            "this backend does not provide DOM/AX inspection".into(),
        ))
    }

    /// Navigates the active page to a URL (e.g. CDP).
    async fn dom_navigate(&self, _url: &str) -> Result<serde_json::Value> {
        Err(Error::Unsupported(
            "dom",
            "this backend does not provide DOM navigation".into(),
        ))
    }

    /// Evaluates a JavaScript expression in the active page context (e.g. CDP).
    async fn dom_eval(&self, _expression: &str, _await_promise: bool) -> Result<serde_json::Value> {
        Err(Error::Unsupported(
            "dom",
            "this backend does not provide DOM script evaluation".into(),
        ))
    }

    /// Releases every key and button this backend pressed, then closes the connection.
    async fn disconnect(&self);
}

/// Simplified accessibility / DOM node returned by [`SessionBackend::ax_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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

/// Creates backends for a protocol.
#[async_trait]
pub trait BackendFactory: Send + Sync {
    /// The protocol this factory is registered under.
    fn protocol(&self) -> Protocol;

    /// Builds an unconnected backend, validating `endpoint` without touching the network.
    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>>;
}

/// Protocol → factory lookup, shared by the session manager and the server.
#[derive(Clone, Default)]
pub struct BackendRegistry {
    factories: BTreeMap<Protocol, Arc<dyn BackendFactory>>,
}

impl BackendRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `factory` under its own protocol and, optionally, aliases.
    pub fn register(&mut self, factory: Arc<dyn BackendFactory>, aliases: &[Protocol]) {
        for protocol in std::iter::once(factory.protocol()).chain(aliases.iter().copied()) {
            self.factories.insert(protocol, factory.clone());
        }
    }

    pub fn get(&self, protocol: Protocol) -> Option<Arc<dyn BackendFactory>> {
        self.factories.get(&protocol).cloned()
    }

    pub fn protocols(&self) -> impl Iterator<Item = Protocol> + '_ {
        self.factories.keys().copied()
    }

    pub async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        let factory = self.get(endpoint.protocol).ok_or_else(|| {
            Error::Unsupported(
                match endpoint.protocol {
                    Protocol::Vnc => "vnc",
                    Protocol::Ard => "ard",
                    Protocol::Rdp => "rdp",
                    Protocol::Rustdesk => "rustdesk",
                    Protocol::Ssh => "ssh",
                    Protocol::Android => "android",
                    Protocol::Cdp => "cdp",
                    Protocol::Winrm => "winrm",
                    Protocol::Console => "console",
                },
                "this build has no backend for the protocol; enable the matching cargo feature"
                    .into(),
            )
        })?;
        endpoint.validate()?;
        factory.create(endpoint).await
    }
}
