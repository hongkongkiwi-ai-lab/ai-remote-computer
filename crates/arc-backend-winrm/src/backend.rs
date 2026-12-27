//! [`SessionBackend`] adapter for WinRM (WS-Man HTTP/HTTPS SOAP shell).

use std::sync::Arc;
use std::time::Duration;

use arc_core::Protocol;
use arc_core::backend::{
    BackendCapabilities, BackendCommandOutput, BackendFactory, BackendFileOp, BackendFileResult,
    ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::error::{Error, Result};
use arc_core::frame::Frame;
use arc_core::input::InputEvent;
use async_trait::async_trait;
use tokio::sync::watch;

use crate::{WinrmClient, WinrmConfig};

fn no_display() -> Error {
    Error::Unsupported(
        "winrm",
        "a WinRM device has terminal access, not a remote display".into(),
    )
}

/// WinRM shell session backend.
pub struct WinrmBackend {
    config: WinrmConfig,
    label: String,
    closed_tx: watch::Sender<Option<Error>>,
}

impl WinrmBackend {
    pub fn new(endpoint: &Endpoint) -> Result<Self> {
        endpoint.validate()?;
        let username = endpoint
            .username
            .as_deref()
            .filter(|u| !u.is_empty())
            .ok_or_else(|| Error::InvalidArgument("winrm devices need a username".into()))?
            .to_string();
        let password = endpoint
            .password
            .as_ref()
            .map(|p| p.expose().to_string())
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::InvalidArgument("winrm devices need a password".into()))?;
        let use_tls = match endpoint.option("tls") {
            Some("true" | "1" | "on" | "yes" | "strict") => true,
            Some("false" | "0" | "off" | "no") => false,
            None => endpoint.effective_port() == Some(5986),
            Some(other) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown winrm tls option {other:?} (true or false)"
                )));
            }
        };
        let config = WinrmConfig::from_host(
            &endpoint.host,
            endpoint.effective_port(),
            use_tls,
            username,
            password,
        );
        let label = config.endpoint.clone();
        let (closed_tx, _) = watch::channel(None);
        Ok(Self {
            config,
            label,
            closed_tx,
        })
    }
}

#[async_trait]
impl SessionBackend for WinrmBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Winrm
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            terminal: true,
            file_transfer: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        format!("winrm {}", self.label)
    }

    async fn connect(&self) -> Result<()> {
        let config = self.config.clone();
        let output = tokio::task::spawn_blocking(move || {
            WinrmClient::new(config).run_command("echo arc-ok")
        })
        .await
        .map_err(|e| Error::Backend(format!("winrm probe task failed: {e}")))??;
        if output.exit_code != 0 {
            return Err(Error::AuthFailed(format!(
                "winrm probe exited with code {}: {}",
                output.exit_code,
                output.stderr.trim()
            )));
        }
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
        None
    }

    async fn frame_after(&self, _after: u64, _timeout: Duration) -> Result<Option<Frame>> {
        Err(no_display())
    }

    async fn refresh(&self, _timeout: Duration) -> Result<Frame> {
        Err(no_display())
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        Err(no_display())
    }

    async fn input(&self, _events: &[InputEvent]) -> Result<()> {
        Err(no_display())
    }

    async fn clipboard(&self, _op: ClipboardOp) -> Result<Option<String>> {
        Err(no_display())
    }

    async fn terminal(
        &self,
        command: &str,
        timeout: Duration,
        max_output_bytes: usize,
    ) -> Result<BackendCommandOutput> {
        let config = self.config.clone();
        let command = command.to_string();
        let out = tokio::task::spawn_blocking(move || {
            WinrmClient::new(config).run_command_with_limits(&command, timeout, max_output_bytes)
        })
        .await
        .map_err(|e| Error::Backend(format!("winrm command task failed: {e}")))??;
        Ok(BackendCommandOutput {
            stdout: out.stdout,
            stderr: out.stderr,
            exit_code: out.exit_code,
            truncated: out.truncated,
            timed_out: out.timed_out,
            duration_ms: out.duration_ms,
        })
    }

    async fn file_upload(&self, remote: &str, bytes: &[u8]) -> Result<u64> {
        let config = self.config.clone();
        let remote = remote.to_string();
        let bytes = bytes.to_vec();
        tokio::task::spawn_blocking(move || WinrmClient::new(config).upload_bytes(&remote, &bytes))
            .await
            .map_err(|e| Error::Backend(format!("winrm upload task failed: {e}")))?
    }

    async fn file_download(&self, remote: &str, max_bytes: u64) -> Result<Vec<u8>> {
        let config = self.config.clone();
        let remote = remote.to_string();
        tokio::task::spawn_blocking(move || {
            WinrmClient::new(config).download_bytes(&remote, max_bytes)
        })
        .await
        .map_err(|e| Error::Backend(format!("winrm download task failed: {e}")))?
    }

    async fn file_manage(&self, path: &str, op: BackendFileOp) -> Result<BackendFileResult> {
        let config = self.config.clone();
        let path = path.to_string();
        tokio::task::spawn_blocking(move || WinrmClient::new(config).file_manage(&path, op))
            .await
            .map_err(|e| Error::Backend(format!("winrm file_manage task failed: {e}")))?
    }

    async fn disconnect(&self) {
        let _ = self.closed_tx.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(Error::ConnectionClosed("winrm session closed".into()));
                true
            } else {
                false
            }
        });
    }
}

/// Factory for WinRM (`winrm`) backends.
pub struct WinrmFactory;

#[async_trait]
impl BackendFactory for WinrmFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Winrm
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        Ok(Arc::new(WinrmBackend::new(endpoint)?))
    }
}
