//! The `ssh` protocol backend: a live SSH device with terminal and file access
//! but no display, clipboard or input.

use std::path::PathBuf;
use std::sync::Arc;

use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::{Error, Protocol, Result};
use async_trait::async_trait;
use tokio::sync::watch;

use crate::{SshSession, target_from_endpoint};

/// Registers the `ssh` protocol with the server.
pub struct SshFactory;

#[async_trait]
impl BackendFactory for SshFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Ssh
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        let target = target_from_endpoint(endpoint)?;
        let label = target.destination.clone();
        let session = SshSession::new(target, PathBuf::from("."));
        Ok(Arc::new(SshBackend::new(session, label)))
    }
}

/// A connected SSH device. The session is "connected" after one successful
/// non-interactive SSH check; there is no persistent channel, because each
/// terminal command and transfer is a separate system `ssh`/`scp` call
/// through the device's companion.
pub struct SshBackend {
    ssh: SshSession,
    label: String,
    closed: watch::Sender<bool>,
}

impl SshBackend {
    pub(crate) fn new(ssh: SshSession, label: String) -> Self {
        let (closed, _) = watch::channel(true);
        Self { ssh, label, closed }
    }
}

#[async_trait]
impl SessionBackend for SshBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Ssh
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            terminal: true,
            file_transfer: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        format!("ssh {}", self.label)
    }

    async fn connect(&self) -> Result<()> {
        self.ssh.check().await?;
        let _ = self.closed.send_replace(false);
        Ok(())
    }

    async fn wait_until_closed(&self) {
        let mut closed = self.closed.subscribe();
        loop {
            if *closed.borrow_and_update() {
                return;
            }
            if closed.changed().await.is_err() {
                return;
            }
        }
    }

    fn last_error(&self) -> Option<Error> {
        None
    }

    fn frame(&self) -> Option<arc_core::Frame> {
        None
    }

    async fn refresh(&self, _: std::time::Duration) -> Result<arc_core::Frame> {
        Err(no_display())
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        Err(no_display())
    }

    async fn input(&self, _: &[arc_core::input::InputEvent]) -> Result<()> {
        Err(no_display())
    }

    async fn clipboard(&self, _: ClipboardOp) -> Result<Option<String>> {
        Err(no_display())
    }

    async fn disconnect(&self) {
        let _ = self.closed.send_replace(true);
    }
}

fn no_display() -> Error {
    Error::Unsupported(
        "ssh",
        "an SSH device has terminal and file access, not a remote display".into(),
    )
}
