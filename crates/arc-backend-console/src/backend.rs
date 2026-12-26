//! [`SessionBackend`] adapter for VM and cloud console WebSocket resolvers.
//!
//! Resolves Proxmox VE, vSphere WebMKS, and noVNC console descriptors into a
//! WebSocket RFB URL and delegates the live session to [`arc_backend_vnc::VncBackend`],
//! and resolves Apache Guacamole descriptors into [`crate::guacamole::GuacamoleBackend`].

use std::sync::Arc;
use std::time::Duration;

use arc_backend_vnc::VncBackend;
use arc_core::Protocol;
use arc_core::SecretString;
use arc_core::backend::{
    BackendCapabilities, BackendFactory, ClipboardOp, DisplayInfo, Endpoint, SessionBackend,
};
use arc_core::error::{Error, Result};
use arc_core::frame::Frame;
use arc_core::input::InputEvent;
use async_trait::async_trait;
use tokio::sync::Mutex;

use crate::guacamole::GuacamoleBackend;
use crate::{
    ConsoleProvider, ConsoleTicket, build_guacamole_ws_url, build_novnc_url, build_proxmox_ws_url,
    build_vsphere_ticket, resolve_proxmox_qemu,
};

/// Live console backend resolved through a VM/cloud ticket provider.
pub struct ConsoleBackend {
    endpoint: Endpoint,
    inner: Mutex<Option<Arc<dyn SessionBackend>>>,
}

impl ConsoleBackend {
    pub fn new(endpoint: &Endpoint) -> Result<Self> {
        endpoint.validate()?;
        Ok(Self {
            endpoint: endpoint.clone(),
            inner: Mutex::new(None),
        })
    }

    async fn resolve_ticket(&self) -> Result<ConsoleTicket> {
        let ep = &self.endpoint;
        let provider = ep
            .option("provider")
            .map(|p| p.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "novnc".into());
        match provider.as_str() {
            "proxmox" => {
                let node = ep
                    .option("node")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::InvalidArgument("proxmox console needs option node".into())
                    })?
                    .to_string();
                let vmid: u64 = ep
                    .option("vmid")
                    .ok_or_else(|| {
                        Error::InvalidArgument("proxmox console needs option vmid".into())
                    })?
                    .parse()
                    .map_err(|_| {
                        Error::InvalidArgument("proxmox option vmid must be an integer".into())
                    })?;
                let base_url = if ep.host.starts_with("http://") || ep.host.starts_with("https://")
                {
                    ep.host.clone()
                } else {
                    format!(
                        "https://{}:{}",
                        ep.host,
                        ep.effective_port().unwrap_or(8006)
                    )
                };
                if let (Some(ticket), Some(port_s)) = (ep.option("ticket"), ep.option("vnc_port")) {
                    let port: u16 = port_s.parse().map_err(|_| {
                        Error::InvalidArgument(
                            "proxmox option vnc_port must be a port number".into(),
                        )
                    })?;
                    Ok(build_proxmox_ws_url(
                        &base_url, &node, "qemu", vmid, port, ticket,
                    ))
                } else if let Some(api_token) = ep.option("api_token") {
                    let token = api_token.to_string();
                    tokio::task::spawn_blocking(move || {
                        resolve_proxmox_qemu(&base_url, &token, &node, vmid)
                    })
                    .await
                    .map_err(|e| Error::Backend(format!("proxmox ticket task failed: {e}")))?
                } else {
                    Err(Error::InvalidArgument(
                        "proxmox console needs either api_token or (ticket and vnc_port)".into(),
                    ))
                }
            }
            "vsphere" | "esxi" => {
                let ticket = ep
                    .option("ticket")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::InvalidArgument("vsphere console needs option ticket".into())
                    })?;
                Ok(build_vsphere_ticket(&ep.host, ep.effective_port(), ticket))
            }
            "novnc" | "vnc" => {
                let path = ep.option("ws-path").unwrap_or("/websockify");
                let ticket = ep.option("ticket");
                Ok(build_novnc_url(&ep.host, path, ticket))
            }
            "guacamole" => {
                let auth_token = ep
                    .option("auth_token")
                    .or_else(|| ep.option("ticket"))
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::InvalidArgument(
                            "guacamole console needs option auth_token (or ticket)".into(),
                        )
                    })?;
                let connection_id = ep
                    .option("connection_id")
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        Error::InvalidArgument(
                            "guacamole console needs option connection_id".into(),
                        )
                    })?;
                let data_source = ep.option("data_source").unwrap_or("postgresql");
                Ok(build_guacamole_ws_url(
                    &ep.host,
                    auth_token,
                    connection_id,
                    data_source,
                ))
            }
            other => Err(Error::InvalidArgument(format!(
                "unknown console provider {other:?} (expected proxmox, vsphere, novnc or guacamole)"
            ))),
        }
    }

    fn build_vnc_endpoint(&self, ticket: &ConsoleTicket) -> Endpoint {
        let mut vnc = Endpoint::new(Protocol::Vnc, ticket.ws_url.clone());
        if let Some(ref origin) = ticket.origin {
            vnc.options.insert("origin".into(), origin.clone());
        }
        if let Some(ref pw) = ticket.password {
            vnc.password = Some(SecretString::new(pw.clone()));
        } else {
            vnc.password = self.endpoint.password.clone();
        }
        for key in ["tls", "tls-verify", "tls-pin", "encodings", "encryption"] {
            if let Some(val) = self.endpoint.option(key) {
                vnc.options.insert(key.into(), val.to_string());
            }
        }
        vnc
    }

    async fn active(&self) -> Option<Arc<dyn SessionBackend>> {
        self.inner.lock().await.clone()
    }
}

#[async_trait]
impl SessionBackend for ConsoleBackend {
    fn protocol(&self) -> Protocol {
        Protocol::Console
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            clipboard: true,
            ..BackendCapabilities::default()
        }
    }

    fn describe(&self) -> String {
        let provider = self.endpoint.option("provider").unwrap_or("novnc");
        format!("console ({provider}) {}", self.endpoint.host)
    }

    async fn connect(&self) -> Result<()> {
        let ticket = self.resolve_ticket().await?;
        let backend: Arc<dyn SessionBackend> = match ticket.provider {
            ConsoleProvider::Guacamole => {
                Arc::new(GuacamoleBackend::new(ticket.ws_url, ticket.origin))
            }
            _ => {
                let vnc_ep = self.build_vnc_endpoint(&ticket);
                Arc::new(VncBackend::new(&vnc_ep)?)
            }
        };
        backend.connect().await?;
        *self.inner.lock().await = Some(backend);
        Ok(())
    }

    async fn wait_until_closed(&self) {
        if let Some(backend) = self.active().await {
            backend.wait_until_closed().await;
        }
    }

    fn last_error(&self) -> Option<Error> {
        self.inner
            .try_lock()
            .ok()
            .and_then(|slot| slot.as_ref().and_then(|b| b.last_error()))
    }

    fn frame(&self) -> Option<Frame> {
        self.inner
            .try_lock()
            .ok()
            .and_then(|slot| slot.as_ref().and_then(|b| b.frame()))
    }

    async fn frame_after(&self, after: u64, timeout: Duration) -> Result<Option<Frame>> {
        match self.active().await {
            Some(backend) => backend.frame_after(after, timeout).await,
            None => Ok(None),
        }
    }

    async fn refresh(&self, timeout: Duration) -> Result<Frame> {
        let backend = self
            .active()
            .await
            .ok_or_else(|| Error::NotConnected("console session not connected".into()))?;
        backend.refresh(timeout).await
    }

    async fn displays(&self) -> Result<Vec<DisplayInfo>> {
        let backend = self
            .active()
            .await
            .ok_or_else(|| Error::NotConnected("console session not connected".into()))?;
        backend.displays().await
    }

    async fn input(&self, events: &[InputEvent]) -> Result<()> {
        let backend = self
            .active()
            .await
            .ok_or_else(|| Error::NotConnected("console session not connected".into()))?;
        backend.input(events).await
    }

    async fn clipboard(&self, op: ClipboardOp) -> Result<Option<String>> {
        let backend = self
            .active()
            .await
            .ok_or_else(|| Error::NotConnected("console session not connected".into()))?;
        backend.clipboard(op).await
    }

    async fn disconnect(&self) {
        if let Some(backend) = self.inner.lock().await.take() {
            backend.disconnect().await;
        }
    }
}

/// Factory for VM / cloud console (`console`) backends.
pub struct ConsoleFactory;

#[async_trait]
impl BackendFactory for ConsoleFactory {
    fn protocol(&self) -> Protocol {
        Protocol::Console
    }

    async fn create(&self, endpoint: &Endpoint) -> Result<Arc<dyn SessionBackend>> {
        Ok(Arc::new(ConsoleBackend::new(endpoint)?))
    }
}
