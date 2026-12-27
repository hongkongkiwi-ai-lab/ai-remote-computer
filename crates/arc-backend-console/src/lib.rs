//! VM and cloud console ticket resolvers.
//!
//! Resolves short-lived WebSocket console tickets into standard URLs that `arc-backend-vnc`
//! (or a browser/WebSocket client) can open directly:
//! - **Proxmox VE**: `/api2/json/nodes/{node}/qemu/{vmid}/vncproxy` -> `wss://.../vncwebsocket`
//! - **Apache Guacamole**: `/api/tokens` -> `wss://.../websocket-tunnel`
//! - **VMware vSphere / ESXi**: WebMKS `wss://{host}/ticket/{ticket}` URL descriptor
//! - **Generic noVNC**: builds a `ws://`/`wss://` URL with optional `vncticket` / `path`

pub mod backend;
pub mod guacamole;
pub use backend::{ConsoleBackend, ConsoleFactory};
pub use guacamole::GuacamoleBackend;

use arc_core::error::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Supported VM / cloud console providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleProvider {
    Proxmox,
    Guacamole,
    Vsphere,
    Novnc,
}

/// Resolved WebSocket console descriptor ready for connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleTicket {
    pub provider: ConsoleProvider,
    pub ws_url: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub origin: Option<String>,
}

/// Minimal percent-encoding for query parameter values.
pub fn encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Builds a Proxmox VE `wss://` VNC WebSocket URL from a `vncproxy` ticket response.
pub fn build_proxmox_ws_url(
    base_url: &str,
    node: &str,
    kind: &str,
    vmid: u64,
    port: u16,
    ticket: &str,
) -> ConsoleTicket {
    let host_part = base_url
        .trim_end_matches('/')
        .strip_prefix("https://")
        .or_else(|| base_url.trim_end_matches('/').strip_prefix("http://"))
        .unwrap_or_else(|| base_url.trim_end_matches('/'));
    let scheme = if base_url.starts_with("http://") {
        "ws"
    } else {
        "wss"
    };
    let enc_ticket = encode_query_component(ticket);
    let ws_url = format!(
        "{scheme}://{host_part}/api2/json/nodes/{node}/{kind}/{vmid}/vncwebsocket?port={port}&vncticket={enc_ticket}"
    );
    ConsoleTicket {
        provider: ConsoleProvider::Proxmox,
        ws_url,
        password: Some(ticket.to_string()),
        port: Some(port),
        origin: Some(base_url.trim_end_matches('/').to_string()),
    }
}

/// Requests a live VNC proxy ticket from Proxmox VE using an API token (`PVEAPIToken=...`).
pub fn resolve_proxmox_qemu(
    base_url: &str,
    api_token: &str,
    node: &str,
    vmid: u64,
) -> Result<ConsoleTicket> {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/api2/json/nodes/{node}/qemu/{vmid}/vncproxy");
    let agent = arc_core::proxy::build_agent()
        .map_err(|e| Error::Backend(format!("proxmox proxy config failed: {e}")))?;
    let mut resp = agent
        .post(&url)
        .header("Authorization", &format!("PVEAPIToken={api_token}"))
        .send_form([("websocket", "1")])
        .map_err(|e| {
            Error::Backend(format!(
                "proxmox vncproxy failed: {}",
                arc_core::redact_secrets(&e.to_string())
            ))
        })?;
    let json: Value = resp
        .body_mut()
        .read_json()
        .map_err(|e| Error::Protocol(format!("invalid proxmox vncproxy json: {e}")))?;
    let data = json
        .get("data")
        .ok_or_else(|| Error::Protocol("proxmox vncproxy missing data field".into()))?;
    let ticket = data
        .get("ticket")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Protocol("proxmox vncproxy missing ticket".into()))?;
    let port =
        data.get("port")
            .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
            .ok_or_else(|| Error::Protocol("proxmox vncproxy missing port".into()))? as u16;
    Ok(build_proxmox_ws_url(base, node, "qemu", vmid, port, ticket))
}

/// Builds a Guacamole WebSocket tunnel URL given an auth token and connection ID.
pub fn build_guacamole_ws_url(
    base_url: &str,
    auth_token: &str,
    connection_id: &str,
    data_source: &str,
) -> ConsoleTicket {
    let trimmed = base_url.trim_end_matches('/');
    let (scheme, host) = if let Some(h) = trimmed.strip_prefix("https://") {
        ("wss", h)
    } else if let Some(h) = trimmed.strip_prefix("http://") {
        ("ws", h)
    } else {
        ("wss", trimmed)
    };
    let ws_url = format!(
        "{scheme}://{host}/websocket-tunnel?token={}&GUAC_DATA_SOURCE={}&GUAC_ID={}&GUAC_TYPE=c",
        encode_query_component(auth_token),
        encode_query_component(data_source),
        encode_query_component(connection_id),
    );
    ConsoleTicket {
        provider: ConsoleProvider::Guacamole,
        ws_url,
        password: None,
        port: None,
        origin: Some(trimmed.to_string()),
    }
}

/// Builds a VMware vSphere / ESXi WebMKS WebSocket ticket descriptor.
pub fn build_vsphere_ticket(host: &str, port: Option<u16>, ticket: &str) -> ConsoleTicket {
    let p = port.unwrap_or(443);
    let ws_url = format!("wss://{host}:{p}/ticket/{}", encode_query_component(ticket));
    ConsoleTicket {
        provider: ConsoleProvider::Vsphere,
        ws_url,
        password: Some(ticket.to_string()),
        port: Some(p),
        origin: Some(format!("https://{host}:{p}")),
    }
}

/// Builds a generic noVNC WebSocket URL descriptor.
pub fn build_novnc_url(base_url: &str, path: &str, ticket: Option<&str>) -> ConsoleTicket {
    let trimmed = base_url.trim_end_matches('/');
    let (scheme, host) = if let Some(h) = trimmed.strip_prefix("https://") {
        ("wss", h)
    } else if let Some(h) = trimmed.strip_prefix("http://") {
        ("ws", h)
    } else if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        ("", trimmed)
    } else {
        ("wss", trimmed)
    };
    let norm_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let mut ws_url = if scheme.is_empty() {
        format!("{host}{norm_path}")
    } else {
        format!("{scheme}://{host}{norm_path}")
    };
    if let Some(t) = ticket {
        let sep = if ws_url.contains('?') { '&' } else { '?' };
        ws_url.push_str(&format!("{sep}vncticket={}", encode_query_component(t)));
    }
    ConsoleTicket {
        provider: ConsoleProvider::Novnc,
        ws_url,
        password: ticket.map(str::to_string),
        port: None,
        origin: if scheme.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxmox_url_encodes_ticket() {
        let t = build_proxmox_ws_url(
            "https://pve.local:8006",
            "pve1",
            "qemu",
            101,
            5900,
            "PVEVNC:abc/def==",
        );
        assert_eq!(t.provider, ConsoleProvider::Proxmox);
        assert!(t.ws_url.starts_with(
            "wss://pve.local:8006/api2/json/nodes/pve1/qemu/101/vncwebsocket?port=5900&vncticket=PVEVNC%3Aabc%2Fdef%3D%3D"
        ));
    }

    #[test]
    fn guacamole_url_includes_required_params() {
        let t = build_guacamole_ws_url("https://guac.local/guacamole", "tok+1", "42", "postgresql");
        assert_eq!(t.provider, ConsoleProvider::Guacamole);
        assert!(t.ws_url.contains("token=tok%2B1"));
        assert!(t.ws_url.contains("GUAC_ID=42"));
        assert!(t.ws_url.contains("GUAC_DATA_SOURCE=postgresql"));
    }

    #[test]
    fn vsphere_and_novnc_builders() {
        let v = build_vsphere_ticket("esxi.local", None, "t123");
        assert_eq!(v.ws_url, "wss://esxi.local:443/ticket/t123");

        let n = build_novnc_url("https://kvm.local:6080", "websockify", Some("secret=="));
        assert_eq!(
            n.ws_url,
            "wss://kvm.local:6080/websockify?vncticket=secret%3D%3D"
        );
    }
}
