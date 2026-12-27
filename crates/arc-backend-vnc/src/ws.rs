//! WebSocket transport for VNC (noVNC / websockify / Proxmox / OpenStack tickets).
//!
//! Supports `ws://` and `wss://` endpoints (either in `host` or enabled via
//! `websocket=true`), optional `path`, `ticket` query parameter, and `origin`
//! header, speaking RFB bytes inside binary WebSocket frames.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use arc_core::error::{Error, Result};
use futures_util::{Sink, Stream};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{ORIGIN, SEC_WEBSOCKET_PROTOCOL};

use crate::tls::{self, Settings, Verify};

/// WebSocket connection parameters derived from an `Endpoint`.
#[derive(Debug, Clone)]
pub struct WsConfig {
    pub url: String,
    pub tls_host: String,
    pub port: u16,
    pub secure: bool,
    pub origin: Option<String>,
}

impl WsConfig {
    /// Parses WebSocket configuration from `host`, `port`, and endpoint options.
    /// Returns `None` for plain TCP RFB endpoints.
    pub(crate) fn from_endpoint(
        host: &str,
        port: u16,
        websocket: Option<&str>,
        path: Option<&str>,
        ticket: Option<&str>,
        origin: Option<&str>,
        tls_mode: tls::Mode,
    ) -> Result<Option<Self>> {
        let explicit_ws = match websocket.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("false" | "off" | "0" | "no") => false,
            Some("true" | "on" | "1" | "yes") => true,
            Some(other) => {
                return Err(Error::InvalidArgument(format!(
                    "unknown vnc websocket option {other:?} (true or false)"
                )));
            }
        };

        let (secure, tls_host, eff_port, base_path) =
            if let Some(rest) = host.strip_prefix("wss://") {
                parse_ws_authority(true, rest, port)?
            } else if let Some(rest) = host.strip_prefix("ws://") {
                parse_ws_authority(false, rest, port)?
            } else if explicit_ws {
                let secure = tls_mode == tls::Mode::Required;
                (
                    secure,
                    host.to_string(),
                    port,
                    path.unwrap_or("/websockify").to_string(),
                )
            } else {
                return Ok(None);
            };

        let scheme = if secure { "wss" } else { "ws" };
        let path_part = match path {
            Some(p) if p.starts_with('/') => p.to_string(),
            Some(p) => format!("/{p}"),
            None => base_path,
        };
        let mut url = format!("{scheme}://{tls_host}:{eff_port}{path_part}");
        if let Some(ticket) = ticket.filter(|t| !t.is_empty()) {
            let sep = if url.contains('?') { '&' } else { '?' };
            let encoded = percent_encode(ticket);
            url.push(sep);
            url.push_str("vncticket=");
            url.push_str(&encoded);
        }

        Ok(Some(Self {
            url,
            tls_host,
            port: eff_port,
            secure,
            origin: origin.map(str::to_string),
        }))
    }
}

fn parse_ws_authority(
    secure: bool,
    rest: &str,
    default_port: u16,
) -> Result<(bool, String, u16, String)> {
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/websockify".to_string()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(parsed) = p.parse::<u16>() {
            (h.to_string(), parsed)
        } else {
            (authority.to_string(), default_port)
        }
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(Error::InvalidArgument(
            "WebSocket URL has empty host".into(),
        ));
    }
    Ok((secure, host, port, path))
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

pub enum MaybeTls {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTls {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTls {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTls::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTls::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Adapts a `WebSocketStream` to byte-stream `AsyncRead` / `AsyncWrite` over binary frames.
pub struct WsStream {
    inner: WebSocketStream<MaybeTls>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(err))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err)));
                }
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    if !data.is_empty() {
                        this.read_buf = data.to_vec();
                        this.read_pos = 0;
                    }
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(
                    Message::Ping(_) | Message::Pong(_) | Message::Text(_) | Message::Frame(_),
                ))) => {
                    // Ignore non-binary frames.
                }
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err)));
            }
            Poll::Ready(Ok(())) => {}
        }
        let msg = Message::Binary(buf.to_vec().into());
        if let Err(err) = Pin::new(&mut this.inner).start_send(msg) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err)));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_flush(cx)
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner)
            .poll_close(cx)
            .map_err(|err| io::Error::new(io::ErrorKind::BrokenPipe, err))
    }
}

/// Connects to a VNC server over WebSocket (`ws://` or `wss://`).
pub(crate) async fn connect(cfg: &WsConfig, tls_settings: Settings) -> Result<WsStream> {
    let tcp = TcpStream::connect((cfg.tls_host.as_str(), cfg.port))
        .await
        .map_err(|e| {
            Error::ConnectionClosed(format!(
                "cannot reach WebSocket {}:{}: {e}",
                cfg.tls_host, cfg.port
            ))
        })?;
    let _ = tcp.set_nodelay(true);

    let transport = if cfg.secure {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_config = match tls_settings.verify {
            Verify::Strict => {
                let mut roots = rustls::RootCertStore::empty();
                let loaded = rustls_native_certs::load_native_certs();
                for cert in loaded.certs {
                    let _ = roots.add(cert);
                }
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| Error::Backend(format!("TLS protocol config: {e}")))?
                    .with_root_certificates(roots)
                    .with_no_client_auth()
            }
            Verify::AcceptUntrusted | Verify::Pin(_) => {
                let verifier = tls::custom_verifier(tls_settings.verify)?;
                rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| Error::Backend(format!("TLS protocol config: {e}")))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            }
        };
        let connector = TlsConnector::from(Arc::new(client_config));
        let server_name = ServerName::try_from(cfg.tls_host.clone()).map_err(|e| {
            Error::InvalidArgument(format!("invalid TLS host {:?}: {e}", cfg.tls_host))
        })?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| Error::ConnectionClosed(format!("WebSocket TLS handshake failed: {e}")))?;
        MaybeTls::Tls(Box::new(tls_stream))
    } else {
        MaybeTls::Plain(tcp)
    };

    let mut req = cfg.url.as_str().into_client_request().map_err(|e| {
        Error::InvalidArgument(format!(
            "invalid WebSocket URL {:?}: {}",
            arc_core::redact_secrets(&cfg.url),
            arc_core::redact_secrets(&e.to_string())
        ))
    })?;
    req.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        "binary"
            .parse()
            .map_err(|_| Error::Backend("invalid header".into()))?,
    );
    if let Some(origin) = &cfg.origin {
        let val = origin.parse().map_err(|e| {
            Error::InvalidArgument(format!("invalid origin header {origin:?}: {e}"))
        })?;
        req.headers_mut().insert(ORIGIN, val);
    }

    let (ws, _resp) = tokio_tungstenite::client_async(req, transport)
        .await
        .map_err(|e| {
            Error::ConnectionClosed(format!(
                "WebSocket upgrade failed: {}",
                arc_core::redact_secrets(&e.to_string())
            ))
        })?;
    Ok(WsStream {
        inner: ws,
        read_buf: Vec::new(),
        read_pos: 0,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_ws_and_wss_urls_with_ticket() {
        let cfg = WsConfig::from_endpoint(
            "wss://pve.example.com:8006/api2/json/nodes/n1/qemu/100/vncwebsocket",
            5900,
            None,
            None,
            Some("PVEVNC:abc/123+xyz"),
            Some("https://pve.example.com"),
            tls::Mode::Auto,
        )
        .unwrap()
        .unwrap();
        assert!(cfg.secure);
        assert_eq!(cfg.tls_host, "pve.example.com");
        assert_eq!(cfg.port, 8006);
        assert!(cfg.url.contains("vncticket=PVEVNC%3Aabc%2F123%2Bxyz"));
        assert_eq!(cfg.origin.as_deref(), Some("https://pve.example.com"));
    }

    #[test]
    fn returns_none_for_plain_tcp() {
        assert!(
            WsConfig::from_endpoint("127.0.0.1", 5900, None, None, None, None, tls::Mode::Auto)
                .unwrap()
                .is_none()
        );
    }
}
