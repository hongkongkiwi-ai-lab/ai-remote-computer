//! Live end-to-end tests for `arc-backend-console` (`novnc`, `proxmox`,
//! `vsphere`, and `guacamole`).
//!
//! Run `novnc` and `proxmox` against a live VNC server (such as the repo's
//! `tests/fixtures/vnc` Docker fixture):
//!
//! ```sh
//! ARC_TEST_VNC=127.0.0.1:5901 ARC_TEST_VNC_PASSWORD=vncpass \
//!   cargo test -p arc-backend-console --test live_console -- --ignored --nocapture
//! ```
//!
//! Optionally run against real Guacamole or vSphere WebMKS endpoints by setting:
//! - `ARC_TEST_GUACAMOLE`, `ARC_TEST_GUACAMOLE_TOKEN`, `ARC_TEST_GUACAMOLE_CONNECTION_ID`
//! - `ARC_TEST_VSPHERE`, `ARC_TEST_VSPHERE_TICKET`

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_backend_console::ConsoleFactory;
use arc_core::backend::BackendRegistry;
use arc_core::input::{Command, InputOptions};
use arc_core::{
    Capture, Endpoint, Frame, Protocol, ScreenshotOptions, SecretString, SessionHandle,
    SessionManager, SessionState,
};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;

fn sample_colours(frame: &Frame) -> usize {
    (0..frame.width)
        .step_by(37)
        .flat_map(|x| (0..frame.height).step_by(23).map(move |y| (x, y)))
        .filter_map(|(x, y)| frame.pixel(x, y))
        .map(|p| [p[0], p[1], p[2]])
        .collect::<HashSet<_>>()
        .len()
}

async fn bridge_ws_to_tcp(ws: tokio_tungstenite::WebSocketStream<TcpStream>, target: String) {
    let Ok(tcp) = TcpStream::connect(&target).await else {
        return;
    };
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (mut tcp_rx, mut tcp_tx) = tcp.into_split();

    let to_tcp = tokio::spawn(async move {
        while let Some(Ok(msg)) = ws_rx.next().await {
            match msg {
                Message::Binary(b) => {
                    if tcp_tx.write_all(&b).await.is_err() {
                        break;
                    }
                    let _ = tcp_tx.flush().await;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    let to_ws = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tcp_rx.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    let _ = tokio::join!(to_tcp, to_ws);
}

async fn spawn_novnc_proxy(
    vnc_target: String,
    expected_ticket: String,
) -> (
    SocketAddr,
    oneshot::Receiver<String>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (hdr_tx, hdr_rx) = oneshot::channel::<String>();

    let task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let mut hdr_tx = Some(hdr_tx);
        let ws = tokio_tungstenite::accept_hdr_async(
            stream,
            |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
             mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                let uri = req.uri().to_string();
                let origin = req
                    .headers()
                    .get("origin")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                assert!(
                    uri.starts_with("/websockify")
                        && uri.contains(&format!("vncticket={expected_ticket}")),
                    "unexpected noVNC WS URI: {uri}"
                );
                assert!(
                    !origin.is_empty(),
                    "expected Origin header on noVNC upgrade"
                );
                if let Some(proto) = req.headers().get("sec-websocket-protocol") {
                    resp.headers_mut()
                        .insert("sec-websocket-protocol", proto.clone());
                }
                if let Some(tx) = hdr_tx.take() {
                    let _ = tx.send(format!("{uri}|{origin}"));
                }
                Ok(resp)
            },
        )
        .await
        .expect("accept ws");
        bridge_ws_to_tcp(ws, vnc_target).await;
    });

    (addr, hdr_rx, task)
}

async fn spawn_proxmox_server(
    vnc_target: String,
    expected_token: String,
    vnc_password: String,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let vnc_port: u16 = vnc_target
        .rsplit_once(':')
        .expect("host:port")
        .1
        .parse()
        .expect("port");

    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let vnc_target = vnc_target.clone();
            let expected_token = expected_token.clone();
            let vnc_password = vnc_password.clone();

            tokio::spawn(async move {
                let mut peek = vec![0u8; 4096];
                let Ok(n) = stream.peek(&mut peek).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let head = String::from_utf8_lossy(&peek[..n]);
                if head.starts_with("POST ") {
                    let mut req_buf = vec![0u8; 8192];
                    let Ok(rn) = stream.read(&mut req_buf).await else {
                        return;
                    };
                    let req_text = String::from_utf8_lossy(&req_buf[..rn]);
                    assert!(
                        req_text.contains("/api2/json/nodes/pve1/qemu/101/vncproxy"),
                        "unexpected Proxmox POST: {req_text}"
                    );
                    assert!(
                        req_text.to_ascii_lowercase().contains(&format!(
                            "authorization: pveapitoken={}",
                            expected_token.to_ascii_lowercase()
                        )),
                        "missing/invalid PVEAPIToken header: {req_text}"
                    );
                    let body = serde_json::json!({
                        "data": {
                            "ticket": vnc_password,
                            "port": vnc_port,
                        }
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
                } else if head.starts_with("GET ") {
                    let ws = tokio_tungstenite::accept_hdr_async(
                        stream,
                        |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                         mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                            let uri = req.uri().to_string();
                            assert!(
                                uri.starts_with("/api2/json/nodes/pve1/qemu/101/vncwebsocket")
                                    && uri.contains(&format!("port={vnc_port}")),
                                "unexpected Proxmox WS URI: {uri}"
                            );
                            if let Some(proto) = req.headers().get("sec-websocket-protocol") {
                                resp.headers_mut()
                                    .insert("sec-websocket-protocol", proto.clone());
                            }
                            Ok(resp)
                        },
                    )
                    .await;
                    if let Ok(ws) = ws {
                        bridge_ws_to_tcp(ws, vnc_target).await;
                    }
                }
            });
        }
    });
    (addr, task)
}

async fn wait_for_desktop_frame(session: &SessionHandle) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut last_colours = 0;
    loop {
        let cap = session
            .screenshot(&ScreenshotOptions::default())
            .await
            .expect("screenshot");
        if let Capture::Image(img) = cap {
            last_colours = sample_colours(&img.frame);
            if last_colours > 1 {
                return last_colours;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "desktop never painted multiple colours (last={last_colours})"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[tokio::test]
#[ignore = "requires ARC_TEST_VNC and ARC_TEST_VNC_PASSWORD"]
async fn novnc_live_over_websocket_proxy() {
    let Ok(vnc_target) = std::env::var("ARC_TEST_VNC") else {
        eprintln!("ARC_TEST_VNC not set, skipping");
        return;
    };
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_else(|_| "vncpass".into());

    let (addr, hdr_rx, proxy_task) = spawn_novnc_proxy(vnc_target, password.clone()).await;

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(ConsoleFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let mut endpoint = Endpoint::new(Protocol::Console, format!("http://{addr}"));
    endpoint.options.insert("provider".into(), "novnc".into());
    endpoint
        .options
        .insert("ws-path".into(), "/websockify".into());
    endpoint.options.insert("ticket".into(), password);

    let session = sessions.connect(endpoint).await.expect("connect noVNC");
    assert_eq!(session.state(), SessionState::Connected);

    let seen_hdr = hdr_rx.await.expect("received upgrade header");
    assert!(seen_hdr.contains("/websockify"));

    let colours = wait_for_desktop_frame(&session).await;
    assert!(colours > 1, "expected multi-colour desktop over noVNC");

    session
        .input(&[Command::Move { x: 40, y: 40 }], &InputOptions::default())
        .await
        .expect("mouse move over noVNC");

    let _ = sessions.close(&session.id).await;
    proxy_task.abort();
}

#[tokio::test]
#[ignore = "requires ARC_TEST_VNC and ARC_TEST_VNC_PASSWORD"]
async fn proxmox_live_ticket_and_websocket_proxy() {
    let Ok(vnc_target) = std::env::var("ARC_TEST_VNC") else {
        eprintln!("ARC_TEST_VNC not set, skipping");
        return;
    };
    let password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_else(|_| "vncpass".into());
    let token = "root@pam!arc=test-secret-token".to_string();

    let (addr, server_task) = spawn_proxmox_server(vnc_target, token.clone(), password).await;

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(ConsoleFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let mut endpoint = Endpoint::new(Protocol::Console, format!("http://{addr}"));
    endpoint.options.insert("provider".into(), "proxmox".into());
    endpoint.options.insert("node".into(), "pve1".into());
    endpoint.options.insert("vmid".into(), "101".into());
    endpoint.options.insert("api_token".into(), token);

    let session = sessions.connect(endpoint).await.expect("connect Proxmox");
    assert_eq!(session.state(), SessionState::Connected);

    let colours = wait_for_desktop_frame(&session).await;
    assert!(colours > 1, "expected multi-colour desktop over Proxmox WS");

    let _ = sessions.close(&session.id).await;
    server_task.abort();
}

async fn spawn_guacd_ws_bridge(
    guacd_addr: String,
    vnc_host: String,
    vnc_port: String,
    vnc_password: String,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    fn encode_guac(opcode: &str, args: &[&str]) -> String {
        let mut out = format!("{}.{}", opcode.chars().count(), opcode);
        for arg in args {
            out.push_str(&format!(",{}.{}", arg.chars().count(), arg));
        }
        out.push(';');
        out
    }

    async fn read_instruction(
        reader: &mut (impl AsyncReadExt + Unpin),
        buf: &mut Vec<u8>,
    ) -> std::io::Result<Option<(String, Vec<String>)>> {
        let mut tmp = [0u8; 4096];
        loop {
            if let Some((end, elems)) = parse_one(buf) {
                buf.drain(..end);
                if let Some((opcode, rest)) = elems.split_first() {
                    return Ok(Some((opcode.clone(), rest.to_vec())));
                }
            }
            let n = reader.read(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn parse_one(buf: &[u8]) -> Option<(usize, Vec<String>)> {
        let mut elems = Vec::new();
        let mut pos = 0;
        loop {
            let dot_rel = buf[pos..].iter().position(|&b| b == b'.')?;
            let len_str = std::str::from_utf8(&buf[pos..pos + dot_rel]).ok()?;
            let char_len: usize = len_str.parse().ok()?;
            let val_start = pos + dot_rel + 1;
            let tail = std::str::from_utf8(&buf[val_start..]).ok()?;
            let mut val_end = val_start;
            let mut count = 0;
            for ch in tail.chars() {
                if count == char_len {
                    break;
                }
                val_end += ch.len_utf8();
                count += 1;
            }
            if count < char_len || val_end >= buf.len() {
                return None;
            }
            let delim = buf[val_end];
            elems.push(String::from_utf8_lossy(&buf[val_start..val_end]).into_owned());
            pos = val_end + 1;
            if delim == b';' {
                return Some((pos, elems));
            }
            if delim != b',' {
                return None;
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let task = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let ws = tokio_tungstenite::accept_hdr_async(
            stream,
            |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
             mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                let uri = req.uri().to_string();
                assert!(
                    uri.starts_with("/guacamole/websocket-tunnel"),
                    "unexpected guacamole WS URI: {uri}"
                );
                if let Some(proto) = req.headers().get("sec-websocket-protocol") {
                    resp.headers_mut()
                        .insert("sec-websocket-protocol", proto.clone());
                }
                Ok(resp)
            },
        )
        .await
        .expect("accept guacamole WS");

        let guacd = TcpStream::connect(&guacd_addr)
            .await
            .expect("connect guacd");
        let (mut gr, mut gw) = guacd.into_split();
        let mut gbuf = Vec::new();

        // Perform guacd VNC handshake.
        gw.write_all(encode_guac("select", &["vnc"]).as_bytes())
            .await
            .expect("send select");
        gw.flush().await.expect("flush select");

        let (op, args) = read_instruction(&mut gr, &mut gbuf)
            .await
            .expect("read args")
            .expect("args instruction");
        assert_eq!(op, "args", "expected args from guacd, got {op}");

        let setup = [
            encode_guac("size", &["1024", "768", "96"]),
            encode_guac("audio", &[]),
            encode_guac("video", &[]),
            encode_guac("image", &["image/png"]),
        ];
        for msg in &setup {
            gw.write_all(msg.as_bytes()).await.expect("send setup");
        }

        let values: Vec<String> = args
            .iter()
            .map(|name| match name.as_str() {
                "hostname" => vnc_host.clone(),
                "port" => vnc_port.clone(),
                "password" => vnc_password.clone(),
                _ => String::new(),
            })
            .collect();
        let val_refs: Vec<&str> = values.iter().map(String::as_str).collect();
        gw.write_all(encode_guac("connect", &val_refs).as_bytes())
            .await
            .expect("send connect");
        gw.flush().await.expect("flush connect");

        let (ready_op, _ready_args) = read_instruction(&mut gr, &mut gbuf)
            .await
            .expect("read ready")
            .expect("ready instruction");
        assert_eq!(
            ready_op, "ready",
            "expected ready from guacd, got {ready_op}"
        );

        let (mut ws_sink, mut ws_stream) = ws.split();
        let to_ws = tokio::spawn(async move {
            let mut tmp = [0u8; 8192];
            loop {
                while let Some((end, _)) = parse_one(&gbuf) {
                    let raw = String::from_utf8_lossy(&gbuf[..end]).into_owned();
                    gbuf.drain(..end);
                    if ws_sink.send(Message::Text(raw.into())).await.is_err() {
                        return;
                    }
                }
                match gr.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => gbuf.extend_from_slice(&tmp[..n]),
                }
            }
        });
        let to_guacd = tokio::spawn(async move {
            while let Some(Ok(msg)) = ws_stream.next().await {
                match msg {
                    Message::Text(t) => {
                        if gw.write_all(t.as_bytes()).await.is_err() {
                            break;
                        }
                        if gw.flush().await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        });
        let _ = tokio::join!(to_ws, to_guacd);
    });
    (addr, task)
}

#[tokio::test]
#[ignore = "requires ARC_TEST_GUACD, ARC_TEST_GUACD_VNC_HOST, ARC_TEST_VNC_PASSWORD"]
async fn guacamole_live_over_guacd() {
    let Ok(guacd_addr) = std::env::var("ARC_TEST_GUACD") else {
        eprintln!("ARC_TEST_GUACD not set, skipping");
        return;
    };
    let vnc_host =
        std::env::var("ARC_TEST_GUACD_VNC_HOST").unwrap_or_else(|_| "arc-test-vnc".into());
    let vnc_port = std::env::var("ARC_TEST_GUACD_VNC_PORT").unwrap_or_else(|_| "5900".into());
    let vnc_password = std::env::var("ARC_TEST_VNC_PASSWORD").unwrap_or_else(|_| "vncpass".into());

    let (addr, bridge_task) =
        spawn_guacd_ws_bridge(guacd_addr, vnc_host, vnc_port, vnc_password).await;

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(ConsoleFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let mut endpoint = Endpoint::new(Protocol::Console, format!("http://{addr}"));
    endpoint
        .options
        .insert("provider".into(), "guacamole".into());
    endpoint
        .options
        .insert("auth_token".into(), "test-token".into());
    endpoint.options.insert("connection_id".into(), "1".into());

    let session = sessions
        .connect(endpoint)
        .await
        .expect("connect Guacamole over guacd");
    assert_eq!(session.state(), SessionState::Connected);

    let colours = wait_for_desktop_frame(&session).await;
    assert!(colours > 1, "expected multi-colour desktop over guacd");

    let _ = sessions.close(&session.id).await;
    bridge_task.abort();
}

#[tokio::test]
#[ignore = "requires ARC_TEST_GUACAMOLE, ARC_TEST_GUACAMOLE_TOKEN, ARC_TEST_GUACAMOLE_CONNECTION_ID"]
async fn guacamole_live_tunnel_env() {
    let Ok(url) = std::env::var("ARC_TEST_GUACAMOLE") else {
        eprintln!("ARC_TEST_GUACAMOLE not set, skipping");
        return;
    };
    let token = std::env::var("ARC_TEST_GUACAMOLE_TOKEN").expect("ARC_TEST_GUACAMOLE_TOKEN");
    let conn_id = std::env::var("ARC_TEST_GUACAMOLE_CONNECTION_ID")
        .expect("ARC_TEST_GUACAMOLE_CONNECTION_ID");
    let data_source =
        std::env::var("ARC_TEST_GUACAMOLE_DATA_SOURCE").unwrap_or_else(|_| "postgresql".into());

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(ConsoleFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let mut endpoint = Endpoint::new(Protocol::Console, url);
    endpoint
        .options
        .insert("provider".into(), "guacamole".into());
    endpoint.options.insert("auth_token".into(), token);
    endpoint.options.insert("connection_id".into(), conn_id);
    endpoint.options.insert("data_source".into(), data_source);

    let session = sessions.connect(endpoint).await.expect("connect Guacamole");
    assert_eq!(session.state(), SessionState::Connected);
    let colours = wait_for_desktop_frame(&session).await;
    assert!(colours > 1, "expected multi-colour desktop over Guacamole");
    let _ = sessions.close(&session.id).await;
}

#[tokio::test]
#[ignore = "requires ARC_TEST_VSPHERE and ARC_TEST_VSPHERE_TICKET"]
async fn vsphere_live_endpoint_env() {
    let Ok(host) = std::env::var("ARC_TEST_VSPHERE") else {
        eprintln!("ARC_TEST_VSPHERE not set, skipping");
        return;
    };
    let ticket = std::env::var("ARC_TEST_VSPHERE_TICKET").expect("ARC_TEST_VSPHERE_TICKET");

    let mut registry = BackendRegistry::new();
    registry.register(Arc::new(ConsoleFactory), &[]);
    let sessions = Arc::new(SessionManager::new(Arc::new(registry)));

    let mut endpoint = Endpoint::new(Protocol::Console, host);
    endpoint.options.insert("provider".into(), "vsphere".into());
    endpoint.options.insert("ticket".into(), ticket);
    endpoint
        .options
        .insert("tls-verify".into(), "accept-untrusted".into());
    endpoint.password = Some(SecretString::new("unused"));

    let session = sessions.connect(endpoint).await.expect("connect vSphere");
    assert_eq!(session.state(), SessionState::Connected);
    let colours = wait_for_desktop_frame(&session).await;
    assert!(colours > 1, "expected multi-colour desktop over vSphere");
    let _ = sessions.close(&session.id).await;
}
