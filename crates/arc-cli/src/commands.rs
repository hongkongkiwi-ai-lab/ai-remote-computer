//! Command implementations.

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_core::backend::{BackendRegistry, Endpoint};
use arc_core::coords::Rect;
use arc_core::{GridSpec, ImageFormat, Protocol, ScreenshotOptions, SecretString, SessionManager};
use arc_server::{Agent, App, ArcMcp, AuditLog, Tokens};
use arc_store::{Device, DeviceStore, MasterKey};
use rmcp::ServiceExt;

use crate::config;
use crate::{DevicesCommand, ScreenshotArgs, ServeArgs};

/// Builds the backend registry with every protocol enabled in this build.
pub fn backends() -> Arc<BackendRegistry> {
    let mut registry = BackendRegistry::new();
    // VNC and macOS Screen Sharing share the RFB client.
    registry.register(Arc::new(arc_backend_vnc::VncFactory), &[Protocol::Ard]);
    registry.register(Arc::new(arc_backend_rdp::RdpFactory), &[]);
    #[cfg(feature = "rustdesk")]
    registry.register(Arc::new(arc_backend_rustdesk::RustdeskFactory), &[]);
    registry.register(Arc::new(arc_ssh::SshFactory), &[]);
    #[cfg(feature = "android")]
    registry.register(Arc::new(arc_backend_android::AndroidFactory), &[]);
    #[cfg(feature = "cdp")]
    registry.register(Arc::new(arc_backend_cdp::CdpFactory), &[]);
    #[cfg(feature = "winrm")]
    registry.register(Arc::new(arc_backend_winrm::WinrmFactory), &[]);
    #[cfg(feature = "console")]
    registry.register(Arc::new(arc_backend_console::ConsoleFactory), &[]);
    Arc::new(registry)
}

pub async fn serve(args: ServeArgs) -> Result<(), String> {
    let http_addr = args.resolve_http_addr()?;
    let config = config::Config::load(args.config.as_deref())?;
    let mut tokens =
        Tokens::from_entries(&config.tokens).map_err(|error| format!("configuration: {error}"))?;
    tokens.extend(Tokens::from_pairs(&args.tokens)?);
    if let Some(api_key) = args
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        tokens.extend(Tokens::from_pairs(&[format!("{}={api_key}", args.agent)])?);
    }
    if let Some(source) = &config.source {
        tracing::info!(config = %source.display(), agents = config.policy.agents.len(), "policy loaded");
    }
    let devices = Arc::new(DeviceStore::open_default().map_err(|error| error.to_string())?);
    let sessions = Arc::new(SessionManager::new(backends()).with_limits(
        args.max_sessions.max(1),
        arc_core::session::DEFAULT_CONNECT_TIMEOUT,
        arc_core::session::DEFAULT_MAX_RECONNECTS,
    ));
    let config_dir = arc_store::config_dir().map_err(|error| error.to_string())?;
    let mut app = App::new(sessions.clone(), devices, Arc::new(config.policy))
        .with_files_dir(
            args.files_dir
                .unwrap_or_else(|| config_dir.join("transfer")),
        )
        .with_recordings_dir(
            args.recordings_dir
                .unwrap_or_else(|| config_dir.join("recordings")),
        );
    if let Some(path) = &args.tesseract
        && !path.is_file()
    {
        return Err(format!("--tesseract {}: not a file", path.display()));
    }
    let ocr = if args.no_ocr {
        None
    } else {
        args.tesseract
            .map(arc_ocr::Tesseract::from_path)
            .or_else(arc_ocr::Tesseract::detect)
    };
    if let Some(engine) = ocr {
        app = app.with_ocr(Arc::new(engine));
    } else {
        tracing::info!(
            "no OCR engine: find_text, click_text and wait_for_text are unavailable (install tesseract)"
        );
    }
    if !args.no_audit {
        let path = args
            .audit_file
            .clone()
            .unwrap_or_else(|| config_dir.join("audit.log"));
        match AuditLog::open(&path).await {
            Ok(audit) => {
                tracing::info!(path = %path.display(), "audit log");
                app = app.with_audit(audit);
            }
            Err(error) => {
                return Err(format!(
                    "cannot open the audit log {}: {error}; pass --audit-file FILE, or --no-audit to run without an audit log",
                    path.display()
                ));
            }
        }
    }
    let app = Arc::new(app);

    match http_addr {
        Some(address) => {
            if tokens.is_empty() && !address.ip().is_loopback() {
                return Err(format!(
                    "refusing to listen on {address} without tokens: pass --token agent=secret, --api-key SECRET (or MCP_API_KEY), or list [[tokens]] in the config so only known agents can connect"
                ));
            }
            if tokens.is_empty() {
                tracing::warn!(
                    "no tokens configured: loopback HTTP requests run as agent \"anonymous\" without authentication"
                );
            }
            let router = arc_server::router(app, Arc::new(tokens), args.rate_limit);
            let listener = tokio::net::TcpListener::bind(address)
                .await
                .map_err(|error| format!("cannot listen on {address}: {error}"))?;
            tracing::info!(%address, "HTTP server listening: MCP at /mcp and /mcp/{{agent}}, REST under /api, health at /health and /healthz");
            axum::serve(listener, router)
                .with_graceful_shutdown(shutdown_signal())
                .await
                .map_err(|error| format!("HTTP server: {error}"))?;
        }
        None => {
            let handler = ArcMcp::new(app, Agent::new(args.agent));
            let service = handler
                .serve(rmcp::transport::stdio())
                .await
                .map_err(|error| format!("MCP stdio transport: {error}"))?;
            if let Err(error) = service.waiting().await {
                tracing::debug!(%error, "MCP stdio session ended");
            }
        }
    }
    sessions.close_all().await;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}

fn parse_options(pairs: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut options = BTreeMap::new();
    for pair in pairs {
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| format!("option {pair:?} must be written as KEY=VALUE"))?;
        if key.trim().is_empty() {
            return Err(format!("option {pair:?} has an empty key"));
        }
        options.insert(key.trim().to_string(), value.trim().to_string());
    }
    Ok(options)
}

/// Reads the password from stdin, from an environment variable or from a prompt.
fn read_password(
    stdin_flag: bool,
    env_var: Option<&str>,
    allow_prompt: bool,
) -> Result<Option<SecretString>, String> {
    if stdin_flag {
        let mut secret = String::new();
        std::io::stdin()
            .read_to_string(&mut secret)
            .map_err(|error| format!("cannot read the password from stdin: {error}"))?;
        let trimmed = secret.trim_end_matches(['\r', '\n']).to_string();
        secret.clear();
        return Ok(Some(SecretString::new(trimmed)));
    }
    if let Some(name) = env_var {
        return match std::env::var(name) {
            Ok(value) => Ok(Some(SecretString::new(value))),
            Err(_) => Err(format!("environment variable {name} is not set")),
        };
    }
    if allow_prompt && std::io::stdin().is_terminal() {
        let value = rpassword::prompt_password("Password (hidden; empty for none): ")
            .map_err(|error| format!("cannot read the password: {error}"))?;
        return Ok((!value.is_empty()).then(|| SecretString::new(value)));
    }
    Ok(None)
}

fn endpoint_from_options(
    protocol: Protocol,
    host: &str,
    port: Option<u16>,
    username: Option<String>,
    password: Option<SecretString>,
    options: BTreeMap<String, String>,
) -> Result<Endpoint, String> {
    let endpoint = Endpoint {
        protocol,
        host: host.trim().to_string(),
        port,
        username,
        password,
        options,
    };
    endpoint.validate().map_err(|error| error.to_string())?;
    Ok(endpoint)
}

fn options_for(
    protocol: Protocol,
    server: Option<&str>,
) -> Result<BTreeMap<String, String>, String> {
    let mut options = BTreeMap::new();
    if protocol == Protocol::Rustdesk {
        let server =
            server.ok_or("rustdesk devices need --server HOST:PORT (the rendezvous server)")?;
        options.insert("server".into(), server.to_string());
    }
    Ok(options)
}

fn open_store() -> Result<DeviceStore, String> {
    DeviceStore::open_default().map_err(|error| error.to_string())
}

fn print_summary(summary: &arc_store::DeviceSummary) {
    let user = summary
        .username
        .as_deref()
        .map(|user| format!("{user}@"))
        .unwrap_or_default();
    println!(
        "{}  {}  {}{}{}",
        summary.name,
        summary.protocol,
        user,
        summary.host,
        summary
            .port
            .map(|port| format!(":{port}"))
            .unwrap_or_default()
    );
    if !summary.tags.is_empty() {
        println!("    tags: {}", summary.tags.join(", "));
    }
}

pub async fn devices(command: DevicesCommand) -> Result<(), String> {
    match command {
        DevicesCommand::Add {
            name,
            protocol,
            host,
            port,
            username,
            password_stdin,
            password_env,
            options: pairs,
            tag,
            notes,
        } => {
            let mut options = options_for(protocol, None)?;
            options.extend(parse_options(&pairs)?);
            let password = read_password(password_stdin, password_env.as_deref(), true)?;
            let endpoint =
                endpoint_from_options(protocol, &host, port, username, password, options)?;
            let mut device = Device::new(name, endpoint).map_err(|error| error.to_string())?;
            device.tags = tag;
            device.notes = notes.filter(|notes| !notes.trim().is_empty());
            let summary = device.summary();
            let mut store = open_store()?;
            store.upsert(device).map_err(|error| error.to_string())?;
            println!(
                "saved device {} in {}",
                summary.name,
                store.path().display()
            );
        }
        DevicesCommand::List { json } => {
            let store = open_store()?;
            let devices = store.list();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&devices).map_err(|error| error.to_string())?
                );
            } else if devices.is_empty() {
                println!(
                    "no devices saved; add one with: arc devices add NAME --protocol vnc --host HOST"
                );
            } else {
                for summary in &devices {
                    print_summary(summary);
                }
            }
        }
        DevicesCommand::Show { name } => {
            let store = open_store()?;
            let device = store.get(&name).map_err(|error| error.to_string())?;
            print_summary(&device.summary());
            if let Some(notes) = &device.notes {
                println!("    notes: {notes}");
            }
            for (key, value) in &device.endpoint.options {
                println!("    {key}: {value}");
            }
        }
        DevicesCommand::Remove { name } => {
            let mut store = open_store()?;
            if store.remove(&name).map_err(|error| error.to_string())? {
                println!("removed device {name}");
            } else {
                return Err(format!("device {name} is not saved"));
            }
        }
    }
    Ok(())
}

fn format_from(args: &ScreenshotArgs) -> Result<ImageFormat, String> {
    Ok(match args.format.as_deref() {
        Some("jpeg") | Some("jpg") => ImageFormat::Jpeg,
        Some("png") => ImageFormat::Png,
        None if args.out.extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg")
        }) =>
        {
            ImageFormat::Jpeg
        }
        None => ImageFormat::Png,
        Some(other) => return Err(format!("unknown image format {other:?}; use png or jpeg")),
    })
}

pub async fn screenshot(args: ScreenshotArgs) -> Result<(), String> {
    args.validate()?;
    let format = format_from(&args)?;
    let endpoint = match (&args.device, &args.host) {
        (Some(name), _) => open_store()?
            .endpoint(name)
            .map_err(|error| error.to_string())?,
        (None, Some(host)) => {
            let protocol = args.protocol.ok_or("--protocol is required with --host")?;
            let options = options_for(protocol, args.server.as_deref())?;
            let password = read_password(args.password_stdin, None, true)?;
            endpoint_from_options(
                protocol,
                host,
                args.port,
                args.username.clone(),
                password,
                options,
            )?
        }
        (None, None) => return Err("pass --device NAME or --host HOST".into()),
    };
    let sessions = SessionManager::new(backends()).with_limits(
        1,
        arc_core::session::DEFAULT_CONNECT_TIMEOUT,
        0,
    );
    let session = sessions
        .connect(endpoint)
        .await
        .map_err(|error| error.to_string())?;
    // Give the desktop a moment to finish drawing (logon screens, session start).
    let _ = session.wait_for_change(Duration::from_secs(2), None).await;
    session
        .settle(Duration::from_millis(400), Duration::from_secs(3))
        .await;
    let crop = match &args.crop {
        Some(text) => {
            let [x, y, width, height] = arc_core::coords::parse_numbers::<4>(text, "crop")
                .map_err(|error| error.to_string())?;
            Some(Rect::new(x, y, width, height).map_err(|error| error.to_string())?)
        }
        None => None,
    };
    let grid = match &args.grid {
        Some(text) => {
            let [cols, rows] = arc_core::coords::parse_numbers::<2>(text, "grid")
                .map_err(|error| error.to_string())?;
            Some(GridSpec { cols, rows })
        }
        None => None,
    };
    let options = ScreenshotOptions {
        max_width: args.max_width,
        format,
        jpeg_quality: 85,
        crop,
        grid,
        if_changed_since: None,
        refresh: true,
        display: args.display,
        changed_since: None,
    };
    let capture = session.screenshot(&options).await;
    session.close().await;
    let image = match capture.map_err(|error| error.to_string())? {
        arc_core::Capture::Image(image) => image,
        arc_core::Capture::Unchanged { .. } => unreachable!("no change filter was requested"),
    };
    write_file(&args.out, &image.data)?;
    println!(
        "wrote {} ({}x{} from a {}x{} display, generation {})",
        args.out.display(),
        image.width,
        image.height,
        image.frame.width,
        image.frame.height,
        image.frame.generation
    );
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

fn resolve(target: &str, protocol: Protocol) -> Result<SocketAddr, String> {
    let default_port = protocol.default_port().unwrap_or(5900);
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse()
                .map_err(|_| format!("invalid port in {target:?}"))?,
        ),
        None => (target, default_port),
    };
    use std::net::ToSocketAddrs;
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {host:?}: {error}"))?
        .next()
        .ok_or_else(|| format!("cannot resolve {host:?}"))?;
    Ok(address)
}

fn security_name(kind: u8) -> &'static str {
    match kind {
        1 => "none",
        2 => "VNC authentication (password)",
        5 => "RSA-AES",
        6 => "RSA-AES without session encryption",
        13 => "RSA-AES two-step",
        16 => "Tight",
        18 => "TLS without server authentication (anonymous)",
        19 => "VeNCrypt (sub-types carry the authentication)",
        22 => "XVP",
        30 => "Apple Remote Desktop (Diffie-Hellman, user + password)",
        33 => "Apple RSA (credentials or SRP sealed to the Mac's RSA key)",
        35 => "Apple Kerberos (GSS-API)",
        36 => "Apple SRP (user + password)",
        113 => "MSLogon",
        129 => "RSA-AES-256",
        130 => "RSA-AES-256 without session encryption",
        133 => "RSA-AES-256 two-step",
        _ => "unknown",
    }
}

/// Selected protocol of an X.224 negotiation response (MS-RDPBCGR 2.2.1.2).
fn rdp_protocol_name(selected: u32) -> &'static str {
    match selected {
        0 => "standard RDP security (no TLS)",
        1 => "TLS",
        2 => "CredSSP / NLA",
        4 => "RDSTLS",
        8 => "CredSSP / NLA with early user authorization",
        _ => "unknown",
    }
}

/// Why an X.224 negotiation failure refused the requested protocols
/// (MS-RDPBCGR 2.2.1.2, `RDP_NEG_FAILURE`).
fn rdp_negotiation_failure(code: u32) -> &'static str {
    match code {
        1 => "the server requires TLS",
        2 => "the server does not allow TLS",
        3 => "the server has no certificate for TLS",
        4 => "inconsistent negotiation flags",
        5 => "the server requires CredSSP / NLA",
        6 => "the server requires TLS with CredSSP / NLA",
        _ => "unknown failure code",
    }
}

/// Asks an RDP server which security protocol it picks for this client. This is
/// the X.224 connection request every RDP client starts with (MS-RDPBCGR 2.2.1.1).
async fn probe_rdp(address: SocketAddr) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(address),
    )
    .await
    .map_err(|_| format!("{address}: connection timed out"))?
    .map_err(|error| format!("{address}: cannot connect: {error}"))?;
    // TPKT header, X.224 connection request, negotiation request for TLS, CredSSP and
    // CredSSP with early user authorization.
    let request = [
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
        0x0b, 0x00, 0x00, 0x00,
    ];
    let _ = stream.write_all(&request).await;
    let mut reply = [0u8; 64];
    let mut len = 0usize;
    // Read the TPKT packet: its header carries the total length.
    let filled = loop {
        let budget = Duration::from_secs(5);
        let got = match tokio::time::timeout(budget, stream.read(&mut reply[len..])).await {
            Ok(Ok(0)) => break len,
            Ok(Ok(n)) => n,
            Ok(Err(error)) => return Err(format!("{address}: not an RDP server ({error})")),
            Err(_) => {
                return Err(format!(
                    "{address}: timed out waiting for the X.224 response"
                ));
            }
        };
        len += got;
        if len >= 4 && reply[0] == 3 && usize::from(u16::from_be_bytes([reply[2], reply[3]])) <= len
        {
            break len;
        }
        if len == reply.len() {
            break len;
        }
    };
    let reply = &reply[..filled];
    if reply.len() < 11 || reply[0] != 0x03 || reply[5] != 0xd0 {
        return Err(format!(
            "{address}: not an RDP server (unexpected X.224 reply {reply:02x?})"
        ));
    }
    if reply[5] == 0xf0 || reply[5] == 0xd1 || reply.len() < 19 {
        return Err(format!(
            "{address}: RDP server without protocol negotiation {reply:02x?}"
        ));
    }
    let negotiation_type = reply[11];
    let selected = u32::from_le_bytes([reply[15], reply[16], reply[17], reply[18]]);
    match negotiation_type {
        // RDP_NEG_RSP: the server picked one of the requested protocols.
        2 => {
            println!(
                "{address}: RDP server, selected protocol {selected} ({})",
                rdp_protocol_name(selected)
            );
            println!(
                "  client requests: TLS, CredSSP / NLA, CredSSP with early user authorization"
            );
            Ok(())
        }
        // RDP_NEG_FAILURE: `selected` is a failure code, not a protocol.
        3 => Err(format!(
            "{address}: RDP server, refuses the requested protocols: {} ({reply:02x?})",
            rdp_negotiation_failure(selected)
        )),
        _ => Err(format!(
            "{address}: RDP server, unknown negotiation response type {negotiation_type} ({reply:02x?})"
        )),
    }
}

/// Reports what a VNC, Screen Sharing, RDP or SSH server offers before any credentials change hands.
pub async fn probe(target: &str, protocol: Protocol) -> Result<(), String> {
    let address = resolve(target, protocol)?;
    if protocol == Protocol::Rdp {
        return probe_rdp(address).await;
    }
    if protocol == Protocol::Ssh {
        return probe_ssh(address).await;
    }
    if matches!(
        protocol,
        Protocol::Android | Protocol::Cdp | Protocol::Winrm | Protocol::Console
    ) {
        return Err(format!(
            "{address}: arc probe does not support {} devices; use `arc devices test`",
            protocol
        ));
    }
    let connect = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(address),
    )
    .await;
    let mut stream = match connect {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(format!("{address}: cannot connect: {error}")),
        Err(_) => return Err(format!("{address}: connection timed out")),
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut hello = [0u8; 12];
    let greeting =
        match tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut hello)).await {
            Ok(Ok(_)) => String::from_utf8_lossy(&hello).trim_end().to_string(),
            Ok(Err(error)) => return Err(format!("{address}: not an RFB server ({error})")),
            Err(_) => return Err(format!("{address}: timed out waiting for the RFB greeting")),
        };
    stream
        .write_all(b"RFB 003.008\n")
        .await
        .map_err(|error| error.to_string())?;
    let count = stream.read_u8().await.map_err(|error| error.to_string())?;
    if count == 0 {
        return Err(format!(
            "{address}: {greeting}; the server refused the connection"
        ));
    }
    let mut kinds = vec![0u8; usize::from(count.min(64))];
    stream
        .read_exact(&mut kinds)
        .await
        .map_err(|error| error.to_string())?;
    println!("{address}: {greeting}");
    for kind in kinds {
        println!("  security type {kind}: {}", security_name(kind));
    }
    println!(
        "  client supports: {}",
        [1u8, 2, 18, 19, 30, 33, 36]
            .iter()
            .map(|kind| format!("{kind} ({})", security_name(*kind)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Reads the SSH banner from the server without logging in.
async fn probe_ssh(address: SocketAddr) -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let connect = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::TcpStream::connect(address),
    )
    .await;
    let stream = match connect {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(format!("{address}: cannot connect: {error}")),
        Err(_) => return Err(format!("{address}: connection timed out")),
    };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    match tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line)).await {
        Ok(Ok(_)) if line.starts_with("SSH-") => {
            println!("{address}: {}", line.trim_end());
            Ok(())
        }
        Ok(Ok(_)) if line.is_empty() => Err(format!(
            "{address}: connection closed before the SSH banner"
        )),
        Ok(Ok(_)) => Err(format!(
            "{address}: not an SSH server (sent {:?})",
            line.trim_end()
        )),
        Ok(Err(error)) => Err(format!("{address}: not an SSH server ({error})")),
        Err(_) => Err(format!("{address}: timed out waiting for the SSH banner")),
    }
}

/// Moves the master key that is in use now into the OS keychain.
pub fn key_store_in_keychain() -> Result<(), String> {
    let config_dir = arc_store::config_dir().map_err(|error| error.to_string())?;
    let (key, source) = MasterKey::resolve(&config_dir).map_err(|error| error.to_string())?;
    key.store_in_keychain().map_err(|error| error.to_string())?;
    println!(
        "stored the master key from {source} in the OS keychain; set ARC_MASTER_KEY=keychain to use it"
    );
    Ok(())
}

pub async fn doctor() -> Result<(), String> {
    let ok = |what: &str, detail: &str| println!("ok    {what}: {detail}");
    let warn = |what: &str, detail: &str| println!("WARN  {what}: {detail}");
    println!("ai-remote-computer {}", env!("CARGO_PKG_VERSION"));
    let registry = backends();
    ok(
        "backends",
        &registry
            .protocols()
            .map(|protocol| protocol.describe())
            .collect::<Vec<_>>()
            .join("; "),
    );
    match arc_store::config_dir() {
        Ok(dir) => {
            let key = MasterKey::resolve(&dir);
            match key {
                Ok((_, source)) => ok("master key", &source.to_string()),
                Err(error) => warn("master key", &error.to_string()),
            }
            match DeviceStore::open_default() {
                Ok(store) => ok(
                    "device store",
                    &format!(
                        "{} ({} devices)",
                        store.path().display(),
                        store.list().len()
                    ),
                ),
                Err(error) => warn("device store", &error.to_string()),
            }
        }
        Err(error) => warn("configuration directory", &error.to_string()),
    }
    match config::Config::load(None) {
        Ok(config) => match &config.source {
            Some(path) => ok(
                "policy",
                &format!("{} ({} agents)", path.display(), config.policy.agents.len()),
            ),
            None => ok("policy", "no config file; every agent may use every device"),
        },
        Err(error) => warn("policy", &error.to_string()),
    }
    #[cfg(feature = "rustdesk")]
    {
        let headless = std::env::var_os("ARC_RUSTDESK_CLIENT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("headless-client"));
        let found = headless.components().count() > 1 && headless.exists();
        let on_path = !found
            && std::env::var_os("PATH").is_some_and(|path| {
                std::env::split_paths(&path).any(|dir| dir.join(&headless).exists())
            });
        if found || on_path {
            ok("rustdesk sidecar", &headless.display().to_string());
        } else {
            warn(
                "rustdesk sidecar",
                "headless-client not found; set ARC_RUSTDESK_CLIENT to use rustdesk devices",
            );
        }
    }
    Ok(())
}
