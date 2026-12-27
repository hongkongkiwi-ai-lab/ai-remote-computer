//! Library part of the `arc` command line front end: the commands and the
//! argument types they take, for the `arc` binary and the `arc-devices` UI.

pub mod commands;
pub mod config;

use std::net::SocketAddr;
use std::path::PathBuf;

use arc_core::Protocol;
use clap::{Args, Subcommand};

#[derive(Args)]
pub struct ServeArgs {
    /// Bind the HTTP/REST server and the Streamable HTTP MCP endpoints here, e.g. 127.0.0.1:8787.
    #[arg(long, value_name = "ADDR", conflicts_with_all = ["host", "port"])]
    pub http: Option<SocketAddr>,
    /// Host IP to bind for Streamable HTTP MCP and REST mode (e.g. 127.0.0.1 or 0.0.0.0).
    #[arg(long, value_name = "HOST")]
    pub host: Option<String>,
    /// Port to bind for Streamable HTTP MCP and REST mode (default: 8787 when --host is set).
    #[arg(long, value_name = "PORT")]
    pub port: Option<u16>,
    /// Optional HTTP bearer API key for the default agent (at least 16 characters; also reads MCP_API_KEY).
    #[arg(long, env = "MCP_API_KEY", value_name = "SECRET")]
    pub api_key: Option<String>,
    /// Agent name for the stdio MCP session and `--api-key` HTTP token (used by the policy).
    #[arg(long, default_value = "stdio", value_name = "NAME")]
    pub agent: String,
    /// HTTP bearer token as `agent=secret` (repeatable; at least 16 characters).
    #[arg(long = "token", value_name = "AGENT=SECRET")]
    pub tokens: Vec<String>,
    /// Configuration file with `[agents.*]` policy rules and `[[tokens]]`.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Most sessions open at once.
    #[arg(long, default_value_t = 8, value_name = "N")]
    pub max_sessions: usize,
    /// HTTP requests per agent per minute; 0 turns the limit off.
    #[arg(long, default_value_t = arc_server::DEFAULT_RATE_LIMIT, value_name = "N")]
    pub rate_limit: u32,
    /// The only directory file transfers read from and write to (default: `transfer` in the configuration directory).
    #[arg(long, value_name = "DIR")]
    pub files_dir: Option<PathBuf>,
    /// Parent directory for recordings (default: `recordings` in the configuration directory).
    #[arg(long, value_name = "DIR")]
    pub recordings_dir: Option<PathBuf>,
    /// Write the audit log here (default: `audit.log` in the configuration directory).
    #[arg(long, value_name = "FILE")]
    pub audit_file: Option<PathBuf>,
    /// Do not write an audit log. Otherwise `arc serve` refuses to start when the audit log cannot be opened.
    #[arg(long)]
    pub no_audit: bool,
    /// Use this tesseract binary for OCR; by default it is looked up on PATH.
    #[arg(long, value_name = "PATH")]
    pub tesseract: Option<PathBuf>,
    /// Do not use OCR, even when tesseract is installed.
    #[arg(long)]
    pub no_ocr: bool,
}

impl ServeArgs {
    /// Resolves the HTTP listen address from `--http` or `--host`/`--port`.
    /// Returns `Ok(None)` when none of those flags were provided (stdio mode).
    pub fn resolve_http_addr(&self) -> Result<Option<SocketAddr>, String> {
        if let Some(addr) = self.http {
            return Ok(Some(addr));
        }
        if self.host.is_none() && self.port.is_none() {
            return Ok(None);
        }
        let host = self.host.as_deref().unwrap_or("127.0.0.1");
        let port = self.port.unwrap_or(8787);
        let addr_str = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        addr_str
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|error| format!("invalid --host/--port ({addr_str}): {error}"))
    }
}

#[derive(Subcommand)]
pub enum DevicesCommand {
    /// Save a device. The password is read from stdin (--password-stdin), from an environment variable (--password-env) or from a prompt.
    Add {
        /// Device name used by agents: letters, digits, '-', '_' or '.'.
        name: String,
        /// vnc, ard (macOS Screen Sharing), rdp or rustdesk.
        #[arg(long)]
        protocol: Protocol,
        /// Host name or IP (RustDesk: the remote ID).
        #[arg(long)]
        host: String,
        /// Port; defaults to 5900 for VNC/ARD and 3389 for RDP.
        #[arg(long)]
        port: Option<u16>,
        /// User name (required for RDP, used by macOS Screen Sharing ARD auth, optional for SSH).
        #[arg(long)]
        username: Option<String>,
        /// Read the password from stdin.
        #[arg(long)]
        password_stdin: bool,
        /// Read the password from this environment variable.
        #[arg(long, value_name = "VAR")]
        password_env: Option<String>,
        /// Protocol-specific setting as KEY=VALUE, e.g. security=ard, tls=strict, server=host:21116, width=1280.
        #[arg(long = "option", value_name = "KEY=VALUE")]
        options: Vec<String>,
        /// Tag for grouping.
        #[arg(long)]
        tag: Vec<String>,
        #[arg(long)]
        notes: Option<String>,
    },
    /// List saved devices (without passwords).
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show one device (without its password).
    Show { name: String },
    /// Remove a saved device.
    Remove { name: String },
}

/// Where a one-off screenshot comes from: a saved device or explicit connection settings.
#[derive(Args)]
pub struct ScreenshotArgs {
    /// Saved device name.
    #[arg(long, conflicts_with_all = ["protocol", "host"])]
    pub device: Option<String>,
    #[arg(long, requires = "host")]
    pub protocol: Option<Protocol>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long)]
    pub port: Option<u16>,
    #[arg(long)]
    pub username: Option<String>,
    /// Read the password from stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// RustDesk rendezvous server (`host:port`).
    #[arg(long, requires = "host")]
    pub server: Option<String>,
    /// Output file; the extension picks PNG or JPEG unless --format is given.
    #[arg(long, default_value = "screenshot.png")]
    pub out: PathBuf,
    /// Downscale to at most this width.
    #[arg(long)]
    pub max_width: Option<u32>,
    /// png or jpeg.
    #[arg(long)]
    pub format: Option<String>,
    /// Crop as x,y,width,height in remote pixels.
    #[arg(long, value_name = "X,Y,W,H")]
    pub crop: Option<String>,
    /// Draw a reference grid with this many columns,rows.
    #[arg(long, value_name = "COLS,ROWS")]
    pub grid: Option<String>,
    /// Only this display, as listed by the session (RDP and multi-head VNC servers can have several).
    #[arg(long)]
    pub display: Option<u32>,
}

impl ScreenshotArgs {
    /// Validates option combinations; returns the first problem.
    fn validate(&self) -> Result<(), String> {
        if self.device.is_none() && self.host.is_none() {
            return Err("pass --device NAME or --host HOST (with --protocol)".into());
        }
        if self.device.is_none() && self.protocol.is_none() {
            return Err("--host needs --protocol (vnc, ard, rdp, rustdesk, ssh or android)".into());
        }
        if self
            .format
            .as_deref()
            .is_some_and(|format| !matches!(format, "png" | "jpeg" | "jpg"))
        {
            return Err("--format must be png or jpeg".into());
        }
        Ok(())
    }
}
