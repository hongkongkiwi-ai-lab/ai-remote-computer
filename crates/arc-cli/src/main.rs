//! `arc`: the command line front end of ai-remote-computer.
//!
//! Run the MCP server with `arc serve` (stdio for one agent, optionally also
//! HTTP/REST), manage saved devices with `arc devices`, and take one-off
//! screenshots with `arc screenshot`.

mod commands;
mod config;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use arc_core::Protocol;
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "arc",
    version,
    about = "Remote desktop gateway for AI agents: VNC, macOS Screen Sharing, RDP and RustDesk over MCP and REST"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    /// Log level for stderr (trace, debug, info, warn, error).
    #[arg(long, global = true, default_value = "info")]
    log_level: String,
}

#[derive(Subcommand)]
enum Command {
    /// Run the MCP server on stdio and, with --http, the MCP Streamable HTTP and REST API.
    Serve(ServeArgs),
    /// Add, list, show or remove saved devices.
    Devices {
        #[command(subcommand)]
        command: DevicesCommand,
    },
    /// Capture a single screenshot from a device or an ad-hoc endpoint.
    Screenshot(ScreenshotArgs),
    /// Identify a VNC, macOS Screen Sharing or RDP server: what it offers before any credentials are sent.
    Probe {
        /// `host[:port]`.
        target: String,
        /// vnc, ard or rdp; both VNC and Screen Sharing speak RFB.
        #[arg(long, default_value = "vnc")]
        protocol: Protocol,
    },
    /// Check the configuration, device store and backends.
    Doctor,
    /// Manage the master key of the device store.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
}

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Store the master key that is in use now (key file, environment variable or command) in the OS keychain,
    /// so that ARC_MASTER_KEY=keychain can replace the other sources. macOS and Windows only.
    StoreInKeychain,
}

#[derive(Args)]
pub struct ServeArgs {
    /// Bind the HTTP/REST server and the Streamable HTTP MCP endpoints here, e.g. 127.0.0.1:8787.
    #[arg(long, value_name = "ADDR")]
    pub http: Option<SocketAddr>,
    /// Agent name for the stdio MCP session (used by the policy).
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
        /// User name (required for RDP, used by macOS Screen Sharing ARD auth).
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
            return Err("--host needs --protocol (vnc, ard, rdp or rustdesk)".into());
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_new(&cli.log_level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    // stdout carries the MCP protocol in serve mode; logs always go to stderr.
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    let result = match cli.command {
        Command::Serve(args) => commands::serve(args).await,
        Command::Devices { command } => commands::devices(command).await,
        Command::Screenshot(args) => commands::screenshot(args).await,
        Command::Probe { target, protocol } => commands::probe(&target, protocol).await,
        Command::Doctor => commands::doctor().await,
        Command::Key { command } => match command {
            KeyCommand::StoreInKeychain => commands::key_store_in_keychain(),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            tracing::error!("{message}");
            ExitCode::FAILURE
        }
    }
}
