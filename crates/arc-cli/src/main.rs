//! `arc`: the command line front end of ai-remote-computer.
//!
//! Run the MCP server with `arc serve` (stdio for one agent, optionally also
//! HTTP/REST), manage saved devices with `arc devices`, and take one-off
//! screenshots with `arc screenshot`.

use std::process::ExitCode;

use arc_cli::{DevicesCommand, ScreenshotArgs, ServeArgs, commands};
use arc_core::Protocol;
use clap::{Parser, Subcommand};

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
    /// Outbound HTTP/HTTPS/SOCKS proxy URL (overrides MCP_PROXY, HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, SOCKS_PROXY).
    #[arg(long, global = true, value_name = "URL")]
    proxy: Option<String>,
    /// Comma-separated hostnames/CIDRs bypassing the proxy (overrides NO_PROXY).
    #[arg(long, global = true, value_name = "LIST")]
    no_proxy: Option<String>,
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    arc_core::proxy::set_cli_overrides(cli.proxy.as_deref(), cli.no_proxy.as_deref());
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
