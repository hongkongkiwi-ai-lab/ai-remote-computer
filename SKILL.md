---
name: ai-remote-computer
description: Control remote desktops (VNC, macOS Screen Sharing/ARD, Windows RDP, RustDesk, SSH, and optional backends) via the local `arc` CLI and MCP server. Use when an agent needs to inspect screens, send keyboard/mouse input, run OCR text searches, transfer files, or execute SSH commands on remote machines.
license: MIT OR Apache-2.0
---

# ai-remote-computer (`arc`)

Local remote desktop gateway exposing VNC, macOS Screen Sharing (`ard`), Windows RDP (`rdp`), SSH (`ssh`), and optional backends (`rustdesk`, `cdp`, `winrm`, `android`, `console`) over MCP (stdio or Streamable HTTP) and REST.

## Installation

### Homebrew (macOS / Linux)

```sh
brew install hongkongkiwi-ai-lab/tap/arc
```

### Prebuilt Binary

Download the archive for your target from [GitHub Releases](https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases) (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`).

### From Source (Rust 1.94+)

```sh
cargo install --path crates/arc-cli
# Optional backends:
cargo install --path crates/arc-cli --features rustdesk,cdp,winrm,android,console
# Or enable all backends:
cargo install --path crates/arc-cli --features all-backends
```

### Container

```sh
docker run --rm -p 127.0.0.1:8787:8787 \
  -v "$PWD/arc-config:/config" \
  -e MCP_API_KEY=change-me-16-chars-min \
  ghcr.io/hongkongkiwi-ai-lab/ai-remote-computer:latest
```

Optional dependencies on the host: `tesseract` (enables OCR tools) and `ssh`/`scp` (enables `terminal` and `file_transfer`).

## CLI Usage

Global flags: `--log-level <trace|debug|info|warn|error>`, `--proxy <URL>`, `--no-proxy <LIST>`.

### Manage Saved Devices

```sh
# Add a device (password read from prompt, --password-stdin, or --password-env VAR)
printf '%s' "$PASS" | arc devices add mac-mini --protocol ard --host 192.168.1.20 --username admin --password-stdin
printf '%s' "$PASS" | arc devices add win-box --protocol rdp --host 10.0.0.5 --username admin --option tls=strict --password-stdin
printf '%s' "$PASS" | arc devices add nas --protocol vnc --host 192.168.1.10 --option ssh=admin@192.168.1.10 --password-stdin

arc devices list [--json]
arc devices show <name>
arc devices remove <name>
```

An interactive terminal UI (`arc-devices`) is also available when built from `crates/arc-devices`.

### Diagnostics, Probing, and Screenshots

```sh
arc doctor
arc probe 192.168.1.10 --protocol vnc   # vnc | ard | rdp
arc screenshot --device nas --out nas.png --max-width 1280
arc key store-in-keychain               # macOS / Windows
```

### Serve MCP and REST

```sh
# MCP over stdio (default when --http/--host/--port are omitted)
arc serve --agent default

# MCP Streamable HTTP + REST API
arc serve --http 127.0.0.1:8787 --token my-agent=change-me-16-chars-min
# Or with --host / --port / --api-key (or MCP_API_KEY env var)
arc serve --host 127.0.0.1 --port 8787 --api-key change-me-16-chars-min --agent my-agent
```

Key `arc serve` flags: `--config <FILE>`, `--max-sessions <N>` (default `8`), `--rate-limit <N>`, `--files-dir <DIR>`, `--recordings-dir <DIR>`, `--audit-file <FILE>`, `--no-audit`, `--tesseract <PATH>`, `--no-ocr`.

HTTP endpoints: `/mcp`, `/mcp/{agent}`, `/api/*`, `/health`, `/healthz`.

## Environment Variables

| Variable | Purpose |
|---|---|
| `ARC_CONFIG_DIR` | Override config, device store, audit log, and transfer directory |
| `ARC_MASTER_KEY` | Master key source for the encrypted device store (e.g. `keychain`) |
| `MCP_API_KEY` | Bearer token for `--api-key` in HTTP mode (min 16 characters) |
| `MCP_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SOCKS_PROXY` | Outbound proxy URL (overridden by `--proxy`) |
| `NO_PROXY` | Comma-separated proxy bypass list (overridden by `--no-proxy`) |
| `MCP_PROXY_INSECURE` | Set to `1` or `true` to skip TLS verification for MITM/corporate proxies |

## MCP Setup

### Stdio

```json
{
  "mcpServers": {
    "remote-desktop": {
      "command": "arc",
      "args": ["serve", "--agent", "default"]
    }
  }
}
```

### Streamable HTTP

Start `arc serve --http 127.0.0.1:8787 --token default=change-me-16-chars-min`, then point your MCP client to `http://127.0.0.1:8787/mcp` with header `Authorization: Bearer change-me-16-chars-min`.

## MCP Tools

- **Devices & Sessions:** `list_devices`, `open_session`, `list_sessions`, `displays`, `session_history`, `reconnect`, `close_session`, `close_all_sessions`
- **Screen & OCR:** `screenshot` (supports `max_width`, `format`, `crop`, `display`, `changed_since`, `if_changed_since`, `grid`, `find`), `wait_for_screen_change`, `find_text`, `screen_digest`, `click_text`, `wait_for_text`
- **Input & Clipboard:** `input` (mouse/keyboard/hotkey/drag/wheel/type/wait with optional `expect` postconditions and `idempotency_key`), `clipboard`
- **Recording:** `recording_start`, `recording_stop`
- **SSH Companion:** `terminal`, `terminal_start`, `terminal_status`, `terminal_cancel`, `file_transfer`, `file_manage`
