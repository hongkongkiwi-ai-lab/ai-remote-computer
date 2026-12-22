# ai-remote-computer

`arc` gives AI agents a remote desktop: one MCP server (and REST API) in front of
VNC, macOS Screen Sharing, Windows RDP and RustDesk. The agent lists devices,
opens a session, looks at screenshots, clicks and types, waits for the screen to
change, and closes the session.

- **Multiple protocols, one tool set.** `vnc`, `ard` (macOS Screen Sharing),
  `rdp` and `rustdesk` devices all expose the same MCP tools.
- **Pure Rust core.** VNC, Screen Sharing and RDP are implemented in-process
  (RFB from scratch, RDP through [IronRDP]); no third-party viewer binary.
  RustDesk goes through the optional `headless-client` sidecar.
- **Safe to hand to an agent.** Per-agent device allowlists and capability
  denies, destructive tools marked as such, encrypted device store, bearer
  tokens for HTTP, screenshots downscaled to save tokens.
- **MCP annotations** (`readOnlyHint`, `destructiveHint`, `idempotentHint`) so
  hosts can auto-approve screenshots and gate input.

## Status

Early (0.1). The VNC/Screen Sharing backend is tested live against Xvfb +
x11vnc and against an in-process RFB mock; the RDP backend is tested live
against xrdp 0.10 (see [Testing](#testing)); the RustDesk backend is tested
against a mock that speaks the documented sidecar protocol and still needs a
run against a real target. xrdp 0.9 and older answer the licensing step with a
placeholder certificate that IronRDP refuses; use xrdp 0.10 or newer. See
[Roadmap](#roadmap) for what is missing.

## Install

Requires Rust 1.94 or newer (stable).

```sh
git clone https://github.com/hongkongkiwi-ai-lab/ai-remote-computer
cd ai-remote-computer
cargo install --path crates/arc-cli   # installs the `arc` binary
arc doctor
```

Prebuilt binaries, Homebrew and container images are on the roadmap.

## Quick start

Save a device (the password is prompted for, or read from stdin):

```sh
printf 'secret' | arc devices add nas --protocol vnc --host 192.168.1.10 --password-stdin
arc devices add mac --protocol ard --host macmini.local --username alice   # prompts for the password
arc devices add win --protocol rdp --host 10.0.0.5 --username admin        # prompts for the password
arc devices list
```

Take a screenshot without an agent involved:

```sh
arc screenshot --device nas --out nas.png --max-width 1280
arc probe 192.168.1.10            # what a VNC / Screen Sharing server offers
```

### MCP over stdio (Claude Desktop, Claude Code, Cursor, ...)

```json
{
  "mcpServers": {
    "remote-desktop": {
      "command": "/path/to/arc",
      "args": ["serve", "--agent", "claude"]
    }
  }
}
```

### MCP over Streamable HTTP and REST

```sh
arc serve --http 127.0.0.1:8787 --token claude=change-me-16-chars-min
```

- MCP endpoint per agent: `http://127.0.0.1:8787/mcp/claude` with header
  `Authorization: Bearer change-me-16-chars-min`.
- REST under `/api` with the same tokens:

```sh
curl -s -H "Authorization: Bearer change-me-16-chars-min" localhost:8787/api/devices
curl -s -H "Authorization: Bearer change-me-16-chars-min" -H 'content-type: application/json' \
     -d '{"device":"nas"}' localhost:8787/api/sessions
curl -s -H "Authorization: Bearer change-me-16-chars-min" \
     localhost:8787/api/sessions/<id>/screenshot.png?max_width=1280 -o nas.png
curl -s -X POST -H "Authorization: Bearer change-me-16-chars-min" -H 'content-type: application/json' \
     -d '{"commands":[{"type":"click","x":400,"y":300},{"type":"type","text":"hello"}]}' \
     localhost:8787/api/sessions/<id>/input
```

Without `--token` the server only listens on loopback and treats every request
as the agent `anonymous`. Non-loopback binds without tokens are refused.

## MCP tools

| Tool | Purpose | Annotations |
|---|---|---|
| `list_devices` | Devices this agent may connect to (no secrets) | read-only, idempotent |
| `connect` | Open a session to a saved device; returns its id | idempotent |
| `list_sessions` / `session_status` | Session states and frame sizes | read-only |
| `screenshot` | PNG or JPEG; `max_width`, `crop`, `grid`, `if_changed_since` | read-only |
| `wait_for_screen_change` | Block until the screen changes (optionally by a share of pixels) | read-only |
| `input` | Mouse and keyboard commands in order | destructive |
| `clipboard` | Read or replace the remote clipboard text | idempotent |
| `displays` | Remote displays | read-only |
| `reconnect` / `close_session` / `close_all_sessions` | Session lifecycle | idempotent |

Every screenshot response carries a text block before the image:

```json
{"unchanged": false, "generation": 12, "width": 1280, "height": 800,
 "frame_width": 1920, "frame_height": 1200, "scale_x": 1.5, "scale_y": 1.5, "mime": "image/jpeg"}
```

Coordinates for `input` are pixels of the remote display. Pass
`"coord_space": "image"` to use the coordinates of the last screenshot instead.

Input commands:

```json
[
  {"type": "move", "x": 400, "y": 300},
  {"type": "click", "x": 400, "y": 300, "button": "left", "count": 1},
  {"type": "drag", "from_x": 10, "from_y": 20, "to_x": 200, "to_y": 300, "steps": 12},
  {"type": "scroll", "x": 400, "y": 300, "vertical": -3},
  {"type": "hotkey", "keys": ["ctrl", "shift", "t"]},
  {"type": "type", "text": "hello world\n"},
  {"type": "press", "key": "enter"},
  {"type": "key_down", "key": "shift"}, {"type": "key_up", "key": "shift"},
  {"type": "wait", "ms": 500}
]
```

Key names: a single character, or `enter`, `tab`, `space`, `backspace`,
`delete`, `insert`, `escape`, `home`, `end`, `page_up`, `page_down`, `left`,
`right`, `up`, `down`, `f1`-`f12`, `shift`, `right_shift`, `ctrl`, `right_ctrl`,
`alt`, `altgr`, `meta` (Command / Windows), `caps_lock`, `num_lock`,
`scroll_lock`, `print_screen`, `pause`, `menu`.

## Protocols and device options

| Protocol | Authentication | Notes |
|---|---|---|
| `vnc` | VNC password, or none | RFB 3.3/3.7/3.8; Raw, CopyRect, Hextile, Zlib, ZRLE; desktop resize; UTF-8 clipboard. Option `security=auto\|vnc\|ard\|none`. |
| `ard` | Apple Remote Desktop user + password (Diffie-Hellman), or VNC password | macOS Screen Sharing with no extra install on the Mac. |
| `rdp` | User + password (CredSSP/NLA or TLS) | Classic bitmap graphics (works on every Windows/xrdp). Options: `domain`, `tls=strict` (default `accept-untrusted`), `width`/`height` to request a desktop size. |
| `rustdesk` | RustDesk password, server key | Drives an external `headless-client` (set `options.binary` or `ARC_RUSTDESK_CLIENT`). Option `server=host:port`. Experimental. |

Clipboard works over VNC (classic and extended), RDP (CLIPRDR, UTF-16 text) and
not over RustDesk. File transfer and terminal access are not implemented.

## Configuration

`arc serve --config FILE` (or `$ARC_CONFIG`, or `config.toml` in the config
directory):

```toml
default = "allow"                 # agents not listed below may do everything

[agents.claude]
devices = ["office-*", "nas"]     # absent = every device
deny = ["clipboard"]              # capabilities: connect, screenshot, input, clipboard, displays, manage

[[tokens]]                        # HTTP bearer tokens
agent = "claude"
token = "change-me-16-chars-min"
```

| Environment variable | Purpose |
|---|---|
| `ARC_CONFIG_DIR` | Directory for `config.toml`, `devices.enc` and `master.key` (default: the platform config dir + `ai-remote-computer`). |
| `ARC_CONFIG` | Configuration file to load instead of the default location. |
| `ARC_MASTER_KEY` | Base64 32-byte key for the device store. |
| `ARC_MASTER_KEY_FILE` | File holding that key. |
| `ARC_MASTER_KEY_CMD` | Command printing the key (for password managers). |
| `ARC_RUSTDESK_CLIENT` | Path to the `headless-client` sidecar. |
| `RUST_LOG` / `--log-level` | Logging to stderr. |

Without a key variable a 0600 key file is created next to the store; set
`ARC_MASTER_KEY_CMD` to keep the key in a password manager or OS keychain.
Details: [docs/security.md](docs/security.md).

## Project layout

```
crates/
  arc-core/            SessionBackend trait, frames, input model, session supervision, image tools
  arc-backend-vnc/     RFB client: VNC + macOS Screen Sharing (auth, decoders, keysyms)
  arc-backend-rdp/     IronRDP-based RDP client (scancodes, Unicode input, CLIPRDR)
  arc-backend-rustdesk/ headless-client sidecar driver
  arc-store/           Encrypted device store and master-key resolution
  arc-policy/          Per-agent device allowlists and capability denies
  arc-server/          MCP tools, REST API, bearer tokens
  arc-cli/             The `arc` binary
tests/fixtures/        Docker fixtures: Xvfb + x11vnc, xrdp
```

Design notes: [docs/architecture.md](docs/architecture.md),
[docs/protocols.md](docs/protocols.md).

## Testing

```sh
cargo test --workspace                      # unit tests plus an in-process RFB mock
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --check

# Live tests against Docker fixtures
docker build -t arc-test-vnc tests/fixtures/vnc && docker run -d --rm -p 5901:5900 arc-test-vnc
ARC_TEST_VNC=127.0.0.1:5901 ARC_TEST_VNC_PASSWORD=vncpass \
  cargo test -p arc-backend-vnc --test live_vnc -- --ignored --nocapture

docker build -t arc-test-rdp tests/fixtures/rdp && docker run -d --rm -p 3390:3389 arc-test-rdp
ARC_TEST_RDP=127.0.0.1:3390 ARC_TEST_RDP_PASSWORD=rdppass \
  cargo test -p arc-backend-rdp --test live_rdp -- --ignored --nocapture
```

## Roadmap

- OCR (`find_text`, `click_text`) and set-of-marks overlays; changed-region crops.
- SSH tunnel companion (encrypt VNC, add `terminal` and `file_transfer`).
- VNC Tight encoding, VeNCrypt/TLS; RDP graphics pipeline with an optional H.264 decoder.
- Approval webhooks for destructive input; QA recording.
- Release binaries, Homebrew tap, container image.
- `arc-devices` TUI.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.

This repository is a clean-room implementation. It shares no code with the
AGPL-licensed `rustdesk-ai-remote` gateway; the RustDesk sidecar is a separate
program that `arc` runs and talks to over its documented loopback WebSocket API.
