![Agents  /  MCP + REST · Remote desktops](.github/readme.svg)

# AI Remote Computer

**Give an agent a desktop it can see and control. The same commands work across VNC, macOS Screen Sharing, Windows RDP and RustDesk.**

[Install](#install) · [Quick start](#quick-start) · [MCP tools](#mcp-tools) · [REST API](#rest-api) · [Access policy](docs/security.md)

Start with `arc doctor` to check this machine. Once you have saved an authorized device, try a read-only session before granting input.

| Step | MCP tool | What to check |
| --- | --- | --- |
| Choose a device | `list_devices` | The agent sees only the devices it can use. |
| Open a session | `connect` | Keep the returned session ID for subsequent calls. |
| Inspect the screen | `screenshot` | Use a crop or a maximum width to limit the image. |
| Finish | `close_session` | Release the remote connection. |

## Session capabilities

- **Multiple protocols, one tool set.** `vnc`, `ard` (macOS Screen Sharing),
  `rdp` and `rustdesk` devices all expose the same MCP tools and REST routes.
- **Pure Rust core.** VNC, Screen Sharing and RDP are implemented in-process
  (RFB from scratch, RDP through [IronRDP]); no third-party viewer binary.
  RustDesk goes through the optional `headless-client` sidecar.
- **Safe to hand to an agent.** Per-agent device allowlists and capability
  denies, approval webhooks for input, terminal and file transfers, an audit
  log, encrypted device store, bearer tokens and rate limiting for HTTP,
  screenshots downscaled to save tokens.
- **Text, not only pixels.** With tesseract installed, `find_text`,
  `click_text` and `wait_for_text` address words by where they are on the
  screen. Every `input` reports how much of the screen changed and warns when
  the same input is repeated without effect.
- **SSH companion.** A device with an `ssh` option gets `terminal` and
  `file_transfer`; for VNC and Screen Sharing devices the display connection
  itself runs through an SSH tunnel.
- **MCP annotations** (`readOnlyHint`, `destructiveHint`, `idempotentHint`) so
  hosts can auto-approve screenshots and gate input.

## Status

Early (0.1).

Verified live:

- **VNC** (and the RFB client shared with Screen Sharing): against Xvfb +
  x11vnc (`tests/fixtures/vnc`) and against an in-process RFB mock.
- **RDP**: against xrdp 0.10 (`tests/fixtures/rdp`, TLS security) and against
  Windows Server 2022 with Network Level Authentication, on a hosted Windows
  runner (`.github/workflows/live-windows.yml`): the server insists on
  CredSSP, a session opens, typing and the clipboard reach it, and a wrong
  password ends as an authentication failure. xrdp 0.9 and older answer the
  licensing step with a placeholder certificate that IronRDP refuses; use
  xrdp 0.10 or newer, or wait for the upstream change
  ([Devolutions/IronRDP#2924](https://github.com/Devolutions/IronRDP/pull/2924)).
- **SSH**: against a throwaway sshd started by
  `crates/arc-ssh/scripts/live-sshd.sh` (public-key logon, one command, `scp`
  in both directions, a loopback port tunnel).
- **RustDesk**: against the open-source RustDesk client in service mode on a
  virtual display and the official rendezvous and relay servers
  (`tests/fixtures/rustdesk`), through the `headless-client` sidecar
  (`.github/workflows/live-rustdesk.yml`): the desktop appears, typing reaches
  the terminal, and a wrong password ends as an authentication failure.
- **macOS Screen Sharing**: on a real Mac, with all three logins (Apple's
  RSA, Apple's SRP, and Apple Remote Desktop Diffie-Hellman): the desktop of
  the account's own session is drawn. The logon and the first frame of all
  three run on a clean macOS in CI (`.github/workflows/live-macos.yml`), the
  RSA and SRP ones inside Apple's encrypted record layer, which the test
  checks through the session description. The
  account has to be allowed to be controlled on the Mac; see
  [Screen Sharing on the Mac](#screen-sharing-on-the-mac).

See [Testing](#testing) and [Roadmap](#roadmap).

## Install

### Prebuilt binaries

Each [release](https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/releases)
ships `arc-<version>-<target>.tar.gz` holding `arc`, `README.md` and both
licenses, plus a `SHA256SUMS` file:

| File | Platform |
|---|---|
| `arc-<version>-x86_64-unknown-linux-musl.tar.gz` | Linux x86_64 (static) |
| `arc-<version>-aarch64-unknown-linux-musl.tar.gz` | Linux arm64 (static) |
| `arc-<version>-x86_64-apple-darwin.tar.gz` | macOS Intel |
| `arc-<version>-aarch64-apple-darwin.tar.gz` | macOS Apple Silicon |
| `arc-<version>-x86_64-pc-windows-msvc.zip` | Windows x86_64 |

Releases are built by `.github/workflows/release.yml` on `v*` tags.

### Homebrew

```sh
brew install hongkongkiwi-ai-lab/tap/arc
```

### Container image

`ghcr.io/hongkongkiwi-ai-lab/ai-remote-computer:<version>` (also `:latest`),
multi-arch. The image has `tesseract-ocr` and `openssh-client`, so OCR and the
SSH companion work. The container listens on `8787` and expects `/config`
mounted writable by uid 65534, holding a `config.toml` with the policy and the
`[[tokens]]`:

```sh
mkdir arc-config
cat > arc-config/config.toml <<'EOF'
[[tokens]]
agent = "claude"
token = "change-me-16-chars-min"
EOF
sudo chown -R 65534:65534 arc-config   # Linux hosts: the container runs as nobody and must write here
docker run --rm -p 127.0.0.1:8787:8787 -v "$PWD/arc-config:/config" \
  ghcr.io/hongkongkiwi-ai-lab/ai-remote-computer:latest
```

On macOS with Apple's `container` CLI:

```sh
container run --rm -p 127.0.0.1:8787:8787 -v "$PWD/arc-config:/config" \
  ghcr.io/hongkongkiwi-ai-lab/ai-remote-computer:latest
```

The listener inside the container is not loopback, so it fails fast when no
tokens are configured. You can also pass `-e MCP_API_KEY=change-me-16-chars-min`
instead of (or alongside) `[[tokens]]` in `config.toml`.

### From source

Requires Rust 1.94 or newer (stable).

```sh
git clone https://github.com/hongkongkiwi-ai-lab/ai-remote-computer
cd ai-remote-computer
cargo install --path crates/arc-cli   # slim default build: vnc, ard, rdp, ssh
# Optional backends are opt-in via Cargo features:
# cargo install --path crates/arc-cli --features rustdesk,cdp,winrm,android,console
# (or --features all-backends)
arc doctor
```

OCR needs the `tesseract` binary (`brew install tesseract`,
`apt install tesseract-ocr`); `terminal` and `file_transfer` need `ssh` and
`scp` on the gateway. Both are optional: without them the matching tools
report the feature as unsupported.

## Quick start

Save a device (the password is prompted for, or read from stdin):

```sh
printf 'secret' | arc devices add nas --protocol vnc --host 192.168.1.10 --password-stdin
arc devices add mac --protocol ard --host macmini.local --username alice   # prompts for the password
arc devices add win --protocol rdp --host 10.0.0.5 --username admin        # prompts for the password
arc devices list
```

Device options are set with `--option KEY=VALUE`, for example an SSH companion
and a stricter RDP TLS check:

```sh
printf 'secret' | arc devices add nas --protocol vnc --host 192.168.1.10 \
  --option ssh=admin@192.168.1.10 --password-stdin     # re-saves nas with an SSH companion
arc devices add win --protocol rdp --host 10.0.0.5 --username admin --option tls=strict
```

Take a screenshot without an agent involved:

```sh
arc screenshot --device nas --out nas.png --max-width 1280
arc probe 192.168.1.10                 # what a VNC / Screen Sharing server offers
arc probe 10.0.0.5 --protocol rdp      # which security an RDP server picks
```

### Manage the saved devices in a terminal UI (frozen)

`arc-devices` is kept as-is (frozen) and lists the devices of the same store as `arc devices`; it adds, edits, tests and removes them with the keyboard, so there are no flags to remember:

```sh
cargo install --path crates/arc-devices
arc-devices
```

`↑`/`↓` move · `a` add · `e` edit (a form: `Tab` next field, `Enter` or `Ctrl+S` save, `Esc` cancel) · `t` test (the `arc probe` report, then one screenshot in the temp directory, whose path goes to the status line) · `d` remove (`y` confirms) · `/` filter as you type (`Esc` clears it) · `Enter` details · `?` every key · `q` quit.
It reads `ARC_CONFIG_DIR` and the master key like `arc`, works over SSH without a mouse, and never shows a password.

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
# Equivalent using --host / --port and --api-key (or MCP_API_KEY):
arc serve --host 127.0.0.1 --port 8787 --agent claude --api-key change-me-16-chars-min
```

- MCP endpoints: `http://127.0.0.1:8787/mcp` (default agent) and
  `http://127.0.0.1:8787/mcp/claude` (per agent), with header
  `Authorization: Bearer change-me-16-chars-min`.
- Health endpoints (unauthenticated): `GET /health` and `GET /healthz`.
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

Without `--token` or `--api-key` (`MCP_API_KEY`) the server only listens on
loopback and treats every request as the agent `anonymous`. Non-loopback binds
without tokens are refused.

### Proxy support

Outbound HTTP requests (CDP discovery, Proxmox VE console tickets, WinRM SOAP,
and HTTP approval webhooks) support HTTP, HTTPS, and SOCKS proxies (`http://`,
`https://`, `socks5://`, `socks5h://`, `socks4://`, `socks4a://`):

- Global CLI flags: `--proxy <URL>` and `--no-proxy <LIST>` (comma-separated
  hostnames or CIDRs).
- Environment variables (matched case-insensitively, in precedence order):
  `MCP_PROXY`, `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `SOCKS_PROXY`, and
  `NO_PROXY`. Set `MCP_PROXY_INSECURE=1` (or `true`/`yes`) to skip TLS
  verification for MITM/corporate proxies.
- Precedence and warnings: `--proxy` overrides all proxy environment variables,
  and `--no-proxy` overrides `NO_PROXY`/`no_proxy`. When both a CLI flag and a
  matching environment variable are set, `arc` writes a warning with redacted
  proxy credentials to `stderr` (never `stdout`, keeping MCP stdio JSON-RPC
  framing intact).

```sh
arc --proxy socks5h://127.0.0.1:1080 --no-proxy localhost,127.0.0.1 serve --agent claude
```

## MCP tools

| Tool | Purpose | Annotations |
|---|---|---|
| `list_devices` | Devices this agent may connect to (no secrets) | read-only, idempotent |
| `connect` | Open a session to a saved device; returns its id | idempotent |
| `list_sessions` / `session_status` | Session states and frame sizes | read-only |
| `screenshot` | PNG or JPEG; `max_width`, `format`, `crop`, `display`, `changed_since`, `grid`, `find` (OCR), `if_changed_since` | read-only |
| `wait_for_screen_change` | Block until the screen changes (optionally by a share of pixels) | read-only |
| `input` | Mouse and keyboard commands in order; reports the effect; optional `expect` postconditions and `idempotency_key` | destructive |
| `find_text` | OCR: every occurrence of a word or phrase with its centre point | read-only |
| `screen_digest` | OCR: every line of text with its centre point, without an image | read-only |
| `click_text` | OCR: click the `nth` occurrence of a phrase; optional `expect` postconditions and `idempotency_key` | destructive |
| `wait_for_text` | OCR: poll until a word or phrase appears | read-only |
| `clipboard` | Read or replace the remote clipboard text | idempotent |
| `displays` | Remote displays: id, position, size, `primary` | read-only |
| `session_history` | The last 64 actions of the session | read-only |
| `recording_start` / `recording_stop` | QA recording of every input and screenshot | idempotent |
| `terminal` | Run one command on the device over SSH | destructive |
| `terminal_start` / `terminal_status` / `terminal_cancel` | Run a background SSH command, poll partial output, or stop it | destructive |
| `file_transfer` | Copy one file between the gateway's transfer directory and the device | destructive, idempotent |
| `file_manage` | SSH file operations: list, stat, read/write text, mkdir, remove (never recursive), rename | destructive |
| `reconnect` / `close_session` / `close_all_sessions` | Session lifecycle | idempotent |

Only one live session can control a target at a time: a second agent that
connects to the same address is refused while the first session is active, and
the refusal names the other agent. Closing the session releases the target.

### Screenshots

Every screenshot response carries a text block before the image:

```json
{"unchanged": false, "generation": 12, "width": 1280, "height": 800,
 "frame_width": 1920, "frame_height": 1200, "scale_x": 1.5, "scale_y": 1.5,
 "origin_x": 0, "origin_y": 0, "mime": "image/jpeg"}
```

Multiply image coordinates by `scale_x`/`scale_y` and add `origin_x`/`origin_y`
to get frame pixels. When nothing changed the response is only
`{"unchanged": true, "generation": 12}`.

| Parameter | Effect |
|---|---|
| `max_width` | Downscale so the image is at most this wide |
| `format`, `jpeg_quality` | `png` (default) or `jpeg`; quality 1-100, default 80 |
| `crop` | `{"x","y","width","height"}` in frame pixels |
| `display` | Only this display, as listed by `displays` |
| `changed_since` | Crop to the pixels that changed since the frame with this generation (from an earlier screenshot); `unchanged` when nothing did |
| `if_changed_since` | `unchanged` when the frame generation still equals this value |
| `grid` | Overlay a reference grid `{"cols","rows"}` |
| `find`, `exact` | Draw a numbered marker on every occurrence of a text (needs OCR) |

With `changed_since` the metadata gains `"changed": {"x", "y", "width",
"height", "ratio"}`; with `find` it gains `"markers": [{"mark": 1, "text":
"Save", "confidence": 0.93, "x": 1210, "y": 44, "rect": {...}}, ...]`. The last
8 screenshots of a session keep their frames for `changed_since`; an older
generation is an error.

### Input

Coordinates for `input` are pixels of the remote display. Pass
`"coord_space": "image"` to use the coordinates of the last screenshot instead.
`wait_settle_ms` (default 250, at most 5000) waits after sending until the
screen stops changing; `return_screenshot: true` adds a screenshot taken after
the input.

`expect` checks postconditions after the commands ran: `{"text": "Saved"}` or
`{"absent": "Loading"}` wait for OCR to see or stop seeing a phrase
(`exact`, `timeout_s`, default 10 s), and `min_change_ratio` requires a share of
pixels to have changed. Text and absent checks need the screenshot capability
and OCR, and are validated before any input is sent. The report carries
`"expectation": {"passed": false, "failure": "...", "matches": [...]}` when it
did not hold; that is a result, not an error, because the input already ran.

`idempotency_key` makes a destructive call repeatable: a second call with the
same key (and same action, session and agent) returns the first result without
running the input, click, clipboard write, command or transfer again. A failed
call is not cached. The matching REST routes accept the same field. Keys are
kept for ten minutes, at most 64 per gateway.

Input commands:

```json
[
  {"type": "move", "x": 400, "y": 300},
  {"type": "click", "x": 400, "y": 300, "button": "left", "count": 1},
  {"type": "button", "button": "left", "state": "down"},
  {"type": "drag", "from_x": 10, "from_y": 20, "to_x": 200, "to_y": 300, "steps": 12},
  {"type": "wheel", "x": 400, "y": 300, "vertical": -3},
  {"type": "hotkey", "keys": ["ctrl", "shift", "t"]},
  {"type": "type", "text": "hello world\n"},
  {"type": "press", "key": "enter"},
  {"type": "key_down", "key": "shift"}, {"type": "key_up", "key": "shift"},
  {"type": "wait", "ms": 500}
]
```

Buttons: `left`, `middle`, `right`, `back`, `forward` (refused by RDP and VNC;
sent as the right button by RustDesk) and the wheel buttons `wheel_up`,
`wheel_down`, `wheel_left`, `wheel_right` (use the `wheel` command to scroll).
`wheel` takes notches, positive down and to the right (at most 50 per axis);
`drag` defaults to 12 steps (at most 60); `wait` is capped at 60 000 ms.

Key names: a single character, or `enter`, `tab`, `space`, `backspace`,
`delete`, `insert`, `escape`, `home`, `end`, `page_up`, `page_down`, `left`,
`right`, `up`, `down`, `f1`-`f12`, `shift`, `right_shift`, `ctrl`, `right_ctrl`,
`alt`, `altgr`, `meta` (Command / Windows), `right_meta`, `caps_lock`,
`num_lock`, `scroll_lock`, `print_screen`, `pause`, `menu`. Names are
case-insensitive and ignore `-`, `_` and spaces; common aliases work
(`return`, `esc`, `del`, `option`, `cmd`, `super`, `win`, ...).

The report says what the input did:

```json
{"generation": 12, "commands": 2, "changed_ratio": 0.031, "warning": null}
```

`changed_ratio` is the fraction of pixels that differ between the frames before
and after the input, or `null` when the frame did not change. When the same
command batch is sent three times in a row and each of them changes less than
0.02 % of the pixels (a clock or a blinking caret does not count), `warning`
is set:

```json
{"generation": 12, "commands": 1, "changed_ratio": null,
 "warning": "no visible effect after 3 identical attempts; the input may be going to another window, or the coordinates are off"}
```

### Finding text with OCR

`find_text`, `screen_digest`, `click_text`, `wait_for_text` and `screenshot`
with `find` need the `tesseract` binary on the gateway; otherwise they answer
"no OCR engine". The recognition language is the device option `ocr_language`
(default `eng`; several as `eng+deu`).

`screen_digest` returns every OCR line with its centre point and confidence,
without an image, so an agent can read a screen in text instead of spending
image tokens on a screenshot. Use `find_text` or `click_text` when the exact
box of a phrase matters.

- Matching is case-insensitive. `exact: true` matches a whole word or phrase
  instead of a substring.
- A phrase may span up to eight adjacent words on one line.
- Each match is `{text, confidence, rect, x, y}`: the union box of the words, the
  lowest of their confidences (0-1) and the centre point where a click lands.
- Matches are ordered top to bottom, then left to right, and never overlap.

```json
[{"text": "Save", "confidence": 0.93, "rect": {"x": 1180, "y": 32, "width": 60, "height": 24}, "x": 1209, "y": 43}]
```

`wait_for_text` polls until the text appears and returns `{"found": true,
"generation": 12, "matches": [...]}` or `{"found": false, "matches": []}`.

### Terminal and file transfer

These tools need a device with an `ssh` option or an `ssh` protocol device;
for any other device they answer that the device has no `ssh` option. The
`ssh` protocol needs no display session to work and uses the endpoint's
host/user/port and allowlisted `ssh_options` directly.

- `terminal` runs one command line on the device and returns `command`,
  `exit_code`, `stdout`, `stderr`, `truncated`, `timed_out` and `duration_ms`.
  `timeout_s` defaults to 30 (at most 120); `max_output_bytes` is what is kept
  of each stream (default 16384, at most 1 MiB).
- `terminal_start` starts a command without waiting, returns a `job_id` and a
  first snapshot (`running`, `exit_code`, `stdout`, `stderr`, `truncated`,
  `timed_out`, `cancelled`, `elapsed_ms`), and keeps it alive in the gateway
  (at most 16 running jobs per session). `timeout_s` defaults to 3600 (at most
  86400); `terminal_status` polls partial output and exit status;
  `terminal_cancel` kills it. Jobs are killed when cancelled, after the
  timeout, or when the session closes; `terminal_start` accepts
  `idempotency_key` and asks for approval like `terminal`.
- `file_transfer` copies one file with `direction` `upload` (gateway to device)
  or `download` (device to gateway) and returns the local path, remote path and
  `bytes`. `local` is a file name inside the gateway's transfer directory;
  downloads may create subdirectories under it. A download is stopped after
  ten minutes or one gibibyte, and what it wrote until then is removed.
- `file_manage` acts on one remote path: `list`, `stat`, `read` (default
  64 KiB kept, at most 1 MiB), `write` (text at most 256 KiB, no NUL bytes),
  `mkdir`, `remove` (file, symlink or empty directory; never recursive) or
  `rename` with `to`. File policy globs apply to every path; mutating actions
  (`write`, `mkdir`, `remove`, `rename`) ask for approval when `file_transfer`
  requires it. All actions accept `idempotency_key`.

## REST API

Every `/api` route mirrors one MCP tool; policy, approval and audit apply the
same way. Request bodies are limited to 1 MiB. `close_all_sessions` has no
route, and the REST `input` has no `return_screenshot`.

| Method and path | Body or query | Tool |
|---|---|---|
| `GET /healthz` | | |
| `GET /api/devices` | | `list_devices` |
| `POST /api/sessions` | `{"device": "name"}` or `{"endpoint": {...}}` | `connect` |
| `GET /api/sessions` | | `list_sessions` |
| `GET /api/sessions/{id}` | | `session_status` |
| `DELETE /api/sessions/{id}` | | `close_session` |
| `POST /api/sessions/{id}/reconnect` | | `reconnect` |
| `GET /api/sessions/{id}/screenshot[.png\|.jpg]` | `max_width`, `format`, `jpeg_quality`, `crop=x,y,w,h`, `grid=cols,rows`, `if_changed_since`, `display`, `changed_since`, `find`, `exact` | `screenshot` |
| `POST /api/sessions/{id}/input` | `{"commands": [...], "coord_space": "frame", "wait_settle_ms": 250, "expect": {...}, "idempotency_key": "..."}` | `input` |
| `GET` / `PUT /api/sessions/{id}/clipboard` | PUT `{"text": "...", "idempotency_key": "..."}` | `clipboard` |
| `GET /api/sessions/{id}/digest` | | `screen_digest` |
| `GET /api/sessions/{id}/displays` | | `displays` |
| `GET /api/sessions/{id}/wait_for_change` | `timeout_s`, `min_change_ratio` | `wait_for_screen_change` |
| `POST /api/sessions/{id}/find_text` | `{"query": "Save", "exact": true}` | `find_text` |
| `POST /api/sessions/{id}/click_text` | `{"query": "Save", "nth": 0, "expect": {...}, "idempotency_key": "..."}` | `click_text` |
| `POST /api/sessions/{id}/wait_for_text` | `{"query": "Done", "timeout_s": 20}` | `wait_for_text` |
| `GET /api/sessions/{id}/history` | | `session_history` |
| `POST` / `DELETE /api/sessions/{id}/recording` | POST body `{"dir": "..."}` (optional; a new or empty subdirectory of the recordings directory) | `recording_start` / `recording_stop` |
| `POST /api/sessions/{id}/terminal` | `{"command": "uptime", "idempotency_key": "..."}` | `terminal` |
| `POST /api/sessions/{id}/jobs` | `{"command": "sleep 5", "timeout_s": 60, "idempotency_key": "..."}` | `terminal_start` |
| `GET` / `DELETE /api/sessions/{id}/jobs/{job_id}` | | `terminal_status` / `terminal_cancel` |
| `POST /api/sessions/{id}/files` | `{"direction": "download", "remote": "/etc/hosts", "local": "hosts", "idempotency_key": "..."}` | `file_transfer` |
| `POST /api/sessions/{id}/file_manage` | `{"action": "list", "path": "/etc", "idempotency_key": "..."}` | `file_manage` |
| `ANY /mcp/{agent}` | MCP Streamable HTTP; the token must belong to `{agent}` | |

```sh
TOKEN=change-me-16-chars-min
H="Authorization: Bearer $TOKEN"
curl -s -X POST -H "$H" -H 'content-type: application/json' -d '{"query":"Save","exact":true}' \
     localhost:8787/api/sessions/<id>/find_text
curl -s -X POST -H "$H" -H 'content-type: application/json' -d '{"query":"Save","nth":0}' \
     localhost:8787/api/sessions/<id>/click_text
curl -s -X POST -H "$H" -H 'content-type: application/json' -d '{"query":"Done","timeout_s":20}' \
     localhost:8787/api/sessions/<id>/wait_for_text
curl -s -H "$H" localhost:8787/api/sessions/<id>/history
curl -s -X POST -H "$H" -H 'content-type: application/json' -d '{"command":"uptime"}' \
     localhost:8787/api/sessions/<id>/terminal
curl -s -X POST -H "$H" -H 'content-type: application/json' \
     -d '{"direction":"download","remote":"/etc/hosts","local":"hosts"}' \
     localhost:8787/api/sessions/<id>/files
curl -s -X POST -H "$H" localhost:8787/api/sessions/<id>/recording      # start
curl -s -X DELETE -H "$H" localhost:8787/api/sessions/<id>/recording     # stop; returns {"dir": ...}
curl -s -D - -o changed.png -H "$H" \
     "localhost:8787/api/sessions/<id>/screenshot.png?changed_since=12"  # x-arc-changed-bounds: x,y,w,h
```

The screenshot route answers `304 Not Modified` when nothing changed, and sets
`x-arc-changed-bounds` (`x,y,width,height`, frame pixels) when `changed_since`
cropped the image. `.jpg` in the path makes JPEG the default format. With
`find=Save` (and `exact=true`) the markers are drawn on the image and the
`x-arc-markers` header carries the base64 of a JSON array with `mark`, `text`,
`confidence`, `x`, `y` and `rect` for each.

| Status | Meaning |
|---|---|
| 400 | Invalid argument (bad crop, display or generation) |
| 401 | Missing or invalid bearer token |
| 403 | Policy denial, approval refusal, or another agent's `/mcp/` endpoint |
| 404 | Session or device not found |
| 409 | Session not connected, or `--max-sessions` reached |
| 422 | Authentication to the remote device failed |
| 429 | Rate limit exceeded; `Retry-After` and `retry_after_s` say when to retry |
| 501 | Not supported (no OCR engine, no `ssh` option, unsupported protocol feature) |
| 502 | Any other failure (backend, protocol, connection, I/O) |
| 504 | Timeout |

Errors are JSON: `{"error": "..."}`. Requests are limited per agent per minute
(`--rate-limit`, default 600): every `/api` request and every MCP message
posted to `/mcp/<agent>` counts; `/healthz` does not.

## Protocols and device options

| Protocol | Authentication | Notes |
|---|---|---|
| `vnc` | VNC password, or none | RFB 3.3/3.7/3.8; Raw, CopyRect, Hextile, Zlib, Tight, ZRLE (option `encodings=` narrows or reorders them); desktop resize; UTF-8 clipboard. Option `security=auto\|vnc\|ard\|rsa\|srp\|none`; `rsa-pin=sha256:<digest>` pins a Screen Sharing Mac's RSA key. Transport: `tls=auto` (default) uses VeNCrypt X.509 when the server offers it; `tls-verify=accept-untrusted` (default) or `strict`; `tls-pin=sha256:<digest>` pins one self-signed certificate. Anonymous TLS (security type 18, and the TLSNone/TLSVNC/TLSPlain sub-types) is not supported. |
| `ard` | Apple RSA, Apple SRP or Apple Remote Desktop user + password, or VNC password | macOS Screen Sharing with no extra install on the Mac. The `tls` options apply when the Mac offers VeNCrypt; otherwise tunnel it through an `ssh` option. |
| `rdp` | User + password (CredSSP/NLA or TLS) | Classic bitmap graphics (works on every Windows/xrdp). Options: `domain`, `graphics=pipeline` (default) or `bitmap`, `tls=strict` (default `accept-untrusted`), `width`/`height` (both, 640-8192) to request a desktop size, `layout` for the keyboard layout id sent to the server. |
| `ssh` | SSH key/agent (`BatchMode=yes`; no prompt) | Terminal and file access with no display: `terminal`, `terminal_start`/`terminal_status`/`terminal_cancel`, `file_transfer` and `file_manage` work on the device itself; `screenshot`, `input`, `clipboard` and `displays` answer that an SSH device has no display. `username` and `port` (default 22) build `[user@]host`; `ssh_options` adds allowlisted `ssh` options such as `IdentityFile=...`. |
| `android` | ADB device (`emulator-5554`, USB serial, or `host:port` with `port`) | Frames from `adb exec-out screencap -p` and input through `adb shell input` (`tap`, `swipe` for drags and long press, `text` for character keys, `keyevent` for named keys). Needs the `adb` binary (option `binary` or `ARC_ADB`); `port` runs `adb connect` first. Clipboard, wheel scrolling, mouse back/forward and app-level shortcuts are not supported; hotkeys send the key without held modifiers. |
| `rustdesk` | RustDesk password, server key | Drives an external `headless-client` (set `options.binary` or `ARC_RUSTDESK_CLIENT`). Option `server=host:port`. Opt-in via `--features rustdesk` in `arc-cli`. Experimental; no clipboard, no SSH companion. |

Options shared by every protocol that has an SSH companion (`vnc`, `ard`,
`rdp`). An `ssh` device is its own companion: use the `ssh_options` option on
it directly (the `ssh` option is only for display devices):

| Option | Meaning |
|---|---|
| `ssh` | SSH destination for the device, for example `admin@192.168.1.10`. Adds `terminal` and `file_transfer`; for `vnc`, `ard` and `rdp` the display connection is tunnelled through it. |
| `ssh_options` | Comma-separated `ssh` options, for example `Port=2222,IdentityFile=/path/to/key`, passed as `-o` to every `ssh` and `scp` call; a comma separates options only when an allowed key follows it, so a value such as `Ciphers=a,b,c` stays whole. Only connection and key options are accepted (`Port`, `IdentityFile`, `UserKnownHostsFile`, `StrictHostKeyChecking`, `ConnectTimeout`, ...); anything that runs a program (`ProxyCommand`, `ProxyJump`, `RemoteCommand`, ...) is rejected. |
| `ocr_language` | tesseract language for the text tools (default `eng`). |

Clipboard works over VNC (classic and extended) and RDP (CLIPRDR, UTF-16
text), and not over RustDesk. Details: [docs/protocols.md](docs/protocols.md).

## Configuration

`arc serve --config FILE` (or `$ARC_CONFIG`, or `config.toml` in the config
directory):

```toml
default = "allow"                 # agents not listed below may do everything
require_approval = ["input"]      # capabilities that wait for the approval webhook

[agents.claude]
devices = ["office-*", "nas"]     # absent or empty = every device
deny = ["clipboard"]              # connect, screenshot, input, clipboard, displays, manage, terminal, file_transfer
require_approval = ["input", "terminal", "file_transfer"]   # replaces the list above for this agent
terminal_allow = ["systemctl status *", "ls *"]   # optional globs over the whole command line
terminal_deny = ["rm *", "shutdown*"]             # refused even if an allow pattern matches
file_allow = ["/srv/*", "/tmp/*"]                 # optional globs over the remote file path
file_deny = ["/etc/*", "*.env"]                   # refused file paths

[approval]
url = "https://approvals.example/decide"
timeout_s = 30                    # 1-600; a timeout is a refusal

[approval.headers]
Authorization = "Bearer s3cret"

[[tokens]]                        # HTTP bearer tokens
agent = "claude"
token = "change-me-16-chars-min"
```

Unknown keys are rejected. Agents not listed in `[agents.*]` get `default` and
the top-level `require_approval`; a listed agent uses only its own
`require_approval`.

| Environment variable | Purpose |
|---|---|
| `ARC_CONFIG_DIR` | Directory for `config.toml`, `devices.enc`, `master.key`, `transfer/`, `recordings/` and `audit.log` (default: the platform config dir + `ai-remote-computer`). |
| `ARC_CONFIG` | Configuration file to load instead of the default location. |
| `ARC_MASTER_KEY` | Base64 32-byte key for the device store; `keychain` keeps it in the OS keychain (macOS, Windows); `file` uses `master.key`. |
| `ARC_MASTER_KEY_FILE` | File holding that key. |
| `ARC_MASTER_KEY_CMD` | Command printing the key (for password managers). |
| `ARC_RUSTDESK_CLIENT` | Path to the `headless-client` sidecar. |
| `ARC_SSH`, `ARC_SCP` | `ssh` and `scp` binaries for the SSH companion (default: from `PATH`). |
| `ARC_ADB` | `adb` binary for the Android protocol (default: `adb` from `PATH`; option `binary` overrides per device). |

Without a key variable a 0600 key file is created next to the store; set
`ARC_MASTER_KEY_CMD` to keep the key in a password manager or OS keychain, or
`ARC_MASTER_KEY=keychain` to use the OS keychain on macOS and Windows.
Details: [docs/security.md](docs/security.md).

| `arc serve` flag | Default | Purpose |
|---|---|---|
| `--http ADDR` | off | Serve MCP Streamable HTTP at `/mcp/{agent}` and REST under `/api` |
| `--agent NAME` | `stdio` | Agent name of the stdio session |
| `--token AGENT=SECRET` | none | HTTP bearer token (repeatable, at least 16 characters) |
| `--config FILE` | `config.toml` in the config dir | Policy and `[[tokens]]` |
| `--max-sessions N` | 8 | Most sessions open at once, all agents together |
| `--rate-limit N` | 600 | Requests per agent per minute (`/api` requests and MCP messages); 0 turns it off |
| `--files-dir DIR` | `transfer` in the config dir | The only directory file transfers read and write |
| `--recordings-dir DIR` | `recordings` in the config dir | Parent of recording directories |
| `--audit-file FILE` | `audit.log` in the config dir | Audit log path |
| `--no-audit` | off | Run without an audit log; otherwise `arc serve` refuses to start when the log cannot be opened |
| `--tesseract PATH` | `tesseract` on `PATH` | OCR binary |
| `--no-ocr` | off | Do not use OCR |
| `--log-level FILTER` | `info` | Log filter for stderr (global flag), for example `debug` or `ironrdp=debug` |

### Approval webhooks

When a capability is listed in `require_approval`, the call waits for an HTTP
answer before it runs. `input`, `click_text`, `terminal`, `file_transfer` and
a `clipboard` call that replaces the remote clipboard ask; other capabilities
never do. `[approval].url` must be `https`, or `http` on a loopback address,
and redirects are not followed. `arc` POSTs JSON to it:

```json
{"agent": "claude", "device": "192.168.1.10:5900", "capability": "input",
 "summary": "left click at (400,300) x1; type \"hello\"",
 "action": "input", "arguments": [{"type": "click", "x": 400, "y": 300}, {"type": "type", "text": "hello"}]}
```

`device` is the session's address (`host:port`, or the RustDesk ID) and
`action` is the tool name over MCP or `POST /input`-style over REST. The
endpoint approves with a 2xx answer such as `{"decision": "allow"}` or
`{"approve": true}`, and denies with `{"decision": "deny"}` or
`{"approve": false}`. Everything else refuses the call: a non-2xx status, a
timeout, an unreachable endpoint, an answer that is not a JSON decision, or a
policy that requires approval without an `[approval] url`. The contract is
spelled out in [docs/security.md](docs/security.md).

### Audit log

`arc serve` appends one JSON line per tool call and per `/api` request to the
audit log:

```json
{"ts":1766486400000,"transport":"rest","agent":"claude","action":"POST /api/sessions/s-1a2b3c4d5e6f/input","target":"input","ok":true,"error":null,"duration_ms":812}
```

`transport` is `mcp-stdio`, `mcp-http` or `rest`; `action` is the tool name or
`METHOD path`; `target` is the device address for `connect` (`-` for an ad-hoc
endpoint), the session id for the other tools, and the last path segment for
REST. The file rotates at 5 MiB and keeps one previous file (`audit.log.1`).
It never holds arguments, typed text, clipboard contents, screenshots,
passwords or tokens. `arc serve` refuses to start when the audit log cannot be
opened (pass `--audit-file`, or `--no-audit` to run without one). Once
running, an unwritable log is reported and skipped; the action still runs.

### Screen Sharing on the Mac

A Mac that shares its screen through **Remote Management** lets only accounts with Remote Management privileges connect, whatever login the client uses: the password is verified and the session is still refused ("Authentication or authorization failure"). In System Settings, General, Sharing, Remote Management (the ⓘ button), either allow all users or add the account and tick Control. From an administrator shell the same, for one account:

```sh
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -configure -allowAccessFor -specifiedUsers
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -configure -access -on -privs -ControlObserve -users <account>
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -restart -agent
```

With plain Screen Sharing (no Remote Management), every account that may log in at the Mac may connect. `arc probe <mac>:5900` shows what the Mac offers: security types 30, 33, 35 and 36 are Apple's own (Diffie-Hellman, RSA, Kerberos, SRP).

## Project layout

```
crates/
  arc-core/            SessionBackend trait, frames, input model, session supervision (history, recording), image tools
  arc-backend-vnc/     RFB client: VNC + macOS Screen Sharing (auth, decoders, keysyms)
  arc-backend-rdp/     IronRDP-based RDP client (scancodes, Unicode input, CLIPRDR)
  arc-backend-rustdesk/ headless-client sidecar driver
  arc-backend-android/  Android ADB backend: screencap frames and input events
  arc-ocr/             tesseract wrapper, text search, numbered markers
  arc-ssh/             ssh/scp companion: commands, transfers, file manage, jobs, port tunnels
  arc-store/           Encrypted device store and master-key resolution
  arc-policy/          Per-agent device allowlists, capability denies, approval rules
  arc-server/          App state, MCP tools, REST API, bearer tokens, audit log
  arc-cli/             The `arc` binary
  arc-devices/         Terminal UI for the saved devices (list, add, edit, test, remove)
fuzz/                  libFuzzer targets (VNC decoders and other network parsers)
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

# Live SSH test: a throwaway sshd on a loopback port, with its own keys
sudo mkdir -p /run/sshd                     # Debian and Ubuntu only
eval "$(crates/arc-ssh/scripts/live-sshd.sh up)"
cargo test -p arc-ssh --test live_ssh -- --ignored --nocapture
crates/arc-ssh/scripts/live-sshd.sh down
```

Fuzzing: libFuzzer targets under `fuzz/` cover the VNC decoders and other
network parsers; `.github/workflows/fuzz.yml` runs them nightly. `fuzz/README.md`
has the commands.

CI (`.github/workflows/ci.yml`) runs format, clippy and docs checks, the test
suite on Ubuntu x86_64, Ubuntu arm64, Intel macOS and Windows, and the three
live tests on Ubuntu.

## Roadmap

- Browser devices through Chrome DevTools Protocol (DOM, console, network,
  actions by element) and a standalone accessibility bridge (Windows UIA,
  macOS AX, Linux AT-SPI).
- Standalone SSH/SFTP and WinRM devices, Android ADB, and Kubernetes/Docker
  exec and port-forwarding; VM and console adapters (Proxmox, vSphere,
  libvirt, serial/Redfish).
- VNC: cursor-shape encoding, RFB over WebSocket tickets, RSA-AES types.
- RDP: an optional H.264 decoder for the graphics pipeline, RDPDR drive
  redirection and RemoteApp.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.

This repository is a clean-room implementation. It shares no code with the
AGPL-licensed `rustdesk-ai-remote` gateway; the RustDesk sidecar is a separate
program that `arc` runs and talks to over its documented loopback WebSocket API.
