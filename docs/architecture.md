# Architecture

## Crates and data flow

```
MCP client ──stdio──▶ ArcMcp ─┐                         ┌─ VncBackend    (vnc, ard) ── TCP, or an SSH tunnel ──▶ device
MCP client ──HTTP───▶ ArcMcp ─┼─▶ App ─▶ SessionManager ─▶ SessionBackend ─┼─ RdpBackend    (rdp)
REST client ───────▶ axum ────┘   │         │                               └─ RustdeskBackend ─▶ headless-client sidecar
                                  │         └─ per session: history, recording, frames kept for changed_since
                                  ├─ DeviceStore (devices.enc) ◀─ MasterKey (env, file, command, keychain)
                                  ├─ Policy (TOML) ──▶ approval webhook
                                  ├─ AuditLog (JSON lines)
                                  ├─ OcrEngine (arc-ocr, tesseract)
                                  ├─ SshSession (arc-ssh): commands, scp, `ssh -L` tunnel
                                  ├─ files_dir, recordings_dir
                                  └─ owners: session id → Agent
```

| Crate | Holds |
|---|---|
| `arc-core` | `SessionBackend`, `Frame`, input model, `SessionManager` and `SessionHandle` (screenshots, input tracing, history, recording), image helpers |
| `arc-backend-vnc` | RFB client for `vnc` and `ard`: auth, decoders, keysyms, connection loop |
| `arc-backend-rdp` | IronRDP client engine: connector, session loop, bitmap graphics, input, CLIPRDR |
| `arc-backend-rustdesk` | Driver for the external `headless-client` sidecar |
| `arc-ocr` | `OcrEngine` trait, the `tesseract` CLI wrapper, text search, numbered markers |
| `arc-ssh` | `SshSession` and `Tunnel`: one remote command, `scp` transfers, port forwarding |
| `arc-store` | `devices.enc`, master-key resolution, configuration directory |
| `arc-policy` | `Policy`: device patterns, denied capabilities, approval rules, decision parsing |
| `arc-server` | `App`, `ArcMcp` (tools), REST router, bearer tokens, approval client, audit log |
| `arc-cli` | The `arc` binary: `serve`, `devices`, `screenshot`, `probe`, `doctor` (default builds include `vnc`/`ard`, `rdp`, `ssh`; optional backends are behind Cargo features `android`, `cdp`, `console`, `rustdesk`, `winrm`, or `all-backends`) |

`App` attributes every request to an `Agent`, applies the policy, asks for
approval where the policy says so, writes the audit log, and only hands out
sessions the agent opened. `SessionManager` owns the sessions; each session is
one `SessionBackend` plus a supervisor task.

## Backends

A `SessionBackend` is one connection to one remote display.

| Method | Contract |
|---|---|
| `connect()` | Connect and do not return until a complete first frame exists. May be called again to reconnect. |
| `wait_until_closed()` | Resolves when the connection ends. |
| `frame()` | Newest decoded frame, or `None` before the first one. Never blocks. |
| `frame_after(generation, timeout)` | Waits for a newer frame. |
| `refresh(timeout)` | Asks the remote for a complete fresh frame (VNC: non-incremental request; RDP: returns the pushed newest frame; RustDesk: takes a screenshot). |
| `displays()` | The remote displays and where each starts inside the frame. VNC and RDP report one display with id 0; RustDesk lists what the sidecar reports. |
| `input(events)` | Low-level pointer, wheel and key events, in order. |
| `clipboard(op)` | Get or set plain text. |
| `disconnect()` | Releases pressed keys and buttons, then closes. |

`BackendFactory::create` validates an `Endpoint` without touching the network;
`BackendRegistry` maps protocols to factories (the RFB factory serves `vnc` and
`ard`). Protocol-specific behaviour is selected by device options read with
`Endpoint::option`, never by new methods on the trait.

## Frames

A `Frame` is RGBA8 (4 bytes per pixel, alpha 255), row-major, shared through an
`Arc<[u8]>`. It never changes after publication. `generation` increases with
every published change; callers compare generations to detect change and to
express "only give me a new frame if it differs from the one I have".

Backends decode into a private buffer that always mirrors the newest frame
(incremental updates are drawn on top of it). On publish, if nobody else holds
the previous frame its pixels are updated in place; otherwise a new frame takes
the decoded buffer and the decode buffer is refilled with a copy.

## Sessions

`SessionManager::connect` creates the backend, spawns a supervisor and waits
for the first frame (default 20 s). The supervisor then:

1. marks the session `Connected` and waits for the connection to end;
2. on a retryable error waits 2, 4, 8, 16 s and reconnects (up to 5 times);
3. on `AuthFailed`, `InvalidArgument`, `Unsupported` or too many attempts,
   marks it `Failed { reason }` and stops.

Failed sessions stay listed until the next connect so the reason can be read
with `session_status`; the connect error names the session id. `reconnect`
reuses the id. `close` releases pressed input and removes the session. At most
`--max-sessions` sessions (default 8, all agents together) may be connecting,
connected or reconnecting at once; the next `connect` fails with
`TooManySessions`.

### Screenshots

`SessionHandle::screenshot` asks the backend for a fresh frame (15 s timeout)
and `render_frame` turns it into an image according to `ScreenshotOptions`:

1. `if_changed_since` equal to the frame generation returns `Unchanged`
   without encoding anything.
2. `display` looks the id up in `backend.displays()` and crops to that region
   (intersected with `crop`).
3. `changed_since` diffs the frame against the one kept from that earlier
   screenshot: no differing pixels returns `Unchanged`, otherwise the image is
   cropped to the bounding box of the change (intersected with `crop`) and the
   box plus the changed ratio travel with the image.
4. The frame is cropped, downscaled to `max_width`, given an optional grid and
   encoded as PNG or JPEG.

The session records the image-to-frame mapping of the last screenshot, so
`input` with `coord_space = image` can lift coordinates back to display pixels,
and keeps the frames of the last 8 screenshots for `changed_since`. With `find`,
OCR runs on the full frame first and numbered markers are drawn onto a copy
that is then rendered with the same options.

### Input

`SessionHandle::input_traced` expands `Command`s into `InputEvent`s with pauses
between drag steps and after clicks, sends them in order (flushing before every
pause) and optionally waits for the screen to settle: no new frame for
`wait_settle_ms`, at most four times that plus 2 s. It then reports

- `generation`, the frame generation observed after the input;
- `changed_ratio`, the fraction of pixels that differ between the frames before
  and after, or `None` when the generation did not change;
- `warning`, set when the trailing run of input batches with the same JSON
  fingerprint and no visible effect after each reaches three. A visible effect
  is a frame in which at least `MIN_EFFECT_RATIO` (0.02 %) of the pixels
  changed, so a clock or a caret does not count. A batch with a different
  fingerprint, or one after which the screen changed, ends the run.

The pointer position persists between calls, so `click` without coordinates
presses where the pointer is.

### History and recording

Every session keeps a trace of at most 64 steps, oldest first, served by
`session_history` and `GET /history`. A `StepRecord` holds `seq`, `at_ms`
(unix milliseconds), `action`, `summary`, `generation_before`,
`generation_after`, `changed_ratio`, `duration_ms` and `warning`. Recorded
actions: `connect` (summary: the endpoint address), `input` (`N command(s)`),
`screenshot` (`WxH image`) and `clipboard` (`get` or `set`). An `input` step
carries the loop warning when one was raised.

`App::wait_for_change` (behind `wait_for_screen_change` and
`GET /wait_for_change`) takes the current frame before waiting and reports
`changed`, `changed_ratio` and `bounds` against that frame.

`recording_start` writes a QA recording to a directory: a fresh one under the
recordings directory by default (`<unix milliseconds>-<session id>`), or the
relative subdirectory `dir` names below it; nothing outside it. A `dir` that
already holds files is refused, so a restart never overwrites an earlier
recording; restarting without `dir` moves to a fresh directory. Starting needs
the `screenshot` capability. Files are
numbered per recording: `NNNN-input.json` (the commands of one
input call), `NNNN-before.png` and `NNNN-after.png` (the frames around it) and
`NNNN-screenshot.png` (a copy of every screenshot as served; `.jpeg` for JPEG
screenshots). Write failures are logged and skipped. Directories and files
are readable by the gateway user only. `recording_stop` ends it and returns
the directory.

## Server

`ArcMcp` holds `Arc<App>` and the `Agent`. One handler instance serves one
agent over one transport (`mcp-stdio` or `mcp-http`). Tools are thin: policy
check, approval round trip when required, session lookup, one backend call.
`screenshot` and `input` with `return_screenshot` return a text block with
metadata followed by an image block.

`App::connect` checks the policy, resolves a saved device or an ad-hoc
endpoint (ad-hoc endpoints are refused for agents limited to named devices,
and may not carry `ssh` or `ssh_options`),
reuses the agent's live session to the same address, attaches an SSH companion
when the device has an `ssh` option, and records the session's owner. Every
later call on the session checks ownership and applies the policy again with
the saved device's name, when there is one. An agent limited to named devices
loses that grant when the session no longer matches a saved device. A
`connect` cancelled after the manager connected closes the session again
(`Unclaimed`), and failed sessions that the manager evicts take their metadata
and SSH tunnel with them (`forget_evicted`).

HTTP is one axum `Router` with `/api/*`, `/healthz` and one
`StreamableHttpService` per token-bearing agent at `/mcp/{agent}`. Two
middleware layers wrap it:

- `require_token` (outer): `/healthz` passes; any other request needs
  `Authorization: Bearer <token>` that maps to an agent, except when no tokens
  are configured at all, when loopback callers are the agent `anonymous`. On
  `/mcp/{agent}` the token must belong to that agent.
- `gate` (inner): counts and audits every `/api/` request, and counts every
  MCP message (a `POST` to `/mcp/{agent}`).

### Rate limiting

`gate` keeps, per agent, the start of a 60 s window and a request count for
paths under `/api/` and for MCP messages. Once the count passes `--rate-limit` (default 600) the
request is answered `429` with a `Retry-After` header and a `retry_after_s`
field holding the seconds until the window resets. `--rate-limit 0` turns the
limit off. `/healthz` and the `/mcp` endpoints are not counted. The counters
live in memory and start empty at every launch.

### Approvals

`Policy::access(agent).approval` lists the capabilities that need a human
answer. `App::approve` returns at once when the capability is not listed.
Otherwise it POSTs the question to `[approval].url` on a blocking thread and
waits at most `timeout_s` (default 30), without following redirects. Only
`input` (also `click_text`), `terminal`, `file_transfer` and a clipboard
write ask. Every refusal, including a missing
endpoint, a timeout or an unreadable answer, becomes
`Error::AccessDenied { reason: "approval required: ..." }`, which REST reports
as 403 and MCP as an invalid-params error. The wire contract is in
[security.md](security.md).

### Audit log

`AuditLog` appends one JSON line per entry, reopening the file for each write
on a blocking thread, and renames it to `.log.1` once it reaches 5 MiB, keeping
that one previous file. One writer at a time does check, rotate and append, and
a file that does not end with a newline (a write cut short by a full disk) gets
one first, so no two entries are glued together. Writing never fails the action it describes: an
unwritable log is reported with a warning and skipped.

- MCP tools audit their own result with the transport name.
- REST is audited by `gate` from the response status of `/api/` requests, so a
  request refused for a missing or invalid token, or by the rate limit, leaves
  no line.
- `arc serve` refuses to start when the audit log cannot be opened; with
  `--no-audit` there is no log.

## OCR

`arc-ocr` keeps OCR behind the `OcrEngine` trait; `Tesseract` is the one
implementation. For each recognition it encodes the RGBA frame as PNG, runs

```
tesseract stdin stdout -l <languages> --psm 11 tsv
```

with a 20 s limit, and turns the level-5 rows of the TSV (word boxes with a
confidence of 0 to 100) into `TextBox`es in reading order. `detect` finds the
binary on `PATH`; `--tesseract` names one; `--no-ocr` leaves `App` without an
engine, and the text tools then answer `Unsupported`.

`find` groups the boxes into lines (boxes whose vertical spans overlap by at
least half of the shorter one), sorts each line left to right and matches the
query, lower-cased with single spaces, against one box or against a run of at
most 8 adjacent boxes joined by spaces: whole-run equality with `exact`, a
substring otherwise. A hit is the union rectangle of its boxes with their
lowest confidence; hits are returned top to bottom, left to right and never
overlap.

`App::find_text` takes the newest frame through
`SessionHandle::fresh_frame`, never through a screenshot, so the agent's last
screenshot (image coordinates, served generations, history, recording) stays
as it was. It recognises the frame on a blocking thread with the device's
`ocr_language` (default `eng`) and returns the matches with their centre
points. `wait_for_text` repeats that after every frame change
until the text appears or the timeout passes. `screenshot` with `find` draws a
marker per match (`draw_marks`: a 1-pixel magenta outline and a small label with
the 1-based index at the top-left corner; indexes above 99 get the outline only)
on a copy of the frame before it is cropped and scaled; the markers are listed
in the metadata in frame coordinates.

## SSH companion and tunnel

A device with an `ssh` option gets an `SshSession` for the life of its session.
It drives the system `ssh` and `scp` binaries (`ARC_SSH`, `ARC_SCP`, else
`PATH`), so the user's `ssh_config`, `ssh-agent` and `known_hosts` apply. Every
call passes `-o BatchMode=yes` before anything else, so nothing ever prompts: an
unknown or changed host key is an error, and `BatchMode` cannot be overridden.
The target's `ssh_options` follow, then
`ConnectTimeout=10`; operands are passed as separate arguments after `--`, so
no local shell is involved.

- **Tunnel** (`vnc` and `ard` only): before the display connects, `arc` starts
  `ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:<free port>:<display host>:<port>`
  and rewrites the display endpoint to `127.0.0.1:<free port>`, so the display
  never crosses the network in plain text and the display port is reached from
  the SSH host. The port is picked before `ssh` binds it; if another process
  takes it, `ssh` exits and its stderr becomes the error. The tunnel process is
  killed when the session closes. `rdp` devices get the companion without a
  tunnel; a `rustdesk` device with an `ssh` option is refused.
- **`terminal`**: `ssh -- <destination> <command>`; the command is one argument
  and the remote shell receives it verbatim. Exit status 255 means `ssh` itself
  failed and is classified from its stderr (authentication or host key →
  `AuthFailed`; unresolved name, refused or timed-out connection →
  `ConnectionClosed`). Any other status, including a non-zero one, is a
  `CommandOutput`. Past the timeout the local `ssh` is killed and the output
  gathered so far is returned with `timed_out`.
- **`file_transfer`**: `scp -B`. The local name is resolved under the transfer
  directory and refused when it is absolute, contains `..` or follows a symlink
  out of it; the remote path may only contain ASCII letters, digits and
  `. _ ~ + @ , : - /` and may not start with `-`. Transfers have no overall
  timeout.
