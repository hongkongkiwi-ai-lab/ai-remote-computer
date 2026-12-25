# ai-remote-computer: notes for coding agents

`arc` is an MCP/REST gateway that gives AI agents a remote desktop over VNC,
macOS Screen Sharing, RDP and RustDesk. Read `README.md` first; design notes are
in `docs/architecture.md`, `docs/protocols.md` and `docs/security.md`.

## Layout

- `crates/arc-core`: the `SessionBackend` trait, RGBA `Frame`s with a
  `generation` counter, the input model (`Command` expands to `InputEvent`),
  the `SessionManager` (connect timeout, reconnect with backoff, release on
  close, session limit) and `SessionHandle`: screenshots (crop, display,
  `changed_since`, image map for `coord_space=image`), input tracing
  (`changed_ratio`, loop warning), the 64-step history and QA recording.
  Image helpers live in `image.rs`.
- `crates/arc-backend-vnc`: RFB client shared by `vnc` and `ard` devices.
  `auth.rs` (None / VNC auth / Apple ARD), `decode.rs` (Raw, CopyRect, Hextile,
  Zlib, ZRLE), `keysym.rs`, `client.rs` (connection, update accounting,
  input, clipboard). `src/tests.rs` runs an in-process RFB mock on loopback.
- `crates/arc-backend-rdp`: IronRDP client engine. `RdpClient::run` is not
  `Send`, so each session gets its own thread with a current-thread runtime.
  `keys.rs` decides between scan codes and Unicode events; `cliprdr.rs` serves
  the clipboard.
- `crates/arc-backend-rustdesk`: spawns `headless-client` and speaks its JSON
  WebSocket API (one request in flight at a time).
- `crates/arc-backend-android`: drives the system `adb` (`ARC_ADB` or
  `options.binary`): `connect` checks `get-state` (and `adb connect` when a
  port is set), frames decode `exec-out screencap -p` PNG keeping the
  generation when pixels match, and input builds `adb shell input ...`
  commands (tap/swipe/text/keyevent) with shell quoting; no clipboard/wheel.
- `crates/arc-ocr`: `OcrEngine` trait, the `tesseract` CLI wrapper (PNG on
  stdin, TSV on stdout), `find` (box grouping and matching) and `draw_marks`.
  Blocking only; callers run it on `spawn_blocking`.
- `arc-ssh`: `SshSession` (one command, `scp` up and down, directory list /
  stat / text read-write / mkdir / remove / rename, `shell_quote`, and
  `Tunnel`), all through the system `ssh`/`scp` with `BatchMode=yes`; also
  `SshBackend` (`Protocol::Ssh`) for display-less SSH devices.
- `crates/arc-store`: `devices.enc`, one JSON document sealed with
  XChaCha20-Poly1305; key from env, file, command hook, the OS keychain
  (`ARC_MASTER_KEY=keychain`) or a generated file. `config_dir()` is the one
  place user-level paths come from.
- `crates/arc-policy`: TOML policy, `check(agent, device, capability)`,
  `access(agent).approval`, and `ApprovalDecision::parse` for webhook answers.
- `crates/arc-server`: `App` (state, per-agent session ownership, SSH
  companion, OCR, approval and audit entry points), `ArcMcp` (tools), the REST
  router, bearer tokens, `approval.rs` (webhook client) and `audit.rs`.
- `crates/arc-devices`: the `arc-devices` binary, a keyboard terminal UI (ratatui) over the device store: list, filter, add, edit, test (`arc probe`, then one screenshot) and remove. `probe.rs` repeats `commands::probe` because that one prints.
- `crates/arc-cli`: the `arc` binary (`serve`, `devices`, `screenshot`,
  `probe`, `doctor`).
- `fuzz/`: libFuzzer targets for the VNC decoders and other network parsers,
  run nightly by `.github/workflows/fuzz.yml`; see `fuzz/README.md`.
- `.github/workflows/release.yml`: builds the release artifacts on `v*` tags.

## Clean-room rule

Do not copy or transcribe code from `rustdesk-ai-remote`'s `gateway/` (AGPL-3.0)
or any other viewer. Design from behaviour and protocol documents only. The
RustDesk sidecar protocol is described in that project's
`docs/RUST_HEADLESS_CLIENT.md`; where the document is silent (input argument
names), say so in the code and tests rather than reading the AGPL source.

## Rust rules

- No `unwrap()`/`expect()` outside tests and `#[cfg(test)]` modules. Poisoned
  locks are reported as `Error::Backend`; missing values are `Option`.
- `clippy --all-targets -- -D warnings` and `cargo fmt --check` must pass;
  `unsafe` is forbidden workspace-wide.
- Never hold a `std::sync::Mutex` guard across an `.await`. Decode under a short
  lock, then publish.
- Logs go to stderr, never stdout (stdout carries MCP on stdio). Nothing that
  can fire per frame, per packet or per input event is logged above `trace`.
- Passwords travel in `arc_core::SecretString`; never format them into errors
  or logs. `Debug` for `Endpoint`, `Device` and `MasterKey` is redacted.
- One `use` per crate. Comments only for non-obvious constraints.
- Smallest diff that solves the task; no drive-by refactors. New protocol
  features go into their backend crate behind a device option (read with
  `Endpoint::option`), not into `arc-core` signatures.

## REST and MCP parity

Every MCP tool has one `/api` route (`close_all_sessions` excepted) and both
paths go through the same three steps in `App`: `check_session` (policy),
`approve` (when the capability needs it) and the audit log. Keep it that way
when adding a tool:

- add the handler in `mcp.rs` and wrap its result in `self.typed(...)` so it is
  audited; add the route in `rest.rs` and the row in the route table of its
  module comment;
- reuse the report structs from `mcp.rs` for the REST body;
- a new capability goes into `Capability`, `Capability::ALL` and
  `capability_lower`; the policy parses names in `snake_case` (`file_transfer`).

Facts that follow from the code, easy to get wrong:

- Only `input`, `click_text`, `terminal`, `terminal_start`, `file_transfer`,
  mutating `file_manage` actions (`write`, `mkdir`, `remove`, `rename`) and a
  clipboard write call `approve`; listing another capability in
  `require_approval` does nothing. An agent under `[agents.*]` uses only its
  own `require_approval`.
- `ssh_options` is an allowlist in `arc-ssh` (`ALLOWED_OPTIONS`): nothing that
  runs a program, forwards the agent or opens a control socket, and no
  `BatchMode` override. `SshTarget::with_option_list` splits on a comma only
  before an allowed key. An ad-hoc endpoint may not set `ssh`, `ssh_options`
  or `binary` at all.
- A `dir` given to `recording_start` is resolved by `App::recording_dir` and
  has to stay inside the recordings directory; a directory that holds files is
  refused (`SessionHandle::start_recording`), and starting needs `screenshot`.
- OCR reads frames through `SessionHandle::fresh_frame`, never through a
  screenshot: a screenshot would replace the agent's last image and change
  what `coord_space: image` refers to.
- `App::wait_for_change` takes the frame before waiting; the report is against
  that frame. `App::check_session` refuses an agent limited to named devices
  once its session matches no saved device.
- Downloads in `arc-ssh` are capped (`MAX_DOWNLOAD`, `MAX_DOWNLOAD_BYTES`) and
  a partial file is removed.
- Under `tls-verify=strict` or `tls-pin`, VNC TLS never falls back to a plain
  connection (`tls::stopped` returns `Failed`).
- A refusal is `Error::AccessDenied` (REST 403, MCP invalid params), never a
  timeout or a silent pass.
- The audit log records arguments never, results always; `AuditLog::record`
  must not fail the action it describes. `/healthz`, unauthenticated requests
  and rate-limited requests write no line.
- The rate limit and the REST audit live in the `gate` middleware: every
  `/api/` request and every MCP `POST` to `/mcp/{agent}` counts.
- Session features keep their state in `SessionHandle` (`trace`, `served`,
  `last_image`, `pointer`); do not add per-feature handles elsewhere.

## Protocol facts worth keeping in mind

- RFB is request-driven: keep exactly one incremental
  `FramebufferUpdateRequest` outstanding; an update that covers the whole
  framebuffer satisfies every pending request, any other update satisfies one.
  `refresh()` sends a non-incremental request and waits for full coverage.
  `flate2::Decompress::decompress_vec` only writes into reserved capacity.
- ZRLE `CPIXEL` is three bytes for the requested pixel format; RLE runs cross
  tile rows and tiles other than the first need their tile origin added.
- RDP frames arrive pushed; `refresh()` returns the newest frame. Text is sent
  as Unicode keyboard events, characters pressed with Ctrl/Alt/Meta as US
  set-1 scan codes. The `layout` option only advertises a KLID to the server.
- Every published `Frame` must be immutable: update the published buffer in
  place only while it is uniquely owned, otherwise allocate.
- `ssh` exits 255 when it could not connect, authenticate or trust the host;
  `arc-ssh` classifies that from stderr. Anything else, including a non-zero
  exit of the command, is output, not an error.
- The SSH companion rewrites a `vnc`/`ard` endpoint to `127.0.0.1:<tunnel
  port>` before `SessionManager::connect`; `App` keeps the real endpoint for
  policy checks and for the approval `device` field.
- Mock servers can share a wrong assumption with the decoder they test (it
  happened with 32-bit keysyms, the ExtendedDesktopSize layout and palette
  RLE run lengths). When a live test and a mock test disagree, assume the
  mock is wrong: check RFC 6143 (or the rfbproto repository for extensions),
  fix the mock and add the live case as a unit test too.
- ExtendedDesktopSize carries the new size in the rectangle header; its body
  is a screen count, three padding bytes and 16 bytes per screen. It is sent
  in answer to every non-incremental request, so never answer it with another
  one unless the size changed.

## Tests

- Every decoder and protocol path gets a unit or mock-server test that fails
  without the fix. Keep to observable behaviour (pixels, wire bytes, errors).
- Mock servers speak the real wire format (`arc-backend-vnc/src/tests.rs`,
  `arc-backend-rustdesk` tests); do not add a mock layer to production code.
  Server tests in `arc-server/src/{app,rest}.rs` use a fake backend and a
  fixed OCR engine; `arc-ssh` unit tests use fake `ssh`/`scp` scripts.
- Live tests are `#[ignore]` integration tests: `live_vnc` (`ARC_TEST_VNC`,
  `ARC_TEST_VNC_PASSWORD`, `ARC_TEST_VNC_TLS`; the `macos` test needs
  `ARC_TEST_ARD_USER` and `ARC_TEST_ARD_PASSWORD` and skips without them) and
  `live_rdp` (`ARC_TEST_RDP`, `ARC_TEST_RDP_PASSWORD`; `ARC_TEST_RDP_EXPECT=nla`
  on Windows) against the Docker fixtures in `tests/fixtures/`,
  and `arc-ssh`'s `live_ssh` against the throwaway sshd of
  `crates/arc-ssh/scripts/live-sshd.sh` (`eval "$(... up)"`, then
  `cargo test -p arc-ssh -- --include-ignored`, then `... down`). CI runs all
  three on Ubuntu, `live-windows.yml` runs the RDP test over CredSSP against
  a hosted Windows runner with Remote Desktop and NLA switched on, and
  `live-macos.yml` runs the macOS Screen Sharing logon test against a hosted
  macOS with Screen Sharing switched on (the logon and first frame only: a
  new account gets no session there).
  Run them when touching a backend. Nothing under `~/.ssh`
  is read or written: the script generates its own key and `known_hosts`.
  `live_rustdesk` (`ARC_TEST_RUSTDESK_ID`, `_PASSWORD`, `_SERVER`, `_KEY`,
  `ARC_RUSTDESK_CLIENT`; see `tests/fixtures/rustdesk/`) runs in
  `live-rustdesk.yml` against a RustDesk endpoint and a rendezvous server in
  Docker, with the sidecar run from the public
  `ghcr.io/hongkongkiwi-ai-lab/rustdesk-ai-remote` image as a black box
  (`tests/fixtures/rustdesk/sidecar-docker.sh`; it needs `ffmpeg`, which the
  image provides).
- The keychain round trip is macOS-only and ignored: `cargo test -p arc-store
  keychain -- --ignored` (it writes and removes the real keychain item).
- CI (`.github/workflows/ci.yml`) runs format, clippy and docs with
  `-D warnings`, then `cargo test --workspace` on `ubuntu-24.04`,
  `ubuntu-24.04-arm`, `macos-15-intel` (the arm64 hosted pool often has no
  runner) and `windows-2022`. Run `cargo test --workspace` on an arm64 Mac
  yourself when touching platform code.
- The MCP stdio smoke test is `crates/arc-cli/tests/mcp_stdio.rs`.
- Fuzz targets live under `fuzz/` and run nightly; add one for any new code
  that parses bytes from the network.

## Git

This repository uses the SHA-256 object format. GitHub Actions cannot check
such a repository out with `actions/checkout`, so the workflow fetches with
plain git (`git init --object-format=sha256`, then `git fetch` by commit);
keep that step when editing CI. A clone inherits the format; when creating a
repository by hand use `git init --object-format=sha256`.

Releases: bump `version` in the root `Cargo.toml` and the `version` literal
of the `#[tool_handler]` in `crates/arc-server/src/mcp.rs` (the macro takes a
literal, not `env!`), then push a `v*` tag. `.github/workflows/release.yml`
publishes the archives and `SHA256SUMS` and pushes
`ghcr.io/hongkongkiwi-ai-lab/ai-remote-computer:<version>` and `:latest`. The
Homebrew formula lives only in the unified tap
`hongkongkiwi-ai-lab/homebrew-tap`, whose `auto-update.yml` syncs it from the
release every day; this repository keeps no copy of it.

## Pull requests

- State the regression surface: which existing files and runtime paths changed
  and why each change is unavoidable.
- A corner case whose fix needs new state (timers, caches, cross-component
  flags) is a known limit unless it crashes, loses data or weakens security;
  write it under "Known limits" instead.
- Record live-test results (commit, fixture image, outcome) in the PR when a
  backend changed.
- Update `docs/protocols.md` for a new device option, the route table in
  `rest.rs` for a new route, and `README.md` for a new tool or flag.
