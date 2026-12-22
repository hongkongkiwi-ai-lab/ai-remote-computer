# ai-remote-computer: notes for coding agents

`arc` is an MCP/REST gateway that gives AI agents a remote desktop over VNC,
macOS Screen Sharing, RDP and RustDesk. Read `README.md` first; design notes are
in `docs/architecture.md`, `docs/protocols.md` and `docs/security.md`.

## Layout

- `crates/arc-core`: the `SessionBackend` trait, RGBA `Frame`s with a
  `generation` counter, the input model (`Command` expands to `InputEvent`),
  the `SessionManager` (connect timeout, reconnect with backoff, release on
  close) and image helpers (encode, crop, scale, grid, diff).
- `crates/arc-backend-vnc`: RFB client shared by `vnc` and `ard` devices.
  `auth.rs` (None / VNC auth / Apple ARD), `decode.rs` (Raw, CopyRect, Hextile,
  Zlib, ZRLE), `keysym.rs`, `client.rs` (connection, update accounting,
  input, clipboard). `src/tests.rs` runs an in-process RFB mock on loopback.
- `crates/arc-backend-rdp`: IronRDP client engine. `RdpClient::run` is not
  `Send`, so each session gets its own thread with a current-thread runtime.
- `crates/arc-backend-rustdesk`: spawns `headless-client` and speaks its JSON
  WebSocket API (one request in flight at a time).
- `crates/arc-store`: `devices.enc`, one JSON document sealed with
  XChaCha20-Poly1305; key from env, file, command hook or a generated file.
- `crates/arc-policy`: TOML policy, `check(agent, device, capability)`.
- `crates/arc-server`: `App` (state plus per-agent session ownership), `ArcMcp`
  (tools), REST router, bearer tokens.
- `crates/arc-cli`: the `arc` binary.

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
  features go into their backend crate behind a device option, not into
  `arc-core` signatures.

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
  set-1 scan codes.
- Every published `Frame` must be immutable: update the published buffer in
  place only while it is uniquely owned, otherwise allocate.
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
- Live tests are `#[ignore]` integration tests driven by `ARC_TEST_VNC` /
  `ARC_TEST_RDP` against the Docker fixtures in `tests/fixtures/`; CI runs them
  on Ubuntu. Run them when touching a backend.
- CI runs on Ubuntu, Intel macOS (`macos-15-intel`; the arm64 hosted pool
  often has no runner) and Windows. Run `cargo test --workspace` on an arm64
  Mac yourself when touching platform code.
- The MCP stdio smoke test is `crates/arc-cli/tests/mcp_stdio.rs`.

## Git

This repository uses the SHA-256 object format. GitHub Actions cannot check
such a repository out with `actions/checkout`, so the workflow fetches with
plain git (`git init --object-format=sha256`, then `git fetch` by commit);
keep that step when editing CI. A clone inherits the format; when creating a
repository by hand use `git init --object-format=sha256`.

## Pull requests

- State the regression surface: which existing files and runtime paths changed
  and why each change is unavoidable.
- A corner case whose fix needs new state (timers, caches, cross-component
  flags) is a known limit unless it crashes, loses data or weakens security;
  write it under "Known limits" instead.
- Record live-test results (commit, fixture image, outcome) in the PR when a
  backend changed.
