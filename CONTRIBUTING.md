# Contributing

Issues and pull requests are welcome at
`https://github.com/hongkongkiwi-ai-lab/ai-remote-computer`.

Start with [README.md](README.md) for what `arc` does. [AGENTS.md](AGENTS.md)
holds the rules this document summarises, together with the protocol facts
that are easy to get wrong. [docs/architecture.md](docs/architecture.md) and
[docs/protocols.md](docs/protocols.md) describe the design.

## Clean-room rule

`arc` is a clean-room implementation, and it has to stay one.

- **Never contribute code or text copied from the AGPL-licensed
  `rustdesk-ai-remote` project or from any other AGPL or GPL source.** This
  covers transcribed functions, retyped lines under new names, comments, test
  vectors and documentation text.
- Write from protocol specifications and observed behaviour only: RFC 6143
  and the rfbproto repository for RFB (VNC and Screen Sharing), the MS-RD*
  protocol documents for RDP, and the documented loopback WebSocket API of
  the RustDesk sidecar. Where a document is silent, say so in a comment or
  a test instead of reading copyleft source for the answer.
- If you have read such source to learn how something works, do not write
  that part. Describe the behaviour in an issue instead.
- State in your pull request that the contribution is your own work, written
  from specifications and behaviour, and that you license it under MIT OR
  Apache-2.0.

## Prerequisites

- **Rust.** `rust-toolchain.toml` selects the current `stable` toolchain with
  the `rustfmt` and `clippy` components, so rustup installs it on the first
  `cargo` command. The workspace uses edition 2024 and needs Rust 1.94 or
  newer. `cargo build -p arc-cli` builds the `arc` binary, and
  `cargo install --path crates/arc-cli` installs it.
- **Git 2.29 or newer.** The repository uses the SHA-256 object format. A
  clone inherits it. When you create a repository by hand, use
  `git init --object-format=sha256`. For the same reason CI cannot check the
  repository out with `actions/checkout` and fetches with plain git instead.
  Keep that step when you edit `.github/workflows/ci.yml` or add a workflow.
- **Optional, for OCR: `tesseract`** (`brew install tesseract` or
  `apt install tesseract-ocr`). Without it `arc serve` logs that
  `find_text`, `click_text` and `wait_for_text` are unavailable. The OCR
  tests that need it are marked `#[ignore]`; run them with
  `cargo test -p arc-ocr -- --ignored`.
- **For the live tests:** Docker, and for the SSH test `sshd`, `ssh`,
  `ssh-keygen` and an `sftp-server` binary.
- **On Windows**, CI installs NASM for `aws-lc-rs`, the TLS provider that
  IronRDP uses.
- **At run time**, `terminal`, `file_transfer` and tunnels need the system
  `ssh` and `scp`.

## Commands

CI runs these four, so run them before pushing:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps    # CI sets RUSTDOCFLAGS=-D warnings
```

While iterating, run the crate you changed first, for example
`cargo test -p arc-backend-vnc`.

### Live tests

The live tests are `#[ignore]` integration tests, so `cargo test --workspace`
skips them. Run the one for the backend you touch. The RustDesk backend has
no live fixture; it is tested against a mock that speaks the documented
sidecar protocol.

VNC (Xvfb with x11vnc) and RDP (xrdp 0.10), as in `.github/workflows/ci.yml`:

```sh
docker build -t arc-test-vnc tests/fixtures/vnc
docker run -d --rm --name arc-test-vnc -p 5901:5900 arc-test-vnc

docker build -t arc-test-rdp tests/fixtures/rdp
docker run -d --rm --name arc-test-rdp -p 3390:3389 arc-test-rdp

# Docker's port proxy accepts before the server does, so wait for the ports
# inside the containers.
for container_port in arc-test-vnc:5900 arc-test-rdp:3389; do
  container=${container_port%%:*}
  port=${container_port##*:}
  for _ in $(seq 1 60); do
    docker exec "$container" bash -c "exec 3<>/dev/tcp/127.0.0.1/$port" 2>/dev/null && break
    sleep 1
  done
done

ARC_TEST_VNC=127.0.0.1:5901 ARC_TEST_VNC_PASSWORD=vncpass \
  cargo test -p arc-backend-vnc --test live_vnc -- --ignored --nocapture
ARC_TEST_RDP=127.0.0.1:3390 ARC_TEST_RDP_PASSWORD=rdppass \
  cargo test -p arc-backend-rdp --test live_rdp -- --ignored --nocapture

docker rm -f arc-test-vnc arc-test-rdp
```

SSH, against a throwaway `sshd` that the script starts on a loopback port as
the current user, with its own keys and `known_hosts` file. Nothing under
`~/.ssh` is read or written.

```sh
sudo mkdir -p /run/sshd    # Debian and Ubuntu
eval "$(crates/arc-ssh/scripts/live-sshd.sh up)"
cargo test -p arc-ssh --test live_ssh -- --ignored --nocapture
crates/arc-ssh/scripts/live-sshd.sh down
```

Record the result in your pull request when a backend changed: the commit,
the fixture image and the outcome.

### Fuzzing

LibFuzzer targets for the VNC decoders and the other network parsers live in
`fuzz/`, and `.github/workflows/fuzz.yml` runs them nightly.

## Code conventions

These come from [AGENTS.md](AGENTS.md), which has the full list.

- No `unwrap()` or `expect()` outside tests and `#[cfg(test)]` modules. A
  poisoned lock is reported as `Error::Backend`, and a missing value is an
  `Option`. Test modules use `#[allow(clippy::unwrap_used, clippy::expect_used)]`.
- The workspace lints in `Cargo.toml` are `clippy::all`, `unwrap_used`,
  `expect_used`, `dbg_macro` and `todo` at `warn`, and `-D warnings` makes
  every one of them an error. `unsafe` is forbidden workspace-wide. Every
  crate opts in with `[lints] workspace = true`.
- Never hold a `std::sync::Mutex` guard across an `.await`. Decode under a
  short lock, then publish.
- Logs go to stderr, never stdout, because stdout carries MCP on stdio.
  Nothing that can fire per frame, per packet or per input event is logged
  above `trace`.
- Passwords travel in `arc_core::SecretString`. Never format one into an
  error or a log line. `Debug` for `Endpoint`, `Device` and `MasterKey` is
  redacted.
- One `use` per crate. Comments are for non-obvious constraints only.
- Make the smallest diff that solves the task, with no drive-by refactors. A
  new protocol feature goes into its backend crate behind a device option,
  not into `arc-core` signatures.
- Keep every published `Frame` immutable: update the published buffer in
  place only while it is uniquely owned, otherwise allocate.

## Tests

- Every decoder and protocol path gets a unit or mock-server test that fails
  without the fix. Test observable behaviour: pixels, wire bytes, errors.
- Mock servers speak the real wire format (`crates/arc-backend-vnc/src/tests.rs`
  and the tests of `arc-backend-rustdesk`). Do not add a mock layer to
  production code.
- A mock can share a wrong assumption with the decoder it tests. When a live
  test and a mock test disagree, assume the mock is wrong: check RFC 6143 or
  the rfbproto repository, fix the mock, and add the live case as a unit
  test too.
- CI runs on Ubuntu (x86_64 and arm64), Intel macOS and Windows 2022. Run
  `cargo test --workspace` on an arm64 Mac yourself when you touch platform
  code.
- The MCP stdio smoke test is `crates/arc-cli/tests/mcp_stdio.rs`.

## How to add things

### A protocol backend

1. Add the variant to `Protocol` in `crates/arc-core/src/protocol.rs`: its
   default port, its description and the names `FromStr` accepts.
2. Create `crates/arc-backend-<name>/` with `[lints] workspace = true`. It
   implements `SessionBackend` (one connection to one remote display) and
   `BackendFactory` (`create` validates the endpoint without touching the
   network); both are in `crates/arc-core/src/backend.rs`. Add the crate to
   the workspace dependencies in `Cargo.toml`.
3. Register the factory in `backends()` in `crates/arc-cli/src/commands.rs`.
   One factory can serve several protocols: the RFB factory is registered
   for `vnc` and for `ard`.
4. Read protocol settings with `endpoint.option("key")`, as described under
   "A device option key".
5. Add unit and mock-server tests, a Docker fixture and a live test under
   `tests/fixtures/`, and document the protocol in `docs/protocols.md` and
   the README.

### An MCP tool

1. Add an arguments struct next to the other `*Args` types in
   `crates/arc-server/src/mcp.rs`. It derives `Deserialize` and `JsonSchema`,
   and its doc comments become the parameter descriptions the model reads.
2. Add the tool as a method of the `impl ArcMcp` block that carries
   `#[tool_router(router = tool_router)]`, decorated with
   `#[tool(name = "...", description = "...", annotations(...))]`. Fill in
   `read_only_hint`, `destructive_hint` and `idempotent_hint` honestly,
   because MCP hosts use them to auto-approve or to gate the tool.
3. In the handler, start with `self.session(&args.id, Capability::X)`, which
   checks session ownership and the policy. If the tool acts on the device,
   call `self.approve(...)` so that `require_approval` applies to it. Do the
   work through `App`, and finish with
   `self.typed("<tool name>", &args.id, started, result)` so that the call
   reaches the audit log.
4. A new permission is a new `Capability` variant in
   `crates/arc-policy/src/lib.rs`. Add it to `Capability::ALL` and to
   `capability_lower`.
5. Add the REST twin in `crates/arc-server/src/rest.rs`: a body struct that
   derives `Deserialize`, `Serialize` and `JsonSchema`, a handler that makes
   the same `check_session` and `approve` calls, a `.route(...)` line in
   `router()`, and an entry in the route list at the top of the file.
   Approval, policy and audit logging then apply to it exactly as for MCP.
6. Update the tool table in the README, and `docs/architecture.md` if the
   data flow changed. Test the behaviour in `App`, where the `mod tests` of
   `crates/arc-server/src/app.rs` builds it around a fake backend, and test
   the REST route in the `mod tests` of `rest.rs`.

### A device option key

- Options are free-form `KEY=VALUE` pairs, saved with
  `arc devices add ... --option KEY=VALUE`. No code checks the key names, so
  an unknown key is ignored without an error.
- Read a key in one place, with `endpoint.option("key")`, which treats an
  empty value as unset. Protocol settings belong in the backend crate
  (`security`, `tls`, `width`, `height`, `server`, `key`, `binary`). Settings
  of the gateway belong in `crates/arc-server/src/app.rs` (`ssh`,
  `ssh_options`, `ocr_language`).
- Reject a wrong value with `Error::InvalidArgument` that names the allowed
  ones, as the RDP backend does for `tls`.
- Document the key in the protocol table of the README and in
  `docs/protocols.md`, and test both the accepted and the rejected values.

## Issues

A good bug report lets someone else reproduce the problem. It has:

- What you ran: the `arc` command or the tool call with its arguments, and
  the output or error you got.
- The output of `arc --version`, your operating system, and whether `arc`
  was reached over stdio (and from which MCP host) or over HTTP.
- The protocol and the server product and version, for example `rdp` with
  `xrdp 0.10`.
- The policy that applied to the agent: the `[agents.*]` section of
  `config.toml`, with `[[tokens]]` removed.
- Log lines from `--log-level debug`, with passwords, tokens and private
  host names removed.
- For an input problem, the output of `session_history`.

Security problems go through [SECURITY.md](SECURITY.md) instead of a public
issue.

## Pull requests

The description needs three things:

- **What** changes, and **why**. Link the issue it fixes, if there is one.
- **How it was tested**: the commands you ran and their results. For a
  backend change, the live-test result with the commit, the fixture image
  and the outcome.
- **The regression surface**: which existing files and runtime paths
  changed, and why each change is unavoidable.

Also:

- A corner case whose fix needs new state (timers, caches, cross-component
  flags) is a known limit unless it crashes, loses data or weakens security.
  Describe it under "Known limits" in the description instead of adding the
  state.
- Confirm that the contribution follows the clean-room rule.
- A contribution is dual-licensed under MIT OR Apache-2.0, like the rest of
  the project.
