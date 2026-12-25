# Security

## What `arc` protects

- **Device passwords** are stored only in `devices.enc`: one JSON document
  encrypted with XChaCha20-Poly1305 (random 192-bit nonce per save, AAD
  `arc-device-store-v1`, written atomically through a 0600 temporary file that
  is renamed into place). A wrong key is reported as such; the file is never
  overwritten with a different key until it has been read successfully.
- **The master key** is resolved in this order: `ARC_MASTER_KEY` (base64, 32
  bytes), `ARC_MASTER_KEY_FILE`, `ARC_MASTER_KEY_CMD` (a command that prints
  the key: wrap `security find-generic-password`, `secret-tool`, `pass` ...),
  then `master.key` in the config directory, created with mode 0600 on first
  use. The key file next to the store protects against copying the file alone,
  not against someone who can read the directory; use the command hook on
  machines you do not fully control.
- **The OS keychain** is opt-in: `ARC_MASTER_KEY=keychain` reads the key from
  the keychain on macOS and Windows (service `ai-remote-computer`, account
  `master-key`), creating the entry with a new random key on first use. It
  does not import an existing `master.key`, so devices saved under the file key
  have to be saved again. An unsigned binary that is rebuilt or upgraded makes
  macOS ask again before it may read the item, which hangs an unattended
  agent; that is why the key file stays the default. On other systems the
  keyword is an error: use `ARC_MASTER_KEY_CMD` there. `ARC_MASTER_KEY=file`
  names the key file explicitly.
- **Passwords in memory** live in `SecretString` (zeroed on drop, redacted in
  `Debug`/`Display`). They are passed to the RustDesk sidecar over stdin, never
  on its command line.
- **HTTP** requires `Authorization: Bearer <token>`; tokens are looked up with
  constant-time comparisons and must be at least 16 characters. Each agent has
  its own MCP endpoint and cannot use another agent's endpoint, sessions or
  (through the policy) devices. Without tokens the server refuses non-loopback
  binds and treats loopback callers as `anonymous`. REST requests and MCP
  messages are rate limited per agent and every request is audited.
- **Authorization**: `Policy` decides per agent which devices may be used and
  which capabilities are denied. Ad-hoc endpoints (`connect` with `endpoint`)
  are refused for agents restricted to named devices. The policy is applied
  again on every call that touches a session's display or data (`screenshot`,
  `input`, `clipboard`, `displays`, the text tools, `terminal`,
  `file_transfer`, `reconnect`), not only on `connect`. `session_history` and
  closing a session check only that the session belongs to the agent;
  `recording_start` also needs `screenshot`. An agent limited to named devices
  loses the use of a session whose device was deleted or re-addressed.
  `terminal_allow`/`terminal_deny` and `file_allow`/`file_deny` on an agent
  apply globs to the whole command line and to the remote file path; a deny
  match always wins. Only one live session can control a target at a time: a
  second agent connecting to the same address is refused with 403 until the
  first session closes.
- **Approvals**: capabilities listed in `require_approval` wait for an HTTP
  answer from a reviewer before `input`, `terminal`, `terminal_start`,
  `file_transfer`, mutating
  `file_manage` actions (`write`, `mkdir`, `remove`, `rename`) or a clipboard
  write runs.
  Anything but an explicit approval refuses the call (see below).
- **Background terminal job output** is kept in gateway memory (up to the
  per-stream cap) while the job runs and afterwards until the next start prunes
  finished jobs or the session closes; dropping the handle kills the process.
  It is never written to disk.
- **MCP hosts** see `readOnlyHint`/`destructiveHint` annotations, so input can
  be gated behind user approval.
- **Sidecar isolation**: the RustDesk sidecar's WebSocket has no authentication
  of its own. `arc` always binds it to `127.0.0.1` on a fresh port and is its
  only client; other local users could connect to that port while a session is
  open, exactly as they could to any loopback service of yours.
- **Android**: the `android` protocol runs the system `adb` with separate
  arguments (`-s <serial>` or `connect <serial>`), never a local shell; input
  text is shell-quoted for the device's `input text`. A device that is
  `offline` or `unauthorized` is an authentication error; clipboard, wheel and
  held modifiers are not supported.
- **SSH**: the companion only ever runs the system `ssh` and `scp` with
  `-o BatchMode=yes` first, so nothing prompts and an unknown or changed host
  key is an error, not a question. Your `ssh_config`, `ssh-agent` and
  `known_hosts` apply. Arguments reach the binaries as separate `argv` entries;
  no local shell parses them. The standalone `ssh` protocol uses the same
  rules, building `[user@]host` from the endpoint and allowing `ssh_options`
  only from the same allowlist; it never uses a device password.
- **Transfers** are confined on the gateway side: `file_transfer` reads and
  writes only inside the transfer directory (`--files-dir`, default `transfer`
  in the config directory). A local name may not be absolute, contain `..` or
  follow a symlink out of it, and an upload must name an existing regular
  file. A remote path may only contain ASCII letters, digits and
  `. _ ~ + @ , : - /` and may not start with `-`, so it cannot become an
  option or a shell metacharacter on the way. A download is stopped after ten
  minutes or one gibibyte and its partial file removed, and the transfer
  directory and the files in it are readable by the gateway user only.
- **`file_manage`** accepts only remote paths from the same inert character
  set as `file_transfer` (no shell metacharacters, no leading `-`), rejects NUL
  bytes and text above 256 KiB, and never removes directories recursively;
  `remove` uses `rmdir` for an empty directory and `rm -f` otherwise. The file
  policy globs apply to both paths of a `rename`, and mutating actions ask for
  approval when `file_transfer` requires it.
- **OCR** runs locally: the frame is encoded as PNG and piped into the
  `tesseract` binary on the gateway. Nothing is sent to a third party.

## Trust decisions you should know about

- **RDP TLS certificates are accepted untrusted by default** (like most RDP
  clients' "don't ask again"), because home-lab and xrdp servers rarely have
  certificates a public root signed. Set `tls=strict` on the device (or in
  general) to require a certificate valid for the host name. With CredSSP/NLA
  the credentials are still only sent inside TLS, but an active network
  attacker with a self-signed certificate could capture them in the
  untrusted mode.
- **VNC** is encrypted only when the server offers VeNCrypt with an X.509
  sub-type; `tls=auto` (the default) takes it when offered and
  `tls=required` refuses servers without it. `tls-verify=accept-untrusted`,
  the default, takes any certificate and logs its subject and SHA-256
  fingerprint; `tls-pin=sha256:<digest>` accepts only that certificate;
  `tls-verify=strict` needs a chain to a system root. Without TLS a VNC
  password only answers a DES challenge, and the screen and keystrokes are
  plaintext. Servers that offer only anonymous TLS (security type 18, or the
  TLSNone, TLSVNC and TLSPlain sub-types) cannot be encrypted: they use
  anonymous Diffie-Hellman, which this client does not negotiate. Give the
  device an `ssh` option and `arc` tunnels
  the display connection through SSH (`ssh -N -L` on a loopback port), so the
  traffic is encrypted as far as the SSH host; otherwise use VNC on trusted
  networks. The legacy `None` authentication is only selected when the server
  offers nothing else and the device does not ask for a specific method.
- **Apple's record layer**: macOS Screen Sharing sessions logged in through Apple's RSA (33) or SRP (36) type run in Apple's AES-128-CBC record layer with SHA-1 integrity over per-direction sequence numbers; a record that does not verify, or a Mac that does not confirm encryption, ends the session. Diffie-Hellman (30) sessions, VNC password sessions and `encryption=off` run in the clear unless tunnelled, and the session description says so.
- **macOS Screen Sharing (ARD) Diffie-Hellman** uses a prime supplied by the
  server (the client accepts 512-bit to 4096-bit groups; current macOS sends
  4096-bit ones); the private exponent is random
  per connection and the modpow (`num-bigint`) is not constant-time. The
  exponent is ephemeral: a leak would expose one session's credentials
  verification, and the scheme itself is Apple's legacy one. The user name and
  password are each cut to 63 bytes.
- **RDP connection failures** are classified as authentication failures by
  matching the error text, because the connector does not expose a stable
  logon-failure variant.
- **`terminal` and `file_transfer` run with the full rights of the SSH
  account** on the device. `arc` confines the gateway side of a transfer and
  can filter command lines and remote paths with the policy's globs, but those
  globs are a guard rail, not a sandbox: shell syntax can still compose a
  command the globs did not anticipate. Put the capabilities in `deny` or
  `require_approval` for agents that should not have that power.
- **The approval webhook sees the whole call.** `arguments` carries the
  commands (including text that would be typed), the terminal command line or
  the transfer paths, verbatim. `[approval] url` may be `http://`, and
  `[approval.headers]` sits in the config file as plain text: only point it at
  an endpoint you trust, over a network you trust.
- **Only `input`, `click_text`, `terminal`, `terminal_start`, `file_transfer`,
  mutating `file_manage` actions and a clipboard write ask for approval.**
  Listing another capability in `require_approval` changes nothing.
- **Recordings hold screen contents.** `recording_start` writes every
  screenshot and the commands of every input call to a fresh directory under
  the recordings directory, or to the relative subdirectory `dir` names below
  it. `dir` cannot lead outside it.
- **Rate limiting counts REST requests and MCP messages.** Each `/api`
  request and each message posted to `/mcp/{agent}` counts against the
  agent's limit.
- **Screenshots, clipboard text, recognised text, terminal output and
  downloaded files** pass through the MCP host and its model provider. Treat
  everything on the remote screen and everything a command prints as data that
  leaves your machine. An `idempotency_key` caches the result in gateway memory
  for ten minutes, including any screenshot image or clipboard text it held;
  nothing is written to disk.

## Approval webhook contract

A call asks for approval when its capability is in the agent's
`require_approval` list. An agent listed under `[agents.*]` uses only its own
list; agents not listed use the top-level one.

```toml
require_approval = ["input", "terminal", "file_transfer"]

[approval]
url = "https://approvals.example/decide"   # http(s) only; required once a capability needs approval
timeout_s = 30                             # 1 to 600; the default is 30

[approval.headers]
Authorization = "Bearer s3cret"
```

`arc` sends one `POST` with `Content-Type: application/json`, the configured
headers and this body:

```json
{
  "agent": "claude",
  "device": "192.168.1.10:5900",
  "capability": "input",
  "summary": "left click at (400,300) x1; type \"hello\"",
  "action": "input",
  "arguments": [{"type": "click", "x": 400, "y": 300}, {"type": "type", "text": "hello"}]
}
```

| Field | Content |
|---|---|
| `agent` | Agent name: `--agent` for stdio, the token's agent for HTTP |
| `device` | The session's address (`host:port`, or the RustDesk ID), not the saved device name |
| `capability` | `input`, `terminal` or `file_transfer` (`click_text` asks as `input`) |
| `summary` | One line for a human: the commands, `click "text" at (x,y)`, ``run `command` `` or the transfer paths; typed text is cut at 80 characters |
| `action` | Tool name over MCP (`input`, `click_text`, `terminal`, `file_transfer`) or `POST /input`, `POST /click_text`, `POST /terminal`, `POST /files` over REST |
| `arguments` | The call: the `commands` array for `input` (REST adds `coord_space` and `wait_settle_ms`), `{"query", "nth"}` for `click_text`, `{"command"}` for `terminal`, `{"direction", "local", "remote"}` for `file_transfer` |

`[approval] url` must be `https`, or `http` on a loopback address
(`127.0.0.1`, `::1`, `localhost`); the configuration is rejected otherwise,
and redirects are not followed.

The call waits at most `timeout_s` for the whole round trip. It runs only when
the endpoint answers 2xx with a JSON body that says yes:

| Answer | Result |
|---|---|
| `{"decision": "allow"}` (also `approve`, `approved`, `yes`; any case) | approved |
| `{"decision": "deny"}` (also `reject`, `denied`, `no`) | refused |
| `{"approve": true}`, `{"allow": true}`, `{"approved": true}` | approved |
| `{"approve": false}`, `{"allow": false}`, `{"approved": false}` | refused |
| any other 2xx body that is not such a decision | refused: "not a JSON decision" |
| a 3xx redirect | refused: "answered with a redirect; redirects are not followed" |
| any other non-2xx status | refused: "the approval endpoint denied the action: HTTP *status*" |
| no answer within `timeout_s` | refused: "did not answer in time" |
| connection failure | refused: "could not decide" |
| capability listed but no `[approval] url` | refused: "the policy has no [approval] url" |

When the answer says both yes and no, the no wins. Nothing else approves a call:
there is no fall-through, no cache and no default allow. A refusal is an
authorization error (`403` over REST), and the refused call is audited like
any other failure.

## Audit log

`arc serve` appends one JSON line per action to the audit file
(`--audit-file`, default `audit.log` in the config directory) unless
`--no-audit` is given:

```json
{"ts":1766486400000,"transport":"rest","agent":"claude","action":"POST /api/sessions/s-0123456789ab/input","target":"input","ok":true,"error":null,"duration_ms":812}
{"ts":1766486401000,"transport":"mcp-stdio","agent":"claude","action":"input","target":"s-0123456789ab","ok":false,"error":"-32602: access denied for agent claude: use the input capability","duration_ms":0}
```

| Field | Content |
|---|---|
| `ts` | Unix time in milliseconds |
| `transport` | `mcp-stdio`, `mcp-http` or `rest` |
| `agent` | Agent name |
| `action` | Tool name, or `METHOD path` for REST |
| `target` | Device address for `connect` (`-` for an ad-hoc endpoint), session id for the other tools, last path segment for REST |
| `ok` | Whether the call succeeded |
| `error` | `null`, or the error text: `code: message` for MCP, the HTTP reason phrase for REST |
| `duration_ms` | How long the call took |

Recorded: every MCP tool call except `list_devices` and `list_sessions`,
including policy denials and approval refusals, and every `/api` request that
carried a valid token and got past the rate limit. The file rotates at 5 MiB to
`audit.log.1` (one previous file is kept) and is opened in append mode for each
entry.

Never recorded: tool arguments, typed text, clipboard contents, screenshots,
recognised text, terminal output, passwords, master keys and bearer tokens.
Error texts come from `arc_core::Error`, which never holds a secret; an SSH
failure quotes the last 500 characters of `ssh`'s stderr.

Not recorded, by design: requests refused for a missing or invalid token or by
the rate limit (they return before the audit step), `/healthz`, MCP protocol
traffic other than tool calls, and anything when the log is disabled. The log
is not fail-closed: if the file cannot be written the action still runs and
the failure is reported on stderr. Opening the log is fail-closed: `arc
serve` refuses to start when the audit log cannot be opened, unless
`--no-audit` is given.

## Rate limiting

Every `/api` request and every MCP message (a `POST` to `/mcp/{agent}`) is
counted per agent in a 60 s window. Past
`--rate-limit` (default 600) the request is answered `429 Too Many Requests`
with a `Retry-After` header and `{"error": "rate limit exceeded, retry later",
"retry_after_s": N}` without reaching a handler. The counter is kept in memory
and starts empty at every launch. `--rate-limit 0` turns it off. `/healthz`
is not counted.

## Reporting

The disclosure process is in [SECURITY.md](../SECURITY.md). Open a private
security advisory on GitHub
(`https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/security/advisories`).
