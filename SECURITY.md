# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | The latest 0.1.x release only |
| Older releases | No |

Only the newest 0.1.x release receives security fixes. There are no
maintenance branches for older releases.

## Reporting a vulnerability

1. Open the **Security** tab of the repository and click **Report a
   vulnerability**, or go to
   `https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/security/advisories/new`.
   This creates a private advisory that only the maintainers can see.
2. **Do not open a public issue, pull request or discussion** for a security
   problem.
3. There is no security e-mail address or PGP key. The GitHub form is the only
   channel.

A useful report has the output of `arc --version` or the commit, the protocol
and the server product and version, the policy that applied to the agent (the
`[agents.*]` section, without `[[tokens]]`), what you did, what happened, the
impact, and log lines with passwords and tokens removed.

Our targets, not guarantees, are to acknowledge a report within 3 days and to
assess it within 14 days: whether it is in scope, how severe it is, and
whether we will fix it.

Disclosure is coordinated. A confirmed issue is fixed in the newest 0.1.x
release and published together with a GitHub Security Advisory, on a date we
agree on with you. Please keep the details private until then.

We welcome good-faith security research and will not pursue legal action
against anyone who acts within this policy: stays inside the scope below, goes
no further than needed to demonstrate the issue, and gives us time to fix
before publishing.

## Scope

In scope:

- Remote code execution, a crash or a hang in `arc` caused by protocol input
  from a malicious or compromised server: VNC or Screen Sharing (RFB), RDP, or
  the RustDesk sidecar.
- An authentication or policy bypass: reaching a device, capability, session
  or agent that the tokens or the policy do not grant.
- An approval bypass: running `input`, `terminal` or `file_transfer` although
  the policy requires an approval for it.
- Reading or writing files on the gateway host outside the transfer directory.
- Device passwords, bearer tokens or the master key in logs, error messages,
  audit output or API responses.
- Server-side request forgery through the approval URL.

Out of scope:

- Anything that needs code execution on the gateway host or an account there.
  Such a user can read the configuration directory and the device store by
  design.
- An agent doing what the policy and the approvals allow, for example running
  commands on a device through `terminal` when nothing denies or gates that
  capability.
- Self-inflicted denial of service, such as a permissive policy, `--no-audit`
  or a lost master key. The security model below says what each setting does.
- Vulnerabilities in the upstream libraries and programs that `arc` uses:
  IronRDP, rmcp, axum, ureq, OpenSSH and the RustDesk `headless-client`
  sidecar. Report those upstream too, and tell us as well, so we can update
  or document a workaround.
- Social engineering, phishing, and attacks that need physical access.

## Security model

Read this before exposing `arc` to an agent you do not fully trust.
[docs/security.md](docs/security.md) has the details.

### Who is calling

- Over **stdio** (`arc serve` without `--http`) the MCP host that started
  `arc` is trusted without authentication. It runs as the agent named by
  `--agent` (default `stdio`).
- Over **HTTP** (`arc serve --http ADDR`) every route except `/healthz` needs
  `Authorization: Bearer <token>`. Each agent has its own `/mcp/<agent>`
  endpoint, and a token for one agent is refused on another agent's endpoint.
  Sessions belong to the agent that opened them.
- **Without tokens**, `arc serve` refuses to listen on any address other than
  loopback, and on loopback it treats every caller as the agent `anonymous`
  without authentication. Any local process can then use it.
- The policy in `config.toml` decides per agent which devices and which
  capabilities are allowed. **Without a policy file, every agent may use
  every device with every capability, and nothing is ever held for
  approval.**

### What is encrypted at rest, and what is not

- `devices.enc` holds every saved device in one JSON document sealed with
  XChaCha20-Poly1305: host, port, user name, password and options. It is
  rewritten atomically through a file with mode 0600.
- The 256-bit master key comes from `ARC_MASTER_KEY` (base64, or `keychain`
  for the OS keychain on macOS and Windows), else `ARC_MASTER_KEY_FILE`, else
  `ARC_MASTER_KEY_CMD`, else `master.key` in the configuration directory,
  which is created with mode 0600 on first use. The key file protects only
  against a copy of `devices.enc` on its own: anyone who can read the
  configuration directory can decrypt the store. `ARC_MASTER_KEY=keychain` is
  opt-in because an unsigned binary that was rebuilt or upgraded makes macOS
  ask again before it may read the key, which hangs an unattended agent.
- **Not encrypted**: `config.toml` (bearer tokens, policy, approval URL and
  headers), `master.key`, `audit.log`, files in the transfer directory,
  recordings (screenshots and input commands, under the recordings
  directory), and screenshots saved by `arc screenshot --out`.
  File permissions are their only protection.
- Device passwords are in memory while `arc` runs. Agents never receive one:
  a device listing shows the host, port, user name and whether a password is
  set. Passwords are redacted from debug output and are not written to the
  log or to the audit log.

### What an approval webhook can and cannot stop

- `require_approval` lists the capabilities that wait for a human decision,
  and `[approval] url` names the endpoint. A per-agent `require_approval`
  replaces the policy-wide list.
- Approval is asked before each `input`, `click_text`, `terminal` and
  `file_transfer` call, and before a `clipboard` call that replaces the
  remote clipboard (reading it does not ask). No tool asks for any other
  capability; listing one such as `screenshot` is accepted by the policy but
  changes nothing.
- The endpoint must be `https`, or `http` on a loopback address
  (`127.0.0.1`, `::1`, `localhost`), because the request carries those
  arguments; the configuration is rejected otherwise. Redirects are not
  followed.
- The endpoint receives a JSON `POST` with the agent, device, capability, a
  one-line summary, the tool name and the raw arguments of the call, for
  example the command to run or the text to type. Treat the endpoint as
  trusted with that content.
- It fails closed. The action runs only on a `2xx` answer whose JSON body
  says allow (`{"decision":"allow"}`, `{"approve":true}` or
  `{"allow":true}`). A denial, any other status, a body that is not a
  decision, a timeout (`timeout_s`, default 30 seconds), an unreachable
  endpoint, or a required approval with no `[approval] url` refuses the
  action.
- It decides once, before the call. After an approval nothing can be revoked:
  an approved `terminal` command runs until it exits or reaches its timeout
  (at most 120 seconds), and an approved `input` call sends everything it
  contains. The endpoint sees only what the agent sent, not the screen, so it
  has to judge the summary and the arguments.

### Transport

- **VNC and Screen Sharing are in plain text unless the server offers TLS.**
  A VNC password only answers a DES challenge; everything after it crosses
  the network unencrypted. When the server offers VeNCrypt with an X.509
  sub-type, `arc` uses it by default (`tls=auto`). `tls-verify=accept-untrusted`,
  the default, accepts any certificate (its subject and fingerprint are
  logged); `tls-pin=sha256:<digest>` pins one; `tls-verify=strict` requires a
  certificate the system trusts. Anonymous TLS (security type 18 and the
  TLSNone, TLSVNC and TLSPlain sub-types) is not supported, because its
  servers use anonymous Diffie-Hellman. With an `ssh` option on the device,
  the display connection goes through an SSH tunnel instead.
- **RDP** uses TLS. By default (`tls=accept-untrusted`) the server
  certificate is not validated, so an active network attacker with a
  self-signed certificate could capture the credentials. `tls=strict`
  requires a certificate valid for the host name.
- **`terminal` and `file_transfer`** run through the system `ssh` and `scp`,
  so the user's `ssh_config`, `ssh-agent` and `known_hosts` apply. Every call
  passes `BatchMode=yes`: nothing prompts, and an unknown or changed host key
  is an error. The device's `ssh_options` are added as `-o` options.
  - `terminal` runs the command through the device's login shell as the
    account the device's `ssh` setting names, so the agent can do whatever
    that account can.
  - `file_transfer` touches the gateway only inside the transfer directory
    (`transfer` in the configuration directory, or `--files-dir`), refusing
    `..` and symlinks that lead out of it. The remote path may be anything
    that account can read or write. Downloads land on the gateway, not on the
    agent's machine; one is stopped after ten minutes or one gibibyte and what
    it wrote until then is removed, so a device file such as `/dev/zero`
    cannot fill the disk.
  - The `ssh` destination and options of a saved device are the operator's,
    and `ssh_options` accepts only connection and key options from a fixed
    list (never `ProxyCommand`, `ProxyJump`, `ForwardAgent`, `RemoteCommand`
    or anything else that runs a program). An ad-hoc endpoint (`connect` with
    `endpoint`) may not set `ssh`, `ssh_options` or the RustDesk `binary` at
    all: an agent gets a companion, or a sidecar program, only for a device
    the operator saved.
- **RustDesk** goes through the external `headless-client` sidecar. Its
  loopback WebSocket has no authentication. `arc` binds it to `127.0.0.1`, so
  other local users could connect to it while a session is open.
- **Screenshots and clipboard text leave your machine** through the MCP host
  and its model provider. Treat everything on the remote screen as data that
  leaves the machine.

### Audit log and rate limit

- The audit log is JSON lines in `audit.log` in the configuration directory
  (`--audit-file FILE`, `--no-audit`), rotated at 5 MiB with one previous
  file kept. Each line has the time, transport, agent, tool name or
  `METHOD path`, target, success, error text and duration. It holds no
  arguments and no secrets. There is one line per MCP tool call and one per
  REST `/api` request.
- `arc serve` refuses to start when the audit log cannot be opened, unless
  `--no-audit` is given. After start-up the log is best effort: a failed
  write is reported and the line is skipped; the action it describes still
  runs.
- `--rate-limit N` (default 600, `0` turns it off) allows each agent N
  requests per minute and answers the rest with `429` and `Retry-After`.
  Every REST `/api` request and every MCP message sent to `/mcp/<agent>`
  (each is a `POST`) counts. It does not apply to stdio.

### Hardening checklist

- Keep HTTP on loopback, or configure a token for every agent before
  listening anywhere else. Use long random tokens; the 16-character minimum
  is enforced for `--token`.
- Write a policy with `default = "deny"`. Give each agent a non-empty
  `devices` list and deny every capability it does not need. A `devices`
  list also stops the agent from using ad-hoc endpoints.
- List `terminal`, `file_transfer` and `input` in `require_approval`, and
  set an `[approval]` URL that uses HTTPS and carries an authorization header
  from `[approval.headers]`.
- Set `--rate-limit` to what the agent needs.
- Keep the audit log on, in a place only the gateway user can write.
- Use view-only or otherwise restricted accounts on devices where the agent
  only has to look, and a restricted SSH account for `terminal`. Set
  `tls=strict` on RDP devices that have a proper certificate, and give VNC
  devices an `ssh` option, or a `tls-pin` when their server offers VeNCrypt.
- Keep the master key out of the configuration directory on machines you do
  not fully control: use `ARC_MASTER_KEY=keychain`, `ARC_MASTER_KEY_CMD` or
  `ARC_MASTER_KEY_FILE`.
- Run `arc` as a dedicated user, because `terminal` and `file_transfer` act
  with that user's SSH identity.
