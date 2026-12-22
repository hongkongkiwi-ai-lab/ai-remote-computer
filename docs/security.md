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
- **Passwords in memory** live in `SecretString` (zeroed on drop, redacted in
  `Debug`/`Display`). They are passed to the RustDesk sidecar over stdin, never
  on its command line.
- **HTTP** requires `Authorization: Bearer <token>`; tokens are looked up with
  constant-time comparisons and must be at least 16 characters. Each agent has
  its own MCP endpoint and cannot use another agent's endpoint, sessions or
  (through the policy) devices. Without tokens the server refuses non-loopback
  binds and treats loopback callers as `anonymous`.
- **Authorization**: `Policy` decides per agent which devices may be used and
  which capabilities are denied. Ad-hoc endpoints (`connect` with `endpoint`)
  are refused for agents restricted to named devices.
- **MCP hosts** see `readOnlyHint`/`destructiveHint` annotations, so input can
  be gated behind user approval.
- **Sidecar isolation**: the RustDesk sidecar's WebSocket has no authentication
  of its own. `arc` always binds it to `127.0.0.1` on a fresh port and is its
  only client; other local users could connect to that port while a session is
  open, exactly as they could to any loopback service of yours.

## Trust decisions you should know about

- **RDP TLS certificates are accepted untrusted by default** (like most RDP
  clients' "don't ask again"), because home-lab and xrdp servers rarely have
  certificates a public root signed. Set `tls=strict` on the device (or in
  general) to require a certificate valid for the host name. With CredSSP/NLA
  the credentials are still only sent inside TLS, but an active network
  attacker with a self-signed certificate could capture them in the
  untrusted mode.
- **VNC** has no transport encryption. A VNC password authenticates the
  challenge with DES; everything after that (including the screen and
  keystrokes) is plaintext. Use VNC on trusted networks or tunnel it (SSH
  tunnel support is on the roadmap). The legacy `None` authentication is only
  selected when the server offers nothing else and the device does not ask for
  a specific method.
- **macOS Screen Sharing (ARD) Diffie-Hellman** uses a 1024-bit prime supplied
  by the server; the private exponent is random per connection and the modpow
  (`num-bigint`) is not constant-time. The exponent is ephemeral: a leak would
  expose one session's credentials verification, and the scheme itself is
  Apple's legacy one.
- **RDP connection failures** are classified as authentication failures by
  matching the error text, because the connector does not expose a stable
  logon-failure variant.
- **Screenshots and clipboard text** pass through the MCP host and its model
  provider. Treat everything on the remote screen as data that leaves your
  machine.

## Reporting

Open a private security advisory on GitHub
(`https://github.com/hongkongkiwi-ai-lab/ai-remote-computer/security/advisories`).
