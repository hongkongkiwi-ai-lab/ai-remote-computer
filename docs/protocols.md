# Protocols

## VNC (`vnc`) and macOS Screen Sharing (`ard`)

Both speak RFB (RFC 6143). The client accepts server versions 3.3, 3.7 and 3.8
(3.889 is treated as 3.8), sends `SetPixelFormat` for 32-bit little-endian
`[R, G, B, pad]`, and offers these encodings in order of preference:

| Encoding | Support |
|---|---|
| ZRLE (16) | raw, solid, packed palette, plain RLE and palette RLE tiles |
| Tight (7) | copy, palette and gradient filters on four zlib streams, without JPEG; fill; stream resets |
| Hextile (5) | all sub-encodings including coloured sub-rectangles |
| CopyRect (1) | overlap-safe copy |
| Zlib (6) | raw pixels in a per-connection zlib stream |
| Raw (0) | fast path with in-place alpha |
| DesktopSize (-223), ExtendedDesktopSize (-308) | framebuffer resize, followed by a full request |
| LastRect (-224) | end of update |
| ExtendedClipboard (0xc0a1e5ce) | caps, notify, request, provide for UTF-8 text |

Transport security is VeNCrypt (security type 19) with its X.509 sub-types
X509None (260), X509VNC (261) and X509Plain (262), chosen for the device's
credentials. `tls=off|auto|required` (default `auto`) never uses TLS, uses it
when offered and otherwise connects in the clear, or fails without it.
`tls-verify=accept-untrusted` (default) takes any certificate and logs its
subject and SHA-256 fingerprint; `tls-verify=strict` requires a chain to a
system root and a matching host name; `tls-pin=sha256:<digest>` accepts only
a leaf certificate with that digest. An RFB 3.3 server never gets TLS.
Anonymous TLS (security type 18 and the TLSNone, TLSVNC and TLSPlain
sub-types) cannot be established: servers run it on anonymous Diffie-Hellman,
which the TLS library does not negotiate, so `tls=auto` falls back to a plain
connection and `tls=required` fails.

Not implemented: TightPNG, ZRLE filters, RSA-AES (security types 5, 6,
13 and their 256-bit forms), cursor pseudo-encoding (the cursor is drawn by
the server or absent). A server that offers none of the types the device accepts
fails with "server offers ... but this device is configured for ..."; a
server that needs a password from a device without one is an invalid
argument.

Authentication, in order of preference when the device has a user name and
password: Apple's RSA login (33), Apple's SRP login (36), Apple Remote
Desktop Diffie-Hellman (type 30), VNC Authentication (type 2), None (1).
With only a password the order is VNC Authentication, ARD, None. The
`security` option pins one method: `auto` (default), `none`, `vnc` (also
written `vncauth`, `vnc-auth` or `password`), `ard` (also `dh`, `mac` or
`username`), `rsa` or `srp`; anything else is an invalid argument.

- **VNC Authentication**: the password (8 bytes, zero padded, each byte
  bit-reversed) is the DES key; the 16-byte challenge is encrypted with DES-ECB.
- **ARD**: the server sends a generator, a modulus length, the prime and its
  public key. The client answers with `AES-128-ECB(MD5(shared), block)` where
  `block` is 128 random bytes holding the user name at 0 and the password at 64
  (NUL-terminated), followed by its own public key.
- **Apple's RSA login (33) and SRP login (36)** come before Diffie-Hellman
  when a device has a user name and a password. Security types 30 to 36 are
  Apple's own: a Mac offers 30, 33, 35 (Kerberos) and 36, and none of them is
  one of the registered RSA-AES types. `security=auto` takes 33 first, as
  Screen Sharing.app does. The client asks for the Mac's RSA public key and,
  when the Mac also offers 36, runs SRP inside the RSA envelope, so the Mac
  proves that it holds the account's verifier and the password is never
  exposed to a machine posing as the Mac. Without 36 it sends the
  Diffie-Hellman credential block under a random AES key wrapped to that RSA
  key, which proves nothing about the server. `security=rsa` and
  `security=srp` pin either login. The key's SHA-256 is logged on first use;
  `rsa-pin=sha256:<digest>` (the form of `tls-pin`) accepts only that key and
  refuses any path that cannot check it. The session then runs in Apple's
  encrypted record layer (see below), unless the `encryption` option is `off`
  or the login is Diffie-Hellman (type 30), in which case it runs in the clear.

Pixel encodings are offered in the order of the table, which is the client's order of preference, followed by the pseudo-encodings. The `encodings` option names fewer of them or another order (`encodings=tight`, `encodings=zlib,zrle`); unknown names are an invalid argument. Tight is advertised without a JPEG quality level (-23 to -32) and without "Tight without zlib" (-317), so a server that follows the registry sends no JPEG and no uncompressed basic data; both are refused. Its four zlib streams keep their 32 KiB windows for the session, about 170 KiB in all. On the x11vnc fixture ZRLE took 221 to 262 bytes per full frame, Tight 4,495 to 4,660 and Zlib 12,725 to 13,509, so ZRLE stays first and Tight comes before Zlib. `VncBackend::traffic()` reports the rectangles and bytes the server sent per encoding.

After the RSA (33) and SRP (36) logins the session runs in Apple's encrypted record layer, as it does for Screen Sharing.app. The client sends two `SetEncryption` messages (0x12) in the clear; the Mac answers with a rekey, a framebuffer update whose one rectangle has encoding `0x44f` and holds an AES-128 key and IV, each wrapped under the login's key. From then on every message in both directions is a record: a `u16` length, then AES-128-CBC over the body length, the body, filler and SHA-1 of a per-direction sequence number and the plaintext before it, at most 65,520 bytes of ciphertext per record and one CBC chain per direction. A record that fails its checksum, a misframed length, anything in the clear after the rekey, or a server that does not send the rekey ends the session; nothing falls back to a clear session. The session description ends in ", session encryption: Apple record layer (AES-128-CBC)", or in ", no session encryption" with the reason: "(Diffie-Hellman login)" after type 30, or "(encryption=off)" with the `encryption` option (`required`, the default, or `off`).

Update requests: exactly one incremental request is kept outstanding so the
server pushes changes; `refresh()` sends a non-incremental request and waits for
an update that covers the whole framebuffer. Set `ARC_DEBUG_HANDSHAKE=1` to
print the header of every rectangle of every update to stderr.

Clipboard: classic `ServerCutText` (Latin-1) is always accepted; when the server
answers the extended-clipboard advertisement, text is exchanged as UTF-8
(`notify` → `request` → `provide`; `set` sends `provide`).

Keys: X11 keysyms. Characters are sent as their own keysym (the upper-case
letter, not Shift plus the lower-case letter); named keys map to named keysyms;
Meta maps to `Super_L`/`Super_R` (Command on macOS).

`displays` reports the single framebuffer as display 0. The `back` and
`forward` mouse buttons are not supported; the other buttons map to pointer
buttons 1 to 3 and wheel notches to the wheel buttons.

Keyboard layouts are verified live on Ubuntu against Xvfb + x11vnc desktops
with German, French, Japanese and Russian keymaps
(`.github/workflows/live-layouts.yml`). The test types a mixed-script line and
reads it back through the clipboard. German, French and Japanese pass. Russian
is a known server limit and is not run in CI: x11vnc does not deliver Unicode
keysyms typed under its Russian keymap to the terminal. x11vnc also sends UTF-8
in the classic cut text, which `arc` reads as Latin-1 per RFC 6143, so
non-ASCII clipboard text from x11vnc does not round-trip; the layout test
carries the text as hex to avoid that path.

Verified live against Xvfb + x11vnc, and against a real Mac: with each of
the three logins (33, 36 and 30) the desktop of the account's own session is
drawn (`live_macos_screen_sharing_shows_the_desktop` in
`crates/arc-backend-vnc/tests/live_vnc.rs`; it sends no input). The logon and
the first frame of all three also run on a clean macOS in CI
(`.github/workflows/live-macos.yml`). Two findings came out of that. macOS
closes the connection on the Extended Clipboard pseudo-encoding ("text
clipboard size out of range"), so Screen Sharing devices get the classic cut
text instead. And a Mac that shares through Remote Management refuses every
login for an account without Remote Management privileges, after verifying
the password ("Authentication or authorization failure"; the server logs
`no group: com.apple.local.ard_*` and `lg level 0`): the fix is on the Mac,
see "Screen Sharing on the Mac" in the README.

## RDP (`rdp`)

Implemented with the `ironrdp` client engine (connector, CredSSP, session
loop, bitmap or graphics-pipeline frames, input, display control, CLIPRDR).
The graphics pipeline (MS-RDPEGFX) is on by default without a video codec:
IronRDP advertises only the lossless capability set, so no H.264 decoder is
needed; `graphics=bitmap` turns it off for a server that mishandles it.

- **Credentials**: user and password are both required; the domain comes from
  the `domain` option. CredSSP (NLA) is used when the server offers it,
  otherwise TLS. The client identifies as `ARC-GATEWAY` (Windows 10 build
  19041) and asks the server to log on without a prompt (`INFO_AUTOLOGON`).
- **Servers**: Windows and xrdp 0.10 or newer. xrdp 0.9 and older send a
  placeholder licence certificate whose RSA modulus is shorter than 512 bits;
  IronRDP refuses it and the connection fails with "RSA public key modulus is
  shorter than 512 bits". `tests/fixtures/rdp09/` reproduces it and holds the
  proposed IronRDP change, upstream as
  [Devolutions/IronRDP#2924](https://github.com/Devolutions/IronRDP/pull/2924).
- **TLS**: `tls=accept-untrusted` (default) or `tls=strict`.
- **Desktop size**: with both `width` and `height` set (each 640 to 8192) the
  session asks for that desktop size.
- **Keyboard layout**: `layout` is a Windows keyboard layout identifier (KLID)
  in decimal (`1033`) or hex (`0x0409`), advertised to the server with the
  client information. It does not change how `arc` encodes keys: text still
  goes through Unicode events and shortcuts through US scan codes.
- **Graphics**: `graphics=pipeline` (default) negotiates the graphics pipeline
  (MS-RDPEGFX) with the lossless capability set only, so Windows sends surface
  updates instead of classic bitmaps and no H.264 decoder is involved;
  `graphics=bitmap` keeps the classic bitmap path. The session description
  names the mode.
- **Frames**: pushed by the server; `Image` (full) and `DesktopUpdate`
  (region) events update one framebuffer.
- **Input**: mouse events with button flags; wheel as `VERTICAL_WHEEL` /
  `HORIZONTAL_WHEEL` events of 120 units per notch. Named keys use set-1 scan
  codes with the `EXTENDED` flag where needed; text uses Unicode keyboard
  events (UTF-16 units, BMP only); a character pressed while Ctrl, Alt or Meta
  is held is sent as its US scan code so shortcuts fire. PrintScreen and Pause
  are sent as their multi-key sequences. The `back` and `forward` mouse buttons
  are not supported.
- **Clipboard**: CF_UNICODETEXT only. `set` announces the format and serves the
  UTF-16LE text when the server requests it; `get` asks for the data when the
  server announces a copy.
- **Reconnect**: IronRDP's auto-reconnect answers the server's cookie with
  `Continue`; the session shows `reconnecting` meanwhile.

`displays` reports one display (id 0, primary).

Not implemented: drive, printer, audio, smart card, RemoteApp, gateway
transports, RemoteFX/H.264.

Verified live against xrdp 0.10 (TLS security) and against Windows Server
2022 with Network Level Authentication on a hosted Windows runner
(`.github/workflows/live-windows.yml`, `ARC_TEST_RDP_EXPECT=nla`): the server
requires CredSSP, a wrong password comes back as an authentication failure
from CredSSP, and typing and the clipboard reach the session. On xrdp a wrong
password shows an error dialog and keeps the session up, which `arc` cannot
tell from a successful logon.

Keyboard layouts are verified live against xrdp with a German session
(`.github/workflows/live-layouts.yml`): German text (umlauts and `ß`) typed as
Unicode key events comes back unchanged, with and without the `layout` option,
and `ctrl+u` discards a line. xrdp resolves Unicode key events through the
session keymap and drops characters it cannot produce directly (in a live run,
`é`, Japanese and Cyrillic were lost); Windows inserts Unicode events directly.
xrdp forwards the remote clipboard only after the client's first clipboard
write, so the test writes once before reading; a fresh xrdp session's clipboard
reads empty until then.

## SSH (`ssh`)

`ssh` is a device without a display: `connect` verifies non-interactive access
with `ssh -o BatchMode=yes ... true` and `terminal`, `terminal_start`,
`terminal_status`, `terminal_cancel`, `file_transfer` and `file_manage` then
run through the device's own SSH companion. The destination is `[user@]host`,
built from the endpoint's `username` and `host`; explicit `port` adds
`Port=N` (default 22), and `ssh_options` adds only allowlisted `ssh` options
(`IdentityFile`, `StrictHostKeyChecking`, `UserKnownHostsFile`, ...).
`Screenshot`, `input`, `clipboard` and `displays` are answered as unsupported
with "an SSH device has terminal and file access, not a remote display".

## Android (`android`)

`android` drives one device through the system `adb` (option `binary` or
`ARC_ADB`, default `adb` on `PATH`). The endpoint host is the ADB serial
(`emulator-5554` or a USB serial); when `port` is set the serial is
`host:port` and `connect` runs `adb connect` first, then checks
`get-state` (`device`; `offline` or `unauthorized` is an authentication
error). Frames come from `adb exec-out screencap -p` decoded as PNG; `refresh`
and `frame_after` capture and keep the frame generation when pixels did not
change. Input maps characters to `adb shell input text`, Enter/Tab and named
keys to `input keyevent KEYCODE_*`, left/middle clicks to `input tap`, left
drags to `input swipe`, and right clicks to a long-press `input swipe` at the
same point. Not supported: clipboard, wheel scrolling, back/forward mouse
buttons and held modifiers for app shortcuts (hotkeys send the key event
without modifiers).

## RustDesk (`rustdesk`)

`arc` runs the external `headless-client` from the RustDesk fork
(`options.binary` or `ARC_RUSTDESK_CLIENT`, else `headless-client` on `PATH`)
with `--id <ID> -s <server> --ws-bind 127.0.0.1 --ws-port <port> [-k <key>]
[--password-stdin]` and talks JSON over its loopback WebSocket. The device host
must be the numeric RustDesk ID and the `server` option (`host:port`, the
rendezvous server) is required; `key` is the server key.

The sidecar is a Linux binary that makes every screenshot by writing the
received stream to `/tmp/headless-<pid>-<n>.ivf` and running `ffmpeg` on it,
a dependency `ldd` does not show: without `ffmpeg` on `PATH` a session
connects and the first screenshot fails with `Frame decode failed: No such
file or directory (os error 2)`. Its image has `ffmpeg`;
`tests/fixtures/rustdesk/sidecar-docker.sh` runs the sidecar in that image
for machines and runners that lack the binary or the program.

| `arc` operation | Sidecar frames |
|---|---|
| connect | poll `{"type":"status"}` until `state == "connected"` (60 s at most), then take a screenshot, asking again every 200 ms while the sidecar answers `No frame yet` |
| screenshot | `{"type":"screenshot","max_width":0,"format":"png"}` |
| displays | `{"type":"screensize"}` |
| move | `mousemove` with `x`, `y` |
| buttons | `mousedown` / `mouseup` with `x`, `y` and `button`, at the last position moved to |
| wheel | `scroll` with `x`, `y`, `dx` and `dy` |
| text | `type` with `text`, one character per event |
| keys | `keydown` / `keyup` with the key name |
| disconnect | `release_all`, then stop the process |

The sidecar answers a request it cannot decode with `{"type":"error"}`
and names the first missing field. `x` and `y` are required with every
button and wheel event, so the backend sends the position of the last
`mousemove` with them. A negative `dy` scrolls up. Key names are the ones
`arc` prints for a key, in lower case (`enter`, `ctrl`, `l`); the sidecar
answers `ok` to any name, and only those three have been checked against a
live target.

The sidecar reports `connected` before the peer sent its first frame, which
takes a few hundred milliseconds more, and until then answers a screenshot
with
`{"type":"error","message":"Frame decode failed: No frame yet"}`. `arc` treats
that as not ready rather than failed: connecting asks again within its 60 s
and a screenshot within the caller's wait, and only then reports a timeout.
After the first frame the answer does not come back, not on a static screen.

There is no push channel, so every screenshot is a fresh request and the frame
generation changes only then. Clipboard access is not supported through the
sidecar, and a `rustdesk` device with an `ssh` option is refused.

A `status` reply says why a session is not up. A refused login leaves the
sidecar in `awaiting_accept` with `login_error` set (`Wrong Password`), where
it waits for a password it is never given, so `arc` reports that as an
authentication failure at once. A connection that could not be made ends in
`disconnected` with `disconnect_reason` (`Connection failed: Key mismatch`,
`Connection failed: ID does not exist`), which `arc` reports as a closed
session.

Checked against the open-source client, the official rendezvous and relay
servers and the sidecar's WebSocket API; the live test
(`crates/arc-backend-rustdesk/tests/live_rustdesk.rs`, run by
`.github/workflows/live-rustdesk.yml` with the fixtures in
`tests/fixtures/rustdesk/`) repeats the connect, screenshot, button, text and
key paths in CI.

## SSH companion (`ssh`, `ssh_options`)

A `vnc`, `ard` or `rdp` device with an `ssh` option gets an SSH companion for
the life of its session. `ssh` is the destination passed to `ssh`, for example
`admin@192.168.1.10`; `ssh_options` is a comma-separated list of `-o` options
(`Port=2222,IdentityFile=/path/to/key`; a comma separates options only when an
allowed key follows it, so `Ciphers=a,b,c` stays whole). Everything goes
through the system `ssh` and `scp` binaries, so `ssh_config`, `ssh-agent` and
`known_hosts` apply. `BatchMode=yes` is always passed first and cannot be
overridden, so nothing prompts and an unknown or changed host key is an
authentication failure.

- **Tunnel**: for `vnc` and `ard` the display connection runs through
  `ssh -N -L 127.0.0.1:<port>:<display host>:<display port>`, so VNC and
  Screen Sharing traffic is encrypted and the display port is reached from the
  SSH host. The tunnel must be up before the display connects; otherwise the
  session fails with the reason `ssh` printed.
- **`terminal`** reaches whatever the SSH account may run: one command line,
  through the account's login shell, with at most 120 s.
- **`file_transfer`** reaches whatever the account may read and write with
  `scp`. On the gateway side it is confined to the transfer directory.

## OCR (`ocr_language`)

The text tools are protocol-independent: they run on the frame `arc` already
has. `ocr_language` is the tesseract language string for the device (`eng` by
default, several as `eng+deu`); each part may only hold ASCII letters, digits
and `_`. Recognition uses `--psm 11` (sparse text) and gives word boxes;
matching rules are in [architecture.md](architecture.md#ocr).

## VNC extensions

In addition to the classic RFB encodings and ARD/RSA/SRP authentication,
`arc-backend-vnc` supports:

- **Cursor pseudo-encoding (`-239`)**: decodes RGBA cursor shapes, hotspot
  coordinates, and bitmasks into `CursorShape` updates published on the shared
  session watch channel.
- **RealVNC AES-EAX (`RA2` / `RA2ne`)**: security types `129` (encrypted) and
  `130` (unencrypted), selectable via `security=ra2` or `security=ra2ne` (and
  included in `auto` when credentials are available). Uses RSA-PKCS#1 v1.5 key
  exchange with SHA-1 derived keys and CMAC/AES-128-EAX framing.
- **WebSocket transport & tickets**: `ws=true`/`false` (or a `ws://`/`wss://`
  host), `ws-path`, `origin`, and `ticket` (appended as `vncticket`) for
  noVNC, websockify, Proxmox, and OpenStack consoles.

## RDP extensions

`arc-backend-rdp` adds optional IronRDP features gated behind Cargo features
(`rdpdr`, `remote-app`, `h264`):

- **Device & drive redirection (`rdpdr`)**: `rdpdr=true`, `drives=all|none|dynamic|<letters>`,
  and `ports=true` for serial/parallel redirection (requires the `rdpdr` feature).
- **RemoteApp (`remote-app`)**: `remote-app=<path>` and `work-dir=<path>` for
  RAIL sessions (requires the `remote-app` feature).
- **Kerberos (`kerberos`, `kdc-url`)**: `kerberos=iakerb|auto|off|https://...`
  for IAKERB or KDC proxy authentication.
- **H.264 / AVC (`h264`)**: `h264=auto|true|false` for MS-RDPEGFX/MS-RDPEVOR
  video decoding (uses OpenH264 when built with the `h264` feature, or Media
  Foundation on Windows).

## Additional protocol crates

The workspace also provides clean-room protocol crates wired into `Protocol`:

- **`cdp` (`arc-backend-cdp`)**: Chrome DevTools Protocol client (default port
  `9222`) for target discovery, navigation, JS evaluation, viewport screenshots,
  accessibility tree snapshots, input dispatch, and CSS selector queries.
  Opt-in in `arc-cli` via `--features cdp`.
- **`winrm` (`arc-backend-winrm`)**: Windows Remote Management WS-Man HTTP/HTTPS
  SOAP client (default port `5985`/`5986`) for shell creation, command
  execution, base64 stream decoding, and cleanup. Supports synchronous
  `terminal`, background `terminal_start`/`terminal_status`/`terminal_cancel`,
  `file_transfer` (chunked base64 upload/download), and `file_manage`
  (`list`/`stat`/`read`/`write`/`mkdir`/`remove`/`rename` via PowerShell
  `-EncodedCommand`) directly over SOAP when no `ssh` companion is configured.
  Opt-in in `arc-cli` via `--features winrm`.
- **`console` (`arc-backend-console`)**: VM and cloud console WebSocket ticket
  resolvers (default port `443`) for Proxmox VE, Apache Guacamole, VMware
  vSphere/ESXi WebMKS (best-effort helper, untested against live ESXi), and
  generic noVNC endpoints. Proxmox, vSphere, and noVNC delegate to the
  WebSocket RFB backend; Guacamole uses the built-in `GuacamoleBackend`
  WebSocket client (`size`/`img`/`blob`/`end`/`copy`/`sync`, clipboard streams,
  and mouse/key events). Opt-in in `arc-cli` via `--features console`.

Optional backends in `arc-cli` (`android`, `cdp`, `console`, `rustdesk`,
`winrm`) are disabled in default builds so the standard `arc` binary ships only
`vnc`, `ard`, `rdp`, and `ssh`; enable individual backends or pass
`--features all-backends`.

## MCP resources, progress, and human handoff

- **MCP resources**: `arc://devices`, `arc://sessions`, and per-session
  `arc://sessions/{id}/status`, `/screenshot`, `/history`, and `/handoff` (plus
  matching resource templates).
- **MCP progress notifications**: `terminal` and `file_transfer` emit progress
  notifications when the client supplies a progress token.
- **Human handoff & live view**: MCP tools (`handoff_status`, `request_handoff`,
  `resume_handoff`), REST endpoints (`GET/POST/DELETE /api/sessions/{id}/handoff`),
  and an HTML live view (`GET /api/sessions/{id}/live`) let a human operator
  pause agent input/terminal/file-mutation actions, inspect the screen, and
  resume when ready.
