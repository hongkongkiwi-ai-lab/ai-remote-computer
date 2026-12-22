# Protocols

## VNC (`vnc`) and macOS Screen Sharing (`ard`)

Both speak RFB (RFC 6143). The client accepts server versions 3.3, 3.7 and 3.8
(3.889 is treated as 3.8), sends `SetPixelFormat` for 32-bit little-endian
`[R, G, B, pad]`, and offers these encodings in order of preference:

| Encoding | Support |
|---|---|
| ZRLE (16) | raw, solid, packed palette, plain RLE and palette RLE tiles |
| Hextile (5) | all sub-encodings including coloured sub-rectangles |
| CopyRect (1) | overlap-safe copy |
| Zlib (6) | raw pixels in a per-connection zlib stream |
| Raw (0) | fast path with in-place alpha |
| DesktopSize (-223), ExtendedDesktopSize (-308) | framebuffer resize, followed by a full request |
| LastRect (-224) | end of update |
| ExtendedClipboard (0xc0a1e5ce) | caps, notify, request, provide for UTF-8 text |

Not implemented: Tight, TightPNG, ZRLE filters, VeNCrypt, TLS ("Tight
security"), RSA-AES, cursor pseudo-encoding (the cursor is drawn by the
server or absent).

Authentication, in order of preference when the device has a user name and
password: Apple Remote Desktop Diffie-Hellman (type 30), VNC Authentication
(type 2), None (1). With only a password the order is VNC Authentication,
ARD, None. `security` pins one method.

- **VNC Authentication**: the password (8 bytes, zero padded, each byte
  bit-reversed) is the DES key; the 16-byte challenge is encrypted with DES-ECB.
- **ARD**: the server sends a generator, a modulus length, the prime and its
  public key. The client answers with `AES-128-ECB(MD5(shared), block)` where
  `block` is 128 random bytes holding the user name at 0 and the password at 64
  (NUL-terminated), followed by its own public key.

Update requests: exactly one incremental request is kept outstanding so the
server pushes changes; `refresh()` sends a non-incremental request and waits for
an update that covers the whole framebuffer.

Clipboard: classic `ServerCutText` (Latin-1) is always accepted; when the server
answers the extended-clipboard advertisement, text is exchanged as UTF-8
(`notify` → `request` → `provide`; `set` sends `provide`).

Keys: X11 keysyms. Characters are sent as Unicode keysyms (`0x0100xxxx`) with
Shift added for upper-case and symbols unless Shift is already held; Meta maps
to `Super_L`/`Super_R` (Command on macOS).

## RDP (`rdp`)

Implemented with the `ironrdp` client engine (connector, CredSSP, session
loop, bitmap graphics, input, display control, CLIPRDR). The graphics pipeline
(MS-RDPEGFX) is disabled, so the server uses the classic bitmap path and no
H.264 decoder is needed.

- **Credentials**: user and password; the domain comes from the `domain`
  option. CredSSP (NLA) is used when the server offers it, otherwise TLS. The
  client identifies as `ARC-GATEWAY` (Windows 10 build 19041) and asks the
  server to log on without a prompt (`INFO_AUTOLOGON`).
- **Servers**: Windows and xrdp 0.10 or newer. xrdp 0.9 and older send a
  placeholder licence certificate whose RSA modulus is shorter than 512 bits;
  IronRDP refuses it and the connection fails with "RSA public key modulus is
  shorter than 512 bits".
- **TLS**: `tls=accept-untrusted` (default) or `tls=strict`.
- **Desktop size**: with both `width` and `height` set, a Display Control resize
  is requested after connection.
- **Frames**: pushed by the server; `Image` (full) and `DesktopUpdate`
  (region) events update one framebuffer.
- **Input**: mouse events with button flags; wheel as `VERTICAL_WHEEL` /
  `HORIZONTAL_WHEEL` events of 120 units per notch. Named keys use set-1 scan
  codes with the `EXTENDED` flag where needed; text uses Unicode keyboard
  events (UTF-16 units, BMP only); a character pressed while Ctrl, Alt or Meta
  is held is sent as its US scan code so shortcuts fire. PrintScreen and Pause
  are sent as their multi-key sequences.
- **Clipboard**: CF_UNICODETEXT only. `set` announces the format and serves the
  UTF-16LE text when the server requests it; `get` asks for the data when the
  server announces a copy.
- **Reconnect**: IronRDP's auto-reconnect answers the server's cookie with
  `Continue`; the session shows `reconnecting` meanwhile.

Not implemented: drive, printer, audio, smart card, RemoteApp, gateway
transports, RemoteFX/H.264.

## RustDesk (`rustdesk`)

`arc` runs the external `headless-client` from the RustDesk fork
(`options.binary` or `ARC_RUSTDESK_CLIENT`) with
`--id <ID> -s <server> --ws-bind 127.0.0.1 --ws-port <port> [--password-stdin]
[-k <key>]` and talks JSON over its loopback WebSocket.

| `arc` operation | Sidecar frames |
|---|---|
| connect | poll `{"type":"status"}` until `state == "connected"`, then take a screenshot |
| screenshot | `{"type":"screenshot","max_width":0,"format":"png"}` |
| displays | `{"type":"screensize"}` |
| move / buttons | `mousemove`, `mousedown`, `mouseup` |
| wheel | `scroll` with `vertical`/`horizontal`/`delta` |
| text | `type` with `text` |
| keys | `keydown` / `keyup` with the key name |
| disconnect | `release_all`, then stop the process |

The sidecar's document describes the request types but not every argument
name; `scroll` and key names are best effort and marked experimental until
they have been checked against a live target.
