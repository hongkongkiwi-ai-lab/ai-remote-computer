# Architecture

## Crates and data flow

```
MCP client ──stdio──▶ ArcMcp ─┐                    ┌─ VncBackend   (vnc, ard)
MCP client ──HTTP───▶ ArcMcp ─┼─▶ App ─▶ SessionManager ─▶ SessionBackend ─┼─ RdpBackend   (rdp)
REST client ───────▶ axum ────┘   │         │                               └─ RustdeskBackend (sidecar)
                                  │         └─ BackendRegistry (protocol → factory)
                                  ├─ DeviceStore (devices.enc)
                                  ├─ Policy (TOML)
                                  └─ owners: session id → Agent
```

`App` attributes every request to an `Agent`, applies the policy, and only
hands out sessions the agent opened. `SessionManager` owns the sessions; each
session is one `SessionBackend` plus a supervisor task.

## Backends

A `SessionBackend` is one connection to one remote display.

| Method | Contract |
|---|---|
| `connect()` | Connect and do not return until a complete first frame exists. May be called again to reconnect. |
| `wait_until_closed()` | Resolves when the connection ends. |
| `frame()` | Newest decoded frame, or `None` before the first one. Never blocks. |
| `frame_after(generation, timeout)` | Waits for a newer frame. |
| `refresh(timeout)` | Asks the remote for a complete fresh frame (VNC: non-incremental request; RDP: returns the pushed newest frame). |
| `input(events)` | Low-level pointer, wheel and key events, in order. |
| `clipboard(op)` | Get or set plain text. |
| `disconnect()` | Releases pressed keys and buttons, then closes. |

`BackendFactory::create` validates an `Endpoint` without touching the network;
`BackendRegistry` maps protocols to factories (the RFB factory serves `vnc` and
`ard`).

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
reuses the id. `close` releases pressed input and removes the session.

`SessionHandle::screenshot` renders a frame according to
`ScreenshotOptions`: crop, downscale to `max_width`, optional grid, PNG or
JPEG. It records the image-to-frame mapping so `input` with
`coord_space = image` can lift coordinates back to display pixels.

`SessionHandle::input` expands `Command`s into `InputEvent`s with pauses
between drag steps and after clicks, sends them in order, and optionally waits
for the screen to settle.

## Server

`ArcMcp` holds `Arc<App>` and the `Agent`. Tools are thin: policy check,
session lookup, one backend call. `screenshot` and `input` with
`return_screenshot` return a text block with metadata followed by an image
block.

HTTP: one axum `Router` with `/api/*`, `/healthz` and one
`StreamableHttpService` per agent at `/mcp/{agent}`. A middleware resolves the
bearer token to an `Agent`; the token must belong to the agent named in the
`/mcp/` path.
