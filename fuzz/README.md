# Fuzzing

libFuzzer targets for the parsers that consume bytes from a remote side. The
workspace forbids `unsafe`, so the goal is narrow: hostile input must produce
an error, never a panic (overflow, slice index, `unwrap`). Address Sanitizer is
on as well.

`fuzz/` is its own Cargo workspace, so the main workspace's `cargo fmt --all`
and `clippy --workspace` do not see it. The parsers it calls are `pub` only for
this purpose: the modules are `#[doc(hidden)]` in `arc-backend-vnc`.

## Running

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
cargo +nightly fuzz build
cargo +nightly fuzz run <target> -- -max_total_time=60
```

Add `-j$(nproc)` to fuzz with one libFuzzer process per core, and
`-- -max_len=65536` for longer inputs. New inputs that reach new code are
written into `fuzz/corpus/<target>/` next to the seeds; commit the useful ones.

A crash is saved under `fuzz/artifacts/<target>/`. To reproduce it:

```sh
cargo +nightly fuzz run <target> fuzz/artifacts/<target>/<file>
```

**Fork mode (`-j`) does not fail reliably.** It starts with a merge that
silently drops seeds which crash, and on some libFuzzer versions the parent
process exits 0 after a crash. After a `-j` run, check the exit status *and*
that `fuzz/artifacts/<target>/` is empty. The scheduled workflow
(`.github/workflows/fuzz.yml`, daily) does both.

## Targets and input layout

Several targets take a pixel format as their first byte: an index into the
table `FORMATS` in `src/lib.rs`, nine server formats that together reach every
branch of `PixelFormat::to_rgba` and both `CPIXEL` sizes. Rectangle and
framebuffer dimensions are `1 + byte % 80`, which is past the 64-pixel ZRLE
tile and the 16-pixel Hextile tile, so tiles other than the first are decoded.

| Target | Covers | Input |
|---|---|---|
| `vnc_zrle` | `decode::zrle`: raw, solid, packed-palette, plain-RLE and palette-RLE tiles (`read_run_length`, `write_run`, `copy_palette`, `palette_entry`) | `[format][width][height][inflated ZRLE data]` |
| `vnc_hextile` | `decode::hextile`: raw tiles, background and foreground, plain and coloured sub-rectangles | `[format][width][height][Hextile data]` |
| `vnc_raw` | `decode::raw_from_slice` (Zlib path) and `decode::raw_from_stream` (streaming path), `PixelFormat::to_rgba` | `[format][width][height][pixels]` |
| `vnc_pixel_format` | `PixelFormat::parse` (the `ServerInit` format), `encode`, `bytes_per_pixel`, `bytes_per_cpixel`, `to_rgba` | `[16-byte PIXEL_FORMAT][pixel bytes]` |
| `vnc_tight` | `decode::tight`: the compression control, the four zlib streams and their reset bits, the compact length, and the copy, palette and gradient filters; fill rectangles | `[format][width][height][Tight rectangles, one after the other]` |
| `vnc_record` | `record::unseal` and the rekey frame of Apple's record layer: length framing, AES-128-CBC chains in both directions, the SHA-1 trailer and the sequence numbers | `[direction][sequence: u32][record bytes]` |
| `vnc_update` | `Shared::handle_update` (which takes the session's `Traffic` counter as an argument): rectangle headers, the bounds check against the framebuffer, CopyRect (`copy_rect`), `blit`, the persistent zlib streams and `inflate`, DesktopSize, ExtendedDesktopSize, LastRect | `[framebuffer width][height][FramebufferUpdate body]` |
| `vnc_cut_text` | `Shared::handle_cut_text`: Latin-1 cut text and the ExtendedClipboard caps, notify and provide messages (zlib inflated) | `ServerCutText` body after the message type |
| `vnc_handshake` | `RfbVersion::parse`, `auth::negotiate` for RFB 3.3, 3.7 and 3.8 (security types, `read_reason`, `vnc_auth_response`, `ard_credentials`), `read_server_init` | `[12-byte greeting][setup][handshake bytes][ServerInit]` |
| `coords_parse` | `parse_numbers::<4>` and `::<2>`, then `Rect::new`, `clipped_to`, `intersection`, `area` and `Point::clamp_to`, `scaled` on the result | the coordinate text |
| `approval_decision` | `ApprovalDecision::parse` | a JSON document |
| `ssh_paths` | `SshSession::upload` as far as it validates: `check_remote_path` and `local_path`; plus `SshTarget::new`, `shell_quote` | `[length][local_name][remote_path]` |
| `ocr_find` | `arc_ocr::find` | `[flags][query length: u16 LE][query][boxes]` |

The `vnc_handshake` setup byte picks the security preference in its low two
bits (`auto`, `none`, `vnc`, `ard`), a username in bit 2 and a password in bit
3. An `ocr_find` box is `x`, `y`, `width`, `height` (`u32`) and `confidence`
(`f32`), little endian, then a `u16` text length and the text; `flags & 1`
asks for an exact search.

`ssh_paths` never starts `scp`: `upload` validates both paths and then looks
for the local file, and the transfer directory it is given is kept empty.

## Seeds

`fuzz/corpus/<target>/` holds a few small valid messages per target, built
from RFC 6143 and the crates' unit tests. Four of them are inputs that the
fuzzers found crashing; they stay as regression seeds:

- `coords_parse/coords_u32_max_x` and `coords_u32_max_size`:
  `Rect::intersection` overflowed on `x + width`.
- `vnc_pixel_format/pixel_format_shift_past_the_pixel` and
  `pixel_format_depth30_shift_253`: `PixelFormat::to_rgba` shifted a `u32` by
  a colour shift of 200 or 253.

## Not covered

These parsers are private and only reachable right before a process is
started, so they need `pub` visibility before they can be fuzzed:
`arc_ocr`'s tesseract TSV parser (`parse_tsv`, behind the `tesseract` binary),
`arc_ssh`'s `check_arg` for the destination and options and its
`check_remote_host` (behind `ssh`), and `arc_backend_rdp`'s `from_utf16le`.
The RDP and RustDesk backends parse their protocols with IronRDP and
`serde_json`; they have no byte parsers of their own.
