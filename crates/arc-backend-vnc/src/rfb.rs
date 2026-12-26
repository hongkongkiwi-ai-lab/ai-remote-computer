//! RFB constants, pixel formats and byte-level helpers.

use arc_core::error::{Error, Result};
use tokio::io::AsyncReadExt;

pub(crate) const ENC_RAW: i32 = 0;
pub(crate) const ENC_COPYRECT: i32 = 1;
pub(crate) const ENC_HEXTILE: i32 = 5;
pub(crate) const ENC_ZLIB: i32 = 6;
pub(crate) const ENC_TIGHT: i32 = 7;
pub(crate) const ENC_ZRLE: i32 = 16;
pub(crate) const ENC_DESKTOP_SIZE: i32 = -223;
pub(crate) const ENC_LAST_RECT: i32 = -224;
pub(crate) const ENC_CURSOR: i32 = -239;
pub(crate) const ENC_EXT_DESKTOP_SIZE: i32 = -308;
pub(crate) const ENC_EXT_CLIPBOARD: i32 = 0xc0a1e5ce_u32 as i32;

/// Pixel encodings in the order to prefer them when the `encodings` option names none:
/// well-compressed encodings first, Raw last.
pub(crate) const PIXEL_ENCODINGS: [i32; 6] = [
    ENC_ZRLE,
    ENC_TIGHT,
    ENC_HEXTILE,
    ENC_COPYRECT,
    ENC_ZLIB,
    ENC_RAW,
];

/// Reads the `encodings` option: pixel encodings by name, in the order to prefer them.
pub(crate) fn parse_encodings(value: &str) -> Result<Vec<i32>> {
    let mut encodings = Vec::new();
    for name in value
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let encoding = match name.to_ascii_lowercase().as_str() {
            "zrle" => ENC_ZRLE,
            "tight" => ENC_TIGHT,
            "hextile" => ENC_HEXTILE,
            "copyrect" | "copy" => ENC_COPYRECT,
            "zlib" => ENC_ZLIB,
            "raw" => ENC_RAW,
            other => {
                return Err(Error::InvalidArgument(format!(
                    "unknown vnc encoding {other:?} (zrle, tight, hextile, copyrect, zlib or raw)"
                )));
            }
        };
        if !encodings.contains(&encoding) {
            encodings.push(encoding);
        }
    }
    if encodings.is_empty() {
        return Err(Error::InvalidArgument(
            "vnc option encodings names no encoding (zrle, tight, hextile, copyrect, zlib or raw)"
                .into(),
        ));
    }
    Ok(encodings)
}

/// The list `SetEncodings` carries: the pixel encodings, then the pseudo-encodings. `apple`
/// leaves out the one macOS Screen Sharing closes the connection on ("text clipboard size
/// out of range"), so the clipboard stays the classic Latin-1 cut text there.
#[cfg(test)]
pub(crate) fn client_encodings(pixel: &[i32], apple: bool) -> Vec<i32> {
    client_encodings_with_cursor(pixel, apple, false)
}

pub(crate) fn client_encodings_with_cursor(pixel: &[i32], apple: bool, cursor: bool) -> Vec<i32> {
    let mut encodings = pixel.to_vec();
    encodings.extend([ENC_DESKTOP_SIZE, ENC_EXT_DESKTOP_SIZE, ENC_LAST_RECT]);
    if cursor {
        encodings.push(ENC_CURSOR);
    }
    if !apple {
        encodings.push(ENC_EXT_CLIPBOARD);
    }
    encodings
}

pub(crate) const MSG_FRAMEBUFFER_UPDATE: u8 = 0;
pub(crate) const MSG_SET_COLOUR_MAP_ENTRIES: u8 = 1;
pub(crate) const MSG_BELL: u8 = 2;
pub(crate) const MSG_SERVER_CUT_TEXT: u8 = 3;
/// macOS Screen Sharing's status notices, a `u16` command behind six bytes.
pub(crate) const MSG_APPLE_MISC_STATUS: u8 = 0x14;
/// The rectangle that carries a macOS Screen Sharing session's new record keys.
pub(crate) const ENC_APPLE_REKEY: i32 = 0x44f;

pub(crate) const MSG_SET_PIXEL_FORMAT: u8 = 0;
pub(crate) const MSG_SET_ENCODINGS: u8 = 2;
pub(crate) const MSG_FRAMEBUFFER_UPDATE_REQUEST: u8 = 3;
pub(crate) const MSG_KEY_EVENT: u8 = 4;
pub(crate) const MSG_POINTER_EVENT: u8 = 5;
pub(crate) const MSG_CLIENT_CUT_TEXT: u8 = 6;

/// PointerEvent button-mask bits.
pub(crate) const MASK_LEFT: u8 = 1;
pub(crate) const MASK_MIDDLE: u8 = 2;
pub(crate) const MASK_RIGHT: u8 = 4;
pub(crate) const MASK_WHEEL_UP: u8 = 8;
pub(crate) const MASK_WHEEL_DOWN: u8 = 16;
pub(crate) const MASK_WHEEL_LEFT: u8 = 32;
pub(crate) const MASK_WHEEL_RIGHT: u8 = 64;

/// Upper bound on one rectangle's encoded payload (256 MiB), so a hostile
/// server cannot make the client allocate without limit.
pub(crate) const MAX_RECT_BYTES: usize = 256 << 20;
/// Largest framebuffer accepted from a server.
pub(crate) const MAX_FRAMEBUFFER_PIXELS: u64 = 8192 * 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PixelFormat {
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

/// The format we ask every server to send: 32 bits per pixel, 24 depth, little
/// endian, red in bits 0-7, green 8-15, blue 16-23. On the wire a pixel is
/// `[R, G, B, pad]`, which lets Raw rectangles be copied almost verbatim into
/// an RGBA framebuffer, and a ZRLE `CPIXEL` is exactly `[R, G, B]`.
pub const CLIENT_FORMAT: PixelFormat = PixelFormat {
    bits_per_pixel: 32,
    depth: 24,
    big_endian: false,
    true_colour: true,
    red_max: 255,
    green_max: 255,
    blue_max: 255,
    red_shift: 0,
    green_shift: 8,
    blue_shift: 16,
};

impl PixelFormat {
    pub fn parse(b: [u8; 16]) -> Result<Self> {
        let bpp = b[0];
        let depth = b[1];
        if !matches!(bpp, 8 | 16 | 32) || depth == 0 || depth > bpp {
            return Err(Error::Protocol(format!(
                "server sent an unsupported pixel format ({bpp} bpp, {depth} depth)"
            )));
        }
        Ok(Self {
            bits_per_pixel: bpp,
            depth,
            big_endian: b[2] != 0,
            true_colour: b[3] != 0,
            red_max: u16::from_be_bytes([b[4], b[5]]),
            green_max: u16::from_be_bytes([b[6], b[7]]),
            blue_max: u16::from_be_bytes([b[8], b[9]]),
            red_shift: b[10],
            green_shift: b[11],
            blue_shift: b[12],
        })
    }

    pub fn encode(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0] = self.bits_per_pixel;
        out[1] = self.depth;
        out[2] = u8::from(self.big_endian);
        out[3] = u8::from(self.true_colour);
        out[4..6].copy_from_slice(&self.red_max.to_be_bytes());
        out[6..8].copy_from_slice(&self.green_max.to_be_bytes());
        out[8..10].copy_from_slice(&self.blue_max.to_be_bytes());
        out[10] = self.red_shift;
        out[11] = self.green_shift;
        out[12] = self.blue_shift;
        out
    }

    pub fn bytes_per_pixel(self) -> usize {
        usize::from(self.bits_per_pixel).div_ceil(8)
    }

    /// Whether colour intensities fit in three whole bytes, making a ZRLE
    /// `CPIXEL` three bytes long.
    fn compact(self) -> bool {
        let shifts = [self.red_shift, self.green_shift, self.blue_shift];
        let maxes = [self.red_max, self.green_max, self.blue_max];
        self.true_colour
            && self.bits_per_pixel == 32
            && self.depth <= 24
            && maxes.iter().all(|m| *m <= 255)
            && shifts.iter().all(|s| s % 8 == 0)
    }

    /// Bytes per pixel as used by a `CPIXEL` (ZRLE) in this format.
    pub fn bytes_per_cpixel(self) -> usize {
        if self.compact() {
            3
        } else {
            self.bytes_per_pixel()
        }
    }

    /// Converts a `PIXEL` (wire order) or a `CPIXEL` to RGBA.
    pub fn to_rgba(self, pixel: &[u8]) -> [u8; 4] {
        if self == CLIENT_FORMAT && pixel.len() >= 3 {
            return [pixel[0], pixel[1], pixel[2], 255];
        }
        let value = match (self.bits_per_pixel, pixel.len()) {
            (8, n) if n >= 1 => u32::from(pixel[0]),
            (16, n) if n >= 2 => {
                let b = [pixel[0], pixel[1]];
                u32::from(if self.big_endian {
                    u16::from_be_bytes(b)
                } else {
                    u16::from_le_bytes(b)
                })
            }
            (32, n) if n >= 4 => {
                let b = [pixel[0], pixel[1], pixel[2], pixel[3]];
                if self.big_endian {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                }
            }
            // A compact CPIXEL holds the three significant bytes of the value.
            (32, 3) => {
                let high = self.red_shift.min(self.green_shift).min(self.blue_shift) >= 8;
                let b: [u8; 4] = if high {
                    [0, pixel[0], pixel[1], pixel[2]]
                } else {
                    [pixel[0], pixel[1], pixel[2], 0]
                };
                if self.big_endian {
                    u32::from_be_bytes(b)
                } else {
                    u32::from_le_bytes(b)
                }
            }
            _ => return [0, 0, 0, 255],
        };
        let scale = |max: u16, shift: u8| -> u8 {
            if max == 0 {
                0
            } else {
                (((value.wrapping_shr(u32::from(shift))) & u32::from(max)) * 255 / u32::from(max))
                    as u8
            }
        };
        [
            scale(self.red_max, self.red_shift),
            scale(self.green_max, self.green_shift),
            scale(self.blue_max, self.blue_shift),
            255,
        ]
    }
}

/// Sequential big-endian reader with arc error mapping.
pub struct Reader<R> {
    inner: R,
    /// Bytes handed back by [`Reader::unread`], returned before fresh data.
    pushed_back: Vec<u8>,
    /// Bytes handed out since the reader was made, for traffic accounting.
    consumed: u64,
}

impl<R> Reader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            pushed_back: Vec::new(),
            consumed: 0,
        }
    }

    /// Bytes handed out so far, for traffic accounting.
    pub fn consumed(&self) -> u64 {
        self.consumed
    }

    /// The stream, and whatever was pushed back into the reader for whoever reads it next.
    pub(crate) fn into_parts(self) -> (R, Vec<u8>) {
        (self.inner, self.pushed_back)
    }

    /// Makes the next reads return `bytes` before continuing on the stream.
    pub(crate) fn unread(&mut self, bytes: &[u8]) {
        let mut rest = bytes.to_vec();
        rest.extend_from_slice(&self.pushed_back);
        self.pushed_back = rest;
    }
}

impl<R: AsyncReadExt + Unpin> Reader<R> {
    /// Reads and discards `count` bytes.
    pub(crate) async fn skip(&mut self, mut count: usize) -> Result<()> {
        let mut sink = [0u8; 4096];
        while count > 0 {
            let step = count.min(sink.len());
            self.exact(&mut sink[..step]).await?;
            count -= step;
        }
        Ok(())
    }

    pub(crate) async fn u8(&mut self) -> Result<u8> {
        let mut b = [0u8; 1];
        self.exact(&mut b).await?;
        Ok(b[0])
    }

    pub(crate) async fn u16(&mut self) -> Result<u16> {
        let mut b = [0u8; 2];
        self.exact(&mut b).await?;
        Ok(u16::from_be_bytes(b))
    }

    pub(crate) async fn u32(&mut self) -> Result<u32> {
        let mut b = [0u8; 4];
        self.exact(&mut b).await?;
        Ok(u32::from_be_bytes(b))
    }

    pub(crate) async fn i32(&mut self) -> Result<i32> {
        Ok(self.u32().await? as i32)
    }

    pub(crate) async fn exact(&mut self, mut buf: &mut [u8]) -> Result<()> {
        let wanted = buf.len() as u64;
        if !self.pushed_back.is_empty() {
            let n = self.pushed_back.len().min(buf.len());
            let (head, tail) = self.pushed_back.split_at(n);
            let (dst, rest) = buf.split_at_mut(n);
            dst.copy_from_slice(head);
            buf = rest;
            self.pushed_back = tail.to_vec();
            if buf.is_empty() {
                self.consumed += wanted;
                return Ok(());
            }
        }
        self.inner
            .read_exact(buf)
            .await
            .map(|_| ())
            .map_err(Error::from_io)?;
        self.consumed += wanted;
        Ok(())
    }

    /// Reads `len` bytes into `buf` (clearing it first).
    pub(crate) async fn read_into(&mut self, len: usize, buf: &mut Vec<u8>) -> Result<()> {
        if len > MAX_RECT_BYTES {
            return Err(Error::Protocol(format!(
                "server announced a {len}-byte payload"
            )));
        }
        buf.clear();
        buf.resize(len, 0);
        self.exact(buf).await
    }
}

/// A client-to-server message, encoded into one buffer before writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClientMsg {
    SetPixelFormat(PixelFormat),
    SetEncodings(Vec<i32>),
    UpdateRequest {
        incremental: bool,
        width: u16,
        height: u16,
    },
    PointerEvent {
        mask: u8,
        x: u16,
        y: u16,
    },
    KeyEvent {
        down: bool,
        keysym: u32,
    },
    /// Classic ISO 8859-1 cut text.
    CutText(Vec<u8>),
    /// Extended clipboard payload (negative length, `flags` + body).
    CutTextExtended(Vec<u8>),
}

impl ClientMsg {
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        match self {
            ClientMsg::SetPixelFormat(fmt) => {
                out.push(MSG_SET_PIXEL_FORMAT);
                out.extend_from_slice(&[0; 3]);
                out.extend_from_slice(&fmt.encode());
            }
            ClientMsg::SetEncodings(encodings) => {
                out.push(MSG_SET_ENCODINGS);
                out.push(0);
                out.extend_from_slice(&(encodings.len() as u16).to_be_bytes());
                for enc in encodings {
                    out.extend_from_slice(&enc.to_be_bytes());
                }
            }
            ClientMsg::UpdateRequest {
                incremental,
                width,
                height,
            } => {
                out.push(MSG_FRAMEBUFFER_UPDATE_REQUEST);
                out.push(u8::from(*incremental));
                out.extend_from_slice(&[0; 4]);
                out.extend_from_slice(&width.to_be_bytes());
                out.extend_from_slice(&height.to_be_bytes());
            }
            ClientMsg::PointerEvent { mask, x, y } => {
                out.push(MSG_POINTER_EVENT);
                out.push(*mask);
                out.extend_from_slice(&x.to_be_bytes());
                out.extend_from_slice(&y.to_be_bytes());
            }
            ClientMsg::KeyEvent { down, keysym } => {
                out.push(MSG_KEY_EVENT);
                out.push(u8::from(*down));
                out.extend_from_slice(&[0; 2]);
                out.extend_from_slice(&keysym.to_be_bytes());
            }
            ClientMsg::CutText(text) => {
                out.push(MSG_CLIENT_CUT_TEXT);
                out.extend_from_slice(&[0; 3]);
                out.extend_from_slice(&(text.len() as u32).to_be_bytes());
                out.extend_from_slice(text);
            }
            ClientMsg::CutTextExtended(payload) => {
                out.push(MSG_CLIENT_CUT_TEXT);
                out.extend_from_slice(&[0; 3]);
                out.extend_from_slice(&(payload.len() as i32).wrapping_neg().to_be_bytes());
                out.extend_from_slice(payload);
            }
        }
    }
}

/// Layout constants of the extended clipboard `flags` word.
pub(crate) const CLIP_FORMAT_TEXT: u32 = 1 << 0;
pub(crate) const CLIP_ACTION_CAPS: u32 = 1 << 24;
pub(crate) const CLIP_ACTION_REQUEST: u32 = 1 << 25;
pub(crate) const CLIP_ACTION_NOTIFY: u32 = 1 << 27;
pub(crate) const CLIP_ACTION_PROVIDE: u32 = 1 << 28;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn client_format_encodes_to_rfb_bytes() {
        let bytes = CLIENT_FORMAT.encode();
        assert_eq!(bytes[0], 32);
        assert_eq!(bytes[1], 24);
        assert_eq!(bytes[2], 0);
        assert_eq!(bytes[3], 1);
        assert_eq!(&bytes[4..10], &[0, 255, 0, 255, 0, 255]);
        assert_eq!(&bytes[10..13], &[0, 8, 16]);
        assert_eq!(PixelFormat::parse(bytes).unwrap(), CLIENT_FORMAT);
    }

    #[test]
    fn pixel_conversion_handles_the_requested_format_and_16bpp() {
        assert_eq!(CLIENT_FORMAT.to_rgba(&[10, 20, 30, 0]), [10, 20, 30, 255]);
        let rgb565_le = PixelFormat {
            bits_per_pixel: 16,
            depth: 16,
            big_endian: false,
            true_colour: true,
            red_max: 31,
            green_max: 63,
            blue_max: 31,
            red_shift: 11,
            green_shift: 5,
            blue_shift: 0,
        };
        // 0xF800 = full red.
        assert_eq!(rgb565_le.to_rgba(&[0x00, 0xF8]), [255, 0, 0, 255]);
        assert_eq!(rgb565_le.bytes_per_cpixel(), 2);
        assert_eq!(CLIENT_FORMAT.bytes_per_cpixel(), 3);
    }

    #[test]
    fn pixel_conversion_tolerates_a_shift_past_the_pixel() {
        // Red-shift is 200; found by the `vnc_pixel_format` fuzz target.
        let wire = [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 200, 8, 16, 0, 0, 0];
        let format = PixelFormat::parse(wire).unwrap();
        // The shift wraps, as it always did in release builds.
        assert_eq!(format.to_rgba(&[1, 2, 3, 4]), [2, 2, 3, 255]);
    }

    #[test]
    fn messages_encode_to_the_rfb_layout() {
        let mut out = Vec::new();
        ClientMsg::PointerEvent {
            mask: MASK_LEFT,
            x: 0x0102,
            y: 0x0304,
        }
        .encode(&mut out);
        assert_eq!(out, [5, 1, 1, 2, 3, 4]);
        out.clear();
        ClientMsg::KeyEvent {
            down: true,
            keysym: 0x0100_4e2d,
        }
        .encode(&mut out);
        assert_eq!(out, [4, 1, 0, 0, 0x01, 0x00, 0x4e, 0x2d]);
        out.clear();
        ClientMsg::CutTextExtended(vec![1, 2, 3]).encode(&mut out);
        assert_eq!(&out[..8], &[6, 0, 0, 0, 0xff, 0xff, 0xff, 0xfd]);
    }

    #[test]
    fn apple_servers_are_not_offered_the_extended_clipboard() {
        // macOS Screen Sharing closes the connection on it; the classic cut
        // text and every screen encoding stay.
        let plain = client_encodings(&PIXEL_ENCODINGS, false);
        let apple = client_encodings(&PIXEL_ENCODINGS, true);
        assert!(!apple.contains(&ENC_EXT_CLIPBOARD));
        assert!(plain.contains(&ENC_EXT_CLIPBOARD));
        assert_eq!(
            apple,
            plain
                .iter()
                .copied()
                .filter(|encoding| *encoding != ENC_EXT_CLIPBOARD)
                .collect::<Vec<_>>()
        );
        // The pseudo-encodings follow the pixel encodings whatever their order.
        assert_eq!(
            client_encodings(&[ENC_RAW, ENC_TIGHT], false),
            [
                ENC_RAW,
                ENC_TIGHT,
                ENC_DESKTOP_SIZE,
                ENC_EXT_DESKTOP_SIZE,
                ENC_LAST_RECT,
                ENC_EXT_CLIPBOARD
            ]
        );
    }

    #[test]
    fn the_encodings_option_names_pixel_encodings_in_order() {
        assert_eq!(
            parse_encodings(" tight, Raw ").unwrap(),
            [ENC_TIGHT, ENC_RAW]
        );
        // A name twice is one entry.
        assert_eq!(parse_encodings("zlib,zlib").unwrap(), [ENC_ZLIB]);
        let error = parse_encodings("tight,jpeg").unwrap_err().to_string();
        assert!(
            error.contains(
                "unknown vnc encoding \"jpeg\" (zrle, tight, hextile, copyrect, zlib or raw)"
            ),
            "{error}"
        );
        assert!(
            parse_encodings("")
                .unwrap_err()
                .to_string()
                .contains("names no encoding")
        );
    }
}
