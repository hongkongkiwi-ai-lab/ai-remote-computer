//! Rectangle decoders. Each one fills a rectangle-sized RGBA scratch buffer
//! (`w * h * 4` bytes) that the caller then blits into the framebuffer.

use arc_core::error::{Error, Result};
use tokio::io::AsyncReadExt;

use crate::rfb::{CLIENT_FORMAT, PixelFormat, Reader};

const HEXTILE_RAW: u8 = 1;
const HEXTILE_BACKGROUND: u8 = 2;
const HEXTILE_FOREGROUND: u8 = 4;
const HEXTILE_ANY_SUBRECTS: u8 = 8;
const HEXTILE_SUBRECTS_COLOURED: u8 = 16;

fn truncated(what: &str) -> Error {
    Error::Protocol(format!("server sent truncated {what} data"))
}

/// A rectangle-sized RGBA buffer with bounds-checked pixel writes.
pub struct RectSink<'a> {
    out: &'a mut [u8],
    width: usize,
    height: usize,
    #[allow(dead_code)]
    fmt: PixelFormat,
}

impl<'a> RectSink<'a> {
    pub fn new(out: &'a mut [u8], width: usize, height: usize, fmt: PixelFormat) -> Result<Self> {
        if width == 0 || height == 0 || out.len() != width * height * 4 {
            return Err(Error::Protocol(format!(
                "cannot decode a {width}x{height} rectangle into a {}-byte buffer",
                out.len()
            )));
        }
        Ok(Self {
            out,
            width,
            height,
            fmt,
        })
    }

    #[inline]
    fn offset(&self, x: usize, y: usize) -> Option<usize> {
        (x < self.width && y < self.height).then(|| (y * self.width + x) * 4)
    }

    /// Writes one pixel given as a wire `PIXEL` or ZRLE `CPIXEL`.
    #[inline]
    pub(crate) fn set(&mut self, x: usize, y: usize, pixel: &[u8]) {
        if let Some(i) = self.offset(x, y) {
            let rgba = CLIENT_FORMAT.to_rgba(pixel);
            self.out[i..i + 4].copy_from_slice(&rgba);
        }
    }

    /// The rectangle's size in pixels.
    pub(crate) fn size(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    /// Writes one pixel given as RGBA, for a decoder that converts its pixels itself.
    #[inline]
    pub(crate) fn set_rgba(&mut self, x: usize, y: usize, rgba: [u8; 4]) {
        if let Some(i) = self.offset(x, y) {
            self.out[i..i + 4].copy_from_slice(&rgba);
        }
    }

    /// Fills `w x h` pixels with one RGBA colour, clipped to the rectangle.
    pub(crate) fn fill_rgba(&mut self, x: usize, y: usize, w: usize, h: usize, rgba: [u8; 4]) {
        let x1 = (x + w).min(self.width);
        let y1 = (y + h).min(self.height);
        for row in y..y1 {
            for col in x..x1 {
                if let Some(i) = self.offset(col, row) {
                    self.out[i..i + 4].copy_from_slice(&rgba);
                }
            }
        }
    }

    /// Fills `w x h` pixels, clipped to the rectangle.
    pub(crate) fn fill(&mut self, x: usize, y: usize, w: usize, h: usize, pixel: &[u8]) {
        let rgba = CLIENT_FORMAT.to_rgba(pixel);
        let x1 = (x + w).min(self.width);
        let y1 = (y + h).min(self.height);
        for row in y..y1 {
            for col in x..x1 {
                if let Some(i) = self.offset(col, row) {
                    self.out[i..i + 4].copy_from_slice(&rgba);
                }
            }
        }
    }
}

/// Converts wire pixels already in memory (Raw or Zlib decoded) to RGBA.
pub fn raw_from_slice(src: &[u8], out: &mut [u8], fmt: PixelFormat) -> Result<()> {
    let bpp = fmt.bytes_per_pixel();
    if src.len() < out.len() / 4 * bpp {
        return Err(truncated("raw"));
    }
    if fmt == CLIENT_FORMAT {
        for (dst, wire) in out
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(src.as_chunks::<4>().0)
        {
            dst[..3].copy_from_slice(&wire[..3]);
            dst[3] = 255;
        }
    } else {
        for (dst, wire) in out
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(src.chunks_exact(bpp))
        {
            dst.copy_from_slice(&fmt.to_rgba(wire));
        }
    }
    Ok(())
}

/// Raw encoding read straight from the stream.
pub async fn raw_from_stream<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
    out: &mut [u8],
    fmt: PixelFormat,
) -> Result<()> {
    let bpp = fmt.bytes_per_pixel();
    if fmt == CLIENT_FORMAT {
        for row in out.chunks_mut(4 * 1024) {
            reader.exact(row).await?;
            for pixel in row.as_chunks_mut::<4>().0 {
                pixel[3] = 255;
            }
        }
    } else {
        let row_bytes = out.len() / 4 * bpp;
        let mut wire = vec![0u8; row_bytes.min(64 * 1024)];
        for chunk in out.chunks_mut(wire.len() / bpp * 4) {
            wire.resize(chunk.len() / 4 * bpp, 0);
            reader.exact(&mut wire).await?;
            for (dst, src) in chunk
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(wire.chunks_exact(bpp))
            {
                dst.copy_from_slice(&fmt.to_rgba(src));
            }
        }
    }
    Ok(())
}

/// Hextile (RFC 6143 §7.7.4): 16x16 tiles of background plus sub-rectangles.
pub async fn hextile<R: AsyncReadExt + Unpin>(
    reader: &mut Reader<R>,
    sink: &mut RectSink<'_>,
    fmt: PixelFormat,
) -> Result<()> {
    let bpp = fmt.bytes_per_pixel();
    let mut background = vec![0u8; bpp];
    let mut foreground = vec![0u8; bpp];
    let mut pixel = vec![0u8; bpp];
    let mut row = vec![0u8; 16 * bpp];
    for ty in 0..sink.height.div_ceil(16) {
        for tx in 0..sink.width.div_ceil(16) {
            let x0 = tx * 16;
            let y0 = ty * 16;
            let tw = (sink.width - x0).min(16);
            let th = (sink.height - y0).min(16);
            let sub = reader.u8().await?;
            if sub & HEXTILE_RAW != 0 {
                for y in 0..th {
                    reader.exact(&mut row[..tw * bpp]).await?;
                    for x in 0..tw {
                        sink.set(x0 + x, y0 + y, &row[x * bpp..(x + 1) * bpp]);
                    }
                }
                continue;
            }
            if sub & HEXTILE_BACKGROUND != 0 {
                reader.exact(&mut background).await?;
            }
            if sub & HEXTILE_FOREGROUND != 0 {
                reader.exact(&mut foreground).await?;
            }
            sink.fill(x0, y0, tw, th, &background);
            if sub & HEXTILE_ANY_SUBRECTS != 0 {
                let count = reader.u8().await?;
                for _ in 0..count {
                    let colour: &[u8] = if sub & HEXTILE_SUBRECTS_COLOURED != 0 {
                        reader.exact(&mut pixel).await?;
                        &pixel
                    } else {
                        &foreground
                    };
                    let xy = reader.u8().await?;
                    let wh = reader.u8().await?;
                    let sx = usize::from(xy >> 4);
                    let sy = usize::from(xy & 0x0f);
                    let sw = usize::from(wh >> 4) + 1;
                    let sh = usize::from(wh & 0x0f) + 1;
                    sink.fill(x0 + sx, y0 + sy, sw, sh, colour);
                }
            }
        }
    }
    Ok(())
}

fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if src.len() < n {
        return Err(truncated("ZRLE"));
    }
    let (head, tail) = src.split_at(n);
    *src = tail;
    Ok(head)
}

fn take_u8(src: &mut &[u8]) -> Result<u8> {
    Ok(take(src, 1)?[0])
}

/// Where a tile sits in its rectangle: `(x0, y0, width, height)` in pixels.
type Tile = (usize, usize, usize, usize);

/// Reads a plain-RLE run length: one more than the sum of the bytes, where a
/// byte of 255 means "more bytes follow".
fn read_run_length(src: &mut &[u8]) -> Result<usize> {
    let mut len = 1usize;
    loop {
        let byte = take_u8(src)?;
        len += usize::from(byte);
        if byte != 255 {
            return Ok(len);
        }
    }
}

/// Writes `len` pixels of `colour` sequentially across the rows of `tile`,
/// continuing from row to row.
fn write_run(
    sink: &mut RectSink<'_>,
    written: &mut usize,
    tile: Tile,
    len: usize,
    colour: &[u8],
) -> Result<()> {
    let (x0, y0, tile_w, tile_h) = tile;
    if *written + len > tile_w * tile_h {
        return Err(Error::Protocol("ZRLE run overflows its tile".into()));
    }
    for _ in 0..len {
        sink.set(x0 + *written % tile_w, y0 + *written / tile_w, colour);
        *written += 1;
    }
    Ok(())
}

/// ZRLE (RFC 6143 §7.7.6): 64x64 tiles of zlib-compressed palette / RLE data.
/// `src` is one rectangle's inflated bytes.
pub fn zrle(mut src: &[u8], sink: &mut RectSink<'_>, fmt: PixelFormat) -> Result<()> {
    let cpx = fmt.bytes_per_cpixel();
    let mut palette = vec![0u8; 128 * cpx];
    for ty in 0..sink.height.div_ceil(64) {
        for tx in 0..sink.width.div_ceil(64) {
            let x0 = tx * 64;
            let y0 = ty * 64;
            let tw = (sink.width - x0).min(64);
            let th = (sink.height - y0).min(64);
            let sub = take_u8(&mut src)?;
            let mut written = 0usize;
            match sub {
                0 => {
                    for y in 0..th {
                        for x in 0..tw {
                            sink.set(x0 + x, y0 + y, take(&mut src, cpx)?);
                        }
                    }
                }
                1 => {
                    let colour = take(&mut src, cpx)?;
                    sink.fill(x0, y0, tw, th, colour);
                }
                2..=16 => {
                    let entries = usize::from(sub);
                    let palette = copy_palette(&mut src, entries, cpx, &mut palette)?;
                    let bits = if entries == 2 {
                        1
                    } else if entries <= 4 {
                        2
                    } else {
                        4
                    };
                    let per_byte = 8 / bits;
                    let mask = (1u16 << bits) - 1;
                    let row_bytes = tw.div_ceil(per_byte);
                    for y in 0..th {
                        let packed = take(&mut src, row_bytes)?;
                        for x in 0..tw {
                            let byte = packed[x / per_byte];
                            let shift = 8 - bits * (x % per_byte + 1);
                            let index = usize::from((u16::from(byte) >> shift) & mask);
                            sink.set(x0 + x, y0 + y, palette_entry(palette, index, cpx, entries)?);
                        }
                    }
                }
                128 => loop {
                    let colour = take(&mut src, cpx)?;
                    let len = read_run_length(&mut src)?;
                    write_run(sink, &mut written, (x0, y0, tw, th), len, colour)?;
                    if written >= tw * th {
                        break;
                    }
                },
                130..=255 => {
                    let entries = usize::from(sub - 128);
                    let palette = copy_palette(&mut src, entries, cpx, &mut palette)?;
                    loop {
                        // A single pixel is its palette index; the top bit set
                        // marks a run whose length follows as for plain RLE.
                        let byte = take_u8(&mut src)?;
                        let (len, index) = if byte & 0x80 != 0 {
                            (read_run_length(&mut src)?, usize::from(byte & 0x7f))
                        } else {
                            (1, usize::from(byte))
                        };
                        write_run(
                            sink,
                            &mut written,
                            (x0, y0, tw, th),
                            len,
                            palette_entry(palette, index, cpx, entries)?,
                        )?;
                        if written >= tw * th {
                            break;
                        }
                    }
                }
                other => {
                    return Err(Error::Protocol(format!(
                        "ZRLE tile subencoding {other} is not defined"
                    )));
                }
            }
            if written != 0 && written != tw * th {
                return Err(Error::Protocol(
                    "ZRLE tile run-length data does not fill the tile".into(),
                ));
            }
        }
    }
    Ok(())
}

fn copy_palette<'a>(
    src: &mut &[u8],
    entries: usize,
    cpx: usize,
    scratch: &'a mut [u8],
) -> Result<&'a [u8]> {
    let bytes = take(src, entries * cpx)?;
    scratch[..entries * cpx].copy_from_slice(bytes);
    Ok(&scratch[..entries * cpx])
}

fn palette_entry(palette: &[u8], index: usize, cpx: usize, entries: usize) -> Result<&[u8]> {
    palette
        .get(index * cpx..(index + 1) * cpx)
        .filter(|_| index < entries)
        .ok_or_else(|| {
            Error::Protocol(format!(
                "ZRLE pixel refers to palette entry {index} of {entries}"
            ))
        })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    const C: PixelFormat = CLIENT_FORMAT;

    fn buf(width: usize, height: usize) -> Vec<u8> {
        vec![0u8; width * height * 4]
    }

    fn rgb(out: &[u8], x: usize, y: usize, w: usize) -> [u8; 3] {
        let i = (y * w + x) * 4;
        [out[i], out[i + 1], out[i + 2]]
    }

    fn decode_zrle(out: &mut [u8], w: usize, h: usize, data: &[u8]) {
        zrle(data, &mut RectSink::new(out, w, h, C).unwrap(), C).unwrap();
    }

    #[test]
    fn raw_fast_path_sets_alpha_and_keeps_rgb() {
        let mut out = buf(2, 1);
        raw_from_slice(&[1, 2, 3, 0, 4, 5, 6, 0], &mut out, C).unwrap();
        assert_eq!(rgb(&out, 0, 0, 2), [1, 2, 3]);
        assert_eq!(rgb(&out, 1, 0, 2), [4, 5, 6]);
        assert_eq!(out[3], 255);
        assert!(raw_from_slice(&[1, 2, 3], &mut out, C).is_err());
    }

    #[test]
    fn zrle_solid_and_packed_palette_tiles() {
        let mut out = buf(4, 2);
        decode_zrle(&mut out, 4, 2, &[1, 255, 0, 0]);
        assert_eq!(rgb(&out, 3, 1, 4), [255, 0, 0]);

        // Packed palette with 2 entries (1 bit per pixel): one byte per row.
        decode_zrle(
            &mut out,
            4,
            2,
            &[
                2, // subencoding: palette of 2
                0,
                0,
                255, // entry 0: blue
                0,
                255,
                0,           // entry 1: green
                0b1010_0000, // row 0: blue, green, blue, green
                0b0101_0000, // row 1: green, blue, green, blue
            ],
        );
        // Bit fields are big endian: the leftmost pixel is the most significant bit.
        assert_eq!(rgb(&out, 0, 0, 4), [0, 255, 0]);
        assert_eq!(rgb(&out, 1, 0, 4), [0, 0, 255]);
        assert_eq!(rgb(&out, 3, 1, 4), [0, 255, 0]);
    }

    #[test]
    fn zrle_plain_rle_and_palette_rle() {
        let mut out = buf(3, 2);
        // Plain RLE: runs of 3 red, 2 green, 1 blue (length byte = run length - 1).
        decode_zrle(
            &mut out,
            3,
            2,
            &[128, 255, 0, 0, 2, 0, 255, 0, 1, 0, 0, 255, 0],
        );
        assert_eq!(rgb(&out, 2, 0, 3), [255, 0, 0]);
        assert_eq!(rgb(&out, 0, 1, 3), [0, 255, 0]);
        assert_eq!(rgb(&out, 2, 1, 3), [0, 0, 255]);

        // Palette RLE with 2 entries: one pixel of entry 0, then a run of 5 of entry 1
        // (index 1 with the top bit set, then the plain-RLE length byte).
        decode_zrle(
            &mut out,
            3,
            2,
            &[130, 9, 9, 9, 200, 200, 200, 0, 0x80 | 1, 4],
        );
        assert_eq!(rgb(&out, 0, 0, 3), [9, 9, 9]);
        assert_eq!(rgb(&out, 2, 1, 3), [200, 200, 200]);
    }

    #[test]
    fn zrle_plain_rle_handles_multi_byte_runs_and_multiple_tiles() {
        // 4x65 is two tiles: 4x64 and 4x1. The first is one run of 256 pixels,
        // encoded as 255,0 (= 255 + 1); the second is a run of 4.
        let mut out = buf(4, 65);
        decode_zrle(&mut out, 4, 65, &[128, 1, 2, 3, 255, 0, 128, 4, 5, 6, 3]);
        assert_eq!(rgb(&out, 3, 63, 4), [1, 2, 3]);
        assert_eq!(rgb(&out, 0, 64, 4), [4, 5, 6]);
    }

    #[test]
    fn zrle_palette_rle_handles_long_runs() {
        // One tile of 4x64 = 256 pixels in a single palette run: 255 + 1.
        let mut out = buf(4, 64);
        decode_zrle(&mut out, 4, 64, &[130, 7, 7, 7, 0, 0, 0, 0x80, 255, 0]);
        assert_eq!(rgb(&out, 3, 63, 4), [7, 7, 7]);
    }

    #[test]
    fn zrle_rejects_bad_tiles() {
        let mut out = buf(2, 2);
        // Palette of 5 entries needs 4-bit indices; only 4 palette bytes follow.
        let short = zrle(
            &[6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0b1111_0000],
            &mut RectSink::new(&mut out, 2, 2, C).unwrap(),
            C,
        );
        assert!(short.is_err());
        // Subencoding 17 is not defined.
        assert!(
            zrle(
                &[17, 0, 0, 0],
                &mut RectSink::new(&mut out, 2, 2, C).unwrap(),
                C
            )
            .is_err()
        );
        // A run longer than the tile.
        assert!(
            zrle(
                &[128, 1, 1, 1, 10],
                &mut RectSink::new(&mut out, 2, 2, C).unwrap(),
                C
            )
            .is_err()
        );
        // A palette index past the end of the palette.
        assert!(
            zrle(
                &[129, 1, 1, 1, 5],
                &mut RectSink::new(&mut out, 2, 2, C).unwrap(),
                C
            )
            .is_err()
        );
        assert!(
            zrle(
                &[130, 1, 1, 1, 2, 2, 2, 0x80 | 2, 0],
                &mut RectSink::new(&mut out, 2, 2, C).unwrap(),
                C
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn hextile_decodes_background_subrects_and_raw_tiles() {
        // A 4x2 rectangle inside one 16x16 tile: blue background, one red 2x1 sub-rectangle.
        let stream = [
            2 | 4 | 8, // background, foreground and sub-rectangle flags
            0,
            0,
            255,
            0, // background blue (PIXEL is four bytes)
            255,
            0,
            0,
            0, // foreground red
            1, // one sub-rectangle
            0x10,
            0x10, // at x=1, y=0, width 2, height 1
        ];
        let mut reader = Reader::new(&stream[..]);
        let mut out = buf(4, 2);
        hextile(
            &mut reader,
            &mut RectSink::new(&mut out, 4, 2, C).unwrap(),
            C,
        )
        .await
        .unwrap();
        assert_eq!(rgb(&out, 0, 0, 4), [0, 0, 255]);
        assert_eq!(rgb(&out, 1, 0, 4), [255, 0, 0]);
        assert_eq!(rgb(&out, 2, 0, 4), [255, 0, 0]);
        assert_eq!(rgb(&out, 3, 1, 4), [0, 0, 255]);

        let raw = [
            1, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, 1, 2, 3, 0, //
            4, 5, 6, 0, 4, 5, 6, 0, 4, 5, 6, 0, 4, 5, 6, 0,
        ];
        let mut reader = Reader::new(&raw[..]);
        hextile(
            &mut reader,
            &mut RectSink::new(&mut out, 4, 2, C).unwrap(),
            C,
        )
        .await
        .unwrap();
        assert_eq!(rgb(&out, 0, 0, 4), [1, 2, 3]);
        assert_eq!(rgb(&out, 3, 1, 4), [4, 5, 6]);
    }

    #[tokio::test]
    async fn raw_from_stream_sets_alpha() {
        let mut out = buf(2, 1);
        raw_from_stream(&mut Reader::new(&[7, 8, 9, 0, 1, 2, 3, 0][..]), &mut out, C)
            .await
            .unwrap();
        assert_eq!(rgb(&out, 1, 0, 2), [1, 2, 3]);
        assert_eq!(out[7], 255);
    }
}
