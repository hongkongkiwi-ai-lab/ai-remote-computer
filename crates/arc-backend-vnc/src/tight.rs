//! Tight encoding (7): zlib over filtered pixels, on four streams, without JPEG.
//!
//! The format is the TightVNC project's; the RFB protocol registry describes it (RFC 6143
//! only lists the number). Each rectangle starts with a compression-control byte. Bits 0 to 3
//! say which of the four zlib streams to reset first. With bit 7 clear the method is basic
//! compression: bits 4 and 5 pick the stream and bit 6 announces a filter-id byte. With bit 7
//! set it is fill (1000), JPEG (1001) or basic data without zlib (1010, or 1110 with a filter
//! id); anything else is invalid. The filters are copy (0), palette (1) and gradient (2).
//! Filtered data shorter than 12 bytes is sent as is; anything else follows a compact length
//! as one zlib chunk. This client advertises no quality level and no "without zlib"
//! pseudo-encoding, so JPEG and uncompressed basic data are refusals.

use arc_core::error::{Error, Result};
use flate2::{Decompress, FlushDecompress};
use tokio::io::AsyncReadExt;

use crate::decode::RectSink;
use crate::rfb::{PixelFormat, Reader};

/// The encoding has a rectangle wider than this split in several.
const MAX_WIDTH: usize = 2048;
/// Filtered data shorter than this travels uncompressed.
const MIN_TO_COMPRESS: usize = 12;
const COPY: u8 = 0;
const PALETTE: u8 = 1;
const GRADIENT: u8 = 2;

/// The decoder's state for one connection: four zlib streams, which keep their 32 KiB
/// windows for as long as the session lasts, and buffers that grow to the largest rectangle.
#[derive(Default)]
pub struct Tight {
    streams: [Option<Decompress>; 4],
    /// One rectangle's zlib chunk, and the bytes it expands to.
    wire: Vec<u8>,
    plain: Vec<u8>,
    raw_palette: Vec<u8>,
    palette: Vec<[u8; 4]>,
    /// The rows the gradient filter reconstructs from: the one above and the one being written.
    above: Vec<[u8; 4]>,
    current: Vec<[u8; 4]>,
}

impl Tight {
    pub fn new() -> Self {
        Self::default()
    }

    /// Decodes one rectangle, of `sink`'s size, from the wire into `sink`.
    pub async fn decode<R: AsyncReadExt + Unpin>(
        &mut self,
        reader: &mut Reader<R>,
        sink: &mut RectSink<'_>,
        fmt: PixelFormat,
    ) -> Result<()> {
        let (width, height) = sink.size();
        if width > MAX_WIDTH {
            return Err(Error::Protocol(format!(
                "Tight rectangle is {width} pixels wide; the encoding allows {MAX_WIDTH}"
            )));
        }
        let colours = Colours::new(fmt);
        let control = reader.u8().await?;
        // The reset bits count whatever the method is.
        for (stream, zlib) in self.streams.iter_mut().enumerate() {
            if control & (1 << stream) != 0 {
                *zlib = None;
            }
        }
        match control & 0xf0 {
            0x80 => {
                let mut pixel = [0u8; 4];
                let pixel = &mut pixel[..colours.len()];
                reader.exact(pixel).await?;
                sink.fill_rgba(0, 0, width, height, colours.get(pixel));
            }
            0x90 => {
                return Err(Error::Protocol(
                    "server sent JPEG in a Tight rectangle; this client advertises no quality level, so none was agreed".into(),
                ));
            }
            0xa0 | 0xe0 => {
                return Err(Error::Protocol(
                    "server sent Tight data without zlib; this client did not advertise that pseudo-encoding".into(),
                ));
            }
            0xb0..=0xdf | 0xf0..=0xff => {
                return Err(Error::Protocol(format!(
                    "Tight compression control {control:#04x} is not defined"
                )));
            }
            _ => {
                let stream = usize::from((control >> 4) & 3);
                let filter = if control & 0x40 != 0 {
                    reader.u8().await?
                } else {
                    COPY
                };
                self.basic(reader, sink, colours, stream, filter).await?;
            }
        }
        Ok(())
    }

    async fn basic<R: AsyncReadExt + Unpin>(
        &mut self,
        reader: &mut Reader<R>,
        sink: &mut RectSink<'_>,
        colours: Colours,
        stream: usize,
        filter: u8,
    ) -> Result<()> {
        let (width, height) = sink.size();
        let pixel = colours.len();
        let (len, entries) = match filter {
            COPY => (width * height * pixel, 0),
            GRADIENT => {
                if !matches!(colours.fmt.bits_per_pixel, 16 | 32) {
                    return Err(Error::Protocol(
                        "the Tight gradient filter needs 16 or 32 bits per pixel".into(),
                    ));
                }
                (width * height * pixel, 0)
            }
            PALETTE => {
                let entries = usize::from(reader.u8().await?) + 1;
                // Every colour of a palette appears in the data, so there are no more than pixels.
                if entries < 2 || entries > width * height {
                    return Err(Error::Protocol(format!(
                        "Tight palette of {entries} colours in a {width}x{height} rectangle"
                    )));
                }
                self.raw_palette.resize(entries * pixel, 0);
                reader.exact(&mut self.raw_palette).await?;
                self.palette.clear();
                self.palette.extend(
                    self.raw_palette
                        .chunks_exact(pixel)
                        .map(|colour| colours.get(colour)),
                );
                if entries == 2 {
                    (width.div_ceil(8) * height, entries)
                } else {
                    (width * height, entries)
                }
            }
            other => {
                return Err(Error::Protocol(format!(
                    "Tight filter {other} is not defined"
                )));
            }
        };
        if len < MIN_TO_COMPRESS {
            self.plain.clear();
            self.plain.resize(len, 0);
            reader.exact(&mut self.plain).await?;
        } else {
            let size = compact_length(reader).await?;
            // Deflate does not double its input; a server that says it did is broken or hostile.
            if size > len * 2 + 64 {
                return Err(Error::Protocol(format!(
                    "Tight rectangle declares {size} compressed bytes for {len} of data"
                )));
            }
            self.wire.resize(size, 0);
            reader.exact(&mut self.wire).await?;
            self.inflate(stream, len)?;
        }
        match filter {
            PALETTE => self.paint_palette(sink, width, entries),
            GRADIENT => {
                self.paint_gradient(sink, colours, width, height);
                Ok(())
            }
            _ => {
                self.paint_copy(sink, colours, width);
                Ok(())
            }
        }
    }

    /// Expands this rectangle's zlib chunk on `stream` into exactly `expected` bytes.
    fn inflate(&mut self, stream: usize, expected: usize) -> Result<()> {
        let Self {
            streams,
            wire,
            plain,
            ..
        } = self;
        let zlib = streams[stream].get_or_insert_with(|| Decompress::new(true));
        // One spare byte tells data that runs past the rectangle.
        plain.clear();
        plain.resize(expected + 1, 0);
        let (before_in, before_out) = (zlib.total_in(), zlib.total_out());
        zlib.decompress(wire, plain, FlushDecompress::None)
            .map_err(|e| Error::Protocol(format!("Tight zlib stream {stream} is corrupt: {e}")))?;
        let consumed = (zlib.total_in() - before_in) as usize;
        let produced = (zlib.total_out() - before_out) as usize;
        plain.truncate(produced);
        // The size is judged first: a backend that stops at a full output buffer leaves the
        // rest of the chunk unread, and the same fault must read the same whatever the backend.
        if produced != expected {
            return Err(Error::Protocol(format!(
                "Tight data expanded to {produced} bytes, expected {expected}"
            )));
        }
        if consumed != wire.len() {
            return Err(Error::Protocol(format!(
                "Tight data continues past the end of its zlib stream: {consumed} of {} bytes used",
                wire.len()
            )));
        }
        Ok(())
    }

    fn paint_copy(&self, sink: &mut RectSink<'_>, colours: Colours, width: usize) {
        let pixel = colours.len();
        for (y, row) in self.plain.chunks_exact(width * pixel).enumerate() {
            for (x, colour) in row.chunks_exact(pixel).enumerate() {
                sink.set_rgba(x, y, colours.get(colour));
            }
        }
    }

    fn paint_palette(&self, sink: &mut RectSink<'_>, width: usize, entries: usize) -> Result<()> {
        if entries == 2 {
            // One bit per pixel, the leftmost in the top bit; each row starts on a byte.
            let row_bytes = width.div_ceil(8);
            for (y, row) in self.plain.chunks_exact(row_bytes).enumerate() {
                for x in 0..width {
                    let bit = usize::from((row[x / 8] >> (7 - x % 8)) & 1);
                    sink.set_rgba(x, y, self.palette[bit]);
                }
            }
        } else {
            for (n, &index) in self.plain.iter().enumerate() {
                let index = usize::from(index);
                let colour = self.palette.get(index).ok_or_else(|| {
                    Error::Protocol(format!(
                        "Tight pixel refers to palette entry {index} of {entries}"
                    ))
                })?;
                sink.set_rgba(n % width, n / width, *colour);
            }
        }
        Ok(())
    }

    fn paint_gradient(
        &mut self,
        sink: &mut RectSink<'_>,
        colours: Colours,
        width: usize,
        height: usize,
    ) {
        let pixel = colours.len();
        self.above.clear();
        self.above.resize(width, [0; 4]);
        self.current.clear();
        self.current.resize(width, [0; 4]);
        let mut pixels = self.plain.chunks_exact(pixel);
        for y in 0..height {
            // Pixels outside the rectangle are zero, so the row starts from black.
            let mut left = [0u8; 4];
            for x in 0..width {
                let Some(difference) = pixels.next() else {
                    return;
                };
                let mut value = [0u8; 4];
                for (c, &difference) in difference.iter().enumerate() {
                    let up_left = if x == 0 { 0 } else { self.above[x - 1][c] };
                    let predicted =
                        i16::from(left[c]) + i16::from(self.above[x][c]) - i16::from(up_left);
                    value[c] = difference.wrapping_add(predicted.clamp(0, 255) as u8);
                }
                sink.set_rgba(x, y, colours.get(&value[..pixel]));
                left = value;
                self.current[x] = value;
            }
            std::mem::swap(&mut self.above, &mut self.current);
        }
    }
}

/// Reads a Tight pixel: `R, G, B` where every component is a byte, else a whole `PIXEL`.
#[derive(Clone, Copy)]
struct Colours {
    fmt: PixelFormat,
    bytes: bool,
}

impl Colours {
    fn new(fmt: PixelFormat) -> Self {
        Self {
            fmt,
            bytes: fmt.true_colour
                && fmt.bits_per_pixel == 32
                && fmt.depth == 24
                && fmt.red_max == 255
                && fmt.green_max == 255
                && fmt.blue_max == 255,
        }
    }

    /// Bytes per Tight pixel.
    fn len(self) -> usize {
        if self.bytes {
            3
        } else {
            self.fmt.bytes_per_pixel()
        }
    }

    fn get(self, pixel: &[u8]) -> [u8; 4] {
        if self.bytes {
            [pixel[0], pixel[1], pixel[2], 255]
        } else {
            self.fmt.to_rgba(pixel)
        }
    }
}

/// The length before compressed data: seven bits per byte, a set top bit meaning one more.
async fn compact_length<R: AsyncReadExt + Unpin>(reader: &mut Reader<R>) -> Result<usize> {
    let first = reader.u8().await?;
    let mut length = usize::from(first & 0x7f);
    if first & 0x80 == 0 {
        return Ok(length);
    }
    let second = reader.u8().await?;
    length |= usize::from(second & 0x7f) << 7;
    if second & 0x80 == 0 {
        return Ok(length);
    }
    Ok(length | usize::from(reader.u8().await?) << 14)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::io::Write;

    use flate2::{Compression, write::ZlibEncoder};

    use super::*;
    use crate::rfb::CLIENT_FORMAT;

    const FMT: PixelFormat = CLIENT_FORMAT;

    /// Decodes one rectangle of `width x height` pixels and returns its RGBA pixels.
    async fn decode(
        tight: &mut Tight,
        bytes: &[u8],
        width: usize,
        height: usize,
    ) -> Result<Vec<u8>> {
        let mut out = vec![0u8; width * height * 4];
        {
            let mut sink = RectSink::new(&mut out, width, height, FMT)?;
            tight
                .decode(&mut Reader::new(bytes), &mut sink, FMT)
                .await?;
        }
        Ok(out)
    }

    fn rgb(out: &[u8], x: usize, y: usize, width: usize) -> [u8; 3] {
        let i = (y * width + x) * 4;
        [out[i], out[i + 1], out[i + 2]]
    }

    /// The compact length of a chunk in these tests, which never reach four digits.
    fn length(len: usize) -> Vec<u8> {
        if len < 128 {
            vec![len as u8]
        } else {
            vec![0x80 | (len as u8 & 0x7f), (len >> 7) as u8]
        }
    }

    /// One zlib chunk ending in a sync flush, as a server writes into a stream it keeps.
    fn chunk(stream: &mut Option<ZlibEncoder<Vec<u8>>>, data: &[u8]) -> Vec<u8> {
        let encoder =
            stream.get_or_insert_with(|| ZlibEncoder::new(Vec::new(), Compression::fast()));
        encoder.write_all(data).unwrap();
        encoder.flush().unwrap();
        std::mem::take(encoder.get_mut())
    }

    #[tokio::test]
    async fn fill_and_uncompressed_filters_decode() {
        let mut tight = Tight::new();
        // Fill: control 1000 0000, then the colour.
        let out = decode(&mut tight, &[0x80, 10, 20, 30], 3, 2).await.unwrap();
        assert_eq!(rgb(&out, 2, 1, 3), [10, 20, 30]);
        assert_eq!(out[3], 255);

        // Copy, 3x1: nine bytes, under twelve, so they follow as they are. Control
        // 0100 0000 says a filter id follows.
        let out = decode(&mut tight, &[0x40, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 3, 1)
            .await
            .unwrap();
        assert_eq!(rgb(&out, 0, 0, 3), [1, 2, 3]);
        assert_eq!(rgb(&out, 2, 0, 3), [7, 8, 9]);
        // Without that bit the filter is copy as well.
        decode(&mut tight, &[0x20, 1, 2, 3, 4, 5, 6, 7, 8, 9], 3, 1)
            .await
            .unwrap();

        // A palette of two colours in 8x2: one bit per pixel, the leftmost in the top bit.
        let out = decode(
            &mut tight,
            &[
                0x40,
                1,
                1,
                255,
                0,
                0,
                0,
                0,
                255, //
                0b1010_1000,
                0b0101_1110,
            ],
            8,
            2,
        )
        .await
        .unwrap();
        assert_eq!(rgb(&out, 0, 0, 8), [0, 0, 255]);
        assert_eq!(rgb(&out, 1, 0, 8), [255, 0, 0]);
        assert_eq!(rgb(&out, 5, 0, 8), [255, 0, 0]);
        assert_eq!(rgb(&out, 0, 1, 8), [255, 0, 0]);
        assert_eq!(rgb(&out, 7, 1, 8), [255, 0, 0]);

        // A palette of three colours in 4x1: one byte per pixel.
        let out = decode(
            &mut tight,
            &[0x40, 1, 2, 9, 9, 9, 8, 8, 8, 7, 7, 7, 2, 1, 0, 2],
            4,
            1,
        )
        .await
        .unwrap();
        assert_eq!(rgb(&out, 0, 0, 4), [7, 7, 7]);
        assert_eq!(rgb(&out, 1, 0, 4), [8, 8, 8]);
        assert_eq!(rgb(&out, 3, 0, 4), [7, 7, 7]);

        // Gradient in 3x1: each pixel adds back what its left neighbour predicted.
        let out = decode(&mut tight, &[0x40, 2, 10, 0, 0, 10, 0, 0, 20, 0, 0], 3, 1)
            .await
            .unwrap();
        assert_eq!(rgb(&out, 0, 0, 3), [10, 0, 0]);
        assert_eq!(rgb(&out, 1, 0, 3), [20, 0, 0]);
        assert_eq!(rgb(&out, 2, 0, 3), [40, 0, 0]);
    }

    #[tokio::test]
    async fn compressed_rectangles_follow_their_streams_and_resets() {
        let mut tight = Tight::new();
        let mut encoder: Option<ZlibEncoder<Vec<u8>>> = None;
        // A 2x2 copy rectangle is twelve bytes, so it is compressed: control 0100 0000,
        // filter id 0, the compact length, then the chunk (which starts the zlib stream).
        let data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let first = chunk(&mut encoder, &data);
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(first.len()));
        bytes.extend(first);
        let out = decode(&mut tight, &bytes, 2, 2).await.unwrap();
        assert_eq!(rgb(&out, 1, 1, 2), [10, 11, 12]);

        // The same stream carries the next rectangle: a gradient whose picture is the
        // reds 10, 20 / 30, 50, so the differences are 10, 10 / 20, 10.
        let mut bytes = vec![0x40, 2];
        let second = chunk(&mut encoder, &[10, 0, 0, 10, 0, 0, 20, 0, 0, 10, 0, 0]);
        bytes.extend(length(second.len()));
        bytes.extend(second);
        let out = decode(&mut tight, &bytes, 2, 2).await.unwrap();
        assert_eq!(rgb(&out, 0, 0, 2), [10, 0, 0]);
        assert_eq!(rgb(&out, 1, 0, 2), [20, 0, 0]);
        assert_eq!(rgb(&out, 0, 1, 2), [30, 0, 0]);
        assert_eq!(rgb(&out, 1, 1, 2), [50, 0, 0]);

        // Stream 3 begins its own zlib stream: control 0111 0000 (stream 3, filter id).
        let mut other: Option<ZlibEncoder<Vec<u8>>> = None;
        let mut bytes = vec![0x70, 1, 1, 255, 0, 0, 0, 0, 255];
        let third = chunk(&mut other, &[0xff; 16]);
        bytes.extend(length(third.len()));
        bytes.extend(third);
        let out = decode(&mut tight, &bytes, 32, 4).await.unwrap();
        assert_eq!(rgb(&out, 31, 3, 32), [0, 0, 255]);

        // A reset bit makes the decoder start the stream over, as the encoder does: the
        // low nibble names the streams to reset, so 0000 0001 resets stream 0 first.
        encoder = None;
        let mut bytes = vec![0x41, 0];
        let fresh = chunk(&mut encoder, &data);
        bytes.extend(length(fresh.len()));
        bytes.extend(fresh);
        decode(&mut tight, &bytes, 2, 2).await.unwrap();
    }

    #[tokio::test]
    async fn what_the_client_did_not_agree_to_and_what_is_broken_is_refused() {
        let mut tight = Tight::new();
        for (bytes, size, expected) in [
            (&[0x90, 0][..], (2, 1), "JPEG"),
            (&[0xa0, 0][..], (2, 1), "without zlib"),
            (&[0xe0, 0][..], (2, 1), "without zlib"),
            (&[0xf0, 0][..], (2, 1), "not defined"),
            (&[0x40, 3, 0][..], (2, 1), "Tight filter 3 is not defined"),
            // One colour is no palette.
            (
                &[0x40, 1, 0, 1, 2, 3, 4, 5, 6, 0, 0][..],
                (2, 1),
                "palette of 1 colours",
            ),
            // More colours than pixels.
            (
                &[0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1][..],
                (2, 1),
                "palette of 3 colours in a 2x1 rectangle",
            ),
            // An index past the palette, in a rectangle big enough for it.
            (
                &[
                    0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 7, 0, 1, 2, 0,
                ][..],
                (4, 2),
                "palette entry 7 of 3",
            ),
        ] {
            let error = decode(&mut tight, bytes, size.0, size.1).await.unwrap_err();
            assert!(error.to_string().contains(expected), "{bytes:?}: {error}");
        }

        // A rectangle wider than the encoding allows.
        let mut out = vec![0u8; 2049 * 4];
        let mut sink = RectSink::new(&mut out, 2049, 1, FMT).unwrap();
        let error = tight
            .decode(&mut Reader::new(&[0x80, 0, 0, 0][..]), &mut sink, FMT)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("2049 pixels wide"), "{error}");

        // Compressed data for 2x2, with the length telling lies. Each case gets a fresh
        // decoder: a refused rectangle leaves its stream mid-block, and a session would end.
        let data = [1u8; 12];
        let good = chunk(&mut None, &data);
        // Too small: only the zlib header arrives, so no pixel comes out of the chunk.
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(2));
        bytes.extend(&good[..2]);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expanded to 0 bytes, expected 12"),
            "{error}"
        );
        // Too large: a byte follows the chunk that is not part of its zlib stream.
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(good.len() + 1));
        bytes.extend(&good);
        bytes.push(0xff);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(
            error.to_string().contains("Tight zlib stream 0 is corrupt"),
            "{error}"
        );
        // Too large: a whole second chunk of the stream follows the first, and expands past
        // the rectangle.
        let mut encoder: Option<ZlibEncoder<Vec<u8>>> = None;
        let good = chunk(&mut encoder, &data);
        let more = chunk(&mut encoder, &data);
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(good.len() + more.len()));
        bytes.extend(&good);
        bytes.extend(&more);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expanded to 13 bytes, expected 12"),
            "{error}"
        );
        // Too large: the stream was finished and something follows its end.
        let mut finished = ZlibEncoder::new(Vec::new(), Compression::fast());
        finished.write_all(&data).unwrap();
        let finished = finished.finish().unwrap();
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(finished.len() + 1));
        bytes.extend(&finished);
        bytes.push(0);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("past the end of its zlib stream"),
            "{error}"
        );
        // More than deflate could ever need for this rectangle.
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(200));
        bytes.extend(&good);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("declares 200 compressed bytes for 12 of data"),
            "{error}"
        );
        // Thirteen bytes of pixel data for twelve pixels' worth of space.
        let mut long = data.to_vec();
        long.push(99);
        let over = chunk(&mut None, &long);
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(over.len()));
        bytes.extend(&over);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expanded to 13 bytes, expected 12"),
            "{error}"
        );
        // The length announces a chunk that the wire does not carry to its end.
        let mut bytes = vec![0x40, 0];
        bytes.extend(length(good.len()));
        bytes.extend(&good[..good.len() - 1]);
        let mut tight = Tight::new();
        let error = decode(&mut tight, &bytes, 2, 2).await.unwrap_err();
        assert!(matches!(error, Error::ConnectionClosed(_)), "{error}");
    }
}
