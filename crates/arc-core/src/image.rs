//! Frame post-processing: encoding, cropping, scaling, grid overlays and diffs.

use std::io::Cursor;

use image::{ExtendedColorType, ImageEncoder, imageops::FilterType};

use crate::coords::Rect;
use crate::error::{Error, Result};
use crate::frame::{BYTES_PER_PIXEL, Frame};

pub fn encode_png(frame: &Frame) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut Cursor::new(&mut out))
        .write_image(
            &frame.pixels,
            frame.width,
            frame.height,
            ExtendedColorType::Rgba8,
        )
        .map_err(|e| Error::Backend(format!("PNG encode failed: {e}")))?;
    Ok(out)
}

/// `quality` is clamped to 1..=100. JPEG has no alpha channel, so it is dropped.
pub fn encode_jpeg(frame: &Frame, quality: u8) -> Result<Vec<u8>> {
    let mut rgb = Vec::with_capacity(frame.pixels.len() / BYTES_PER_PIXEL * 3);
    for pixel in frame.pixels.as_chunks::<BYTES_PER_PIXEL>().0 {
        rgb.extend_from_slice(&pixel[..3]);
    }
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(
        &mut Cursor::new(&mut out),
        quality.clamp(1, 100),
    )
    .write_image(&rgb, frame.width, frame.height, ExtendedColorType::Rgb8)
    .map_err(|e| Error::Backend(format!("JPEG encode failed: {e}")))?;
    Ok(out)
}

/// Keeps the generation and timestamp of `frame`.
pub fn crop(frame: &Frame, rect: Rect) -> Result<Frame> {
    let r = rect.clipped_to(frame.width, frame.height).ok_or_else(|| {
        Error::InvalidArgument(format!(
            "crop rectangle {rect:?} lies outside the {}x{} frame",
            frame.width, frame.height
        ))
    })?;
    let row_len = r.width as usize * BYTES_PER_PIXEL;
    let mut out = vec![0u8; r.height as usize * row_len];
    let src_stride = frame.stride();
    for (y, dst_row) in out.chunks_exact_mut(row_len).enumerate() {
        let start = (r.y as usize + y) * src_stride + r.x as usize * BYTES_PER_PIXEL;
        dst_row.copy_from_slice(&frame.pixels[start..start + row_len]);
    }
    Frame::new(r.width, r.height, frame.generation, out.into())
}

/// Downscales so the width is at most `max_width`, keeping the aspect ratio.
/// Frames that already fit are returned unchanged.
pub fn fit_width(frame: &Frame, max_width: u32) -> Result<Frame> {
    if frame.width == 0 || frame.height == 0 || frame.width <= max_width {
        return Ok(frame.clone());
    }
    let width = max_width.max(1);
    let scaled = (u64::from(frame.height) * u64::from(width))
        .div_ceil(u64::from(frame.width))
        .max(1);
    let height = u32::try_from(scaled)
        .map_err(|_| Error::InvalidArgument("frame is too tall to scale".into()))?;
    let resized =
        image::imageops::resize(&frame.to_rgba_image(), width, height, FilterType::Triangle);
    Frame::new(width, height, frame.generation, resized.into_raw().into())
}

/// Draws one-pixel-wide magenta grid lines every `width / cols` and `height / rows` pixels.
/// A line turns white where the underlying pixel is already magenta, so the grid
/// stays visible on any background.
pub fn draw_grid(pixels: &mut [u8], width: u32, height: u32, cols: u32, rows: u32) {
    let stride = width as usize * BYTES_PER_PIXEL;
    let put = |pixels: &mut [u8], x: u32, y: u32| {
        let i = y as usize * stride + x as usize * BYTES_PER_PIXEL;
        if let Some(p) = pixels.get_mut(i..i + 3) {
            let near_magenta = p[0] > 200 && p[1] < 80 && p[2] > 200;
            let color = if near_magenta {
                [255, 255, 255]
            } else {
                [255, 0, 255]
            };
            p.copy_from_slice(&color);
        }
    };
    for c in 1..cols.max(1) {
        let x = (c * width) / cols.max(1);
        for y in 0..height {
            put(pixels, x, y);
        }
    }
    for r in 1..rows.max(1) {
        let y = (r * height) / rows.max(1);
        for x in 0..width {
            put(pixels, x, y);
        }
    }
}

/// Result of comparing two frames of the same size.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Diff {
    /// Fraction of pixels whose colour moved by more than [`CHANNEL_TOLERANCE`].
    pub changed_ratio: f64,
    /// Bounding box of the changed pixels, if any.
    pub bounds: Option<Rect>,
}

/// Per-channel difference (0..=255) below which a pixel counts as unchanged.
pub const CHANNEL_TOLERANCE: u8 = 12;

pub fn diff(a: &Frame, b: &Frame) -> Diff {
    let whole = Rect::new(0, 0, b.width, b.height).ok();
    if a.width != b.width || a.height != b.height {
        return Diff {
            changed_ratio: 1.0,
            bounds: whole,
        };
    }
    let mut min_x = u32::MAX;
    let mut min_y = u32::MAX;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    let mut changed = 0u64;
    let changed_px =
        |pa: &[u8], pb: &[u8]| (0..3).any(|i| pa[i].abs_diff(pb[i]) > CHANNEL_TOLERANCE);
    for (y, (ra, rb)) in a
        .pixels
        .chunks_exact(a.stride())
        .zip(b.pixels.chunks_exact(b.stride()))
        .enumerate()
    {
        // Two pixels at a time: identical 8-byte chunks skip the per-channel work.
        for (pair, (ca, cb)) in ra
            .as_chunks::<8>()
            .0
            .iter()
            .zip(rb.as_chunks::<8>().0)
            .enumerate()
        {
            if ca == cb {
                continue;
            }
            for half in 0..2 {
                let x = pair * 2 + half;
                if changed_px(&ca[half * 4..half * 4 + 3], &cb[half * 4..half * 4 + 3]) {
                    changed += 1;
                    let x = u32::try_from(x).unwrap_or(u32::MAX);
                    min_x = min_x.min(x);
                    max_x = max_x.max(x);
                    min_y = min_y.min(y as u32);
                    max_y = max_y.max(y as u32);
                }
            }
        }
        if a.width % 2 == 1 {
            let x = a.width as usize - 1;
            let sa = &ra[x * BYTES_PER_PIXEL..x * BYTES_PER_PIXEL + 3];
            let sb = &rb[x * BYTES_PER_PIXEL..x * BYTES_PER_PIXEL + 3];
            if changed_px(sa, sb) {
                changed += 1;
                min_x = min_x.min(a.width - 1);
                max_x = max_x.max(a.width - 1);
                min_y = min_y.min(y as u32);
                max_y = max_y.max(y as u32);
            }
        }
    }
    let bounds = (changed > 0).then(|| Rect {
        x: min_x,
        y: min_y,
        width: max_x - min_x + 1,
        height: max_y - min_y + 1,
    });
    let total = u64::from(a.width) * u64::from(a.height);
    Diff {
        changed_ratio: if total == 0 {
            0.0
        } else {
            changed as f64 / total as f64
        },
        bounds,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn frame(width: u32, height: u32, fill: [u8; 4]) -> Frame {
        let mut pixels = Vec::new();
        for _ in 0..width * height {
            pixels.extend_from_slice(&fill);
        }
        Frame::new(width, height, 1, Arc::from(pixels)).unwrap()
    }

    #[test]
    fn png_round_trips_through_the_image_crate() {
        let f = frame(3, 2, [10, 20, 30, 255]);
        let png = encode_png(&f).unwrap();
        let decoded = image::load_from_memory(&png).unwrap().to_rgba8();
        assert_eq!(decoded.width(), 3);
        assert_eq!(decoded.get_pixel(2, 1).0, [10, 20, 30, 255]);
        let jpeg = encode_jpeg(&f, 80).unwrap();
        let decoded = image::load_from_memory(&jpeg).unwrap().to_rgb8();
        assert_eq!(decoded.get_pixel(0, 0).0, [10, 20, 30]);
    }

    #[test]
    fn crop_and_scale_keep_generation() {
        let f = frame(10, 8, [1, 2, 3, 255]);
        let c = crop(
            &f,
            Rect {
                x: 2,
                y: 1,
                width: 4,
                height: 3,
            },
        )
        .unwrap();
        assert_eq!((c.width, c.height, c.generation), (4, 3, 1));
        assert!(
            crop(
                &f,
                Rect {
                    x: 10,
                    y: 0,
                    width: 2,
                    height: 2
                }
            )
            .is_err()
        );
        let s = fit_width(&f, 5).unwrap();
        assert_eq!((s.width, s.height, s.generation), (5, 4, 1));
        assert_eq!(fit_width(&f, 50).unwrap().width, 10);
    }

    #[test]
    fn grid_draws_lines_at_cell_boundaries() {
        let mut f = frame(10, 10, [0, 0, 0, 255]);
        {
            let pixels = Arc::get_mut(&mut f.pixels).unwrap();
            draw_grid(pixels, 10, 10, 2, 2);
        }
        assert_eq!(f.pixel(5, 3), Some([255, 0, 255, 255]));
        assert_eq!(f.pixel(3, 5), Some([255, 0, 255, 255]));
        assert_eq!(f.pixel(3, 3), Some([0, 0, 0, 255]));
    }

    #[test]
    fn diff_reports_bounds_and_ratio() {
        let a = frame(4, 4, [0, 0, 0, 255]);
        let mut b = frame(4, 4, [0, 0, 0, 255]);
        let d = diff(&a, &b);
        assert_eq!(d, Diff::default());
        {
            let pixels = Arc::get_mut(&mut b.pixels).unwrap();
            let offset = |x: usize, y: usize| (y * 4 + x) * 4;
            pixels[offset(2, 1)..offset(2, 1) + 3].copy_from_slice(&[200, 200, 200]);
            pixels[offset(3, 3)..offset(3, 3) + 3].copy_from_slice(&[200, 200, 200]);
        }
        let d = diff(&a, &b);
        assert_eq!(
            d.bounds,
            Some(Rect {
                x: 2,
                y: 1,
                width: 2,
                height: 3
            })
        );
        assert!((d.changed_ratio - 2.0 / 16.0).abs() < 1e-9);
        assert_eq!(diff(&a, &frame(3, 3, [0, 0, 0, 255])).changed_ratio, 1.0);
    }
}
