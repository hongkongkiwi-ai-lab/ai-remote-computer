//! Decoded framebuffer snapshots.

use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use crate::error::{Error, Result};

/// Bytes per pixel in every [`Frame`] (RGBA8, row-major, top-down, alpha = 255).
pub const BYTES_PER_PIXEL: usize = 4;

/// One decoded RGBA8 snapshot of a remote display.
///
/// Pixels are shared through an `Arc`, so cloning a frame is cheap and the
/// snapshot never changes underneath a reader. `generation` increases by one
/// with every published change, so callers can ask "what changed since I last
/// looked" by comparing generations.
#[derive(Clone)]
pub struct Frame {
    pub width: u32,
    pub height: u32,
    pub generation: u64,
    pub captured_at: SystemTime,
    pub pixels: Arc<[u8]>,
}

impl Frame {
    pub fn new(width: u32, height: u32, generation: u64, pixels: Arc<[u8]>) -> Result<Self> {
        let expected = buffer_len(width, height)?;
        if pixels.len() != expected {
            return Err(Error::Protocol(format!(
                "frame buffer is {} bytes, expected {expected} for {width}x{height} RGBA",
                pixels.len()
            )));
        }
        Ok(Self {
            width,
            height,
            generation,
            captured_at: SystemTime::now(),
            pixels,
        })
    }

    pub fn stride(&self) -> usize {
        self.width as usize * BYTES_PER_PIXEL
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let i = (y as usize * self.stride()) + x as usize * BYTES_PER_PIXEL;
        let p = self.pixels.get(i..i + BYTES_PER_PIXEL)?;
        Some([p[0], p[1], p[2], p[3]])
    }

    /// Copies the frame into an `image` crate buffer (needed for resampling).
    pub fn to_rgba_image(&self) -> image::RgbaImage {
        image::RgbaImage::from_raw(self.width, self.height, self.pixels.to_vec())
            .unwrap_or_else(|| image::RgbaImage::new(0, 0))
    }
}

/// Byte length of an RGBA8 buffer of this size.
pub fn buffer_len(width: u32, height: u32) -> Result<usize> {
    usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|n| n.checked_mul(BYTES_PER_PIXEL))
        .ok_or_else(|| {
            Error::InvalidArgument(format!("{width}x{height} is not a valid frame size"))
        })
}

impl fmt::Debug for Frame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("generation", &self.generation)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    #[test]
    fn frame_validates_buffer_length() {
        let pixels: Arc<[u8]> = Arc::from(vec![1, 2, 3, 255, 4, 5, 6, 255]);
        let frame = Frame::new(2, 1, 7, pixels.clone()).expect("valid frame");
        assert_eq!(frame.pixel(1, 0), Some([4, 5, 6, 255]));
        assert_eq!(frame.pixel(2, 0), None);
        assert!(Frame::new(2, 2, 7, pixels).is_err());
    }
}
