//! Screen text for agents: OCR of RGBA8 frames, text search and numbered targets.
//!
//! [`Tesseract`] wraps the `tesseract` CLI, [`find`] locates a query among the
//! recognised boxes and [`draw_marks`] numbers the targets on a frame so a
//! vision model can refer to them by number.

mod find;
mod marks;
mod tesseract;

pub use find::{find, lines};
pub use marks::draw_marks;
pub use tesseract::Tesseract;

use arc_core::coords::Rect;

/// One recognised word and where it sits in the frame.
#[derive(Debug, Clone, PartialEq)]
pub struct TextBox {
    pub text: String,
    /// 0.0..=1.0.
    pub confidence: f32,
    pub rect: Rect,
}

/// A query hit: the union rectangle of the boxes it covers and their lowest
/// confidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub text: String,
    pub rect: Rect,
    pub confidence: f32,
}

/// A text recogniser that may run on any thread.
pub trait OcrEngine: Send + Sync {
    fn name(&self) -> &'static str;

    /// Recognises text in an RGBA8 image (row-major, 4 bytes per pixel).
    /// `languages` is a tesseract language string such as "eng" or "eng+deu".
    fn recognize(
        &self,
        width: u32,
        height: u32,
        rgba: &[u8],
        languages: &str,
    ) -> arc_core::Result<Vec<TextBox>>;
}

/// Pixel centre of `rect`: the point to click.
pub fn center(rect: Rect) -> (i32, i32) {
    let mid =
        |start: u32, len: u32| i32::try_from(start + len.saturating_sub(1) / 2).unwrap_or(i32::MAX);
    (mid(rect.x, rect.width), mid(rect.y, rect.height))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn center_is_the_middle_pixel() {
        assert_eq!(center(rect(10, 20, 5, 7)), (12, 23));
        assert_eq!(center(rect(10, 20, 4, 1)), (11, 20));
        assert_eq!(center(rect(0, 0, 1, 1)), (0, 0));
        assert_eq!(center(rect(3, 4, 0, 0)), (3, 4));
    }
}
