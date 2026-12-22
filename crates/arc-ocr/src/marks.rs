//! Numbered markers over click targets.

use arc_core::coords::Rect;

/// 5x7 digit glyphs: seven 5-bit rows, top row first, most significant bit
/// leftmost.
const DIGITS: [u64; 10] = [
    0b01110_10001_10011_10101_11001_10001_01110,
    0b00100_01100_00100_00100_00100_00100_01110,
    0b01110_10001_00001_00010_00100_01000_11111,
    0b11111_00010_00100_00010_00001_10001_01110,
    0b00010_00110_01010_10010_11111_00010_00010,
    0b11111_10000_11110_00001_00001_10001_01110,
    0b00110_01000_10000_11110_10001_10001_01110,
    0b11111_00001_00010_00100_01000_01000_01000,
    0b01110_10001_10001_01110_10001_10001_01110,
    0b01110_10001_10001_01111_00001_00010_01100,
];

const GLYPH_WIDTH: u32 = 5;
const GLYPH_HEIGHT: u32 = 7;
/// Blank pixels around the digits and between two digits.
const GAP: u32 = 1;
/// Indexes above this get an outline only.
const MAX_LABEL: usize = 99;

const MAGENTA: [u8; 4] = [255, 0, 255, 255];
const WHITE: [u8; 4] = [255, 255, 255, 255];
const BLACK: [u8; 4] = [0, 0, 0, 255];

/// Draws a numbered marker for each rectangle on the RGBA8 image: a 1-pixel
/// high-contrast outline (magenta, or white where the underlying pixel is
/// already magenta) plus a small filled label with the 1-based index drawn with
/// a tiny built-in 5x7 bitmap digit font, placed at the rectangle's top-left
/// corner and clamped inside the image. Indexes above 99 are drawn without a
/// label (outline only). Pixels outside the buffer are skipped.
pub fn draw_marks(width: u32, height: u32, rgba: &mut [u8], marks: &[Rect]) {
    for (i, &rect) in marks.iter().enumerate() {
        let index = i + 1;
        let label = (index <= MAX_LABEL).then(|| Label::new(rgba, width, height, rect, index));
        outline(rgba, width, height, rect);
        if let Some(label) = label {
            label.draw(rgba, width, height);
        }
    }
}

struct Label {
    x: u32,
    y: u32,
    /// Glyph indexes, most significant digit first.
    digits: Vec<usize>,
    /// White on black, for a light corner pixel; otherwise black on white.
    inverted: bool,
}

impl Label {
    /// Clamps the label of `index` for a rectangle at `rect` inside the image.
    fn new(rgba: &[u8], width: u32, height: u32, rect: Rect, index: usize) -> Self {
        let digits: Vec<usize> = index
            .to_string()
            .bytes()
            .map(|b| usize::from(b - b'0'))
            .collect();
        let (w, h) = Self::size(digits.len());
        let x = rect.x.min(width.saturating_sub(w));
        let y = rect.y.min(height.saturating_sub(h));
        Self {
            x,
            y,
            digits,
            inverted: is_light(pixel(rgba, width, x, y)),
        }
    }

    fn size(digits: usize) -> (u32, u32) {
        let digits = digits as u32;
        (
            digits * GLYPH_WIDTH + (digits + 1) * GAP,
            GLYPH_HEIGHT + 2 * GAP,
        )
    }

    fn draw(&self, rgba: &mut [u8], width: u32, height: u32) {
        let (w, h) = Self::size(self.digits.len());
        let (background, foreground) = if self.inverted {
            (BLACK, WHITE)
        } else {
            (WHITE, BLACK)
        };
        for y in self.y..self.y + h {
            for x in self.x..self.x + w {
                put(rgba, width, height, x, y, background);
            }
        }
        for (d, digit) in self.digits.iter().enumerate() {
            let Some(&glyph) = DIGITS.get(*digit) else {
                continue;
            };
            let left = self.x + GAP + d as u32 * (GLYPH_WIDTH + GAP);
            for row in 0..GLYPH_HEIGHT {
                for col in 0..GLYPH_WIDTH {
                    let bit = (GLYPH_HEIGHT - 1 - row) * GLYPH_WIDTH + (GLYPH_WIDTH - 1 - col);
                    if (glyph >> bit) & 1 != 0 {
                        put(
                            rgba,
                            width,
                            height,
                            left + col,
                            self.y + GAP + row,
                            foreground,
                        );
                    }
                }
            }
        }
    }
}

fn put(rgba: &mut [u8], width: u32, height: u32, x: u32, y: u32, color: [u8; 4]) {
    if x < width && y < height {
        let i = (y as usize * width as usize + x as usize) * 4;
        if let Some(p) = rgba.get_mut(i..i + 4) {
            p.copy_from_slice(&color);
        }
    }
}

fn pixel(rgba: &[u8], width: u32, x: u32, y: u32) -> Option<[u8; 3]> {
    let i = (y as usize * width as usize + x as usize) * 4;
    rgba.get(i..i + 3)?.try_into().ok()
}

fn is_light(rgb: Option<[u8; 3]>) -> bool {
    let Some([r, g, b]) = rgb else {
        return false;
    };
    (2126 * u32::from(r) + 7152 * u32::from(g) + 722 * u32::from(b)) / 10_000 >= 128
}

fn outline(rgba: &mut [u8], width: u32, height: u32, rect: Rect) {
    let x1 = rect.x.saturating_add(rect.width.saturating_sub(1));
    let y1 = rect.y.saturating_add(rect.height.saturating_sub(1));
    let last_x = width.saturating_sub(1);
    if rect.x < width {
        for x in rect.x..=x1.min(last_x) {
            edge(rgba, width, height, x, rect.y);
            if y1 != rect.y {
                edge(rgba, width, height, x, y1);
            }
        }
    }
    // Only the rows between the horizontal edges: the colour choice depends on
    // the pixel found, so no pixel may be drawn twice.
    if rect.y < height {
        for y in rect.y + 1..y1.min(height) {
            edge(rgba, width, height, rect.x, y);
            if x1 != rect.x {
                edge(rgba, width, height, x1, y);
            }
        }
    }
}

fn edge(rgba: &mut [u8], width: u32, height: u32, x: u32, y: u32) {
    if x >= width || y >= height {
        return;
    }
    let i = (y as usize * width as usize + x as usize) * 4;
    let Some(p) = rgba.get_mut(i..i + 4) else {
        return;
    };
    let color = if p[0] > 200 && p[1] < 80 && p[2] > 200 {
        WHITE
    } else {
        MAGENTA
    };
    p.copy_from_slice(&color);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    const DARK: [u8; 4] = [40, 40, 40, 255];
    const LIGHT: [u8; 4] = [230, 230, 230, 255];

    fn rect(x: u32, y: u32, width: u32, height: u32) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn image(width: u32, height: u32, fill: [u8; 4]) -> Vec<u8> {
        fill.iter()
            .copied()
            .cycle()
            .take((width * height * 4) as usize)
            .collect()
    }

    fn pixel(rgba: &[u8], width: u32, x: u32, y: u32) -> [u8; 4] {
        let i = (y * width + x) as usize * 4;
        rgba[i..i + 4].try_into().unwrap()
    }

    #[test]
    fn outline_and_label_at_the_origin_stay_inside_the_image() {
        let (w, h) = (40, 30);
        let mut rgba = image(w, h, DARK);
        draw_marks(w, h, &mut rgba, &[rect(0, 0, 20, 10)]);
        assert_eq!(rgba.len(), (w * h * 4) as usize);
        // Label "1" is 7x9 at (0,0): white with a black digit in its third column.
        assert_eq!(pixel(&rgba, w, 0, 0), WHITE);
        assert_eq!(pixel(&rgba, w, 1, 1), WHITE);
        assert_eq!(pixel(&rgba, w, 3, 1), BLACK);
        assert_eq!(pixel(&rgba, w, 6, 8), WHITE);
        assert_eq!(pixel(&rgba, w, 19, 0), MAGENTA);
        assert_eq!(pixel(&rgba, w, 19, 9), MAGENTA);
        assert_eq!(pixel(&rgba, w, 0, 9), MAGENTA);
        assert_eq!(pixel(&rgba, w, 10, 5), DARK);
    }

    #[test]
    fn outline_turns_white_over_magenta() {
        let (w, h) = (20, 20);
        let mut rgba = image(w, h, MAGENTA);
        draw_marks(w, h, &mut rgba, &[rect(5, 5, 10, 10)]);
        assert_eq!(pixel(&rgba, w, 14, 5), WHITE);
        assert_eq!(pixel(&rgba, w, 14, 14), WHITE);
        assert_eq!(pixel(&rgba, w, 13, 8), MAGENTA);
    }

    #[test]
    fn label_contrasts_with_a_light_background() {
        let (w, h) = (40, 30);
        let mut rgba = image(w, h, LIGHT);
        draw_marks(w, h, &mut rgba, &[rect(10, 10, 20, 10)]);
        assert_eq!(pixel(&rgba, w, 10, 10), BLACK);
        assert_eq!(pixel(&rgba, w, 13, 11), WHITE);
        assert_eq!(pixel(&rgba, w, 16, 18), BLACK);
    }

    #[test]
    fn labels_are_clamped_inside_the_image() {
        let (w, h) = (30, 20);
        let mut rgba = image(w, h, DARK);
        draw_marks(w, h, &mut rgba, &[rect(28, 18, 40, 40)]);
        // Label "1" is 7x9 and starts at (30 - 7, 20 - 9).
        assert_eq!(pixel(&rgba, w, 23, 11), WHITE);
        assert_eq!(pixel(&rgba, w, 26, 12), BLACK);
        assert_eq!(pixel(&rgba, w, 29, 19), WHITE);
    }

    #[test]
    fn digits_come_from_the_glyph_table() {
        let (w, h) = (9, 11);
        let mut rgba = image(w, h, DARK);
        draw_marks(w, h, &mut rgba, &[rect(0, 0, w, h)]);
        let rows: Vec<String> = (0..7)
            .map(|y| {
                (0..5)
                    .map(|x| {
                        if pixel(&rgba, w, x + 1, y + 1) == BLACK {
                            '#'
                        } else {
                            '.'
                        }
                    })
                    .collect()
            })
            .collect();
        assert_eq!(
            rows,
            [
                "..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."
            ]
        );
    }

    #[test]
    fn short_buffers_and_empty_images_do_not_panic() {
        let mut rgba = [0u8; 12];
        draw_marks(
            10,
            10,
            &mut rgba,
            &[rect(0, 0, 20, 20), rect(u32::MAX, 7, 5, 5)],
        );
        draw_marks(0, 0, &mut [], &[rect(0, 0, 1, 1)]);
        assert_eq!(rgba.len(), 12);
    }

    #[test]
    fn index_100_gets_an_outline_but_no_label() {
        // Marks are 20 pixels apart so the 13-pixel label of index 99 stays
        // clear of index 100 at x = 1980.
        let (w, h) = (2000, 20);
        let mut rgba = image(w, h, DARK);
        let marks: Vec<Rect> = (0..100).map(|i| rect(i * 20, 5, 6, 6)).collect();
        draw_marks(w, h, &mut rgba, &marks);
        assert_eq!(pixel(&rgba, w, 0, 5), WHITE);
        assert_eq!(pixel(&rgba, w, 3, 6), BLACK);
        assert_eq!(pixel(&rgba, w, 1981, 6), DARK);
        assert_eq!(pixel(&rgba, w, 1980, 5), MAGENTA);
    }
}
