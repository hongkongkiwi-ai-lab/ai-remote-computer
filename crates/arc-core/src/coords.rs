//! Coordinates and rectangles in frame pixel space.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    /// Pixel position clamped into a `width` x `height` frame.
    pub fn clamp_to(self, width: u32, height: u32) -> (u16, u16) {
        let max_x = i32::try_from(width.saturating_sub(1)).unwrap_or(i32::MAX);
        let max_y = i32::try_from(height.saturating_sub(1)).unwrap_or(i32::MAX);
        let cx = self.x.clamp(0, max_x);
        let cy = self.y.clamp(0, max_y);
        (
            u16::try_from(cx).unwrap_or(u16::MAX),
            u16::try_from(cy).unwrap_or(u16::MAX),
        )
    }

    /// Scales a point from one pixel space to another (`sx = 1.0` leaves it unchanged).
    pub fn scaled(self, sx: f64, sy: f64) -> Point {
        Point {
            x: (f64::from(self.x) * sx).round() as i32,
            y: (f64::from(self.y) * sy).round() as i32,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    pub fn new(x: u32, y: u32, width: u32, height: u32) -> Result<Self> {
        if width == 0 || height == 0 {
            return Err(Error::InvalidArgument(format!(
                "rectangle {width}x{height} at ({x},{y}) is empty"
            )));
        }
        Ok(Self {
            x,
            y,
            width,
            height,
        })
    }

    /// Clips the rectangle to `width` x `height`; returns `None` when nothing is left.
    pub fn clipped_to(self, width: u32, height: u32) -> Option<Rect> {
        let x0 = self.x.min(width);
        let y0 = self.y.min(height);
        let x1 = self.x.saturating_add(self.width).min(width);
        let y1 = self.y.saturating_add(self.height).min(height);
        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(Rect {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
        })
    }

    /// The part of two rectangles that overlaps; `None` when they do not.
    pub fn intersection(self, other: Rect) -> Option<Rect> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let right = self
            .x
            .saturating_add(self.width)
            .min(other.x.saturating_add(other.width));
        let bottom = self
            .y
            .saturating_add(self.height)
            .min(other.y.saturating_add(other.height));
        if right <= x || bottom <= y {
            return None;
        }
        Some(Rect {
            x,
            y,
            width: right - x,
            height: bottom - y,
        })
    }

    pub fn area(self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

/// Parses exactly `N` comma-separated unsigned numbers, e.g. `"x,y,width,height"`.
pub fn parse_numbers<const N: usize>(text: &str, what: &str) -> Result<[u32; N]> {
    let invalid = || {
        Error::InvalidArgument(format!(
            "{what} must be {N} comma-separated numbers, got {text:?}"
        ))
    };
    let mut values = text.split(',');
    let mut parsed = [0u32; N];
    for slot in &mut parsed {
        *slot = values
            .next()
            .ok_or_else(invalid)?
            .trim()
            .parse()
            .map_err(|_| invalid())?;
    }
    if values.next().is_some() {
        return Err(invalid());
    }
    Ok(parsed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::err_expect)]
mod tests {
    use super::*;

    #[test]
    fn clamp_to_keeps_point_inside() {
        assert_eq!(Point { x: -5, y: 99 }.clamp_to(10, 50), (0, 49));
        assert_eq!(Point { x: 3, y: 4 }.clamp_to(10, 50), (3, 4));
        assert_eq!(Point { x: 7, y: 7 }.clamp_to(0, 0), (0, 0));
    }

    #[test]
    fn parse_numbers_wants_exactly_n_values() {
        assert_eq!(parse_numbers::<2>("8, 5", "grid").unwrap(), [8, 5]);
        assert_eq!(parse_numbers::<4>("1,2,3,4", "crop").unwrap(), [1, 2, 3, 4]);
        let err = parse_numbers::<2>("8,5,1", "grid").unwrap_err();
        assert!(
            err.to_string()
                .contains("grid must be 2 comma-separated numbers")
        );
        assert!(parse_numbers::<4>("1,2,x,4", "crop").is_err());
        assert!(parse_numbers::<4>("1,2,3", "crop").is_err());
        assert!(parse_numbers::<2>("-1,2", "crop").is_err());
    }

    #[test]
    fn intersection_at_the_u32_edge_is_none_without_overflowing() {
        // Both rectangles come from the `coords_parse` fuzz target.
        let edge = Rect {
            x: u32::MAX,
            y: 0,
            width: 1,
            height: 1,
        };
        let rest = Rect {
            x: 0,
            y: 0,
            width: u32::MAX,
            height: u32::MAX,
        };
        assert_eq!(edge.intersection(rest), None);
        assert_eq!(rest.intersection(edge), None);
    }

    #[test]
    fn clip_drops_rectangles_outside_the_frame() {
        let full = Rect {
            x: 0,
            y: 0,
            width: 10,
            height: 10,
        };
        assert_eq!(
            Rect {
                x: 8,
                y: 8,
                width: 10,
                height: 10
            }
            .clipped_to(10, 10),
            Some(Rect {
                x: 8,
                y: 8,
                width: 2,
                height: 2
            })
        );
        assert_eq!(
            Rect {
                x: 10,
                y: 0,
                width: 4,
                height: 4
            }
            .clipped_to(10, 10),
            None
        );
        assert_eq!(full.clipped_to(10, 10), Some(full));
        let _ = Rect::new(0, 0, 0, 5).is_err();
    }
}
