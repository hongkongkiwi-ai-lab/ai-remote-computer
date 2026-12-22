#![no_main]

use arc_core::coords::{Point, Rect, parse_numbers};
use libfuzzer_sys::fuzz_target;

// A coordinate list as an agent sends it, e.g. `"x,y,width,height"`. The
// parsed numbers then go through the rectangle and point helpers.
fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let [x, y, width, height] = match parse_numbers::<4>(text, "crop") {
        Ok(values) => values,
        Err(_) => {
            let _ = parse_numbers::<2>(text, "grid");
            return;
        }
    };
    let point = Point {
        x: x as i32,
        y: y as i32,
    };
    let _ = point.clamp_to(width.max(1), height.max(1));
    let _ = point.scaled(1.5, 0.5);
    let Ok(rect) = Rect::new(x, y, width, height) else {
        return;
    };
    let other = Rect {
        x: width,
        y: height,
        width: x.max(1),
        height: y.max(1),
    };
    let _ = rect.clipped_to(width.max(1), height.max(1));
    let _ = rect.intersection(other);
    let _ = rect.area();
});
