#![no_main]

use arc_core::coords::Rect;
use arc_ocr::{TextBox, find};
use libfuzzer_sys::fuzz_target;

// `[flags][query length: u16][query][box...]` with `flags & 1` for an exact
// search. A box is `x, y, width, height: u32` and `confidence: f32`, all
// little endian, then `text length: u16` and the text.
fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let Some(len) = rest.first_chunk::<2>() else {
        return;
    };
    let len = usize::from(u16::from_le_bytes(*len)) & 0xff;
    let Some((query, mut rest)) = rest[2..].split_at_checked(len) else {
        return;
    };
    let Ok(query) = std::str::from_utf8(query) else {
        return;
    };

    let mut boxes = Vec::new();
    while let Some((record, tail)) = rest.split_first_chunk::<22>() {
        let uint = |at: usize| {
            u32::from_le_bytes([record[at], record[at + 1], record[at + 2], record[at + 3]])
        };
        let len = usize::from(u16::from_le_bytes([record[20], record[21]])) & 0x3f;
        let Some((text, tail)) = tail.split_at_checked(len) else {
            break;
        };
        let Ok(text) = std::str::from_utf8(text) else {
            break;
        };
        boxes.push(TextBox {
            text: text.to_owned(),
            confidence: f32::from_le_bytes([record[16], record[17], record[18], record[19]]),
            rect: Rect {
                x: uint(0),
                y: uint(4),
                width: uint(8),
                height: uint(12),
            },
        });
        rest = tail;
    }
    let _ = find(&boxes, query, flags & 1 != 0);
});
