#![no_main]

use arc_backend_vnc::rfb::PixelFormat;
use libfuzzer_sys::fuzz_target;

// `[16-byte PIXEL_FORMAT as sent in ServerInit][pixel bytes]`.
fuzz_target!(|data: &[u8]| {
    let Some(wire) = data.first_chunk::<16>() else {
        return;
    };
    let Ok(format) = PixelFormat::parse(*wire) else {
        return;
    };
    let _ = format.bytes_per_pixel();
    let _ = format.bytes_per_cpixel();
    let _ = PixelFormat::parse(format.encode());
    let pixels = &data[16..];
    for len in 0..=pixels.len().min(4) {
        let _ = format.to_rgba(&pixels[..len]);
    }
});
