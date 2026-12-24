#![no_main]

use arc_backend_vnc::decode::RectSink;
use arc_backend_vnc::rfb::Reader;
use arc_backend_vnc::tight::Tight;
use arc_fuzz::{block_on, geometry};
use libfuzzer_sys::fuzz_target;

// `[format][width][height][Tight rectangles, one after the other]`. Several rectangles
// in a row keep the four zlib streams and their reset bits in play.
fuzz_target!(|data: &[u8]| {
    let Some((format, width, height, payload)) = geometry(data) else {
        return;
    };
    let mut out = vec![0u8; width * height * 4];
    let Ok(mut sink) = RectSink::new(&mut out, width, height, format) else {
        return;
    };
    let mut reader = Reader::new(payload);
    let mut tight = Tight::new();
    // A refused rectangle leaves its streams undefined, as it would end a session.
    while (reader.consumed() as usize) < payload.len()
        && block_on(tight.decode(&mut reader, &mut sink, format)).is_ok()
    {}
});
