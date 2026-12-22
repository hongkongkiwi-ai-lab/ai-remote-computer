#![no_main]

use arc_backend_vnc::decode::{RectSink, hextile};
use arc_backend_vnc::rfb::Reader;
use arc_fuzz::{block_on, geometry};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((format, width, height, payload)) = geometry(data) else {
        return;
    };
    let mut out = vec![0u8; width * height * 4];
    let Ok(mut sink) = RectSink::new(&mut out, width, height, format) else {
        return;
    };
    let _ = block_on(hextile(&mut Reader::new(payload), &mut sink, format));
});
