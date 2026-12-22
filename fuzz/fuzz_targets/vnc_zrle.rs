#![no_main]

use arc_backend_vnc::decode::{RectSink, zrle};
use arc_fuzz::geometry;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((format, width, height, payload)) = geometry(data) else {
        return;
    };
    let mut out = vec![0u8; width * height * 4];
    let Ok(mut sink) = RectSink::new(&mut out, width, height, format) else {
        return;
    };
    let _ = zrle(payload, &mut sink, format);
});
