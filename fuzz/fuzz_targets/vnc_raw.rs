#![no_main]

use arc_backend_vnc::decode::{raw_from_slice, raw_from_stream};
use arc_backend_vnc::rfb::Reader;
use arc_fuzz::{block_on, geometry};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((format, width, height, payload)) = geometry(data) else {
        return;
    };
    let mut out = vec![0u8; width * height * 4];
    let _ = raw_from_slice(payload, &mut out, format);
    let _ = block_on(raw_from_stream(&mut Reader::new(payload), &mut out, format));
});
