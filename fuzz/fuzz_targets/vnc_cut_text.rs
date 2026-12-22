#![no_main]

use arc_backend_vnc::rfb::Reader;
use arc_fuzz::{block_on, vnc_session};
use libfuzzer_sys::fuzz_target;

// `ServerCutText` body after the message type: three padding bytes, the
// length (negative for the ExtendedClipboard format) and the payload.
fuzz_target!(|data: &[u8]| {
    let Some(shared) = vnc_session() else {
        return;
    };
    let mut body = Vec::new();
    let _ = block_on(shared.handle_cut_text(&mut Reader::new(data), &mut body));
});
