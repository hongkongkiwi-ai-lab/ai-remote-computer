#![no_main]

use arc_backend_vnc::client::{Scratch, Traffic, ZlibStreams};
use arc_backend_vnc::rfb::Reader;
use arc_fuzz::{block_on, framebuffer, reset_framebuffer, vnc_session};
use libfuzzer_sys::fuzz_target;

// `[framebuffer width][framebuffer height][FramebufferUpdate body after the
// message type: padding, rectangle count, rectangles]`.
fuzz_target!(|data: &[u8]| {
    let Some(shared) = vnc_session() else {
        return;
    };
    let Some((width, height, payload)) = framebuffer(data) else {
        return;
    };
    if reset_framebuffer(shared, width, height).is_none() {
        return;
    }
    let mut streams = ZlibStreams::default();
    let mut scratch = Scratch {
        rect: Vec::new(),
        wire: Vec::new(),
        plain: Vec::new(),
    };
    let _ = block_on(shared.handle_update(
        &mut Reader::new(payload),
        &mut streams,
        &mut scratch,
        &Traffic::default(),
    ));
});
