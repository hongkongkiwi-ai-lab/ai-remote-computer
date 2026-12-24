#![no_main]

use arc_backend_vnc::record::{Opener, RecordKeys, Sealer, unwrap_rekey};
use libfuzzer_sys::fuzz_target;

// `[wrap key][rekey body length][rekey body][record stream]`: the length is a byte modulo
// 64, and the record keys come out of the body under the wrap key when it has the right
// size, from a fixed key otherwise. The stream is fed to the opener in slices whose size
// the first byte of the stream picks, and what the client would seal for the rest must come
// back out of a fresh opener unchanged.
fuzz_target!(|data: &[u8]| {
    let Some((wrap, rest)) = data.split_first_chunk::<16>() else {
        return;
    };
    let Some((&len, rest)) = rest.split_first() else {
        return;
    };
    let len = usize::from(len % 64);
    let Some((body, stream)) = rest.split_at_checked(len) else {
        return;
    };
    let keys = unwrap_rekey(body, wrap).unwrap_or(RecordKeys::new([0; 16], [0; 16]));
    let Some((&slice, stream)) = stream.split_first() else {
        return;
    };
    let slice = usize::from(slice % 97) + 1;
    let mut opener = Opener::new(keys);
    let mut rest = stream;
    while !rest.is_empty() {
        let mut piece = &rest[..rest.len().min(slice)];
        if opener.push(&mut piece).is_err() {
            break;
        }
        rest = &rest[piece.len()..];
    }
    let mut plain = Vec::new();
    while opener.pending() {
        let mut chunk = [0u8; 256];
        let n = opener.deliver(&mut chunk);
        plain.extend_from_slice(&chunk[..n]);
    }
    let mut wire = Vec::new();
    Sealer::new(keys).seal(stream, &mut wire);
    let mut round = Opener::new(keys);
    let mut sealed = wire.as_slice();
    let _ = round.push(&mut sealed);
    assert!(sealed.is_empty(), "a sealed stream is whole records");
    let mut back = Vec::new();
    while round.pending() {
        let mut chunk = [0u8; 256];
        let n = round.deliver(&mut chunk);
        back.extend_from_slice(&chunk[..n]);
    }
    assert_eq!(back, stream, "what is sealed comes back out as it went in");
    let _ = plain;
});
