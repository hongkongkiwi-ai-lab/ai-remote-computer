#![no_main]

use arc_backend_vnc::auth::{RfbVersion, SecurityPreference, negotiate};
use arc_backend_vnc::client::read_server_init;
use arc_backend_vnc::rfb::Reader;
use arc_core::SecretString;
use arc_fuzz::block_on;
use libfuzzer_sys::fuzz_target;

// `[12-byte server greeting][client setup][the server's handshake bytes,
// followed by ServerInit]`. The setup byte picks the security preference in
// its low two bits, a username in bit 2 and a password in bit 3.
fuzz_target!(|data: &[u8]| {
    let Some(hello) = data.first_chunk::<12>() else {
        return;
    };
    let Ok(version) = RfbVersion::parse(hello) else {
        return;
    };
    let Some((&setup, rest)) = data[12..].split_first() else {
        return;
    };
    let preference = [
        SecurityPreference::Auto,
        SecurityPreference::None,
        SecurityPreference::VncAuth,
        SecurityPreference::Ard,
    ][usize::from(setup & 3)];
    let username = (setup & 4 != 0).then_some("fuzz-user");
    let password = (setup & 8 != 0).then(|| SecretString::new("fuzz-password"));

    let mut reader = Reader::new(rest);
    let mut written = Vec::new();
    let _ = block_on(negotiate(
        &mut reader,
        &mut written,
        version,
        username,
        password.as_ref(),
        preference,
    ));
    let _ = block_on(read_server_init(&mut reader));
});
