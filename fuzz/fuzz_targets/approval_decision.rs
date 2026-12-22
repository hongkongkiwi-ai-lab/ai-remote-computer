#![no_main]

use arc_policy::ApprovalDecision;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(body) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let _ = ApprovalDecision::parse(&body);
});
