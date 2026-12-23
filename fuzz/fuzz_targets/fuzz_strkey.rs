#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, redact_secrets, sanitize_evidence, sanitize_path};
use scope_core::strkey::is_valid_secret_seed;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = is_valid_secret_seed(s);
        let _ = redact_secrets(s);
        let _ = sanitize_path(s);
        let _ = sanitize_evidence(s, MAX_EVIDENCE_CHARS);
    }
});
