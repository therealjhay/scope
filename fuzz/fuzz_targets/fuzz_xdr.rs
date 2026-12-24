#![no_main]

use libfuzzer_sys::fuzz_target;
use scope_xdr::inspect_xdr_bytes;

fuzz_target!(|data: &[u8]| {
    let _ = inspect_xdr_bytes(data);
});
