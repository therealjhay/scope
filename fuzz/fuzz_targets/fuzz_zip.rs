#![no_main]
#![forbid(unsafe_code)]

use std::fs;

use libfuzzer_sys::fuzz_target;
use scope_ingest::{IngestOptions, ingest_zip};

fuzz_target!(|data: &[u8]| {
    if let Ok(tmp) = tempfile::NamedTempFile::new() {
        if fs::write(tmp.path(), data).is_ok() {
            let _ = ingest_zip(tmp.path(), &IngestOptions::default());
        }
    }
});
