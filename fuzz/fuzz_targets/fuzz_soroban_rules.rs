#![no_main]
#![forbid(unsafe_code)]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use scope_core::check::{Check, FileEntry, ScanContext};
use scope_rules::auth001::MissingAuthCheck;
use scope_rules::auth002::ReinitializableInitCheck;
use scope_rules::parse::{RustParseCache, SorobanParseCheck};
use scope_rules::stor001::MissingTtlExtensionCheck;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        let files = vec![
            FileEntry {
                id: 0,
                rel_path: "Cargo.toml".to_owned(),
                class: "toml".to_owned(),
                is_source_or_config: true,
                size_bytes: 64,
                sha256: "0".repeat(64),
                content: "[package]\nname = \"f\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n"
                    .to_owned(),
            },
            FileEntry {
                id: 1,
                rel_path: "src/lib.rs".to_owned(),
                class: "rust".to_owned(),
                is_source_or_config: true,
                size_bytes: src.len() as u64,
                sha256: "0".repeat(64),
                content: src.to_owned(),
            },
        ];
        let cache: Arc<dyn std::any::Any + Send + Sync> = RustParseCache::build(&files);
        let ctx = ScanContext::new(files, true).with_shared_cache(cache);
        let _ = SorobanParseCheck.run(&ctx);
        let _ = MissingAuthCheck.run(&ctx);
        let _ = ReinitializableInitCheck.run(&ctx);
        let _ = MissingTtlExtensionCheck.run(&ctx);
    }
});
