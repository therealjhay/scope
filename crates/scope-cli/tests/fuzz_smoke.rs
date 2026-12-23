//! Panic-free property-based fuzz-smoke tests over all 4 untrusted parser surfaces (P3-01):
//! StrKey/redaction, TOML policy/baseline, ZIP ingestion, and Soroban AST rules.

#![forbid(unsafe_code)]

use std::fs;
use std::sync::Arc;

use proptest::prelude::*;
use scope_core::baseline::BaselineFile;
use scope_core::check::{Check, FileEntry, ScanContext};
use scope_core::policy::Policy;
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, redact_secrets, sanitize_evidence, sanitize_path};
use scope_core::strkey::is_valid_secret_seed;
use scope_ingest::{IngestOptions, ingest_zip};
use scope_rules::auth001::MissingAuthCheck;
use scope_rules::auth002::ReinitializableInitCheck;
use scope_rules::parse::{RustParseCache, SorobanParseCheck};
use scope_rules::stor001::MissingTtlExtensionCheck;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn fuzz_smoke_strkey_and_policy_never_panic(raw in ".*") {
        let _ = is_valid_secret_seed(&raw);
        let _ = redact_secrets(&raw);
        let _ = sanitize_path(&raw);
        let _ = sanitize_evidence(&raw, MAX_EVIDENCE_CHARS);
        let _ = Policy::from_toml_str(&raw);
        let _ = BaselineFile::from_toml_str(&raw);
    }

    #[test]
    fn fuzz_smoke_zip_ingestion_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..1024)) {
        if let Ok(tmp) = tempfile::NamedTempFile::new()
            && fs::write(tmp.path(), &bytes).is_ok()
        {
            let _ = ingest_zip(tmp.path(), &IngestOptions::default());
        }
    }

    #[test]
    fn fuzz_smoke_soroban_rules_never_panic_on_arbitrary_rust(src in ".*") {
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
                content: src,
            },
        ];
        let cache: Arc<dyn std::any::Any + Send + Sync> = RustParseCache::build(&files);
        let ctx = ScanContext::new(files, true).with_shared_cache(cache);
        let _ = SorobanParseCheck.run(&ctx);
        let _ = MissingAuthCheck.run(&ctx);
        let _ = ReinitializableInitCheck.run(&ctx);
        let _ = MissingTtlExtensionCheck.run(&ctx);
    }
}
