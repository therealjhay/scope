//! Integration tests executing Phase 1 rules against on-disk fixtures.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use scope_core::check::{Check, FileEntry, ScanContext};
use scope_ingest::{IngestOptions, ingest_directory};
use scope_rules::arith001::ReleaseOverflowChecksCheck;
use scope_rules::sup001::MissingCargoLockCheck;

fn fixture_ctx(rel: &str) -> ScanContext {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    let inv = match ingest_directory(&root, &IngestOptions::default()) {
        Ok(i) => i,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            return ScanContext::new(vec![], true);
        }
    };
    let files = inv
        .files
        .into_iter()
        .map(|f| FileEntry {
            id: f.id.0,
            rel_path: f.rel_path,
            class: f.class.as_str().to_owned(),
            is_source_or_config: f.class.is_source_or_config(),
            size_bytes: f.size_bytes,
            sha256: f.sha256,
            content: f.content,
        })
        .collect();
    ScanContext::new(files, true)
}

#[test]
fn scp_sup_001_fixtures() {
    for pos in [
        "fixtures/rules/SCP-SUP-001/positive/standalone_no_lock",
        "fixtures/rules/SCP-SUP-001/positive/workspace_no_lock",
    ] {
        let ctx = fixture_ctx(pos);
        assert!(MissingCargoLockCheck.applies(&ctx));
        assert_eq!(MissingCargoLockCheck.run(&ctx).findings.len(), 1);
    }

    let neg_with_lock = fixture_ctx("fixtures/rules/SCP-SUP-001/negative/standalone_with_lock");
    assert!(MissingCargoLockCheck.applies(&neg_with_lock));
    assert_eq!(MissingCargoLockCheck.run(&neg_with_lock).findings.len(), 0);

    let neg_non_soroban = fixture_ctx("fixtures/rules/SCP-SUP-001/negative/non_soroban_no_lock");
    assert!(!MissingCargoLockCheck.applies(&neg_non_soroban));
}

#[test]
fn scp_arith_001_fixtures() {
    for pos in [
        "fixtures/rules/SCP-ARITH-001/positive/overflow_false",
        "fixtures/rules/SCP-ARITH-001/positive/overflow_missing",
    ] {
        let ctx = fixture_ctx(pos);
        assert!(ReleaseOverflowChecksCheck.applies(&ctx));
        assert_eq!(ReleaseOverflowChecksCheck.run(&ctx).findings.len(), 1);
    }

    let neg_true = fixture_ctx("fixtures/rules/SCP-ARITH-001/negative/overflow_true");
    assert!(ReleaseOverflowChecksCheck.applies(&neg_true));
    assert_eq!(ReleaseOverflowChecksCheck.run(&neg_true).findings.len(), 0);

    let neg_non_soroban = fixture_ctx("fixtures/rules/SCP-ARITH-001/negative/non_soroban");
    assert!(!ReleaseOverflowChecksCheck.applies(&neg_non_soroban));
}
