//! Integration tests executing Phase 1 and Phase 2 rules against on-disk fixtures.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;

use scope_core::check::{Check, FileEntry, ScanContext};
use scope_ingest::{IngestOptions, ingest_directory};
use scope_rules::arith001::ReleaseOverflowChecksCheck;
use scope_rules::auth001::MissingAuthCheck;
use scope_rules::auth002::ReinitializableInitCheck;
use scope_rules::parse::RustParseCache;
use scope_rules::stor001::MissingTtlExtensionCheck;
use scope_rules::sup001::MissingCargoLockCheck;
use scope_rules::tx_rules::{MixedNetworkIndicatorsCheck, NonTlsEndpointCheck};
use scope_rules::v05_rules::{
    NarrowingCastCheck, UnauthenticatedUpgradeCheck, UnboundedStorageGrowthCheck,
    UnpinnedDependencyCheck, UntrustedCrossContractCallCheck,
};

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
    let files: Vec<FileEntry> = inv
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
    let cache: Arc<dyn std::any::Any + Send + Sync> = RustParseCache::build(&files);
    ScanContext::new(files, true).with_shared_cache(cache)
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

#[test]
fn scp_auth_001_fixtures() {
    for pos in [
        "fixtures/rules/SCP-AUTH-001/positive/set_without_auth",
        "fixtures/rules/SCP-AUTH-001/positive/helper_without_auth",
    ] {
        let ctx = fixture_ctx(pos);
        assert!(MissingAuthCheck.applies(&ctx));
        assert_eq!(MissingAuthCheck.run(&ctx).findings.len(), 1);
    }
    for neg in [
        "fixtures/rules/SCP-AUTH-001/negative/with_require_auth",
        "fixtures/rules/SCP-AUTH-001/negative/readonly_only",
    ] {
        let ctx = fixture_ctx(neg);
        assert_eq!(MissingAuthCheck.run(&ctx).findings.len(), 0);
    }
}

#[test]
fn scp_auth_002_fixtures() {
    for pos in [
        "fixtures/rules/SCP-AUTH-002/positive/unguarded_init",
        "fixtures/rules/SCP-AUTH-002/positive/unguarded_setup",
    ] {
        let ctx = fixture_ctx(pos);
        assert!(ReinitializableInitCheck.applies(&ctx));
        assert_eq!(ReinitializableInitCheck.run(&ctx).findings.len(), 1);
    }
    for neg in [
        "fixtures/rules/SCP-AUTH-002/negative/checked_init",
        "fixtures/rules/SCP-AUTH-002/negative/constructor",
    ] {
        let ctx = fixture_ctx(neg);
        assert_eq!(ReinitializableInitCheck.run(&ctx).findings.len(), 0);
    }
}

#[test]
fn scp_stor_001_fixtures() {
    for pos in [
        "fixtures/rules/SCP-STOR-001/positive/persistent_no_ttl",
        "fixtures/rules/SCP-STOR-001/positive/instance_no_ttl",
    ] {
        let ctx = fixture_ctx(pos);
        assert!(MissingTtlExtensionCheck.applies(&ctx));
        assert_eq!(MissingTtlExtensionCheck.run(&ctx).findings.len(), 1);
    }
    for neg in [
        "fixtures/rules/SCP-STOR-001/negative/with_extend_ttl",
        "fixtures/rules/SCP-STOR-001/negative/temporary_only",
    ] {
        let ctx = fixture_ctx(neg);
        assert_eq!(MissingTtlExtensionCheck.run(&ctx).findings.len(), 0);
    }
}

#[test]
fn scp_v05_rules_fixtures() {
    let pos_auth3 = fixture_ctx("fixtures/rules/SCP-AUTH-003/positive/unauthed_upgrade");
    assert_eq!(
        UnauthenticatedUpgradeCheck.run(&pos_auth3).findings.len(),
        1
    );
    let neg_auth3 = fixture_ctx("fixtures/rules/SCP-AUTH-003/negative/authed_upgrade");
    assert_eq!(
        UnauthenticatedUpgradeCheck.run(&neg_auth3).findings.len(),
        0
    );

    let pos_xcall = fixture_ctx("fixtures/rules/SCP-XCALL-001/positive/caller_target");
    assert_eq!(
        UntrustedCrossContractCallCheck
            .run(&pos_xcall)
            .findings
            .len(),
        1
    );
    let neg_xcall = fixture_ctx("fixtures/rules/SCP-XCALL-001/negative/checked_target");
    assert_eq!(
        UntrustedCrossContractCallCheck
            .run(&neg_xcall)
            .findings
            .len(),
        0
    );

    let pos_stor2 = fixture_ctx("fixtures/rules/SCP-STOR-002/positive/unbounded_vec");
    assert_eq!(
        UnboundedStorageGrowthCheck.run(&pos_stor2).findings.len(),
        1
    );
    let neg_stor2 = fixture_ctx("fixtures/rules/SCP-STOR-002/negative/bounded_vec");
    assert_eq!(
        UnboundedStorageGrowthCheck.run(&neg_stor2).findings.len(),
        0
    );

    let pos_sup2 = fixture_ctx("fixtures/rules/SCP-SUP-002/positive/wildcard_dep");
    assert_eq!(UnpinnedDependencyCheck.run(&pos_sup2).findings.len(), 1);
    let neg_sup2 = fixture_ctx("fixtures/rules/SCP-SUP-002/negative/pinned_dep");
    assert_eq!(UnpinnedDependencyCheck.run(&neg_sup2).findings.len(), 0);

    let pos_arith2 = fixture_ctx("fixtures/rules/SCP-ARITH-002/positive/i128_to_u32");
    assert_eq!(NarrowingCastCheck.run(&pos_arith2).findings.len(), 1);
    let neg_arith2 = fixture_ctx("fixtures/rules/SCP-ARITH-002/negative/u32_to_i128");
    assert_eq!(NarrowingCastCheck.run(&neg_arith2).findings.len(), 0);
}

#[test]
fn scp_tx_rules_fixtures() {
    let pos_tx1 = fixture_ctx("fixtures/rules/SCP-TX-001/positive/cleartext_horizon");
    assert_eq!(NonTlsEndpointCheck.run(&pos_tx1).findings.len(), 1);
    let neg_tx1 = fixture_ctx("fixtures/rules/SCP-TX-001/negative/tls_and_localhost");
    assert_eq!(NonTlsEndpointCheck.run(&neg_tx1).findings.len(), 0);

    let pos_tx2 = fixture_ctx("fixtures/rules/SCP-TX-002/positive/mixed_networks");
    assert_eq!(MixedNetworkIndicatorsCheck.run(&pos_tx2).findings.len(), 1);
    let neg_tx2 = fixture_ctx("fixtures/rules/SCP-TX-002/negative/testnet_only");
    assert_eq!(MixedNetworkIndicatorsCheck.run(&neg_tx2).findings.len(), 0);
}
