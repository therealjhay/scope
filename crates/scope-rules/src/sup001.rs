//! `SCP-SUP-001`: Soroban contract workspace without `Cargo.lock` (PRD section 8.3).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use scope_core::check::{Check, CheckResult, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};

use crate::manifest::{join_rel, parent_dir, soroban_workspace_roots};

/// Rule identifier for missing `Cargo.lock` in a Soroban workspace.
pub const RULE_ID: &str = "SCP-SUP-001";

/// Checks that every Soroban contract workspace root contains a committed `Cargo.lock`.
#[derive(Debug, Default)]
pub struct MissingCargoLockCheck;

impl Check for MissingCargoLockCheck {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        "Soroban contract workspace without Cargo.lock"
    }

    fn method(&self) -> Method {
        Method::Deterministic
    }

    fn applies(&self, ctx: &ScanContext) -> bool {
        !soroban_workspace_roots(ctx).is_empty()
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let roots = soroban_workspace_roots(ctx);
        let all_paths: BTreeSet<&str> = ctx.files.iter().map(|f| f.rel_path.as_str()).collect();

        let mut files_examined = Vec::with_capacity(roots.len());
        let mut findings = Vec::new();

        for root_manifest in roots {
            files_examined.push(root_manifest.id);
            let root_dir = parent_dir(&root_manifest.rel_path);
            let expected_lock = join_rel(root_dir, "Cargo.lock");

            if !all_paths.contains(expected_lock.as_str()) {
                let id = Finding::compute_fingerprint(
                    RULE_ID,
                    &root_manifest.rel_path,
                    "missing Cargo.lock",
                    0,
                );
                findings.push(Finding {
                    id,
                    rule_id: RULE_ID.to_owned(),
                    title: "Soroban contract workspace without Cargo.lock".to_owned(),
                    description: format!(
                        "No '{expected_lock}' was found alongside this Soroban workspace manifest, leaving dependency resolution unpinned."
                    ),
                    remediation: "Generate and commit Cargo.lock (for example with `cargo generate-lockfile`) so builds and audits use pinned dependency versions.".to_owned(),
                    category: Category::SupplyChain,
                    severity: Severity::Low,
                    confidence: Confidence::High,
                    method: Method::Deterministic,
                    file: root_manifest.rel_path.clone(),
                    line_start: 1,
                    col_start: 1,
                    line_end: 1,
                    evidence: Some(format!("missing {expected_lock}")),
                    references: vec![
                        "https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html".to_owned(),
                    ],
                    status: FindingStatus::Active,
                    suppression: None,
                });
            }
        }

        CheckResult::completed(files_examined, findings)
    }
}

#[cfg(test)]
mod tests {
    use scope_core::check::FileEntry;

    use super::*;

    fn entry(id: usize, rel_path: &str, content: &str) -> FileEntry {
        FileEntry {
            id,
            rel_path: rel_path.to_owned(),
            class: "toml".to_owned(),
            is_source_or_config: true,
            size_bytes: content.len() as u64,
            sha256: "0".repeat(64),
            content: content.to_owned(),
        }
    }

    #[test]
    fn flags_soroban_crate_without_lockfile_and_passes_with_lockfile() {
        let manifest = "[package]\nname = \"v\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n";

        let ctx_missing = ScanContext::new(vec![entry(0, "Cargo.toml", manifest)], true);
        assert!(MissingCargoLockCheck.applies(&ctx_missing));
        let res = MissingCargoLockCheck.run(&ctx_missing);
        assert_eq!(res.findings.len(), 1);
        assert_eq!(res.findings[0].severity, Severity::Low);

        let ctx_ok = ScanContext::new(
            vec![
                entry(0, "Cargo.toml", manifest),
                entry(1, "Cargo.lock", "version = 4\n"),
            ],
            true,
        );
        assert_eq!(MissingCargoLockCheck.run(&ctx_ok).findings.len(), 0);
    }

    #[test]
    fn resolves_workspace_root_lockfile_for_member_crate() {
        let ws = "[workspace]\nmembers = [\"contracts/vault\"]\n";
        let member = "[package]\nname = \"vault\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n";

        let ctx = ScanContext::new(
            vec![
                entry(0, "Cargo.toml", ws),
                entry(1, "Cargo.lock", "version = 4\n"),
                entry(2, "contracts/vault/Cargo.toml", member),
            ],
            true,
        );
        assert!(MissingCargoLockCheck.applies(&ctx));
        assert_eq!(MissingCargoLockCheck.run(&ctx).findings.len(), 0);
    }
}
