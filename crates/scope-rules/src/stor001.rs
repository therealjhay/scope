//! `SCP-STOR-001`: Persistent or instance storage written but TTL never extended (PRD section 8.3).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use scope_core::check::{Check, CheckResult, FileEntry, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};

use crate::ecosystem::detect_ecosystem;
use crate::parse::{
    ParsedFile, RustParseCache, StorageTier, crate_root_for_file, is_test_file_path,
};

/// Rule identifier for missing TTL extension on persistent/instance storage writes.
pub const RULE_ID: &str = "SCP-STOR-001";

/// Heuristic check flagging Soroban contract crates that write to `persistent()` or `instance()`
/// storage without any `extend_ttl` call in non-test code.
#[derive(Debug, Default)]
pub struct MissingTtlExtensionCheck;

impl Check for MissingTtlExtensionCheck {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        "Persistent or instance storage written but TTL never extended"
    }

    fn method(&self) -> Method {
        Method::Heuristic
    }

    fn applies(&self, ctx: &ScanContext) -> bool {
        detect_ecosystem(&ctx.files).detected
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let Some(cache) = RustParseCache::from_context(ctx) else {
            return CheckResult::failed("shared Rust parse cache not initialized");
        };

        let mut examined = Vec::new();
        let mut skipped_tests = 0usize;
        let mut by_crate: BTreeMap<String, Vec<&FileEntry>> = BTreeMap::new();

        for file in &ctx.files {
            if file.class != "rust" {
                continue;
            }
            if is_test_file_path(&file.rel_path) {
                skipped_tests += 1;
                continue;
            }
            let crate_root = crate_root_for_file(&file.rel_path, &ctx.files);
            by_crate.entry(crate_root).or_default().push(file);
        }

        let mut findings = Vec::new();

        for (crate_root, crate_files) in by_crate {
            let mut has_extend_ttl = false;
            let mut first_write: Option<(&FileEntry, usize, usize, StorageTier)> = None;

            for &file in &crate_files {
                let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                    continue;
                };
                examined.push(file.id);
                has_extend_ttl |= parsed.has_extend_ttl;

                if first_write.is_none() {
                    for w in &parsed.all_state_writes {
                        if matches!(w.tier, StorageTier::Persistent | StorageTier::Instance) {
                            first_write = Some((file, w.line, w.col, w.tier));
                            break;
                        }
                    }
                }
            }

            if !has_extend_ttl && let Some((file, line, col, tier)) = first_write {
                let tier_name = match tier {
                    StorageTier::Persistent => "persistent",
                    StorageTier::Instance => "instance",
                    StorageTier::Temporary => "temporary",
                };
                let snippet = format!("{tier_name}() storage write without extend_ttl in crate");
                let id = Finding::compute_fingerprint(RULE_ID, &file.rel_path, &snippet, 0);

                findings.push(Finding {
                    id,
                    rule_id: RULE_ID.to_owned(),
                    title: "Persistent or instance storage written but TTL never extended".to_owned(),
                    description: format!(
                        "Crate '{crate_root}' writes to {tier_name} storage, but no `extend_ttl` call was found anywhere in non-test code; entries may expire and become archived."
                    ),
                    remediation: "Call `env.storage().persistent().extend_ttl(...)` or `env.storage().instance().extend_ttl(...)` on active state transitions so entries remain live.".to_owned(),
                    category: Category::Storage,
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    method: Method::Heuristic,
                    file: file.rel_path.clone(),
                    line_start: line,
                    col_start: col,
                    line_end: line,
                    evidence: Some(snippet),
                    references: vec![
                        "https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/state-archival".to_owned(),
                    ],
                    status: FindingStatus::Active,
                    suppression: None,
                });
            }
        }

        let mut res = CheckResult::completed(examined, findings);
        if skipped_tests > 0 {
            res.reason = Some(format!("skipped {skipped_tests} test file(s)"));
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn run_on_files(rs_files: &[(&str, &str)]) -> CheckResult {
        let mut files = vec![FileEntry {
            id: 0,
            rel_path: "Cargo.toml".to_owned(),
            class: "toml".to_owned(),
            is_source_or_config: true,
            size_bytes: 64,
            sha256: "0".repeat(64),
            content: "[package]\nname = \"v\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n"
                .to_owned(),
        }];
        for (idx, &(path, src)) in rs_files.iter().enumerate() {
            files.push(FileEntry {
                id: idx + 1,
                rel_path: path.to_owned(),
                class: "rust".to_owned(),
                is_source_or_config: true,
                size_bytes: src.len() as u64,
                sha256: "0".repeat(64),
                content: src.to_owned(),
            });
        }
        let cache = RustParseCache::build(&files);
        let shared: Arc<dyn std::any::Any + Send + Sync> = cache;
        let ctx = ScanContext::new(files, true).with_shared_cache(shared);
        MissingTtlExtensionCheck.run(&ctx)
    }

    #[test]
    fn flags_persistent_write_without_extend_ttl_and_allows_extend_or_temporary() {
        let no_ttl = "pub fn f(env: Env) { env.storage().persistent().set(&1, &2); }";
        assert_eq!(run_on_files(&[("src/lib.rs", no_ttl)]).findings.len(), 1);

        let with_ttl_other_file =
            "pub fn bump(env: Env) { env.storage().instance().extend_ttl(10, 100); }";
        assert_eq!(
            run_on_files(&[("src/lib.rs", no_ttl), ("src/ttl.rs", with_ttl_other_file)])
                .findings
                .len(),
            0
        );

        let temp_only = "pub fn f(env: Env) { env.storage().temporary().set(&1, &2); }";
        assert_eq!(run_on_files(&[("src/lib.rs", temp_only)]).findings.len(), 0);
    }
}
