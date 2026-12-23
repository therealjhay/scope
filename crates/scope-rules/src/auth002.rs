//! `SCP-AUTH-002`: Re-initializable initializer (PRD section 8.3).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use scope_core::check::{Check, CheckResult, FileEntry, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, sanitize_evidence};

use crate::ecosystem::detect_ecosystem;
use crate::parse::{ParsedFile, RustParseCache, crate_root_for_file, is_test_file_path};

/// Rule identifier for re-initializable contract initializers.
pub const RULE_ID: &str = "SCP-AUTH-002";

/// Returns `true` if `name` matches an initializer naming convention (PRD section 8.3).
#[must_use]
pub fn is_initializer_name(name: &str) -> bool {
    matches!(name, "initialize" | "init" | "setup") || name.starts_with("init_")
}

/// Heuristic check flagging `#[contractimpl]` initializer functions that write storage without
/// first checking storage existence via `has` or `get`.
#[derive(Debug, Default)]
pub struct ReinitializableInitCheck;

impl Check for ReinitializableInitCheck {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        "Re-initializable initializer"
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

        for crate_files in by_crate.values() {
            // helper_name -> (writes_state, reads_storage)
            let mut helper_map: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
            for &file in crate_files {
                if let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) {
                    for helper in &parsed.helpers {
                        let entry = helper_map
                            .entry(helper.name.as_str())
                            .or_insert((false, false));
                        entry.0 |= !helper.state_writes.is_empty();
                        entry.1 |= helper.has_storage_read;
                    }
                }
            }

            for &file in crate_files {
                let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                    continue;
                };
                examined.push(file.id);

                for cf in &parsed.contract_fns {
                    if cf.name == "__constructor" || !is_initializer_name(&cf.name) {
                        continue;
                    }

                    let helper_writes = cf
                        .called_fns
                        .iter()
                        .any(|callee| helper_map.get(callee.as_str()).is_some_and(|(w, _)| *w));
                    if cf.state_writes.is_empty() && !helper_writes {
                        continue;
                    }

                    let helper_reads = cf
                        .called_fns
                        .iter()
                        .any(|callee| helper_map.get(callee.as_str()).is_some_and(|(_, r)| *r));
                    if cf.has_storage_read || helper_reads {
                        continue;
                    }

                    let (line_start, col_start) = cf
                        .state_writes
                        .first()
                        .map_or((cf.sig_line, 1), |w| (w.line, w.col));
                    let evidence = sanitize_evidence(&cf.sig_text, MAX_EVIDENCE_CHARS);
                    let id = Finding::compute_fingerprint(RULE_ID, &file.rel_path, &evidence, 0);

                    findings.push(Finding {
                        id,
                        rule_id: RULE_ID.to_owned(),
                        title: "Re-initializable initializer".to_owned(),
                        description: format!(
                            "Initializer function `{}` writes contract state without checking existing storage via `has` or `get`, allowing repeated initialization.",
                            cf.name
                        ),
                        remediation: "Prefer Soroban's `__constructor` entrypoint, or guard initialization with `if env.storage().instance().has(&key) { panic!(...) }` before writing state.".to_owned(),
                        category: Category::Auth,
                        severity: Severity::High,
                        confidence: Confidence::Medium,
                        method: Method::Heuristic,
                        file: file.rel_path.clone(),
                        line_start,
                        col_start,
                        line_end: line_start,
                        evidence: Some(evidence),
                        references: vec![
                            "https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization".to_owned(),
                        ],
                        status: FindingStatus::Active,
                        suppression: None,
                    });
                }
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

    fn run_on_source(src: &str) -> CheckResult {
        let files = vec![
            FileEntry {
                id: 0,
                rel_path: "Cargo.toml".to_owned(),
                class: "toml".to_owned(),
                is_source_or_config: true,
                size_bytes: 64,
                sha256: "0".repeat(64),
                content: "[package]\nname = \"v\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n"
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
        let cache = RustParseCache::build(&files);
        let shared: Arc<dyn std::any::Any + Send + Sync> = cache;
        let ctx = ScanContext::new(files, true).with_shared_cache(shared);
        ReinitializableInitCheck.run(&ctx)
    }

    #[test]
    fn flags_unguarded_initialize_and_allows_checked_or_constructor_or_readonly() {
        let vuln = r"
            #[contractimpl]
            impl Vault {
                pub fn initialize(env: Env, admin: Address) {
                    env.storage().instance().set(&symbol_short!('a'), &admin);
                }
            }
        ";
        assert_eq!(run_on_source(vuln).findings.len(), 1);

        let safe = r"
            #[contractimpl]
            impl Vault {
                pub fn __constructor(env: Env, admin: Address) {
                    env.storage().instance().set(&symbol_short!('a'), &admin);
                }
                pub fn init(env: Env, admin: Address) {
                    if env.storage().instance().has(&symbol_short!('a')) {
                        return;
                    }
                    env.storage().instance().set(&symbol_short!('a'), &admin);
                }
                pub fn initialize_pool_metrics(env: Env) -> u32 {
                    env.storage().instance().get(&symbol_short!('m')).unwrap_or(0)
                }
            }
        ";
        assert_eq!(run_on_source(safe).findings.len(), 0);
    }
}
