//! `SCP-AUTH-001`: State-changing contract function without `require_auth` (PRD section 8.3).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use scope_core::check::{Check, CheckResult, FileEntry, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, sanitize_evidence};

use crate::ecosystem::detect_ecosystem;
use crate::parse::{ParsedFile, RustParseCache, crate_root_for_file, is_test_file_path};

/// Rule identifier for missing authorization on state-changing contract functions.
pub const RULE_ID: &str = "SCP-AUTH-001";

/// Heuristic check flagging `#[contractimpl]` `pub fn`s that write storage without calling
/// `require_auth` or `require_auth_for_args` (directly or via a one-level same-crate helper).
#[derive(Debug, Default)]
pub struct MissingAuthCheck;

impl Check for MissingAuthCheck {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        "State-changing contract function without require_auth"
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
            // Build one-level same-crate helper summary: fn_name -> (writes_state, has_auth).
            let mut helper_map: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
            for &file in crate_files {
                if let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) {
                    for helper in &parsed.helpers {
                        let entry = helper_map
                            .entry(helper.name.as_str())
                            .or_insert((false, false));
                        entry.0 |= !helper.state_writes.is_empty();
                        entry.1 |= helper.has_auth;
                    }
                }
            }

            for &file in crate_files {
                let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                    continue;
                };
                examined.push(file.id);

                for cf in &parsed.contract_fns {
                    if cf.name == "__constructor" {
                        continue;
                    }

                    let helper_writes = cf
                        .called_fns
                        .iter()
                        .any(|callee| helper_map.get(callee.as_str()).is_some_and(|(w, _)| *w));
                    let writes_state = !cf.state_writes.is_empty() || helper_writes;
                    if !writes_state {
                        continue;
                    }

                    let helper_auth = cf
                        .called_fns
                        .iter()
                        .any(|callee| helper_map.get(callee.as_str()).is_some_and(|(_, a)| *a));
                    if cf.has_auth || helper_auth {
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
                        title: "State-changing contract function without require_auth".to_owned(),
                        description: format!(
                            "Contract function `{}` writes to Soroban storage without a detected `require_auth` or `require_auth_for_args` call.",
                            cf.name
                        ),
                        remediation: "Call `caller.require_auth()` or `caller.require_auth_for_args(...)` on the authorized Address before mutating contract state, or suppress with a documented rationale if intentionally permissionless.".to_owned(),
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

    fn run_on_source(rel_path: &str, src: &str) -> CheckResult {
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
                rel_path: rel_path.to_owned(),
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
        MissingAuthCheck.run(&ctx)
    }

    #[test]
    fn flags_unauthenticated_set_remove_and_helper_writes() {
        let src = r"
            #[contractimpl]
            impl Vault {
                pub fn withdraw(env: Env, to: Address, amt: i128) {
                    env.storage().persistent().set(&to, &amt);
                }
                pub fn clear(env: Env, key: Symbol) {
                    env.storage().instance().remove(&key);
                }
                pub fn via_helper(env: Env, to: Address) {
                    write_balance(&env, &to);
                }
            }
            fn write_balance(env: &Env, to: &Address) {
                env.storage().persistent().set(to, &0i128);
            }
        ";
        let res = run_on_source("src/lib.rs", src);
        assert_eq!(res.findings.len(), 3);
        assert_eq!(res.findings[0].severity, Severity::High);
        assert_eq!(res.findings[0].method, Method::Heuristic);
    }

    #[test]
    fn allows_require_auth_args_helper_auth_readonly_and_tests() {
        let src = r"
            #[contractimpl]
            impl Vault {
                pub fn withdraw(env: Env, to: Address, amt: i128) {
                    to.require_auth();
                    env.storage().persistent().set(&to, &amt);
                }
                pub fn swap(env: Env, a: Address, amt: i128) {
                    a.require_auth_for_args((amt,).into_val(&env));
                    env.storage().persistent().set(&a, &amt);
                }
                pub fn via_authed_helper(env: Env, admin: Address) {
                    check_admin(&admin);
                    env.storage().instance().set(&symbol_short!('a'), &admin);
                }
                pub fn balance(env: Env, user: Address) -> i128 {
                    env.storage().persistent().get(&user).unwrap_or(0)
                }
            }
            fn check_admin(admin: &Address) {
                admin.require_auth();
            }
            #[cfg(test)]
            mod tests {
                #[contractimpl]
                impl TestOnly {
                    pub fn unauthed(env: Env) {
                        env.storage().instance().set(&1u32, &2u32);
                    }
                }
            }
        ";
        let res = run_on_source("src/lib.rs", src);
        assert_eq!(res.findings.len(), 0);

        let test_file_res = run_on_source(
            "src/test.rs",
            "#[contractimpl]\nimpl T { pub fn f(env: Env) { env.storage().instance().set(&1, &2); } }",
        );
        assert_eq!(test_file_res.findings.len(), 0);
        assert_eq!(
            test_file_res.reason.as_deref(),
            Some("skipped 1 test file(s)")
        );
    }
}
