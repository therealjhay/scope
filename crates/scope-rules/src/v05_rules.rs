//! Phase 4 (`v0.5`) security rules (PRD section 8.4 & P4-03):
//! - `SCP-AUTH-003`: Contract upgrade call without `require_auth`
//! - `SCP-XCALL-001`: Cross-contract call to a caller-supplied address
//! - `SCP-STOR-002`: Unbounded growth of a stored collection
//! - `SCP-SUP-002`: Wildcard version or unpinned git dependency
//! - `SCP-ARITH-002`: Narrowing integer cast

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use scope_core::check::{Check, CheckResult, FileEntry, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, sanitize_evidence};

use crate::ecosystem::detect_ecosystem;
use crate::manifest::is_cargo_toml;
use crate::parse::{ParsedFile, RustParseCache, crate_root_for_file, is_test_file_path};

/// `SCP-AUTH-003`: Contract upgrade call without `require_auth`.
#[derive(Debug, Default)]
pub struct UnauthenticatedUpgradeCheck;

impl Check for UnauthenticatedUpgradeCheck {
    fn id(&self) -> &'static str {
        "SCP-AUTH-003"
    }
    fn name(&self) -> &'static str {
        "Contract upgrade call without require_auth"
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
        let mut findings = Vec::new();
        let mut by_crate: BTreeMap<String, Vec<&FileEntry>> = BTreeMap::new();

        for file in &ctx.files {
            if file.class == "rust" && !is_test_file_path(&file.rel_path) {
                by_crate
                    .entry(crate_root_for_file(&file.rel_path, &ctx.files))
                    .or_default()
                    .push(file);
            }
        }

        for crate_files in by_crate.values() {
            let mut helper_auth: BTreeMap<&str, bool> = BTreeMap::new();
            for &file in crate_files {
                if let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) {
                    for h in &parsed.helpers {
                        *helper_auth.entry(h.name.as_str()).or_insert(false) |= h.has_auth;
                    }
                }
            }

            for &file in crate_files {
                let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                    continue;
                };
                examined.push(file.id);
                for cf in &parsed.contract_fns {
                    if cf.upgrade_calls.is_empty() {
                        continue;
                    }
                    let authed = cf.has_auth
                        || cf
                            .called_fns
                            .iter()
                            .any(|c| helper_auth.get(c.as_str()).copied().unwrap_or(false));
                    if authed {
                        continue;
                    }
                    let (line, col) = cf.upgrade_calls[0];
                    let ev = sanitize_evidence(&cf.sig_text, MAX_EVIDENCE_CHARS);
                    findings.push(Finding {
                        id: Finding::compute_fingerprint("SCP-AUTH-003", &file.rel_path, &ev, 0),
                        rule_id: "SCP-AUTH-003".to_owned(),
                        title: "Contract upgrade call without require_auth".to_owned(),
                        description: format!(
                            "Contract function `{}` invokes contract Wasm upgrade without a detected `require_auth` check.",
                            cf.name
                        ),
                        remediation: "Load the stored admin address and call `admin.require_auth()` before upgrading contract Wasm.".to_owned(),
                        category: Category::Auth,
                        severity: Severity::High,
                        confidence: Confidence::Medium,
                        method: Method::Heuristic,
                        file: file.rel_path.clone(),
                        line_start: line,
                        col_start: col,
                        line_end: line,
                        evidence: Some(ev),
                        references: vec![
                            "https://developers.stellar.org/docs/build/guides/conventions/upgrading-contracts".to_owned(),
                        ],
                        status: FindingStatus::Active,
                        suppression: None,
                    });
                }
            }
        }

        CheckResult::completed(examined, findings)
    }
}

/// `SCP-XCALL-001`: Cross-contract call to a caller-supplied address.
#[derive(Debug, Default)]
pub struct UntrustedCrossContractCallCheck;

impl Check for UntrustedCrossContractCallCheck {
    fn id(&self) -> &'static str {
        "SCP-XCALL-001"
    }
    fn name(&self) -> &'static str {
        "Cross-contract call to a caller-supplied address"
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
        let mut findings = Vec::new();

        for file in &ctx.files {
            if file.class != "rust" || is_test_file_path(&file.rel_path) {
                continue;
            }
            let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                continue;
            };
            examined.push(file.id);

            for cf in &parsed.contract_fns {
                if cf.name == "__constructor" || cf.has_comparison || cf.has_storage_read {
                    continue;
                }
                for (arg_ident, line, col) in &cf.client_ctor_args {
                    if cf.address_params.contains(arg_ident) {
                        let ev = sanitize_evidence(&cf.sig_text, MAX_EVIDENCE_CHARS);
                        findings.push(Finding {
                            id: Finding::compute_fingerprint(
                                "SCP-XCALL-001",
                                &file.rel_path,
                                &format!("{}:{arg_ident}", cf.name),
                                0,
                            ),
                            rule_id: "SCP-XCALL-001".to_owned(),
                            title: "Cross-contract call to a caller-supplied address".to_owned(),
                            description: format!(
                                "Contract function `{}` passes caller-supplied Address `{arg_ident}` into a generated contract client without a storage check or comparison.",
                                cf.name
                            ),
                            remediation: "Validate target contract addresses against an allowlist or stored trusted address before invoking external contracts.".to_owned(),
                            category: Category::Auth,
                            severity: Severity::Medium,
                            confidence: Confidence::Medium,
                            method: Method::Heuristic,
                            file: file.rel_path.clone(),
                            line_start: *line,
                            col_start: *col,
                            line_end: *line,
                            evidence: Some(ev),
                            references: vec![
                                "https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization".to_owned(),
                            ],
                            status: FindingStatus::Active,
                            suppression: None,
                        });
                    }
                }
            }
        }

        CheckResult::completed(examined, findings)
    }
}

/// `SCP-STOR-002`: Unbounded growth of a stored collection.
#[derive(Debug, Default)]
pub struct UnboundedStorageGrowthCheck;

impl Check for UnboundedStorageGrowthCheck {
    fn id(&self) -> &'static str {
        "SCP-STOR-002"
    }
    fn name(&self) -> &'static str {
        "Unbounded growth of a stored collection"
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
        let mut findings = Vec::new();

        for file in &ctx.files {
            if file.class != "rust" || is_test_file_path(&file.rel_path) {
                continue;
            }
            let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                continue;
            };
            examined.push(file.id);

            for cf in &parsed.contract_fns {
                if cf.has_storage_read
                    && cf.has_collection_growth
                    && !cf.state_writes.is_empty()
                    && !cf.has_len_check
                {
                    let w = &cf.state_writes[0];
                    let ev = sanitize_evidence(&cf.sig_text, MAX_EVIDENCE_CHARS);
                    findings.push(Finding {
                        id: Finding::compute_fingerprint("SCP-STOR-002", &file.rel_path, &ev, 0),
                        rule_id: "SCP-STOR-002".to_owned(),
                        title: "Unbounded growth of a stored collection".to_owned(),
                        description: format!(
                            "Contract function `{}` reads storage, grows a collection, and writes it back without checking `.len()`, risking ledger entry size exhaustion.",
                            cf.name
                        ),
                        remediation: "Enforce an explicit maximum length check (`.len()`) or store per-key entries instead of an unbounded collection.".to_owned(),
                        category: Category::Storage,
                        severity: Severity::Medium,
                        confidence: Confidence::Medium,
                        method: Method::Heuristic,
                        file: file.rel_path.clone(),
                        line_start: w.line,
                        col_start: w.col,
                        line_end: w.line,
                        evidence: Some(ev),
                        references: vec![
                            "https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering".to_owned(),
                        ],
                        status: FindingStatus::Active,
                        suppression: None,
                    });
                }
            }
        }

        CheckResult::completed(examined, findings)
    }
}

/// `SCP-SUP-002`: Wildcard version or unpinned git dependency in `Cargo.toml`.
#[derive(Debug, Default)]
pub struct UnpinnedDependencyCheck;

impl Check for UnpinnedDependencyCheck {
    fn id(&self) -> &'static str {
        "SCP-SUP-002"
    }
    fn name(&self) -> &'static str {
        "Wildcard version or unpinned git dependency"
    }
    fn method(&self) -> Method {
        Method::Deterministic
    }
    fn applies(&self, ctx: &ScanContext) -> bool {
        ctx.files.iter().any(is_cargo_toml)
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let mut examined = Vec::new();
        let mut findings = Vec::new();

        for file in &ctx.files {
            if !is_cargo_toml(file) {
                continue;
            }
            examined.push(file.id);
            let Ok(parsed) = toml::from_str::<toml::Value>(&file.content) else {
                continue;
            };

            let mut tables: Vec<&toml::map::Map<String, toml::Value>> = Vec::new();
            for sec in ["dependencies", "dev-dependencies", "build-dependencies"] {
                if let Some(t) = parsed.get(sec).and_then(toml::Value::as_table) {
                    tables.push(t);
                }
            }
            if let Some(t) = parsed
                .get("workspace")
                .and_then(|w| w.get("dependencies"))
                .and_then(toml::Value::as_table)
            {
                tables.push(t);
            }

            for table in tables {
                for (dep_name, spec) in table {
                    let is_wildcard = spec.as_str() == Some("*")
                        || spec.get("version").and_then(toml::Value::as_str) == Some("*");
                    let is_unpinned_git = spec.get("git").is_some()
                        && spec.get("rev").is_none()
                        && spec.get("tag").is_none();

                    if is_wildcard || is_unpinned_git {
                        let detail = if is_wildcard {
                            format!("dependency `{dep_name}` uses wildcard version `*`")
                        } else {
                            format!("git dependency `{dep_name}` has neither `rev` nor `tag`")
                        };
                        let line = find_dep_line(&file.content, dep_name);
                        findings.push(Finding {
                            id: Finding::compute_fingerprint(
                                "SCP-SUP-002",
                                &file.rel_path,
                                dep_name,
                                0,
                            ),
                            rule_id: "SCP-SUP-002".to_owned(),
                            title: "Wildcard version or unpinned git dependency".to_owned(),
                            description: detail.clone(),
                            remediation: "Pin a specific semantic version or an immutable git commit `rev` / `tag`.".to_owned(),
                            category: Category::SupplyChain,
                            severity: Severity::Low,
                            confidence: Confidence::High,
                            method: Method::Deterministic,
                            file: file.rel_path.clone(),
                            line_start: line,
                            col_start: 1,
                            line_end: line,
                            evidence: Some(sanitize_evidence(&detail, MAX_EVIDENCE_CHARS)),
                            references: vec![
                                "https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html".to_owned(),
                            ],
                            status: FindingStatus::Active,
                            suppression: None,
                        });
                    }
                }
            }
        }

        CheckResult::completed(examined, findings)
    }
}

fn find_dep_line(content: &str, dep_name: &str) -> usize {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with(dep_name) && trimmed.contains('=') {
            return idx + 1;
        }
    }
    1
}

/// `SCP-ARITH-002`: Narrowing integer `as` cast from a wider function parameter.
#[derive(Debug, Default)]
pub struct NarrowingCastCheck;

impl Check for NarrowingCastCheck {
    fn id(&self) -> &'static str {
        "SCP-ARITH-002"
    }
    fn name(&self) -> &'static str {
        "Narrowing integer cast"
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
        let mut findings = Vec::new();

        for file in &ctx.files {
            if file.class != "rust" || is_test_file_path(&file.rel_path) {
                continue;
            }
            let Some(ParsedFile::Ok(parsed)) = cache.get(file.id) else {
                continue;
            };
            examined.push(file.id);

            for cf in &parsed.contract_fns {
                for (occ, (ident, from_ty, to_ty, line, col)) in
                    cf.narrowing_casts.iter().enumerate()
                {
                    let snippet = format!("{ident} ({from_ty}) as {to_ty}");
                    findings.push(Finding {
                        id: Finding::compute_fingerprint(
                            "SCP-ARITH-002",
                            &file.rel_path,
                            &snippet,
                            occ,
                        ),
                        rule_id: "SCP-ARITH-002".to_owned(),
                        title: "Narrowing integer cast".to_owned(),
                        description: format!(
                            "Contract function `{}` narrows `{ident}` from `{from_ty}` to `{to_ty}` via `as`, which silently truncates out-of-range values.",
                            cf.name
                        ),
                        remediation: "Use `TryFrom` / `try_into()` and return a typed contract error on overflow.".to_owned(),
                        category: Category::Arithmetic,
                        severity: Severity::Low,
                        confidence: Confidence::Medium,
                        method: Method::Heuristic,
                        file: file.rel_path.clone(),
                        line_start: *line,
                        col_start: *col,
                        line_end: *line,
                        evidence: Some(snippet),
                        references: vec![
                            "https://doc.rust-lang.org/reference/expressions/operator-expr.html#numeric-cast".to_owned(),
                        ],
                        status: FindingStatus::Active,
                        suppression: None,
                    });
                }
            }
        }

        CheckResult::completed(examined, findings)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn ctx_for(cargo: &str, rs: &str) -> ScanContext {
        let files = vec![
            FileEntry {
                id: 0,
                rel_path: "Cargo.toml".to_owned(),
                class: "toml".to_owned(),
                is_source_or_config: true,
                size_bytes: cargo.len() as u64,
                sha256: "0".repeat(64),
                content: cargo.to_owned(),
            },
            FileEntry {
                id: 1,
                rel_path: "src/lib.rs".to_owned(),
                class: "rust".to_owned(),
                is_source_or_config: true,
                size_bytes: rs.len() as u64,
                sha256: "0".repeat(64),
                content: rs.to_owned(),
            },
        ];
        let cache: Arc<dyn std::any::Any + Send + Sync> = RustParseCache::build(&files);
        ScanContext::new(files, true).with_shared_cache(cache)
    }

    const SOROBAN_TOML: &str =
        "[package]\nname = \"c\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n";

    #[test]
    fn scp_auth_003_flags_unauthed_upgrade_and_allows_authed() {
        let vuln = "#[contractimpl]\nimpl C { pub fn upgrade(env: Env, h: BytesN<32>) { env.deployer().update_current_contract_wasm(h); } }";
        assert_eq!(
            UnauthenticatedUpgradeCheck
                .run(&ctx_for(SOROBAN_TOML, vuln))
                .findings
                .len(),
            1
        );

        let safe = "#[contractimpl]\nimpl C { pub fn upgrade(env: Env, admin: Address, h: BytesN<32>) { admin.require_auth(); env.deployer().update_current_contract_wasm(h); } }";
        assert_eq!(
            UnauthenticatedUpgradeCheck
                .run(&ctx_for(SOROBAN_TOML, safe))
                .findings
                .len(),
            0
        );
    }

    #[test]
    fn scp_xcall_001_flags_unvalidated_client_call_and_allows_checked() {
        let vuln = "#[contractimpl]\nimpl C { pub fn call_ext(env: Env, target: Address) { let c = TokenClient::new(&env, &target); c.ping(); } }";
        assert_eq!(
            UntrustedCrossContractCallCheck
                .run(&ctx_for(SOROBAN_TOML, vuln))
                .findings
                .len(),
            1
        );

        let safe = "#[contractimpl]\nimpl C { pub fn call_ext(env: Env, target: Address) { let allowed: Address = env.storage().instance().get(&1).unwrap(); if target == allowed { let c = TokenClient::new(&env, &target); c.ping(); } } }";
        assert_eq!(
            UntrustedCrossContractCallCheck
                .run(&ctx_for(SOROBAN_TOML, safe))
                .findings
                .len(),
            0
        );

        let ctor = "#[contractimpl]\nimpl C { pub fn __constructor(env: Env, token: Address) { let c = TokenClient::new(&env, &token); c.ping(); } }";
        assert_eq!(
            UntrustedCrossContractCallCheck
                .run(&ctx_for(SOROBAN_TOML, ctor))
                .findings
                .len(),
            0
        );
    }

    #[test]
    fn scp_stor_002_flags_unbounded_push_and_allows_len_checked() {
        let vuln = "#[contractimpl]\nimpl C { pub fn add(env: Env, x: u32) { let mut v: Vec<u32> = env.storage().persistent().get(&1).unwrap(); v.push_back(x); env.storage().persistent().set(&1, &v); } }";
        assert_eq!(
            UnboundedStorageGrowthCheck
                .run(&ctx_for(SOROBAN_TOML, vuln))
                .findings
                .len(),
            1
        );

        let safe = "#[contractimpl]\nimpl C { pub fn add(env: Env, x: u32) { let mut v: Vec<u32> = env.storage().persistent().get(&1).unwrap(); if v.len() < 100 { v.push_back(x); env.storage().persistent().set(&1, &v); } } }";
        assert_eq!(
            UnboundedStorageGrowthCheck
                .run(&ctx_for(SOROBAN_TOML, safe))
                .findings
                .len(),
            0
        );
    }

    #[test]
    fn scp_sup_002_flags_wildcard_and_unpinned_git() {
        let bad = "[package]\nname = \"c\"\n[dependencies]\na = \"*\"\nb = { git = \"https://example.com/b.git\" }\nc = { git = \"https://example.com/c.git\", rev = \"abc123\" }\n";
        assert_eq!(
            UnpinnedDependencyCheck
                .run(&ctx_for(bad, ""))
                .findings
                .len(),
            2
        );
    }

    #[test]
    fn scp_arith_002_flags_narrowing_cast_and_allows_widening() {
        let vuln =
            "#[contractimpl]\nimpl C { pub fn f(env: Env, amount: u128) -> u32 { amount as u32 } }";
        assert_eq!(
            NarrowingCastCheck
                .run(&ctx_for(SOROBAN_TOML, vuln))
                .findings
                .len(),
            1
        );

        let safe =
            "#[contractimpl]\nimpl C { pub fn f(env: Env, small: u32) -> u128 { small as u128 } }";
        assert_eq!(
            NarrowingCastCheck
                .run(&ctx_for(SOROBAN_TOML, safe))
                .findings
                .len(),
            0
        );
    }
}
