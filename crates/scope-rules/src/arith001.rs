//! `SCP-ARITH-001`: Release profile without `overflow-checks = true` (PRD section 8.3).

#![forbid(unsafe_code)]

use scope_core::check::{Check, CheckResult, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};
use scope_core::sanitize::sanitize_evidence;

use crate::manifest::soroban_workspace_roots;

/// Rule identifier for missing release `overflow-checks`.
pub const RULE_ID: &str = "SCP-ARITH-001";

/// Checks `profile.release.overflow-checks` in Soroban workspace root manifests.
#[derive(Debug, Default)]
pub struct ReleaseOverflowChecksCheck;

impl Check for ReleaseOverflowChecksCheck {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        "Release profile without overflow-checks"
    }

    fn method(&self) -> Method {
        Method::Deterministic
    }

    fn applies(&self, ctx: &ScanContext) -> bool {
        !soroban_workspace_roots(ctx).is_empty()
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let roots = soroban_workspace_roots(ctx);
        let mut files_examined = Vec::with_capacity(roots.len());
        let mut findings = Vec::new();
        let mut needs_human = false;

        for root in roots {
            files_examined.push(root.id);
            let Ok(parsed) = toml::from_str::<toml::Value>(&root.content) else {
                continue;
            };

            let release_table = parsed
                .get("profile")
                .and_then(|p| p.get("release"))
                .and_then(toml::Value::as_table);

            let (line_no, snippet) = find_release_profile_line(&root.content);

            match release_table {
                Some(table) => match table.get("overflow-checks").and_then(toml::Value::as_bool) {
                    Some(true) => {}
                    Some(false) => {
                        findings.push(build_missing_finding(
                            &root.rel_path,
                            line_no,
                            &snippet,
                            "profile.release.overflow-checks is explicitly set to false.",
                        ));
                    }
                    None if table.get("inherits").is_some() => {
                        needs_human = true;
                        let id = Finding::compute_fingerprint(
                            RULE_ID,
                            &root.rel_path,
                            "profile.release.inherits",
                            0,
                        );
                        findings.push(Finding {
                            id,
                            rule_id: RULE_ID.to_owned(),
                            title: "Release profile inherits overflow-checks from another profile".to_owned(),
                            description: "profile.release uses `inherits` without setting `overflow-checks` explicitly; inherited value was not resolved.".to_owned(),
                            remediation: "Set `overflow-checks = true` explicitly under `[profile.release]`.".to_owned(),
                            category: Category::Arithmetic,
                            severity: Severity::Info,
                            confidence: Confidence::High,
                            method: Method::Deterministic,
                            file: root.rel_path.clone(),
                            line_start: line_no,
                            col_start: 1,
                            line_end: line_no,
                            evidence: Some(sanitize_evidence(&snippet, 200)),
                            references: vec![
                                "https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks".to_owned(),
                            ],
                            status: FindingStatus::Active,
                            suppression: None,
                        });
                    }
                    None => {
                        findings.push(build_missing_finding(
                            &root.rel_path,
                            line_no,
                            &snippet,
                            "profile.release does not set `overflow-checks = true`.",
                        ));
                    }
                },
                None => {
                    findings.push(build_missing_finding(
                        &root.rel_path,
                        1,
                        "[profile.release] table absent",
                        "No [profile.release] table with `overflow-checks = true` was found in the workspace root manifest.",
                    ));
                }
            }
        }

        let mut res = CheckResult::completed(files_examined, findings);
        res.needs_human = needs_human;
        res
    }
}

fn build_missing_finding(
    rel_path: &str,
    line_no: usize,
    snippet: &str,
    description: &str,
) -> Finding {
    let id = Finding::compute_fingerprint(RULE_ID, rel_path, "missing overflow-checks", 0);
    Finding {
        id,
        rule_id: RULE_ID.to_owned(),
        title: "Release profile without overflow-checks".to_owned(),
        description: description.to_owned(),
        remediation: "Add `[profile.release]` with `overflow-checks = true` in the workspace root Cargo.toml.".to_owned(),
        category: Category::Arithmetic,
        severity: Severity::Medium,
        confidence: Confidence::High,
        method: Method::Deterministic,
        file: rel_path.to_owned(),
        line_start: line_no,
        col_start: 1,
        line_end: line_no,
        evidence: Some(sanitize_evidence(snippet, 200)),
        references: vec![
            "https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks".to_owned(),
        ],
        status: FindingStatus::Active,
        suppression: None,
    }
}

fn find_release_profile_line(content: &str) -> (usize, String) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == "[profile.release]" || trimmed.starts_with("overflow-checks") {
            return (idx + 1, trimmed.to_owned());
        }
    }
    (1, "[profile.release]".to_owned())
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
    fn handles_true_false_missing_and_inherits_cases() {
        let base = "[package]\nname = \"c\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n";

        // true -> clean
        let ok = format!("{base}\n[profile.release]\noverflow-checks = true\n");
        let res_ok = ReleaseOverflowChecksCheck
            .run(&ScanContext::new(vec![entry(0, "Cargo.toml", &ok)], true));
        assert_eq!(res_ok.findings.len(), 0);
        assert!(!res_ok.needs_human);

        // false -> medium
        let bad_false = format!("{base}\n[profile.release]\noverflow-checks = false\n");
        let res_false = ReleaseOverflowChecksCheck.run(&ScanContext::new(
            vec![entry(0, "Cargo.toml", &bad_false)],
            true,
        ));
        assert_eq!(res_false.findings.len(), 1);
        assert_eq!(res_false.findings[0].severity, Severity::Medium);

        // missing table -> medium at line 1
        let res_missing = ReleaseOverflowChecksCheck
            .run(&ScanContext::new(vec![entry(0, "Cargo.toml", base)], true));
        assert_eq!(res_missing.findings.len(), 1);
        assert_eq!(res_missing.findings[0].line_start, 1);

        // inherits -> info + needs_human
        let inherits = format!("{base}\n[profile.release]\ninherits = \"dev\"\n");
        let res_inh = ReleaseOverflowChecksCheck.run(&ScanContext::new(
            vec![entry(0, "Cargo.toml", &inherits)],
            true,
        ));
        assert!(res_inh.needs_human);
        assert_eq!(res_inh.findings.len(), 1);
        assert_eq!(res_inh.findings[0].severity, Severity::Info);
    }
}
