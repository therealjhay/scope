//! Human-readable report renderer (PRD section 7.5).
//!
//! Renders header, input summary, verdict with deciding reason, coverage ledger,
//! findings grouped by severity, and the mandatory limitations block.

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use scope_core::model::{CheckStatus, InputKind, Method, ScanReport, Severity, VerdictValue};

/// Mandatory explanation printed beneath every `CLEAR` verdict (PRD section 6.2 & 7.5).
pub const CLEAR_DISCLAIMER: &str = "CLEAR means required checks ran and no finding crossed the policy threshold. It does not mean the project is safe.";

/// Options controlling human report rendering.
#[derive(Debug, Clone, Copy, Default)]
pub struct RenderOptions {
    /// Include `info`-level findings.
    pub include_info: bool,
    /// Print only the single verdict summary line.
    pub quiet: bool,
    /// Print per-check timing in milliseconds.
    pub verbose: bool,
}

/// Renders a [`ScanReport`] as plain, color-free human-readable text.
#[must_use]
pub fn render_human(report: &ScanReport, opts: RenderOptions) -> String {
    if opts.quiet {
        return format!("{}\n", format_verdict_line(report));
    }

    let mut out = String::new();
    let _ = writeln!(
        out,
        "SCOPE {}  rules {}  policy {}@{}",
        report.scope_version, report.rules_version, report.policy.id, report.policy.version
    );

    let kind_str = match report.input.kind {
        InputKind::Dir => "dir",
        InputKind::Zip => "zip",
    };
    let _ = writeln!(
        out,
        "Input: {} ({kind_str})   Files: {} seen, {} inspected ({:.1}% of source/config)",
        report.input.label,
        report.ledger.total_seen,
        report.ledger.inspected,
        report.ledger.coverage_pct
    );
    out.push('\n');

    let _ = writeln!(out, "{}", format_verdict_line(report));
    if report.verdict.value == VerdictValue::Clear {
        let _ = writeln!(out, "  {CLEAR_DISCLAIMER}");
    }
    out.push('\n');

    render_ledger(&mut out, report, opts.verbose);
    out.push('\n');

    render_findings(&mut out, report, opts.include_info);
    out.push('\n');

    let _ = writeln!(out, "LIMITS: {}", report.limitations.join(" "));
    out
}

/// Formats the one-line verdict summary used in `--quiet` and `--output` stdout mode.
#[must_use]
pub fn format_verdict_line(report: &ScanReport) -> String {
    let label = verdict_label(report.verdict.value);
    if report.verdict.reasons.is_empty() {
        format!("VERDICT: {label}")
    } else {
        format!(
            "VERDICT: {label}   decided by: {}",
            report.verdict.reasons.join("; ")
        )
    }
}

fn render_ledger(out: &mut String, report: &ScanReport, verbose: bool) {
    let _ = writeln!(out, "COVERAGE LEDGER");
    if verbose {
        let _ = writeln!(
            out,
            "  {:<18} {:<14} {:<9} {:<14} {:<6} {:<8} ms",
            "check", "method", "required", "status", "files", "findings"
        );
    } else {
        let _ = writeln!(
            out,
            "  {:<18} {:<14} {:<9} {:<14} {:<6} findings",
            "check", "method", "required", "status", "files"
        );
    }

    for check in &report.ledger.checks {
        let req = if check.required { "yes" } else { "no" };
        if verbose {
            let _ = writeln!(
                out,
                "  {:<18} {:<14} {:<9} {:<14} {:<6} {:<8} {}",
                check.id,
                method_str(check.method),
                req,
                status_str(check.status),
                check.files_examined,
                check.findings_count,
                check.duration_ms
            );
        } else {
            let _ = writeln!(
                out,
                "  {:<18} {:<14} {:<9} {:<14} {:<6} {}",
                check.id,
                method_str(check.method),
                req,
                status_str(check.status),
                check.files_examined,
                check.findings_count
            );
        }
        if let Some(reason) = &check.reason
            && check.status != CheckStatus::Completed
        {
            let _ = writeln!(out, "    reason: {reason}");
        }
    }

    if !report.ledger.excluded_dirs.is_empty() {
        let summary: Vec<String> = report
            .ledger
            .excluded_dirs
            .iter()
            .map(|d| format!("{} ({} files)", d.path, d.file_count))
            .collect();
        let _ = writeln!(out, "  Excluded dirs: {}", summary.join(", "));
    }

    let skipped_total = report.ledger.skipped_files.len() + report.ledger.skipped_files_overflow;
    if skipped_total > 0 {
        let _ = writeln!(out, "  Not inspected: {skipped_total} files");
        for item in report.ledger.skipped_files.iter().take(10) {
            let _ = writeln!(out, "    - {}: {}", item.path, item.reason);
        }
        if skipped_total > 10 {
            let _ = writeln!(
                out,
                "    ... and {} more (see JSON report)",
                skipped_total - 10
            );
        }
    }
}

fn render_findings(out: &mut String, report: &ScanReport, include_info: bool) {
    let _ = writeln!(out, "FINDINGS");
    let visible: Vec<_> = report
        .findings
        .iter()
        .filter(|f| include_info || f.severity != Severity::Info)
        .collect();

    if visible.is_empty() {
        let _ = writeln!(out, "  None.");
        return;
    }

    for severity in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        for finding in visible.iter().filter(|f| f.severity == severity) {
            let _ = writeln!(
                out,
                "  [{}] {}  {}  {}:{}",
                sev_upper(finding.severity),
                finding.rule_id,
                method_str(finding.method),
                finding.file,
                finding.line_start
            );
            let _ = writeln!(out, "    {}", finding.description);
            if let Some(evidence) = &finding.evidence {
                let _ = writeln!(out, "    evidence: {evidence}");
            }
            let _ = writeln!(out, "    remediation: {}", finding.remediation);
        }
    }
}

const fn verdict_label(v: VerdictValue) -> &'static str {
    match v {
        VerdictValue::Blocked => "BLOCKED",
        VerdictValue::Incomplete => "INCOMPLETE",
        VerdictValue::ReviewRequired => "REVIEW_REQUIRED",
        VerdictValue::Warning => "WARNING",
        VerdictValue::Clear => "CLEAR",
    }
}

const fn method_str(m: Method) -> &'static str {
    match m {
        Method::Deterministic => "deterministic",
        Method::Heuristic => "heuristic",
        Method::Scanner => "scanner",
    }
}

const fn status_str(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Completed => "completed",
        CheckStatus::Failed => "failed",
        CheckStatus::Skipped => "skipped",
        CheckStatus::Unavailable => "unavailable",
        CheckStatus::Disabled => "disabled",
        CheckStatus::NotApplicable => "not_applicable",
    }
}

const fn sev_upper(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
        Severity::Info => "INFO",
    }
}

#[cfg(test)]
mod tests {
    use scope_core::model::{
        CheckLedgerEntry, CoverageLedger, EcosystemInfo, EnvironmentInfo, InputInfo, PolicyInfo,
        Verdict,
    };

    use super::*;

    fn base_report(verdict: VerdictValue, reasons: Vec<String>) -> ScanReport {
        let (schema_version, scope_version, rules_version) = ScanReport::default_versions();
        ScanReport {
            schema_version,
            scope_version,
            rules_version,
            scan_id: "00000000-0000-0000-0000-000000000000".to_owned(),
            started_at: "1970-01-01T00:00:00Z".to_owned(),
            completed_at: "1970-01-01T00:00:00Z".to_owned(),
            duration_ms: 0,
            input: InputInfo {
                kind: InputKind::Dir,
                label: "demo".to_owned(),
                tree_hash: "0".repeat(64),
            },
            policy: PolicyInfo {
                id: "default".to_owned(),
                version: "1".to_owned(),
                sha256: "a".repeat(64),
            },
            environment: EnvironmentInfo {
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
            },
            network_context: "none".to_owned(),
            ecosystem: EcosystemInfo::default(),
            ledger: CoverageLedger {
                checks: vec![CheckLedgerEntry {
                    id: "SCP-SEC-001".to_owned(),
                    name: "Secret seed".to_owned(),
                    method: Method::Deterministic,
                    required: true,
                    status: CheckStatus::Completed,
                    reason: None,
                    files_examined: 2,
                    findings_count: 0,
                    duration_ms: 0,
                }],
                total_seen: 2,
                inspected: 2,
                not_inspected: 0,
                by_class: vec![],
                excluded_dirs: vec![],
                skipped_files: vec![],
                skipped_files_overflow: 0,
                coverage_pct: 100.0,
            },
            findings: vec![],
            suppressed: vec![],
            overrides: vec![],
            verdict: Verdict {
                value: verdict,
                reasons,
            },
            limitations: ScanReport::default_limitations(),
        }
    }

    #[test]
    fn renders_all_five_verdicts_with_required_sections_and_clear_disclaimer() {
        for (v, expected_word) in [
            (VerdictValue::Clear, "VERDICT: CLEAR"),
            (VerdictValue::Warning, "VERDICT: WARNING"),
            (VerdictValue::ReviewRequired, "VERDICT: REVIEW_REQUIRED"),
            (VerdictValue::Blocked, "VERDICT: BLOCKED"),
            (VerdictValue::Incomplete, "VERDICT: INCOMPLETE"),
        ] {
            let report = base_report(v, vec!["reason".to_owned()]);
            let rendered = render_human(&report, RenderOptions::default());
            assert!(rendered.contains(expected_word));
            assert!(rendered.contains("COVERAGE LEDGER"));
            assert!(rendered.contains("FINDINGS"));
            assert!(rendered.contains("LIMITS:"));
            if v == VerdictValue::Clear {
                assert!(rendered.contains(CLEAR_DISCLAIMER));
            }
        }
    }
}
