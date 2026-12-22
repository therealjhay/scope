//! Core report, finding, coverage ledger, and verdict data model (Schema v1).
//!
//! All structs use `#[serde(deny_unknown_fields)]` so `scope verify` and report loaders
//! reject unknown fields strictly (PRD section 5).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{RULES_VERSION, SCHEMA_VERSION, SCOPE_VERSION};

/// Static limitations block included in every report (PRD section 5.1).
pub const DEFAULT_LIMITATIONS: &[&str] = &[
    "Not an audit and not a guarantee of safety.",
    "Static analysis only: SCOPE does not compile or execute project code.",
    "Heuristic rules can miss issues and can report false positives.",
];

/// Analysis method producing a check or finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// Result follows strictly from file content without intent judgment.
    Deterministic,
    /// Pattern matching that often, but not always, indicates risk.
    Heuristic,
    /// Finding produced by an optional external scanner adapter.
    Scanner,
}

/// Finding category (PRD section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// Access control and authorization checks.
    Auth,
    /// Arithmetic overflow and numeric conversion checks.
    Arithmetic,
    /// Soroban storage and TTL checks.
    Storage,
    /// Secret keys and credential literals.
    Secrets,
    /// Dependency and lockfile hygiene.
    SupplyChain,
    /// Transaction and network endpoint patterns.
    Transaction,
    /// Configuration and manifest checks.
    Config,
}

/// Finding severity ordered from most severe to least severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Highest severity; triggers `BLOCKED` under default policy.
    Critical,
    /// High severity; `BLOCKED` if deterministic, `REVIEW_REQUIRED` if heuristic.
    High,
    /// Medium severity; triggers `WARNING` under default policy.
    Medium,
    /// Low severity; triggers `WARNING` under default policy.
    Low,
    /// Informational only; does not affect verdict.
    Info,
}

/// Confidence rating for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// High confidence in the finding.
    High,
    /// Moderate confidence; human review recommended.
    Medium,
    /// Low confidence heuristic indicator.
    Low,
}

/// Lifecycle status of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Active finding evaluated by policy.
    Active,
    /// Suppressed via `.scope-baseline.toml`.
    Suppressed,
}

/// Suppression metadata attached to suppressed findings (PRD section 7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionInfo {
    /// Required human-written rationale (at least 10 characters).
    pub reason: String,
    /// Optional ISO-8601 expiration date (`YYYY-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Matching baseline entry fingerprint.
    pub baseline_fingerprint: String,
}

/// Evidence-backed security finding (PRD section 5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Stable 16-hex-char fingerprint surviving line shifts.
    pub id: String,
    /// Stable rule identifier (e.g., `SCP-SEC-001`).
    pub rule_id: String,
    /// Short static rule title.
    pub title: String,
    /// Static description from the rule definition.
    pub description: String,
    /// Actionable remediation guidance.
    pub remediation: String,
    /// Finding category.
    pub category: Category,
    /// Finding severity.
    pub severity: Severity,
    /// Finding confidence.
    pub confidence: Confidence,
    /// Analysis method.
    pub method: Method,
    /// Normalized relative file path (`/` separated).
    pub file: String,
    /// 1-based starting line number.
    pub line_start: usize,
    /// 1-based starting column number.
    pub col_start: usize,
    /// 1-based ending line number.
    pub line_end: usize,
    /// Sanitized and redacted evidence snippet (max 200 chars), omitted with `--no-snippets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    /// Authoritative references (from VERIFY-3).
    pub references: Vec<String>,
    /// Active or suppressed status.
    pub status: FindingStatus,
    /// Suppression details if `status == FindingStatus::Suppressed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression: Option<SuppressionInfo>,
}

impl Finding {
    /// Computes the deterministic 16-hex-char finding fingerprint (PRD section 5.3).
    ///
    /// Uses `sha256(rule_id \0 normalized_path \0 normalized_snippet \0 occurrence_index)`
    /// so fingerprints survive line shifts.
    #[must_use]
    pub fn compute_fingerprint(
        rule_id: &str,
        normalized_path: &str,
        normalized_snippet: &str,
        occurrence_index: usize,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(rule_id.as_bytes());
        hasher.update([0u8]);
        hasher.update(normalized_path.as_bytes());
        hasher.update([0u8]);
        hasher.update(normalized_snippet.as_bytes());
        hasher.update([0u8]);
        hasher.update(occurrence_index.to_string().as_bytes());
        let digest = hasher.finalize();

        let mut hex = String::with_capacity(16);
        for byte in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        hex
    }

    /// Canonical sort key: `(file, line_start, rule_id, id)` (PRD section 4.3).
    #[must_use]
    pub fn sort_key(&self) -> (&str, usize, &str, &str) {
        (&self.file, self.line_start, &self.rule_id, &self.id)
    }
}

/// Kind of scan target input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InputKind {
    /// Local directory.
    Dir,
    /// ZIP archive.
    Zip,
}

/// Scanned input metadata (PRD section 5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InputInfo {
    /// Input kind (`dir` or `zip`).
    pub kind: InputKind,
    /// Base name only by default (path privacy).
    pub label: String,
    /// SHA-256 over sorted `(relative_path, file_sha256)` pairs for inspected files.
    pub tree_hash: String,
}

/// Active policy metadata recorded in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyInfo {
    /// Policy identifier (e.g., `default`, `strict`, `ci`).
    pub id: String,
    /// Policy version string.
    pub version: String,
    /// SHA-256 hex digest of the policy TOML content.
    pub sha256: String,
}

/// Host execution environment metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentInfo {
    /// Operating system (e.g., `linux`, `macos`).
    pub os: String,
    /// CPU architecture (e.g., `x86_64`, `aarch64`).
    pub arch: String,
}

impl EnvironmentInfo {
    /// Captures the current runtime OS and architecture.
    #[must_use]
    pub fn current() -> Self {
        Self {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        }
    }
}

/// Detected Soroban / Stellar ecosystem metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EcosystemInfo {
    /// Whether any Soroban contract crate was detected.
    pub detected: bool,
    /// Sorted unique `soroban-sdk` versions discovered in manifests/lockfiles.
    pub soroban_sdk_versions: Vec<String>,
    /// Sorted relative paths of detected Soroban contract crates.
    pub contract_crates: Vec<String>,
}

/// Execution outcome of an individual check in the coverage ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Check completed cleanly.
    Completed,
    /// Check panicked, timed out, or encountered an error.
    Failed,
    /// Check was skipped due to limits or preconditions.
    Skipped,
    /// Optional external scanner binary was not available.
    Unavailable,
    /// Check was explicitly disabled in configuration.
    Disabled,
    /// Check did not apply to this project (counts as satisfied when `applies()` returned false).
    NotApplicable,
}

/// Per-check entry in the coverage ledger (PRD section 5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckLedgerEntry {
    /// Stable check identifier (e.g., `ingest.inventory`, `SCP-SEC-001`).
    pub id: String,
    /// Human-readable check name.
    pub name: String,
    /// Analysis method.
    pub method: Method,
    /// Whether the active policy requires this check to complete.
    pub required: bool,
    /// Final check execution status.
    pub status: CheckStatus,
    /// Optional explanation for failure, skip, or non-applicability.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Number of files examined by this check.
    pub files_examined: usize,
    /// Number of findings emitted by this check.
    pub findings_count: usize,
    /// Elapsed wall-clock duration in milliseconds (0 in deterministic mode).
    pub duration_ms: u64,
}

/// Per-file-class breakdown in the coverage ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileClassSummary {
    /// File class name (e.g., `rust`, `toml`, `javascript`, `binary`).
    pub class: String,
    /// Total files seen in this class.
    pub count: usize,
    /// Files inspected in this class.
    pub inspected: usize,
    /// Reason if files in this class were not inspected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_not_inspected: Option<String>,
}

/// Excluded directory record in the coverage ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExcludedDirEntry {
    /// Relative directory path.
    pub path: String,
    /// Count of files inside this excluded directory.
    pub file_count: usize,
}

/// Individual skipped/not-inspected file record (capped at 1000 entries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkippedFileEntry {
    /// Relative file path (sanitized).
    pub path: String,
    /// Reason the file was not inspected.
    pub reason: String,
}

/// Complete coverage ledger stating what was and was not checked (PRD section 5.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageLedger {
    /// Per-check execution records.
    pub checks: Vec<CheckLedgerEntry>,
    /// Total regular and special non-excluded files encountered.
    pub total_seen: usize,
    /// Number of source/config files inspected completely.
    pub inspected: usize,
    /// Number of source/config files not inspected.
    pub not_inspected: usize,
    /// Breakdown by file class.
    pub by_class: Vec<FileClassSummary>,
    /// Excluded directories with their file counts.
    pub excluded_dirs: Vec<ExcludedDirEntry>,
    /// Skipped files (capped at 1000 entries).
    pub skipped_files: Vec<SkippedFileEntry>,
    /// Count of additional skipped files beyond the 1000-entry cap.
    pub skipped_files_overflow: usize,
    /// `inspected / (inspected + not_inspected) * 100.0` over source/config classes.
    pub coverage_pct: f64,
}

/// Policy verdict value (PRD section 2 D-4, D-5). `PASS` is intentionally never used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerdictValue {
    /// Critical or deterministic-high finding blocked approval.
    Blocked,
    /// One or more required checks failed, timed out, or were skipped/unavailable.
    Incomplete,
    /// Heuristic high finding or `needs_human` check requires human review.
    ReviewRequired,
    /// Medium or low findings detected.
    Warning,
    /// Required checks ran and no active finding crossed a policy threshold.
    Clear,
}

impl VerdictValue {
    /// Maps verdict + `fail_on_review` flag to the stable CLI exit code (PRD section 6.5).
    #[must_use]
    pub const fn exit_code(self, fail_on_review: bool) -> u8 {
        match self {
            Self::Clear | Self::Warning => 0,
            Self::Blocked => 2,
            Self::Incomplete => 3,
            Self::ReviewRequired => {
                if fail_on_review {
                    4
                } else {
                    0
                }
            }
        }
    }
}

/// Policy verdict and all matching decision reasons (PRD section 6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verdict {
    /// Final verdict value.
    pub value: VerdictValue,
    /// Every condition that matched (not only the winning precedence condition).
    pub reasons: Vec<String>,
}

/// Top-level SCOPE scan report (Schema version 1, PRD section 5.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    /// Schema version (`"1"`).
    pub schema_version: String,
    /// SCOPE binary semantic version.
    pub scope_version: String,
    /// Rules catalog version (`YYYY.MM.N`).
    pub rules_version: String,
    /// Scan identifier (UUID, or fixed value when `SCOPE_DETERMINISTIC=1`).
    pub scan_id: String,
    /// RFC 3339 start timestamp (or epoch in deterministic mode).
    pub started_at: String,
    /// RFC 3339 completion timestamp (or epoch in deterministic mode).
    pub completed_at: String,
    /// Total duration in milliseconds (`0` in deterministic mode).
    pub duration_ms: u64,
    /// Input target metadata.
    pub input: InputInfo,
    /// Active policy metadata.
    pub policy: PolicyInfo,
    /// Host OS and architecture.
    pub environment: EnvironmentInfo,
    /// Network context (`"none"` in v0.1–v0.3).
    pub network_context: String,
    /// Detected Soroban ecosystem metadata.
    pub ecosystem: EcosystemInfo,
    /// Coverage ledger.
    pub ledger: CoverageLedger,
    /// Active findings sorted deterministically.
    pub findings: Vec<Finding>,
    /// Suppressed findings sorted deterministically.
    pub suppressed: Vec<Finding>,
    /// Verbatim record of any CLI or config limit/policy overrides.
    pub overrides: Vec<String>,
    /// Final policy verdict.
    pub verdict: Verdict,
    /// Static limitations statements.
    pub limitations: Vec<String>,
}

impl ScanReport {
    /// Helper returning the default static limitations as owned strings.
    #[must_use]
    pub fn default_limitations() -> Vec<String> {
        DEFAULT_LIMITATIONS
            .iter()
            .map(|s| (*s).to_owned())
            .collect()
    }

    /// Returns default metadata tuple `(schema_version, scope_version, rules_version)`.
    #[must_use]
    pub fn default_versions() -> (String, String, String) {
        (
            SCHEMA_VERSION.to_owned(),
            SCOPE_VERSION.to_owned(),
            RULES_VERSION.to_owned(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> ScanReport {
        let (schema_version, scope_version, rules_version) = ScanReport::default_versions();
        let finding = Finding {
            id: Finding::compute_fingerprint("SCP-SEC-001", "config/dev.env", "S(redacted)", 0),
            rule_id: "SCP-SEC-001".to_owned(),
            title: "Stellar secret seed literal in a text file".to_owned(),
            description: "Detected a checksum-valid Stellar Ed25519 secret seed literal."
                .to_owned(),
            remediation: "Treat the key as compromised, rotate it, and remove it from history."
                .to_owned(),
            category: Category::Secrets,
            severity: Severity::Critical,
            confidence: Confidence::High,
            method: Method::Deterministic,
            file: "config/dev.env".to_owned(),
            line_start: 3,
            col_start: 12,
            line_end: 3,
            evidence: Some("S (redacted, 56 chars, checksum valid)".to_owned()),
            references: vec!["SEP-23".to_owned()],
            status: FindingStatus::Active,
            suppression: None,
        };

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
                label: "vulnerable-vault".to_owned(),
                tree_hash: "0".repeat(64),
            },
            policy: PolicyInfo {
                id: "default".to_owned(),
                version: "1".to_owned(),
                sha256: "a".repeat(64),
            },
            environment: EnvironmentInfo::current(),
            network_context: "none".to_owned(),
            ecosystem: EcosystemInfo {
                detected: true,
                soroban_sdk_versions: vec!["30.0.0".to_owned()],
                contract_crates: vec!["contracts/vault".to_owned()],
            },
            ledger: CoverageLedger {
                checks: vec![CheckLedgerEntry {
                    id: "SCP-SEC-001".to_owned(),
                    name: "Stellar secret seed literal".to_owned(),
                    method: Method::Deterministic,
                    required: true,
                    status: CheckStatus::Completed,
                    reason: None,
                    files_examined: 5,
                    findings_count: 1,
                    duration_ms: 0,
                }],
                total_seen: 5,
                inspected: 5,
                not_inspected: 0,
                by_class: vec![FileClassSummary {
                    class: "rust".to_owned(),
                    count: 4,
                    inspected: 4,
                    reason_not_inspected: None,
                }],
                excluded_dirs: vec![],
                skipped_files: vec![],
                skipped_files_overflow: 0,
                coverage_pct: 100.0,
            },
            findings: vec![finding],
            suppressed: vec![],
            overrides: vec![],
            verdict: Verdict {
                value: VerdictValue::Blocked,
                reasons: vec!["SCP-SEC-001 (critical, deterministic)".to_owned()],
            },
            limitations: ScanReport::default_limitations(),
        }
    }

    #[test]
    fn serde_round_trip_preserves_report() {
        let report = sample_report();
        let json = serde_json::to_string_pretty(&report);
        assert!(json.is_ok());
        if let Ok(text) = json {
            let decoded: Result<ScanReport, _> = serde_json::from_str(&text);
            assert_eq!(decoded.ok(), Some(report));
        }
    }

    #[test]
    fn rejects_unknown_fields_on_read() {
        let report = sample_report();
        let mut value = serde_json::to_value(&report).unwrap_or_default();
        if let Some(obj) = value.as_object_mut() {
            obj.insert(
                "unexpected_extra_field".to_owned(),
                serde_json::Value::Bool(true),
            );
        }
        let decoded: Result<ScanReport, _> = serde_json::from_value(value);
        assert!(decoded.is_err());
    }

    #[test]
    fn sample_report_validates_against_v1_schema() {
        let schema_str = include_str!("../../../schema/report.v1.schema.json");
        let schema_json: serde_json::Value = match serde_json::from_str(schema_str) {
            Ok(v) => v,
            Err(err) => {
                assert_eq!(err.to_string(), "");
                return;
            }
        };
        let validator = match jsonschema::validator_for(&schema_json) {
            Ok(v) => v,
            Err(err) => {
                assert_eq!(err.to_string(), "");
                return;
            }
        };

        let report_value = match serde_json::to_value(sample_report()) {
            Ok(v) => v,
            Err(err) => {
                assert_eq!(err.to_string(), "");
                return;
            }
        };

        let errors: Vec<String> = validator
            .iter_errors(&report_value)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "schema errors: {errors:?}");
    }

    #[test]
    fn finding_fingerprint_is_16_hex_chars_and_line_independent() {
        let fp1 = Finding::compute_fingerprint("SCP-AUTH-001", "src/lib.rs", "pub fn foo()", 0);
        let fp2 = Finding::compute_fingerprint("SCP-AUTH-001", "src/lib.rs", "pub fn foo()", 0);
        let fp3 = Finding::compute_fingerprint("SCP-AUTH-001", "src/lib.rs", "pub fn foo()", 1);
        assert_eq!(fp1.len(), 16);
        assert!(fp1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
    }

    #[test]
    fn verdict_exit_codes_match_prd() {
        assert_eq!(VerdictValue::Clear.exit_code(false), 0);
        assert_eq!(VerdictValue::Clear.exit_code(true), 0);
        assert_eq!(VerdictValue::Warning.exit_code(false), 0);
        assert_eq!(VerdictValue::Warning.exit_code(true), 0);
        assert_eq!(VerdictValue::Blocked.exit_code(false), 2);
        assert_eq!(VerdictValue::Blocked.exit_code(true), 2);
        assert_eq!(VerdictValue::Incomplete.exit_code(false), 3);
        assert_eq!(VerdictValue::Incomplete.exit_code(true), 3);
        assert_eq!(VerdictValue::ReviewRequired.exit_code(false), 0);
        assert_eq!(VerdictValue::ReviewRequired.exit_code(true), 4);
    }
}
