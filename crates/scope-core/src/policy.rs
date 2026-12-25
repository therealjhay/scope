//! Deterministic TOML policy loader and verdict evaluator (PRD section 6 & 11.3).

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::model::{
    CheckStatus, CoverageLedger, Finding, FindingStatus, Method, PolicyInfo, Severity, Verdict,
    VerdictValue,
};

/// Embedded default built-in policy TOML.
pub const DEFAULT_POLICY_TOML: &str = include_str!("../../../policies/default.toml");
/// Embedded strict built-in policy TOML.
pub const STRICT_POLICY_TOML: &str = include_str!("../../../policies/strict.toml");
/// Embedded CI built-in policy TOML.
pub const CI_POLICY_TOML: &str = include_str!("../../../policies/ci.toml");

/// Known check IDs recognized by policy validation (PRD section 6.3 & 8.1).
pub const KNOWN_CHECK_IDS: &[&str] = &[
    "ingest.inventory",
    "soroban.parse",
    "SCP-SEC-001",
    "SCP-SUP-001",
    "SCP-ARITH-001",
    "SCP-AUTH-001",
    "SCP-AUTH-002",
    "SCP-STOR-001",
    "SCP-AUTH-003",
    "SCP-XCALL-001",
    "SCP-STOR-002",
    "SCP-SUP-002",
    "SCP-ARITH-002",
    "SCP-TX-001",
    "SCP-TX-002",
    "adapter.osv",
    "adapter.scout",
];

/// Errors produced when loading or validating a policy file.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Could not read a policy file from disk.
    #[error("failed to read policy file '{path}': {source}")]
    Io {
        /// File path.
        path: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Invalid TOML syntax or unknown policy key (`deny_unknown_fields`).
    #[error("invalid policy TOML: {0}")]
    Parse(#[from] toml::de::Error),
    /// Unknown built-in policy name in `--policy` or `extends`.
    #[error("unknown built-in policy '{0}' (expected default, strict, or ci)")]
    UnknownBuiltin(String),
    /// Unknown check identifier in `[required].checks`.
    #[error("unknown check ID '{0}' in policy")]
    UnknownCheckId(String),
    /// Invalid `min_coverage_pct` outside `0.0..=100.0`.
    #[error("min_coverage_pct must be between 0 and 100, got {0}")]
    InvalidCoverageThreshold(f64),
}

/// Finding matcher clause inside `[verdict]` (`block_on`, `review_on`, `warn_on`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictMatcher {
    /// Severities matched by this clause.
    pub severity: Vec<Severity>,
    /// Optional methods matched by this clause (empty/omitted matches any method).
    #[serde(default)]
    pub method: Vec<Method>,
}

impl VerdictMatcher {
    /// Returns `true` if `finding` matches this severity and optional method clause.
    #[must_use]
    pub fn matches(&self, finding: &Finding) -> bool {
        let sev_ok = self.severity.contains(&finding.severity);
        let method_ok = self.method.is_empty() || self.method.contains(&finding.method);
        sev_ok && method_ok
    }
}

/// `[required]` section of a policy file.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequiredConfig {
    /// Check IDs that must finish as `completed` or `not_applicable`.
    #[serde(default)]
    pub checks: Vec<String>,
    /// Minimum required source/config coverage percentage (`0.0..=100.0`).
    #[serde(default)]
    pub min_coverage_pct: f64,
}

/// `[verdict]` section of a policy file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerdictConfig {
    /// Matchers that produce `BLOCKED`.
    #[serde(default)]
    pub block_on: Vec<VerdictMatcher>,
    /// Matchers that produce `REVIEW_REQUIRED`.
    #[serde(default)]
    pub review_on: Vec<VerdictMatcher>,
    /// Matchers that produce `WARNING`.
    #[serde(default)]
    pub warn_on: Vec<VerdictMatcher>,
    /// Whether `REVIEW_REQUIRED` exits with code 4 instead of 0.
    #[serde(default)]
    pub fail_on_review: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyFile {
    #[serde(default)]
    extends: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    required: Option<RequiredConfig>,
    #[serde(default)]
    verdict: Option<VerdictConfig>,
}

/// Validated, ready-to-evaluate SCOPE policy.
#[derive(Debug, Clone, PartialEq)]
pub struct Policy {
    /// Policy identifier.
    pub id: String,
    /// Policy version string.
    pub version: String,
    /// SHA-256 hex digest of the source TOML bytes.
    pub sha256: String,
    /// Required checks and coverage threshold.
    pub required: RequiredConfig,
    /// Verdict thresholds and `fail_on_review` flag.
    pub verdict: VerdictConfig,
}

impl Policy {
    /// Loads a built-in policy by name (`default`, `strict`, `ci`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnknownBuiltin`] if `name` is not recognized.
    pub fn builtin(name: &str) -> Result<Self, PolicyError> {
        let raw = match name {
            "default" => DEFAULT_POLICY_TOML,
            "strict" => STRICT_POLICY_TOML,
            "ci" => CI_POLICY_TOML,
            other => return Err(PolicyError::UnknownBuiltin(other.to_owned())),
        };
        Self::from_toml_str(raw)
    }

    /// Resolves a `--policy` argument: built-in name (`default`, `strict`, `ci`) or TOML file path.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] on I/O, syntax, or validation failure.
    pub fn load(spec: &str) -> Result<Self, PolicyError> {
        if matches!(spec, "default" | "strict" | "ci") {
            return Self::builtin(spec);
        }
        let path = Path::new(spec);
        let raw = fs::read_to_string(path).map_err(|source| PolicyError::Io {
            path: spec.to_owned(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses and validates a policy from a TOML string, resolving `extends` if present.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if unknown keys, unknown check IDs, or invalid thresholds exist.
    pub fn from_toml_str(raw: &str) -> Result<Self, PolicyError> {
        let parsed: RawPolicyFile = toml::from_str(raw)?;

        let mut policy = if let Some(base_name) = parsed.extends.as_deref() {
            Self::builtin(base_name)?
        } else {
            Self {
                id: String::new(),
                version: "1".to_owned(),
                sha256: String::new(),
                required: RequiredConfig {
                    checks: Vec::new(),
                    min_coverage_pct: 0.0,
                },
                verdict: VerdictConfig {
                    block_on: Vec::new(),
                    review_on: Vec::new(),
                    warn_on: Vec::new(),
                    fail_on_review: false,
                },
            }
        };

        if let Some(id) = parsed.id {
            policy.id = id;
        }
        if let Some(version) = parsed.version {
            policy.version = version;
        }
        if let Some(required) = parsed.required {
            policy.required = required;
        }
        if let Some(verdict) = parsed.verdict {
            policy.verdict = verdict;
        }

        if policy.id.is_empty() {
            "custom".clone_into(&mut policy.id);
        }
        policy.sha256 = sha256_hex(raw.as_bytes());
        policy.validate()?;
        Ok(policy)
    }

    /// Returns the report [`PolicyInfo`] metadata.
    #[must_use]
    pub fn info(&self) -> PolicyInfo {
        PolicyInfo {
            id: self.id.clone(),
            version: self.version.clone(),
            sha256: self.sha256.clone(),
        }
    }

    /// Returns the required check IDs as a sorted set.
    #[must_use]
    pub fn required_set(&self) -> BTreeSet<String> {
        self.required.checks.iter().cloned().collect()
    }

    fn validate(&self) -> Result<(), PolicyError> {
        if !(0.0..=100.0).contains(&self.required.min_coverage_pct)
            || self.required.min_coverage_pct.is_nan()
        {
            return Err(PolicyError::InvalidCoverageThreshold(
                self.required.min_coverage_pct,
            ));
        }
        for check_id in &self.required.checks {
            if !KNOWN_CHECK_IDS.contains(&check_id.as_str()) {
                return Err(PolicyError::UnknownCheckId(check_id.clone()));
            }
        }
        Ok(())
    }
}

/// Evaluates the deterministic verdict from active findings, coverage ledger, and `needs_human`
/// check IDs using the exact precedence in PRD section 6.2:
///
/// `BLOCKED` -> `INCOMPLETE` -> `REVIEW_REQUIRED` -> `WARNING` -> `CLEAR`
#[must_use]
pub fn evaluate_verdict(
    policy: &Policy,
    ledger: &CoverageLedger,
    findings: &[Finding],
    needs_human_checks: &BTreeSet<String>,
) -> Verdict {
    let mut blocked = false;
    let mut required_unmet = false;
    let mut review = false;
    let mut warning = false;
    let mut reasons: Vec<String> = Vec::new();

    // 1. Check required checks in ledger (missing or status != completed/not_applicable).
    let status_by_id: BTreeMap<&str, (CheckStatus, Option<&str>)> = ledger
        .checks
        .iter()
        .map(|c| (c.id.as_str(), (c.status, c.reason.as_deref())))
        .collect();

    for req_id in &policy.required.checks {
        match status_by_id.get(req_id.as_str()) {
            Some((CheckStatus::Completed | CheckStatus::NotApplicable, _)) => {}
            Some((status, reason)) => {
                required_unmet = true;
                let suffix = reason.map_or_else(String::new, |r| format!(": {r}"));
                reasons.push(format!(
                    "required check {req_id} did not complete ({status:?}{suffix})"
                ));
            }
            None => {
                required_unmet = true;
                reasons.push(format!("required check {req_id} missing from ledger"));
            }
        }
    }

    if ledger.coverage_pct < policy.required.min_coverage_pct {
        required_unmet = true;
        reasons.push(format!(
            "coverage {:.1}% is below policy minimum {:.1}%",
            ledger.coverage_pct, policy.required.min_coverage_pct
        ));
    }

    // 2. Evaluate active findings against block_on, review_on, warn_on (suppressed ignored).
    for finding in findings {
        if finding.status != FindingStatus::Active {
            continue;
        }
        if policy.verdict.block_on.iter().any(|m| m.matches(finding)) {
            blocked = true;
            reasons.push(format!(
                "{} ({}, {})",
                finding.rule_id,
                sev_label(finding.severity),
                method_label(finding.method)
            ));
        } else if policy.verdict.review_on.iter().any(|m| m.matches(finding)) {
            review = true;
            reasons.push(format!(
                "{} ({}, {})",
                finding.rule_id,
                sev_label(finding.severity),
                method_label(finding.method)
            ));
        } else if policy.verdict.warn_on.iter().any(|m| m.matches(finding)) {
            warning = true;
            reasons.push(format!(
                "{} ({}, {})",
                finding.rule_id,
                sev_label(finding.severity),
                method_label(finding.method)
            ));
        }
    }

    // 3. Any check requesting human review triggers REVIEW_REQUIRED.
    for check_id in needs_human_checks {
        review = true;
        reasons.push(format!("check {check_id} requested human review"));
    }

    // Deduplicate identical reason lines while preserving deterministic order.
    let mut seen = BTreeSet::new();
    reasons.retain(|r| seen.insert(r.clone()));

    let value = if blocked {
        VerdictValue::Blocked
    } else if required_unmet {
        VerdictValue::Incomplete
    } else if review {
        VerdictValue::ReviewRequired
    } else if warning {
        VerdictValue::Warning
    } else {
        VerdictValue::Clear
    };

    Verdict { value, reasons }
}

const fn sev_label(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

const fn method_label(method: Method) -> &'static str {
    match method {
        Method::Deterministic => "deterministic",
        Method::Heuristic => "heuristic",
        Method::Scanner => "scanner",
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::model::{Category, CheckLedgerEntry, Confidence};

    fn make_finding(
        rule_id: &str,
        severity: Severity,
        method: Method,
        status: FindingStatus,
    ) -> Finding {
        Finding {
            id: Finding::compute_fingerprint(rule_id, "src/lib.rs", "x", 0),
            rule_id: rule_id.to_owned(),
            title: "t".to_owned(),
            description: "d".to_owned(),
            remediation: "r".to_owned(),
            category: Category::Auth,
            severity,
            confidence: Confidence::High,
            method,
            file: "src/lib.rs".to_owned(),
            line_start: 1,
            col_start: 1,
            line_end: 1,
            evidence: Some("x".to_owned()),
            references: vec![],
            status,
            suppression: None,
        }
    }

    fn ledger_with_statuses(statuses: &[(&str, CheckStatus, Option<&str>)]) -> CoverageLedger {
        let checks = statuses
            .iter()
            .map(|&(id, status, reason)| CheckLedgerEntry {
                id: id.to_owned(),
                name: id.to_owned(),
                method: Method::Deterministic,
                required: true,
                status,
                reason: reason.map(str::to_owned),
                files_examined: 1,
                findings_count: 0,
                duration_ms: 0,
            })
            .collect();
        CoverageLedger {
            checks,
            total_seen: 1,
            inspected: 1,
            not_inspected: 0,
            by_class: vec![],
            excluded_dirs: vec![],
            skipped_files: vec![],
            skipped_files_overflow: 0,
            coverage_pct: 100.0,
        }
    }

    fn all_default_ok() -> CoverageLedger {
        ledger_with_statuses(&[
            ("ingest.inventory", CheckStatus::Completed, None),
            ("soroban.parse", CheckStatus::NotApplicable, None),
            ("SCP-SEC-001", CheckStatus::Completed, None),
            ("SCP-SUP-001", CheckStatus::NotApplicable, None),
            ("SCP-ARITH-001", CheckStatus::NotApplicable, None),
            ("SCP-AUTH-001", CheckStatus::NotApplicable, None),
            ("SCP-AUTH-002", CheckStatus::NotApplicable, None),
            ("SCP-STOR-001", CheckStatus::NotApplicable, None),
        ])
    }

    #[test]
    fn builtins_load_and_validate() {
        for name in ["default", "strict", "ci"] {
            let pol = Policy::builtin(name);
            assert!(pol.is_ok(), "builtin {name} failed");
        }
        assert!(matches!(
            Policy::builtin("nope"),
            Err(PolicyError::UnknownBuiltin(_))
        ));
    }

    #[test]
    fn rejects_unknown_keys_check_ids_and_severities() {
        let bad_key = "id = 'x'\nunknown_field = true\n";
        assert!(matches!(
            Policy::from_toml_str(bad_key),
            Err(PolicyError::Parse(_))
        ));

        let bad_check = "id = 'x'\n[required]\nchecks = ['NO-SUCH-RULE']\n";
        assert!(matches!(
            Policy::from_toml_str(bad_check),
            Err(PolicyError::UnknownCheckId(_))
        ));

        let bad_sev = "id = 'x'\n[verdict]\nblock_on = [{ severity = ['catastrophic'] }]\n";
        assert!(matches!(
            Policy::from_toml_str(bad_sev),
            Err(PolicyError::Parse(_))
        ));
    }

    #[test]
    fn verdict_truth_table_covers_all_rows_and_precedence() {
        let pol = Policy::builtin("default").ok();
        assert!(pol.is_some());
        let Some(pol) = pol else { return };
        let no_human = BTreeSet::new();

        // 1. CLEAR (including NotApplicable required checks).
        let v = evaluate_verdict(&pol, &all_default_ok(), &[], &no_human);
        assert_eq!(v.value, VerdictValue::Clear);

        // 2. WARNING (medium/low).
        let warn_f = make_finding(
            "SCP-SUP-001",
            Severity::Low,
            Method::Deterministic,
            FindingStatus::Active,
        );
        let v = evaluate_verdict(
            &pol,
            &all_default_ok(),
            std::slice::from_ref(&warn_f),
            &no_human,
        );
        assert_eq!(v.value, VerdictValue::Warning);

        // 3. REVIEW_REQUIRED (heuristic high) overrides WARNING.
        let rev_f = make_finding(
            "SCP-AUTH-001",
            Severity::High,
            Method::Heuristic,
            FindingStatus::Active,
        );
        let v = evaluate_verdict(
            &pol,
            &all_default_ok(),
            &[warn_f.clone(), rev_f.clone()],
            &no_human,
        );
        assert_eq!(v.value, VerdictValue::ReviewRequired);
        assert_eq!(v.reasons.len(), 2);

        // 4. INCOMPLETE (failed/timed-out required check) overrides REVIEW_REQUIRED.
        let failed_ledger = ledger_with_statuses(&[
            ("ingest.inventory", CheckStatus::Completed, None),
            ("soroban.parse", CheckStatus::Completed, None),
            ("SCP-SEC-001", CheckStatus::Failed, Some("timeout")),
            ("SCP-SUP-001", CheckStatus::Completed, None),
            ("SCP-ARITH-001", CheckStatus::Completed, None),
            ("SCP-AUTH-001", CheckStatus::Completed, None),
            ("SCP-AUTH-002", CheckStatus::Completed, None),
            ("SCP-STOR-001", CheckStatus::Completed, None),
        ]);
        let v = evaluate_verdict(
            &pol,
            &failed_ledger,
            std::slice::from_ref(&rev_f),
            &no_human,
        );
        assert_eq!(v.value, VerdictValue::Incomplete);
        assert!(v.reasons.iter().any(|r| r.contains("timeout")));

        // 5. BLOCKED overrides INCOMPLETE (both reasons recorded).
        let crit_f = make_finding(
            "SCP-SEC-001",
            Severity::Critical,
            Method::Deterministic,
            FindingStatus::Active,
        );
        let v = evaluate_verdict(&pol, &failed_ledger, &[crit_f], &no_human);
        assert_eq!(v.value, VerdictValue::Blocked);
        assert!(v.reasons.len() >= 2);

        // 6. Suppressed findings are ignored by verdict evaluation.
        let supp_f = make_finding(
            "SCP-SEC-001",
            Severity::Critical,
            Method::Deterministic,
            FindingStatus::Suppressed,
        );
        let v = evaluate_verdict(&pol, &all_default_ok(), &[supp_f], &no_human);
        assert_eq!(v.value, VerdictValue::Clear);

        // 7. needs_human flag triggers REVIEW_REQUIRED.
        let human: BTreeSet<String> = ["SCP-ARITH-001".to_owned()].into_iter().collect();
        let v = evaluate_verdict(&pol, &all_default_ok(), &[], &human);
        assert_eq!(v.value, VerdictValue::ReviewRequired);
    }

    proptest! {
        #[test]
        fn unmet_required_check_never_yields_clear(
            bad_status_idx in 0usize..4,
            has_warning in any::<bool>(),
            has_review in any::<bool>(),
            has_block in any::<bool>(),
        ) {
            let pol = Policy::builtin("default").ok();
            prop_assert!(pol.is_some());
            let Some(pol) = pol else { return Ok(()); };

            let bad_status = match bad_status_idx {
                0 => CheckStatus::Failed,
                1 => CheckStatus::Skipped,
                2 => CheckStatus::Unavailable,
                _ => CheckStatus::Disabled,
            };

            let ledger = ledger_with_statuses(&[
                ("ingest.inventory", CheckStatus::Completed, None),
                ("soroban.parse", CheckStatus::Completed, None),
                ("SCP-SEC-001", bad_status, Some("unmet")),
                ("SCP-SUP-001", CheckStatus::Completed, None),
                ("SCP-ARITH-001", CheckStatus::Completed, None),
                ("SCP-AUTH-001", CheckStatus::Completed, None),
                ("SCP-AUTH-002", CheckStatus::Completed, None),
                ("SCP-STOR-001", CheckStatus::Completed, None),
            ]);

            let mut findings = Vec::new();
            if has_warning {
                findings.push(make_finding("SCP-SUP-001", Severity::Low, Method::Deterministic, FindingStatus::Active));
            }
            if has_review {
                findings.push(make_finding("SCP-AUTH-001", Severity::High, Method::Heuristic, FindingStatus::Active));
            }
            if has_block {
                findings.push(make_finding("SCP-SEC-001", Severity::Critical, Method::Deterministic, FindingStatus::Active));
            }

            let verdict = evaluate_verdict(&pol, &ledger, &findings, &BTreeSet::new());
            prop_assert_ne!(verdict.value, VerdictValue::Clear);
            if has_block {
                prop_assert_eq!(verdict.value, VerdictValue::Blocked);
            } else {
                prop_assert_eq!(verdict.value, VerdictValue::Incomplete);
            }
        }
    }
}
