//! Baseline suppression loader and evaluator (`.scope-baseline.toml`, PRD section 7.4).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::Deserialize;
use thiserror::Error;

use crate::model::{
    Category, Confidence, Finding, FindingStatus, Method, Severity, SuppressionInfo,
};

/// Minimum required length for a suppression rationale (PRD section 7.4).
pub const MIN_REASON_LEN: usize = 10;

/// Errors returned when loading or validating `.scope-baseline.toml`.
#[derive(Debug, Error)]
pub enum BaselineError {
    /// Could not read the baseline file.
    #[error("failed to read baseline file '{path}': {source}")]
    Io {
        /// File path.
        path: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Invalid TOML syntax or unknown field.
    #[error("invalid baseline TOML: {0}")]
    Parse(#[from] toml::de::Error),
    /// Missing or too-short rationale (< 10 chars).
    #[error(
        "suppression for fingerprint '{fingerprint}' must have a reason of at least {MIN_REASON_LEN} characters"
    )]
    ReasonTooShort {
        /// Entry fingerprint.
        fingerprint: String,
    },
    /// Invalid `expires` date format (expected `YYYY-MM-DD`).
    #[error(
        "suppression for fingerprint '{fingerprint}' has invalid expires date '{value}' (expected YYYY-MM-DD)"
    )]
    InvalidExpires {
        /// Entry fingerprint.
        fingerprint: String,
        /// Invalid date string.
        value: String,
    },
}

/// Single `[[suppress]]` entry in `.scope-baseline.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressEntry {
    /// 16-hex-char finding fingerprint.
    pub fingerprint: String,
    /// Rule ID (e.g., `SCP-AUTH-001`).
    pub rule_id: String,
    /// Required human-written rationale (>= 10 characters).
    pub reason: String,
    /// Optional ISO-8601 expiration date (`YYYY-MM-DD`).
    #[serde(default)]
    pub expires: Option<String>,
}

/// Validated `.scope-baseline.toml` file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineFile {
    /// Suppression entries.
    #[serde(default)]
    pub suppress: Vec<SuppressEntry>,
}

impl BaselineFile {
    /// Loads and validates a baseline TOML file from disk.
    ///
    /// # Errors
    ///
    /// Returns [`BaselineError`] on I/O, TOML, or validation failure.
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let raw = fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses and validates a baseline TOML string.
    ///
    /// # Errors
    ///
    /// Returns [`BaselineError`] if any entry violates PRD section 7.4 rules.
    pub fn from_toml_str(raw: &str) -> Result<Self, BaselineError> {
        let parsed: Self = toml::from_str(raw)?;
        for entry in &parsed.suppress {
            if entry.reason.trim().len() < MIN_REASON_LEN {
                return Err(BaselineError::ReasonTooShort {
                    fingerprint: entry.fingerprint.clone(),
                });
            }
            if let Some(exp) = &entry.expires
                && !is_valid_iso_date(exp)
            {
                return Err(BaselineError::InvalidExpires {
                    fingerprint: entry.fingerprint.clone(),
                    value: exp.clone(),
                });
            }
        }
        Ok(parsed)
    }
}

/// Result of applying a baseline to a set of findings.
#[derive(Debug, Clone)]
pub struct BaselineOutcome {
    /// Findings remaining active (including any stale-suppression `Info` findings).
    pub active: Vec<Finding>,
    /// Findings suppressed by active, non-expired baseline entries.
    pub suppressed: Vec<Finding>,
}

/// Applies `baseline` against `findings` relative to `today_iso` (`YYYY-MM-DD`).
///
/// - Expired entries stop suppressing.
/// - Suppressed findings move to `suppressed` with `status = FindingStatus::Suppressed`.
/// - Unmatched non-expired entries emit an `Info` stale-suppression finding.
/// - Coverage ledger is never modified.
#[must_use]
pub fn apply_baseline(
    findings: Vec<Finding>,
    baseline: &BaselineFile,
    today_iso: &str,
) -> BaselineOutcome {
    let mut active = Vec::new();
    let mut suppressed = Vec::new();
    let mut matched_indices: BTreeSet<usize> = BTreeSet::new();

    for mut finding in findings {
        let matched = baseline.suppress.iter().enumerate().find(|(_, entry)| {
            entry.fingerprint == finding.id
                && entry.rule_id == finding.rule_id
                && entry.expires.as_deref().is_none_or(|exp| exp >= today_iso)
        });

        if let Some((idx, entry)) = matched {
            matched_indices.insert(idx);
            finding.status = FindingStatus::Suppressed;
            finding.suppression = Some(SuppressionInfo {
                reason: entry.reason.clone(),
                expires: entry.expires.clone(),
                baseline_fingerprint: entry.fingerprint.clone(),
            });
            suppressed.push(finding);
        } else {
            active.push(finding);
        }
    }

    // Emit info findings for stale (unmatched) non-expired suppressions.
    for (idx, entry) in baseline.suppress.iter().enumerate() {
        let is_expired = entry.expires.as_deref().is_some_and(|exp| exp < today_iso);
        if !matched_indices.contains(&idx) && !is_expired {
            let id = Finding::compute_fingerprint(
                "scope.baseline.stale",
                ".scope-baseline.toml",
                &entry.fingerprint,
                0,
            );
            active.push(Finding {
                id,
                rule_id: "scope.baseline.stale".to_owned(),
                title: "Stale baseline suppression entry".to_owned(),
                description: format!(
                    "Suppression for rule {} fingerprint '{}' matched no active finding.",
                    entry.rule_id, entry.fingerprint
                ),
                remediation: "Remove unused entries from .scope-baseline.toml.".to_owned(),
                category: Category::Config,
                severity: Severity::Info,
                confidence: Confidence::High,
                method: Method::Deterministic,
                file: ".scope-baseline.toml".to_owned(),
                line_start: 1,
                col_start: 1,
                line_end: 1,
                evidence: Some(format!("fingerprint = '{}'", entry.fingerprint)),
                references: Vec::new(),
                status: FindingStatus::Active,
                suppression: None,
            });
        }
    }

    active.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    suppressed.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

    BaselineOutcome { active, suppressed }
}

fn is_valid_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[8..10].iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_finding(rule_id: &str, fp: &str) -> Finding {
        Finding {
            id: fp.to_owned(),
            rule_id: rule_id.to_owned(),
            title: "t".to_owned(),
            description: "d".to_owned(),
            remediation: "r".to_owned(),
            category: Category::Auth,
            severity: Severity::High,
            confidence: Confidence::Medium,
            method: Method::Heuristic,
            file: "src/lib.rs".to_owned(),
            line_start: 5,
            col_start: 1,
            line_end: 5,
            evidence: Some("pub fn f()".to_owned()),
            references: vec![],
            status: FindingStatus::Active,
            suppression: None,
        }
    }

    #[test]
    fn rejects_short_reason_and_bad_date() {
        let short = "[[suppress]]\nfingerprint = 'aaaaaaaaaaaaaaaa'\nrule_id = 'SCP-AUTH-001'\nreason = 'too short'\n";
        assert!(matches!(
            BaselineFile::from_toml_str(short),
            Err(BaselineError::ReasonTooShort { .. })
        ));

        let bad_date = "[[suppress]]\nfingerprint = 'aaaaaaaaaaaaaaaa'\nrule_id = 'SCP-AUTH-001'\nreason = 'valid long rationale here'\nexpires = '2026/01/01'\n";
        assert!(matches!(
            BaselineFile::from_toml_str(bad_date),
            Err(BaselineError::InvalidExpires { .. })
        ));
    }

    #[test]
    fn handles_active_suppression_expiry_and_stale_entries() {
        let toml = r"
[[suppress]]
fingerprint = '1111111111111111'
rule_id = 'SCP-AUTH-001'
reason = 'intentionally permissionless deposit function'
expires = '2027-06-30'

[[suppress]]
fingerprint = '2222222222222222'
rule_id = 'SCP-AUTH-002'
reason = 'expired temporary exception for migration'
expires = '2025-01-01'

[[suppress]]
fingerprint = '3333333333333333'
rule_id = 'SCP-STOR-001'
reason = 'stale entry no longer matching any finding'
";
        let baseline = BaselineFile::from_toml_str(toml).ok();
        assert!(baseline.is_some());
        let Some(baseline) = baseline else { return };

        let findings = vec![
            sample_finding("SCP-AUTH-001", "1111111111111111"),
            sample_finding("SCP-AUTH-002", "2222222222222222"),
        ];

        let outcome = apply_baseline(findings, &baseline, "2026-12-23");
        assert_eq!(outcome.suppressed.len(), 1);
        assert_eq!(outcome.suppressed[0].status, FindingStatus::Suppressed);
        assert_eq!(outcome.suppressed[0].id, "1111111111111111");

        // Expired entry stays active + 1 stale info finding.
        assert_eq!(outcome.active.len(), 2);
        assert!(outcome.active.iter().any(|f| f.id == "2222222222222222"));
        assert!(
            outcome
                .active
                .iter()
                .any(|f| f.rule_id == "scope.baseline.stale" && f.severity == Severity::Info)
        );
    }
}
