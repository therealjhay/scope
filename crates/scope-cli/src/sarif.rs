//! SARIF 2.1.0 report renderer with coverage-ledger gap notifications (PRD P4-02).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use scope_core::model::{CheckStatus, ScanReport, Severity};
use serde::Serialize;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    results: Vec<SarifResult<'a>>,
    invocations: Vec<SarifInvocation>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'static str,
    version: &'a str,
    information_uri: &'static str,
    rules: Vec<SarifRuleDescriptor<'a>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleDescriptor<'a> {
    id: &'a str,
    short_description: SarifMessage<'a>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    level: &'static str,
    message: SarifMessageOwned,
    locations: Vec<SarifLocation<'a>>,
    partial_fingerprints: BTreeMap<&'static str, &'a str>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation<'a> {
    physical_location: SarifPhysicalLocation<'a>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation<'a> {
    artifact_location: SarifArtifactLocation<'a>,
    region: SarifRegion,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation<'a> {
    uri: &'a str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    start_column: usize,
    end_line: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: bool,
    tool_execution_notifications: Vec<SarifNotification>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifNotification {
    level: &'static str,
    message: SarifMessageOwned,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage<'a> {
    text: &'a str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessageOwned {
    text: String,
}

/// Renders a [`ScanReport`] as SARIF 2.1.0 JSON, reporting coverage ledger gaps as
/// `toolExecutionNotifications`.
///
/// # Errors
///
/// Returns `serde_json::Error` if serialization fails.
pub fn render_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    let mut rule_map: BTreeMap<&str, &str> = BTreeMap::new();
    for f in &report.findings {
        rule_map.entry(&f.rule_id).or_insert(&f.title);
    }

    let rules: Vec<SarifRuleDescriptor<'_>> = rule_map
        .into_iter()
        .map(|(id, title)| SarifRuleDescriptor {
            id,
            short_description: SarifMessage { text: title },
        })
        .collect();

    let results: Vec<SarifResult<'_>> = report
        .findings
        .iter()
        .map(|f| {
            let mut fps = BTreeMap::new();
            fps.insert("scopeFingerprint", f.id.as_str());
            SarifResult {
                rule_id: &f.rule_id,
                level: sarif_level(f.severity),
                message: SarifMessageOwned {
                    text: format!("{} Remediation: {}", f.description, f.remediation),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation { uri: &f.file },
                        region: SarifRegion {
                            start_line: f.line_start.max(1),
                            start_column: f.col_start.max(1),
                            end_line: f.line_end.max(1),
                        },
                    },
                }],
                partial_fingerprints: fps,
            }
        })
        .collect();

    let mut notifications = Vec::new();
    for check in &report.ledger.checks {
        if !matches!(
            check.status,
            CheckStatus::Completed | CheckStatus::NotApplicable
        ) {
            let reason = check.reason.as_deref().unwrap_or("did not complete");
            notifications.push(SarifNotification {
                level: if check.required { "error" } else { "warning" },
                message: SarifMessageOwned {
                    text: format!(
                        "Coverage ledger gap: check '{}' status={:?} ({reason})",
                        check.id, check.status
                    ),
                },
            });
        }
    }

    let skipped_total = report.ledger.skipped_files.len() + report.ledger.skipped_files_overflow;
    if skipped_total > 0 {
        notifications.push(SarifNotification {
            level: "note",
            message: SarifMessageOwned {
                text: format!(
                    "Coverage ledger: {skipped_total} file(s) not inspected; source/config coverage {:.1}%.",
                    report.ledger.coverage_pct
                ),
            },
        });
    }

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "SCOPE",
                    version: &report.scope_version,
                    information_uri: "https://github.com/therealjhay/scope",
                    rules,
                },
            },
            results,
            invocations: vec![SarifInvocation {
                execution_successful: !notifications.iter().any(|n| n.level == "error"),
                tool_execution_notifications: notifications,
            }],
        }],
    };

    let mut out = serde_json::to_string_pretty(&log)?;
    out.push('\n');
    Ok(out)
}

const fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::Low => "warning",
        Severity::Info => "note",
    }
}

#[cfg(test)]
mod tests {
    use scope_core::model::{
        CheckLedgerEntry, CoverageLedger, EcosystemInfo, EnvironmentInfo, InputInfo, InputKind,
        Method, PolicyInfo, Verdict, VerdictValue,
    };

    use super::*;

    #[test]
    fn sarif_output_includes_version_and_ledger_gap_notifications() {
        let (schema_version, scope_version, rules_version) = ScanReport::default_versions();
        let report = ScanReport {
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
            environment: EnvironmentInfo::current(),
            network_context: "none".to_owned(),
            ecosystem: EcosystemInfo::default(),
            ledger: CoverageLedger {
                checks: vec![CheckLedgerEntry {
                    id: "soroban.parse".to_owned(),
                    name: "Soroban parse".to_owned(),
                    method: Method::Deterministic,
                    required: true,
                    status: CheckStatus::Failed,
                    reason: Some("syntax error".to_owned()),
                    files_examined: 0,
                    findings_count: 0,
                    duration_ms: 0,
                }],
                total_seen: 1,
                inspected: 0,
                not_inspected: 1,
                by_class: vec![],
                excluded_dirs: vec![],
                skipped_files: vec![],
                skipped_files_overflow: 0,
                coverage_pct: 0.0,
            },
            findings: vec![],
            suppressed: vec![],
            overrides: vec![],
            verdict: Verdict {
                value: VerdictValue::Incomplete,
                reasons: vec!["soroban.parse failed".to_owned()],
            },
            limitations: ScanReport::default_limitations(),
        };

        let json = render_sarif(&report).ok();
        assert!(json.is_some());
        if let Some(s) = json {
            let parsed: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
            assert_eq!(
                parsed.get("version").and_then(serde_json::Value::as_str),
                Some("2.1.0")
            );
            let notifs = parsed
                .pointer("/runs/0/invocations/0/toolExecutionNotifications")
                .and_then(serde_json::Value::as_array)
                .map_or(0, Vec::len);
            assert_eq!(notifs, 1);
            assert_eq!(
                parsed
                    .pointer("/runs/0/invocations/0/executionSuccessful")
                    .and_then(serde_json::Value::as_bool),
                Some(false)
            );
        }
    }
}
