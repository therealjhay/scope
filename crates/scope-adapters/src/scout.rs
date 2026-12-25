//! Optional `cargo-scout-audit` external adapter (PRD P5-01 / VERIFY-8).
//!
//! Disabled by default. Because `cargo-scout-audit` compiles target Rust crates (which can
//! execute `build.rs` and proc macros), it only runs when explicitly opted in via
//! `--enable-scout` and prints a clear disclosure to `stderr`.

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use scope_core::check::CheckExecution;
use scope_core::model::{
    Category, CheckStatus, Confidence, Finding, FindingStatus, Method, Severity,
};
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, sanitize_evidence, sanitize_path};
use serde::Deserialize;

/// Stable check identifier recorded in the coverage ledger.
pub const CHECK_ID: &str = "adapter.scout";

/// Rule ID assigned to findings ingested from `cargo-scout-audit`.
pub const RULE_ID: &str = "SCP-SCOUT-001";

/// Default maximum stdout size read from `cargo-scout-audit` (8 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// Default wall-clock timeout for `cargo-scout-audit` execution (120 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// Configuration for invoking the optional Scout adapter.
#[derive(Debug, Clone)]
pub struct ScoutOptions {
    /// Whether the user explicitly opted in (`--enable-scout`).
    pub enabled: bool,
    /// Binary name or path (defaults to `"cargo-scout-audit"`).
    pub binary: String,
    /// Wall-clock timeout for subprocess execution.
    pub timeout: Duration,
    /// Maximum stdout bytes accepted from the subprocess.
    pub max_output_bytes: usize,
    /// Deterministic mode (`duration_ms = 0`).
    pub deterministic: bool,
}

impl Default for ScoutOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: "cargo-scout-audit".to_owned(),
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            deterministic: false,
        }
    }
}

/// Output of running the optional Scout adapter.
#[derive(Debug)]
pub struct ScoutRunOutput {
    /// Ledger execution record for `adapter.scout`.
    pub execution: CheckExecution,
    /// Normalized findings tagged with `Method::Scanner`.
    pub findings: Vec<Finding>,
    /// Detected `cargo-scout-audit` version, if installed.
    pub version: Option<String>,
}

/// Probes `binary --version` without invoking a shell.
#[must_use]
pub fn detect_scout_version(binary: &str) -> Option<String> {
    let output = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let line = text.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_owned())
    }
}

/// Executes the optional `cargo-scout-audit` adapter against `target`.
#[must_use]
pub fn run_scout_adapter(target: &Path, is_dir: bool, opts: &ScoutOptions) -> ScoutRunOutput {
    if !opts.enabled {
        return ScoutRunOutput {
            execution: make_exec(
                CheckStatus::Disabled,
                Some(
                    "optional Scout adapter disabled by default (pass --enable-scout to opt in)"
                        .to_owned(),
                ),
                0,
                0,
            ),
            findings: Vec::new(),
            version: None,
        };
    }

    if !is_dir {
        return ScoutRunOutput {
            execution: make_exec(
                CheckStatus::NotApplicable,
                Some("Scout requires a directory target (not a .zip archive)".to_owned()),
                0,
                0,
            ),
            findings: Vec::new(),
            version: None,
        };
    }

    let version = detect_scout_version(&opts.binary);
    if version.is_none() {
        return ScoutRunOutput {
            execution: make_exec(
                CheckStatus::Unavailable,
                Some(format!(
                    "optional scanner binary '{}' not found on PATH",
                    opts.binary
                )),
                0,
                0,
            ),
            findings: Vec::new(),
            version: None,
        };
    }

    let start = Instant::now();
    let spawn_res = Command::new(&opts.binary)
        .args(["scout-audit", "--output-format", "sarif"])
        .current_dir(target)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let child = match spawn_res {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return ScoutRunOutput {
                execution: make_exec(
                    CheckStatus::Unavailable,
                    Some(format!(
                        "optional scanner binary '{}' not found on PATH",
                        opts.binary
                    )),
                    0,
                    0,
                ),
                findings: Vec::new(),
                version: None,
            };
        }
        Err(err) => {
            return ScoutRunOutput {
                execution: make_exec(
                    CheckStatus::Failed,
                    Some(format!("failed to launch '{}': {err}", opts.binary)),
                    0,
                    0,
                ),
                findings: Vec::new(),
                version,
            };
        }
    };

    collect_scout_child(child, opts, start, version)
}

fn collect_scout_child(
    mut child: std::process::Child,
    opts: &ScoutOptions,
    start: Instant,
    version: Option<String>,
) -> ScoutRunOutput {
    let Some(mut stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return ScoutRunOutput {
            execution: make_exec(
                CheckStatus::Failed,
                Some("failed to capture cargo-scout-audit stdout".to_owned()),
                0,
                0,
            ),
            findings: Vec::new(),
            version,
        };
    };

    let max_bytes = opts.max_output_bytes;
    let reader_handle = std::thread::spawn(move || read_bounded(&mut stdout_pipe, max_bytes));

    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => {
                if start.elapsed() >= opts.timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("cargo-scout-audit exceeded execution timeout".to_owned());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("error waiting for cargo-scout-audit: {err}"));
            }
        }
    };

    let duration_ms = if opts.deterministic {
        0
    } else {
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
    };

    let status = match exit_status {
        Ok(s) => s,
        Err(msg) => {
            let _ = reader_handle.join();
            return ScoutRunOutput {
                execution: make_exec(CheckStatus::Failed, Some(msg), 0, duration_ms),
                findings: Vec::new(),
                version,
            };
        }
    };

    let raw_bytes = match reader_handle.join() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(msg)) => {
            return ScoutRunOutput {
                execution: make_exec(CheckStatus::Failed, Some(msg), 0, duration_ms),
                findings: Vec::new(),
                version,
            };
        }
        Err(_) => {
            return ScoutRunOutput {
                execution: make_exec(
                    CheckStatus::Failed,
                    Some("stdout reader thread panicked".to_owned()),
                    0,
                    duration_ms,
                ),
                findings: Vec::new(),
                version,
            };
        }
    };

    finalize_scout_output(status, &raw_bytes, duration_ms, version)
}

fn finalize_scout_output(
    status: std::process::ExitStatus,
    raw_bytes: &[u8],
    duration_ms: u64,
    version: Option<String>,
) -> ScoutRunOutput {
    let raw_text = String::from_utf8_lossy(raw_bytes);
    if !status.success() && raw_text.trim().is_empty() {
        return ScoutRunOutput {
            execution: make_exec(
                CheckStatus::Failed,
                Some(format!(
                    "cargo-scout-audit exited with code {}",
                    status.code().unwrap_or(-1)
                )),
                0,
                duration_ms,
            ),
            findings: Vec::new(),
            version,
        };
    }

    match parse_scout_sarif(raw_text.trim()) {
        Ok(findings) => {
            let count = findings.len();
            ScoutRunOutput {
                execution: make_exec(CheckStatus::Completed, version.clone(), count, duration_ms),
                findings,
                version,
            }
        }
        Err(err) => ScoutRunOutput {
            execution: make_exec(
                CheckStatus::Failed,
                Some(format!("failed to parse Scout SARIF output: {err}")),
                0,
                duration_ms,
            ),
            findings: Vec::new(),
            version,
        },
    }
}

fn read_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading cargo-scout-audit stdout: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "cargo-scout-audit output exceeded limit of {max_bytes} bytes"
        ));
    }
    Ok(buf)
}

fn make_exec(
    status: CheckStatus,
    reason: Option<String>,
    findings_count: usize,
    duration_ms: u64,
) -> CheckExecution {
    CheckExecution {
        id: CHECK_ID.to_owned(),
        name: "Optional Scout (cargo-scout-audit) detector suite".to_owned(),
        method: Method::Scanner,
        status,
        reason,
        files_examined: Vec::new(),
        findings_count,
        duration_ms,
        needs_human: false,
    }
}

#[derive(Debug, Deserialize)]
struct SarifDoc {
    #[serde(default)]
    runs: Vec<SarifRun>,
}

#[derive(Debug, Deserialize)]
struct SarifRun {
    #[serde(default)]
    results: Vec<SarifResult>,
}

#[derive(Debug, Deserialize)]
struct SarifResult {
    #[serde(rename = "ruleId", default)]
    rule_id: String,
    #[serde(default)]
    level: String,
    #[serde(default)]
    message: SarifMessage,
    #[serde(default)]
    locations: Vec<SarifLocation>,
}

#[derive(Debug, Default, Deserialize)]
struct SarifMessage {
    #[serde(default)]
    text: String,
}

#[derive(Debug, Deserialize)]
struct SarifLocation {
    #[serde(rename = "physicalLocation", default)]
    physical_location: Option<SarifPhysicalLocation>,
}

#[derive(Debug, Deserialize)]
struct SarifPhysicalLocation {
    #[serde(rename = "artifactLocation", default)]
    artifact_location: Option<SarifArtifactLocation>,
    #[serde(default)]
    region: Option<SarifRegion>,
}

#[derive(Debug, Deserialize)]
struct SarifArtifactLocation {
    #[serde(default)]
    uri: String,
}

#[derive(Debug, Deserialize)]
struct SarifRegion {
    #[serde(rename = "startLine", default)]
    start_line: usize,
    #[serde(rename = "startColumn", default)]
    start_column: usize,
}

/// Parses SARIF 2.1.0 output from `cargo-scout-audit` into Schema v1 [`Finding`] records.
///
/// # Errors
///
/// Returns an error message if `raw` is not valid SARIF JSON.
pub fn parse_scout_sarif(raw: &str) -> Result<Vec<Finding>, String> {
    let doc: SarifDoc = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let mut findings = Vec::new();

    for run in doc.runs {
        for (idx, res) in run.results.into_iter().enumerate() {
            let scout_rule = if res.rule_id.is_empty() {
                "scout-detector".to_owned()
            } else {
                res.rule_id
            };
            let (file, line, col) = extract_location(&res.locations);
            let severity = match res.level.to_ascii_lowercase().as_str() {
                "error" => Severity::High,
                "warning" => Severity::Medium,
                _ => Severity::Low,
            };
            let msg = if res.message.text.is_empty() {
                format!("Scout detector `{scout_rule}` reported a potential issue")
            } else {
                res.message.text
            };
            let ev = sanitize_evidence(&format!("{scout_rule}: {msg}"), MAX_EVIDENCE_CHARS);
            findings.push(Finding {
                id: Finding::compute_fingerprint(RULE_ID, &file, &scout_rule, idx),
                rule_id: RULE_ID.to_owned(),
                title: format!("Scout finding: {scout_rule}"),
                description: msg,
                remediation: format!(
                    "Review the Soroban contract code flagged by Scout detector `{scout_rule}`."
                ),
                category: Category::Auth,
                severity,
                confidence: Confidence::Medium,
                method: Method::Scanner,
                file,
                line_start: line,
                col_start: col,
                line_end: line,
                evidence: Some(ev),
                references: vec!["https://github.com/CoinFabrik/scout-soroban".to_owned()],
                status: FindingStatus::Active,
                suppression: None,
            });
        }
    }

    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    Ok(findings)
}

fn extract_location(locations: &[SarifLocation]) -> (String, usize, usize) {
    let Some(phys) = locations.first().and_then(|l| l.physical_location.as_ref()) else {
        return ("Cargo.toml".to_owned(), 1, 1);
    };
    let uri = phys
        .artifact_location
        .as_ref()
        .map_or("Cargo.toml", |a| a.uri.as_str());
    let cleaned = uri.replace('\\', "/");
    let trimmed = cleaned.trim_start_matches("./");
    let file = if trimmed.is_empty() {
        "Cargo.toml".to_owned()
    } else {
        sanitize_path(trimmed)
    };
    let line = phys.region.as_ref().map_or(1, |r| r.start_line.max(1));
    let col = phys.region.as_ref().map_or(1, |r| r.start_column.max(1));
    (file, line, col)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_by_default_returns_disabled_status() {
        let out = run_scout_adapter(Path::new("."), true, &ScoutOptions::default());
        assert_eq!(out.execution.status, CheckStatus::Disabled);
        assert_eq!(out.findings.len(), 0);
    }

    #[test]
    fn non_directory_returns_not_applicable() {
        let opts = ScoutOptions {
            enabled: true,
            ..ScoutOptions::default()
        };
        let out = run_scout_adapter(Path::new("proj.zip"), false, &opts);
        assert_eq!(out.execution.status, CheckStatus::NotApplicable);
    }

    #[test]
    fn missing_binary_returns_unavailable() {
        let opts = ScoutOptions {
            enabled: true,
            binary: "definitely-nonexistent-scout-binary-99999".to_owned(),
            ..ScoutOptions::default()
        };
        let out = run_scout_adapter(Path::new("."), true, &opts);
        assert_eq!(out.execution.status, CheckStatus::Unavailable);
    }

    #[test]
    fn parses_scout_sarif_into_scanner_findings() {
        let sample = r#"{
          "version": "2.1.0",
          "runs": [
            {
              "results": [
                {
                  "ruleId": "integer-overflow-or-underflow",
                  "level": "error",
                  "message": { "text": "Potential integer overflow in transfer" },
                  "locations": [
                    {
                      "physicalLocation": {
                        "artifactLocation": { "uri": "src/lib.rs" },
                        "region": { "startLine": 42, "startColumn": 9 }
                      }
                    }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_scout_sarif(sample).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].method, Method::Scanner);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].file, "src/lib.rs");
        assert_eq!(findings[0].line_start, 42);
    }

    #[test]
    fn rejects_malformed_sarif() {
        assert!(parse_scout_sarif("{bad").is_err());
    }
}
