//! Optional `osv-scanner` external adapter (PRD P4-04).
//!
//! Invokes `osv-scanner` directly via `std::process::Command` (never through a shell),
//! enforces wall-clock timeout and output-size bounds, and maps discovered vulnerabilities
//! into Schema v1 [`Finding`] records with [`Method::Scanner`].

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
pub const CHECK_ID: &str = "adapter.osv";

/// Rule ID assigned to findings produced by `osv-scanner`.
pub const RULE_ID: &str = "SCP-OSV-001";

/// Default maximum stdout size read from `osv-scanner` (8 MiB).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

/// Default wall-clock timeout for `osv-scanner` execution (60 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// Configuration for invoking the optional OSV-Scanner adapter.
#[derive(Debug, Clone)]
pub struct OsvOptions {
    /// Whether the user explicitly opted in (`--enable-osv`).
    pub enabled: bool,
    /// Binary name or path (defaults to `"osv-scanner"`).
    pub binary: String,
    /// Wall-clock timeout for subprocess execution.
    pub timeout: Duration,
    /// Maximum stdout bytes accepted from the subprocess.
    pub max_output_bytes: usize,
    /// Deterministic mode (`duration_ms = 0`).
    pub deterministic: bool,
}

impl Default for OsvOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: "osv-scanner".to_owned(),
            timeout: DEFAULT_TIMEOUT,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            deterministic: false,
        }
    }
}

/// Output of running the optional OSV-Scanner adapter.
#[derive(Debug)]
pub struct OsvRunOutput {
    /// Ledger execution record for `adapter.osv`.
    pub execution: CheckExecution,
    /// Normalized findings tagged with `Method::Scanner`.
    pub findings: Vec<Finding>,
    /// Detected `osv-scanner` version, if the binary is installed.
    pub version: Option<String>,
}

/// Probes `binary --version` without invoking a shell and returns the parsed version string.
#[must_use]
pub fn detect_osv_version(binary: &str) -> Option<String> {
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
    let first_line = text.lines().next()?.trim();
    if let Some(rest) = first_line.strip_prefix("osv-scanner version:") {
        Some(rest.trim().to_owned())
    } else if first_line.is_empty() {
        None
    } else {
        Some(first_line.to_owned())
    }
}

/// Executes the optional OSV-Scanner adapter against `target`.
#[must_use]
pub fn run_osv_adapter(target: &Path, is_dir: bool, opts: &OsvOptions) -> OsvRunOutput {
    if !opts.enabled {
        return OsvRunOutput {
            execution: make_exec(
                CheckStatus::Disabled,
                Some(
                    "optional OSV-Scanner adapter disabled by default (pass --enable-osv)"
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
        return OsvRunOutput {
            execution: make_exec(
                CheckStatus::NotApplicable,
                Some("OSV-Scanner requires a directory target (not a .zip archive)".to_owned()),
                0,
                0,
            ),
            findings: Vec::new(),
            version: None,
        };
    }

    let version = detect_osv_version(&opts.binary);
    if version.is_none() {
        return OsvRunOutput {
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
        .args(["scan", "source", "--format", "json", "--recursive"])
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();

    let child = match spawn_res {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return OsvRunOutput {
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
            return OsvRunOutput {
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

    collect_osv_child(child, target, opts, start, version)
}

fn collect_osv_child(
    mut child: std::process::Child,
    target: &Path,
    opts: &OsvOptions,
    start: Instant,
    version: Option<String>,
) -> OsvRunOutput {
    let Some(mut stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return OsvRunOutput {
            execution: make_exec(
                CheckStatus::Failed,
                Some("failed to capture osv-scanner stdout".to_owned()),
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
                    break Err("osv-scanner exceeded execution timeout".to_owned());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("error waiting for osv-scanner: {err}"));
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
            return OsvRunOutput {
                execution: make_exec(CheckStatus::Failed, Some(msg), 0, duration_ms),
                findings: Vec::new(),
                version,
            };
        }
    };

    let raw_bytes = match reader_handle.join() {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(msg)) => {
            return OsvRunOutput {
                execution: make_exec(CheckStatus::Failed, Some(msg), 0, duration_ms),
                findings: Vec::new(),
                version,
            };
        }
        Err(_) => {
            return OsvRunOutput {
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

    finalize_osv_output(
        status.code().unwrap_or(-1),
        &raw_bytes,
        target,
        duration_ms,
        version,
    )
}

fn finalize_osv_output(
    code: i32,
    raw_bytes: &[u8],
    target: &Path,
    duration_ms: u64,
    version: Option<String>,
) -> OsvRunOutput {
    let raw_text = String::from_utf8_lossy(raw_bytes);
    let trimmed = raw_text.trim();

    // osv-scanner exits 0 (clean), 1 (vulns found), or 128 (no packages found).
    if trimmed.is_empty() && matches!(code, 0 | 128) {
        return OsvRunOutput {
            execution: make_exec(
                CheckStatus::Completed,
                version.as_ref().map(|v| format!("osv-scanner {v}")),
                0,
                duration_ms,
            ),
            findings: Vec::new(),
            version,
        };
    }

    if !matches!(code, 0 | 1 | 128) {
        return OsvRunOutput {
            execution: make_exec(
                CheckStatus::Failed,
                Some(format!("osv-scanner exited with unexpected code {code}")),
                0,
                duration_ms,
            ),
            findings: Vec::new(),
            version,
        };
    }

    match parse_osv_json(trimmed, target) {
        Ok(findings) => {
            let count = findings.len();
            OsvRunOutput {
                execution: make_exec(
                    CheckStatus::Completed,
                    version.as_ref().map(|v| format!("osv-scanner {v}")),
                    count,
                    duration_ms,
                ),
                findings,
                version,
            }
        }
        Err(err) => OsvRunOutput {
            execution: make_exec(
                CheckStatus::Failed,
                Some(format!("failed to parse osv-scanner JSON: {err}")),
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
        .map_err(|e| format!("failed reading osv-scanner stdout: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "osv-scanner output exceeded limit of {max_bytes} bytes"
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
        name: "Optional OSV-Scanner vulnerability lookup".to_owned(),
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
struct OsvReport {
    #[serde(default)]
    results: Vec<OsvSourceResult>,
}

#[derive(Debug, Deserialize)]
struct OsvSourceResult {
    #[serde(default)]
    source: OsvSource,
    #[serde(default)]
    packages: Vec<OsvPackageResult>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvSource {
    #[serde(default)]
    path: String,
}

#[derive(Debug, Deserialize)]
struct OsvPackageResult {
    #[serde(default)]
    package: OsvPackage,
    #[serde(default)]
    vulnerabilities: Vec<OsvVulnerability>,
}

#[derive(Debug, Default, Deserialize)]
struct OsvPackage {
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    ecosystem: String,
}

#[derive(Debug, Deserialize)]
struct OsvVulnerability {
    id: String,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    database_specific: Option<OsvDatabaseSpecific>,
}

#[derive(Debug, Deserialize)]
struct OsvDatabaseSpecific {
    #[serde(default)]
    severity: Option<String>,
}

/// Parses `osv-scanner --format json` output into normalized Schema v1 [`Finding`] records.
///
/// # Errors
///
/// Returns an error message if `raw` is not valid OSV JSON.
pub fn parse_osv_json(raw: &str, scan_root: &Path) -> Result<Vec<Finding>, String> {
    let parsed: OsvReport = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    let mut findings = Vec::new();

    for res in parsed.results {
        let rel_path = normalize_source_path(&res.source.path, scan_root);
        for pkg_res in res.packages {
            let pkg = &pkg_res.package;
            for vuln in pkg_res.vulnerabilities {
                let severity = map_severity(
                    vuln.database_specific
                        .as_ref()
                        .and_then(|d| d.severity.as_deref()),
                );
                let pkg_label = if pkg.version.is_empty() {
                    pkg.name.clone()
                } else {
                    format!("{}@{}", pkg.name, pkg.version)
                };
                let key = format!("{pkg_label}:{}", vuln.id);
                let summary_text = if vuln.summary.is_empty() {
                    format!("Known vulnerability {} in {}", vuln.id, pkg_label)
                } else {
                    format!("{} ({pkg_label}): {}", vuln.id, vuln.summary)
                };
                let evidence = sanitize_evidence(&summary_text, MAX_EVIDENCE_CHARS);
                findings.push(Finding {
                    id: Finding::compute_fingerprint(RULE_ID, &rel_path, &key, 0),
                    rule_id: RULE_ID.to_owned(),
                    title: format!("Known dependency vulnerability: {}", vuln.id),
                    description: format!(
                        "OSV-Scanner reported {} for {} package `{pkg_label}`: {}",
                        vuln.id,
                        if pkg.ecosystem.is_empty() {
                            "dependency"
                        } else {
                            &pkg.ecosystem
                        },
                        if vuln.summary.is_empty() {
                            "see advisory reference for details"
                        } else {
                            &vuln.summary
                        }
                    ),
                    remediation: format!(
                        "Upgrade `{}` to a patched version per advisory {}.",
                        pkg.name, vuln.id
                    ),
                    category: Category::SupplyChain,
                    severity,
                    confidence: Confidence::High,
                    method: Method::Scanner,
                    file: rel_path.clone(),
                    line_start: 1,
                    col_start: 1,
                    line_end: 1,
                    evidence: Some(evidence),
                    references: vec![format!("https://osv.dev/vulnerability/{}", vuln.id)],
                    status: FindingStatus::Active,
                    suppression: None,
                });
            }
        }
    }

    findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    Ok(findings)
}

fn normalize_source_path(source_path: &str, scan_root: &Path) -> String {
    let p = Path::new(source_path);
    let rel = p
        .strip_prefix(scan_root)
        .ok()
        .and_then(|r| r.to_str())
        .unwrap_or(source_path);
    let cleaned = rel.replace('\\', "/");
    let trimmed = cleaned.trim_start_matches("./");
    if trimmed.is_empty() {
        "Cargo.lock".to_owned()
    } else {
        sanitize_path(trimmed)
    }
}

fn map_severity(raw: Option<&str>) -> Severity {
    match raw.map(str::to_ascii_uppercase).as_deref() {
        Some("CRITICAL") => Severity::Critical,
        Some("HIGH") => Severity::High,
        Some("LOW") => Severity::Low,
        _ => Severity::Medium,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_by_default_returns_disabled_status() {
        let out = run_osv_adapter(Path::new("."), true, &OsvOptions::default());
        assert_eq!(out.execution.status, CheckStatus::Disabled);
        assert_eq!(out.findings.len(), 0);
    }

    #[test]
    fn non_directory_target_returns_not_applicable() {
        let opts = OsvOptions {
            enabled: true,
            ..OsvOptions::default()
        };
        let out = run_osv_adapter(Path::new("archive.zip"), false, &opts);
        assert_eq!(out.execution.status, CheckStatus::NotApplicable);
        assert_eq!(out.findings.len(), 0);
    }

    #[test]
    fn missing_binary_returns_unavailable() {
        let opts = OsvOptions {
            enabled: true,
            binary: "definitely-nonexistent-osv-binary-12345".to_owned(),
            ..OsvOptions::default()
        };
        let out = run_osv_adapter(Path::new("."), true, &opts);
        assert_eq!(out.execution.status, CheckStatus::Unavailable);
        assert_eq!(out.findings.len(), 0);
    }

    #[test]
    fn parses_osv_json_into_scanner_findings() {
        let sample = r#"{
          "results": [
            {
              "source": { "path": "/tmp/proj/Cargo.lock", "type": "lockfile" },
              "packages": [
                {
                  "package": { "name": "example-crate", "version": "0.1.0", "ecosystem": "crates.io" },
                  "vulnerabilities": [
                    {
                      "id": "RUSTSEC-2025-0001",
                      "summary": "Buffer handling issue in example-crate",
                      "database_specific": { "severity": "HIGH" }
                    }
                  ]
                }
              ]
            }
          ]
        }"#;

        let findings = parse_osv_json(sample, Path::new("/tmp/proj")).unwrap_or_default();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, RULE_ID);
        assert_eq!(findings[0].method, Method::Scanner);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].file, "Cargo.lock");
        assert!(findings[0].references[0].contains("RUSTSEC-2025-0001"));
    }

    #[test]
    fn rejects_malformed_json() {
        assert!(parse_osv_json("{not valid", Path::new(".")).is_err());
    }
}
