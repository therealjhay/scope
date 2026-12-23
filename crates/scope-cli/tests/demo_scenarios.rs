//! End-to-end tests for PRD section 13.4 Demo Scenarios S1 through S6 (P2-10).

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::tempdir;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scope_cmd() -> Command {
    match Command::cargo_bin("scope") {
        Ok(c) => c,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            Command::new("scope")
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    assert!(fs::create_dir_all(dst).is_ok());
    let Ok(entries) = fs::read_dir(src) else {
        return;
    };
    for entry in entries.flatten() {
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if from.is_dir() {
            copy_dir_recursive(&from, &to);
        } else {
            assert!(fs::copy(&from, &to).is_ok());
        }
    }
}

#[test]
fn s1_vulnerable_vault_is_blocked_exit_2_with_no_secret_leak() {
    let vault = workspace_root().join("demo/vulnerable-vault");
    let raw_env = fs::read_to_string(vault.join("config/dev.env")).unwrap_or_default();
    let seed = raw_env
        .lines()
        .find_map(|l| l.strip_prefix("STELLAR_SIGNER_SEED="))
        .unwrap_or_default();
    assert_eq!(seed.len(), 56);

    let out = scope_cmd()
        .args(["scan", vault.to_string_lossy().as_ref()])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("VERDICT: BLOCKED"))
        .stdout(predicate::str::contains("SCP-SEC-001"))
        .get_output()
        .stdout
        .clone();

    let text = String::from_utf8_lossy(&out);
    assert!(!text.contains(seed));
    assert!(!text.contains(&seed[1..]));
}

#[test]
fn s2_vulnerable_vault_without_seed_is_review_required_exit_0_and_ci_exit_4() {
    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    let vault = tmp.path().join("vault");
    copy_dir_recursive(&workspace_root().join("demo/vulnerable-vault"), &vault);
    assert!(fs::remove_file(vault.join("config/dev.env")).is_ok());

    scope_cmd()
        .args(["scan", vault.to_string_lossy().as_ref()])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("VERDICT: REVIEW_REQUIRED"));

    scope_cmd()
        .args(["scan", vault.to_string_lossy().as_ref(), "--policy", "ci"])
        .assert()
        .code(4)
        .stdout(predicate::str::contains("VERDICT: REVIEW_REQUIRED"));
}

#[test]
fn s3_baseline_suppressing_review_findings_yields_warning_exit_0() {
    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    let vault = tmp.path().join("vault");
    copy_dir_recursive(&workspace_root().join("demo/vulnerable-vault"), &vault);
    assert!(fs::remove_file(vault.join("config/dev.env")).is_ok());

    // First scan as JSON to collect the exact fingerprints of heuristic high findings.
    let json_bytes = scope_cmd()
        .args(["scan", vault.to_string_lossy().as_ref(), "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let report: serde_json::Value = match serde_json::from_slice(&json_bytes) {
        Ok(v) => v,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            return;
        }
    };

    let mut baseline_toml = String::new();
    if let Some(findings) = report.get("findings").and_then(serde_json::Value::as_array) {
        for f in findings {
            if f.get("severity").and_then(serde_json::Value::as_str) == Some("high") {
                let fp = f
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let rid = f
                    .get("rule_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                let _ = write!(
                    baseline_toml,
                    "[[suppress]]\nfingerprint = '{fp}'\nrule_id = '{rid}'\nreason = 'reviewed in S3 demo baseline scenario'\n\n"
                );
            }
        }
    }

    assert!(fs::write(vault.join(".scope-baseline.toml"), baseline_toml).is_ok());

    let res_out = scope_cmd()
        .args(["scan", vault.to_string_lossy().as_ref(), "--format", "json"])
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let suppressed_report: serde_json::Value = match serde_json::from_slice(&res_out) {
        Ok(v) => v,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            return;
        }
    };
    assert_eq!(
        suppressed_report
            .pointer("/verdict/value")
            .and_then(serde_json::Value::as_str),
        Some("WARNING")
    );
    let suppressed_count = suppressed_report
        .get("suppressed")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    assert!(suppressed_count >= 2);
}

#[test]
fn s4_fixed_vault_is_clear_exit_0() {
    let fixed = workspace_root().join("demo/fixed-vault");
    scope_cmd()
        .args(["scan", fixed.to_string_lossy().as_ref()])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("VERDICT: CLEAR"))
        .stdout(predicate::str::contains(
            "It does not mean the project is safe.",
        ));
}

#[test]
fn s5_fixed_vault_with_syntax_error_is_incomplete_exit_3() {
    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    let broken = tmp.path().join("fixed-broken");
    copy_dir_recursive(&workspace_root().join("demo/fixed-vault"), &broken);
    assert!(fs::write(broken.join("src/broken.rs"), "pub fn bad( {\n").is_ok());

    scope_cmd()
        .args(["scan", broken.to_string_lossy().as_ref()])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("VERDICT: INCOMPLETE"))
        .stdout(predicate::str::contains("soroban.parse"));
}

#[test]
fn s6_invalid_flag_exits_1_with_no_verdict() {
    scope_cmd()
        .args(["scan", "--definitely-not-a-valid-flag"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("VERDICT:").not());
}
