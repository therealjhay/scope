//! End-to-end CLI tests covering P1-08 (T1-T5), P1-09, P1-11, and P1-12 (determinism).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use scope_core::strkey::{ED25519_SECRET_SEED_VERSION_BYTE, crc16_xmodem};
use tempfile::tempdir;

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn synthetic_secret_seed(payload: &[u8; 32]) -> String {
    let mut raw = [0u8; 35];
    raw[0] = ED25519_SECRET_SEED_VERSION_BYTE;
    raw[1..33].copy_from_slice(payload);
    let crc = crc16_xmodem(&raw[..33]).to_le_bytes();
    raw[33] = crc[0];
    raw[34] = crc[1];
    let mut out = String::with_capacity(56);
    for g in 0..7 {
        let b = &raw[g * 5..g * 5 + 5];
        let idx = [
            b[0] >> 3,
            ((b[0] & 0x07) << 2) | (b[1] >> 6),
            (b[1] >> 1) & 0x1f,
            ((b[1] & 0x01) << 4) | (b[2] >> 4),
            ((b[2] & 0x0f) << 1) | (b[3] >> 7),
            (b[3] >> 2) & 0x1f,
            ((b[3] & 0x03) << 3) | (b[4] >> 5),
            b[4] & 0x1f,
        ];
        for v in idx {
            out.push(char::from(BASE32[usize::from(v)]));
        }
    }
    out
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

fn validate_schema(json_bytes: &[u8]) {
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
    let report_val: serde_json::Value = match serde_json::from_slice(json_bytes) {
        Ok(v) => v,
        Err(err) => {
            assert_eq!(err.to_string(), "");
            return;
        }
    };
    let errs: Vec<String> = validator
        .iter_errors(&report_val)
        .map(|e| e.to_string())
        .collect();
    assert!(errs.is_empty(), "schema validation errors: {errs:?}");
}

#[test]
fn t1_version_doctor_rules_list_and_t4_init_overwrite_guard() {
    scope_cmd()
        .args(["version", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"schema_version\": \"1\""));

    scope_cmd()
        .arg("doctor")
        .assert()
        .success()
        .stdout(predicate::str::contains("network:          none"));

    scope_cmd()
        .args(["rules", "list", "--format", "json"])
        .assert()
        .success()
        .stdout(predicate::str::contains("SCP-SEC-001"));

    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    scope_cmd()
        .current_dir(tmp.path())
        .arg("init")
        .assert()
        .success()
        .stdout(predicate::str::contains("scope.toml"));

    // T4: never overwrite without --force.
    scope_cmd()
        .current_dir(tmp.path())
        .arg("init")
        .assert()
        .code(1);

    scope_cmd()
        .current_dir(tmp.path())
        .args(["init", "--force"])
        .assert()
        .success();
}

#[test]
fn t3_argument_parse_errors_exit_1_not_2() {
    scope_cmd()
        .args(["scan", "--no-such-flag"])
        .assert()
        .code(1);

    scope_cmd().arg("unknown-subcommand").assert().code(1);
}

#[test]
fn t2_verdicts_exit_codes_t5_atomic_output_and_schema_validation() {
    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    // Clean project -> CLEAR (exit 0)
    let clean = tmp.path().join("clean");
    assert!(fs::create_dir_all(&clean).is_ok());
    assert!(fs::write(clean.join("README.md"), "# Clean\n").is_ok());

    let out_file = tmp.path().join("clean.json");
    scope_cmd()
        .args([
            "scan",
            clean.to_string_lossy().as_ref(),
            "--format",
            "json",
            "--output",
            out_file.to_string_lossy().as_ref(),
        ])
        .assert()
        .code(0)
        .stdout(predicate::str::contains("VERDICT: CLEAR"));

    let bytes = fs::read(&out_file).unwrap_or_default();
    validate_schema(&bytes);

    // Blocked project (synthetic secret seed) -> BLOCKED (exit 2) and zero raw secret in output.
    let blocked = tmp.path().join("blocked");
    assert!(fs::create_dir_all(&blocked).is_ok());
    let seed = synthetic_secret_seed(&[0x55; 32]);
    assert!(fs::write(blocked.join("dev.env"), format!("SEED={seed}\n")).is_ok());

    let blocked_out = scope_cmd()
        .args([
            "scan",
            blocked.to_string_lossy().as_ref(),
            "--format",
            "json",
        ])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    validate_schema(&blocked_out);
    let blocked_str = String::from_utf8_lossy(&blocked_out);
    assert!(!blocked_str.contains(&seed));
    assert!(!blocked_str.contains(&seed[1..]));

    // Incomplete project (max_files=1 exceeded) -> INCOMPLETE (exit 3).
    let inc = tmp.path().join("incomplete");
    assert!(fs::create_dir_all(&inc).is_ok());
    assert!(fs::write(inc.join("a.txt"), "a").is_ok());
    assert!(fs::write(inc.join("b.txt"), "b").is_ok());

    scope_cmd()
        .args(["scan", inc.to_string_lossy().as_ref(), "--max-files", "1"])
        .assert()
        .code(3)
        .stdout(predicate::str::contains("VERDICT: INCOMPLETE"));
}

#[test]
fn p1_12_deterministic_mode_is_byte_identical_across_thread_counts() {
    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    let proj = tmp.path().join("det");
    assert!(fs::create_dir_all(&proj).is_ok());
    assert!(
        fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"x\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n"
        )
        .is_ok()
    );
    assert!(fs::write(proj.join("notes.txt"), "hello\n").is_ok());

    let run_with_threads = |threads: &str| -> Vec<u8> {
        scope_cmd()
            .env("SCOPE_DETERMINISTIC", "1")
            .args([
                "scan",
                proj.to_string_lossy().as_ref(),
                "--format",
                "json",
                "--threads",
                threads,
            ])
            .assert()
            .code(0)
            .get_output()
            .stdout
            .clone()
    };

    let out_1 = run_with_threads("1");
    let out_4 = run_with_threads("4");
    validate_schema(&out_1);
    assert_eq!(out_1, out_4);

    // Ensure non-existent path exits 1 cleanly.
    let missing = Path::new("/nonexistent/path/that/does/not/exist/scope");
    scope_cmd()
        .args(["scan", missing.to_string_lossy().as_ref()])
        .assert()
        .code(1);
}

#[test]
fn p4_sarif_verify_and_opt_in_summary_export() {
    let tmp = tempdir().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else { return };

    let vault = tmp.path().join("vulnerable-vault");
    let src_vault = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../demo/vulnerable-vault");
    assert!(fs::create_dir_all(vault.join("src")).is_ok());
    assert!(fs::create_dir_all(vault.join("config")).is_ok());
    assert!(fs::copy(src_vault.join("Cargo.toml"), vault.join("Cargo.toml")).is_ok());
    assert!(fs::copy(src_vault.join("src/lib.rs"), vault.join("src/lib.rs")).is_ok());
    let seed = synthetic_secret_seed(&[0u8; 32]);
    assert!(
        fs::write(
            vault.join("config/dev.env"),
            format!("STELLAR_NETWORK=testnet\nSTELLAR_SIGNER_SEED={seed}\n")
        )
        .is_ok()
    );
    let report_json = tmp.path().join("report.json");
    let summary_json = tmp.path().join("summary.json");

    // Scan with --summary-out and JSON output.
    scope_cmd()
        .args([
            "scan",
            vault.to_string_lossy().as_ref(),
            "--format",
            "json",
            "--output",
            report_json.to_string_lossy().as_ref(),
            "--summary-out",
            summary_json.to_string_lossy().as_ref(),
        ])
        .assert()
        .code(2);

    // P4-08: summary contains ONLY version, verdict, coverage_pct, rule counts — no paths or names.
    let sum_text = fs::read_to_string(&summary_json).unwrap_or_default();
    assert!(sum_text.contains("\"scope_version\""));
    assert!(sum_text.contains("\"BLOCKED\""));
    assert!(sum_text.contains("\"SCP-SEC-001\""));
    assert!(!sum_text.contains("vulnerable-vault"));
    assert!(!sum_text.contains("dev.env"));
    assert!(!sum_text.contains("src/lib.rs"));

    // P4-02: SARIF 2.1.0 output.
    let sarif_out = scope_cmd()
        .args([
            "scan",
            vault.to_string_lossy().as_ref(),
            "--format",
            "sarif",
        ])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let sarif_val: serde_json::Value = serde_json::from_slice(&sarif_out).unwrap_or_default();
    assert_eq!(
        sarif_val.get("version").and_then(serde_json::Value::as_str),
        Some("2.1.0")
    );

    // P4-06: scope verify re-evaluates without running new checks, and rejects bad schema versions.
    scope_cmd()
        .args([
            "verify",
            report_json.to_string_lossy().as_ref(),
            "--policy",
            "strict",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("no new checks ran"));

    let bad_schema = tmp.path().join("bad.json");
    assert!(fs::write(&bad_schema, r#"{"schema_version": "99"}"#).is_ok());
    scope_cmd()
        .args(["verify", bad_schema.to_string_lossy().as_ref()])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "unsupported report schema_version",
        ));
}

#[test]
fn inspect_xdr_rejects_malformed_input_with_exit_1() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let bad = dir.path().join("bad.xdr");
    assert!(fs::write(&bad, "not-valid-xdr!!!").is_ok());

    scope_cmd()
        .arg("inspect-xdr")
        .arg(&bad)
        .assert()
        .code(1)
        .stderr(predicate::str::contains("malformed"));
}

#[test]
fn inspect_xdr_reads_stdin_and_rejects_empty_with_exit_1() {
    scope_cmd()
        .args(["inspect-xdr", "-"])
        .write_stdin("")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("empty"));
}

#[test]
fn onchain_commands_reject_invalid_wasm_hash_and_raw_secret_seed() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let report = dir.path().join("report.json");
    assert!(fs::write(&report, "{}").is_ok());

    scope_cmd()
        .args([
            "attest",
            report.to_string_lossy().as_ref(),
            "--wasm-hash",
            "not-a-hex-hash",
            "--network",
            "testnet",
            "--source",
            "alice",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("64-character hex SHA-256"));

    let raw_seed = synthetic_secret_seed(&[0x42; 32]);
    let valid_hash = "a".repeat(64);
    scope_cmd()
        .args([
            "attest",
            report.to_string_lossy().as_ref(),
            "--wasm-hash",
            &valid_hash,
            "--network",
            "testnet",
            "--source",
            &raw_seed,
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("SCOPE never handles private keys"));

    scope_cmd()
        .args([
            "verify-onchain",
            report.to_string_lossy().as_ref(),
            "--wasm-hash",
            "bad",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("64-character hex SHA-256"));
}
