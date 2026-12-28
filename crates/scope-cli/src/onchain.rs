//! Opt-in on-chain attestation and verification via the user's installed `stellar` CLI.
//!
//! SCOPE never handles raw private keys or secret seeds. All signing is delegated to
//! the user's `stellar` CLI identity store. Plain `scope scan` remains strictly offline.

#![forbid(unsafe_code)]

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};

use anyhow::{Context, Result, bail};
use scope_core::model::{ScanReport, VerdictValue};
use scope_core::strkey::is_valid_secret_seed;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::RulesListFormat;
use crate::output::write_atomic;

/// Explicit safety disclaimer printed on every on-chain verification result.
pub const VERIFY_ONCHAIN_DISCLAIMER: &str = "DISCLAIMER: On-chain verification proves only that this report hash was recorded on-chain by the attester; it does NOT prove that the contract is safe.";

/// Arguments for `scope attest`.
#[derive(Debug)]
pub struct AttestParams {
    pub report: PathBuf,
    pub wasm_hash: String,
    pub network: String,
    pub source: String,
    pub contract_id: Option<String>,
    pub output: Option<PathBuf>,
    pub format: RulesListFormat,
}

/// Arguments for `scope verify-onchain`.
#[derive(Debug)]
pub struct VerifyOnchainParams {
    pub report: PathBuf,
    pub wasm_hash: String,
    pub attester: Option<String>,
    pub network: String,
    pub contract_id: Option<String>,
    pub format: RulesListFormat,
}

/// On-chain attestation record returned by `scope-registry::get` and `scope-registry::attest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnchainAttestation {
    pub report_sha256: String,
    pub verdict: String,
    pub rules_version: String,
    pub coverage_bps: u32,
    pub ledger: u32,
}

/// Verification outcome for `scope verify-onchain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerifyOnchainStatus {
    Match,
    Mismatch,
    NotAttested,
}

impl VerifyOnchainStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Match => "MATCH",
            Self::Mismatch => "MISMATCH",
            Self::NotAttested => "NOT_ATTESTED",
        }
    }

    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Match => 0,
            Self::Mismatch => 2,
            Self::NotAttested => 3,
        }
    }
}

#[derive(Debug, Serialize)]
struct AttestOutput {
    network: String,
    contract_id: String,
    wasm_hash: String,
    attester: String,
    report_sha256: String,
    verdict: String,
    rules_version: String,
    coverage_bps: u32,
    ledger: Option<u32>,
    tx_hash: String,
    network_context: String,
    report_path: String,
    explorer_tx_url: Option<String>,
}

#[derive(Debug, Serialize)]
struct VerifyOnchainOutput {
    status: VerifyOnchainStatus,
    network: String,
    contract_id: String,
    wasm_hash: String,
    attester: String,
    local_report_sha256: String,
    onchain_report_sha256: Option<String>,
    verdict: Option<String>,
    rules_version: Option<String>,
    coverage_bps: Option<u32>,
    ledger: Option<u32>,
    disclaimer: &'static str,
}

#[derive(Debug, Deserialize)]
struct DeploymentRecord {
    contract_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DemoRunRecord {
    attester: Option<String>,
}

/// Detect installed `stellar` CLI version string for `scope doctor`.
#[must_use]
pub fn detect_stellar_version() -> Option<String> {
    let out = ProcessCommand::new("stellar")
        .arg("--version")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("stellar "))
        .map(str::to_owned)
}

/// Validate and normalize a 64-hex SHA-256 digest (e.g., Wasm hash or report hash).
pub fn normalize_hex32(value: &str, flag_name: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!(
            "invalid {flag_name} '{trimmed}': expected a 64-character hex SHA-256 digest (for example from `stellar contract build` or `sha256sum <contract>.wasm`)"
        );
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Compute lowercase 64-hex SHA-256 digest of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Convert `coverage_pct` (`0.0..=100.0`) to basis points (`0..=10_000`).
#[must_use]
pub fn coverage_pct_to_bps(coverage_pct: f64) -> u32 {
    if !coverage_pct.is_finite() || coverage_pct <= 0.0 {
        return 0;
    }
    let scaled = (coverage_pct * 100.0).round();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bps = if scaled >= 10_000.0 {
        10_000_u32
    } else {
        scaled as u32
    };
    bps
}

/// Parse a 64-hex Stellar transaction hash from `stellar contract invoke` stderr output.
#[must_use]
pub fn extract_tx_hash_from_stellar_stderr(
    stderr: &str,
    excluded_hashes: &[&str],
) -> Option<String> {
    // Prefer explicit "Signing transaction: <64-hex>" or "/tx/<64-hex>" lines.
    for line in stderr.lines() {
        if let Some(pos) = line.find("Signing transaction:") {
            let candidate = line[pos + "Signing transaction:".len()..].trim();
            if is_hex64(candidate) && !is_excluded(candidate, excluded_hashes) {
                return Some(candidate.to_ascii_lowercase());
            }
        }
        if let Some(pos) = line.find("/tx/") {
            let rest = &line[pos + 4..];
            let candidate: String = rest.chars().take_while(char::is_ascii_hexdigit).collect();
            if is_hex64(&candidate) && !is_excluded(&candidate, excluded_hashes) {
                return Some(candidate.to_ascii_lowercase());
            }
        }
    }
    None
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_excluded(candidate: &str, excluded: &[&str]) -> bool {
    excluded.iter().any(|ex| candidate.eq_ignore_ascii_case(ex))
}

/// Parse stdout returned by `stellar contract invoke ... -- get ...`.
pub fn parse_get_output(stdout: &str) -> Result<Option<OnchainAttestation>> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(None);
    }
    let rec: OnchainAttestation = serde_json::from_str(trimmed)
        .with_context(|| format!("unexpected JSON returned by scope-registry::get: {trimmed}"))?;
    Ok(Some(rec))
}

/// Evaluate local report hash against an optional on-chain attestation record.
#[must_use]
pub fn evaluate_onchain_match(
    local_report_sha256: &str,
    onchain: Option<&OnchainAttestation>,
) -> VerifyOnchainStatus {
    match onchain {
        None => VerifyOnchainStatus::NotAttested,
        Some(record) => {
            if record
                .report_sha256
                .eq_ignore_ascii_case(local_report_sha256)
            {
                VerifyOnchainStatus::Match
            } else {
                VerifyOnchainStatus::Mismatch
            }
        }
    }
}

fn resolve_contract_id(explicit: Option<&str>) -> Result<String> {
    if let Some(id) = explicit {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            bail!("--contract-id cannot be empty");
        }
        return Ok(trimmed.to_owned());
    }
    if let Ok(env_id) = env::var("SCOPE_REGISTRY_CONTRACT_ID")
        && !env_id.trim().is_empty()
    {
        return Ok(env_id.trim().to_owned());
    }
    for candidate in [
        Path::new("deployments/testnet.json"),
        Path::new("deployments/demo-run.json"),
    ] {
        if let Ok(raw) = fs::read_to_string(candidate)
            && let Ok(parsed) = serde_json::from_str::<DeploymentRecord>(&raw)
            && let Some(id) = parsed.contract_id
            && !id.trim().is_empty()
        {
            return Ok(id.trim().to_owned());
        }
    }
    bail!(
        "missing --contract-id: pass --contract-id <C...>, set SCOPE_REGISTRY_CONTRACT_ID, or run from a repo with deployments/testnet.json"
    )
}

fn resolve_attester(explicit: Option<&str>) -> Result<String> {
    if let Some(attester) = explicit {
        let trimmed = attester.trim();
        if trimmed.is_empty() {
            bail!("--attester cannot be empty");
        }
        return Ok(trimmed.to_owned());
    }
    if let Ok(env_att) = env::var("SCOPE_ATTESTER_PUBLIC_KEY")
        && !env_att.trim().is_empty()
    {
        return Ok(env_att.trim().to_owned());
    }
    if let Ok(raw) = fs::read_to_string(Path::new("deployments/demo-run.json"))
        && let Ok(parsed) = serde_json::from_str::<DemoRunRecord>(&raw)
        && let Some(att) = parsed.attester
        && !att.trim().is_empty()
    {
        return Ok(att.trim().to_owned());
    }
    bail!(
        "missing --attester: pass --attester <G...>, set SCOPE_ATTESTER_PUBLIC_KEY, or run from a repo with deployments/demo-run.json"
    )
}

fn ensure_stellar_cli() -> Result<()> {
    match ProcessCommand::new("stellar").arg("--version").output() {
        Ok(out) if out.status.success() => Ok(()),
        _ => bail!(
            "'stellar' CLI not found on PATH; install Stellar CLI (https://developers.stellar.org/docs/tools/cli) before running on-chain commands"
        ),
    }
}

fn resolve_identity_public_key(source_identity: &str, network: &str) -> Result<String> {
    let out = ProcessCommand::new("stellar")
        .args(["keys", "public-key", source_identity])
        .output()
        .context("failed to execute `stellar keys public-key`")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "failed to resolve stellar CLI identity '{source_identity}': {}\nNext step: create and fund an identity with `stellar keys generate {source_identity} --network {network} --fund`",
            stderr.trim()
        );
    }
    let pubkey = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if pubkey.is_empty() {
        bail!("`stellar keys public-key {source_identity}` returned an empty address");
    }
    Ok(pubkey)
}

fn explorer_tx_url(network: &str, tx_hash: &str) -> Option<String> {
    if network.eq_ignore_ascii_case("testnet") {
        Some(format!(
            "https://stellar.expert/explorer/testnet/tx/{tx_hash}"
        ))
    } else {
        None
    }
}

/// Execute `scope attest`.
pub fn cmd_attest(params: &AttestParams) -> Result<ExitCode> {
    let wasm_hash = normalize_hex32(&params.wasm_hash, "--wasm-hash")?;
    if is_valid_secret_seed(params.source.trim()) {
        bail!(
            "refusing raw Stellar secret seed in --source: SCOPE never handles private keys. Pass a `stellar` CLI identity alias instead (see `stellar keys ls`)."
        );
    }
    ensure_stellar_cli()?;

    let contract_id = resolve_contract_id(params.contract_id.as_deref())?;
    let attester = resolve_identity_public_key(params.source.trim(), &params.network)?;

    let raw_report = fs::read_to_string(&params.report).with_context(|| {
        format!(
            "failed to read report '{}'; generate one first with `scope scan <PATH> --format json --output {}`",
            params.report.display(),
            params.report.display()
        )
    })?;
    let mut report: ScanReport = serde_json::from_str(&raw_report).with_context(|| {
        format!(
            "invalid SCOPE Schema v1 JSON report '{}'",
            params.report.display()
        )
    })?;
    if report.schema_version != "1" {
        bail!(
            "unsupported report schema_version '{}' (expected '1')",
            report.schema_version
        );
    }

    // Record opt-in network usage explicitly in the report before hashing.
    let network_context = format!("stellar-cli:{}:{contract_id}", params.network);
    report.network_context.clone_from(&network_context);

    let mut serialized = serde_json::to_vec_pretty(&report)?;
    serialized.push(b'\n');
    let report_sha256 = sha256_hex(&serialized);
    let coverage_bps = coverage_pct_to_bps(report.ledger.coverage_pct);
    let verdict = match report.verdict.value {
        VerdictValue::Blocked => "BLOCKED",
        VerdictValue::Incomplete => "INCOMPLETE",
        VerdictValue::ReviewRequired => "REVIEW_REQUIRED",
        VerdictValue::Warning => "WARNING",
        VerdictValue::Clear => "CLEAR",
    }
    .to_owned();
    let rules_version = report.rules_version.clone();

    let (tx_hash, ledger) = invoke_stellar_attest(
        &contract_id,
        params.source.trim(),
        &params.network,
        &wasm_hash,
        &attester,
        &report_sha256,
        &verdict,
        &rules_version,
        coverage_bps,
    )?;

    // Persist the exact hashed report bytes (including updated network_context) atomically.
    let target_path = params.output.as_deref().unwrap_or(&params.report);
    write_atomic(target_path, &serialized)?;

    let payload = AttestOutput {
        network: params.network.clone(),
        contract_id,
        wasm_hash,
        attester,
        report_sha256,
        verdict,
        rules_version,
        coverage_bps,
        ledger,
        tx_hash: tx_hash.clone(),
        network_context,
        report_path: target_path.display().to_string(),
        explorer_tx_url: explorer_tx_url(&params.network, &tx_hash),
    };

    print_attest_output(&payload, params.format)?;
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn invoke_stellar_attest(
    contract_id: &str,
    source_identity: &str,
    network: &str,
    wasm_hash: &str,
    attester: &str,
    report_sha256: &str,
    verdict: &str,
    rules_version: &str,
    coverage_bps: u32,
) -> Result<(String, Option<u32>)> {
    let output = ProcessCommand::new("stellar")
        .args([
            "contract",
            "invoke",
            "--id",
            contract_id,
            "--source-account",
            source_identity,
            "--network",
            network,
            "--send=yes",
            "--",
            "attest",
            "--wasm_hash",
            wasm_hash,
            "--attester",
            attester,
            "--report_sha256",
            report_sha256,
            "--verdict",
            verdict,
            "--rules_version",
            rules_version,
            "--coverage_bps",
            &coverage_bps.to_string(),
        ])
        .output()
        .context("failed to execute `stellar contract invoke`")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        bail!(
            "on-chain attestation failed (stellar CLI exit {:?}):\n{}\nNext step: verify network connectivity, confirm identity '{source_identity}' is funded (`stellar keys fund {source_identity} --network {network}`), and confirm contract ID '{contract_id}'.",
            output.status.code(),
            stderr.trim(),
        );
    }

    let tx_hash = extract_tx_hash_from_stellar_stderr(&stderr, &[wasm_hash, report_sha256])
        .ok_or_else(|| {
            anyhow::anyhow!(
                "attestation submitted, but transaction hash was not found in stellar CLI output:\n{stderr}"
            )
        })?;

    let returned_record: Option<OnchainAttestation> = serde_json::from_str(stdout.trim()).ok();
    Ok((tx_hash, returned_record.as_ref().map(|r| r.ledger)))
}

fn print_attest_output(payload: &AttestOutput, format: RulesListFormat) -> Result<()> {
    match format {
        RulesListFormat::Json => {
            println!("{}", serde_json::to_string_pretty(payload)?);
        }
        RulesListFormat::Human => {
            println!("ATTESTED");
            println!("  tx_hash:         {}", payload.tx_hash);
            println!("  network:         {}", payload.network);
            println!("  contract_id:     {}", payload.contract_id);
            println!("  attester:        {}", payload.attester);
            println!("  wasm_hash:       {}", payload.wasm_hash);
            println!("  report_sha256:   {}", payload.report_sha256);
            println!("  verdict:         {}", payload.verdict);
            println!("  rules_version:   {}", payload.rules_version);
            println!("  coverage_bps:    {}", payload.coverage_bps);
            if let Some(seq) = payload.ledger {
                println!("  ledger:          {seq}");
            }
            println!("  network_context: {}", payload.network_context);
            println!("  report_updated:  {}", payload.report_path);
            if let Some(url) = &payload.explorer_tx_url {
                println!("  explorer:        {url}");
            }
        }
    }
    Ok(())
}

/// Execute `scope verify-onchain` (keyless read-only simulation via `stellar contract invoke --send=no`).
pub fn cmd_verify_onchain(params: &VerifyOnchainParams) -> Result<ExitCode> {
    let wasm_hash = normalize_hex32(&params.wasm_hash, "--wasm-hash")?;
    ensure_stellar_cli()?;

    let contract_id = resolve_contract_id(params.contract_id.as_deref())?;
    let attester = resolve_attester(params.attester.as_deref())?;

    let raw_bytes = fs::read(&params.report).with_context(|| {
        format!(
            "failed to read report '{}'; verify the path exists and is readable",
            params.report.display()
        )
    })?;
    let report: ScanReport = serde_json::from_slice(&raw_bytes).with_context(|| {
        format!(
            "invalid SCOPE Schema v1 JSON report '{}'",
            params.report.display()
        )
    })?;
    if report.schema_version != "1" {
        bail!(
            "unsupported report schema_version '{}' (expected '1')",
            report.schema_version
        );
    }
    let local_report_sha256 = sha256_hex(&raw_bytes);

    let output = ProcessCommand::new("stellar")
        .args([
            "contract",
            "invoke",
            "--id",
            &contract_id,
            "--source-account",
            &attester,
            "--network",
            &params.network,
            "--send=no",
            "--",
            "get",
            "--wasm_hash",
            &wasm_hash,
            "--attester",
            &attester,
        ])
        .output()
        .context("failed to execute `stellar contract invoke --send=no`")?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        bail!(
            "failed to query scope-registry on '{}' (stellar CLI exit {:?}):\n{}\nNext step: check network connectivity and verify --contract-id '{}' and --attester '{}'.",
            params.network,
            output.status.code(),
            stderr.trim(),
            contract_id,
            attester
        );
    }

    let onchain = parse_get_output(&stdout)?;
    let status = evaluate_onchain_match(&local_report_sha256, onchain.as_ref());

    let payload = VerifyOnchainOutput {
        status,
        network: params.network.clone(),
        contract_id,
        wasm_hash,
        attester,
        local_report_sha256,
        onchain_report_sha256: onchain.as_ref().map(|r| r.report_sha256.clone()),
        verdict: onchain.as_ref().map(|r| r.verdict.clone()),
        rules_version: onchain.as_ref().map(|r| r.rules_version.clone()),
        coverage_bps: onchain.as_ref().map(|r| r.coverage_bps),
        ledger: onchain.as_ref().map(|r| r.ledger),
        disclaimer: VERIFY_ONCHAIN_DISCLAIMER,
    };

    print_verify_onchain_output(&payload, params.format)?;
    Ok(ExitCode::from(status.exit_code()))
}

fn print_verify_onchain_output(
    payload: &VerifyOnchainOutput,
    format: RulesListFormat,
) -> Result<()> {
    match format {
        RulesListFormat::Json => {
            println!("{}", serde_json::to_string_pretty(payload)?);
        }
        RulesListFormat::Human => {
            println!("{}", payload.status.as_str());
            println!("  attester:              {}", payload.attester);
            match payload.ledger {
                Some(seq) => println!("  ledger:                {seq}"),
                None => println!("  ledger:                none"),
            }
            println!("  network:               {}", payload.network);
            println!("  contract_id:           {}", payload.contract_id);
            println!("  wasm_hash:             {}", payload.wasm_hash);
            println!("  local_report_sha256:   {}", payload.local_report_sha256);
            if let Some(onchain_hash) = &payload.onchain_report_sha256 {
                println!("  onchain_report_sha256: {onchain_hash}");
            }
            if let Some(v) = &payload.verdict {
                println!("  onchain_verdict:       {v}");
            }
            if let Some(rv) = &payload.rules_version {
                println!("  onchain_rules_version: {rv}");
            }
            if let Some(bps) = payload.coverage_bps {
                println!("  onchain_coverage_bps:  {bps}");
            }
            println!();
            println!("{VERIFY_ONCHAIN_DISCLAIMER}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_valid_hex32_and_rejects_bad_input() {
        let valid = "97DA51FF34B6D314C5447AACED8F7E3848AEB85C150DFB53989504442A47FE6D";
        let normalized = normalize_hex32(valid, "--wasm-hash");
        assert!(normalized.is_ok());
        assert_eq!(
            normalized.ok().as_deref(),
            Some("97da51ff34b6d314c5447aaced8f7e3848aeb85c150dfb53989504442a47fe6d")
        );

        assert!(normalize_hex32("short", "--wasm-hash").is_err());
        assert!(normalize_hex32(&"z".repeat(64), "--wasm-hash").is_err());
    }

    #[test]
    fn converts_coverage_pct_to_bps_safely() {
        assert_eq!(coverage_pct_to_bps(0.0), 0);
        assert_eq!(coverage_pct_to_bps(-5.0), 0);
        assert_eq!(coverage_pct_to_bps(f64::NAN), 0);
        assert_eq!(coverage_pct_to_bps(95.25), 9_525);
        assert_eq!(coverage_pct_to_bps(100.0), 10_000);
        assert_eq!(coverage_pct_to_bps(150.0), 10_000);
    }

    #[test]
    fn extracts_tx_hash_from_stellar_stderr() {
        let stderr = "\
ℹ️  Simulating transaction…\n\
ℹ️  Signing transaction: d337e543fbbabb272328f9d9cc27aa41de330fece6b91c491a1f890259f5743e\n\
🌎 Sending transaction…\n\
✅ Transaction submitted successfully!\n\
🔗 https://stellar.expert/explorer/testnet/tx/d337e543fbbabb272328f9d9cc27aa41de330fece6b91c491a1f890259f5743e\n";

        let hash = extract_tx_hash_from_stellar_stderr(stderr, &[]);
        assert_eq!(
            hash.as_deref(),
            Some("d337e543fbbabb272328f9d9cc27aa41de330fece6b91c491a1f890259f5743e")
        );
    }

    #[test]
    fn parses_get_output_and_evaluates_match_mismatch_not_attested() {
        assert_eq!(parse_get_output("null\n").ok(), Some(None));

        let json = r#"{"coverage_bps":10000,"ledger":123456,"report_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","rules_version":"2026.12.4","verdict":"CLEAR"}"#;
        let parsed = parse_get_output(json).ok().flatten();
        assert!(parsed.is_some());

        let local_same = "a".repeat(64);
        let local_diff = "b".repeat(64);
        assert_eq!(
            evaluate_onchain_match(&local_same, parsed.as_ref()),
            VerifyOnchainStatus::Match
        );
        assert_eq!(
            evaluate_onchain_match(&local_diff, parsed.as_ref()),
            VerifyOnchainStatus::Mismatch
        );
        assert_eq!(
            evaluate_onchain_match(&local_same, None),
            VerifyOnchainStatus::NotAttested
        );
    }
}
