//! Phase 5 (`v1.0`) pattern-level transaction and network configuration rules (PRD P5-02):
//! - `SCP-TX-001`: Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level)
//! - `SCP-TX-002`: Mainnet and testnet indicators in the same file (pattern-level)

#![forbid(unsafe_code)]

use scope_core::check::{Check, CheckResult, FileEntry, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};
use scope_core::sanitize::{MAX_EVIDENCE_CHARS, sanitize_evidence};

use crate::parse::is_test_file_path;

const MAINNET_INDICATORS: &[&str] = &[
    "Public Global Stellar Network ; September 2015",
    "horizon.stellar.org",
    "mainnet.sorobanrpc.com",
    "soroban-mainnet",
];

const TESTNET_INDICATORS: &[&str] = &[
    "Test SDF Network ; September 2015",
    "Test SDF Future Network ; October 2022",
    "horizon-testnet.stellar.org",
    "soroban-testnet.stellar.org",
    "rpc-futurenet.stellar.org",
];

const LOCAL_PREFIXES: &[&str] = &[
    "http://localhost",
    "http://127.0.0.1",
    "http://[::1]",
    "http://0.0.0.0",
];

const STELLAR_ENDPOINT_HINTS: &[&str] = &["horizon", "soroban", "stellar", "rpc"];

fn is_candidate_file(file: &FileEntry) -> bool {
    file.is_source_or_config
        && !is_test_file_path(&file.rel_path)
        && !matches!(file.class.as_str(), "markdown" | "lockfile")
        && !std::path::Path::new(&file.rel_path)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
}

/// `SCP-TX-001`: Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level).
#[derive(Debug, Default)]
pub struct NonTlsEndpointCheck;

impl Check for NonTlsEndpointCheck {
    fn id(&self) -> &'static str {
        "SCP-TX-001"
    }
    fn name(&self) -> &'static str {
        "Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level)"
    }
    fn method(&self) -> Method {
        Method::Deterministic
    }
    fn applies(&self, ctx: &ScanContext) -> bool {
        ctx.files.iter().any(is_candidate_file)
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let mut examined = Vec::new();
        let mut findings = Vec::new();

        for file in &ctx.files {
            if !is_candidate_file(file) {
                continue;
            }
            examined.push(file.id);

            for (idx, line) in file.content.lines().enumerate() {
                let lower = line.to_ascii_lowercase();
                if let Some(url_start) = lower.find("http://") {
                    let rest = &lower[url_start..];
                    if LOCAL_PREFIXES.iter().any(|p| rest.starts_with(p)) {
                        continue;
                    }
                    let token = rest
                        .split(|c: char| {
                            c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ',')
                        })
                        .next()
                        .unwrap_or(rest);
                    if STELLAR_ENDPOINT_HINTS.iter().any(|h| token.contains(h)) {
                        let ev = sanitize_evidence(line.trim(), MAX_EVIDENCE_CHARS);
                        let line_no = idx + 1;
                        findings.push(Finding {
                            id: Finding::compute_fingerprint(
                                "SCP-TX-001",
                                &file.rel_path,
                                token,
                                0,
                            ),
                            rule_id: "SCP-TX-001".to_owned(),
                            title: "Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level)"
                                .to_owned(),
                            description: format!(
                                "[pattern-level] Cleartext `http://` endpoint `{token}` targets a non-local Stellar Horizon or Soroban RPC host, exposing transaction submission and account queries to interception or tampering."
                            ),
                            remediation: "Use `https://` for all non-local Horizon and Soroban RPC endpoints.".to_owned(),
                            category: Category::Transaction,
                            severity: Severity::Medium,
                            confidence: Confidence::High,
                            method: Method::Deterministic,
                            file: file.rel_path.clone(),
                            line_start: line_no,
                            col_start: url_start + 1,
                            line_end: line_no,
                            evidence: Some(ev),
                            references: vec![
                                "https://developers.stellar.org/docs/data/apis/horizon".to_owned(),
                                "https://developers.stellar.org/docs/data/apis/rpc".to_owned(),
                            ],
                            status: FindingStatus::Active,
                            suppression: None,
                        });
                    }
                }
            }
        }

        CheckResult::completed(examined, findings)
    }
}

/// `SCP-TX-002`: Mainnet and testnet indicators in the same file (pattern-level).
#[derive(Debug, Default)]
pub struct MixedNetworkIndicatorsCheck;

impl Check for MixedNetworkIndicatorsCheck {
    fn id(&self) -> &'static str {
        "SCP-TX-002"
    }
    fn name(&self) -> &'static str {
        "Mainnet and testnet indicators in one file (pattern-level)"
    }
    fn method(&self) -> Method {
        Method::Heuristic
    }
    fn applies(&self, ctx: &ScanContext) -> bool {
        ctx.files.iter().any(is_candidate_file)
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let mut examined = Vec::new();
        let mut findings = Vec::new();

        for file in &ctx.files {
            if !is_candidate_file(file) {
                continue;
            }
            examined.push(file.id);

            let mut mainnet_hit: Option<(&str, usize)> = None;
            let mut testnet_hit: Option<(&str, usize)> = None;

            for (idx, line) in file.content.lines().enumerate() {
                if mainnet_hit.is_none()
                    && let Some(ind) = MAINNET_INDICATORS.iter().find(|i| line.contains(**i))
                {
                    mainnet_hit = Some((ind, idx + 1));
                }
                if testnet_hit.is_none()
                    && let Some(ind) = TESTNET_INDICATORS.iter().find(|i| line.contains(**i))
                {
                    testnet_hit = Some((ind, idx + 1));
                }
                if mainnet_hit.is_some() && testnet_hit.is_some() {
                    break;
                }
            }

            if let (Some((main_ind, main_line)), Some((test_ind, test_line))) =
                (mainnet_hit, testnet_hit)
            {
                let first_line = main_line.min(test_line);
                let summary = format!(
                    "mainnet `{main_ind}` (L{main_line}) + testnet `{test_ind}` (L{test_line})"
                );
                let ev = sanitize_evidence(&summary, MAX_EVIDENCE_CHARS);
                findings.push(Finding {
                    id: Finding::compute_fingerprint(
                        "SCP-TX-002",
                        &file.rel_path,
                        &format!("{main_ind}|{test_ind}"),
                        0,
                    ),
                    rule_id: "SCP-TX-002".to_owned(),
                    title: "Mainnet and testnet indicators in one file (pattern-level)".to_owned(),
                    description: format!(
                        "[pattern-level] File contains both Stellar mainnet (`{main_ind}`) and testnet/futurenet (`{test_ind}`) indicators, which can cause misrouted transactions or wrong network passphrases."
                    ),
                    remediation: "Separate mainnet and testnet endpoints/passphrases into environment-specific configuration files and validate the active network explicitly.".to_owned(),
                    category: Category::Transaction,
                    severity: Severity::Medium,
                    confidence: Confidence::Medium,
                    method: Method::Heuristic,
                    file: file.rel_path.clone(),
                    line_start: first_line,
                    col_start: 1,
                    line_end: main_line.max(test_line),
                    evidence: Some(ev),
                    references: vec![
                        "https://developers.stellar.org/docs/learn/fundamentals/networks".to_owned(),
                    ],
                    status: FindingStatus::Active,
                    suppression: None,
                });
            }
        }

        CheckResult::completed(examined, findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx_with(path: &str, class: &str, content: &str) -> ScanContext {
        ScanContext::new(
            vec![FileEntry {
                id: 0,
                rel_path: path.to_owned(),
                class: class.to_owned(),
                is_source_or_config: true,
                size_bytes: content.len() as u64,
                sha256: "0".repeat(64),
                content: content.to_owned(),
            }],
            true,
        )
    }

    #[test]
    fn scp_tx_001_flags_cleartext_remote_and_allows_https_or_localhost() {
        let bad = ctx_with(
            "config/rpc.env",
            "env",
            "HORIZON_URL=http://horizon.stellar.org\n",
        );
        let res_bad = NonTlsEndpointCheck.run(&bad);
        assert_eq!(res_bad.findings.len(), 1);
        assert!(res_bad.findings[0].description.contains("pattern-level"));

        let good_tls = ctx_with(
            "config/rpc.env",
            "env",
            "HORIZON_URL=https://horizon.stellar.org\n",
        );
        assert_eq!(NonTlsEndpointCheck.run(&good_tls).findings.len(), 0);

        let good_local = ctx_with(
            "config/rpc.env",
            "env",
            "SOROBAN_RPC_URL=http://localhost:8000/soroban/rpc\n",
        );
        assert_eq!(NonTlsEndpointCheck.run(&good_local).findings.len(), 0);
    }

    #[test]
    fn scp_tx_002_flags_mixed_networks_and_allows_single_network() {
        let mixed = ctx_with(
            "src/config.ts",
            "typescript",
            "const URL = 'https://horizon.stellar.org';\nconst PASS = 'Test SDF Network ; September 2015';\n",
        );
        let res_mixed = MixedNetworkIndicatorsCheck.run(&mixed);
        assert_eq!(res_mixed.findings.len(), 1);
        assert!(res_mixed.findings[0].description.contains("pattern-level"));

        let single = ctx_with(
            "src/config.ts",
            "typescript",
            "const URL = 'https://horizon-testnet.stellar.org';\nconst PASS = 'Test SDF Network ; September 2015';\n",
        );
        assert_eq!(MixedNetworkIndicatorsCheck.run(&single).findings.len(), 0);
    }
}
