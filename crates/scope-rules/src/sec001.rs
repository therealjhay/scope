//! `SCP-SEC-001`: Stellar secret seed literal in a text file (PRD section 8.3).

#![forbid(unsafe_code)]

use scope_core::check::{Check, CheckResult, ScanContext};
use scope_core::model::{Category, Confidence, Finding, FindingStatus, Method, Severity};
use scope_core::sanitize::REDACTED_SECRET_SEED;
use scope_core::strkey::{ED25519_SECRET_SEED_LEN, is_valid_secret_seed};

/// Rule identifier for Stellar secret seed literal detection.
pub const RULE_ID: &str = "SCP-SEC-001";

/// Checks all ingested text files for checksum-valid Stellar Ed25519 secret seeds (`S...`).
#[derive(Debug, Default)]
pub struct SecretSeedCheck;

impl Check for SecretSeedCheck {
    fn id(&self) -> &'static str {
        RULE_ID
    }

    fn name(&self) -> &'static str {
        "Stellar secret seed literal in a text file"
    }

    fn method(&self) -> Method {
        Method::Deterministic
    }

    fn applies(&self, _ctx: &ScanContext) -> bool {
        true
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let mut files_examined = Vec::with_capacity(ctx.files.len());
        let mut findings = Vec::new();

        for file in &ctx.files {
            files_examined.push(file.id);
            let mut occurrence_index = 0usize;

            for (line_idx, line) in file.content.lines().enumerate() {
                let bytes = line.as_bytes();
                let len = bytes.len();
                let mut i = 0usize;

                while i + ED25519_SECRET_SEED_LEN <= len {
                    if bytes[i] == b'S' {
                        let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
                        let next_alnum = i + ED25519_SECRET_SEED_LEN < len
                            && bytes[i + ED25519_SECRET_SEED_LEN].is_ascii_alphanumeric();

                        if !prev_alnum
                            && !next_alnum
                            && let Some(candidate) = line.get(i..i + ED25519_SECRET_SEED_LEN)
                            && is_valid_secret_seed(candidate)
                        {
                            let line_no = line_idx + 1;
                            let col_no = i + 1;
                            // Fingerprint never contains the raw secret bytes.
                            let id = Finding::compute_fingerprint(
                                RULE_ID,
                                &file.rel_path,
                                REDACTED_SECRET_SEED,
                                occurrence_index,
                            );
                            occurrence_index += 1;

                            findings.push(Finding {
                                id,
                                rule_id: RULE_ID.to_owned(),
                                title: "Stellar secret seed literal in a text file".to_owned(),
                                description: "Found a 56-character checksum-valid Stellar Ed25519 secret seed literal.".to_owned(),
                                remediation: "Treat the key as compromised, create a new account, move any assets, and remove the value from repository history.".to_owned(),
                                category: Category::Secrets,
                                severity: Severity::Critical,
                                confidence: Confidence::High,
                                method: Method::Deterministic,
                                file: file.rel_path.clone(),
                                line_start: line_no,
                                col_start: col_no,
                                line_end: line_no,
                                evidence: Some(REDACTED_SECRET_SEED.to_owned()),
                                references: vec![
                                    "SEP-23: Strkeys".to_owned(),
                                    "https://developers.stellar.org/docs/learn/fundamentals/stellar-data-structures/accounts".to_owned(),
                                ],
                                status: FindingStatus::Active,
                                suppression: None,
                            });
                            i += ED25519_SECRET_SEED_LEN;
                            continue;
                        }
                    }
                    i += 1;
                }
            }
        }

        CheckResult::completed(files_examined, findings)
    }
}

#[cfg(test)]
mod tests {
    use scope_core::check::FileEntry;
    use scope_core::strkey::{ED25519_SECRET_SEED_VERSION_BYTE, crc16_xmodem};

    use super::*;

    const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    fn synthetic_strkey(version: u8, payload: &[u8; 32]) -> String {
        let mut raw = [0u8; 35];
        raw[0] = version;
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

    fn make_entry(id: usize, rel_path: &str, content: String) -> FileEntry {
        FileEntry {
            id,
            rel_path: rel_path.to_owned(),
            class: "text".to_owned(),
            is_source_or_config: true,
            size_bytes: content.len() as u64,
            sha256: "0".repeat(64),
            content,
        }
    }

    #[test]
    fn detects_synthetic_seeds_across_text_formats_and_never_leaks_secret() {
        let seed = synthetic_strkey(ED25519_SECRET_SEED_VERSION_BYTE, &[0x2A; 32]);
        let files = vec![
            make_entry(0, "src/lib.rs", format!("const K: &str = \"{seed}\";\n")),
            make_entry(1, "config/dev.env", format!("STELLAR_SECRET={seed}\n")),
            make_entry(2, "config.toml", format!("secret = '{seed}'\n")),
            make_entry(3, "config.json", format!("{{\"seed\": \"{seed}\"}}\n")),
            make_entry(4, "config.yaml", format!("seed: {seed}\n")),
        ];
        let ctx = ScanContext::new(files, true);
        let res = SecretSeedCheck.run(&ctx);

        assert_eq!(res.findings.len(), 5);
        for f in &res.findings {
            assert_eq!(f.severity, Severity::Critical);
            assert_eq!(f.method, Method::Deterministic);
            assert_eq!(f.evidence.as_deref(), Some(REDACTED_SECRET_SEED));
        }

        // Output-grep test (PRD 8.3): no full synthetic seed or tail appears anywhere in JSON.
        let serialized = serde_json::to_string(&res.findings).unwrap_or_default();
        assert!(!serialized.contains(&seed));
        assert!(!serialized.contains(&seed[1..]));
    }

    #[test]
    fn ignores_invalid_checksum_pubkey_wrong_length_case_and_embedded_runs() {
        let valid = synthetic_strkey(ED25519_SECRET_SEED_VERSION_BYTE, &[0x3B; 32]);
        let mut bad_crc = valid.clone();
        let ch = if bad_crc.ends_with('A') { 'B' } else { 'A' };
        bad_crc.pop();
        bad_crc.push(ch);

        let pubkey = synthetic_strkey(6 << 3, &[0x3B; 32]);
        let content = format!(
            "bad_crc={bad_crc}\npub={pubkey}\nembedded=X{valid}Y\nlower={}\nshort={}\nlong={valid}A\n",
            valid.to_ascii_lowercase(),
            &valid[..55]
        );
        let ctx = ScanContext::new(vec![make_entry(0, "neg.env", content)], true);
        let res = SecretSeedCheck.run(&ctx);
        assert_eq!(res.findings.len(), 0);
    }
}
