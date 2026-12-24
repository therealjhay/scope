//! Read-only bounded Stellar transaction XDR inspector (PRD P4-05 / VERIFY-5).
//!
//! Decodes Stellar `TransactionEnvelope` inputs (base64 or raw XDR bytes) up to 1 MiB
//! without ever signing, simulating, or submitting transactions to any network.

#![forbid(unsafe_code)]

use std::io::Cursor;

use scope_core::model::{Method, Severity};
use serde::Serialize;
use stellar_xdr::{
    Asset, ChangeTrustAsset, DecoratedSignature, HostFunction, Limits, Memo, MuxedAccount,
    Operation, OperationBody, ReadXdr, TransactionEnvelope,
};
use thiserror::Error;

/// Maximum accepted XDR input size in bytes (1 MiB, PRD P4-05).
pub const MAX_XDR_INPUT_BYTES: usize = 1024 * 1024;

/// Static limitations attached to every XDR inspection output.
pub const XDR_LIMITATIONS: &[&str] = &[
    "Read-only XDR decode only: SCOPE never signs, simulates, or submits transactions.",
    "Does not verify cryptographic signatures against a network passphrase or live ledger state.",
];

/// Errors returned when decoding or validating XDR input.
#[derive(Debug, Error)]
pub enum XdrError {
    /// Input exceeded the 1 MiB safety bound.
    #[error("XDR input exceeds maximum size of {MAX_XDR_INPUT_BYTES} bytes")]
    InputTooLarge,
    /// Input was empty after trimming whitespace.
    #[error("XDR input is empty")]
    EmptyInput,
    /// Input could not be decoded as a valid Stellar `TransactionEnvelope`.
    #[error("malformed Stellar TransactionEnvelope XDR: {0}")]
    Malformed(String),
}

/// Summary of a single decoded Stellar operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationSummary {
    /// 0-based operation index inside the transaction.
    pub index: usize,
    /// Operation type name (e.g., `Payment`, `SetOptions`, `ChangeTrust`, `InvokeHostFunction`).
    pub kind: String,
    /// Human-readable read-only summary of operation parameters.
    pub summary: String,
}

/// Deterministic security finding raised during XDR inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XdrFinding {
    /// Stable rule ID (`SCP-XDR-001`, `SCP-XDR-002`, `SCP-XDR-003`).
    pub rule_id: String,
    /// Short finding title.
    pub title: String,
    /// Detailed explanation.
    pub description: String,
    /// Severity level.
    pub severity: Severity,
    /// Analysis method (always `Method::Deterministic`).
    pub method: Method,
    /// 0-based index of the triggering operation.
    pub operation_index: usize,
}

/// Complete structured read-only inspection result for a Stellar `TransactionEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct XdrInspectionReport {
    /// Envelope variant (`tx_v0`, `tx_v1`, or `fee_bump`).
    pub envelope_type: String,
    /// Source account identifier (`StrKey` or raw hex fallback).
    pub source_account: String,
    /// Transaction fee in stroops.
    pub fee_stroops: i64,
    /// Transaction sequence number (if applicable).
    pub sequence_number: Option<i64>,
    /// Memo summary.
    pub memo: String,
    /// Number of attached signatures.
    pub signature_count: usize,
    /// Decoded operations in order.
    pub operations: Vec<OperationSummary>,
    /// Deterministic risk findings flagged on the envelope.
    pub findings: Vec<XdrFinding>,
    /// Explicit limitations of read-only XDR inspection.
    pub limitations: Vec<String>,
}

/// Inspects a Stellar `TransactionEnvelope` from either base64 text or raw XDR bytes.
///
/// # Errors
///
/// Returns [`XdrError`] if the input is empty, exceeds [`MAX_XDR_INPUT_BYTES`], or cannot be
/// decoded as a valid `TransactionEnvelope`.
pub fn inspect_xdr_bytes(raw: &[u8]) -> Result<XdrInspectionReport, XdrError> {
    if raw.len() > MAX_XDR_INPUT_BYTES {
        return Err(XdrError::InputTooLarge);
    }

    let limits = Limits {
        depth: 64,
        len: MAX_XDR_INPUT_BYTES,
    };

    let envelope = decode_envelope(raw, limits)?;
    Ok(analyze_envelope(&envelope))
}

fn decode_envelope(raw: &[u8], limits: Limits) -> Result<TransactionEnvelope, XdrError> {
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if trimmed.is_empty() {
            return Err(XdrError::EmptyInput);
        }
        if let Ok(env) = TransactionEnvelope::from_xdr_base64(&trimmed, limits.clone()) {
            return Ok(env);
        }
    }

    if raw.is_empty() {
        return Err(XdrError::EmptyInput);
    }

    let mut cursor = Cursor::new(raw);
    let mut limited = stellar_xdr::Limited::new(&mut cursor, limits);
    let env = TransactionEnvelope::read_xdr(&mut limited)
        .map_err(|e| XdrError::Malformed(e.to_string()))?;

    // Reject trailing unconsumed bytes in raw binary mode.
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != raw.len() {
        return Err(XdrError::Malformed(
            "unexpected trailing bytes after TransactionEnvelope".to_owned(),
        ));
    }
    Ok(env)
}

fn analyze_envelope(envelope: &TransactionEnvelope) -> XdrInspectionReport {
    match envelope {
        TransactionEnvelope::TxV0(e) => {
            let (ops, findings) = inspect_operations(e.tx.operations.as_slice());
            XdrInspectionReport {
                envelope_type: "tx_v0".to_owned(),
                source_account: format!("ed25519:{:02x?}", &e.tx.source_account_ed25519.0[..4]),
                fee_stroops: i64::from(e.tx.fee),
                sequence_number: Some(e.tx.seq_num.0),
                memo: format_memo(&e.tx.memo),
                signature_count: e.signatures.len(),
                operations: ops,
                findings,
                limitations: XDR_LIMITATIONS.iter().map(|s| (*s).to_owned()).collect(),
            }
        }
        TransactionEnvelope::Tx(e) => {
            let (ops, findings) = inspect_operations(e.tx.operations.as_slice());
            XdrInspectionReport {
                envelope_type: "tx_v1".to_owned(),
                source_account: format_muxed(&e.tx.source_account),
                fee_stroops: i64::from(e.tx.fee),
                sequence_number: Some(e.tx.seq_num.0),
                memo: format_memo(&e.tx.memo),
                signature_count: e.signatures.len(),
                operations: ops,
                findings,
                limitations: XDR_LIMITATIONS.iter().map(|s| (*s).to_owned()).collect(),
            }
        }
        TransactionEnvelope::TxFeeBump(e) => {
            let (inner_ops, inner_findings, inner_seq, inner_memo, inner_sigs) =
                match &e.tx.inner_tx {
                    stellar_xdr::FeeBumpTransactionInnerTx::Tx(inner) => {
                        let (o, f) = inspect_operations(inner.tx.operations.as_slice());
                        (
                            o,
                            f,
                            Some(inner.tx.seq_num.0),
                            format_memo(&inner.tx.memo),
                            inner.signatures.len(),
                        )
                    }
                };
            XdrInspectionReport {
                envelope_type: "fee_bump".to_owned(),
                source_account: format_muxed(&e.tx.fee_source),
                fee_stroops: e.tx.fee,
                sequence_number: inner_seq,
                memo: inner_memo,
                signature_count: e.signatures.len() + inner_sigs,
                operations: inner_ops,
                findings: inner_findings,
                limitations: XDR_LIMITATIONS.iter().map(|s| (*s).to_owned()).collect(),
            }
        }
    }
}

fn inspect_operations(ops: &[Operation]) -> (Vec<OperationSummary>, Vec<XdrFinding>) {
    let mut summaries = Vec::with_capacity(ops.len());
    let mut findings = Vec::new();

    for (index, op) in ops.iter().enumerate() {
        let (kind, summary) = describe_operation(op, index, &mut findings);
        summaries.push(OperationSummary {
            index,
            kind,
            summary,
        });
    }

    (summaries, findings)
}

fn describe_operation(
    op: &Operation,
    index: usize,
    findings: &mut Vec<XdrFinding>,
) -> (String, String) {
    match &op.body {
        OperationBody::Payment(p) => (
            "Payment".to_owned(),
            format!(
                "to {} amount {} asset {}",
                format_muxed(&p.destination),
                p.amount,
                format_asset(&p.asset)
            ),
        ),
        OperationBody::SetOptions(s) => describe_set_options(s, index, findings),
        OperationBody::ChangeTrust(ct) => {
            if ct.limit == i64::MAX {
                findings.push(XdrFinding {
                    rule_id: "SCP-XDR-003".to_owned(),
                    title: "ChangeTrust sets maximum (unlimited) trustline limit".to_owned(),
                    description: format!(
                        "Operation #{index} grants an i64::MAX trustline limit for {}.",
                        format_change_trust_asset(&ct.line)
                    ),
                    severity: Severity::Medium,
                    method: Method::Deterministic,
                    operation_index: index,
                });
            }
            (
                "ChangeTrust".to_owned(),
                format!(
                    "asset {} limit {}",
                    format_change_trust_asset(&ct.line),
                    ct.limit
                ),
            )
        }
        OperationBody::AccountMerge(dest) => {
            findings.push(XdrFinding {
                rule_id: "SCP-XDR-002".to_owned(),
                title: "AccountMerge transfers entire XLM balance and removes source account"
                    .to_owned(),
                description: format!(
                    "Operation #{index} merges the source account into {}.",
                    format_muxed(dest)
                ),
                severity: Severity::High,
                method: Method::Deterministic,
                operation_index: index,
            });
            (
                "AccountMerge".to_owned(),
                format!("merge into {}", format_muxed(dest)),
            )
        }
        OperationBody::InvokeHostFunction(inv) => {
            let detail = match &inv.host_function {
                HostFunction::InvokeContract(args) => {
                    format!(
                        "invoke contract fn `{}` ({} args)",
                        args.function_name.to_utf8_string_lossy(),
                        args.args.len()
                    )
                }
                HostFunction::CreateContract(_) => "create contract".to_owned(),
                HostFunction::CreateContractV2(_) => "create contract v2".to_owned(),
                HostFunction::UploadContractWasm(bytes) => {
                    format!("upload contract wasm ({} bytes)", bytes.len())
                }
            };
            ("InvokeHostFunction".to_owned(), detail)
        }
        other => (
            format!("{:?}", other.discriminant()),
            "decoded Stellar operation".to_owned(),
        ),
    }
}

fn describe_set_options(
    s: &stellar_xdr::SetOptionsOp,
    index: usize,
    findings: &mut Vec<XdrFinding>,
) -> (String, String) {
    let mut changed = Vec::new();
    if let Some(w) = s.master_weight {
        changed.push(format!("master_weight={w}"));
    }
    if let Some(t) = s.low_threshold {
        changed.push(format!("low_threshold={t}"));
    }
    if let Some(t) = s.med_threshold {
        changed.push(format!("med_threshold={t}"));
    }
    if let Some(t) = s.high_threshold {
        changed.push(format!("high_threshold={t}"));
    }
    if let Some(signer) = &s.signer {
        changed.push(format!("signer(weight={})", signer.weight));
    }
    if !changed.is_empty() {
        findings.push(XdrFinding {
            rule_id: "SCP-XDR-001".to_owned(),
            title: "SetOptions modifies account signers or thresholds".to_owned(),
            description: format!(
                "Operation #{index} alters account authorization settings ({}); verify signer keys and weights carefully before signing.",
                changed.join(", ")
            ),
            severity: Severity::High,
            method: Method::Deterministic,
            operation_index: index,
        });
    }
    let detail = if changed.is_empty() {
        "options update (no signer/threshold change)".to_owned()
    } else {
        changed.join(", ")
    };
    ("SetOptions".to_owned(), detail)
}

fn format_muxed(acct: &MuxedAccount) -> String {
    acct.to_string()
}

fn format_asset(asset: &Asset) -> String {
    match asset {
        Asset::Native => "XLM (native)".to_owned(),
        Asset::CreditAlphanum4(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_owned();
            format!("{code}:{}", a.issuer)
        }
        Asset::CreditAlphanum12(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_owned();
            format!("{code}:{}", a.issuer)
        }
    }
}

fn format_change_trust_asset(asset: &ChangeTrustAsset) -> String {
    match asset {
        ChangeTrustAsset::Native => "XLM (native)".to_owned(),
        ChangeTrustAsset::CreditAlphanum4(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_owned();
            format!("{code}:{}", a.issuer)
        }
        ChangeTrustAsset::CreditAlphanum12(a) => {
            let code = String::from_utf8_lossy(&a.asset_code.0)
                .trim_end_matches('\0')
                .to_owned();
            format!("{code}:{}", a.issuer)
        }
        ChangeTrustAsset::PoolShare(_) => "liquidity-pool-share".to_owned(),
    }
}

fn format_memo(memo: &Memo) -> String {
    match memo {
        Memo::None => "none".to_owned(),
        Memo::Text(t) => format!("text({})", t.to_utf8_string_lossy()),
        Memo::Id(id) => format!("id({id})"),
        Memo::Hash(_) => "hash(<32 bytes>)".to_owned(),
        Memo::Return(_) => "return(<32 bytes>)".to_owned(),
    }
}

/// Renders a human-readable summary of an [`XdrInspectionReport`].
#[must_use]
pub fn render_xdr_human(report: &XdrInspectionReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "SCOPE inspect-xdr (read-only)");
    let _ = writeln!(out, "  envelope_type:   {}", report.envelope_type);
    let _ = writeln!(out, "  source_account:  {}", report.source_account);
    let _ = writeln!(out, "  fee_stroops:     {}", report.fee_stroops);
    if let Some(seq) = report.sequence_number {
        let _ = writeln!(out, "  sequence_number: {seq}");
    }
    let _ = writeln!(out, "  memo:            {}", report.memo);
    let _ = writeln!(out, "  signatures:      {}", report.signature_count);
    let _ = writeln!(out, "  operations ({}):", report.operations.len());
    for op in &report.operations {
        let _ = writeln!(out, "    [{}] {}: {}", op.index, op.kind, op.summary);
    }
    if report.findings.is_empty() {
        let _ = writeln!(out, "  findings:        none");
    } else {
        let _ = writeln!(out, "  findings ({}):", report.findings.len());
        for f in &report.findings {
            let _ = writeln!(
                out,
                "    [{:?}] {} (op #{}): {}",
                f.severity, f.rule_id, f.operation_index, f.title
            );
        }
    }
    out
}

#[allow(dead_code)]
fn _keep_sig_import(_: &DecoratedSignature) {}

#[cfg(test)]
mod tests {
    use stellar_xdr::{
        AccountId, AlphaNum4, AssetCode4, ChangeTrustOp, InvokeContractArgs, InvokeHostFunctionOp,
        PaymentOp, Preconditions, PublicKey, ScAddress, ScSymbol, SequenceNumber, SetOptionsOp,
        Signer, SignerKey, Transaction, TransactionExt, TransactionV1Envelope, Uint256, VecM,
        WriteXdr,
    };

    use super::*;

    fn sample_envelope(ops: Vec<Operation>) -> String {
        let acct = MuxedAccount::Ed25519(Uint256([1u8; 32]));
        let tx = Transaction {
            source_account: acct,
            fee: 100,
            seq_num: SequenceNumber(42),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: ops.try_into().unwrap_or_else(|_| VecM::default()),
            ext: TransactionExt::V0,
        };
        let env = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        });
        env.to_xdr_base64(Limits::none()).unwrap_or_default()
    }

    #[test]
    fn decodes_payment_and_invoke_host_function_cleanly() {
        let payment = Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination: MuxedAccount::Ed25519(Uint256([2u8; 32])),
                asset: Asset::Native,
                amount: 10_000_000,
            }),
        };
        let invoke = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(stellar_xdr::ContractId(
                        stellar_xdr::Hash([3u8; 32]),
                    )),
                    function_name: ScSymbol("transfer".try_into().unwrap_or_default()),
                    args: VecM::default(),
                }),
                auth: VecM::default(),
            }),
        };

        let b64 = sample_envelope(vec![payment, invoke]);
        let report = inspect_xdr_bytes(b64.as_bytes()).unwrap_or_else(|e| {
            assert_eq!(e.to_string(), "");
            unreachable!()
        });
        assert_eq!(report.envelope_type, "tx_v1");
        assert_eq!(report.fee_stroops, 100);
        assert_eq!(report.sequence_number, Some(42));
        assert_eq!(report.operations.len(), 2);
        assert_eq!(report.operations[0].kind, "Payment");
        assert_eq!(report.operations[1].kind, "InvokeHostFunction");
        assert_eq!(report.findings.len(), 0);
    }

    #[test]
    fn flags_set_options_account_merge_and_unlimited_trustline() {
        let set_opts = Operation {
            source_account: None,
            body: OperationBody::SetOptions(SetOptionsOp {
                inflation_dest: None,
                clear_flags: None,
                set_flags: None,
                master_weight: Some(0),
                low_threshold: None,
                med_threshold: Some(2),
                high_threshold: None,
                home_domain: None,
                signer: Some(Signer {
                    key: SignerKey::Ed25519(Uint256([9u8; 32])),
                    weight: 2,
                }),
            }),
        };
        let merge = Operation {
            source_account: None,
            body: OperationBody::AccountMerge(MuxedAccount::Ed25519(Uint256([4u8; 32]))),
        };
        let unlimited_trust = Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                    asset_code: AssetCode4(*b"USDC"),
                    issuer: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([5u8; 32]))),
                }),
                limit: i64::MAX,
            }),
        };

        let b64 = sample_envelope(vec![set_opts, merge, unlimited_trust]);
        let report = inspect_xdr_bytes(b64.as_bytes()).unwrap_or_else(|e| {
            assert_eq!(e.to_string(), "");
            unreachable!()
        });
        let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["SCP-XDR-001", "SCP-XDR-002", "SCP-XDR-003"]);
    }

    #[test]
    fn rejects_malformed_and_oversized_inputs() {
        assert!(matches!(inspect_xdr_bytes(b""), Err(XdrError::EmptyInput)));
        assert!(matches!(
            inspect_xdr_bytes(b"not-valid-xdr!!!"),
            Err(XdrError::Malformed(_))
        ));
        let huge = vec![b'A'; MAX_XDR_INPUT_BYTES + 1];
        assert!(matches!(
            inspect_xdr_bytes(&huge),
            Err(XdrError::InputTooLarge)
        ));
    }
}
