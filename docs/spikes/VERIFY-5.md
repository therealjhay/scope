# VERIFY-5 — `stellar-xdr` Crate Verification Spike

**Date:** 2026-12-24
**Task:** `P4-05` / `VERIFY-5`
**Crate Verified:** `stellar-xdr v30.0.0` (`license = "Apache-2.0"`, MSRV `1.87.0`, features `["base64"]`)

## Verification Criteria & Observed Results

1. **Dependency & License Hygiene (`cargo deny check`):**
   - Result: **PASS** (`advisories ok, bans ok, licenses ok, sources ok`).
   - Confirmed no banned networking or async runtime crates (`reqwest`, `hyper`, `tokio`, `ureq`, `socket2`, etc.) are pulled in by `stellar-xdr v30.0.0` with `features = ["base64"]`.
2. **Security Advisories (`cargo audit`):**
   - Result: **PASS** (0 vulnerabilities across 215 workspace crate dependencies).
3. **API Compatibility Finding:**
   - In `stellar-xdr v30.0.0`, protocol types (`TransactionEnvelope`, `OperationBody`, `Limits`, `ReadXdr`, `WriteXdr`, etc.) are exported at the crate root (`stellar_xdr::*`) rather than under a `stellar_xdr::curr` submodule as in earlier `22.x` releases.
4. **Operation Decoding & Deterministic Checks (`cargo test -p scope-xdr`):**
   - Decoded `TransactionV1Envelope` with `Payment`, `InvokeHostFunction`, `SetOptions`, `AccountMerge`, and `ChangeTrust` operations.
   - Verified deterministic findings:
     - `SCP-XDR-001` (`SetOptions` modifying signer/thresholds)
     - `SCP-XDR-002` (`AccountMerge`)
     - `SCP-XDR-003` (`ChangeTrust` with `i64::MAX` limit)
   - Verified bounded input rejection (`> 1 MiB` -> `InputTooLarge`, empty -> `EmptyInput`, malformed -> `Malformed`).
   - Added `fuzz/fuzz_targets/fuzz_xdr.rs` for `cargo-fuzz` coverage.
