# SCOPE — Stellar Hacks: Full Orbit Submission

**Project Name:** SCOPE (Stellar Contract and Operations Protection Engine)  
**Repository:** `https://github.com/therealjhay/scope` (Apache-2.0)  
**Track / Theme:** Wide-open developer tooling & security infrastructure for Stellar/Soroban  
**Live Testnet Contract (`scope-registry`):** `CDO74UXZPS2UZ4WQUMZZPX5VB6YPJMYD7232JLUQB42H235RUNMNMHLA`  
**Deploy TX:** `d337e543fbbabb272328f9d9cc27aa41de330fece6b91c491a1f890259f5743e`  
**Attestation TX:** `28c5527d4df164b0645b287277a7c39cdc46c4c0fbde32cde27507910fad9188` (Ledger `6493308`)

Every claim below is backed by a reproducible command in [`docs/CLAIMS.md`](CLAIMS.md).

---

## 1. Working Product (30 Points)

SCOPE builds from source on Rust `1.99.1` (`cargo build --release --locked`), passes `104` workspace tests plus `5` Soroban contract tests, and runs both offline and on Stellar Testnet:

- **Offline static scanner (`scope scan`):** Inspects directories and `.zip` archives with 13 built-in rules (`SCP-SEC-001` through `SCP-TX-002`) plus read-only Stellar `TransactionEnvelope` XDR inspection (`scope inspect-xdr`), emitting human, Schema v1 JSON, or SARIF 2.1.0 output with deterministic exit codes (`0`, `1`, `2`, `3`, `4`).
- **One-command local demo (`./scripts/run-demo.sh`):** Synthesizes a non-real demo seed at runtime into gitignored `demo/generated/` (`scripts/make-demo.sh`) and demonstrates `INCOMPLETE` (exit `3`), `BLOCKED` (exit `2`), `REVIEW_REQUIRED` (exit `4`), and `CLEAR` (exit `0`).
- **Live Soroban registry (`contracts/scope-registry`):** Deployed on Stellar Testnet via [`scripts/deploy_testnet.sh`](../scripts/deploy_testnet.sh) (`deployments/testnet.json`).
- **Opt-in on-chain attestation & keyless verification:**
  - `scope attest` shells out to the user's `stellar` CLI identity store (rejecting raw secret seeds), records `network_context` in the report, and anchors `(wasm_hash, attester) -> { report_sha256, verdict, rules_version, coverage_bps, ledger }` on Testnet.
  - `scope verify-onchain` performs a keyless read-only simulation (`--send=no`) and prints `MATCH` (exit `0`), `MISMATCH` (exit `2`), or `NOT_ATTESTED` (exit `3`) with attester, ledger, and an explicit safety disclaimer.
  - Judges can verify the live Testnet attestation in [`deployments/demo-report.json`](../deployments/demo-report.json) without owning a key or funded account.

---

## 2. Innovation (25 Points)

Most static analyzers report only what they found and stay silent about what they skipped or failed to parse. SCOPE pairs two mechanisms built specifically for Stellar/Soroban workflows:

1. **Deterministic Coverage Ledger:** Every scan records every check's status (`completed`, `not_applicable`, `disabled`, `failed`), every file class inspected, and every skipped file with its reason. A missing or failed required check can never produce `CLEAR` — it produces `INCOMPLETE` (exit `3`).
2. **Verifiable On-Chain Report Attestation (`scope-registry`):** Rather than claiming a contract is "safe," SCOPE anchors the exact SHA-256 of the Schema v1 report (including its coverage ledger, ruleset version, and verdict) to `(wasm_hash, attester)` on Stellar. Downstream integrators or CI pipelines can verify that a report has not been altered since attestation, while seeing the exact coverage basis points and ruleset version recorded on-chain.
3. **Dogfooded on its own contract:** Running `scope scan contracts/scope-registry` produces `VERDICT: CLEAR` with `100.0%` coverage (`9/9` files inspected, `0` findings across all 13 rules, optional external adapters explicitly shown as `disabled`), and that exact report is attested on Testnet at ledger `6493308`.

---

## 3. Market Fit (25 Points)

- **Target Users:** Soroban smart-contract engineers, protocol security reviewers, and CI maintainers who need fast, safe pre-compile checks on pull requests and third-party repos before executing untrusted `build.rs` scripts or procedural macros.
- **Complementary Position:** SCOPE is designed to run *before* compiler-backed tools such as CoinFabrik Scout (`cargo-scout-audit`) and full human audits. See [`docs/COMPARISON.md`](COMPARISON.md) (Scout was not run locally because `cargo-scout-audit` is not installed in this environment).
- **Honest Traction Status:** SCOPE has **no external pilot users or external traction yet** (tracked transparently in [`docs/PILOTS.md`](PILOTS.md) and [`docs/TRACTION.md`](TRACTION.md)).

---

## 4. Code Quality (20 Points)

- **Workspace Architecture:** Clean 6-crate Rust workspace (`scope-core`, `scope-ingest`, `scope-rules`, `scope-adapters`, `scope-xdr`, `scope-cli`) plus standalone `contracts/scope-registry` (`soroban-sdk 30.1.0`, constructor-only init, no admin, no upgrade path, persistent + instance TTL extension on every write).
- **Strict Lints & Security Hygiene:** `#![forbid(unsafe_code)]` across the workspace (`#![deny(unsafe_code)]` in `scope-registry`), `clippy::pedantic`, denied `unwrap_used` / `expect_used` / `panic`, `overflow-checks = true` in release profiles, `cargo-deny` network-crate ban on the CLI workspace, `cargo-audit` clean, and zero committed secrets (`gitleaks` clean).
- **Documentation & Governance:** Apache-2.0 [`LICENSE`](../LICENSE), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md), frozen [`docs/REPORT_SCHEMA.md`](REPORT_SCHEMA.md), [`docs/DECISIONS.md`](DECISIONS.md), [`docs/LIMITATIONS.md`](LIMITATIONS.md), and [`docs/CLAIMS.md`](CLAIMS.md).
