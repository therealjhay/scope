# Gate G2 — Public Beta (`v0.5`) Release Readiness Checklist

**Status:** Engineering deliverables complete locally; awaiting owner review, push, Windows CI confirmation, and external pilot/referral milestones (`O-5`, `O-6`, `O-8`) before entering Phase 5.

## Engineering Deliverables Completed (`P4-01`–`P4-10`)

- [x] `P4-01`: Composite GitHub Action (`action.yml`) + workflow guide (`docs/GITHUB_ACTION.md`).
- [x] `P4-02`: SARIF 2.1.0 output (`--format sarif`) with ledger-gap `toolExecutionNotifications` (`crates/scope-cli/src/sarif.rs`).
- [x] `P4-03`: Five new `v0.5` rules (`SCP-AUTH-003`, `SCP-XCALL-001`, `SCP-STOR-002`, `SCP-SUP-002`, `SCP-ARITH-002`) with AST extraction, explain entries, and positive/negative fixtures (`RULES_VERSION = 2026.12.2`).
- [x] `P4-04`: Optional `osv-scanner` external adapter (`crates/scope-adapters`, `--enable-osv`, `scope doctor` status, disabled by default).
- [x] `P4-05`: `VERIFY-5` spike (`docs/spikes/VERIFY-5.md`, `stellar-xdr 30.0.0` passing `cargo-deny` & `cargo-audit`), bounded read-only `scope inspect-xdr` (`crates/scope-xdr`), deterministic XDR risk findings (`SCP-XDR-001`–`003`), and `fuzz/fuzz_targets/fuzz_xdr.rs`.
- [x] `P4-06`: `scope verify <REPORT>` offline policy re-evaluator rejecting unsupported `schema_version`.
- [x] `P4-07`: Pilot log template (`docs/PILOTS.md`, zero fabricated entries).
- [x] `P4-08`: Privacy-safe opt-in summary export (`--summary-out <FILE>`, zero paths/names/snippets).
- [x] `P4-09`: `windows-latest` added to `.github/workflows/ci.yml` + cross-platform path normalization test in `scope-ingest`.
- [x] `P4-10`: Updated `README.md`, `docs/RULES.md`, `CHANGELOG.md`, and this Gate G2 checklist.

## Owner Action Items Required to Close Gate G2

- [ ] Push `main` to `origin` and confirm CI passes across `ubuntu-latest`, `macos-latest`, `windows-latest`, `cargo-deny`, and `cargo-audit`.
- [ ] Run external pilot engagements (`O-5`) and record real results in `docs/PILOTS.md`.
- [ ] Record independent referral (`O-6`) once obtained.
- [ ] Tag and publish `v0.5.0` release (`O-8`) after confirming all checks green.
