# SCOPE

**Stellar Contract and Operations Protection Engine**  
*Trust nothing. Verify everything. Report what you did not check.*

> **Status:** Phase 0 (Foundation and Verification). Core scanning, coverage ledger, policy engine, and CLI commands are scheduled for Phases 1–3. Nothing is claimed as available until implemented and tested.

## What SCOPE Is

SCOPE is a single-binary, local-first Rust CLI tool that inspects Stellar and Soroban projects without compiling or executing target code. It produces evidence-backed findings, a **coverage ledger** stating exactly what was and was not checked, and a deterministic policy verdict (`CLEAR`, `WARNING`, `REVIEW_REQUIRED`, `BLOCKED`, or `INCOMPLETE`).

## What SCOPE Is Not

- Not an audit replacement or a guarantee that a contract or project is safe.
- Not a compiler, wallet, signer, deployer, sandbox, or hosted service.
- Never executes project build scripts, proc macros, or target tooling.

## Workspace Layout

- `crates/scope-core`: data model, coverage ledger, policy engine, verdicts, report, redaction
- `crates/scope-ingest`: safe directory and archive ingestion, limits, file classification
- `crates/scope-rules`: Stellar and Soroban security checks
- `crates/scope-cli`: `scope` CLI binary

## Building & Testing (Phase 0)

```bash
cargo build --workspace
cargo test --workspace
```

## License

Apache License 2.0 ([LICENSE](LICENSE)) — pending final owner confirmation before first public push (Decision D-8).
