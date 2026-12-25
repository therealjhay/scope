# VERIFY-8 — Scout (`cargo-scout-audit`) Adapter Verification Spike

**Date:** 2026-12-25
**Task:** `P5-01` / `VERIFY-8`

## Findings

1. **Machine-Readable Output Format:**
   - `cargo-scout-audit` supports `--output-format sarif` (SARIF 2.1.0) and `--output-format json`.
   - SARIF 2.1.0 (`runs[].results[]` with `ruleId`, `level`, `message.text`, and `locations[].physicalLocation`) provides a stable, schema-defined machine-readable interface.
2. **Security Boundary & Execution Model:**
   - Unlike SCOPE's built-in static rules (which never compile or execute target code), `cargo-scout-audit` uses `dylint` / `cargo` to compile the target Soroban crate, which executes `build.rs` and procedural macros.
   - Therefore `adapter.scout` **must be disabled by default** and require an explicit opt-in flag (`--enable-scout`) accompanied by a `stderr` disclosure warning that target code compilation will occur.
3. **Local Environment Check:**
   - `which cargo-scout-audit` returned not installed on the development host, confirming the `Unavailable` state path must be first-class and never break the `default` policy.

## Decision

- Implement `adapter.scout` in `crates/scope-adapters/src/scout.rs` (disabled by default, opt-in via `--enable-scout`, direct `Command` without a shell, bounded timeout and stdout cap, SARIF 2.1.0 ingestion tagged `Method::Scanner` / `SCP-SCOUT-001`).
- Report `adapter.scout` availability in `scope doctor`.
