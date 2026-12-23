# Changelog

All notable changes to **SCOPE** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- Redirected project architecture to PRD v1.1: single-binary, Rust-only Cargo workspace (`scope-core`, `scope-ingest`, `scope-rules`, `scope-cli`) with pinned `rust-toolchain.toml` and `#![forbid(unsafe_code)]` across all crates (P0-01).

### Added
- `deny.toml` network-crate ban list and Linux/macOS CI workflow (`.github/workflows/ci.yml`) running `fmt`, `clippy`, `test`, `cargo-deny`, and `cargo-audit` (P0-02).
- Pinned Soroban corpus manifest (`fixtures/corpus/MANIFEST.toml`), fetch script, and `VERIFY-1`/`VERIFY-4` parse spike confirming 131/131 `.rs` files parse with `syn v2.0.119` (P0-03).
- SEP-23 StrKey secret seed validator (`crates/scope-core/src/strkey.rs`) and `VERIFY-2` spike documentation (P0-04).
- `VERIFY-7` Soroban SDK API and Cargo profile verification, `VERIFY-3` authoritative rule references (`docs/RULE_SOURCES.md`), `VERIFY-6` competitor ledger check, `VERIFY-9` SCF handbook facts, and `docs/DECISIONS.md` (P0-05 to P0-08).
- Phase 1 core engine and CLI (`P1-01` to `P1-12`): Schema v1 data model (`schema/report.v1.schema.json`, `docs/REPORT_SCHEMA.md`), secret redaction and terminal sanitization with property tests, safe directory and in-memory ZIP ingestion with hostile-archive guards, parallel panic/timeout-isolated `CheckRunner`, coverage ledger builder, TOML policy engine (`policies/{default,strict,ci}.toml`, `docs/POLICY.md`) with verdict truth table, v0.1 rules (`SCP-SEC-001`, `SCP-SUP-001`, `SCP-ARITH-001`) and fixtures, human report renderer, atomic report writer, CLI (`scan`, `version`, `doctor`, `init`, `rules list`), and E2E determinism tests.
- Phase 2 Soroban rules and demo (`P2-01` to `P2-10`): Soroban ecosystem detection (`detect_ecosystem`), single-pass `Send + Sync` `RustParseCache` and `soroban.parse` check with test-code skipping, `SCP-AUTH-001`, `SCP-AUTH-002`, `SCP-STOR-001` with positive/negative fixtures, `.scope-baseline.toml` suppression engine, `scope rules explain <ID>`, labeled `soroban-examples` precision benchmark (`bench/results/soroban-examples.json`, `bench/labels/soroban-examples.toml`, `docs/BENCHMARK.md`), `demo/vulnerable-vault` & `demo/fixed-vault`, and Demo Scenarios `S1`–`S6` E2E tests.
- Phase 3 hardening, docs, and Gate G1 release candidate (`P3-01` to `P3-08`): 4 `cargo-fuzz` targets and panic-free `fuzz_smoke` property tests, recorded release binary size (`3.62 MB`) and timing/RSS benchmarks (`bench/results/timings.json`), tagged Linux/macOS release workflow (`.github/workflows/release.yml`), complete documentation set (`README.md`, `docs/{RULES,LIMITATIONS,THREAT_MODEL,COMPARISON,DEMO,PILOT_KIT,RELEASE_G1}.md`), and one-command demo runner (`scripts/run-demo.sh`).
