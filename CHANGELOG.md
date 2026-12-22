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
