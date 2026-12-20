# Changelog

All notable changes to **SCOPE** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Initial repository directory structure, `.gitignore`, `.gitattributes`, 100-commit `DEVELOPMENT_ROADMAP.md`, `DEVELOPMENT_LOG.md`, `CHANGELOG.md`, and repository structure verification script (`scripts/verify-repo-structure.sh`).
- Project `README.md` and detailed `docs/PRODUCT_SPEC.md` covering vision, inspection domains, verdict system, and non-goals.
- Governance and policy documentation: `CONTRIBUTING.md` (single-owner policy), `SECURITY.md`, and `PRIVACY.md`.
- Architecture and interface documentation: `ARCHITECTURE.md` and `docs/API.md`.
- Stellar and Soroban threat model documentation: `THREAT_MODEL.md`, `docs/STELLAR_SECURITY.md`, and `docs/SOROBAN_SECURITY.md`.
- Go module (`go.mod`), `internal/version` package with unit tests, and initial `cmd/scope` entry point.
- Rust workspace (`engine/Cargo.toml`) and `scope-engine-cli` crate with `#![forbid(unsafe_code)]`, strict clippy lints, and unit tests.
- Local development `Makefile`, `.env.example`, and `docs/DEVELOPMENT.md`.
- Formatting and linting configuration: `.golangci.yml`, `engine/rustfmt.toml`, and `scripts/lint.sh`.
- Automated test infrastructure: `scripts/test.sh`, `cmd/scope/main_test.go`, `docs/TESTING.md`, and read-only `.github/workflows/ci.yml`.
