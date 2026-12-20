# SCOPE Local Development Guide

This guide describes how to set up and work in the local SCOPE development environment.

---

## 1. Required Toolchains

| Tool | Baseline Version | Purpose |
| :--- | :--- | :--- |
| Go | `1.27.5` | Main CLI, orchestration, scanner adapters, SQLite, OPA integration |
| Rust (`rustc` / `cargo`) | `1.99.1` | Security-critical inspection engine (`engine/`) |
| `rustfmt` & `clippy` | Rust toolchain bundled | Rust formatting and strict lint enforcement |
| `golangci-lint` | `2.16.0` | Go static analysis and linting |
| `gitleaks` | `8.30.1` | Secret detection during development and CI |
| `osv-scanner` | `2.7.0` | Dependency vulnerability scanning |
| `sqlite3` | `3.54+` | Local scan history inspection |

Optional scanners used in later milestones (Milestone 5–8): `yara`, `clamscan`, `trivy`, `syft`, `grype`, `opa`, `stellar` CLI.

---

## 2. Common Commands

```bash
# Build both Go CLI (bin/scope) and Rust engine
make build

# Run Go (-race) and Rust tests
make test

# Run repository governance checks, go vet, rustfmt, clippy, and all tests
make check

# Format Go and Rust code
make fmt
```

---

## 3. Security & Governance Rules

- Never commit `.env` files, real Stellar secret keys (`S...`), or live API tokens.
- Keep commits atomic, tested, and aligned with [DEVELOPMENT_ROADMAP.md](../DEVELOPMENT_ROADMAP.md).
- Do not add `Co-authored-by` trailers; all commits remain under the sole repository owner (`therealjhay`).
