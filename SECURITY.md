# Security Policy

## Security Posture

- **No Execution of Project Content:** SCOPE parses source and manifests without compiling or executing target code, build scripts, or proc macros.
- **Fail-Closed Coverage Honesty:** A missing or failed required check can never produce `CLEAR`.
- **Local-First:** No network crates are permitted in core crates during v0.1–v0.3 (enforced by `cargo-deny`).
- **Memory Safety:** `#![forbid(unsafe_code)]` is enforced across all workspace crates.

## Reporting a Vulnerability

Report security issues directly to the repository owner (`therealjhay`) via private GitHub security advisory. Never include real Stellar secret keys or live production credentials in reports.
