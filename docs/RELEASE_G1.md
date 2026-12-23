# SCOPE Gate G1 (Hackathon Release Candidate `v0.1.0`) Verification Checklist (P3-07)

- **Date:** 2026-12-23
- **Version:** `0.1.0` (`rules 2026.12.1`, `schema 1`)
- **Platform Verified Locally:** Apple M2 (`Darwin arm64`, Rust `1.99.1`)

---

## Gate G1 Checklist & Recorded Evidence

| # | Gate G1 Criterion (PRD 15.2) | Command / Evidence | Result |
| :--- | :--- | :--- | :--- |
| 1 | PG0, PG1, PG2 passed | Phases 0–2 completed and verified (`69` tests prior to Phase 3; `72` tests now) | **PASS** |
| 2 | Code formatted & Clippy clean (`-D warnings`) | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings; `#![forbid(unsafe_code)]`, `unwrap`/`expect`/`panic` denied) |
| 3 | Dependency security (`cargo-deny` network ban & `cargo-audit`) | `cargo deny check && cargo audit` | **PASS** (`advisories ok, bans ok, licenses ok, sources ok`, 0 vulnerabilities) |
| 4 | All unit, property, fixture, schema, determinism, and S1–S6 E2E tests pass | `cargo test --workspace` | **PASS** (`72` tests passed, `0` failed) |
| 5 | Secret hygiene across full Git history | `gitleaks git --no-banner` | **PASS** (`0` leaks) |
| 6 | Fuzz targets present and fuzz-smoke runs with zero crashes | `fuzz/fuzz_targets/{fuzz_strkey,fuzz_policy,fuzz_zip,fuzz_soroban_rules}.rs` + `crates/scope-cli/tests/fuzz_smoke.rs` (384 proptest cases) | **PASS** (Note: 10-minute `cargo-fuzz` libFuzzer run requires nightly + `cargo-fuzz` installation) |
| 7 | Performance & memory benchmarks recorded | `bench/results/timings.json` & `bench/results/timings.md` (`scope version`: `4.12 ms`, small: `17.3 ms / 4.77 MB`, medium 444 files: `306.8 ms / 24.5 MB`, large 5,000 files: `1.35 s / 38.67 MB`, stripped binary: `3.62 MB`) | **PASS** |
| 8 | Release workflow builds Linux x86_64 & macOS arm64 binaries with SHA-256 checksums and S1/S4 smoke tests | `.github/workflows/release.yml` (triggered when owner pushes a `v*` tag) | **READY** *(awaits owner push & tag)* |
| 9 | 3-minute demo script runs end-to-end (`S5 -> S1 -> S2 -> S4`) | `./scripts/run-demo.sh` (`exit 3`, `exit 2`, `exit 4`, `exit 0` verified in `< 2s`) | **PASS** |
| 10 | Labeled corpus precision table published | `docs/BENCHMARK.md`, `bench/results/soroban-examples.json`, `bench/labels/soroban-examples.toml` (51 crates, 444 files, 35 findings labeled honestly) | **PASS** |
| 11 | Complete Phase 3 documentation set; planned features labeled planned | `README.md`, `docs/{DECISIONS,RULE_SOURCES,RULES,POLICY,REPORT_SCHEMA,LIMITATIONS,THREAT_MODEL,BENCHMARK,COMPARISON,DEMO,PILOT_KIT,RELEASE_G1}.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE` | **PASS** |
| 12 | Owner actions before public release / tag | Owner confirms D-8 license (`Apache-2.0`), pushes `main` & `v0.1.0` tag (O-8), records demo video (O-7), and fills D-13/D-14 as needed | **OWNER ACTION** |
