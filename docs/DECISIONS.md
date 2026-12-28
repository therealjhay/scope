# SCOPE Architectural & Product Decisions

This document records the baseline decisions from PRD v1.1 (section 2), owner-required decisions, and any conservative engineering defaults applied during implementation (section 0, rule 7).

---

## 1. PRD v1.1 Baseline Decisions (D-1 to D-14)

| ID | Decision | Value | Status | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **D-1** | Language | Rust only, single Cargo workspace, no Go | Active | Single toolchain matching Soroban developers, single-binary distribution, `syn` parsing. |
| **D-2** | Analysis method | Parse with `syn` and `toml`. Never compile or run `cargo` against target projects. | Active | Compiling executes proc macros and `build.rs`, violating principle 4. |
| **D-3** | Policy engine | Built-in deterministic TOML policy evaluator | Active | Smaller, testable, and self-contained for v1.0; OPA/Rego remains in backlog. |
| **D-4** | Verdict names | `CLEAR`, `WARNING`, `REVIEW_REQUIRED`, `BLOCKED`, `INCOMPLETE` (`PASS` is never used) | Active | `PASS` implies safety; `CLEAR` states only that required checks ran without crossing policy thresholds. |
| **D-5** | Verdict precedence | `BLOCKED` > `INCOMPLETE` > `REVIEW_REQUIRED` > `WARNING` > `CLEAR` | Active | Known blocking findings are always reported even when a scan is incomplete. |
| **D-6** | Exit codes | `0` (CLEAR/WARNING/REVIEW_REQUIRED when `fail_on_review=false`), `1` (error/usage/clap parse error), `2` (BLOCKED), `3` (INCOMPLETE), `4` (REVIEW_REQUIRED with `fail_on_review=true`) | Active | Stable CI contract avoiding `clap`'s default exit code `2` collision with `BLOCKED`. |
| **D-7** | Platforms | Linux `x86_64`, macOS `arm64`, and Windows `x86_64` verified green in CI | Active | Only advertise platforms tested in CI (confirmed green in CI run `51605928099` and `51766044335`). |
| **D-8** | License | Apache-2.0 (`LICENSE` present in repo) | Active | Explicit patent grant; matches `stellar/soroban-examples`, `soroban-sdk`, and `stellar-xdr` (`Apache-2.0`). |
| **D-9** | Telemetry | None (opt-in manual summary export in P4-08) | Active | Enforces local-first promise. |
| **D-10** | Persistence | None in v1.0 (reports are files) | Active | Minimizes attack surface and code complexity. |
| **D-11** | Network | Strictly offline for `scope scan` (enforced via `deny.toml` HTTP/socket crate ban). Network access is allowed **only** for explicit opt-in commands: `scope attest`, `scope verify-onchain` (shelling out to the user's `stellar` CLI), and `--enable-osv`. | Active | Preserves Principle 3 (local-first `scan`) while enabling verifiable on-chain attestation without adding HTTP crates or handling private keys in SCOPE. |
| **D-12** | AI | None in core | Active | Strict determinism and evidence-only verdicts. |
| **D-13** | Sustainability model | **OWNER DECISION REQUIRED** before any grant application (options: grant-funded OSS, open core, paid support/rule updates) | **Pending owner decision** (Owner Task O-3) | Ongoing rule maintenance across Soroban SDK releases has recurring cost. |
| **D-14** | Schedule inputs | **Stellar Hacks: Full Orbit (DoraHacks):** Submissions open `2026-12-14`, deadline `2026-12-29`, wide-open theme, `$10,000` prize pool. All repository commits (`2026-12-20` onward) fall inside the submission period. | Active | Confirmed by owner on `2026-12-28`; recorded in `docs/HACKATHON_AUDIT.md`. |
| **D-15** | On-chain attestation boundary | `scope attest` and `scope verify-onchain` shell out to the user's installed `stellar` CLI and its identity store; SCOPE never reads, stores, or accepts raw private keys or secret seeds (`S...`). Network usage is recorded in the report's `network_context` field. | Active | Enforces zero key handling in SCOPE while enabling keyless read-only judge verification (`--send=no`) and keeping `scope scan` 100% offline. |

---

## 2. Precision Gate Threshold (PRD Section 11.5)

- **Minimum labeled findings for stability:** `5`
- **Minimum precision for stability:** `0.70`
- Rules below either threshold ship as `experimental` (severity capped at `low`, excluded from `BLOCKED` and `REVIEW_REQUIRED`). Owner may tune this threshold before Gate G1.

---

## 3. Conservative Engineering Defaults (Phase 0)

- **Pinned Rust Toolchain (`rust-toolchain.toml`):** Pinned to `1.99.1` with `rustfmt` and `clippy` components to match the local verified environment and ensure reproducible CI builds.
- **Strict Workspace Lints (`Cargo.toml`):** `#![forbid(unsafe_code)]`, `clippy::pedantic`, and `deny` on `unwrap_used`, `expect_used`, and `panic` across all workspace crates, plus `overflow-checks = true` in `[profile.release]`.
- **Internal Workspace Path Versions:** All internal path dependencies declare explicit `version = "0.1.0"` alongside `path = ...` so `cargo-deny` enforces `wildcards = "deny"` strictly without relaxing wildcard rules.
- **Secret Hygiene in Tests:** No raw 56-character `S...` secret seed literal is committed in source or tests; all SEP-23 test vectors are synthesized programmatically from deterministic byte arrays (verified with `gitleaks`).
