# Gate G3 — Version `1.0` Release Readiness Checklist

**Status:** All Phase 5 engineering deliverables (`P5-01`–`P5-05`, release workflow, and `v1.0` docs) are complete locally; awaiting owner push, external security review (`O-9`), pilot/referral milestones (`O-5`, `O-6`), and publication (`O-8`, `P5-07`).

## Engineering Deliverables Completed (`P5-01`–`P5-08`)

- [x] `P5-01`: `VERIFY-8` spike ([`docs/spikes/VERIFY-8.md`](spikes/VERIFY-8.md)) and optional opt-in Scout adapter (`crates/scope-adapters/src/scout.rs`, `--enable-scout`, `scope doctor` status, SARIF 2.1.0 ingestion tagged `Method::Scanner`).
- [x] `P5-02`: Pattern-level rules `SCP-TX-001` and `SCP-TX-002` (`crates/scope-rules/src/tx_rules.rs`, `RULES_VERSION = 2026.12.3`, 13 total rules, positive/negative fixtures, labeled `pattern-level` in findings and `rules explain`).
- [x] `P5-03`: 51-contract labeled benchmark across all 13 rules ([`bench/results/soroban-examples.json`](../bench/results/soroban-examples.json), [`bench/labels/soroban-examples.toml`](../bench/labels/soroban-examples.toml), [`docs/BENCHMARK.md`](BENCHMARK.md)); `SCP-XCALL-001` updated to `experimental` from measured `0.67` precision.
- [x] `P5-04`: Report Schema v1 frozen with `1.x` compatibility policy in [`docs/REPORT_SCHEMA.md`](REPORT_SCHEMA.md).
- [x] `P5-05`: Rule maintenance process documented and dry-run logged in [`docs/RULE_MAINTENANCE.md`](RULE_MAINTENANCE.md).
- [x] `P5-06` (template): External security review tracking log created in [`docs/EXTERNAL_REVIEW.md`](EXTERNAL_REVIEW.md).
- [x] `P5-07` (CI): Windows `x86_64-pc-windows-msvc` artifact added to [`.github/workflows/release.yml`](../.github/workflows/release.yml) after confirming Windows CI green (run `51605928099`).
- [x] `P5-08`: Updated `README.md`, `docs/RULES.md`, `CHANGELOG.md`, [`docs/TRACTION.md`](TRACTION.md), and this Gate G3 checklist.

## Owner Action Items Required to Close Gate G3

- [ ] Push `main` to `origin` and confirm all 4 CI jobs (`ubuntu-latest`, `macos-latest`, `windows-latest`, `cargo-deny & cargo-audit`) pass.
- [ ] Complete external pilot engagements (`O-5`) and ecosystem referral (`O-6`) in `docs/PILOTS.md` and `docs/TRACTION.md`.
- [ ] Arrange independent Stellar security reviewer (`O-9`) and track/close findings in `docs/EXTERNAL_REVIEW.md`.
- [ ] Publish distribution channels (`P5-07`: crates.io, Homebrew tap, GitHub Marketplace Action) and push `v1.0.0` tag (`O-8`).
