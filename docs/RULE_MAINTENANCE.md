# SCOPE Rule Maintenance Process (`P5-05`)

This document defines how SCOPE keeps its Soroban and Stellar security rules accurate across new `soroban-sdk` and Stellar protocol releases.

---

## 1. Trigger Events

Run this maintenance cycle whenever:

1. A new minor or major version of `soroban-sdk` is published on crates.io.
2. A new Stellar protocol upgrade introduces or deprecates storage, authorization, or contract-upgrade primitives.
3. A pilot user or external security reviewer reports a false positive or missed pattern.

---

## 2. Maintenance Procedure

1. **Re-run `VERIFY-7`:** Check `soroban-sdk` public APIs for changes to `#[contractimpl]`, `require_auth`, `require_auth_for_args`, `env.storage().{persistent,instance,temporary}()`, `extend_ttl`, `env.deployer().update_current_contract_wasm`, and `Client::new`. Update [`docs/spikes/VERIFY-7.md`](spikes/VERIFY-7.md) with the new SDK version and date.
2. **Refresh Pinned Corpus & Fixtures:**
   - Update `fixtures/corpus/MANIFEST.toml` to a pinned commit of `stellar/soroban-examples` targeting the new SDK version (and verify `syn` parses 100% of `.rs` files).
   - Add regression fixtures under `fixtures/rules/<RULE_ID>/{positive,negative}/` for any new syntax or edge case.
3. **Re-run Corpus Benchmark & Precision Gate:**
   - Run `SCOPE_DETERMINISTIC=1 scope scan fixtures/corpus/repos/soroban-examples --format json --output bench/results/soroban-examples.json`.
   - Label every new or changed finding in `bench/labels/soroban-examples.toml` and regenerate `docs/BENCHMARK.md`.
   - Update `RuleStatus` (`Stable` vs `Experimental`) in `crates/scope-rules/src/registry.rs` from the measured precision data (`>= 5` findings and `>= 0.70` precision).
4. **Bump `RULES_VERSION`:**
   - Increment `RULES_VERSION` (`YYYY.MM.N`) in `crates/scope-core/src/lib.rs` whenever rule detection logic, severity, or rule catalog membership changes.
   - Update `docs/RULES.md` and `CHANGELOG.md`.
5. **Verify Full Gate:**
   - Run `make check` (`fmt`, `clippy`, `cargo-deny`, `cargo-audit`, `cargo test --workspace`) and `gitleaks git --no-banner`.

---

## 3. Maintenance Run Log

| Date | Trigger | `soroban-sdk` Observed | `RULES_VERSION` | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-25` | Initial `v1.0` dry-run (`P5-05`) | `28`, `28.0.0`, `30.0.0` (`soroban-examples @ 2c482d3`) | `2026.12.3` | 51 contracts, 131/131 `.rs` parsed (0 parse errors), 42 findings labeled, `SCP-XCALL-001` set to `experimental` (`0.67` precision). |
| `2026-12-26` | `SCP-XCALL-001` `__constructor` FP fix | `28`, `28.0.0`, `30.0.0` (`soroban-examples @ 2c482d3`) | `2026.12.4` | 51 contracts, 41 findings labeled; `SCP-XCALL-001` graduated to `stable` (`4/5 = 0.80` precision >= `0.70` gate). |
