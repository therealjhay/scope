# SCOPE Corpus Precision Benchmark (P2-06)

**Date:** 2026-12-23  
**SCOPE Version:** `0.1.0` (`rules 2026.12.1`)  
**Corpus:** `stellar/soroban-examples` @ `2c482d3eafba836731fcde04569bf07aeac0aeaa` (Apache-2.0)  
**Recorded Run:** [`bench/results/soroban-examples.json`](../bench/results/soroban-examples.json)  
**Labels File:** [`bench/labels/soroban-examples.toml`](../bench/labels/soroban-examples.toml)

---

## 1. Corpus Summary

| Metric | Recorded Value |
| :--- | :--- |
| Contract crates detected | `51` |
| `soroban-sdk` versions observed | `28`, `28.0.0`, `30.0.0` |
| Files seen | `444` |
| Source/config files inspected | `439` (`100.0%` coverage; `5` binary/non-source files) |
| Parse failures (`soroban.parse`) | `0` |
| Total findings emitted | `35` |
| Verdict (`default` policy) | `REVIEW_REQUIRED` |

---

## 2. Per-Rule Labeled Precision (`soroban-examples`)

Precision gate (PRD section 11.5): minimum `5` labeled findings and precision `>= 0.70`.

| Rule ID | Method | Total | TP | FP | Unclear | Precision | Gate Note |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `SCP-SEC-001` | deterministic | 0 | 0 | 0 | 0 | N/A | 0 FPs on corpus; deterministic SEP-23 checksum validation verified on planted fixtures (`demo/vulnerable-vault` + unit tests). |
| `SCP-SUP-001` | deterministic | 0 | 0 | 0 | 0 | N/A | 0 FPs on corpus (all example crates commit `Cargo.lock`); verified on planted fixtures. |
| `SCP-ARITH-001` | deterministic | 2 | 2 | 0 | 0 | `1.00` | `< 5` findings on corpus (2 fuzz-crate manifests omit `overflow-checks = true`). |
| `SCP-AUTH-001` | heuristic | 10 | 2 | 8 | 0 | `0.20` | **Below 0.70 on toy examples:** 7 of 8 FPs are intentionally permissionless demo `increment()`/`inc()` counters and 1 is a Merkle-proof `claim()`. Flagged for owner review at Gate PG2. |
| `SCP-AUTH-002` | heuristic | 1 | 1 | 0 | 0 | `1.00` | `< 5` findings on corpus (`ttl/src/lib.rs:19` unguarded `setup()`). |
| `SCP-STOR-001` | heuristic | 22 | 22 | 0 | 0 | `1.00` | **Meets precision gate** (`22 >= 5`, precision `1.00`). |

---

## 3. Planted-Vulnerability Demo Recall (`demo/vulnerable-vault` & `demo/fixed-vault`)

- `demo/vulnerable-vault`: **5 / 5** planted issues detected (`SCP-SEC-001`, `SCP-SUP-001`, `SCP-ARITH-001`, `SCP-AUTH-001`, `SCP-AUTH-002`, `SCP-STOR-001` — 6 findings total because `initialize` triggers both `SCP-AUTH-001` and `SCP-AUTH-002`).
- `demo/fixed-vault`: **0** findings (`CLEAR`, exit `0`).

> **Scope of recall claims:** Recall figures apply strictly to the planted demo fixtures above and do not measure recall over unknown real-world vulnerabilities.
