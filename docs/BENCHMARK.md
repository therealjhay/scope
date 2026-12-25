# SCOPE Corpus Precision Benchmark (`P2-06` & `P5-03`)

**Date:** 2026-12-25  
**SCOPE Version:** `0.1.0` (`rules 2026.12.3`, 13 rules active)  
**Corpus:** `stellar/soroban-examples` @ `2c482d3eafba836731fcde04569bf07aeac0aeaa` (Apache-2.0)  
**Recorded Run:** [`bench/results/soroban-examples.json`](../bench/results/soroban-examples.json)  
**Labels File:** [`bench/labels/soroban-examples.toml`](../bench/labels/soroban-examples.toml)

---

## 1. Corpus Summary

| Metric | Recorded Value |
| :--- | :--- |
| Contract crates detected | `51` *(exceeds Phase 5 >= 20 contract target)* |
| `soroban-sdk` versions observed | `28`, `28.0.0`, `30.0.0` |
| Files seen | `444` |
| Source/config files inspected | `439` (`100.0%` coverage; `5` binary/non-source files) |
| Parse failures (`soroban.parse`) | `0` |
| Total findings emitted (all 13 rules) | `42` |
| Verdict (`default` policy) | `REVIEW_REQUIRED` |

---

## 2. Per-Rule Labeled Precision (`soroban-examples`, 51 Contracts)

Precision gate (PRD section 11.5): minimum `5` labeled findings and precision `>= 0.70`.

| Rule ID | Method | Total | TP | FP | Unclear | Precision | Status & Gate Note |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `SCP-SEC-001` | deterministic | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs on corpus; SEP-23 checksum validation verified on planted fixtures. |
| `SCP-SUP-001` | deterministic | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs on corpus (all example crates commit `Cargo.lock`). |
| `SCP-ARITH-001` | deterministic | 2 | 2 | 0 | 0 | `1.00` | **Stable** — `< 5` findings (2 fuzz-crate manifests omit `overflow-checks = true`). |
| `SCP-AUTH-001` | heuristic | 10 | 2 | 8 | 0 | `0.20` | **Stable (documented caveat)** — 7 of 8 FPs are intentionally permissionless demo `increment()`/`inc()` counters and 1 is a Merkle-proof `claim()`. |
| `SCP-AUTH-002` | heuristic | 1 | 1 | 0 | 0 | `1.00` | **Stable** — `< 5` findings (`ttl/src/lib.rs:19` unguarded `setup()`). |
| `SCP-STOR-001` | heuristic | 22 | 22 | 0 | 0 | `1.00` | **Stable — Meets precision gate** (`22 >= 5`, precision `1.00`). |
| `SCP-AUTH-003` | heuristic | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs (`upgradeable_contract` properly calls `admin.require_auth()`). |
| `SCP-XCALL-001` | heuristic | 6 | 4 | 2 | 0 | `0.67` | **Experimental** — Below `0.70` gate (`__constructor` param and seller-authorized token sweep `withdraw()` flagged); marked `experimental` in `registry.rs`. |
| `SCP-STOR-002` | heuristic | 1 | 1 | 0 | 0 | `1.00` | **Stable** — `< 5` findings; detected real unbounded `nullifiers` `Vec` growth in `privacy-pools/contract/src/lib.rs:311`. |
| `SCP-SUP-002` | deterministic | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs on corpus; verified on wildcard & unpinned-git fixtures. |
| `SCP-ARITH-002` | heuristic | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs on corpus; verified on narrowing-cast fixtures. |
| `SCP-TX-001` | deterministic (pattern-level) | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs on corpus; verified on cleartext vs TLS/localhost fixtures. |
| `SCP-TX-002` | heuristic (pattern-level) | 0 | 0 | 0 | 0 | N/A | **Stable** — 0 FPs on corpus; verified on mixed-network vs single-network fixtures. |

---

## 3. Planted-Vulnerability Demo Recall (`demo/vulnerable-vault` & `demo/fixed-vault`)

- `demo/vulnerable-vault`: **5 / 5** planted issues detected (`SCP-SEC-001`, `SCP-SUP-001`, `SCP-ARITH-001`, `SCP-AUTH-001`, `SCP-AUTH-002`, `SCP-STOR-001`).
- `demo/fixed-vault`: **0** findings (`CLEAR`, exit `0`).

> **Scope of recall claims:** Recall figures apply strictly to the planted demo fixtures above and do not measure recall over unknown real-world vulnerabilities.
