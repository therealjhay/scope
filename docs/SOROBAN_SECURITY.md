# Soroban Smart Contract Security Reference

This document catalogues the Soroban smart contract vulnerability classes SCOPE targets and explicitly states the limits of static analysis.

---

## 1. Priority Soroban Vulnerability Classes

### 1.1 Authorization & Access Control
- **Missing `require_auth()` / `require_auth_for_args()`:** Public `#[contractimpl]` entrypoints that mutate state, transfer tokens, or change configuration without verifying caller authorization.
- **Unguarded Admin / Upgrade Entrypoints:** Functions invoking `env.deployer().update_current_contract_wasm(...)` or modifying stored admin addresses without strict existing-admin authorization.
- **Confused Deputy / Auth Scope Mismatch:** Authorizing an `Address` without binding critical parameters (amount, recipient, contract ID) where `require_auth_for_args` is required.

### 1.2 Storage, State & TTL Assumptions
- **Storage Tier Misuse:** Storing critical user balances or permissions in `temporary()` storage (subject to permanent eviction) or unbounded per-user maps in `instance()` storage (risking ledger entry size limits and DoS).
- **Missing TTL Extension:** Persistent or instance keys that are never extended with `extend_ttl(...)`, risking unexpected archival.
- **Unbounded Collections:** `Vec` or `Map` structures in contract storage that grow without cap, leading to resource/budget exhaustion.

### 1.3 Arithmetic & Panic Safety
- **Release-Profile Overflow:** Rust release builds wrap on integer overflow unless `overflow-checks = true` is configured in `Cargo.toml` or checked arithmetic (`checked_add`, `checked_sub`, `checked_mul`, `checked_div`) is used.
- **Unhandled `unwrap()` / `expect()`:** Panics in user-reachable paths that can cause griefing or unclear failure modes instead of typed `#[contracterror]` returns.

### 1.4 Cross-Contract Invocation & Re-entrancy
- **Unchecked External Contract Calls:** Invoking user-supplied contract addresses or updating internal accounting *after* an external contract call without re-entrancy protection.

---

## 2. Explicit Limits of Static Analysis

SCOPE's static Soroban analysis (`engine/crates/scope-soroban` + Cargo Clippy) provides fast, reproducible, evidence-backed detection of known unsafe patterns, **but**:
- Passing static checks **does not** prove a contract is free of economic, cryptographic, or business-logic vulnerabilities.
- Compilation success, passing unit tests, prior audits, or LLM agreement **never** constitute proof of contract safety.
- High-value Soroban contracts still require thorough threat modelling, fuzz/property testing, and independent manual security review.
