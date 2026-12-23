# SCOPE Limitations

SCOPE is a static, local-first inspection tool. It **never** proves that a contract, wallet, or repository is safe, and it is **not** a replacement for a manual security audit or formal verification.

---

## 1. Architectural Limits

- **No Compilation or Execution:** Because SCOPE never runs `cargo`, proc macros, `build.rs`, or contract tests, it cannot resolve macro-generated code, type-level invariants, trait dispatch across crates, or runtime gas/budget behavior.
- **No Network Verification (`v0.1`–`v0.3`):** Offline-only; cannot query live Soroban RPC, Horizon, or vulnerability databases (optional OSV adapter is planned for Phase 4).
- **Binary & Archive Files:** Binary files (`.wasm`, images, executables) are not inspected for secrets or logic. Nested archives inside `.zip` inputs are not expanded and are listed as `not_inspected`.

---

## 2. Limits by Language

| Language / Class | `v0.1` Coverage |
| :--- | :--- |
| **Rust (`.rs`)** | Full `syn` syntax parsing (single-pass AST cache) for Soroban rules + secret seed detection (`SCP-SEC-001`). |
| **TOML (`Cargo.toml`, `Cargo.lock`)** | Manifest & lockfile rules (`SCP-SUP-001`, `SCP-ARITH-001`, ecosystem detection) + `SCP-SEC-001`. |
| **Env / JSON / YAML / JS / TS / Text** | Text-level `SCP-SEC-001` secret seed detection only in `v0.1`. No JS/TS AST analysis. |
| **Binary / Media / Nested Archives** | Not inspected; explicitly counted in the coverage ledger. |

---

## 3. Limits by Rule (`v0.1`)

- **`SCP-SEC-001`:** Detects unencoded 56-character checksum-valid Stellar `S...` seeds only. Misses split/encoded/encrypted secrets, BIP-39 mnemonics, and keys in binary files.
- **`SCP-SUP-001`:** Checks presence of `Cargo.lock` at the workspace root; does not audit dependency CVEs.
- **`SCP-ARITH-001`:** Inspects `profile.release.overflow-checks` in `Cargo.toml`. Inherited profiles (`inherits = ...`) are not resolved and emit `needs_human` (`REVIEW_REQUIRED`).
- **`SCP-AUTH-001`:** Heuristic. Resolves same-crate helpers one level deep by name only (ignoring modules/generics). Misses authorization deeper than one hop or delegated to external contracts; flags intentionally permissionless state-mutating functions unless suppressed in `.scope-baseline.toml`.
- **`SCP-AUTH-002`:** Heuristic. Matches initializer names (`initialize`, `init`, `setup`, `init_*`) excluding `__constructor`. Misses custom-named initializers or guards checking the wrong key.
- **`SCP-STOR-001`:** Heuristic. Any single `extend_ttl` call in non-test code of a crate suppresses the finding even if it does not cover every written key.
