# VERIFY-6: Existing Soroban Tools Coverage Ledger Check

- **Status:** PASS (no existing Soroban static analyzer publishes a per-check/per-file coverage ledger with fail-closed `INCOMPLETE` verdicts)
- **Date:** 2026-12-22

## Tools Reviewed

| Tool | Analysis Method | Output Formats | Publishes Coverage Ledger? |
| :--- | :--- | :--- | :--- |
| **CoinFabrik Scout** (`cargo scout-audit`) | Compiler-backed Dylint lints over compiled Rust/Soroban crates | `html`, `md`, `pdf`, `json`, `sarif` | **No.** Reports vulnerability findings and detector results, but does not emit a per-file/per-check coverage ledger with `not_inspected` reasons or fail-closed `INCOMPLETE` verdicts. Also requires compiling the target crate. |
| **Clippy** (`cargo clippy`) | Compiler-backed Rust lints | text, JSON diagnostics | **No.** Compiler diagnostics only; requires building target code and provides no coverage ledger. |
| **Certora / Formal Verifiers** | Formal specification & verification of Soroban contracts | Proof/counterexample reports | **No.** Covers formally specified properties for audited contracts, not repository-wide static coverage ledgers (configs, secrets, manifests, skipped/unreadable/oversized files). |

## Conclusion

SCOPE's primary product wedge (PRD section 1.2) — **local-first, zero-execution inspection with a per-check/per-file coverage ledger where missing or failed required checks can never yield `CLEAR`** — remains distinct and complements compiler-backed tools like Scout.

Note: Scout's `--output-format json` and `--output-format sarif` support is also encouraging for future VERIFY-8 (Phase 5 Scout adapter).
