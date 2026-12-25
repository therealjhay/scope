# SCOPE Rules Reference

This reference lists all 13 implemented `v1.0` rules (matching `scope rules list` and `scope rules explain <ID>`), plus optional external scanner adapters and read-only XDR checks.

---

## Implemented Built-in Rules (`rules 2026.12.3`)

| ID | Title | Severity | Method | Status |
| :--- | :--- | :--- | :--- | :--- |
| `SCP-SEC-001` | Stellar secret seed literal in a text file | `critical` | `deterministic` | Stable |
| `SCP-SUP-001` | Soroban contract workspace without `Cargo.lock` | `low` | `deterministic` | Stable |
| `SCP-ARITH-001` | Release profile without `overflow-checks` | `medium` | `deterministic` | Stable |
| `SCP-AUTH-001` | State-changing contract function without `require_auth` | `high` | `heuristic` | Stable *(see corpus precision note in `docs/BENCHMARK.md`)* |
| `SCP-AUTH-002` | Re-initializable initializer | `high` | `heuristic` | Stable |
| `SCP-STOR-001` | Persistent or instance storage written but TTL never extended | `medium` | `heuristic` | Stable |
| `SCP-AUTH-003` | Contract upgrade call without `require_auth` | `high` | `heuristic` | Stable |
| `SCP-XCALL-001` | Cross-contract call to a caller-supplied address | `medium` | `heuristic` | Experimental *(precision `0.67` on corpus; see `docs/BENCHMARK.md`)* |
| `SCP-STOR-002` | Unbounded growth of a stored collection | `medium` | `heuristic` | Stable |
| `SCP-SUP-002` | Wildcard version or unpinned git dependency | `low` | `deterministic` | Stable |
| `SCP-ARITH-002` | Narrowing integer cast | `low` | `heuristic` | Stable |
| `SCP-TX-001` | Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level) | `medium` | `deterministic` | Stable |
| `SCP-TX-002` | Mainnet and testnet indicators in one file (pattern-level) | `medium` | `heuristic` | Stable |

Run `scope rules explain <ID>` for complete rationale, detection scope, blind spots, false-positive risks, example, fix, and authoritative references for any rule.

---

## Optional Adapters & Read-Only XDR Checks

- `adapter.osv` (`SCP-OSV-001`, `scanner`, opt-in via `--enable-osv`): invokes local `osv-scanner` without shell execution (queries `osv.dev` with dependency metadata only).
- `adapter.scout` (`SCP-SCOUT-001`, `scanner`, opt-in via `--enable-scout`): ingests `cargo-scout-audit --output-format sarif` output (prints warning that target Rust compilation occurs).
- `scope inspect-xdr` (`SCP-XDR-001` `SetOptions` signer/threshold changes, `SCP-XDR-002` `AccountMerge`, `SCP-XDR-003` unlimited `ChangeTrust` limit): read-only bounded (1 MiB) XDR envelope checks.
