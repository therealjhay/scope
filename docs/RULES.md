# SCOPE Rules Reference

This reference lists all implemented `v0.5` rules (matching `scope rules list` and `scope rules explain <ID>`) and clearly separates planned Phase 5 rules.

---

## Implemented Rules (`v0.5` — `rules 2026.12.2`)

| ID | Title | Severity | Method | Status |
| :--- | :--- | :--- | :--- | :--- |
| `SCP-SEC-001` | Stellar secret seed literal in a text file | `critical` | `deterministic` | Implemented |
| `SCP-SUP-001` | Soroban contract workspace without `Cargo.lock` | `low` | `deterministic` | Implemented |
| `SCP-ARITH-001` | Release profile without `overflow-checks` | `medium` | `deterministic` | Implemented |
| `SCP-AUTH-001` | State-changing contract function without `require_auth` | `high` | `heuristic` | Implemented *(see corpus precision note in `docs/BENCHMARK.md`)* |
| `SCP-AUTH-002` | Re-initializable initializer | `high` | `heuristic` | Implemented |
| `SCP-STOR-001` | Persistent or instance storage written but TTL never extended | `medium` | `heuristic` | Implemented |
| `SCP-AUTH-003` | Contract upgrade call without `require_auth` | `high` | `heuristic` | Implemented |
| `SCP-XCALL-001` | Cross-contract call to a caller-supplied address | `medium` | `heuristic` | Implemented |
| `SCP-STOR-002` | Unbounded growth of a stored collection | `medium` | `heuristic` | Implemented |
| `SCP-SUP-002` | Wildcard version or unpinned git dependency | `low` | `deterministic` | Implemented |
| `SCP-ARITH-002` | Narrowing integer cast | `low` | `heuristic` | Implemented |

Run `scope rules explain <ID>` for complete rationale, detection scope, blind spots, false-positive risks, example, fix, and authoritative references for any implemented rule.

### Additional Optional & Read-Only Checks
- `adapter.osv` (`SCP-OSV-001`, `scanner`, opt-in via `--enable-osv`): invokes local `osv-scanner` without shell execution.
- `scope inspect-xdr` (`SCP-XDR-001` `SetOptions` signer/threshold changes, `SCP-XDR-002` `AccountMerge`, `SCP-XDR-003` unlimited `ChangeTrust` limit): read-only bounded (1 MiB) XDR envelope checks.

---

## Planned Rules (Not Yet Implemented)

| ID | Title | Target Severity | Target Method | Planned Phase |
| :--- | :--- | :--- | :--- | :--- |
| `SCP-TX-001` | Non-TLS Horizon or RPC endpoint literal (pattern level) | `medium` | `deterministic` | Phase 5 (`v1.0`) — **planned** |
| `SCP-TX-002` | Mainnet and testnet indicators in one file (pattern level) | `medium` | `heuristic` | Phase 5 (`v1.0`) — **planned** |
