# SCOPE

**Stellar Contract and Operations Protection Engine**  
*Trust nothing. Verify everything. Report what you did not check.*

---

## Problem & Who SCOPE Is For

Soroban developers, security reviewers, and CI maintainers often need to inspect untrusted or pre-release Stellar repositories before compiling them. Running `cargo` or compiler-backed linters executes `build.rs` scripts and procedural macros, and most static scanners only list findings without showing which files were skipped, which checks failed, or how to prove later which report corresponded to a deployed Wasm artifact.

SCOPE solves this in two steps:
1. **Offline static inspection (`scope scan`)** — parses Rust/Soroban source and TOML configs with `syn` and `toml` without compiling or executing target code, producing evidence-backed findings, a **coverage ledger** (every check and file that ran, failed, or was skipped), and a deterministic verdict (`BLOCKED`, `INCOMPLETE`, `REVIEW_REQUIRED`, `WARNING`, or `CLEAR`).
2. **Opt-in on-chain attestation (`scope attest` & `scope verify-onchain`)** — anchors a report's SHA-256 digest, verdict, ruleset version, and coverage basis points to the `scope-registry` Soroban contract on Stellar Testnet via the user's installed `stellar` CLI (SCOPE never handles private keys), enabling anyone to verify report integrity on-chain without owning a key.

---

## How to Run (Quickstart — 6 Steps)

Requires Rust `1.99.1` (pinned in [`rust-toolchain.toml`](rust-toolchain.toml)), `python3` (for demo scripts), and optionally [`stellar` CLI](https://developers.stellar.org/docs/tools/cli) (`30.1.0`) for on-chain verification/attestation.

```bash
# 1. Clone the repository
git clone https://github.com/therealjhay/scope.git && cd scope

# 2. Build the release binary (or install to PATH: cargo install --path crates/scope-cli --locked)
cargo build --release --locked

# 3. Run the offline 3-minute demo (generates runtime demo secrets into gitignored demo/generated/)
./scripts/run-demo.sh

# 4. Dogfood-scan the scope-registry Soroban contract offline
./target/release/scope scan contracts/scope-registry

# 5. Verify the live Stellar Testnet attestation WITHOUT owning a key (requires `stellar` CLI)
./target/release/scope verify-onchain deployments/demo-report.json \
  --wasm-hash 97da51ff34b6d314c5447aaced8f7e3848aeb85c150dfb53989504442a47fe6d

# 6. (Optional) Run the full Testnet flow yourself (auto-creates & Friendbot-funds a testnet identity)
./scripts/testnet_demo.sh
```

> **Note for Judges:** Step 5 is strictly read-only (`stellar contract invoke --send=no`) and requires **no secret key, wallet, or funded account**. It reads `--contract-id` from [`deployments/testnet.json`](deployments/testnet.json) and `--attester` from [`deployments/demo-run.json`](deployments/demo-run.json), outputting `MATCH` with the attester address, ledger `6493308`, and an explicit safety disclaimer.

---

## Live Stellar Testnet References

All on-chain artifacts below were produced by [`scripts/deploy_testnet.sh`](scripts/deploy_testnet.sh) and [`scripts/testnet_demo.sh`](scripts/testnet_demo.sh) and recorded verbatim in [`deployments/testnet.json`](deployments/testnet.json) and [`deployments/demo-run.json`](deployments/demo-run.json):

| Artifact | Value | Explorer |
| :--- | :--- | :--- |
| **Network** | Stellar Testnet (`Test SDF Network ; September 2015`) | — |
| **`scope-registry` Contract ID** | `CDO74UXZPS2UZ4WQUMZZPX5VB6YPJMYD7232JLUQB42H235RUNMNMHLA` | [View Contract](https://stellar.expert/explorer/testnet/contract/CDO74UXZPS2UZ4WQUMZZPX5VB6YPJMYD7232JLUQB42H235RUNMNMHLA) |
| **`scope-registry` Wasm Hash** | `97da51ff34b6d314c5447aaced8f7e3848aeb85c150dfb53989504442a47fe6d` (`3696` bytes) | — |
| **Deploy TX Hash** | `d337e543fbbabb272328f9d9cc27aa41de330fece6b91c491a1f890259f5743e` | [View Deploy TX](https://stellar.expert/explorer/testnet/tx/d337e543fbbabb272328f9d9cc27aa41de330fece6b91c491a1f890259f5743e) |
| **Attestation TX Hash** | `28c5527d4df164b0645b287277a7c39cdc46c4c0fbde32cde27507910fad9188` | [View Attest TX](https://stellar.expert/explorer/testnet/tx/28c5527d4df164b0645b287277a7c39cdc46c4c0fbde32cde27507910fad9188) |
| **Attester Public Key** | `GCLRPQJZWQ7OPEMKYZKQCQBIVRFTMRPXQ2KWT34O52Z6KPLVXAHFGTT6` | — |
| **Attested Ledger** | `6493308` | — |
| **Attested Report SHA-256** | `6450e708e414da84762a8c38208e6061968a734286709f82dbe66e0079e88bbc` ([`deployments/demo-report.json`](deployments/demo-report.json)) | — |

---

## Dogfood Result: SCOPE Scanning `contracts/scope-registry`

Running `./target/release/scope scan contracts/scope-registry` produces the real, unfiltered output below (all 13 built-in rules completed, `0` findings, `100.0%` source/config coverage; optional external adapters explicitly reported as `disabled`):

```text
SCOPE 0.1.0  rules 2026.12.4  policy default@1
Input: scope-registry (dir)   Files: 9 seen, 9 inspected (100.0% of source/config)

VERDICT: CLEAR
  CLEAR means required checks ran and no finding crossed the policy threshold. It does not mean the project is safe.

COVERAGE LEDGER
  check              method         required  status         files  findings
  ingest.inventory   deterministic  yes       completed      9      0
  SCP-ARITH-001      deterministic  yes       completed      1      0
  SCP-ARITH-002      heuristic      no        completed      1      0
  SCP-AUTH-001       heuristic      yes       completed      1      0
  SCP-AUTH-002       heuristic      yes       completed      1      0
  SCP-AUTH-003       heuristic      no        completed      1      0
  SCP-SEC-001        deterministic  yes       completed      9      0
  SCP-STOR-001       heuristic      yes       completed      1      0
  SCP-STOR-002       heuristic      no        completed      1      0
  SCP-SUP-001        deterministic  yes       completed      1      0
  SCP-SUP-002        deterministic  no        completed      1      0
  SCP-TX-001         deterministic  no        completed      3      0
  SCP-TX-002         heuristic      no        completed      3      0
  SCP-XCALL-001      heuristic      no        completed      1      0
  soroban.parse      deterministic  yes       completed      2      0
  adapter.osv        scanner        no        disabled       0      0
    reason: optional OSV-Scanner adapter disabled by default (pass --enable-osv)
  adapter.scout      scanner        no        disabled       0      0
    reason: optional Scout adapter disabled by default (pass --enable-scout to opt in)
```

---

## What SCOPE Is Not

- Not an audit replacement and never a guarantee that a contract or project is safe.
- An on-chain attestation proves only that a report SHA-256 was recorded by an attester at a ledger — **not** that the contract is safe.
- Never handles raw private keys or secret seeds (`scope attest` rejects raw `S...` seeds and delegates signing to the user's `stellar` CLI identity store).
- Never runs `cargo`, `build.rs`, proc macros, or target project tooling during `scope scan` (optional `--enable-scout` warns explicitly before invoking `cargo-scout-audit`).
- Makes zero network requests during `scope scan` (enforced by `cargo-deny` crate bans in [`deny.toml`](deny.toml)). Network access is strictly opt-in for `scope attest`, `scope verify-onchain`, and `--enable-osv`.

---

## Implemented Commands

- `scope scan <PATH>` (`--policy`, `--format human|json|sarif`, `--output`, `--summary-out`, `--baseline`, `--enable-osv`, `--enable-scout`, `--no-snippets`, `--include-info`, `--fail-on-review`, `--exclude`, `--threads`, `--quiet`, `--verbose`, `--max-file-size`, `--max-files`, `--max-total-bytes`)
- `scope attest <REPORT> --wasm-hash <HASH> --network testnet --source <IDENTITY>` (`--contract-id`, `--output`, `--format human|json`) — submits an on-chain attestation via `stellar` CLI and records `network_context` in the report
- `scope verify-onchain <REPORT> --wasm-hash <HASH>` (`--attester`, `--network`, `--contract-id`, `--format human|json`) — keyless read-only verification returning `MATCH` (exit `0`), `MISMATCH` (exit `2`), or `NOT_ATTESTED` (exit `3`)
- `scope verify <REPORT>` (`--policy`, `--fail-on-review`) — offline re-evaluation of saved Schema v1 JSON reports without running new checks
- `scope inspect-xdr <FILE or ->` (`--format human|json`) — bounded (1 MiB) read-only Stellar `TransactionEnvelope` inspector
- `scope version [--json]` | `scope doctor` | `scope init [--force]` | `scope rules list` | `scope rules explain <ID>`

---

## Comparison & Traction (Honest Status)

- **Tool Comparison:** See [`docs/COMPARISON.md`](docs/COMPARISON.md). SCOPE complements compiler-backed tools like CoinFabrik Scout by running pre-compile with a coverage ledger and on-chain attestation. Scout (`cargo-scout-audit`) was **not run locally** because it is not installed in the build environment.
- **External Pilots & Traction:** **None yet.** See [`docs/PILOTS.md`](docs/PILOTS.md) and [`docs/TRACTION.md`](docs/TRACTION.md).

---

## Documentation

- [Verifiable Claims Ledger](docs/CLAIMS.md) | [Hackathon Audit](docs/HACKATHON_AUDIT.md) | [Hackathon Submission Draft](docs/SUBMISSION.md)
- [Rules Reference](docs/RULES.md) | [Rule Sources](docs/RULE_SOURCES.md) | [Rule Maintenance](docs/RULE_MAINTENANCE.md)
- [Policy Engine & Exit Codes](docs/POLICY.md) | [Report Schema v1 (Frozen)](docs/REPORT_SCHEMA.md)
- [Limitations](docs/LIMITATIONS.md) | [Threat Model](docs/THREAT_MODEL.md) | [Decisions](docs/DECISIONS.md)
- [Corpus Precision Benchmark](docs/BENCHMARK.md) | [Performance Timings](bench/results/timings.md) | [Tool Comparison](docs/COMPARISON.md)
- [3-Minute Demo Script](docs/DEMO.md) | [GitHub Action Usage](docs/GITHUB_ACTION.md)
- [Pilot Log](docs/PILOTS.md) | [Traction Ledger](docs/TRACTION.md) | [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md)

## License

Apache License 2.0 ([LICENSE](LICENSE)).
