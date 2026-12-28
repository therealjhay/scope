# SCOPE 3-Minute Demo Script

This script walks through SCOPE's core differentiators in ~3 minutes:
1. **Offline coverage ledger & verdicts** (`INCOMPLETE` → `BLOCKED` → `REVIEW_REQUIRED` → `CLEAR`) without compiling target code.
2. **Live Stellar Testnet attestation & keyless verification** (`scan` → `attest` → `verify-onchain` for `MATCH`, `MISMATCH`, and `NOT_ATTESTED`).

---

## Part 1 — Offline Coverage Ledger Demo (~90s)

Run the one-command offline demo (automatically synthesizes the demo seed into gitignored `demo/generated/` via `scripts/make-demo.sh`):

```bash
./scripts/run-demo.sh
```

What to highlight on screen:
1. **Step 1 (`S5`, exit `3` — `INCOMPLETE`):** A single syntax error in a Rust file causes `soroban.parse` to fail. SCOPE refuses to report `CLEAR` and explains what was not checked in the Coverage Ledger.
2. **Step 2 (`S1`, exit `2` — `BLOCKED`):** `demo/generated/vulnerable-vault` triggers `SCP-SEC-001` (runtime-generated synthetic SEP-23 seed) with **zero raw secret printed** — the value is redacted in output.
3. **Step 3 (`S2`, exit `4` — `REVIEW_REQUIRED`):** Scanning `demo/vulnerable-vault` (no seed) under `--policy ci` flags missing `require_auth`, re-init risk, missing `extend_ttl`, and `overflow-checks = false`.
4. **Step 4 (`S4`, exit `0` — `CLEAR`):** `demo/fixed-vault` passes all required checks with `100.0%` coverage and still prints the explicit disclaimer that `CLEAR` is not a guarantee of safety.

---

## Part 2 — Live Stellar Testnet Attestation & Keyless Verification (~90s)

### Option A: Keyless Verification (Judge Path — Zero Keys Needed)

Verify the real Testnet attestation of `contracts/scope-registry` recorded at ledger `6493308`:

```bash
./target/release/scope verify-onchain deployments/demo-report.json \
  --wasm-hash 97da51ff34b6d314c5447aaced8f7e3848aeb85c150dfb53989504442a47fe6d
```

Expected output:
- Status: `MATCH` (exit `0`)
- Attester: `GCLRPQJZWQ7OPEMKYZKQCQBIVRFTMRPXQ2KWT34O52Z6KPLVXAHFGTT6`
- Ledger: `6493308`
- Contract ID: `CDO74UXZPS2UZ4WQUMZZPX5VB6YPJMYD7232JLUQB42H235RUNMNMHLA`
- Explicit disclaimer: proves the report hash was recorded on-chain, not that the contract is safe.

Open the live explorer links:
- Contract: `https://stellar.expert/explorer/testnet/contract/CDO74UXZPS2UZ4WQUMZZPX5VB6YPJMYD7232JLUQB42H235RUNMNMHLA`
- Attestation TX: `https://stellar.expert/explorer/testnet/tx/28c5527d4df164b0645b287277a7c39cdc46c4c0fbde32cde27507910fad9188`

### Option B: Full Testnet Run (Creates & Friendbot-Funds an Identity)

```bash
./scripts/testnet_demo.sh
```

This runs:
1. Offline `scope scan contracts/scope-registry --format json --output deployments/demo-report.json` (`CLEAR`, `100.0%` coverage).
2. Opt-in `scope attest` via `stellar` CLI (records `network_context` in the report and submits to Testnet).
3. Keyless `scope verify-onchain` proving `MATCH` (exit `0`), `MISMATCH` on a 1-byte tampered copy (exit `2`), and `NOT_ATTESTED` on an unattested Wasm hash (exit `3`).
