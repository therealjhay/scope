#!/usr/bin/env bash
set -euo pipefail

# End-to-end Stellar Testnet demo for SCOPE (E6):
#   1. Scan contracts/scope-registry offline -> deployments/demo-report.json
#   2. Fund a testnet identity via Friendbot (if not already present)
#   3. Submit on-chain attestation via `scope attest` (records network_context)
#   4. Verify keyless on-chain via `scope verify-onchain` -> MATCH (exit 0)
#   5. Verify tamper detection -> MISMATCH (exit 2) & unattested -> NOT_ATTESTED (exit 3)
#   6. Write real hashes and explorer links to deployments/demo-run.json

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BIN="${SCOPE_BIN:-target/release/scope}"
IDENTITY="${SCOPE_DEMO_IDENTITY:-scope-demo-attester}"
DEPLOY_JSON="$REPO_ROOT/deployments/testnet.json"
REPORT_PATH="$REPO_ROOT/deployments/demo-report.json"
DEMO_RUN_JSON="$REPO_ROOT/deployments/demo-run.json"

if ! command -v stellar >/dev/null 2>&1; then
  echo "error: 'stellar' CLI not found on PATH. Install from https://developers.stellar.org/docs/tools/cli" >&2
  exit 1
fi

if [ ! -f "$DEPLOY_JSON" ]; then
  echo "error: $DEPLOY_JSON not found. Run ./scripts/deploy_testnet.sh first." >&2
  exit 1
fi

if [ ! -x "$BIN" ]; then
  echo "Building SCOPE release binary..."
  cargo build --release --locked
fi

# Read contract_id and wasm_hash from deployments/testnet.json via python3.
CONTRACT_ID="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["contract_id"])' "$DEPLOY_JSON")"
WASM_HASH="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["wasm_hash"])' "$DEPLOY_JSON")"

if ! stellar keys public-key "$IDENTITY" >/dev/null 2>&1; then
  echo "Creating and funding testnet identity '$IDENTITY' via Friendbot..."
  stellar keys generate "$IDENTITY" --network testnet --fund
fi
ATTESTER_PUB="$(stellar keys public-key "$IDENTITY" | tr -d '[:space:]')"

echo "============================================================"
echo "STEP 1: Offline scan of contracts/scope-registry"
echo "============================================================"
SCOPE_DETERMINISTIC=1 "$BIN" scan contracts/scope-registry --format json --output "$REPORT_PATH"

echo ""
echo "============================================================"
echo "STEP 2: Opt-in on-chain attestation via scope attest"
echo "============================================================"
ATTEST_OUT="$(mktemp)"
TAMPERED_REPORT="$(mktemp)"
trap 'rm -f "$ATTEST_OUT" "$TAMPERED_REPORT"' EXIT

"$BIN" attest "$REPORT_PATH" \
  --wasm-hash "$WASM_HASH" \
  --network testnet \
  --source "$IDENTITY" \
  --contract-id "$CONTRACT_ID" \
  --format json > "$ATTEST_OUT"

cat "$ATTEST_OUT"

echo ""
echo "============================================================"
echo "STEP 3: Keyless on-chain verification (expect MATCH, exit 0)"
echo "============================================================"
"$BIN" verify-onchain "$REPORT_PATH" \
  --wasm-hash "$WASM_HASH" \
  --attester "$ATTESTER_PUB" \
  --network testnet \
  --contract-id "$CONTRACT_ID"

echo ""
echo "============================================================"
echo "STEP 4: Tamper check (expect MISMATCH, exit 2)"
echo "============================================================"
cp "$REPORT_PATH" "$TAMPERED_REPORT"
printf ' ' >> "$TAMPERED_REPORT"
set +e
"$BIN" verify-onchain "$TAMPERED_REPORT" \
  --wasm-hash "$WASM_HASH" \
  --attester "$ATTESTER_PUB" \
  --network testnet \
  --contract-id "$CONTRACT_ID"
MISMATCH_RC=$?
set -e
echo "Observed tamper exit code: $MISMATCH_RC (expected 2)"
[ "$MISMATCH_RC" -eq 2 ]

echo ""
echo "============================================================"
echo "STEP 5: Unattested Wasm check (expect NOT_ATTESTED, exit 3)"
echo "============================================================"
ZERO_HASH="0000000000000000000000000000000000000000000000000000000000000000"
set +e
"$BIN" verify-onchain "$REPORT_PATH" \
  --wasm-hash "$ZERO_HASH" \
  --attester "$ATTESTER_PUB" \
  --network testnet \
  --contract-id "$CONTRACT_ID"
NOT_ATTESTED_RC=$?
set -e
echo "Observed unattested exit code: $NOT_ATTESTED_RC (expected 3)"
[ "$NOT_ATTESTED_RC" -eq 3 ]

# Write real captured hashes and verification evidence to deployments/demo-run.json.
python3 - "$ATTEST_OUT" "$DEMO_RUN_JSON" "$CONTRACT_ID" <<'PY'
import datetime, json, sys
attest = json.load(open(sys.argv[1]))
out_path = sys.argv[2]
contract_id = sys.argv[3]
record = {
    "network": attest["network"],
    "contract_id": contract_id,
    "target_scanned": "contracts/scope-registry",
    "report_path": "deployments/demo-report.json",
    "wasm_hash": attest["wasm_hash"],
    "attester": attest["attester"],
    "report_sha256": attest["report_sha256"],
    "verdict": attest["verdict"],
    "rules_version": attest["rules_version"],
    "coverage_bps": attest["coverage_bps"],
    "ledger": attest["ledger"],
    "attest_tx_hash": attest["tx_hash"],
    "network_context": attest["network_context"],
    "verified_statuses": {
        "original_report": "MATCH",
        "tampered_report": "MISMATCH",
        "unattested_wasm": "NOT_ATTESTED",
    },
    "recorded_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "explorer_links": {
        "contract": f"https://stellar.expert/explorer/testnet/contract/{contract_id}",
        "attest_tx": attest["explorer_tx_url"],
    },
}
with open(out_path, "w") as f:
    json.dump(record, f, indent=2)
    f.write("\n")
PY

echo ""
echo "Wrote demo run evidence to: $DEMO_RUN_JSON"
cat "$DEMO_RUN_JSON"
echo ""
echo "TESTNET DEMO COMPLETE."
