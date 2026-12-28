#!/usr/bin/env bash
set -euo pipefail

# Build and deploy contracts/scope-registry to Stellar Testnet using the local
# `stellar` CLI identity store. Never handles raw private keys or mainnet.
# Captures real contract ID, wasm hash, and deploy transaction hash into
# deployments/testnet.json.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONTRACT_DIR="$REPO_ROOT/contracts/scope-registry"
WASM_PATH="$CONTRACT_DIR/target/wasm32v1-none/release/scope_registry.wasm"
OUT_FILE="${1:-$REPO_ROOT/deployments/testnet.json}"
IDENTITY="${SCOPE_TESTNET_IDENTITY:-scope-deployer}"

if ! command -v stellar >/dev/null 2>&1; then
  echo "error: 'stellar' CLI not found on PATH. Install from https://developers.stellar.org/docs/tools/cli" >&2
  exit 1
fi

if ! stellar keys public-key "$IDENTITY" >/dev/null 2>&1; then
  echo "Creating and funding testnet identity '$IDENTITY' via Friendbot..."
  stellar keys generate "$IDENTITY" --network testnet --fund
fi

DEPLOYER_PUB="$(stellar keys public-key "$IDENTITY" | tr -d '[:space:]')"
echo "Deployer public key ($IDENTITY): $DEPLOYER_PUB"

echo "Building scope-registry Wasm..."
(cd "$CONTRACT_DIR" && stellar contract build)

if [ ! -f "$WASM_PATH" ]; then
  echo "error: expected Wasm artifact not found at $WASM_PATH" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  WASM_HASH="$(sha256sum "$WASM_PATH" | awk '{print $1}')"
else
  WASM_HASH="$(shasum -a 256 "$WASM_PATH" | awk '{print $1}')"
fi
WASM_SIZE="$(wc -c < "$WASM_PATH" | tr -d '[:space:]')"

echo "Deploying scope-registry to Stellar Testnet..."
DEPLOY_LOG="$(mktemp)"
trap 'rm -f "$DEPLOY_LOG"' EXIT

CONTRACT_ID="$(
  stellar contract deploy \
    --wasm "$WASM_PATH" \
    --source-account "$IDENTITY" \
    --network testnet \
    2> "$DEPLOY_LOG" | tr -d '[:space:]'
)"

cat "$DEPLOY_LOG" >&2

# Extract the 64-hex deploy transaction hash emitted by stellar-cli (last tx hash in log).
DEPLOY_TX_HASH="$(
  grep -Eo '[0-9a-f]{64}' "$DEPLOY_LOG" | grep -v "$WASM_HASH" | tail -n 1 || true
)"

if [ -z "$CONTRACT_ID" ]; then
  echo "error: failed to capture contract ID from stellar contract deploy" >&2
  exit 1
fi

if [ -z "$DEPLOY_TX_HASH" ]; then
  echo "error: failed to capture deploy transaction hash from stellar contract deploy log" >&2
  exit 1
fi

DEPLOYED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
mkdir -p "$(dirname "$OUT_FILE")"

cat > "$OUT_FILE" <<EOF
{
  "network": "testnet",
  "network_passphrase": "Test SDF Network ; September 2015",
  "contract_name": "scope-registry",
  "contract_id": "$CONTRACT_ID",
  "wasm_hash": "$WASM_HASH",
  "wasm_size_bytes": $WASM_SIZE,
  "deploy_tx_hash": "$DEPLOY_TX_HASH",
  "deployer_public_key": "$DEPLOYER_PUB",
  "deployed_at_utc": "$DEPLOYED_AT",
  "explorer_links": {
    "contract": "https://stellar.expert/explorer/testnet/contract/$CONTRACT_ID",
    "deploy_tx": "https://stellar.expert/explorer/testnet/tx/$DEPLOY_TX_HASH"
  }
}
EOF

echo "Wrote deployment record to: $OUT_FILE"
cat "$OUT_FILE"
