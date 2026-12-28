#!/usr/bin/env bash
set -euo pipefail

# Generate a runnable vulnerable demo vault in a gitignored directory
# (demo/generated/vulnerable-vault) with a runtime-synthesized SEP-23
# checksum-valid test seed. No secret or key-like literal is ever committed.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-$REPO_ROOT/demo/generated/vulnerable-vault}"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/config"
cp -R "$REPO_ROOT/demo/vulnerable-vault/." "$OUT_DIR/"

# Synthesize a deterministic, non-real SEP-23 Ed25519 secret seed (version 0x90 +
# 32 zero bytes + little-endian CRC16-XModem, RFC 4648 Base32 without padding).
synthesize_seed() {
  if command -v python3 >/dev/null 2>&1; then
    python3 - <<'PY'
import base64
payload = bytes([0x90]) + bytes(32)
crc = 0
for b in payload:
    crc ^= b << 8
    for _ in range(8):
        crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
raw = payload + crc.to_bytes(2, "little")
print(base64.b32encode(raw).decode("ascii"))
PY
  elif command -v python >/dev/null 2>&1; then
    python - <<'PY'
import base64
payload = bytes([0x90]) + bytes(32)
crc = 0
for b in payload:
    crc ^= b << 8
    for _ in range(8):
        crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
raw = payload + crc.to_bytes(2, "little")
print(base64.b32encode(raw).decode("ascii"))
PY
  else
    echo "error: python3 (or python) is required to synthesize the runtime demo seed" >&2
    exit 1
  fi
}

SEED="$(synthesize_seed)"

cat > "$OUT_DIR/config/dev.env" <<EOF
# Runtime-generated synthetic all-zero-entropy test seed for SCOPE demo S1 (NOT a real wallet key)
STELLAR_NETWORK=testnet
STELLAR_SIGNER_SEED=$SEED
EOF

echo "Generated demo vault at: $OUT_DIR"
