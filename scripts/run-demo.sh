#!/usr/bin/env bash
set -euo pipefail

# One-command 3-minute SCOPE demo runner (PRD P3-05): S5 -> S1 -> S2 -> S4.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

BIN="${SCOPE_BIN:-target/release/scope}"
if [ ! -x "$BIN" ]; then
  echo "Building release binary..."
  cargo build --release --locked
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "============================================================"
echo "STEP 1 (S5): Broken Rust syntax -> INCOMPLETE (exit 3)"
echo "============================================================"
cp -R demo/fixed-vault "$TMP_DIR/s5-broken"
printf 'pub fn broken( {\n' > "$TMP_DIR/s5-broken/src/broken.rs"
set +e
"$BIN" scan "$TMP_DIR/s5-broken"
RC=$?
set -e
echo "Observed exit code: $RC (expected 3)"
[ "$RC" -eq 3 ]

echo ""
echo "============================================================"
echo "STEP 2 (S1): demo/vulnerable-vault -> BLOCKED (exit 2)"
echo "============================================================"
set +e
"$BIN" scan demo/vulnerable-vault
RC=$?
set -e
echo "Observed exit code: $RC (expected 2)"
[ "$RC" -eq 2 ]

echo ""
echo "============================================================"
echo "STEP 3 (S2): vulnerable-vault without seed (--policy ci) -> REVIEW_REQUIRED (exit 4)"
echo "============================================================"
cp -R demo/vulnerable-vault "$TMP_DIR/s2-review"
rm -f "$TMP_DIR/s2-review/config/dev.env"
set +e
"$BIN" scan "$TMP_DIR/s2-review" --policy ci
RC=$?
set -e
echo "Observed exit code: $RC (expected 4)"
[ "$RC" -eq 4 ]

echo ""
echo "============================================================"
echo "STEP 4 (S4): demo/fixed-vault -> CLEAR (exit 0)"
echo "============================================================"
"$BIN" scan demo/fixed-vault
echo "Observed exit code: 0 (expected 0)"
echo ""
echo "DEMO COMPLETE."
