#!/usr/bin/env bash
set -euo pipefail

# Fetch pinned public Soroban corpus repositories defined in fixtures/corpus/MANIFEST.toml.
# Clones into fixtures/corpus/repos/ (gitignored).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TARGET_DIR="$REPO_ROOT/fixtures/corpus/repos/soroban-examples"
COMMIT="2c482d3eafba836731fcde04569bf07aeac0aeaa"
URL="https://github.com/stellar/soroban-examples.git"

mkdir -p "$(dirname "$TARGET_DIR")"

if [ ! -d "$TARGET_DIR/.git" ]; then
  git clone --no-checkout "$URL" "$TARGET_DIR"
fi

git -C "$TARGET_DIR" fetch --depth 1 origin "$COMMIT"
git -C "$TARGET_DIR" checkout --force "$COMMIT"

ACTUAL="$(git -C "$TARGET_DIR" rev-parse HEAD)"
if [ "$ACTUAL" != "$COMMIT" ]; then
  echo "FAIL: expected commit $COMMIT, got $ACTUAL" >&2
  exit 1
fi

echo "OK: soroban-examples checked out at $ACTUAL"
