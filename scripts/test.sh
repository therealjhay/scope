#!/usr/bin/env bash
set -euo pipefail

# Unified local automated test runner for SCOPE.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== 1. Repository structure & governance checks ==="
./scripts/verify-repo-structure.sh

echo "=== 2. Go unit & race tests ==="
go test -race -count=1 -v ./...

echo "=== 3. Rust workspace tests ==="
(cd engine && cargo test --workspace --locked)

echo "=== 4. Binary smoke checks ==="
TMP_BIN="$(mktemp)"
trap 'rm -f "$TMP_BIN"' EXIT
go build -o "$TMP_BIN" ./cmd/scope
"$TMP_BIN" version
(cd engine && cargo run --quiet --locked -- --version)

echo "PASS: All automated tests and smoke checks succeeded."
