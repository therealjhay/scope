#!/usr/bin/env bash
set -euo pipefail

# Run all Go, Rust, and repository security/formatting linters.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "=== Checking Go formatting (gofmt) ==="
unformatted="$(gofmt -l cmd internal)"
if [ -n "$unformatted" ]; then
  echo "FAIL: Unformatted Go files:" >&2
  echo "$unformatted" >&2
  exit 1
fi

echo "=== Running go vet ==="
go vet ./...

echo "=== Running golangci-lint ==="
golangci-lint run ./...

echo "=== Checking Rust formatting (cargo fmt) ==="
(cd engine && cargo fmt --all -- --check)

echo "=== Running Rust clippy ==="
(cd engine && cargo clippy --workspace --all-targets -- -D warnings)

if command -v gitleaks >/dev/null 2>&1; then
  echo "=== Running gitleaks secret scan ==="
  gitleaks detect --source . --no-git --no-banner
else
  echo "WARN: gitleaks not installed; skipping local secret scan." >&2
fi

echo "PASS: All formatting and lint checks succeeded."
