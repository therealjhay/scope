#!/usr/bin/env bash
set -euo pipefail

# Verify SCOPE repository baseline structure, tracking documents, and governance invariants.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

echo "Checking required top-level directories..."
required_dirs=(
  "cmd/scope"
  "internal"
  "engine"
  "policies"
  "fixtures"
  "docs"
  "scripts"
  "web"
)

for dir in "${required_dirs[@]}"; do
  [ -d "$dir" ] || fail "Missing required directory: $dir"
done

echo "Checking required baseline files..."
required_files=(
  "LICENSE"
  ".gitignore"
  ".gitattributes"
  "README.md"
  "CONTRIBUTING.md"
  "SECURITY.md"
  "PRIVACY.md"
  "ARCHITECTURE.md"
  "THREAT_MODEL.md"
  "DEVELOPMENT_ROADMAP.md"
  "DEVELOPMENT_LOG.md"
  "CHANGELOG.md"
)

for file in "${required_files[@]}"; do
  [ -f "$file" ] || fail "Missing required file: $file"
done

echo "Checking 100-commit roadmap completeness..."
for i in $(seq -w 1 100); do
  grep -q "^| ${i} |" DEVELOPMENT_ROADMAP.md || fail "Missing commit ${i} in DEVELOPMENT_ROADMAP.md"
done

for m in $(seq 1 10); do
  grep -q "^## Milestone ${m} " DEVELOPMENT_ROADMAP.md || fail "Missing Milestone ${m} heading in DEVELOPMENT_ROADMAP.md"
done

echo "Checking that no secret-like files are tracked in git..."
if git ls-files | grep -vE '(^|/)\.env\.example$' | grep -E '(^|/)\.env($|\.)|\.(pem|key|p12|pfx|secret)$' >/dev/null 2>&1; then
  fail "Secret-like file is tracked in git index"
fi

echo "Checking single-owner commit governance (no Co-authored-by trailers)..."
if git log --format=%B | grep -i "Co-authored-by:" >/dev/null 2>&1; then
  fail "Forbidden Co-authored-by trailer detected in git history"
fi

echo "PASS: Repository structure and baseline invariants verified."
