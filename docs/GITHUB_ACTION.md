# Using SCOPE in GitHub Actions

SCOPE provides a composite GitHub Action in [`action.yml`](../action.yml) that invokes the `scope` CLI and preserves its documented exit codes (`0`–`4`).

## Example Workflow (Human Gate + SARIF Upload)

```yaml
name: SCOPE Security Gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scope:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install SCOPE
        run: |
          # Download a pinned release archive from GitHub Releases and verify SHA-256
          # before placing `scope` on PATH, or build from a pinned tag with Cargo.
          cargo build --release --locked -p scope-cli
          echo "$PWD/target/release" >> "$GITHUB_PATH"

      - name: Run SCOPE (SARIF)
        id: scope
        uses: ./
        with:
          path: "."
          policy: "ci"
          format: "sarif"
          output: "scope.sarif"
          fail-on-review: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always() && hashFiles('scope.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: scope.sarif
```

## Exit Code Semantics

| Exit Code | Meaning |
| --- | --- |
| `0` | `CLEAR`, `WARNING`, or `REVIEW_REQUIRED` (when `fail-on-review: "false"`) |
| `1` | Usage, configuration, or I/O error |
| `2` | `BLOCKED` |
| `3` | `INCOMPLETE` (coverage or required check failure) |
| `4` | `REVIEW_REQUIRED` (when `fail-on-review: "true"`) |
