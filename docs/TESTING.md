# SCOPE Testing Strategy

This document describes SCOPE's automated testing infrastructure, fixture safety rules, and verification requirements.

---

## 1. Running Tests Locally

```bash
# Run the full test suite (repo governance, Go -race tests, Rust workspace tests, binary smoke tests)
./scripts/test.sh

# Run full lint + test verification
make check
```

---

## 2. Test Layers

1. **Repository & Governance Checks (`scripts/verify-repo-structure.sh`):** Verifies required directories, documentation, 100-commit roadmap integrity, absence of tracked secret files, and zero `Co-authored-by` trailers.
2. **Go Unit & Integration Tests (`go test -race ./...`):** Covers CLI parsing, exit codes, configuration validation, secret redaction, scanner adapters, IPC client, policy evaluation, and SQLite storage.
3. **Rust Engine Unit Tests (`cargo test --workspace --locked`):** Covers safe file ingestion, archive bomb/traversal guards, file type identification, Soroban static analysis, XDR decoding, and heuristics.
4. **Security Regression & Adversarial Fixtures (`fixtures/`, Milestone 4–10):** Tests both true-positive detection and false-positive handling across benign and controlled vulnerable fixtures.
5. **Fuzzing & Benchmarks (Milestone 10):** Fuzz targets for XDR, archive, and IPC parsers; performance benchmarks for scan duration, memory, and CPU usage.

---

## 3. Mandatory Fixture Safety Rules

- **No Real Secrets:** Never use real Stellar secret seeds, mainnet accounts, BIP-39 mnemonics, or live API credentials in tests. Only clearly marked synthetic test keys are permitted.
- **Controlled Malware Fixtures Only:** Malware scanner tests must use safe, non-destructive test signatures (e.g., synthetic YARA rules or standard EICAR test strings where applicable), never live malware.
- **Non-Deployable Contract Fixtures:** Vulnerable Soroban contract fixtures are for static/local testing only and must never be deployed to live networks.

---

## 4. CI Security Posture

The GitHub Actions workflow (`.github/workflows/ci.yml`) runs with strictly read-only `permissions: contents: read`. It never auto-merges, never modifies repository settings, and never publishes releases.
