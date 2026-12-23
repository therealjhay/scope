# SCOPE Pilot Developer Guide (P3-08)

Thank you for testing **SCOPE (`v0.1`)** on your Soroban contract repository!

---

## 1. Run SCOPE in 60 Seconds

```bash
# Build from source (Rust 1.99.1)
cargo build --release --locked

# Scan your Soroban repository (read-only, offline, never compiles your code)
./target/release/scope scan /path/to/your-soroban-repo

# Optional: explain any rule ID in detail
./target/release/scope rules explain SCP-AUTH-001

# Optional: write JSON report
./target/release/scope scan /path/to/your-soroban-repo --format json --output scope-report.json
```

**Privacy guarantee:** SCOPE runs 100% locally with zero network access and never executes your code or build scripts.

---

## 2. Pilot Feedback Template

Please share your feedback (do **not** paste real secret keys or proprietary code):

```markdown
- **Contract / Project type:** (e.g., token, AMM, vault, governance)
- **SCOPE version:** (`scope version`)
- **Observed verdict & exit code:** (CLEAR / WARNING / REVIEW_REQUIRED / BLOCKED / INCOMPLETE)
- **Coverage ledger helpfulness:** Did the ledger reveal any skipped/uninspected files you didn't expect?
- **True positives found:** (rule IDs)
- **False positives encountered:** (rule ID + brief pattern description)
- **Missing checks you wish SCOPE had:**
- **Permission to quote (optional):** Yes (with name/handle) / Anonymous / No
```
