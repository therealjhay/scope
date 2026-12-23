# SCOPE 3-Minute Demo Script (P3-05)

Run the entire 4-step demo in one command:

```bash
./scripts/run-demo.sh
```

---

## Script Flow (Under 3 Minutes)

1. **Step 1 — Coverage Honesty First (Scenario S5 → `INCOMPLETE`, exit `3`):**
   - Copies `demo/fixed-vault` to a temporary directory and adds a syntax-broken Rust file (`src/broken.rs`).
   - Runs `scope scan`.
   - **Key takeaway:** `soroban.parse` fails, the coverage ledger shows the exact failure, and the verdict is **`INCOMPLETE` (exit `3`)** — never a silent green `CLEAR`.

2. **Step 2 — Secret Detection & Redaction (Scenario S1 → `BLOCKED`, exit `2`):**
   - Runs `scope scan demo/vulnerable-vault`.
   - **Key takeaway:** `SCP-SEC-001` catches the synthetic SEP-23 secret seed in `config/dev.env`, blocks approval (**`BLOCKED`, exit `2`**), and never prints the raw secret (`S (redacted, 56 chars, checksum valid)`).

3. **Step 3 — Soroban Heuristic Review (Scenario S2 → `REVIEW_REQUIRED`, exit `4` under `ci` policy):**
   - Removes `config/dev.env` from a temporary copy and runs `scope scan --policy ci`.
   - **Key takeaway:** Missing `require_auth` (`SCP-AUTH-001`) and re-initializable `initialize` (`SCP-AUTH-002`) trigger **`REVIEW_REQUIRED` (exit `4`)**, alongside `SCP-STOR-001` (missing `extend_ttl`) and `SCP-ARITH-001` (`overflow-checks = false`).

4. **Step 4 — Remediated Contract (Scenario S4 → `CLEAR`, exit `0`):**
   - Runs `scope scan demo/fixed-vault`.
   - **Key takeaway:** All 8 required checks complete with `100.0%` source/config coverage and zero findings → **`CLEAR` (exit `0`)**, explicitly printing: *"CLEAR means required checks ran and no finding crossed the policy threshold. It does not mean the project is safe."*
