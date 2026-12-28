# SCOPE Hackathon Audit — Stellar Hacks: Full Orbit (Step 0)

**Audit Date:** 2026-12-28  
**Audited Commit:** `784261a62854f007fb574cd9d38e53f49b07dd62` (`main`)  
**Submission Period (Confirmed):** `2026-12-14` to `2026-12-29` (Stellar Hacks: Full Orbit — DoraHacks; wide-open theme, `$10,000` prize pool)  
**Status:** **CONFIRMED — PROCEEDING TO STEPS 1–3**

---

## 1. Git History & Submission Period Audit

- **Repository:** `https://github.com/therealjhay/scope` (branch `main`, working tree clean before adding this audit file)
- **Total Commits:** `50`
- **Tags:** none
- **Date Range:** `2026-12-20 07:19:24 +0100` (`0488eb9`) to `2026-12-26 08:50:24 +0100` (`784261a`)

### Inside vs. Outside Submission Period

With the confirmed submission window of **2026-12-14 to 2026-12-29**:
- **Outside submission period:** `0` commits.
- **Inside submission period:** **All `50` commits** (`2026-12-20` through `2026-12-26`).

All `50` existing commits are summarized below by date:

| Date | Commits | Commit Range | Summary of Work |
| :--- | :---: | :--- | :--- |
| **2026-12-20** | 11 | `0488eb9`..`b1623cf` | Initial license, repo scaffolding, governance/architecture/threat-model docs, initial Go+Rust skeleton, Makefile, lint/CI config. |
| **2026-12-22** | 14 | `b64f6f1`..`a431d53` | Redirect to Rust-only PRD v1.1 workspace; `cargo-deny` network ban; SEP-23 StrKey validator; spikes/decisions; Schema v1 report model; redaction/sanitization; dir/ZIP ingestion; Check runner; coverage ledger; TOML policy engine; first 3 rules (`SCP-SEC-001`, `SCP-SUP-001`, `SCP-ARITH-001`); CLI and human renderer. |
| **2026-12-23** | 10 | `09879a6`..`697c059` | Soroban detection + parse cache; `SCP-AUTH-001/002`, `SCP-STOR-001`; baseline suppression & `rules explain`; demo vaults + S1–S6 E2E tests + corpus benchmark; fuzz targets; release timings; release workflow; Phase 3 docs, `scripts/run-demo.sh`, Gate G1 checklist. |
| **2026-12-24** | 8 | `22af913`..`9a38ff8` | SARIF 2.1.0, `scope verify`, opt-in summary export; 5 v0.5 rules (`SCP-AUTH-003`, `SCP-XCALL-001`, `SCP-STOR-002`, `SCP-SUP-002`, `SCP-ARITH-002`); opt-in `osv-scanner` adapter; `scope inspect-xdr`; GitHub Action + Windows CI; v0.5 docs & Gate G2 checklist. |
| **2026-12-25** | 6 | `3246c9f`..`71935c5` | Opt-in Scout adapter; `SCP-TX-001/002`; 51-contract benchmark across 13 rules; Schema v1 freeze & rule maintenance doc; Windows release target, v1.0 docs & Gate G3 checklist. |
| **2026-12-26** | 1 | `784261a` | Graduated `SCP-XCALL-001` to Stable (`RULES_VERSION = 2026.12.4`); embedded built-in policy TOMLs for packaging; crates.io metadata; Homebrew formula template. |

> **Honest Assessment:** The core offline SCOPE scanner (`v1.0` RC) was built between 2026-12-20 and 2026-12-26. Whatever falls before the official hackathon start date must be disclosed as pre-existing work, and **all hackathon-scored value must come from new, real, in-period work** (Steps 1–3 below).

### Planned New, Real, In-Period Work (Once Dates & Rules Are Pasted)

1. **Step 1 — Eligibility (E1–E8):**
   - **E1:** Remove committed synthetic secret (`demo/vulnerable-vault/config/dev.env`); generate demo secrets at runtime via `scripts/make-demo.sh` into a gitignored path.
   - **E2:** Build `scope-registry`, a minimal Soroban contract storing `(wasm_hash, attester) -> { report_sha256, verdict, rules_version, coverage_bps, ledger }` with constructor init, no admin/upgrade path, attester auth, TTL extension on every write, and contract tests verified against current `soroban-sdk` docs.
   - **E3:** Deploy `scope-registry` to Stellar **testnet** via `stellar` CLI; capture real contract ID, wasm hash, and deploy tx hash in `deployments/testnet.json` with explorer links, reproduced by `scripts/deploy_testnet.sh`.
   - **E4:** Implement `scope attest <report.json> --wasm-hash <HASH> --network testnet --source <identity>` shelling out to `stellar` CLI (no private key handling in SCOPE), recording `network_context` while keeping `scope scan` strictly offline.
   - **E5:** Implement `scope verify-onchain <report.json> --wasm-hash <HASH>` reading the registry and outputting `MATCH`, `MISMATCH`, or `NOT_ATTESTED` with attester, ledger, and explicit disclaimer that attestation proves report hash recording, not contract safety.
   - **E6:** Add `scripts/testnet_demo.sh` running scan -> attest -> verify-onchain on testnet (Friendbot-funded), writing real hashes to `deployments/demo-run.json`, with documented identity setup.
   - **E7:** Update README quickstart to ≤10 steps, enabling keyless judge verification of on-chain results, tested from a clean clone in a fresh Linux container.
   - **E8:** Create `docs/CLAIMS.md` mapping every README/submission claim to a verification command and expected output; delete any unbacked claim.
2. **Step 2 — Score-Driven Improvements:**
   - **Working product (30):** Harden bad-input and network error messages with next steps; verify green CI on clean clone; document `cargo install --path`.
   - **Innovation (25):** Dogfood SCOPE on `scope-registry` and publish the real, unfiltered result in README.
   - **Market fit (25):** Plain-language problem & target-user framing in README; real side-by-side Scout comparison on the same contracts if Scout can be installed locally (otherwise keep honest "not run" status); keep honest "none yet" traction/pilots.
   - **Code quality (20):** Keep clippy/fmt/deny/audit green, full tests for all new code, no dead code or out-of-scope features.
3. **Step 3 — Documentation:**
   - Record opt-in network decision (`attest`, `verify-onchain`) in `docs/DECISIONS.md`.
   - Draft `docs/SUBMISSION.md` aligned to the 4 scoring criteria using only `docs/CLAIMS.md`-backed claims.
   - Update optional 3-minute demo script (scan -> `INCOMPLETE` ledger -> `attest` -> `verify-onchain` with real hashes).

---

## 2. Clean-Clone Build, Test, Clippy & Demo Verification

Performed from a fresh local clone (`git clone --no-local /Users/johnsonoyemade/Desktop/Hobby/scope <scratch>/clean-clone`) at commit `784261a62854f007fb574cd9d38e53f49b07dd62`.

- **Toolchain:** `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1 (5f94df478 2026-08-27)` (pinned in `rust-toolchain.toml`)
- **Additional Cargo Tools:** `cargo-deny 0.20.2`, `cargo-audit 0.22.2`

| Command | Exit Code | Observed Result |
| :--- | :---: | :--- |
| `cargo build --release --locked` | `0` | `Finished release profile [optimized] target(s) in 2m 09s` |
| `cargo test --workspace --locked` | `0` | `99 passed; 0 failed; 0 ignored` across 10 test binaries (compiled in `1m 00s`; 5 doc-test targets had 0 tests) |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | `0` | `Finished dev profile [unoptimized + debuginfo] target(s) in 30.65s`, zero warnings |
| `cargo fmt --all -- --check` | `0` | Clean formatting |
| `cargo deny check` | `0` | `advisories ok, bans ok, licenses ok, sources ok` (warning only: duplicate `syn` 2.0.119 / 3.0.10 via `zeroize_derive`) |
| `cargo audit` | `0` | `0` vulnerabilities across `215` crate dependencies (`1695` advisories loaded) |
| `./scripts/run-demo.sh` | `0` | S5 broken syntax -> `INCOMPLETE` (exit `3`); S1 `demo/vulnerable-vault` -> `BLOCKED` (exit `2`); S2 without seed `--policy ci` -> `REVIEW_REQUIRED` (exit `4`); S4 `demo/fixed-vault` -> `CLEAR` (exit `0`). Output ended with `DEMO COMPLETE.` |

---

## 3. Secret Scan (Repository & Git History)

### Commands Run & Results

1. **`gitleaks git -v --redact=0 .`** (`gitleaks 8.30.1`)
   - **Exit Code:** `0`
   - **Result:** `50 commits scanned`, `~761.56 KB` in `295ms`, `no leaks found`.
   - **Caveat:** `gitleaks`'s default ruleset does not include a Stellar SEP-23 StrKey (`S[A-Z2-7]{55}`) detector.

2. **`./target/release/scope scan .`** (run inside the clean clone)
   - **Exit Code:** `2` (`BLOCKED`)
   - **`SCP-SEC-001` Result:** Inspected `174` files, reported **`1` CRITICAL finding**:
     - `demo/vulnerable-vault/config/dev.env:3` — `STELLAR_SIGNER_SEED=SAAA...BSU2` (a synthetic, all-zero-entropy, checksum-valid 56-character SEP-23 Stellar secret seed).
   - **Other Findings:** Expected intentional test fixtures under `fixtures/rules/**` and `demo/vulnerable-vault/**`, plus 4 self-referential pattern matches in `crates/scope-rules/src/explain.rs` and `crates/scope-rules/src/tx_rules.rs` (confirmed by `./target/release/scope scan . --exclude "fixtures/**" --exclude "demo/**"`, which returned `WARNING`, exit `0`, and `0` `SCP-SEC-001` findings).

3. **Git History Pattern Checks**
   - `git log --all -G 'S[A-Z2-7]{55}' --oneline --stat`:
     - **1 commit matched:** `6cee3e8` (`2026-12-23 15:07:15 +0100`, `feat(demo,bench): add demo contracts, S1-S6 E2E tests, and labeled corpus benchmark`) added `demo/vulnerable-vault/config/dev.env` containing `SAAA...BSU2`.
   - `git log --all -G 'BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY' --oneline`:
     - **0 commits matched.**

### Owner Action Note on Git History

- **Working tree / `HEAD`:** `demo/vulnerable-vault/config/dev.env` violates Absolute Rule 3 ("Never commit a secret key, seed, or credential, including synthetic checksum-valid seeds") and will be removed and replaced by runtime generation (`scripts/make-demo.sh` into a gitignored path) in **Step 1 (E1)**.
- **Git history (`6cee3e8`):** The synthetic checksum-valid seed `SAAA...BSU2` exists in commit `6cee3e8`. Per Absolute Rule 5, **git history was NOT rewritten**. The owner should decide whether to leave that historical synthetic zero-entropy seed as-is (documented as synthetic/non-real) or purge it from git history themselves before pushing.

---

## 4. Environment Readiness Check (For Steps 1–2)

| Tool | Local Status | Impact |
| :--- | :--- | :--- |
| `cargo` / `rustc` (`1.99.1`) | Installed | Ready for workspace builds/tests. |
| `gitleaks` (`8.30.1`) | Installed | Ready for secret scanning. |
| `cargo-deny` (`0.20.2`), `cargo-audit` (`0.22.2`) | Installed | Ready for local security checks. |
| `stellar` CLI | **Not installed** | **Blocks E3, E4, E5, E6** until installed (and `wasm32v1-none` / `wasm32-unknown-unknown` target added for E2). |
| `docker` / `podman` | **Not installed** | **Blocks local fresh Linux container test (E7)** unless installed or verified via a Linux CI container. |
| `cargo-scout-audit` | **Not installed** | Limits Step 2 Market Fit side-by-side Scout comparison unless installed. |

---

## 5. Gap Analysis: Submission Requirements & Scoring Criteria

### A. Binding Submission Requirements

| Requirement | Current Status | Gap |
| :--- | :--- | :--- |
| Public source repo | Partial | Repo exists at `github.com/therealjhay/scope` with Apache-2.0 `LICENSE`; owner must confirm public visibility and push in-period commits. |
| Runs on Stellar testnet/mainnet with contract IDs or tx hashes | **Missing** | SCOPE is currently 100% offline. Needs `scope-registry` contract (E2), testnet deploy + `deployments/testnet.json` (E3), `scope attest` (E4), `scope verify-onchain` (E5), and `scripts/testnet_demo.sh` + `deployments/demo-run.json` (E6). |
| Clear run instructions or live link | Partial | `README.md` has a quickstart for offline `scan`, but lacks keyless judge verification of on-chain attestations, `scripts/make-demo.sh`, and fresh Linux container testing (E7). |
| No exposed secrets or private keys | **Failing** | Committed synthetic checksum-valid seed in `demo/vulnerable-vault/config/dev.env` (E1). |
| Official Details page requirements (dates, theme/tracks, rules) | **Blocked** | Owner has not pasted the DoraHacks Details page text (`[PASTE]`). |

### B. Scoring Criteria (100 Points Total)

1. **Working Product (30 pts)**
   - **Strengths:** Clean clone builds, passes 99 tests, clippy, fmt, `cargo-deny`, `cargo-audit`, and `./scripts/run-demo.sh` with deterministic exit codes. Cross-platform CI (Linux/macOS/Windows) is configured.
   - **Gaps:** Missing all on-chain functionality (`scope-registry`, `attest`, `verify-onchain`, `deploy_testnet.sh`, `testnet_demo.sh`); `scripts/make-demo.sh` not yet created; `cargo install --path` not documented in README; no `docs/CLAIMS.md` backing every claim; README quickstart not yet verified in a fresh Linux container.

2. **Innovation (25 pts)**
   - **Strengths:** Deterministic **coverage ledger** (explicitly reporting skipped files, unrun/disabled checks, and refusing `CLEAR` on `INCOMPLETE` scans) is already implemented and well-tested.
   - **Gaps:** Missing the on-chain verifiable attestation layer (`scope-registry` + `attest` + `verify-onchain`) that links offline report hashes to Soroban wasm hashes; no dogfooding scan of SCOPE against `scope-registry` published transparently in README.

3. **Market Fit (25 pts)**
   - **Strengths:** Honest traction/pilot ledgers (`docs/TRACTION.md`, `docs/PILOTS.md`) with zero fabricated metrics; `docs/COMPARISON.md` exists.
   - **Gaps:** `README.md` jumps straight into commands without clearly stating the problem and intended user in plain words; `docs/COMPARISON.md` does not yet include real side-by-side Scout runs on the same contracts (`cargo-scout-audit` not installed); `docs/DECISIONS.md` still has `D-13` (sustainability) and `D-14` (schedule) pending owner input.

4. **Code Quality (20 pts)**
   - **Strengths:** Strict lints (`#![forbid(unsafe_code)]`, `clippy::pedantic`, denied `unwrap_used`/`expect_used`/`panic`), clean 6-crate workspace boundaries, `CONTRIBUTING.md`, `LICENSE`, `SECURITY.md`, frozen Schema v1 docs.
   - **Gaps:** Committed synthetic seed violates secret hygiene; `docs/DECISIONS.md` needs an explicit decision recording that network access is opt-in only for `attest` and `verify-onchain` (shelling out to `stellar` CLI while `scan` stays offline and `deny.toml` continues banning HTTP crates); `docs/SUBMISSION.md` and `docs/CLAIMS.md` are not yet created; new contract and CLI code will require full tests and lint compliance.
