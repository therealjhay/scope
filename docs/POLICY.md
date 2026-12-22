# SCOPE Policy Engine & Verdict Specification

**Status:** Implemented (Phase 1, `P1-06`)

---

## 1. Verdict Precedence (PRD Section 6.2)

Verdicts are evaluated strictly in this order:

1. **`BLOCKED`** — Any active finding matches `[verdict].block_on` (by default: any `critical` finding, or any `high` finding with method `deterministic`).
2. **`INCOMPLETE`** — Any required check in `[required].checks` did not finish as `completed` or `not_applicable` (including missing, failed, timed-out, skipped, unavailable, or disabled), OR `ledger.coverage_pct < required.min_coverage_pct`.
3. **`REVIEW_REQUIRED`** — Any active finding matches `[verdict].review_on` (by default: `high` + `heuristic`), OR any check flagged `needs_human`.
4. **`WARNING`** — Any active finding matches `[verdict].warn_on` (by default: `medium` or `low`).
5. **`CLEAR`** — All required checks completed (or were `not_applicable`) and no active finding crossed a policy threshold. `CLEAR` does not mean a project is safe.

Every matching condition is listed in `verdict.reasons`, not only the highest-precedence winner.

---

## 2. Built-In Policies (Embedded)

| Policy | `min_coverage_pct` | `fail_on_review` | File |
| :--- | :--- | :--- | :--- |
| `default` | `0.0` | `false` | [`policies/default.toml`](../policies/default.toml) |
| `strict` | `90.0` | `true` | [`policies/strict.toml`](../policies/strict.toml) |
| `ci` | `0.0` | `true` | [`policies/ci.toml`](../policies/ci.toml) |

Custom TOML policy files may set `extends = "default"` (or `"strict"` / `"ci"`). Unknown keys, unknown check IDs, and unknown severities are rejected with exit code `1`.

---

## 3. Exit Codes (PRD Section 6.5)

| Exit Code | Meaning |
| :--- | :--- |
| `0` | `CLEAR`, `WARNING`, or `REVIEW_REQUIRED` when `fail_on_review = false` |
| `1` | Operational error, invalid policy, or invalid CLI arguments |
| `2` | `BLOCKED` |
| `3` | `INCOMPLETE` |
| `4` | `REVIEW_REQUIRED` when `fail_on_review = true` |
