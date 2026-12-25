# SCOPE Report Schema v1

**Schema File:** [`schema/report.v1.schema.json`](../schema/report.v1.schema.json)  
**Status:** Frozen for `1.x` (`P1-01` implemented, `P5-04` frozen)

---

## 1. Design Rules

- All JSON field names are `snake_case`.
- Every object sets `additionalProperties: false` in JSON Schema and `#[serde(deny_unknown_fields)]` in Rust (`crates/scope-core/src/model.rs`). Unknown fields are rejected strictly on read.
- `verdict.value` is one of `BLOCKED`, `INCOMPLETE`, `REVIEW_REQUIRED`, `WARNING`, or `CLEAR`. The word `PASS` is never used.
- `limitations` is always non-empty and states that SCOPE is static analysis only and not an audit.

## 2. Top-Level Fields

| Field | Type | Description |
| :--- | :--- | :--- |
| `schema_version` | `"1"` | Schema version constant. |
| `scope_version` | string | Cargo package version of SCOPE. |
| `rules_version` | string | `YYYY.MM.N`, bumped when rule logic changes. |
| `scan_id` | string | Random UUID, or fixed zero UUID when `SCOPE_DETERMINISTIC=1`. |
| `started_at`, `completed_at` | string | RFC 3339 timestamps (or Unix epoch in deterministic mode). |
| `duration_ms` | integer | Wall-clock duration in ms (`0` in deterministic mode). |
| `input` | object | `kind` (`dir`/`zip`), `label` (base name only), `tree_hash` (64-hex SHA-256). |
| `policy` | object | `id`, `version`, and `sha256` of the active policy file. |
| `environment` | object | `os` and `arch`. |
| `network_context` | string | `"none"` by default, or explicit endpoint description when an optional network adapter (e.g., `--enable-osv`) is enabled. |
| `ecosystem` | object | `detected`, `soroban_sdk_versions`, `contract_crates`. |
| `ledger` | object | Per-check status records, file-class breakdown, excluded dirs, skipped files (capped at 1,000 + `skipped_files_overflow`), and `coverage_pct`. |
| `findings` | array | Active findings sorted by `(file, line_start, rule_id, id)`. |
| `suppressed` | array | Findings suppressed by `.scope-baseline.toml` (with `suppression` metadata). |
| `overrides` | array | Verbatim list of any CLI or config overrides of default limits/policy values. |
| `verdict` | object | `value` and `reasons` (every matching policy condition). |
| `limitations` | array | Static limitations statements. |

## 3. Finding Fingerprints

`finding.id` is the first 16 lowercase hex characters of:

```text
sha256(rule_id || 0x00 || normalized_rel_path || 0x00 || normalized_snippet || 0x00 || occurrence_index)
```

Because line numbers are excluded, fingerprints remain stable across line shifts.

## 4. Schema v1 Freeze & Compatibility Policy (`P5-04`)

Effective with the `v1.0` release candidate, **Report Schema v1 (`schema_version = "1"`) is frozen**:

1. **Additive changes only within v1:** Optional fields may be added in future `1.x` releases only if older v1 reports remain valid and existing field names, types, enum variants, and semantics do not change.
2. **Breaking changes require Schema v2:** Renaming or removing any field, narrowing an enum, changing fingerprint computation, or altering verdict precedence requires incrementing `schema_version` to `"2"` and shipping a new `schema/report.v2.schema.json`.
3. **Backward-compatible `scope verify` across all `1.x` releases:** Every SCOPE `1.x` release MUST continue to parse and re-evaluate saved Schema v1 JSON reports via `scope verify <REPORT>` without error, while rejecting unsupported future schema versions cleanly with exit code `1`.
