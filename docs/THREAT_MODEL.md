# SCOPE Threat Model

This document expands PRD section 9.4, detailing the threats against SCOPE itself and the concrete controls verified in CI and tests.

| Threat | Control | Verification |
| :--- | :--- | :--- |
| **Malicious repository tries to execute code on the analyst machine** | Zero compilation, zero `cargo` invocation, zero proc-macro expansion, zero shell execution. Read-only file reads only. | Architecture (`#![forbid(unsafe_code)]`, no `Command` execution in core/ingest/rules) |
| **ZIP bomb, zip-slip, or symlink archive attack** | In-memory decompression via `zip 9.10.0`; rejects `..`, absolute paths, drive prefixes, symlink entries, `> 20,000` entries, `> 256 MiB` total uncompressed, and `> 100:1` compression ratio (header + actual stream). | `crates/scope-ingest/src/archive.rs` unit tests + `fuzz_zip` + `fuzz_smoke` |
| **Directory traversal / symlink loop / resource exhaustion** | `WalkDir::follow_links(false)`, `max_files` (`20,000`), `max_file_size` (`2 MiB`), `max_total_bytes` (`256 MiB`), `max_depth` (`64`). Exceeded scan-wide limits fail `ingest.inventory` → `INCOMPLETE`. | `crates/scope-ingest/src/lib.rs` unit tests |
| **Parser DoS or panic on malformed Rust/TOML inputs** | File size limit, per-check 30s timeout budget, `catch_unwind` panic isolation (never prints panic message), `deny(unwrap_used, expect_used, panic)` in non-test code. | `crates/scope-core/src/check.rs` panic/timeout tests + `fuzz_soroban_rules` + `fuzz_policy` |
| **Terminal escape / bidi injection via hostile filenames or snippets** | Shared sanitizer (`crates/scope-core/src/sanitize.rs`) replaces C0/C1 controls (`0x1B` → `<0x1B>`) and Unicode bidi overrides (`U+202E` → `<U+202E>`). | `sanitize::tests::hostile_filename_escapes_ansi_and_bidi` + `proptest` |
| **Secret leakage in reports, logs, or error output** | Shared `redact_secrets()` runs before output; `SCP-SEC-001` never stores raw seed bytes in findings or fingerprints (`S (redacted, 56 chars, checksum valid)`). | `proptest` (`redaction_never_leaks_synthetic_secret`) + S1/CLI output-grep tests + `gitleaks` |
| **False assurance from missing/failed checks** | Coverage ledger records every check and skipped file; policy precedence (`BLOCKED > INCOMPLETE > REVIEW_REQUIRED > WARNING > CLEAR`) guarantees unmet required checks never yield `CLEAR`. | `policy::tests::verdict_truth_table_covers_all_rows_and_precedence` + `proptest` (`unmet_required_check_never_yields_clear`) |
| **Partial/corrupt report file on crash or interrupt** | Atomic write to sibling temporary file + `sync_all` + `rename`; temp file deleted on error. | `output::tests::injected_abort_leaves_no_report_or_temp_file` |
| **Supply-chain attack or accidental network exfiltration** | Committed `Cargo.lock`, `deny.toml` banning HTTP/socket/tokio crates, `cargo-deny` + `cargo-audit` in CI, SHA-256 release checksums. | `.github/workflows/ci.yml` + `.github/workflows/release.yml` |
