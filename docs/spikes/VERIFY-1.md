# VERIFY-1: `syn` (full feature) Parsing of Real Soroban Contracts

- **Status:** PASS
- **Date:** 2026-12-22
- **Crate Version:** `syn v2.0.119` (`features = ["full", "visit"]`)
- **Corpus:** `stellar/soroban-examples` @ `2c482d3eafba836731fcde04569bf07aeac0aeaa` (`soroban-sdk = "30.0.0"`)

## Method

Ran `cargo run --package scope-rules --example parse_corpus -- fixtures/corpus/repos/soroban-examples`, which walks every `.rs` file in the pinned corpus (excluding `.git` and `target`) and parses each file with `syn::parse_file`.

## Recorded Result

```text
total=131 parsed=131 failed=0
```

- **Parse rate:** 131 / 131 (100.0%)
- **Failures:** 0

## Conclusion

`syn` v2 with `full` and `visit` features cleanly parses 100% of current Soroban contract and test source files (targeting `soroban-sdk 30.0.0`) without compiling or executing proc macros. Any syntax parse failure on future untrusted inputs will still be recorded as a `soroban.parse` ledger failure (yielding `INCOMPLETE` under default policy per PRD section 5.2 and 6.2).
