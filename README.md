# SCOPE

**Stellar Contract and Operations Protection Engine**  
*Trust nothing. Verify everything. Report what you did not check.*

---

## 60-Second Quickstart

Build from source (requires Rust `1.99.1`, pinned in `rust-toolchain.toml`):

```bash
cargo build --release --locked
./target/release/scope scan demo/vulnerable-vault
./target/release/scope scan demo/fixed-vault
```

Or install directly from Git once published:

```bash
cargo install --git https://github.com/therealjhay/scope.git scope-cli --locked
```

Run the 3-minute end-to-end demo (S5 `INCOMPLETE` → S1 `BLOCKED` → S2 `REVIEW_REQUIRED` → S4 `CLEAR`):

```bash
./scripts/run-demo.sh
```

---

## What SCOPE Is

SCOPE is a single-binary, local-first Rust CLI tool that inspects Stellar and Soroban projects **without compiling or executing target code**. Every scan produces three outputs:

1. **Evidence-backed findings** (`SCP-SEC-001`, `SCP-SUP-001`, `SCP-ARITH-001`, `SCP-AUTH-001`, `SCP-AUTH-002`, `SCP-STOR-001`, `SCP-AUTH-003`, `SCP-XCALL-001`, `SCP-STOR-002`, `SCP-SUP-002`, `SCP-ARITH-002`, plus read-only XDR checks `SCP-XDR-001`–`003`).
2. **A coverage ledger** stating every check that ran, failed, or did not apply, plus every file inspected or skipped with its reason.
3. **A deterministic policy verdict** (`BLOCKED`, `INCOMPLETE`, `REVIEW_REQUIRED`, `WARNING`, or `CLEAR`). A missing or failed required check can never yield `CLEAR`.

## What SCOPE Is Not

- Not an audit replacement and never a guarantee that a contract or project is safe.
- Not a compiler, wallet, signer, deployer, sandbox, or hosted service.
- Never runs `cargo`, `build.rs`, proc macros, or target project tooling.
- Makes zero network requests by default (enforced by `cargo-deny` in CI; optional `--enable-osv` invokes local `osv-scanner` with explicit disclosure).

---

## Implemented Commands (`v0.5` Beta Candidate)

- `scope scan <PATH>` (`--policy`, `--format human|json|sarif`, `--output`, `--summary-out`, `--baseline`, `--enable-osv`, `--no-snippets`, `--include-info`, `--fail-on-review`, `--exclude`, `--threads`, `--quiet`, `--verbose`, `--max-file-size`, `--max-files`, `--max-total-bytes`)
- `scope verify <REPORT>` (`--policy`, `--fail-on-review`) — re-evaluates saved Schema v1 JSON reports without running new checks
- `scope inspect-xdr <FILE or ->` (`--format human|json`) — bounded (1 MiB) read-only Stellar `TransactionEnvelope` inspector
- `scope version [--json]`
- `scope doctor`
- `scope init [--force]`
- `scope rules list [--format human|json]`
- `scope rules explain <ID>`

### Planned Features (Not Yet Implemented)
- Additional transaction/endpoint rules `SCP-TX-001`, `SCP-TX-002` *(Phase 5 — planned)*
- Windows support *(CI matrix added in `.github/workflows/ci.yml`; pending live Windows CI confirmation before advertising as supported)*

---

## Documentation

- [Rules Reference](docs/RULES.md) & [Rule Sources](docs/RULE_SOURCES.md)
- [Policy Engine & Exit Codes](docs/POLICY.md)
- [Report Schema v1](docs/REPORT_SCHEMA.md)
- [Limitations](docs/LIMITATIONS.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Corpus Precision Benchmark](docs/BENCHMARK.md) & [Performance Timings](bench/results/timings.md)
- [Tool Comparison](docs/COMPARISON.md)
- [3-Minute Demo Script](docs/DEMO.md)
- [GitHub Action Usage](docs/GITHUB_ACTION.md)
- [Pilot Developer Guide](docs/PILOT_KIT.md) & [Pilot Log](docs/PILOTS.md)
- [Decisions](docs/DECISIONS.md) | [Security Policy](SECURITY.md) | [Contributing](CONTRIBUTING.md)

## License

Apache License 2.0 ([LICENSE](LICENSE)) — pending final owner confirmation before first public push (Decision D-8).
