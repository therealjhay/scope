# Comparison with Existing Soroban Tools (P3-06)

- **Date:** 2026-12-23
- **Corpus:** `stellar/soroban-examples` @ `2c482d3eafba836731fcde04569bf07aeac0aeaa`

SCOPE complements existing Soroban analysis tools rather than replacing them. No claim of superiority is made; each tool serves a distinct layer.

| Tool | Execution Model | Installed / Run Locally? | Coverage Ledger? | Findings on `soroban-examples` | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SCOPE (`v0.1.0`)** | Static `syn` + TOML parsing; **never compiles or executes target code** | Yes (`target/release/scope`) | **Yes** (`444` seen, `439` inspected, `100.0%` source/config) | `35` (`2` `SCP-ARITH-001`, `10` `SCP-AUTH-001`, `1` `SCP-AUTH-002`, `22` `SCP-STOR-001`; `27` TP / `8` FP — see [`docs/BENCHMARK.md`](BENCHMARK.md)) | Zero setup; runs in `306.8 ms` on Apple M2; catches secrets, lockfile/profile config, and basic Soroban patterns without compiling. |
| **CoinFabrik Scout (`cargo scout-audit`)** | Compiler-backed Dylint lints over compiled Rust/Soroban crates | **Not installed** in local environment (requires Dylint + specific nightly toolchain and compiling each target crate) | No | Not run locally | Has deeper type-checked Soroban detectors when crates are compiled; planned as an optional Phase 5 adapter (`P5-01`, gated by `VERIFY-8`). |
| **`cargo clippy`** | Rust compiler lints over compiled crates | Available locally, but requires compiling each of the 33+ target crates | No | Not run against untrusted corpus | General Rust code-quality lints; no Soroban-specific security rules or coverage ledger. |
