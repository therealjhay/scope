# SCOPE Performance & Memory Benchmarks (P3-02)

- **Date:** 2026-12-23
- **Reference Hardware:** Apple M2 (`Darwin arm64`), 8.0 GB RAM
- **Build Profile:** `cargo build --release --locked` (`overflow-checks = true`, `lto = "thin"`, `strip = "symbols"`)
- **Raw Data:** [`bench/results/timings.json`](timings.json)

## Binary Size

| Metric | Target (PRD 10.1) | Observed | Status |
| :--- | :---: | :---: | :---: |
| Stripped release binary (`target/release/scope`) | `<= 15 MB` (soft) | `3.62 MB` (`3,793,648` bytes) | **PASS** |

## Runtime & Peak Memory

| Benchmark | Target Wall Time | Observed Wall Time | Target Peak RSS | Observed Peak RSS | Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `scope version` (warm median of 5 runs) | `<= 50 ms` | `4.12 ms` *(first macOS cold launch: `717.22 ms`)* | N/A | `2.11 MB` | **PASS** |
| Small (`demo/fixed-vault`) | `<= 500 ms` | `17.30 ms` | `<= 100 MB` | `4.77 MB` | **PASS** |
| Medium (`soroban-examples`, 444 files, 51 crates) | `<= 2,000 ms` | `306.83 ms` | `<= 200 MB` | `24.50 MB` | **PASS** |
| Large (synthetic 5,000 Rust/TOML files) | `<= 20,000 ms` | `1,347.35 ms` (`1.35 s`) | `<= 300 MB` | `38.67 MB` | **PASS** |
