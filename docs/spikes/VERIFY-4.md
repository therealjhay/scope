# VERIFY-4: Public Soroban Contract Corpus & Licenses

- **Status:** PASS
- **Date:** 2026-12-22
- **Manifest:** `fixtures/corpus/MANIFEST.toml`
- **Fetch Script:** `fixtures/corpus/fetch.sh`

## Verified Repository

| Field | Value |
| :--- | :--- |
| Repository | `https://github.com/stellar/soroban-examples.git` |
| Pinned Commit | `2c482d3eafba836731fcde04569bf07aeac0aeaa` |
| License | `Apache-2.0` (verified from repository root `LICENSE`) |
| Soroban SDK Version | `30.0.0` (verified in `token/Cargo.toml`) |
| Selected Contracts | 20 contracts listed in `fixtures/corpus/MANIFEST.toml` (33 contract crates total, 131 `.rs` files) |

## Storage Strategy

Per PRD section 11.2, third-party corpus repositories are **not** vendored into Git. They are fetched reproducibly at the pinned commit hash via `fixtures/corpus/fetch.sh` into gitignored `fixtures/corpus/repos/`.
