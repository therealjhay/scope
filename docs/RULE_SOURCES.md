# SCOPE Rule Sources & Authoritative References (VERIFY-3)

Every shipped rule in SCOPE must have at least one authoritative specification, official Stellar/Soroban documentation page, or published security guidance reference. Rules without a verified reference must ship as `experimental` (severity capped at `low`).

## v0.1 Rules (Phase 1–2)

| Rule ID | Title | Authoritative Reference(s) | Status |
| :--- | :--- | :--- | :--- |
| `SCP-SEC-001` | Stellar secret seed literal in a text file | Stellar Ecosystem Proposal 23 (SEP-23: Strkeys — `https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md`); Stellar Developer Docs: Accounts & Keypairs (`https://developers.stellar.org/docs/learn/fundamentals/stellar-data-structures/accounts`) | Verified |
| `SCP-SUP-001` | Soroban contract workspace without `Cargo.lock` | The Cargo Book: `Cargo.toml` vs `Cargo.lock` (`https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html`); Stellar Developer Docs: Building & Deploying Soroban Contracts (`https://developers.stellar.org/docs/build/smart-contracts/getting-started/deploy-to-testnet`) | Verified |
| `SCP-ARITH-001` | Release profile without `overflow-checks` | The Cargo Book: Profiles (`https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks`); Official `stellar/soroban-examples` release profile configuration (`account/Cargo.toml`, `auth/Cargo.toml`, `token/Cargo.toml`) | Verified |
| `SCP-AUTH-001` | State-changing contract function without `require_auth` | Stellar Developer Docs: Authorization (`https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization`); `soroban-sdk` `Address::require_auth` (`https://docs.rs/soroban-sdk/latest/soroban_sdk/struct.Address.html#method.require_auth`) | Verified |
| `SCP-AUTH-002` | Re-initializable initializer | Stellar Developer Docs: Constructors (`https://developers.stellar.org/docs/learn/fundamentals/contract-development/types/custom-types` & `__constructor` in `stellar/soroban-examples/token/src/contract.rs`); CoinFabrik Scout Soroban detector catalogue (re-initialization / unguarded `initialize`) | Verified |
| `SCP-STOR-001` | Persistent or instance storage written but TTL never extended | Stellar Developer Docs: State Archival & TTL (`https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/state-archival`); `soroban-sdk` `extend_ttl` (`stellar/soroban-examples/token/src/balance.rs`) | Verified |

## v0.5 Rules (Phase 4)

| Rule ID | Title | Authoritative Reference(s) | Status |
| :--- | :--- | :--- | :--- |
| `SCP-AUTH-003` | Contract upgrade call without `require_auth` | `soroban-sdk` `Deployer::update_current_contract_wasm` (`https://docs.rs/soroban-sdk/latest/soroban_sdk/deployer/struct.Deployer.html`); Stellar Developer Docs: Upgrading Contracts (`https://developers.stellar.org/docs/build/guides/conventions/upgrading-contracts`) | Verified |
| `SCP-XCALL-001` | Cross-contract call to a caller-supplied address | Stellar Developer Docs: Authorization & Cross-Contract Calls (`https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization`); CoinFabrik Scout Soroban detectors (untrusted cross-contract invocation) | Verified |
| `SCP-STOR-002` | Unbounded growth of a stored collection | Stellar Developer Docs: Resource Limits & Fees (`https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering`) and Storage (`https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/persisting-data`) | Verified |
| `SCP-SUP-002` | Wildcard version or unpinned git dependency | The Cargo Book: Specifying Dependencies (`https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html`) | Verified |
| `SCP-ARITH-002` | Narrowing integer cast | Rust Reference: Numeric Casts (`https://doc.rust-lang.org/reference/expressions/operator-expr.html#numeric-cast`); Clippy `cast_possible_truncation` / `cast_sign_loss` lints | Verified |

## v1.0 Rules (Phase 5)

| Rule ID | Title | Authoritative Reference(s) | Status |
| :--- | :--- | :--- | :--- |
| `SCP-TX-001` | Non-TLS Horizon or RPC endpoint literal (pattern level) | Stellar Developer Docs: Horizon & Soroban RPC API endpoints (`https://developers.stellar.org/docs/data/apis/rpc`, `https://developers.stellar.org/docs/data/apis/horizon`) | Verified |
| `SCP-TX-002` | Mainnet and testnet indicators in one file (pattern level) | Stellar Developer Docs: Networks & Network Passphrases (`https://developers.stellar.org/docs/learn/fundamentals/networks`) | Verified |
