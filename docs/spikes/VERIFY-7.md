# VERIFY-7: Soroban SDK API Facts, Cargo Profile Behavior, and Network Passphrases

- **Status:** PASS
- **Date:** 2026-12-22
- **Verified Against:** `stellar/soroban-examples` @ `2c482d3eafba836731fcde04569bf07aeac0aeaa` (`soroban-sdk = "30.0.0"`), official Stellar Developer Documentation (`developers.stellar.org`), and `docs.rs/soroban-sdk`.

## Verified Soroban SDK API Facts

| API / Concept | Status | Evidence (Corpus `file:line` / Official Docs) |
| :--- | :--- | :--- |
| `#[contractimpl]` attribute on `impl` blocks | Confirmed | `token/src/contract.rs:35`, `simple_account/src/lib.rs:21`, `pause/src/lib.rs:9` |
| `Address::require_auth(&self)` | Confirmed | `token/src/contract.rs:55,67,95,121,142`; `developers.stellar.org/docs/build/guides/auth` |
| `Address::require_auth_for_args(&self, args)` | Confirmed | `mint-lock/src/lib.rs:116`, `atomic_swap/src/lib.rs:39`, `auth/src/lib.rs:40` |
| Storage tiers: `persistent()`, `instance()`, `temporary()` | Confirmed | `token/src/balance.rs:6,18` (`persistent`), `token/src/admin.rs:7,12` (`instance`), `token/src/allowance.rs:6,40` (`temporary`) |
| `extend_ttl(...)` on storage namespaces | Confirmed | `token/src/balance.rs:9,21` (`persistent().extend_ttl`), `token/src/contract.rs:59,71` (`instance().extend_ttl`), `token/src/allowance.rs:47` (`temporary().extend_ttl`) |
| `pub fn __constructor(...)` | Confirmed | `token/src/contract.rs:37`, `deployer/deployer/src/lib.rs:18`, `simple_account/src/lib.rs:24` |
| `env.deployer().update_current_contract_wasm(...)` | Confirmed (note: also watch newer SDK upgrade aliases in Phase 4) | `docs.rs/soroban-sdk` (`Deployer::update_current_contract_wasm`); noted in PRD for Phase 4 (`SCP-AUTH-003`) |

## Verified Cargo Profile Behavior (`SCP-ARITH-001`)

- In Cargo workspaces, `[profile.*]` tables are **only respected in the workspace root `Cargo.toml`**. Defining `[profile.release]` inside a workspace member crate is ignored by Cargo with a warning.
- Therefore `SCP-ARITH-001` correctly inspects `profile.release.overflow-checks` in the workspace root manifest (or the standalone crate manifest when not in a workspace).
- Official `soroban-examples` contracts explicitly set `overflow-checks = true` under `[profile.release]` (e.g., `account/Cargo.toml:22`, `auth/Cargo.toml:19`, `atomic_swap/Cargo.toml:20`).

## Verified Stellar Network Passphrases (`SCP-TX-002`, Phase 5)

- **Mainnet (Public):** `Public Global Stellar Network ; September 2015`
- **Testnet:** `Test SDF Network ; September 2015`
- **Futurenet:** `Test SDF Future Network ; October 2022`
