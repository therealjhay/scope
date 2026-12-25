//! Detailed rule explanations for `scope rules explain <ID>` (PRD section 7.1 & P2-07).

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use scope_core::model::{Method, Severity};

/// Complete structured documentation for a single rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleExplanation {
    /// Stable rule ID.
    pub id: &'static str,
    /// Rule title.
    pub title: &'static str,
    /// Default severity.
    pub severity: Severity,
    /// Analysis method.
    pub method: Method,
    /// Security rationale.
    pub rationale: &'static str,
    /// What the rule detects.
    pub detected: &'static str,
    /// Known blind spots / what is NOT detected.
    pub not_detected: &'static str,
    /// False-positive risks.
    pub false_positive_risks: &'static str,
    /// Minimal vulnerable example.
    pub example: &'static str,
    /// Recommended fix.
    pub fix: &'static str,
    /// Authoritative references (from VERIFY-3).
    pub references: &'static [&'static str],
}

/// Static explanations for all 6 v0.1 rules.
pub const RULE_EXPLANATIONS: &[RuleExplanation] = &[
    RuleExplanation {
        id: "SCP-SEC-001",
        title: "Stellar secret seed literal in a text file",
        severity: Severity::Critical,
        method: Method::Deterministic,
        rationale: "Committed Stellar Ed25519 secret seeds (`S...`) grant full control over the corresponding account and can be swept immediately if exposed.",
        detected: "Any 56-character uppercase Base32 token starting with `S`, bounded by non-alphanumeric characters, with valid SEP-23 version byte (`0x90`) and little-endian CRC16-XModem checksum across all ingested text files.",
        not_detected: "Split or obfuscated keys, encrypted secrets, keys in binary files, BIP-39 mnemonics, public keys (`G...`), or non-Stellar key formats.",
        false_positive_risks: "Extremely low due to 16-bit CRC16-XModem validation and exact length/alphabet checks. Synthetic test seeds committed as literals will also trigger.",
        example: "STELLAR_SECRET=S...(56-char valid StrKey seed)",
        fix: "Treat the key as compromised, rotate to a new account, move any assets, remove the value from Git history, and load secrets from a secure runtime secret manager.",
        references: &[
            "SEP-23: Strkeys (https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md)",
            "Stellar Accounts & Keypairs (https://developers.stellar.org/docs/learn/fundamentals/stellar-data-structures/accounts)",
        ],
    },
    RuleExplanation {
        id: "SCP-SUP-001",
        title: "Soroban contract workspace without Cargo.lock",
        severity: Severity::Low,
        method: Method::Deterministic,
        rationale: "Without a committed `Cargo.lock`, dependency resolution can drift between builds, audits, and deployments.",
        detected: "Soroban contract workspaces (crates depending on `soroban-sdk`) that lack a `Cargo.lock` file at the workspace root.",
        not_detected: "Outdated or vulnerable versions inside an existing `Cargo.lock` (covered by optional OSV adapter in Phase 4).",
        false_positive_risks: "Minimal; library-only crates not intended for deployment may intentionally omit `Cargo.lock`.",
        example: "Cargo.toml depends on `soroban-sdk = \"30.0.0\"` with no sibling `Cargo.lock`.",
        fix: "Run `cargo generate-lockfile` and commit `Cargo.lock` at the workspace root.",
        references: &[
            "The Cargo Book: Cargo.toml vs Cargo.lock (https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html)",
        ],
    },
    RuleExplanation {
        id: "SCP-ARITH-001",
        title: "Release profile without overflow-checks",
        severity: Severity::Medium,
        method: Method::Deterministic,
        rationale: "Rust release builds wrap on integer overflow by default unless `overflow-checks = true` is set, which can corrupt balances, shares, or timestamps.",
        detected: "Soroban workspace root `Cargo.toml` manifests where `[profile.release]` is absent, omits `overflow-checks`, or sets `overflow-checks = false`. Profiles using `inherits` flag `needs_human`.",
        not_detected: "Checked arithmetic (`checked_add`, etc.) inside contract source code; Cargo profiles overridden solely via CLI flags (`RUSTFLAGS`).",
        false_positive_risks: "Contracts that use exclusively checked arithmetic everywhere may still be flagged if `overflow-checks = true` is omitted from `[profile.release]`.",
        example: "[profile.release]\noverflow-checks = false",
        fix: "Add `[profile.release]` with `overflow-checks = true` to the workspace root `Cargo.toml`.",
        references: &[
            "The Cargo Book: overflow-checks (https://doc.rust-lang.org/cargo/reference/profiles.html#overflow-checks)",
        ],
    },
    RuleExplanation {
        id: "SCP-AUTH-001",
        title: "State-changing contract function without require_auth",
        severity: Severity::High,
        method: Method::Heuristic,
        rationale: "Soroban contracts rely on explicit `Address::require_auth()` or `require_auth_for_args()` calls. A state-mutating entrypoint without authorization can be invoked by any caller.",
        detected: "Non-constructor `pub fn` items inside `#[contractimpl]` blocks that call `storage().<tier>().set(...)` or `remove(...)` (directly or via a one-level same-crate helper) without calling `require_auth` or `require_auth_for_args`.",
        not_detected: "Authorization performed more than one call level deep, authorization delegated to another contract, or semantic flaws where the wrong Address is authorized.",
        false_positive_risks: "Intentionally permissionless state-updating functions (e.g., public counters, permissionless cranks) or deep helper chains.",
        example: "pub fn withdraw(env: Env, to: Address, amt: i128) {\n    env.storage().persistent().set(&to, &amt);\n}",
        fix: "Call `caller.require_auth()` or `caller.require_auth_for_args(...)` before mutating storage, or suppress in `.scope-baseline.toml` with a documented rationale if intentionally permissionless.",
        references: &[
            "Stellar Authorization Guide (https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization)",
        ],
    },
    RuleExplanation {
        id: "SCP-AUTH-002",
        title: "Re-initializable initializer",
        severity: Severity::High,
        method: Method::Heuristic,
        rationale: "An unguarded `initialize`/`init`/`setup` entrypoint can be called a second time by an attacker to overwrite the contract admin or configuration.",
        detected: "Contract functions named `initialize`, `init`, `setup`, or `init_*` (excluding `__constructor`) that write storage without any storage `has` or `get` check.",
        not_detected: "Custom-named initializers outside those naming patterns, or guards that fail to check the right storage key.",
        false_positive_risks: "Functions matching `init_*` that legitimately overwrite state after a non-storage check or admin `require_auth()`.",
        example: "pub fn initialize(env: Env, admin: Address) {\n    env.storage().instance().set(&key, &admin);\n}",
        fix: "Use Soroban's `__constructor`, or check `if env.storage().instance().has(&key) { panic!(\"already initialized\"); }` before writing state.",
        references: &[
            "Stellar Authorization & Constructors (https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization)",
        ],
    },
    RuleExplanation {
        id: "SCP-STOR-001",
        title: "Persistent or instance storage written but TTL never extended",
        severity: Severity::Medium,
        method: Method::Heuristic,
        rationale: "Soroban `persistent` and `instance` storage entries expire and become archived if their TTL is never extended, potentially halting contract operations.",
        detected: "Soroban contract crates that write to `persistent()` or `instance()` storage in non-test code without any `extend_ttl(...)` call anywhere in the crate.",
        not_detected: "Whether `extend_ttl` covers every written key, or whether the chosen threshold/bump values are adequate.",
        false_positive_risks: "A single `extend_ttl` elsewhere in the crate suppresses this rule; conversely, contracts relying purely on external keeper TTL bumps will be flagged.",
        example: "env.storage().persistent().set(&user, &balance); // no extend_ttl anywhere in crate",
        fix: "Call `env.storage().persistent().extend_ttl(&key, threshold, bump)` or `env.storage().instance().extend_ttl(threshold, bump)` on active state transitions.",
        references: &[
            "Soroban State Archival & TTL (https://developers.stellar.org/docs/learn/fundamentals/contract-development/storage/state-archival)",
        ],
    },
    RuleExplanation {
        id: "SCP-AUTH-003",
        title: "Contract upgrade call without require_auth",
        severity: Severity::High,
        method: Method::Heuristic,
        rationale: "An unauthenticated contract Wasm upgrade allows any caller to replace the contract bytecode and drain funds.",
        detected: "Contract functions invoking `update_current_contract_wasm` or `update_current_contract` without `require_auth` or `require_auth_for_args` (direct or one-level helper).",
        not_detected: "Multi-hop authorization helpers or governance checks implemented in an external contract.",
        false_positive_risks: "Upgrade functions delegating authorization to another contract.",
        example: "pub fn upgrade(env: Env, hash: BytesN<32>) { env.deployer().update_current_contract_wasm(hash); }",
        fix: "Verify the stored admin via `admin.require_auth()` before upgrading.",
        references: &[
            "https://developers.stellar.org/docs/build/guides/conventions/upgrading-contracts",
        ],
    },
    RuleExplanation {
        id: "SCP-XCALL-001",
        title: "Cross-contract call to a caller-supplied address",
        severity: Severity::Medium,
        method: Method::Heuristic,
        rationale: "Invoking an arbitrary caller-supplied contract address can lead to re-entrancy, fake token accounting, or confused-deputy attacks.",
        detected: "Contract functions passing an `Address` parameter directly into `*Client::new(&env, &param)` with no storage read and no equality comparison in the function.",
        not_detected: "Indirect cross-contract calls via `env.invoke_contract` or validated addresses passed through helper structs.",
        false_positive_risks: "Router/aggregator contracts intentionally dispatching to arbitrary user-specified pools.",
        example: "pub fn sweep(env: Env, token: Address) { TokenClient::new(&env, &token).transfer(...); }",
        fix: "Validate the target address against a stored trusted address or allowlist before invoking.",
        references: &[
            "https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization",
        ],
    },
    RuleExplanation {
        id: "SCP-STOR-002",
        title: "Unbounded growth of a stored collection",
        severity: Severity::Medium,
        method: Method::Heuristic,
        rationale: "Growing a stored `Vec` or `Map` without bounding its size can exceed Soroban ledger entry or CPU/memory limits and permanently brick the contract.",
        detected: "Contract functions that read storage, call `push_back`/`push_front`/`push`/`insert`, write back to storage, and never check `.len()`.",
        not_detected: "Bounds enforced in helper functions or via external counters.",
        false_positive_risks: "Admin-only registries with naturally tiny cardinality.",
        example: "let mut v = env.storage().persistent().get(&k).unwrap(); v.push_back(x); env.storage().persistent().set(&k, &v);",
        fix: "Enforce an explicit `.len()` cap or migrate to per-key storage entries.",
        references: &[
            "https://developers.stellar.org/docs/learn/fundamentals/fees-resource-limits-metering",
        ],
    },
    RuleExplanation {
        id: "SCP-SUP-002",
        title: "Wildcard version or unpinned git dependency",
        severity: Severity::Low,
        method: Method::Deterministic,
        rationale: "Wildcard (`*`) or unpinned git dependencies allow silent upstream changes on lockfile updates.",
        detected: "`Cargo.toml` dependencies specifying `\"*\"` or `git = \"...\"` without `rev` or `tag`.",
        not_detected: "Transitive unpinned dependencies inside external crates.",
        false_positive_risks: "Very low; local path dependencies are unaffected.",
        example: "foo = \"*\"\nbar = { git = \"https://github.com/org/bar\" }",
        fix: "Pin an explicit semantic version or an immutable `rev`/`tag`.",
        references: &["https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html"],
    },
    RuleExplanation {
        id: "SCP-ARITH-002",
        title: "Narrowing integer cast",
        severity: Severity::Low,
        method: Method::Heuristic,
        rationale: "Rust `as` casts silently truncate high bits when narrowing integers (e.g., `u128 as u32`), bypassing amount checks.",
        detected: "Contract functions casting a wider integer parameter (`u128`, `i128`, `u64`, etc.) to a narrower integer type via `as`.",
        not_detected: "Narrowing casts on local variables or expressions rather than direct parameters.",
        false_positive_risks: "Intentional bit masking or values already range-checked before casting.",
        example: "pub fn fee(env: Env, amount: u128) -> u32 { amount as u32 }",
        fix: "Use `u32::try_from(amount)` and handle out-of-range errors explicitly.",
        references: &[
            "https://doc.rust-lang.org/reference/expressions/operator-expr.html#numeric-cast",
        ],
    },
    RuleExplanation {
        id: "SCP-TX-001",
        title: "Non-TLS Horizon or Soroban RPC endpoint literal (pattern-level)",
        severity: Severity::Medium,
        method: Method::Deterministic,
        rationale: "Pattern-level check: sending Stellar transactions or account queries over plaintext `http://` exposes traffic to tampering and eavesdropping.",
        detected: "Non-local `http://` URL literals containing Stellar Horizon or Soroban RPC host/path indicators in source or config files.",
        not_detected: "Endpoints constructed dynamically at runtime or loaded from external secret managers.",
        false_positive_risks: "Internal private-network endpoints behind a TLS-terminating proxy; loopback addresses (`localhost`, `127.0.0.1`, `[::1]`, `0.0.0.0`) are excluded.",
        example: "HORIZON_URL=http://horizon.stellar.org",
        fix: "Switch the endpoint URL to `https://`.",
        references: &[
            "https://developers.stellar.org/docs/data/apis/horizon",
            "https://developers.stellar.org/docs/data/apis/rpc",
        ],
    },
    RuleExplanation {
        id: "SCP-TX-002",
        title: "Mainnet and testnet indicators in one file (pattern-level)",
        severity: Severity::Medium,
        method: Method::Heuristic,
        rationale: "Pattern-level check: mixing Stellar mainnet and testnet/futurenet endpoints or network passphrases in the same file risks signing or submitting transactions to the wrong network.",
        detected: "Source or config files containing both a mainnet indicator (`Public Global Stellar Network ; September 2015`, `horizon.stellar.org`, `mainnet.sorobanrpc.com`) and a testnet/futurenet indicator.",
        not_detected: "Cross-file configuration mismatches or runtime environment variable overrides.",
        false_positive_risks: "Multi-network switcher modules that intentionally define both network presets in one table; suppress with `.scope-baseline.toml` if intentional.",
        example: "const URL = 'https://horizon.stellar.org';\nconst PASSPHRASE = 'Test SDF Network ; September 2015';",
        fix: "Split mainnet and testnet configuration into separate environment files and validate the active network explicitly.",
        references: &["https://developers.stellar.org/docs/learn/fundamentals/networks"],
    },
];

/// Looks up a rule explanation by ID (case-insensitive).
#[must_use]
pub fn find_explanation(rule_id: &str) -> Option<&'static RuleExplanation> {
    RULE_EXPLANATIONS
        .iter()
        .find(|r| r.id.eq_ignore_ascii_case(rule_id))
}

/// Formats a [`RuleExplanation`] for terminal display (`scope rules explain <ID>`).
#[must_use]
pub fn format_explanation(exp: &RuleExplanation) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} — {}", exp.id, exp.title);
    let _ = writeln!(
        out,
        "Severity: {:?}   Method: {:?}",
        exp.severity, exp.method
    );
    let _ = writeln!(out, "\nRATIONALE\n  {}", exp.rationale);
    let _ = writeln!(out, "\nDETECTED\n  {}", exp.detected);
    let _ = writeln!(out, "\nNOT DETECTED\n  {}", exp.not_detected);
    let _ = writeln!(
        out,
        "\nFALSE-POSITIVE RISKS\n  {}",
        exp.false_positive_risks
    );
    let _ = writeln!(out, "\nEXAMPLE");
    for line in exp.example.lines() {
        let _ = writeln!(out, "  {line}");
    }
    let _ = writeln!(out, "\nFIX\n  {}", exp.fix);
    let _ = writeln!(out, "\nREFERENCES");
    for r in exp.references {
        let _ = writeln!(out, "  - {r}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::IMPLEMENTED_RULES;

    #[test]
    fn every_implemented_rule_has_complete_explanation() {
        for rule in IMPLEMENTED_RULES {
            let exp = find_explanation(rule.id);
            assert!(exp.is_some(), "missing explanation for {}", rule.id);
            if let Some(e) = exp {
                let text = format_explanation(e);
                assert!(text.contains("RATIONALE"));
                assert!(text.contains("DETECTED"));
                assert!(text.contains("NOT DETECTED"));
                assert!(text.contains("FALSE-POSITIVE RISKS"));
                assert!(text.contains("EXAMPLE"));
                assert!(text.contains("FIX"));
                assert!(text.contains("REFERENCES"));
            }
        }
    }
}
