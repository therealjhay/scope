//! Minimal Soroban attestation registry for SCOPE (Stellar Contract and Operations Protection Engine).
//!
//! Design properties:
//! - One attestation entry per `(wasm_hash, attester)` stored in persistent storage.
//! - Constructor-only initialization (`__constructor`); no re-init entrypoint.
//! - No admin role and no upgrade path.
//! - `attest(...)` requires `attester.require_auth()` and extends TTL on every write.
//! - `get(wasm_hash, attester)` is a pure read-only query.
//! - An on-chain attestation proves only that `attester` recorded a SCOPE report hash at a ledger;
//!   it is NOT a guarantee that the attested contract is safe.

#![no_std]
#![deny(unsafe_code)]

use soroban_sdk::{Address, BytesN, Env, String, contract, contracterror, contractimpl, contracttype};

/// Ledger TTL threshold (~7 days at ~5s/ledger) below which entries are extended.
const PERSISTENT_TTL_THRESHOLD: u32 = 120_960;
/// Ledger TTL extension target (~30 days at ~5s/ledger) applied on every write.
const PERSISTENT_TTL_EXTEND_TO: u32 = 518_400;
/// Instance storage TTL threshold (~7 days).
const INSTANCE_TTL_THRESHOLD: u32 = 120_960;
/// Instance storage TTL extension target (~30 days).
const INSTANCE_TTL_EXTEND_TO: u32 = 518_400;
/// Maximum valid coverage in basis points (100.00%).
const MAX_COVERAGE_BPS: u32 = 10_000;
/// Maximum byte length accepted for `rules_version` and `verdict`.
const MAX_TEXT_LEN: u32 = 32;

/// Typed errors returned by `ScopeRegistry`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum RegistryError {
    /// `coverage_bps` exceeded 10,000 (100.00%).
    InvalidCoverageBps = 1,
    /// `verdict` was empty or exceeded the maximum length.
    InvalidVerdict = 2,
    /// `rules_version` was empty or exceeded the maximum length.
    InvalidRulesVersion = 3,
}

/// Persistent storage key: one attestation slot per `(wasm_hash, attester)`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    /// Keyed by `(wasm_hash, attester)` to prevent unbounded collection growth.
    Attestation(BytesN<32>, Address),
    /// Immutable deployment ledger marker set once in `__constructor`.
    DeployedLedger,
}

/// On-chain attestation record for a SCOPE static analysis report.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
    /// SHA-256 digest of the canonical SCOPE report JSON bytes.
    pub report_sha256: BytesN<32>,
    /// SCOPE verdict string (`BLOCKED`, `INCOMPLETE`, `REVIEW_REQUIRED`, `WARNING`, or `CLEAR`).
    pub verdict: String,
    /// SCOPE ruleset version string (e.g., `2026.12.4`).
    pub rules_version: String,
    /// Coverage percentage encoded in basis points (`0..=10_000`).
    pub coverage_bps: u32,
    /// Ledger sequence number when this attestation was recorded.
    pub ledger: u32,
}

#[contract]
pub struct ScopeRegistry;

#[contractimpl]
impl ScopeRegistry {
    /// Deployment-time constructor. Records the deployment ledger and extends instance TTL.
    ///
    /// No admin is stored and no upgrade function exists.
    pub fn __constructor(env: Env) {
        let ledger = env.ledger().sequence();
        env.storage()
            .instance()
            .set(&DataKey::DeployedLedger, &ledger);
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);
    }

    /// Record or update an attestation for `(wasm_hash, attester)`.
    ///
    /// Requires authorization from `attester` and extends both persistent and instance TTLs.
    pub fn attest(
        env: Env,
        wasm_hash: BytesN<32>,
        attester: Address,
        report_sha256: BytesN<32>,
        verdict: String,
        rules_version: String,
        coverage_bps: u32,
    ) -> Result<Attestation, RegistryError> {
        attester.require_auth();

        if coverage_bps > MAX_COVERAGE_BPS {
            return Err(RegistryError::InvalidCoverageBps);
        }
        if verdict.is_empty() || verdict.len() > MAX_TEXT_LEN {
            return Err(RegistryError::InvalidVerdict);
        }
        if rules_version.is_empty() || rules_version.len() > MAX_TEXT_LEN {
            return Err(RegistryError::InvalidRulesVersion);
        }

        let record = Attestation {
            report_sha256,
            verdict,
            rules_version,
            coverage_bps,
            ledger: env.ledger().sequence(),
        };

        let key = DataKey::Attestation(wasm_hash, attester);
        env.storage().persistent().set(&key, &record);
        env.storage().persistent().extend_ttl(
            &key,
            PERSISTENT_TTL_THRESHOLD,
            PERSISTENT_TTL_EXTEND_TO,
        );
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND_TO);

        Ok(record)
    }

    /// Read the stored attestation for `(wasm_hash, attester)`, if one exists.
    pub fn get(env: Env, wasm_hash: BytesN<32>, attester: Address) -> Option<Attestation> {
        let key = DataKey::Attestation(wasm_hash, attester);
        env.storage().persistent().get(&key)
    }

    /// Return the ledger sequence number recorded in `__constructor`.
    pub fn deployed_ledger(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::DeployedLedger)
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod test;
