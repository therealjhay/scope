# Stellar Network Security Reference

This document defines the Stellar-specific security concepts, failure modes, and inspection boundaries that SCOPE enforces.

---

## 1. Conceptual Distinctions (Non-Negotiable)

SCOPE must never conflate distinct Stellar execution stages:

1. **Transaction Construction & Signing** — Local creation of an XDR `TransactionEnvelope` bound to a specific **network passphrase** (`Public Global Stellar Network ; September 2015` vs. `Test SDF Network ; September 2015`).
2. **Transaction Submission (`POST /transactions` or `sendTransaction`)** — Acceptance by Horizon or Soroban RPC into the submission pipeline. Acceptance **does not** guarantee ledger inclusion.
3. **Stellar Consensus & Ledger Finality** — Confirmed inclusion in a closed ledger verified via Stellar Consensus Protocol (SCP).
4. **Soroban Simulation (`simulateTransaction`)** — Off-chain execution against a recent ledger snapshot to estimate resources, footprint, and auth entries. Simulation success **does not** guarantee on-chain execution success.
5. **Testnet / Futurenet vs. Mainnet** — Passing checks on Testnet never proves Mainnet safety, fee adequacy, or asset issuer integrity.

---

## 2. Core Stellar Security Inspection Areas

### 2.1 Secret Key & Signing Material Handling
- Stellar secret seeds (`S...`, 56-character Base32 StrKey with version byte `18 << 3` and CRC16-XModem checksum) must never appear hardcoded in source, configs, logs, or agent prompts.
- Wallet integrations must isolate signing keys from untrusted AI agents and untrusted RPC responses.

### 2.2 Transaction Construction & XDR Safety
- Verify explicit network passphrase binding (preventing testnet/mainnet confusion or cross-network replay).
- Flag missing or excessively wide timebounds (`minTime`/`maxTime`), unguarded sequence number handling, and unbounded `maxFee` or fee-bump outer fees.
- Detect unexpected operation types (`SetOptions` modifying master weight/signers/home domain, `AccountMerge`, `Clawback`, `RevokeSponsorship`) hidden inside routine payment flows.

### 2.3 Assets & Trustlines
- Flag hardcoded issuer public keys without documentation or verification.
- Check handling of asset authorization flags (`AUTH_REQUIRED`, `AUTH_REVOCABLE`, `AUTH_CLAWBACK_ENABLED`) and trustline limits (`ChangeTrust` with unbounded limits).

### 2.4 Horizon, Soroban RPC & SEP Integrations
- Require HTTPS/TLS for non-local Horizon and Soroban RPC endpoints.
- Flag mixing Testnet passphrases with Mainnet RPC/Horizon URLs (and vice versa).
- Validate SEP references (e.g., SEP-1 `stellar.toml`, SEP-6, SEP-10 Web Auth, SEP-24, SEP-38) against official specifications and flag fabricated SEP numbers or insecure SEP-10 challenge verification.
