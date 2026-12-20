# Security Policy

## Security Philosophy

SCOPE is security verification software for the Stellar and Soroban ecosystem. Security is prioritized over speed, convenience, and feature count.

- **Fail-Closed Design:** Missing required scanners or interrupted checks yield `INCOMPLETE`, never `PASS`.
- **Read-Only Stellar Posture:** Ordinary inspection never signs transactions, submits XDR, deploys contracts, or mutates on-chain state.
- **No Unverified Claims:** No feature or check is documented as active until implemented and tested.

## Supported Versions

SCOPE is currently in pre-release development (`0.x` / Milestone 1). Production release support begins with `v0.1.0-rc.1` (Commit 100).

## Reporting a Vulnerability

Because this repository is private and single-owner during initial development, report security issues directly to the repository owner (`therealjhay`) via private GitHub security advisory or direct contact.

When reporting a vulnerability:
- Describe the affected component (Go CLI, Rust engine, scanner adapter, XDR parser, sandbox, or policy rule).
- Include minimal reproduction steps or a safe, non-destructive proof of concept.
- **Never** include real Stellar secret keys, mainnet credentials, or live production wallet material.

## Security Guarantees & Explicit Limits

- Static analysis and signature scanning (YARA, ClamAV) cannot guarantee detection of all zero-day malware or business-logic flaws.
- Testnet or simulated Soroban execution results do not prove mainnet safety.
- Optional AI-assisted verification is strictly advisory and cannot approve its own findings or bypass deterministic OPA/Rego policy enforcement.
