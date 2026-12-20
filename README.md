# SCOPE

**Stellar and Soroban Security and Verification Tool**  
*Trust Nothing. Verify Everything.*

> **Development Status:** Early Milestone 1 (Project Foundation). Core Go CLI, Rust inspection engine, scanners, and verification modules are tracked in [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md) and are not yet implemented. Nothing in this repository is claimed as working until its code and tests have passed.

---

## What SCOPE Is

SCOPE is a **local-first, modular, security-first** inspection and verification tool for the Stellar ecosystem. It is designed to inspect, challenge, audit, and verify software, Soroban smart contracts, Stellar transaction workflows, MCP tool definitions, and AI-generated systems that build on or interact with the Stellar network.

### Core Design Principles

1. **Deterministic Core First:** Essential security checks run locally and deterministically without requiring an external LLM.
2. **Evidence Over Confidence:** Every finding must be backed by concrete evidence, tool/SDK versions, confidence ratings, and documented analysis limits.
3. **Fail-Closed Verdicts:** Missing required scanners, parse errors, or interrupted checks produce `INCOMPLETE` — never `PASS`.
4. **Read-Only Stellar Posture:** Ordinary inspection never signs transactions, submits XDR, deploys contracts, moves funds, or mutates on-chain state.
5. **Local-First Privacy:** Source code and scan results stay on your machine by default. No automatic uploads, no unconsented telemetry, and automatic secret redaction in logs and reports.

---

## What SCOPE Is Not

- Not a wallet, validator, or contract deployment service.
- Not an AI agent builder, chatbot, or code-generation platform.
- Not a SaaS or multi-tenant collaboration platform.
- Not a replacement for established security products or formal audits.
- Not a guarantee that a contract, wallet, or transaction is safe.

---

## Planned Architecture

- **Go Core (`cmd/scope`, `internal/`):** CLI, configuration, structured logging with redaction, scan orchestration, scanner adapters, optional read-only Stellar inspection, OPA/Rego policy evaluation, SQLite local history, and reporting.
- **Rust Security Engine (`engine/`):** Memory-safe file and archive ingestion (with zip-bomb and symlink-escape protection), magic-byte file identification, Soroban static analysis, Stellar XDR inspection (without signing), and heuristic script/obfuscation/prompt-injection checks.
- **Policy Engine (`policies/`):** Deterministic OPA/Rego policies producing `PASS`, `WARNING`, `REVIEW_REQUIRED`, `BLOCKED`, or `INCOMPLETE` verdicts.
- **Optional Local UI (`web/`):** Lightweight localhost-only TypeScript report viewer (late milestone; never a priority over core security).

---

## Security Verdict System

| Verdict | Meaning |
| :--- | :--- |
| `PASS` | All required checks completed and no blocking findings remain under the active policy. |
| `WARNING` | Non-critical issues were discovered. |
| `REVIEW_REQUIRED` | Human security review is required before trusting or deploying. |
| `BLOCKED` | A critical security condition prevents approval. |
| `INCOMPLETE` | One or more required checks could not be performed (fail-closed). |

---

## Documentation

- [Product Specification](docs/PRODUCT_SPEC.md)
- [100-Commit Development Roadmap](DEVELOPMENT_ROADMAP.md)
- [Development Log](DEVELOPMENT_LOG.md)
- [Changelog](CHANGELOG.md)
- [License (Apache 2.0)](LICENSE)

Additional governance, architecture, and threat-model documents (`SECURITY.md`, `CONTRIBUTING.md`, `PRIVACY.md`, `ARCHITECTURE.md`, `THREAT_MODEL.md`) are being added sequentially across Milestone 1.

---

## Governance

SCOPE is developed under a strict **single-owner** governance model (`therealjhay`). External contributions, pull requests, and additional collaborators are not accepted during this development phase.
