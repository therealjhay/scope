# SCOPE Product Specification

**Product Name:** SCOPE  
**Category:** Stellar and Soroban Security and Verification Tool  
**Tagline:** Trust Nothing. Verify Everything.  
**Architecture:** Local-first, modular, security-first (Go + Rust; optional local TypeScript UI)

---

## 1. Purpose

SCOPE independently inspects, challenges, audits, and verifies software and AI-generated systems that build on or interact with the Stellar network. Its primary responsibility is to determine whether a Stellar application, Soroban smart contract, MCP tool, or transaction workflow meets defined security requirements before it is trusted, funded, signed, or deployed.

---

## 2. Target Inspection Domains

SCOPE is designed to examine:

1. Soroban smart contracts and contract source code.
2. Stellar transaction construction and signing workflows.
3. Stellar SDK usage and generated transaction XDR.
4. Stellar account, asset, and trustline operations.
5. Stellar wallets and wallet integrations.
6. Soroban RPC and Stellar Horizon API integrations.
7. Stellar ecosystem APIs and service integrations.
8. SEP implementations and related wallet or anchor flows.
9. Stellar anchors, payment services, and deposit/withdrawal workflows where interfaces are available.
10. AI-generated Stellar applications and contracts.
11. Agent configurations, tools, and permissions used to operate Stellar applications.
12. MCP servers and MCP tool definitions used in Stellar development or operations.
13. External plugins, skills, and developer tooling.
14. Third-party dependencies, packages, and container images.
15. Configuration files, deployment manifests, and secrets.
16. Executable files, packages, and generated artifacts.
17. Agent or application runtime behaviour (inside disposable sandboxes).
18. Generated documentation and technical claims about Stellar.

---

## 3. Security Modules (Planned)

| Module | Scope | Primary Engines / Tools |
| :--- | :--- | :--- |
| **A. Malware Detection** | Source files, scripts, binaries, archives, packages | YARA, ClamAV, Rust heuristics |
| **B. Stellar & Soroban Security** | Contract auth, storage, arithmetic, tx flows, assets/trustlines, RPC/Horizon/SEP usage | Rust `scope-soroban`, `scope-xdr`, Cargo Clippy, Go Stellar analysers |
| **C. AI Hallucination Verification** | Fabricated Stellar APIs, SDK methods, SEP claims, contract interfaces | Deterministic local spec/SDK registries, optional LLM claim extractor |
| **D. Code Security** | Injection, RCE, path traversal, broken auth, unsafe crypto, hardcoded credentials | Established static analysers + Rust engine |
| **E. Prompt Injection** | System/user prompts, agent instructions, retrieved docs, skills, MCP metadata | Rust `scope-heuristics` pattern & structural checks |
| **F. MCP & Stellar Tool Security** | Tool schemas, signing/submission/state-mutation flags, excessive permissions | Go MCP schema & permission auditor |
| **G. Supply Chain Security** | Lockfiles, known CVEs, typosquatting, unpinned deps, exposed secrets, SBOMs | OSV-Scanner, Trivy, Syft, Grype, Gitleaks |
| **H. Runtime Security** | Untrusted execution in disposable sandboxes with CPU/RAM/PID/time/fs/net limits | Firecracker / gVisor / isolated container runtimes |
| **I. Independent Verification** | Cross-validation of critical findings and deterministic policy decisions | OPA/Rego policy engine |

---

## 4. Conceptual Accuracy Requirements

SCOPE must distinguish Stellar network concepts accurately and never treat them as interchangeable:
- **Stellar Consensus & Ledger Finality** vs. **Transaction Submission Acceptance** (Horizon/RPC accepting a submission does not prove ledger inclusion or finality).
- **Soroban Transaction Simulation** (`simulateTransaction`) vs. **On-Chain Execution** (simulation reflects a point-in-time ledger state and can fail on submission due to state changes, footprint expiry, or fee changes).
- **Testnet / Futurenet Behaviour** vs. **Mainnet Safety** (a passing testnet check never proves mainnet safety).
- **Static Analysis** vs. **Dynamic / Simulated / Network-Backed Checks** (every check must declare its analysis mode and documented limits).

---

## 5. Verdict & Evidence Contract

Every scan verdict (`PASS`, `WARNING`, `REVIEW_REQUIRED`, `BLOCKED`, `INCOMPLETE`) must include:

- Scan ID and UTC timestamp
- Project identifier and target path
- Stellar network or environment context (when applicable)
- Files and artifacts inspected (with SHA-256 digests)
- Checks completed and checks unavailable
- Normalised findings with severity, confidence, verification status, and concrete evidence
- Tool and SDK versions used
- Remediation recommendations
- Policy name and version

### Non-Negotiable Verdict Rules
- An incomplete scan (`checks_unavailable > 0` for required checks) **cannot** receive `PASS`.
- The optional AI layer **cannot** approve its own findings or override deterministic policy rules.
- Ordinary XDR inspection (`scope inspect-xdr`) **never** signs or submits transactions.

---

## 6. Explicit Non-Goals

SCOPE is **not**:
- A wallet or key-management vault.
- A Stellar validator or network operator.
- A contract deployment or transaction-submission service.
- An AI agent builder, marketplace, or general-purpose chatbot.
- A SaaS collaboration or multi-tenant enterprise platform.
- A guarantee that any contract, application, or transaction is free of vulnerabilities.

---

## 7. Release Acceptance Criteria

SCOPE reaches its initial release candidate (`v0.1.0-rc.1`) only when all criteria in the 100-commit roadmap ([DEVELOPMENT_ROADMAP.md](../DEVELOPMENT_ROADMAP.md)) are implemented, tested, security-audited, and owner-verified.
