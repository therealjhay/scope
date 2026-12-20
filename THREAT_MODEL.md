# SCOPE Threat Model

**Product:** SCOPE — Stellar and Soroban Security and Verification Tool  
**Tagline:** Trust Nothing. Verify Everything.

This document defines the threat model for both:
1. **Systems Audited by SCOPE** (Stellar applications, Soroban smart contracts, wallets, anchors, MCP tools, and AI-generated code).
2. **SCOPE Itself** (attackers crafting hostile repositories, archives, XDR payloads, or prompts to compromise or deceive SCOPE).

---

## 1. Adversary Profiles

1. **Malicious Contributor / Supply-Chain Attacker:** Injects backdoors, obfuscated post-install scripts, typosquatted Stellar SDK packages, or compromised binaries into a project or its dependencies.
2. **Smart Contract Exploiter:** Targets missing Soroban authorization checks, unguarded upgrade/admin paths, arithmetic overflows, or storage exhaustion to steal funds or brick contracts.
3. **Transaction & Wallet Manipulator:** Exploits signing flows to silently alter operation destinations, assets, amounts, memos, or network passphrases between user preview and signing.
4. **Prompt-Injection & Tool-Poisoning Adversary:** Embeds hidden instructions inside READMEs, comments, retrieved docs, or MCP tool schemas to hijack AI agents, exfiltrate Stellar secret keys, or trigger unauthorized on-chain transactions.
5. **Hostile Audit Target (Targeting SCOPE):** Crafts zip bombs, symlink escapes, malformed XDR payloads, or deceptive AI-generated comments to crash SCOPE, execute code on the auditor's host, or trick SCOPE into issuing `PASS`.

---

## 2. Threats in Audited Targets

| ID | Threat | Detection Method | Required Evidence | Explicit Analysis Limits |
| :--- | :--- | :--- | :--- | :--- |
| **TM-01** | Missing or flawed Soroban authorization (`require_auth` / `require_auth_for_args`) | Rust `scope-soroban` AST/pattern analysis + Cargo Clippy | File path, function symbol, line range, missing auth call trace | Static analysis cannot prove full semantic access-control correctness across complex custom auth modules. |
| **TM-02** | Soroban storage, TTL, arithmetic, or upgrade vulnerabilities | Rust `scope-soroban` static rules + release-profile inspection | File path, storage/arithmetic pattern, `Cargo.toml` overflow settings | Does not replace formal verification or economic modelling. |
| **TM-03** | Unsafe Stellar transaction construction & signing flows | Go Stellar analysers + Rust `scope-xdr` structural inspection | Decoded XDR ops, asset/destination/memo diff, missing passphrase check | Cannot observe runtime UI state outside inspected code/XDR. |
| **TM-04** | Exposed Stellar secret seeds (`S...`), mnemonics, or API credentials | StrKey CRC16-validated pattern detection + Gitleaks | Redacted match preview, file path, line number, StrKey validation result | High-entropy obfuscated or encrypted secrets may evade pattern matching. |
| **TM-05** | Insecure Soroban RPC, Horizon, or SEP integrations | Static config/code analysis + optional read-only endpoint validation | Endpoint URL, TLS status, passphrase mismatch, SEP spec citation | Offline mode cannot verify live anchor server behaviour. |
| **TM-06** | Malware, backdoors, and compromised dependencies | YARA, ClamAV, OSV-Scanner, Trivy, Syft/Grype, Rust heuristics | Rule/advisory ID, SHA-256 artifact hash, package version, confidence | Signature scanners cannot detect all zero-day or novel malware. |
| **TM-07** | AI hallucinations (fabricated Stellar APIs, SEPs, SDK methods) | Offline versioned spec/SDK registries + compiler/schema checks | Extracted claim, authoritative spec/SDK check result, classification | Cannot verify private/unpublished third-party APIs without local schemas. |
| **TM-08** | Prompt injection & MCP tool poisoning / over-privileged agents | Rust prompt-injection heuristics + Go MCP schema & permission auditor | Exact prompt/tool snippet, risky capability flags (signing/submission/fs/net) | Novel natural-language social engineering may require human review (`REVIEW_REQUIRED`). |

---

## 3. Threats Against SCOPE Itself

| ID | Threat Against SCOPE | Architectural Mitigation |
| :--- | :--- | :--- |
| **SELF-01** | Arbitrary code execution while scanning untrusted repos | Static analysis never executes `build.rs`, `postinstall`, `Makefile`, or target scripts. Dynamic execution is restricted to disposable sandboxes. |
| **SELF-02** | Zip/tar bombs and symlink traversal escaping target root | Rust `scope-ingest` enforces hard caps on file count, total bytes, archive nesting depth, compression ratio, and canonical root containment. |
| **SELF-03** | Parser memory corruption or DoS via malformed XDR/binaries | Untrusted parsing runs in memory-safe Rust inside a separate subprocess with strict message-size limits and Go context timeouts; fuzz-tested in Milestone 10. |
| **SELF-04** | Command injection via malicious filenames passed to external scanners | External scanners are invoked via `exec.CommandContext` with argument slices (never shell interpolation) and `--` option terminators. |
| **SELF-05** | False `PASS` via missing scanner or AI self-approval | Deterministic OPA/Rego policy engine enforces fail-closed `INCOMPLETE` when required checks are unavailable; AI layer cannot issue `PASS`. |
| **SELF-06** | Secret exfiltration via SCOPE logs, reports, or telemetry | Zero telemetry by default, offline-by-default networking, automatic secret redaction in logs and reports, `0600` SQLite permissions. |

---

## 4. Deep-Dive Domain References

- [Stellar Security Reference](docs/STELLAR_SECURITY.md)
- [Soroban Smart Contract Security Reference](docs/SOROBAN_SECURITY.md)
- [System Architecture & Trust Boundaries](ARCHITECTURE.md)
