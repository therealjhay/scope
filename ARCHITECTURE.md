# SCOPE System Architecture

**Product:** SCOPE — Stellar and Soroban Security and Verification Tool  
**Tagline:** Trust Nothing. Verify Everything.

---

## 1. High-Level Architecture

SCOPE is a single-machine, local-first security verification system composed of two tightly scoped native components:

1. **Go Orchestration Core & CLI (`cmd/scope`, `internal/`):** Entry point, CLI UX, configuration, privacy enforcement, structured logging with secret redaction, scan coordination, external scanner adapters, optional read-only Stellar network inspection, OPA/Rego policy evaluation, SQLite local history, and report rendering.
2. **Rust Security Engine (`engine/`):** Memory-safe, bounded processing of untrusted inputs — filesystem traversal, archive inspection (zip/tar bomb and symlink-escape guards), magic-byte file identification, SHA-256 integrity manifests, Soroban contract static analysis, Stellar XDR decoding (without signing), and heuristic script/obfuscation/prompt-injection checks.

An optional lightweight TypeScript local UI (`web/`) may consume the read-only localhost (`127.0.0.1`) API in Milestone 9, but the CLI is always the primary interface.

```mermaid
flowchart TD
    User["User / CI Pipeline"] --> CLI["Go CLI (cmd/scope)"]
    UI["Optional Local UI (TypeScript)"] -.-> LocalAPI["Local HTTP API (127.0.0.1 only)"]
    LocalAPI --> Coord["Go Scan Coordinator (internal/scan)"]
    CLI --> Coord

    Coord --> Config["Config & Privacy Manager (internal/config)"]
    Coord --> Store["SQLite Local Store (internal/storage)"]
    Coord --> RustEngine["Rust Security Engine (engine/) via NDJSON JSON-RPC"]
    Coord --> Scanners["External Scanner Adapters (internal/scanners)"]
    Coord --> AI["Optional AI & Claim Verifier (internal/ai)"]
    Coord --> StellarNet["Optional Read-Only Stellar Inspector (internal/stellar)"]
    Coord --> Sandbox["Disposable Sandbox Runner (internal/sandbox)"]

    Coord --> Agg["Finding Normaliser & Evidence Aggregator"]
    Agg --> Verify["Independent Verification Engine (internal/verify)"]
    Verify --> Policy["OPA / Rego Policy Engine (policies/)"]
    Policy --> Report["Evidence-Backed Verdict & Report Generator"]
```

---

## 2. Language & Responsibility Split

| Layer | Language | Rationale |
| :--- | :--- | :--- |
| CLI, config, logging, orchestration, scanner adapters, SQLite, OPA integration, reporting | **Go** | Fast single-binary distribution, strong `context` cancellation/timeouts, mature ecosystem for CLI/SQLite/OPA/process management. |
| File/archive ingestion, magic bytes, Soroban AST/pattern analysis, XDR parsing, binary metadata, heuristics | **Rust** | Memory safety on untrusted binary/XDR/archive inputs, high throughput, native ecosystem alignment with Soroban (`soroban-sdk`) and Stellar XDR crates. |
| Policy evaluation | **OPA / Rego** | Deterministic, auditable, versioned policy decisions separated from scanner and AI code. |
| Optional local dashboard | **TypeScript** | Lightweight local report inspection only; zero external CDN/telemetry dependencies. |

---

## 3. Security Trust Boundaries

1. **Boundary 1 — Host ↔ Audited Target Filesystem:** Target files and archives are strictly read-only inputs. Static inspection never executes `build.rs`, `postinstall`, `Makefile`, or shell scripts from the target.
2. **Boundary 2 — Go Core ↔ Rust Engine:** Process-isolated subprocess IPC over stdin/stdout (newline-delimited JSON-RPC 2.0) with strict message-size caps, per-request timeouts, and captured `stderr`. Panics or OOMs in the Rust worker cannot corrupt or crash the Go coordinator.
3. **Boundary 3 — Go Core ↔ External Scanners:** External binaries (`yara`, `clamscan`, `osv-scanner`, `trivy`, `syft`, `grype`, `gitleaks`, `opa`) are invoked directly via `exec.CommandContext` with explicit argument arrays (never a shell), bounded timeouts, and recorded version metadata. Unavailable required scanners emit `UNAVAILABLE` and trigger a fail-closed `INCOMPLETE` verdict.
4. **Boundary 4 — Host ↔ Disposable Sandbox:** Dynamic runtime analysis runs only inside disposable, network-disabled sandboxes (Firecracker/gVisor on Linux; VM-backed containers with documented caveats on macOS) with CPU, RAM, PID, wall-clock, and read-only filesystem limits.
5. **Boundary 5 — Local Machine ↔ External Network:** Disabled by default (`offline: true`). Optional read-only Stellar RPC/Horizon queries, GitHub read-only fetches, or external LLM providers require explicit opt-in and log every endpoint and request class.
6. **Boundary 6 — Evidence Producers ↔ Verdict Authority:** Scanners and optional AI claim verifiers only emit structured findings and evidence. Only the deterministic OPA/Rego policy engine computes final verdicts (`PASS`, `WARNING`, `REVIEW_REQUIRED`, `BLOCKED`, `INCOMPLETE`).

---

## 4. Go–Rust Integration Design

SCOPE uses **newline-delimited JSON-RPC 2.0 (NDJSON) over stdio** rather than `cgo`/FFI:
- Avoids `cgo` cross-compilation fragility and shared-memory fault propagation.
- Enables independent unit testing and fuzzing of Rust crates (`scope-ingest`, `scope-xdr`, `scope-soroban`, `scope-heuristics`).
- Allows strict per-request timeouts, deterministic protocol versioning (`protocol_version: "1.0"`), and clean process teardown.

Full protocol schemas and error codes are specified in [docs/API.md](docs/API.md).

---

## 5. Local Storage Schema (SQLite)

Local scan history is persisted in SQLite (`~/.local/share/scope/scope.db` by default, `0600` permissions, WAL mode):

- `schema_migrations(version, applied_at)` — Forward-only versioned migrations.
- `scans(scan_id, project_id, target_path, started_at, completed_at, verdict, policy_name, policy_version, stellar_network, scope_version, summary_json)` — Scan header and final verdict.
- `scan_checks(id, scan_id, check_name, module, status, tool_name, tool_version, analysis_mode, duration_ms, error_message)` — Exact record of completed, unavailable, failed, and skipped checks.
- `artifacts(id, scan_id, rel_path, sha256, size_bytes, file_type, language)` — Hashed inventory of inspected files.
- `findings(finding_id, scan_id, module, rule_id, title, description, severity, confidence, verification, file_path, line_start, line_end, evidence_json, remediation)` — Normalised, redacted findings.

PostgreSQL and Redis are intentionally omitted unless a future deployment requirement genuinely justifies them.

---

## 6. Stellar Network Inspection Boundaries

- **Offline Default:** Static Soroban inspection, XDR decoding, SDK checks, secret scanning, and policy evaluation require zero network access.
- **Read-Only Network Opt-In:** When explicitly enabled with a configured endpoint, only documented read-only methods (e.g., Soroban RPC `getHealth`, `getLatestLedger`, `getContractData`, `simulateTransaction`; Horizon `GET` endpoints) are allowed.
- **Architectural Prohibition:** Transaction signing (`sign`), transaction submission (`sendTransaction`, `POST /transactions`), and contract deployment are prohibited in inspection modules.
- **Conceptual Clarity:** Every check tags its `analysis_mode` (`static`, `dynamic`, `simulated`, `network_readonly`) and records the Stellar network passphrase so testnet simulations are never misrepresented as mainnet finality.
