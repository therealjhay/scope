# SCOPE — 100-Commit Development Roadmap

> **Product:** SCOPE — Stellar and Soroban Security and Verification Tool  
> **Tagline:** Trust Nothing. Verify Everything.  
> **Governance:** Single-owner development. No commit is marked `DONE` until its implementation, tests, and owner review/commit have been verified.

## Status Legend
- **Implementation Status:** `NOT_STARTED` | `IN_PROGRESS` | `READY_FOR_REVIEW` | `DONE`
- **Review Status:** `PENDING` | `IN_REVIEW` | `APPROVED` | `CHANGES_REQUESTED`
- **Owner Approval:** `PENDING` | `APPROVED`

---

## Milestone 1 — Project Foundation (Commits 001–010)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 001 | `chore(repo): initialise repository structure and development tracking` | Initialise top-level directory layout, `.gitignore`, `.gitattributes`, roadmap, log, changelog, and structure verifier | `.gitignore`, `.gitattributes`, `DEVELOPMENT_ROADMAP.md`, `DEVELOPMENT_LOG.md`, `CHANGELOG.md`, `scripts/verify-repo-structure.sh`, `*/.gitkeep` | `scripts/verify-repo-structure.sh` | `DONE` | `APPROVED` | `APPROVED` |
| 002 | `docs(readme): add project README and product specification` | Document SCOPE vision, capabilities, non-goals, verdict system, and quickstart | `README.md`, `docs/PRODUCT_SPEC.md` | Markdown/link check, doc accuracy check | `NOT_STARTED` | `PENDING` | `PENDING` |
| 003 | `docs(governance): add licensing, security, privacy, and single-owner governance docs` | Add `SECURITY.md`, `CONTRIBUTING.md` (single-owner policy), `PRIVACY.md`, and verify `LICENSE` | `SECURITY.md`, `CONTRIBUTING.md`, `PRIVACY.md` | Governance invariant check | `NOT_STARTED` | `PENDING` | `PENDING` |
| 004 | `docs(arch): define system architecture and Go-Rust integration design` | Document system architecture, trust boundaries, Go-Rust IPC, SQLite schema, and scanner interfaces | `ARCHITECTURE.md`, `docs/API.md` | Architecture consistency check | `NOT_STARTED` | `PENDING` | `PENDING` |
| 005 | `docs(security): define Stellar and Soroban threat model` | Document Stellar/Soroban target threats, threats against SCOPE, and analysis limits | `THREAT_MODEL.md`, `docs/STELLAR_SECURITY.md`, `docs/SOROBAN_SECURITY.md` | Threat model completeness review | `NOT_STARTED` | `PENDING` | `PENDING` |
| 006 | `build(go): initialise Go module and workspace layout` | Initialise `go.mod`, Go toolchain version pin, and baseline package skeleton | `go.mod`, `cmd/scope/main.go`, `internal/version/version.go` | `go build ./...`, `go test ./...` | `NOT_STARTED` | `PENDING` | `PENDING` |
| 007 | `build(rust): initialise Rust workspace for security engine` | Initialise `engine/Cargo.toml` workspace and `scope-engine-cli` crate | `engine/Cargo.toml`, `engine/Cargo.lock`, `engine/crates/scope-engine-cli/` | `cargo check`, `cargo test` | `NOT_STARTED` | `PENDING` | `PENDING` |
| 008 | `chore(dev): configure local development environment and Makefile` | Add reproducible build/test/check targets and local doctor/env documentation | `Makefile`, `.env.example`, `docs/DEVELOPMENT.md` | `make check`, `make test` | `NOT_STARTED` | `PENDING` | `PENDING` |
| 009 | `chore(lint): add formatting and linting configuration for Go and Rust` | Configure `golangci-lint`, `rustfmt.toml`, `clippy` lints, and pre-commit check script | `.golangci.yml`, `engine/rustfmt.toml`, `scripts/lint.sh` | `scripts/lint.sh` | `NOT_STARTED` | `PENDING` | `PENDING` |
| 010 | `ci(test): add initial automated test infrastructure and restricted CI workflow` | Add read-only GitHub Actions test workflow (no write perms, no auto-merge) and local test runner | `.github/workflows/ci.yml`, `scripts/test.sh`, `docs/TESTING.md` | `scripts/test.sh` | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 2 — Go Core and CLI (Commits 011–020)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 011 | `feat(cli): build Go application entry point and exit code framework` | Implement root CLI runner, signal handling, and structured exit codes (`0`–`5`) | `cmd/scope/main.go`, `internal/cli/root.go`, `internal/cli/exitcodes.go` | Unit tests for exit code mapping | `NOT_STARTED` | `PENDING` | `PENDING` |
| 012 | `feat(config): implement configuration management with privacy-first defaults` | Load/validate `.scope.yaml` and env overrides with offline-by-default privacy guarantees | `internal/config/config.go`, `internal/config/validate.go`, `internal/cli/config.go`, `internal/cli/init.go` | Config validation & default tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 013 | `feat(logging): implement structured logging with automatic secret redaction` | Implement JSON/text structured logger that redacts Stellar StrKeys and API tokens | `internal/logging/logger.go`, `internal/logging/redact.go` | Redaction unit tests with synthetic secrets | `NOT_STARTED` | `PENDING` | `PENDING` |
| 014 | `feat(cli): implement command-line argument parsing and global flags` | Support `--format`, `--output`, `--config`, `--policy`, `--verbose`, `--quiet`, `--offline` | `internal/cli/flags.go`, `internal/cli/root.go` | Flag parsing and conflict tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 015 | `feat(cli): implement version and doctor commands` | Add `scope version` (build/engine versions) and `scope doctor` (toolchain/scanner readiness) | `internal/cli/version.go`, `internal/cli/doctor.go` | CLI output tests (text & JSON) | `NOT_STARTED` | `PENDING` | `PENDING` |
| 016 | `feat(cli): implement help and CLI usage documentation` | Provide structured command help and `docs/CLI.md` matching implemented commands | `internal/cli/help.go`, `docs/CLI.md` | Help output & doc parity tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 017 | `feat(scan): implement project inspection command and target discovery` | Inspect local project metadata, target paths, and supported project types safely | `internal/scan/inspect.go`, `internal/cli/inspect.go` | Target discovery & symlink-safety tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 018 | `feat(cli): implement scan command and module selection flags` | Add `scope scan <path>` with module toggles (`--full`, `--malware`, `--code`, `--dependencies`, `--ai-security`, `--stellar`, `--soroban`, `--mcp`, `--runtime`) | `internal/cli/scan.go`, `internal/scan/coordinator.go` | Scan flag & pipeline orchestration tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 019 | `feat(scan): implement structured scan result and finding data model` | Define versioned `ScanResult`, `Finding`, `CheckStatus`, `Evidence`, and `Verdict` structs | `internal/scan/model.go`, `internal/scan/model_test.go` | JSON round-trip & schema validation tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 020 | `test(cli): add end-to-end CLI integration tests` | Test built `scope` binary across commands, exit codes, JSON output, and error paths | `internal/cli/integration_test.go` | `go test -v ./internal/cli/...` | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 3 — Rust Stellar Security Engine (Commits 021–030)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 021 | `feat(engine): initialise Rust security engine protocol and dispatcher` | Implement NDJSON JSON-RPC 2.0 request/response framing and `engine.ping` handshake | `engine/crates/scope-engine-cli/src/main.rs`, `protocol.rs` | Rust protocol framing unit tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 022 | `feat(ingest): implement safe file ingestion with size and symlink bounds` | Traverse target directories safely; enforce file count, byte size, and root-escape checks | `engine/crates/scope-ingest/` | Symlink escape & limit enforcement tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 023 | `feat(filetype): implement magic-byte file type identification` | Identify ELF, Mach-O, PE, WASM, archives, scripts, and text files via content inspection | `engine/crates/scope-filetype/` | Magic-byte & spoofed-extension tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 024 | `feat(ingest): implement safe archive inspection with bomb protection` | Inspect ZIP/TAR/GZIP archives with compression-ratio, depth, and path-traversal guards | `engine/crates/scope-ingest/src/archive.rs` | Zip-slip & zip-bomb fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 025 | `feat(filetype): implement source language and Soroban contract detection` | Detect Rust, Go, TypeScript, Python, Shell, and Soroban contract crates (`soroban-sdk`) | `engine/crates/scope-filetype/src/lang.rs` | Language & Soroban detection tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 026 | `feat(integrity): implement SHA-256 file integrity hashing and manifest` | Compute streaming SHA-256 digests and deterministic artifact manifests | `engine/crates/scope-integrity/` | Digest accuracy & large-file streaming tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 027 | `feat(integrity): implement suspicious file metadata and binary anomaly checks` | Flag executable scripts, hidden binaries, unexpected WASM/native artifacts, and permissions | `engine/crates/scope-integrity/src/metadata.rs` | Benign vs. suspicious metadata tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 028 | `feat(ipc): implement Go-to-Rust engine client with timeouts and lifecycle control` | Spawn, handshake, query, and cleanly terminate `scope-engine` from Go with context timeouts | `internal/engine/client.go`, `internal/engine/protocol.go` | Timeout, crash-recovery & IPC round-trip tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 029 | `test(engine): add comprehensive Rust unit tests across engine crates` | Expand unit tests for edge cases, malformed inputs, and deterministic ordering | `engine/crates/*/src/*_test.rs` | `cargo test --workspace` | `NOT_STARTED` | `PENDING` | `PENDING` |
| 030 | `test(engine): add Go-Rust engine integration tests` | Test full Go CLI -> Rust engine inspection pipeline against real fixture directories | `internal/engine/integration_test.go` | `go test ./internal/engine/...` | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 4 — Stellar Static Security Analysis (Commits 031–040)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 031 | `feat(static): integrate Rust/Soroban static analysis adapters` | Integrate `cargo clippy` / AST inspection in read-only mode with documented limits | `engine/crates/scope-soroban/`, `internal/scanners/clippy.go` | Adapter unit & availability tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 032 | `feat(scan): implement vulnerability result normalisation across engines` | Map Rust engine and external scanner outputs into canonical `Finding` schema | `internal/scan/normalise.go` | Normalisation & deduplication tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 033 | `feat(soroban): implement contract authorization and access-control checks` | Detect missing `require_auth`/`require_auth_for_args`, unguarded admin/upgrade entrypoints | `engine/crates/scope-soroban/src/auth.rs` | Vulnerable & safe Soroban auth fixtures | `NOT_STARTED` | `PENDING` | `PENDING` |
| 034 | `feat(soroban): implement unsafe input, arithmetic, and storage checks` | Flag unchecked arithmetic, panic-prone unwraps, and unbounded persistent storage patterns | `engine/crates/scope-soroban/src/safety.rs` | Soroban safety positive & false-positive tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 035 | `feat(stellar): implement transaction construction and signing-flow checks` | Detect missing network passphrase checks, unsafe memo/destination/amount mutation, replay risks | `internal/stellar/txflow.go`, `engine/crates/scope-soroban/src/tx.rs` | Transaction flow fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 036 | `feat(secrets): implement Stellar secret-key and credential exposure checks` | Detect Stellar `S...` StrKey seeds (with CRC16 checksum), mnemonics, and hardcoded tokens | `engine/crates/scope-heuristics/src/secrets.rs`, `internal/scanners/gitleaks.go` | Synthetic StrKey & secret detection tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 037 | `feat(stellar): implement Stellar SDK and Soroban RPC/Horizon API usage checks` | Flag plaintext HTTP endpoints, testnet/mainnet mixing, and unsafe finality assumptions | `internal/stellar/sdk_checks.go` | SDK & RPC misuse fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 038 | `feat(static): implement configuration and manifest security analysis` | Audit `.env`, Dockerfiles, YAML/TOML configs for insecure defaults and privilege escalation | `internal/scanners/config_audit.go` | Config audit fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 039 | `feat(scan): implement deterministic severity and confidence classification` | Standardise `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO` and confidence scoring rules | `internal/scan/severity.go` | Severity classification table tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 040 | `test(fixtures): add static-analysis test fixtures and regression suite` | Add benign and controlled vulnerable Soroban/Stellar fixtures and regression assertions | `fixtures/static/`, `internal/scan/static_regression_test.go` | Detection & false-positive rate tests | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 5 — Malware and Supply Chain (Commits 041–050)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 041 | `feat(malware): integrate YARA rule scanning adapter` | Execute YARA against target artifacts with curated ruleset, timeouts, and version reporting | `internal/scanners/yara.go`, `policies/yara/` | Safe YARA test rule & unavailable-tool tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 042 | `feat(malware): integrate ClamAV scanning adapter` | Execute `clamscan` safely with fail-closed `UNAVAILABLE` reporting when missing | `internal/scanners/clamav.go` | EICAR-safe mock/adapter & timeout tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 043 | `feat(heuristics): implement suspicious script and post-install hook analysis` | Flag curl-pipe-sh, reverse shells, unexpected persistence, and npm/cargo lifecycle hooks | `engine/crates/scope-heuristics/src/scripts.rs` | Suspicious & benign script fixtures | `NOT_STARTED` | `PENDING` | `PENDING` |
| 044 | `feat(heuristics): implement obfuscation and high-entropy payload indicators` | Detect base64/hex eval chains, hidden unicode/bidi chars, and high-entropy embedded blobs | `engine/crates/scope-heuristics/src/obfuscation.rs` | Obfuscation & false-positive tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 045 | `feat(supplychain): integrate OSV-Scanner adapter` | Run `osv-scanner` against lockfiles and normalise CVE/GHSA/RUSTSEC advisories | `internal/scanners/osv.go` | OSV adapter & lockfile fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 046 | `feat(supplychain): implement dependency manifest and lockfile inspection` | Detect unpinned versions, git/URL deps, and typosquatting indicators for Stellar packages | `internal/scanners/deps.go` | Manifest & typosquatting fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 047 | `feat(supplychain): integrate Trivy adapter for dependencies and containers` | Run Trivy in offline/configured mode for packages, IaC, and container images | `internal/scanners/trivy.go` | Trivy parser & unavailable-tool tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 048 | `feat(supplychain): implement SBOM generation via Syft and Grype integration` | Generate CycloneDX/SPDX SBOMs and correlate with Grype vulnerability reports | `internal/scanners/sbom.go` | SBOM output & schema validation tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 049 | `feat(stellar): implement Stellar SDK and dependency risk reporting` | Report pinned Stellar/Soroban SDK versions, known advisories, and compatibility risks | `internal/stellar/dep_risk.go` | Stellar dependency risk tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 050 | `test(supplychain): add malware and supply-chain regression test suite` | End-to-end regression tests for malware heuristics, secrets, lockfiles, and `INCOMPLETE` handling | `fixtures/supplychain/`, `internal/scanners/regression_test.go` | `go test ./internal/scanners/...` | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 6 — AI, Stellar API and Spec Verification (Commits 051–060)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 051 | `feat(ai): implement provider-independent optional LLM abstraction` | Define `Provider` interface, explicit opt-in gating, and zero-LLM deterministic fallback | `internal/ai/provider.go`, `internal/ai/noop.go` | Opt-in gating & mock provider tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 052 | `feat(ai): implement factual claim extraction from code and docs` | Extract technical claims (SEP references, SDK methods, Soroban APIs, package names) | `internal/ai/claims.go` | Claim extraction unit tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 053 | `feat(ai): implement evidence-based claim verification engine` | Verify claims against local pinned spec/SDK registries without relying on model consensus | `internal/ai/verify.go`, `docs/HALLUCINATION_VERIFICATION.md` | Evidence verification tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 054 | `feat(stellar): implement Stellar SDK, Soroban API, and SEP existence checks` | Maintain versioned offline catalogue of official SEPs, Soroban host APIs, and SDK symbols | `internal/stellar/spec_registry.go` | Fabricated vs. real SEP/API fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 055 | `feat(ai): implement hallucination classification verdicts` | Classify claims as `VERIFIED`, `CONTRADICTED`, `UNVERIFIED`, or `INSUFFICIENT_EVIDENCE` | `internal/ai/classify.go` | Classification & separation-from-security tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 056 | `feat(ai-sec): implement prompt injection detection engine` | Detect instruction-hierarchy overrides, secret-exfiltration prompts, and indirect injection | `engine/crates/scope-heuristics/src/prompt_injection.rs` | Prompt injection & benign doc tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 057 | `feat(ai-sec): implement system prompt and agent instruction inspection` | Audit agent config files, rules, skills, and retrieved docs for unsafe directives | `internal/ai/prompt_audit.go` | Agent instruction fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 058 | `feat(mcp): implement MCP server and tool definition auditing` | Inspect MCP schemas for signing/submission/state-mutation, network/file access, and poisoning | `internal/mcp/audit.go`, `docs/MCP_SECURITY.md` | Malformed & over-privileged MCP fixtures | `NOT_STARTED` | `PENDING` | `PENDING` |
| 059 | `feat(mcp): implement agent permission and signing-risk auditing` | Flag excessive agent permissions, autonomous key access, and unguarded transaction execution | `internal/mcp/permissions.go` | Permission boundary fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 060 | `test(ai-sec): add adversarial AI, MCP, and Stellar hallucination tests` | Comprehensive adversarial suite covering fabricated APIs, prompt injection, and tool poisoning | `fixtures/ai_security/`, `internal/ai/adversarial_test.go` | Adversarial regression suite | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 7 — Sandbox and Runtime Security (Commits 061–070)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 061 | `docs(sandbox): define isolated execution architecture and threat boundaries` | Document sandbox backends (Firecracker/gVisor/container), limits, and platform caveats | `docs/SANDBOX.md`, `internal/sandbox/spec.go` | Spec & config validation tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 062 | `feat(sandbox): implement disposable sandbox lifecycle management` | Implement create, execute, collect, and guaranteed teardown/cleanup lifecycle | `internal/sandbox/lifecycle.go` | Lifecycle & cleanup-on-error tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 063 | `feat(sandbox): integrate gVisor and Firecracker runtime drivers` | Add runtime selection and verification with explicit warnings when hardened runtime unavailable | `internal/sandbox/runtime_gvisor.go`, `runtime_firecracker.go` | Runtime detection & fail-closed tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 064 | `feat(sandbox): implement hard execution time limits and kill enforcement` | Enforce wall-clock timeouts and process-group termination on hung targets | `internal/sandbox/timeout.go` | Hang/timeout termination tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 065 | `feat(sandbox): implement CPU, memory, and PID resource limits` | Enforce cgroup/runtime CPU, RAM, and PID caps to prevent fork bombs and OOM | `internal/sandbox/limits.go` | Resource cap enforcement tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 066 | `feat(sandbox): implement restricted read-only filesystem and no-host-mount policy` | Enforce read-only rootfs, bounded scratch tmpfs, and block host credential mounts | `internal/sandbox/filesystem.go` | Filesystem write-denial & mount tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 067 | `feat(sandbox): implement default-deny network isolation and read-only Stellar proxy` | Disable network by default; optional allowlisted read-only RPC/Horizon proxy | `internal/sandbox/network.go` | Network-blocked & allowlist-only tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 068 | `feat(sandbox): implement runtime process and syscall event monitoring` | Capture spawned processes, unexpected binaries, and policy violations during execution | `internal/sandbox/monitor.go` | Process monitoring unit/integration tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 069 | `feat(sandbox): implement runtime event collection for Stellar API and RPC use` | Log and classify runtime calls to Horizon/Soroban RPC and block submission attempts | `internal/sandbox/stellar_events.go` | Stellar RPC event capture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 070 | `test(sandbox): add sandbox isolation and escape-attempt test suite` | Add `scope sandbox test` and automated tests verifying network, fs, PID, and timeout walls | `internal/cli/sandbox.go`, `internal/sandbox/isolation_test.go` | `scope sandbox test` & isolation suite | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 8 — Verification and Reporting (Commits 071–080)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 071 | `feat(verify): implement independent verification engine` | Cross-check critical findings independently; prevent AI layer from self-approving | `internal/verify/engine.go`, `internal/cli/verify.go` | Independent verification tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 072 | `feat(policy): implement deterministic policy evaluation framework` | Define policy input/output contract, version tracking, and fail-closed defaults | `internal/verify/policy.go`, `docs/SECURITY_POLICIES.md` | Policy contract unit tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 073 | `feat(policy): integrate OPA/Rego policy engine and default policy bundles` | Embed/invoke OPA Rego evaluation with `default`, `strict`, and `ci` policies; add `scope policy` | `policies/default.rego`, `internal/verify/opa.go`, `internal/cli/policy.go` | Rego unit tests (`opa test` / Go tests) | `NOT_STARTED` | `PENDING` | `PENDING` |
| 074 | `feat(verdict): implement PASS verdict rules and invariants` | Enforce that `PASS` is only reachable when all required checks succeed and no blockers exist | `policies/verdicts.rego`, `internal/verify/verdict.go` | `PASS` invariant tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 075 | `feat(verdict): implement WARNING and REVIEW_REQUIRED verdicts` | Classify non-critical findings vs. ambiguous/human-review-required findings | `policies/verdicts.rego`, `internal/verify/verdict.go` | `WARNING` and `REVIEW_REQUIRED` tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 076 | `feat(verdict): implement BLOCKED verdict rules` | Block on critical malware, exposed secrets, critical Soroban auth flaws, or policy violations | `policies/verdicts.rego`, `internal/verify/verdict.go` | `BLOCKED` verdict & exit code `2` tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 077 | `feat(verdict): implement INCOMPLETE fail-closed verdict` | Guarantee missing/failed required scanners produce `INCOMPLETE` (never `PASS`) | `policies/verdicts.rego`, `internal/verify/verdict.go` | Fail-closed `INCOMPLETE` & exit code `4` tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 078 | `feat(report): implement evidence-backed report assembly and redaction` | Assemble full verdict payload (scan ID, hashes, tool versions, evidence, remediations) with redaction | `internal/report/builder.go`, `internal/report/redact.go` | Report completeness & redaction tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 079 | `feat(report): implement JSON and human-readable report renderers` | Render deterministic JSON and clear terminal reports with network/offline provenance | `internal/report/json.go`, `internal/report/text.go`, `internal/cli/report.go` | Golden output & JSON schema tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 080 | `test(verify): add verification and verdict regression test suite` | Regression matrix testing every verdict transition, policy bundle, and missing-scanner case | `internal/verify/regression_test.go` | `go test ./internal/verify/...` | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 9 — Stellar Integrations and User Experience (Commits 081–090)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 081 | `feat(github): implement read-only GitHub repository inspection` | Fetch public/authorised repos via read-only clone/archive without write scopes or PR mutation | `internal/github/readonly.go` | Read-only fetch & scope-check tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 082 | `feat(scan): implement safe ZIP project inspection workflow` | Inspect ZIP project bundles through Rust `scope-ingest` bomb/traversal protections | `internal/scan/zip.go` | Safe & malicious ZIP fixture tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 083 | `feat(stellar): implement Stellar project and Soroban contract inspection interfaces` | Unified inspection for Soroban workspaces, Stellar JS/Go/Rust SDK apps, and SEP services | `internal/stellar/project.go`, `internal/cli/integrations.go` | Stellar project inspection tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 084 | `feat(stellar): implement safe read-only Soroban RPC and Horizon config validation` | Validate TLS, passphrase consistency, and optional explicit read-only health/ledger checks | `internal/stellar/rpc_validate.go` | Mock RPC/Horizon & network-boundary tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 085 | `feat(xdr): implement safe Stellar transaction XDR inspection without signing` | Implement `scope inspect-xdr <file>` in Rust + Go; decode ops, assets, memos, fees, auth | `engine/crates/scope-xdr/`, `internal/cli/xdr.go`, `docs/XDR_INSPECTION.md` | Safe, malformed & suspicious XDR fixtures | `NOT_STARTED` | `PENDING` | `PENDING` |
| 086 | `feat(ci): implement CI security gate mode and SARIF/JSON exit behaviour` | Provide deterministic CI gate mode respecting policy exit codes and offline/pinning checks | `internal/cli/ci.go`, `docs/DEPLOYMENT.md` | CI gate exit-code & report tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 087 | `feat(web): implement optional lightweight local TypeScript dashboard foundation` | Read-only localhost-only (`127.0.0.1`) report viewer with no telemetry or external assets | `web/`, `internal/api/local.go` | Local API bind & frontend build tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 088 | `feat(storage): implement SQLite local scan history and migrations` | Persist scan metadata, checks, artifacts, and findings locally with `0600` permissions | `internal/storage/sqlite.go`, `internal/storage/migrations/` | SQLite migration & CRUD tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 089 | `feat(report): implement report export from local scan history` | Export historical scans to JSON/Markdown/text with re-redaction verification | `internal/report/export.go`, `internal/cli/report.go` | Export integrity & format tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 090 | `test(e2e): add end-to-end Stellar and Soroban integration tests` | Full workflow tests: init -> scan -> XDR inspect -> verify -> store -> export | `internal/e2e/e2e_test.go` | Full E2E test suite | `NOT_STARTED` | `PENDING` | `PENDING` |

---

## Milestone 10 — Hardening and Release Readiness (Commits 091–100)

| # | Proposed Commit Subject | Feature or Improvement | Files Affected | Tests Required | Implementation | Review | Owner Approval |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 091 | `security(audit): conduct internal security audit and remediate findings` | Audit Go CLI, Rust IPC, scanner invocation, SQLite queries, and local API; fix issues | `docs/INTERNAL_AUDIT.md`, code fixes | Security regression tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 092 | `test(adversarial): conduct adversarial testing against Stellar and Soroban fixtures` | Test evasion, false positives, malicious repos, XDR edge cases, and measure detection metrics | `fixtures/adversarial/`, `internal/e2e/adversarial_test.go` | Detection & false-positive metrics report | `NOT_STARTED` | `PENDING` | `PENDING` |
| 093 | `security(secrets): audit access control, redaction, and secret handling` | Verify zero secret leakage in logs, errors, SQLite, and reports; verify file permissions | `internal/logging/`, `internal/report/`, `internal/storage/` | Secret-leakage regression tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 094 | `build(hardening): perform dependency pinning and container hardening` | Pin all Go/Rust/scanner versions, run `osv-scanner` & `gitleaks` on SCOPE itself | `go.mod`, `go.sum`, `engine/Cargo.lock`, `docs/SCANNERS.md` | Self-scan clean verification | `NOT_STARTED` | `PENDING` | `PENDING` |
| 095 | `perf(bench): add performance benchmarks for Rust engine and Go scan pipeline` | Benchmark scan duration, memory usage, CPU, and XDR/archive throughput | `engine/benches/`, `internal/scan/bench_test.go` | `go test -bench`, `cargo bench` | `NOT_STARTED` | `PENDING` | `PENDING` |
| 096 | `test(fuzz): add fuzz testing for XDR, archive, and IPC parsers` | Add `cargo-fuzz` / Go fuzz targets for XDR decoding, archive ingestion, and JSON-RPC | `engine/fuzz/`, `internal/engine/fuzz_test.go` | Fuzz smoke runs with zero panics | `NOT_STARTED` | `PENDING` | `PENDING` |
| 097 | `security(resilience): review error handling and fail-closed behaviour` | Audit all error paths to guarantee no silent failures or accidental `PASS` verdicts | `internal/scan/`, `internal/verify/`, `engine/` | Fault-injection fail-closed tests | `NOT_STARTED` | `PENDING` | `PENDING` |
| 098 | `docs(release): complete operational, Stellar, and Soroban integration docs` | Finalise all docs in `docs/` and ensure every documented command matches reality | `docs/*.md`, `README.md` | Doc-to-CLI parity verification | `NOT_STARTED` | `PENDING` | `PENDING` |
| 099 | `chore(release): perform full release-readiness verification checklist` | Execute full test, lint, security, fuzz-smoke, and self-scan verification pass | `DEVELOPMENT_LOG.md`, `docs/RELEASE_CHECKLIST.md` | All automated suites pass | `NOT_STARTED` | `PENDING` | `PENDING` |
| 100 | `release(v0.1.0-rc.1): prepare final owner-reviewed release candidate` | Finalise `CHANGELOG.md`, version tags, and owner-reviewed release candidate artifacts | `CHANGELOG.md`, `DEVELOPMENT_ROADMAP.md`, `DEVELOPMENT_LOG.md` | Full release verification pass | `NOT_STARTED` | `PENDING` | `PENDING` |
