# Privacy Policy & Local-First Data Handling

SCOPE is designed to operate **local-first** and **offline by default**.

## Default Local-First Guarantees

By default, when you run SCOPE:

1. **Source Code Stays Local:** Target repositories, Soroban contracts, XDR files, and build artifacts remain on your machine. Nothing is uploaded automatically.
2. **Local Storage Only:** Scan history and metadata are stored locally (SQLite with `0600` file permissions) and never synced to external servers.
3. **Zero Telemetry:** SCOPE transmits no analytics, crash reports, or usage telemetry without explicit opt-in consent.
4. **No External AI by Default:** External LLM providers are disabled by default. Source code or documentation snippets are never sent to an external AI API unless you explicitly configure a provider and opt in.
5. **No Secret Collection:** Stellar secret keys, wallet seeds, and signing material are never collected for ordinary inspection.
6. **Automatic Redaction:** Structured logs and generated reports automatically redact detected secret patterns (including Stellar `S...` StrKey seeds, private keys, and API tokens) by default.

## Explicit Network-Backed Operations

Any feature that performs outbound network requests must be explicitly enabled by configuration or CLI flag and will clearly record:
- The exact target endpoint URL (e.g., a configured Soroban RPC or Horizon endpoint, or an explicitly configured LLM API).
- The HTTP/RPC method and read-only inspection boundary.
- What data was requested or transmitted.

### Stellar Network Inspection Boundary
- Offline analysis is always preferred.
- When Soroban RPC or Horizon access is explicitly enabled, SCOPE uses a documented **read-only** inspection mode and never submits transactions or signs payloads.
