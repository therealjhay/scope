# SCOPE Internal & Local API Specification

> **Status:** Design specification (Milestone 1). Implementation begins in Milestone 2 (Go Core) and Milestone 3 (Rust Engine IPC).

---

## 1. Go ↔ Rust Engine IPC Protocol (NDJSON JSON-RPC 2.0)

The Go core spawns `scope-engine` as a child process and communicates over `stdin` (requests) and `stdout` (responses) using newline-delimited JSON-RPC 2.0 frames. `stderr` is reserved exclusively for structured diagnostic logs.

### Transport Constraints
- **Encoding:** UTF-8 JSON, one object per line (`\n`-delimited).
- **Max Frame Size:** `32 MiB` hard ceiling per message.
- **Timeouts:** Enforced by Go `context.WithTimeout` per request; worker is killed and cleaned up on timeout.
- **Protocol Version:** `"1.0"`, verified on `engine.ping`.

### Methods

#### `engine.ping`
Handshake verifying binary availability, engine version, and protocol compatibility.
```json
{"jsonrpc":"2.0","id":"1","method":"engine.ping","params":{}}
```
```json
{"jsonrpc":"2.0","id":"1","result":{"engine_version":"0.1.0","protocol_version":"1.0","capabilities":["ingest","filetype","integrity","soroban","xdr","heuristics"]}}
```

#### `inspect.project`
Safely ingests a local directory or archive with explicit bounds and returns artifact manifests + static findings.
```json
{
  "jsonrpc": "2.0",
  "id": "2",
  "method": "inspect.project",
  "params": {
    "target_path": "/abs/path/to/project",
    "modules": ["ingest", "filetype", "integrity", "soroban", "heuristics"],
    "limits": {
      "max_files": 50000,
      "max_total_bytes": 536870912,
      "max_archive_depth": 4,
      "max_compression_ratio": 100
    }
  }
}
```

#### `inspect.xdr`
Decodes a Stellar XDR envelope or payload in read-only mode without signing or network submission.
```json
{
  "jsonrpc": "2.0",
  "id": "3",
  "method": "inspect.xdr",
  "params": {
    "input_path": "/abs/path/to/transaction.xdr",
    "encoding": "auto",
    "expected_network": "testnet"
  }
}
```

### Standard Error Codes
| Code | Meaning |
| :--- | :--- |
| `-32600` | Invalid JSON-RPC request |
| `-32601` | Unknown method |
| `-32602` | Invalid parameters or unsafe path |
| `-32001` | Resource or safety limit exceeded (zip bomb, max files, max depth) |
| `-32002` | Symlink or path-traversal escape blocked |
| `-32003` | Malformed XDR or unsupported payload |

---

## 2. Go Internal Scanner Adapter Interface

Every external scanner (YARA, ClamAV, OSV-Scanner, Trivy, Syft, Grype, Gitleaks, Cargo Clippy) implements a uniform Go interface:

```go
type Scanner interface {
    Name() string
    Module() string
    Available(ctx context.Context) (version string, ok bool, err error)
    Scan(ctx context.Context, req ScanRequest) (ScanOutput, error)
}
```

If `Available` returns `ok == false` for a required scanner, the coordinator records `status: "UNAVAILABLE"` in `scan_checks`, which forces the OPA/Rego policy engine to emit `INCOMPLETE`.

---

## 3. Optional Local Dashboard HTTP API (Milestone 9)

When explicitly started by the user:
- **Bind Address:** `127.0.0.1` only (never `0.0.0.0`).
- **Mode:** Strictly read-only (`GET` endpoints only for listing local scans, reading redacted reports, and exporting JSON).
- **Endpoints:**
  - `GET /api/v1/health`
  - `GET /api/v1/scans`
  - `GET /api/v1/scans/{scan_id}`
  - `GET /api/v1/scans/{scan_id}/findings`
