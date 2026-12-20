//! SCOPE Rust security engine core library metadata and entry primitives.

#![forbid(unsafe_code)]

/// Semantic version of the Rust security engine binary.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// NDJSON JSON-RPC protocol version shared with the Go orchestrator.
pub const PROTOCOL_VERSION: &str = "1.0";

/// Structured build and protocol identity for the Rust security engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineInfo {
    /// Engine semantic version.
    pub engine_version: &'static str,
    /// Supported Go-Rust IPC protocol version.
    pub protocol_version: &'static str,
}

/// Returns the current engine identity metadata.
#[must_use]
pub const fn engine_info() -> EngineInfo {
    EngineInfo {
        engine_version: ENGINE_VERSION,
        protocol_version: PROTOCOL_VERSION,
    }
}

/// Formats a single-line human-readable version summary.
#[must_use]
pub fn format_version_line(info: &EngineInfo) -> String {
    format!(
        "scope-engine {} (protocol {})",
        info.engine_version, info.protocol_version
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_info_is_populated() {
        let info = engine_info();
        assert_ne!(info.engine_version, "");
        assert_eq!(info.protocol_version, "1.0");
    }

    #[test]
    fn format_version_line_includes_versions() {
        let info = EngineInfo {
            engine_version: "0.1.0",
            protocol_version: "1.0",
        };
        assert_eq!(
            format_version_line(&info),
            "scope-engine 0.1.0 (protocol 1.0)"
        );
    }
}
