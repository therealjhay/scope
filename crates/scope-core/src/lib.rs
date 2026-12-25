//! Core data model, coverage ledger, policy engine, verdicts, and redaction for SCOPE.

#![forbid(unsafe_code)]

pub mod baseline;
pub mod check;
pub mod ledger;
pub mod model;
pub mod policy;
pub mod sanitize;
pub mod strkey;

/// Semantic version of the SCOPE package.
pub const SCOPE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Report schema version.
pub const SCHEMA_VERSION: &str = "1";

/// Rules catalog version (`YYYY.MM.N`), bumped whenever rule logic changes.
pub const RULES_VERSION: &str = "2026.12.3";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_constants_are_non_empty() {
        assert_ne!(SCOPE_VERSION, "");
        assert_eq!(SCHEMA_VERSION, "1");
        assert_ne!(RULES_VERSION, "");
    }
}
