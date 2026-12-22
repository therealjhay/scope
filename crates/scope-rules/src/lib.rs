//! Stellar and Soroban security checks and rule registry for SCOPE.

#![forbid(unsafe_code)]

use scope_core::RULES_VERSION;

/// Returns the active rules catalog version string.
#[must_use]
pub const fn rules_version() -> &'static str {
    RULES_VERSION
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_version_matches_core() {
        assert_eq!(rules_version(), scope_core::RULES_VERSION);
    }
}
