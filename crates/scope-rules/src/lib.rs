//! Stellar and Soroban security checks and rule registry for SCOPE.

#![forbid(unsafe_code)]

pub mod arith001;
pub mod auth001;
pub mod auth002;
pub mod ecosystem;
pub mod explain;
pub mod manifest;
pub mod parse;
pub mod registry;
pub mod sec001;
pub mod stor001;
pub mod sup001;
pub mod tx_rules;
pub mod v05_rules;

use scope_core::RULES_VERSION;

/// Returns the active rules catalog version string.
#[must_use]
pub const fn rules_version() -> &'static str {
    RULES_VERSION
}

/// Parses a Rust source string into a `syn::File` AST using `syn`'s full syntax feature.
///
/// # Errors
///
/// Returns `syn::Error` if the source contains invalid Rust syntax.
pub fn parse_rust_source(source: &str) -> Result<syn::File, syn::Error> {
    syn::parse_file(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_version_matches_core() {
        assert_eq!(rules_version(), scope_core::RULES_VERSION);
    }

    #[test]
    fn parses_basic_soroban_contract_item() {
        let src = r"
            #[contractimpl]
            impl Vault {
                pub fn withdraw(env: Env, to: Address) {
                    to.require_auth();
                }
            }
        ";
        assert!(parse_rust_source(src).is_ok());
    }

    #[test]
    fn rejects_invalid_rust_syntax() {
        assert!(parse_rust_source("fn broken( {").is_err());
    }
}
