//! Command-line entry point for SCOPE (Stellar Contract and Operations Protection Engine).

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use scope_core::{RULES_VERSION, SCHEMA_VERSION, SCOPE_VERSION};

fn format_version() -> String {
    format!("scope {SCOPE_VERSION} (rules {RULES_VERSION}, schema {SCHEMA_VERSION})")
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if matches!(
        args.get(1).map(String::as_str),
        Some("version" | "--version" | "-V")
    ) {
        println!("{}", format_version());
        return ExitCode::SUCCESS;
    }

    println!("{}", format_version());
    println!("Phase 0 workspace scaffold. CLI commands are scheduled for Phase 1 (P1-08).");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_contains_versions() {
        let line = format_version();
        assert!(line.contains(SCOPE_VERSION));
        assert!(line.contains(RULES_VERSION));
        assert!(line.contains(SCHEMA_VERSION));
    }
}
