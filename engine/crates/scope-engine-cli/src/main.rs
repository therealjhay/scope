//! Entry point for the `scope-engine` Rust security engine binary.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use scope_engine_cli::{engine_info, format_version_line};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--version")
        || args.get(1).map(String::as_str) == Some("version")
    {
        println!("{}", format_version_line(&engine_info()));
        return ExitCode::SUCCESS;
    }

    println!("{}", format_version_line(&engine_info()));
    println!("IPC protocol dispatcher is scheduled for Milestone 3 (Commit 021).");
    ExitCode::SUCCESS
}
