//! Corpus parse spike runner for VERIFY-1.
//!
//! Walks a directory of Rust files, parses each with `syn::parse_file` (full feature),
//! and prints deterministic pass/fail counts.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use scope_rules::parse_rust_source;

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && matches!(name, ".git" | "target")
            {
                continue;
            }
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let root = env::args()
        .nth(1)
        .unwrap_or_else(|| "fixtures/corpus/repos/soroban-examples".to_owned());
    let root_path = Path::new(&root);

    let mut files = Vec::new();
    if let Err(err) = collect_rs_files(root_path, &mut files) {
        eprintln!("error walking {}: {err}", root_path.display());
        return ExitCode::FAILURE;
    }

    let mut parsed = 0usize;
    let mut failed = 0usize;

    for file in &files {
        match fs::read_to_string(file) {
            Ok(src) => match parse_rust_source(&src) {
                Ok(_) => parsed += 1,
                Err(err) => {
                    failed += 1;
                    eprintln!("PARSE_FAIL {}: {err}", file.display());
                }
            },
            Err(err) => {
                failed += 1;
                eprintln!("READ_FAIL {}: {err}", file.display());
            }
        }
    }

    println!("total={} parsed={} failed={}", files.len(), parsed, failed);
    if failed > 0 {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
