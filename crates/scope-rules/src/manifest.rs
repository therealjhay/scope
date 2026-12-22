//! Shared Cargo manifest helpers for Soroban workspace and crate discovery.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use scope_core::check::{FileEntry, ScanContext};

/// Returns `true` if `file` is a `Cargo.toml` manifest.
#[must_use]
pub fn is_cargo_toml(file: &FileEntry) -> bool {
    file.rel_path == "Cargo.toml" || file.rel_path.ends_with("/Cargo.toml")
}

/// Returns the parent directory prefix of a `/`-normalized relative path (empty for root).
#[must_use]
pub fn parent_dir(rel_path: &str) -> &str {
    match rel_path.rfind('/') {
        Some(idx) => &rel_path[..idx],
        None => "",
    }
}

/// Joins a directory prefix (possibly empty) and a filename with `/`.
#[must_use]
pub fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

/// Returns `true` if a parsed `Cargo.toml` declares a `soroban-sdk` dependency.
#[must_use]
pub fn depends_on_soroban_sdk(value: &toml::Value) -> bool {
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if value
            .get(section)
            .and_then(toml::Value::as_table)
            .is_some_and(|t| t.contains_key("soroban-sdk"))
        {
            return true;
        }
    }
    value
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(toml::Value::as_table)
        .is_some_and(|t| t.contains_key("soroban-sdk"))
}

/// Discovers the unique workspace root `Cargo.toml` file entries for all Soroban contract crates
/// in `ctx`. For each crate depending on `soroban-sdk`, walks ancestors within the scan root
/// to find the nearest `Cargo.toml` containing a `[workspace]` table; otherwise uses the crate's
/// own `Cargo.toml`.
#[must_use]
pub fn soroban_workspace_roots(ctx: &ScanContext) -> Vec<&FileEntry> {
    let mut manifests_by_dir: Vec<(&str, &FileEntry, toml::Value)> = Vec::new();

    for file in &ctx.files {
        if !is_cargo_toml(file) {
            continue;
        }
        if let Ok(parsed) = toml::from_str::<toml::Value>(&file.content) {
            manifests_by_dir.push((parent_dir(&file.rel_path), file, parsed));
        }
    }

    let mut root_dirs: BTreeSet<&str> = BTreeSet::new();

    for &(crate_dir, _, ref parsed) in &manifests_by_dir {
        if !depends_on_soroban_sdk(parsed) {
            continue;
        }

        // Walk up ancestor directories to locate nearest [workspace] manifest.
        let mut chosen_dir = crate_dir;
        let mut cursor = crate_dir;
        loop {
            if let Some(&(dir, _, ref candidate)) =
                manifests_by_dir.iter().find(|(d, _, _)| *d == cursor)
                && candidate.get("workspace").is_some()
            {
                chosen_dir = dir;
                break;
            }
            if cursor.is_empty() {
                break;
            }
            cursor = parent_dir(cursor);
        }
        root_dirs.insert(chosen_dir);
    }

    let mut roots: Vec<&FileEntry> = manifests_by_dir
        .into_iter()
        .filter(|(dir, _, _)| root_dirs.contains(dir))
        .map(|(_, entry, _)| entry)
        .collect();
    roots.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    roots
}
