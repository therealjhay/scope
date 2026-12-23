//! Soroban ecosystem detection from Cargo manifests and lockfiles (P2-01).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use scope_core::check::FileEntry;
use scope_core::model::EcosystemInfo;

use crate::manifest::{depends_on_soroban_sdk, is_cargo_toml, parent_dir};

/// Inspects ingested `Cargo.toml` and `Cargo.lock` files to detect Soroban contract crates
/// and their `soroban-sdk` versions without executing `cargo`.
#[must_use]
pub fn detect_ecosystem(files: &[FileEntry]) -> EcosystemInfo {
    let mut versions: BTreeSet<String> = BTreeSet::new();
    let mut contract_crates: BTreeSet<String> = BTreeSet::new();

    for file in files {
        if is_cargo_toml(file) {
            if let Ok(parsed) = toml::from_str::<toml::Value>(&file.content) {
                extract_manifest_versions(&parsed, &mut versions);
                if depends_on_soroban_sdk(&parsed) && parsed.get("package").is_some() {
                    let dir = parent_dir(&file.rel_path);
                    let crate_label = if dir.is_empty() { "." } else { dir };
                    contract_crates.insert(crate_label.to_owned());
                }
            }
        } else if is_cargo_lock(file)
            && let Ok(parsed) = toml::from_str::<toml::Value>(&file.content)
        {
            extract_lockfile_versions(&parsed, &mut versions);
        }
    }

    let detected = !contract_crates.is_empty();
    EcosystemInfo {
        detected,
        soroban_sdk_versions: versions.into_iter().collect(),
        contract_crates: contract_crates.into_iter().collect(),
    }
}

fn is_cargo_lock(file: &FileEntry) -> bool {
    file.rel_path == "Cargo.lock" || file.rel_path.ends_with("/Cargo.lock")
}

fn extract_manifest_versions(parsed: &toml::Value, versions: &mut BTreeSet<String>) {
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(dep) = parsed.get(section).and_then(|t| t.get("soroban-sdk")) {
            record_dep_version(dep, versions);
        }
    }
    if let Some(dep) = parsed
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|t| t.get("soroban-sdk"))
    {
        record_dep_version(dep, versions);
    }
}

fn record_dep_version(dep: &toml::Value, versions: &mut BTreeSet<String>) {
    if let Some(v) = dep.as_str() {
        versions.insert(v.to_owned());
    } else if let Some(v) = dep.get("version").and_then(toml::Value::as_str) {
        versions.insert(v.to_owned());
    }
}

fn extract_lockfile_versions(parsed: &toml::Value, versions: &mut BTreeSet<String>) {
    let Some(pkgs) = parsed.get("package").and_then(toml::Value::as_array) else {
        return;
    };
    for pkg in pkgs {
        if pkg.get("name").and_then(toml::Value::as_str) == Some("soroban-sdk")
            && let Some(ver) = pkg.get("version").and_then(toml::Value::as_str)
        {
            versions.insert(ver.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(id: usize, rel_path: &str, content: &str) -> FileEntry {
        FileEntry {
            id,
            rel_path: rel_path.to_owned(),
            class: "toml".to_owned(),
            is_source_or_config: true,
            size_bytes: content.len() as u64,
            sha256: "0".repeat(64),
            content: content.to_owned(),
        }
    }

    #[test]
    fn detects_soroban_crates_and_sdk_versions_from_manifest_and_lock() {
        let files = vec![
            file(
                0,
                "contracts/vault/Cargo.toml",
                "[package]\nname = \"vault\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n",
            ),
            file(
                1,
                "Cargo.lock",
                "[[package]]\nname = \"soroban-sdk\"\nversion = \"30.0.1\"\n",
            ),
        ];
        let eco = detect_ecosystem(&files);
        assert!(eco.detected);
        assert_eq!(eco.contract_crates, vec!["contracts/vault"]);
        assert_eq!(eco.soroban_sdk_versions, vec!["30.0.0", "30.0.1"]);
    }

    #[test]
    fn non_soroban_project_reports_detected_false() {
        let files = vec![file(
            0,
            "Cargo.toml",
            "[package]\nname = \"cli\"\n[dependencies]\nserde = \"1\"\n",
        )];
        let eco = detect_ecosystem(&files);
        assert!(!eco.detected);
        assert_eq!(eco.contract_crates.len(), 0);
        assert_eq!(eco.soroban_sdk_versions.len(), 0);
    }
}
