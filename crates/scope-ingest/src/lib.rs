//! Safe directory and archive ingestion, resource limits, and file classification for SCOPE.

#![forbid(unsafe_code)]

pub mod archive;
pub mod classify;
pub mod dir;

use std::path::Path;

use scope_core::model::{ExcludedDirEntry, InputKind};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use archive::ingest_zip;
pub use classify::{FileClass, classify_file};
pub use dir::{build_skipped_entries, ingest_directory};

/// Dispatches ingestion for either a directory or a `.zip` archive.
///
/// # Errors
///
/// Returns [`IngestError`] if the target cannot be accessed or is a hostile archive.
pub fn ingest_path(path: &Path, options: &IngestOptions) -> Result<Inventory, IngestError> {
    let meta = std::fs::symlink_metadata(path).map_err(|source| IngestError::Io {
        path: scope_core::sanitize::sanitize_path(&path.display().to_string()),
        source,
    })?;
    if meta.is_dir() {
        ingest_directory(path, options)
    } else if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        ingest_zip(path, options)
    } else {
        Err(IngestError::NotADirectory(
            scope_core::sanitize::sanitize_path(&path.display().to_string()),
        ))
    }
}

/// Default excluded directory names (PRD section 9.2).
pub const DEFAULT_EXCLUDED_DIRS: &[&str] = &[".git", "target", "node_modules"];

/// Stable file identifier within a single scan inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileId(pub usize);

/// Default ingestion safety limits (PRD section 9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestLimits {
    /// Maximum number of regular files inspected per scan.
    pub max_files: usize,
    /// Maximum individual file size in bytes (2 MiB).
    pub max_file_size: u64,
    /// Maximum total bytes read across a scan (256 MiB).
    pub max_total_bytes: u64,
    /// Maximum directory traversal depth.
    pub max_depth: usize,
    /// Maximum entries allowed in a ZIP archive.
    pub max_archive_entries: usize,
    /// Maximum total uncompressed bytes allowed in a ZIP archive (256 MiB).
    pub max_archive_uncompressed_bytes: u64,
    /// Maximum allowed uncompressed-to-compressed ratio per ZIP entry.
    pub max_archive_ratio: u64,
}

impl Default for IngestLimits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_file_size: 2 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 64,
            max_archive_entries: 20_000,
            max_archive_uncompressed_bytes: 256 * 1024 * 1024,
            max_archive_ratio: 100,
        }
    }
}

/// Options controlling ingestion behavior.
#[derive(Debug, Clone, Default)]
pub struct IngestOptions {
    /// Active safety limits.
    pub limits: IngestLimits,
    /// Additional user-configured exclusion patterns.
    pub exclude_globs: Vec<String>,
}

/// An inspected UTF-8 text/source/config file read once into memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedFile {
    /// Unique ID within this scan.
    pub id: FileId,
    /// Sanitized, `/`-normalized relative path.
    pub rel_path: String,
    /// Detected file class.
    pub class: FileClass,
    /// Exact byte length.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 of the file bytes.
    pub sha256: String,
    /// UTF-8 file contents.
    pub content: String,
}

/// A file encountered during ingestion that was not inspected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotInspectedFile {
    /// Sanitized relative path.
    pub path: String,
    /// Classified or inferred file class.
    pub class: FileClass,
    /// Human-readable reason it was not inspected.
    pub reason: String,
}

/// Complete deterministic inventory produced by ingestion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inventory {
    /// Input kind (`Dir` or `Zip`).
    pub kind: InputKind,
    /// Base name label (path privacy).
    pub label: String,
    /// SHA-256 over sorted `(rel_path, file_sha256)` pairs for inspected files.
    pub tree_hash: String,
    /// Inspected UTF-8 text/source/config files.
    pub files: Vec<IngestedFile>,
    /// Files skipped or not inspected, each with a reason.
    pub not_inspected: Vec<NotInspectedFile>,
    /// Excluded directories with their file counts.
    pub excluded_dirs: Vec<ExcludedDirEntry>,
    /// Total non-excluded entries seen (`files.len() + not_inspected.len()`).
    pub total_seen: usize,
    /// `true` if `max_files`, `max_total_bytes`, or `max_depth` was exceeded.
    pub limit_exceeded: bool,
}

/// Errors that prevent ingestion from starting or reject hostile archives.
#[derive(Debug, Error)]
pub enum IngestError {
    /// I/O failure accessing the scan target root.
    #[error("failed to read target '{path}': {source}")]
    Io {
        /// Sanitized path.
        path: String,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Target path is not a regular directory.
    #[error("target '{0}' is not a directory")]
    NotADirectory(String),
    /// Hostile or malformed archive rejected (PRD section 9.1 & 9.2).
    #[error("archive rejected: {0}")]
    HostileArchive(String),
}

/// Normalizes a relative path to use `/` separators across platforms.
#[must_use]
pub fn normalize_rel_path(path: &Path) -> String {
    let mut parts = Vec::new();
    for comp in path.components() {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    parts.join("/")
}

/// Computes deterministic `tree_hash` over sorted `(rel_path, sha256)` pairs (PRD 5.1).
#[must_use]
pub fn compute_tree_hash(files: &[IngestedFile]) -> String {
    let mut hasher = Sha256::new();
    for file in files {
        hasher.update(file.rel_path.as_bytes());
        hasher.update([0u8]);
        hasher.update(file.sha256.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Matches a normalized `/`-separated path against simple glob patterns (`*`, `?`, `**`).
#[must_use]
pub fn matches_exclude(rel_path: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| {
        let pat = pat.trim_matches('/');
        if pat.is_empty() {
            return false;
        }
        glob_match(pat, rel_path) || rel_path.split('/').any(|segment| glob_match(pat, segment))
    })
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let pat_chars: Vec<char> = pattern.chars().collect();
    let txt_chars: Vec<char> = text.chars().collect();
    let (mut pat_idx, mut txt_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut wildcard_txt: usize = 0;

    while txt_idx < txt_chars.len() {
        if pat_idx < pat_chars.len()
            && (pat_chars[pat_idx] == '?' || pat_chars[pat_idx] == txt_chars[txt_idx])
        {
            pat_idx += 1;
            txt_idx += 1;
        } else if pat_idx < pat_chars.len() && pat_chars[pat_idx] == '*' {
            wildcard_pat = Some(pat_idx);
            wildcard_txt = txt_idx;
            pat_idx += 1;
        } else if let Some(saved_pat) = wildcard_pat {
            pat_idx = saved_pat + 1;
            wildcard_txt += 1;
            txt_idx = wildcard_txt;
        } else {
            return false;
        }
    }

    while pat_idx < pat_chars.len() && pat_chars[pat_idx] == '*' {
        pat_idx += 1;
    }

    pat_idx == pat_chars.len()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn normalizes_nested_path_separators() {
        let joined = Path::new("contracts")
            .join("vault")
            .join("src")
            .join("lib.rs");
        assert_eq!(normalize_rel_path(&joined), "contracts/vault/src/lib.rs");
    }

    #[test]
    fn default_limits_match_prd() {
        let limits = IngestLimits::default();
        assert_eq!(limits.max_files, 20_000);
        assert_eq!(limits.max_file_size, 2 * 1024 * 1024);
        assert_eq!(limits.max_total_bytes, 256 * 1024 * 1024);
        assert_eq!(limits.max_depth, 64);
        assert_eq!(limits.max_archive_entries, 20_000);
        assert_eq!(limits.max_archive_uncompressed_bytes, 256 * 1024 * 1024);
        assert_eq!(limits.max_archive_ratio, 100);
    }

    #[test]
    fn ingests_directory_classifies_and_excludes_defaults() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };
        let root = tmp.path();

        assert!(fs::create_dir_all(root.join("src")).is_ok());
        assert!(fs::create_dir_all(root.join(".git")).is_ok());
        assert!(fs::create_dir_all(root.join("target")).is_ok());
        assert!(fs::write(root.join("src/lib.rs"), "pub fn ok() {}").is_ok());
        assert!(fs::write(root.join("bin.dat"), [0u8, 1, 2, 0xFF]).is_ok());
        assert!(fs::write(root.join(".git/HEAD"), "ref: refs/heads/main").is_ok());
        assert!(fs::write(root.join("target/out.o"), "ignored").is_ok());

        let inv = ingest_directory(root, &IngestOptions::default());
        assert!(inv.is_ok());
        let Ok(inv) = inv else { return };

        assert!(!inv.limit_exceeded);
        assert_eq!(inv.files.len(), 1);
        assert_eq!(inv.files[0].rel_path, "src/lib.rs");
        assert_eq!(inv.files[0].class, FileClass::Rust);
        assert_eq!(inv.not_inspected.len(), 1);
        assert_eq!(inv.not_inspected[0].path, "bin.dat");
        assert_eq!(inv.not_inspected[0].reason, "binary file");
        assert_eq!(inv.excluded_dirs.len(), 2);
        assert_eq!(inv.tree_hash.len(), 64);
    }

    #[test]
    fn enforces_max_file_size_max_files_max_total_bytes_and_depth() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };
        let root = tmp.path();

        assert!(fs::write(root.join("0_big.rs"), "x".repeat(500)).is_ok());
        assert!(fs::write(root.join("a.rs"), "fn a() {}").is_ok());
        assert!(fs::write(root.join("b.rs"), "fn b() {}").is_ok());
        assert!(fs::create_dir_all(root.join("d1/d2/d3")).is_ok());
        assert!(fs::write(root.join("d1/d2/d3/deep.rs"), "fn d() {}").is_ok());

        let opts = IngestOptions {
            limits: IngestLimits {
                max_files: 1,
                max_file_size: 100,
                max_total_bytes: 200,
                max_depth: 2,
                ..IngestLimits::default()
            },
            exclude_globs: vec![],
        };

        let inv = ingest_directory(root, &opts);
        assert!(inv.is_ok());
        let Ok(inv) = inv else { return };

        assert!(inv.limit_exceeded);
        assert_eq!(inv.files.len(), 1);
        assert!(
            inv.not_inspected
                .iter()
                .any(|f| f.path == "0_big.rs" && f.reason == "exceeded max file size")
        );
        assert!(
            inv.not_inspected
                .iter()
                .any(|f| f.reason == "exceeded max files limit")
        );
        assert!(
            inv.not_inspected
                .iter()
                .any(|f| f.reason == "exceeded max directory depth")
        );
    }

    #[cfg(unix)]
    #[test]
    fn does_not_follow_symlinks_or_crash_on_symlink_loop() {
        use std::os::unix::fs::symlink;

        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };
        let root = tmp.path();

        assert!(fs::write(root.join("lib.rs"), "pub fn x() {}").is_ok());
        assert!(symlink(root, root.join("loop_link")).is_ok());

        let inv = ingest_directory(root, &IngestOptions::default());
        assert!(inv.is_ok());
        let Ok(inv) = inv else { return };

        assert_eq!(inv.files.len(), 1);
        assert!(
            inv.not_inspected
                .iter()
                .any(|f| f.path == "loop_link" && f.reason == "symlink")
        );
    }

    #[cfg(unix)]
    #[test]
    fn records_unreadable_file_in_not_inspected() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };
        let root = tmp.path();

        let secret = root.join("unreadable.rs");
        assert!(fs::write(&secret, "fn hidden() {}").is_ok());
        assert!(fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).is_ok());

        let inv = ingest_directory(root, &IngestOptions::default());
        // Restore permissions so tempdir cleanup succeeds cleanly.
        let _ = fs::set_permissions(&secret, fs::Permissions::from_mode(0o600));

        assert!(inv.is_ok());
        let Ok(inv) = inv else { return };
        assert!(
            inv.not_inspected
                .iter()
                .any(|f| f.path == "unreadable.rs" && f.reason == "unreadable file")
        );
    }
}
