//! Safe local directory traversal, limit enforcement, and inventory building (PRD 9.1 & 9.2).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::Path;

use scope_core::model::{ExcludedDirEntry, InputKind, SkippedFileEntry};
use scope_core::sanitize::sanitize_path;
use sha2::{Digest, Sha256};
use walkdir::{DirEntry, WalkDir};

use crate::classify::{FileClass, classify_file};
use crate::{
    DEFAULT_EXCLUDED_DIRS, FileId, IngestError, IngestOptions, IngestedFile, Inventory,
    NotInspectedFile, compute_tree_hash, matches_exclude, normalize_rel_path,
};

pub(crate) struct WalkState {
    pub(crate) excluded_counts: BTreeMap<String, usize>,
    pub(crate) files: Vec<IngestedFile>,
    pub(crate) not_inspected: Vec<NotInspectedFile>,
    pub(crate) total_bytes_read: u64,
    pub(crate) limit_exceeded: bool,
}

impl WalkState {
    pub(crate) fn new() -> Self {
        Self {
            excluded_counts: BTreeMap::new(),
            files: Vec::new(),
            not_inspected: Vec::new(),
            total_bytes_read: 0,
            limit_exceeded: false,
        }
    }

    pub(crate) fn record_skip(&mut self, path: String, class: FileClass, reason: &str) {
        self.not_inspected.push(NotInspectedFile {
            path,
            class,
            reason: reason.to_owned(),
        });
    }
}

/// Ingests a local directory safely without following symlinks or executing any code.
///
/// # Errors
///
/// Returns [`IngestError`] if `root` does not exist or is not a directory.
pub fn ingest_directory(root: &Path, options: &IngestOptions) -> Result<Inventory, IngestError> {
    let meta = fs::symlink_metadata(root).map_err(|source| IngestError::Io {
        path: sanitize_path(&root.display().to_string()),
        source,
    })?;

    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(IngestError::NotADirectory(sanitize_path(
            &root.display().to_string(),
        )));
    }

    let label = root
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| ".".to_owned(), sanitize_path);

    let mut state = WalkState::new();
    let mut walker = WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter();

    while let Some(entry_res) = walker.next() {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                let rel = err.path().map_or_else(
                    || "<unknown>".to_owned(),
                    |p| normalize_rel_path(p.strip_prefix(root).unwrap_or(p)),
                );
                state.record_skip(sanitize_path(&rel), FileClass::Unknown, "unreadable entry");
                continue;
            }
        };

        if entry.depth() == 0 {
            continue;
        }

        let rel_path = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path());
        let rel_str = normalize_rel_path(rel_path);
        let safe_rel = sanitize_path(&rel_str);
        let file_type = entry.file_type();

        if entry.depth() > options.limits.max_depth {
            state.limit_exceeded = true;
            if file_type.is_dir() {
                walker.skip_current_dir();
            }
            state.record_skip(safe_rel, FileClass::Unknown, "exceeded max directory depth");
            continue;
        }

        if file_type.is_dir() {
            let dir_name = entry.file_name().to_str().unwrap_or_default();
            if DEFAULT_EXCLUDED_DIRS.contains(&dir_name)
                || matches_exclude(&rel_str, &options.exclude_globs)
            {
                let count = count_files_in_dir(entry.path());
                state.excluded_counts.insert(safe_rel, count);
                walker.skip_current_dir();
            }
            continue;
        }

        if file_type.is_symlink() {
            state.record_skip(safe_rel, FileClass::Unknown, "symlink");
            continue;
        }

        if !file_type.is_file() {
            state.record_skip(safe_rel, FileClass::Unknown, "special file");
            continue;
        }

        if matches_exclude(&rel_str, &options.exclude_globs) {
            state.record_skip(safe_rel, FileClass::Unknown, "excluded by pattern");
            continue;
        }

        ingest_regular_file(&entry, rel_path, safe_rel, options, &mut state);
    }

    Ok(finalize_inventory(InputKind::Dir, label, state))
}

fn ingest_regular_file(
    entry: &DirEntry,
    rel_path: &Path,
    safe_rel: String,
    options: &IngestOptions,
    state: &mut WalkState,
) {
    if state.files.len() >= options.limits.max_files {
        state.limit_exceeded = true;
        state.record_skip(safe_rel, FileClass::Unknown, "exceeded max files limit");
        return;
    }

    let Ok(file_meta) = entry.metadata() else {
        state.record_skip(safe_rel, FileClass::Unknown, "unreadable file");
        return;
    };

    let size_bytes = file_meta.len();
    if size_bytes > options.limits.max_file_size {
        state.record_skip(
            safe_rel,
            classify_file(rel_path, b""),
            "exceeded max file size",
        );
        return;
    }

    if state.total_bytes_read.saturating_add(size_bytes) > options.limits.max_total_bytes {
        state.limit_exceeded = true;
        state.record_skip(
            safe_rel,
            classify_file(rel_path, b""),
            "exceeded max total bytes limit",
        );
        return;
    }

    let Some(bytes) = read_bounded(entry.path(), options.limits.max_file_size) else {
        state.record_skip(safe_rel, classify_file(rel_path, b""), "unreadable file");
        return;
    };

    if (bytes.len() as u64) > options.limits.max_file_size {
        state.record_skip(
            safe_rel,
            classify_file(rel_path, b""),
            "exceeded max file size",
        );
        return;
    }

    state.total_bytes_read = state.total_bytes_read.saturating_add(bytes.len() as u64);
    classify_and_store_bytes(rel_path, safe_rel, bytes, state);
}

pub(crate) fn classify_and_store_bytes(
    rel_path: &Path,
    safe_rel: String,
    bytes: Vec<u8>,
    state: &mut WalkState,
) {
    let class = classify_file(rel_path, &bytes);
    match class {
        FileClass::Archive => {
            state.record_skip(safe_rel, class, "nested archive not expanded");
        }
        FileClass::Binary => {
            state.record_skip(safe_rel, class, "binary file");
        }
        _ => {
            let Ok(content) = String::from_utf8(bytes) else {
                state.record_skip(safe_rel, FileClass::Binary, "binary file");
                return;
            };
            let sha256 = sha256_hex(content.as_bytes());
            let id = FileId(state.files.len());
            state.files.push(IngestedFile {
                id,
                rel_path: safe_rel,
                class,
                size_bytes: content.len() as u64,
                sha256,
                content,
            });
        }
    }
}

pub(crate) fn finalize_inventory(
    kind: InputKind,
    label: String,
    mut state: WalkState,
) -> Inventory {
    state.files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    for (idx, file) in state.files.iter_mut().enumerate() {
        file.id = FileId(idx);
    }
    state
        .not_inspected
        .sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));

    let excluded_dirs: Vec<ExcludedDirEntry> = state
        .excluded_counts
        .into_iter()
        .map(|(path, file_count)| ExcludedDirEntry { path, file_count })
        .collect();

    let tree_hash = compute_tree_hash(&state.files);
    let total_seen = state.files.len() + state.not_inspected.len();

    Inventory {
        kind,
        label,
        tree_hash,
        files: state.files,
        not_inspected: state.not_inspected,
        excluded_dirs,
        total_seen,
        limit_exceeded: state.limit_exceeded,
    }
}

fn read_bounded(path: &Path, max_file_size: u64) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    let cap = max_file_size.saturating_add(1);
    file.take(cap).read_to_end(&mut buf).ok()?;
    Some(buf)
}

fn count_files_in_dir(dir: &Path) -> usize {
    WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .count()
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Helper converting [`NotInspectedFile`] entries into capped [`SkippedFileEntry`] list + overflow.
#[must_use]
pub fn build_skipped_entries(
    not_inspected: &[NotInspectedFile],
    cap: usize,
) -> (Vec<SkippedFileEntry>, usize) {
    let entries = not_inspected
        .iter()
        .take(cap)
        .map(|item| SkippedFileEntry {
            path: item.path.clone(),
            reason: item.reason.clone(),
        })
        .collect();
    let overflow = not_inspected.len().saturating_sub(cap);
    (entries, overflow)
}
