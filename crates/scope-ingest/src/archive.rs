//! Safe in-memory ZIP archive ingestion with zip-slip, symlink, and zip-bomb guards (PRD 9.1 & 9.2).

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read as _;
use std::path::{Component, Path};

use scope_core::model::InputKind;
use scope_core::sanitize::sanitize_path;
use zip::ZipArchive;

use crate::classify::{FileClass, classify_file};
use crate::dir::{WalkState, classify_and_store_bytes, finalize_inventory};
use crate::{DEFAULT_EXCLUDED_DIRS, IngestError, IngestOptions, Inventory, matches_exclude};

/// Ingests a `.zip` archive in memory without extracting untrusted files to disk.
///
/// Rejects hostile archives containing path traversal (`..`), absolute paths, drive prefixes,
/// symlink entries, entry counts over `max_archive_entries`, uncompressed totals over
/// `max_archive_uncompressed_bytes`, or per-entry compression ratios over `max_archive_ratio`.
///
/// # Errors
///
/// Returns [`IngestError::Io`] on open failure or [`IngestError::HostileArchive`] if the
/// archive is malformed or violates any safety guard.
pub fn ingest_zip(path: &Path, options: &IngestOptions) -> Result<Inventory, IngestError> {
    let file = File::open(path).map_err(|source| IngestError::Io {
        path: sanitize_path(&path.display().to_string()),
        source,
    })?;

    let mut archive = ZipArchive::new(file)
        .map_err(|err| IngestError::HostileArchive(format!("invalid zip archive: {err}")))?;

    let entry_count = archive.len();
    if entry_count > options.limits.max_archive_entries {
        return Err(IngestError::HostileArchive(format!(
            "entry count {entry_count} exceeds limit {}",
            options.limits.max_archive_entries
        )));
    }

    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| "archive.zip".to_owned(), sanitize_path);

    let mut state = WalkState::new();
    let mut total_uncompressed: u64 = 0;

    for idx in 0..entry_count {
        let mut entry = archive.by_index(idx).map_err(|err| {
            IngestError::HostileArchive(format!("failed to read entry {idx}: {err}"))
        })?;
        process_zip_entry(&mut entry, options, &mut total_uncompressed, &mut state)?;
    }

    Ok(finalize_inventory(InputKind::Zip, label, state))
}

fn process_zip_entry(
    entry: &mut zip::read::ZipFile<'_, File>,
    options: &IngestOptions,
    total_uncompressed: &mut u64,
    state: &mut WalkState,
) -> Result<(), IngestError> {
    let raw_name = entry
        .name()
        .map_err(|err| IngestError::HostileArchive(format!("invalid entry name: {err}")))?
        .into_owned();
    validate_archive_entry_path(&raw_name)?;

    if entry.is_symlink() || is_unix_symlink(entry.unix_mode()) {
        return Err(IngestError::HostileArchive(format!(
            "symlink entry rejected: '{}'",
            sanitize_path(&raw_name)
        )));
    }

    let normalized = normalize_zip_path(&raw_name);
    if normalized.is_empty() || entry.is_dir() {
        return Ok(());
    }

    let safe_rel = sanitize_path(&normalized);
    if normalized.split('/').count() > options.limits.max_depth {
        state.limit_exceeded = true;
        state.record_skip(safe_rel, FileClass::Unknown, "exceeded max directory depth");
        return Ok(());
    }

    if let Some(excluded_root) = first_excluded_dir_prefix(&normalized, &options.exclude_globs) {
        let safe_dir = sanitize_path(&excluded_root);
        *state.excluded_counts.entry(safe_dir).or_insert(0) += 1;
        return Ok(());
    }

    if matches_exclude(&normalized, &options.exclude_globs) {
        state.record_skip(safe_rel, FileClass::Unknown, "excluded by pattern");
        return Ok(());
    }

    let declared_size = entry.size();
    let compressed_size = entry.compressed_size();
    check_compression_ratio(
        declared_size,
        compressed_size,
        options.limits.max_archive_ratio,
        &safe_rel,
    )?;

    *total_uncompressed = total_uncompressed.saturating_add(declared_size);
    if *total_uncompressed > options.limits.max_archive_uncompressed_bytes {
        return Err(IngestError::HostileArchive(format!(
            "total uncompressed size exceeds limit {} bytes",
            options.limits.max_archive_uncompressed_bytes
        )));
    }

    decompress_and_store(
        entry,
        &normalized,
        safe_rel,
        declared_size,
        compressed_size,
        options,
        state,
    )
}

fn decompress_and_store(
    entry: &mut zip::read::ZipFile<'_, File>,
    normalized: &str,
    safe_rel: String,
    declared_size: u64,
    compressed_size: u64,
    options: &IngestOptions,
    state: &mut WalkState,
) -> Result<(), IngestError> {
    let rel_path = Path::new(normalized);
    if state.files.len() >= options.limits.max_files {
        state.limit_exceeded = true;
        state.record_skip(safe_rel, FileClass::Unknown, "exceeded max files limit");
        return Ok(());
    }

    if declared_size > options.limits.max_file_size {
        state.record_skip(
            safe_rel,
            classify_file(rel_path, b""),
            "exceeded max file size",
        );
        return Ok(());
    }

    if state.total_bytes_read.saturating_add(declared_size) > options.limits.max_total_bytes {
        state.limit_exceeded = true;
        state.record_skip(
            safe_rel,
            classify_file(rel_path, b""),
            "exceeded max total bytes limit",
        );
        return Ok(());
    }

    let read_cap = options.limits.max_file_size.saturating_add(1);
    let mut bytes = Vec::new();
    entry
        .by_ref()
        .take(read_cap)
        .read_to_end(&mut bytes)
        .map_err(|err| {
            IngestError::HostileArchive(format!("failed decompressing '{safe_rel}': {err}"))
        })?;

    let actual_size = bytes.len() as u64;
    check_compression_ratio(
        actual_size,
        compressed_size,
        options.limits.max_archive_ratio,
        &safe_rel,
    )?;

    if actual_size > options.limits.max_file_size {
        state.record_skip(
            safe_rel,
            classify_file(rel_path, b""),
            "exceeded max file size",
        );
        return Ok(());
    }

    state.total_bytes_read = state.total_bytes_read.saturating_add(actual_size);
    classify_and_store_bytes(rel_path, safe_rel, bytes, state);
    Ok(())
}

fn validate_archive_entry_path(raw: &str) -> Result<(), IngestError> {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(IngestError::HostileArchive(format!(
            "absolute path rejected: '{}'",
            sanitize_path(raw)
        )));
    }

    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(IngestError::HostileArchive(format!(
            "drive prefix rejected: '{}'",
            sanitize_path(raw)
        )));
    }

    let unified = raw.replace('\\', "/");
    for comp in Path::new(&unified).components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(IngestError::HostileArchive(format!(
                    "path traversal rejected: '{}'",
                    sanitize_path(raw)
                )));
            }
            Component::Normal(_) | Component::CurDir => {}
        }
    }

    Ok(())
}

fn normalize_zip_path(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    unified
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn first_excluded_dir_prefix(normalized: &str, exclude_globs: &[String]) -> Option<String> {
    let segments: Vec<&str> = normalized.split('/').collect();
    if segments.len() <= 1 {
        return None;
    }
    let mut prefix = String::new();
    for &seg in &segments[..segments.len() - 1] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if DEFAULT_EXCLUDED_DIRS.contains(&seg) || matches_exclude(&prefix, exclude_globs) {
            return Some(prefix);
        }
    }
    None
}

const fn is_unix_symlink(mode: Option<u32>) -> bool {
    match mode {
        Some(m) => (m & 0o170_000) == 0o120_000,
        None => false,
    }
}

fn check_compression_ratio(
    uncompressed: u64,
    compressed: u64,
    max_ratio: u64,
    safe_rel: &str,
) -> Result<(), IngestError> {
    if uncompressed == 0 {
        return Ok(());
    }
    if compressed == 0 || uncompressed > compressed.saturating_mul(max_ratio) {
        return Err(IngestError::HostileArchive(format!(
            "compression ratio for '{safe_rel}' exceeds {max_ratio}:1"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;

    use tempfile::tempdir;
    use zip::CompressionMethod;
    use zip::write::{SimpleFileOptions, ZipWriter};

    use super::*;
    use crate::{IngestLimits, ingest_directory};

    fn write_zip<F>(path: &Path, build: F)
    where
        F: FnOnce(&mut ZipWriter<File>),
    {
        let file = File::create(path);
        assert!(file.is_ok());
        if let Ok(file) = file {
            let mut writer = ZipWriter::new(file);
            build(&mut writer);
            assert!(writer.finish().is_ok());
        }
    }

    #[test]
    fn rejects_traversal_absolute_drive_and_symlink_entries() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };

        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);

        for (name, entry_name) in [
            ("traversal.zip", "../escape.rs"),
            ("absolute.zip", "/etc/passwd"),
            ("drive.zip", "C:/windows/evil.rs"),
        ] {
            let zp = tmp.path().join(name);
            write_zip(&zp, |w| {
                assert!(w.start_file(entry_name, opts).is_ok());
                assert!(w.write_all(b"evil").is_ok());
            });
            let res = ingest_zip(&zp, &IngestOptions::default());
            assert!(
                matches!(res, Err(IngestError::HostileArchive(_))),
                "expected HostileArchive for {name}"
            );
        }

        let sym_zip = tmp.path().join("symlink.zip");
        write_zip(&sym_zip, |w| {
            assert!(w.add_symlink("link.rs", "/etc/passwd", opts).is_ok());
        });
        assert!(matches!(
            ingest_zip(&sym_zip, &IngestOptions::default()),
            Err(IngestError::HostileArchive(_))
        ));
    }

    #[test]
    fn rejects_compression_bomb_and_excessive_entries() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };

        let bomb_zip = tmp.path().join("bomb.zip");
        write_zip(&bomb_zip, |w| {
            let deflate =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            assert!(w.start_file("bomb.txt", deflate).is_ok());
            let zeroes = vec![0u8; 200 * 1024];
            assert!(w.write_all(&zeroes).is_ok());
        });
        assert!(matches!(
            ingest_zip(&bomb_zip, &IngestOptions::default()),
            Err(IngestError::HostileArchive(_))
        ));

        let many_zip = tmp.path().join("many.zip");
        write_zip(&many_zip, |w| {
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for i in 0..5 {
                assert!(w.start_file(format!("f{i}.rs"), stored).is_ok());
                assert!(w.write_all(b"fn x() {}").is_ok());
            }
        });
        let tight = IngestOptions {
            limits: IngestLimits {
                max_archive_entries: 3,
                ..IngestLimits::default()
            },
            exclude_globs: vec![],
        };
        assert!(matches!(
            ingest_zip(&many_zip, &tight),
            Err(IngestError::HostileArchive(_))
        ));
    }

    #[test]
    fn nested_archive_is_not_expanded_and_dir_zip_match() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };

        let dir = tmp.path().join("proj");
        assert!(fs::create_dir_all(dir.join("src")).is_ok());
        assert!(fs::write(dir.join("src/lib.rs"), "pub fn ok() {}").is_ok());
        assert!(fs::write(dir.join("inner.zip"), b"PK\x03\x04dummy").is_ok());

        let zp = tmp.path().join("proj.zip");
        write_zip(&zp, |w| {
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            assert!(w.start_file("src/lib.rs", stored).is_ok());
            assert!(w.write_all(b"pub fn ok() {}").is_ok());
            assert!(w.start_file("inner.zip", stored).is_ok());
            assert!(w.write_all(b"PK\x03\x04dummy").is_ok());
        });

        let dir_inv = ingest_directory(&dir, &IngestOptions::default());
        let zip_inv = ingest_zip(&zp, &IngestOptions::default());
        assert!(dir_inv.is_ok());
        assert!(zip_inv.is_ok());

        if let (Ok(d), Ok(z)) = (dir_inv, zip_inv) {
            assert_eq!(d.tree_hash, z.tree_hash);
            assert_eq!(d.files, z.files);
            assert_eq!(d.not_inspected, z.not_inspected);
            assert!(
                z.not_inspected
                    .iter()
                    .any(|f| f.path == "inner.zip" && f.reason == "nested archive not expanded")
            );
        }
    }
}
