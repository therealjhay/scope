//! Atomic report writing with cleanup on error/abort (PRD section 7.2 & P1-11).

#![forbid(unsafe_code)]

use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use uuid::Uuid;

/// Writes `content` to `target` atomically via a sibling temporary file in the same directory.
///
/// If writing or syncing fails, the temporary file is removed and `target` is never created
/// or partially overwritten.
///
/// # Errors
///
/// Returns an error if the parent directory cannot be written or rename fails.
pub fn write_atomic(target: &Path, content: &[u8]) -> Result<()> {
    write_atomic_with_hook(target, content, || Ok(()))
}

/// Internal testable atomic write accepting a failure-injection hook before rename.
pub(crate) fn write_atomic_with_hook<F>(
    target: &Path,
    content: &[u8],
    before_rename: F,
) -> Result<()>
where
    F: FnOnce() -> Result<()>,
{
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.scope-tmp-{}", Uuid::new_v4()));

    let write_res = (|| -> Result<()> {
        let mut file = File::create(&tmp_path)
            .with_context(|| format!("failed to create temporary file {}", tmp_path.display()))?;
        file.write_all(content)
            .with_context(|| format!("failed to write temporary file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync temporary file {}", tmp_path.display()))?;
        before_rename()?;
        fs::rename(&tmp_path, target).with_context(|| {
            format!(
                "failed to atomically rename {} to {}",
                tmp_path.display(),
                target.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

#[cfg(test)]
mod tests {
    use anyhow::bail;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn atomic_write_succeeds_and_leaves_no_temp_files() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };

        let out = tmp.path().join("report.json");
        assert!(write_atomic(&out, b"{\"ok\":true}").is_ok());
        assert_eq!(
            fs::read_to_string(&out).ok().as_deref(),
            Some("{\"ok\":true}")
        );

        let entries: Vec<_> = fs::read_dir(tmp.path())
            .map(|rd| rd.filter_map(Result::ok).collect())
            .unwrap_or_default();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn injected_abort_leaves_no_report_or_temp_file() {
        let tmp = tempdir().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else { return };

        let out = tmp.path().join("aborted.json");
        let res = write_atomic_with_hook(&out, b"partial", || bail!("simulated abort"));
        assert!(res.is_err());
        assert!(!out.exists());

        let entries: Vec<_> = fs::read_dir(tmp.path())
            .map(|rd| rd.filter_map(Result::ok).collect())
            .unwrap_or_default();
        assert_eq!(entries.len(), 0);
    }
}
