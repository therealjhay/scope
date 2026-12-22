//! Coverage ledger builder (PRD section 5.2).
//!
//! Computes exact per-check status, per-file-class counts, skipped file reasons (capped at
//! 1,000 entries with overflow count), excluded directory counts, and source/config coverage %.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use crate::check::{CheckExecution, FileEntry};
use crate::model::{
    CheckLedgerEntry, CheckStatus, CoverageLedger, ExcludedDirEntry, FileClassSummary,
    SkippedFileEntry,
};

/// Maximum number of individual skipped file entries stored in a report (PRD section 5.2).
pub const MAX_SKIPPED_FILE_ENTRIES: usize = 1_000;

/// Metadata for a file that was encountered during ingestion but not inspected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedInput {
    /// Sanitized relative path.
    pub path: String,
    /// File class name (e.g., `"rust"`, `"binary"`, `"archive"`).
    pub class: String,
    /// Whether this class counts toward `coverage_pct`.
    pub is_source_or_config: bool,
    /// Human-readable reason the file was not inspected.
    pub reason: String,
}

/// Inputs required to construct a deterministic [`CoverageLedger`].
#[derive(Debug, Clone)]
pub struct LedgerInput<'a> {
    /// Regular UTF-8 files ingested into the scan context.
    pub ingested_files: &'a [FileEntry],
    /// Files skipped during ingestion (oversized, binary, symlink, unreadable, etc.).
    pub skipped_inputs: &'a [SkippedInput],
    /// Excluded directories and their file counts.
    pub excluded_dirs: &'a [ExcludedDirEntry],
    /// Check executions produced by [`crate::check::CheckRunner`].
    pub executions: &'a [CheckExecution],
    /// Set of check IDs required by the active policy.
    pub required_checks: &'a BTreeSet<String>,
}

/// Builds a deterministic [`CoverageLedger`] from ingestion and check execution data.
#[must_use]
pub fn build_ledger(input: &LedgerInput<'_>) -> CoverageLedger {
    // Track which ingested FileIds were examined by at least one completed check.
    let mut examined_ids: BTreeSet<usize> = BTreeSet::new();
    for exec in input.executions {
        if exec.status == CheckStatus::Completed {
            for &fid in &exec.files_examined {
                examined_ids.insert(fid);
            }
        }
    }

    let checks: Vec<CheckLedgerEntry> = input
        .executions
        .iter()
        .map(|exec| CheckLedgerEntry {
            id: exec.id.clone(),
            name: exec.name.clone(),
            method: exec.method,
            required: input.required_checks.contains(&exec.id),
            status: exec.status,
            reason: exec.reason.clone(),
            files_examined: exec.files_examined.len(),
            findings_count: exec.findings_count,
            duration_ms: exec.duration_ms,
        })
        .collect();

    let mut class_totals: BTreeMap<String, (usize, usize, BTreeSet<String>)> = BTreeMap::new();
    let mut source_inspected: usize = 0;
    let mut source_not_inspected: usize = 0;
    let mut all_skipped: Vec<SkippedFileEntry> = Vec::new();

    for file in input.ingested_files {
        let was_inspected = examined_ids.contains(&file.id);
        let entry = class_totals
            .entry(file.class.clone())
            .or_insert_with(|| (0, 0, BTreeSet::new()));
        entry.0 += 1;

        if was_inspected {
            entry.1 += 1;
            if file.is_source_or_config {
                source_inspected += 1;
            }
        } else {
            entry
                .2
                .insert("no completed check examined file".to_owned());
            if file.is_source_or_config {
                source_not_inspected += 1;
            }
            all_skipped.push(SkippedFileEntry {
                path: file.rel_path.clone(),
                reason: "no completed check examined file".to_owned(),
            });
        }
    }

    for skipped in input.skipped_inputs {
        let entry = class_totals
            .entry(skipped.class.clone())
            .or_insert_with(|| (0, 0, BTreeSet::new()));
        entry.0 += 1;
        entry.2.insert(skipped.reason.clone());

        if skipped.is_source_or_config {
            source_not_inspected += 1;
        }
        all_skipped.push(SkippedFileEntry {
            path: skipped.path.clone(),
            reason: skipped.reason.clone(),
        });
    }

    all_skipped.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));
    let skipped_files_overflow = all_skipped.len().saturating_sub(MAX_SKIPPED_FILE_ENTRIES);
    all_skipped.truncate(MAX_SKIPPED_FILE_ENTRIES);

    let by_class = build_class_summaries(class_totals);

    let denom = source_inspected + source_not_inspected;
    #[allow(clippy::cast_precision_loss)]
    let coverage_pct = if denom == 0 {
        100.0
    } else {
        ((source_inspected as f64 / denom as f64) * 1000.0).round() / 10.0
    };

    let total_seen = input.ingested_files.len() + input.skipped_inputs.len();

    CoverageLedger {
        checks,
        total_seen,
        inspected: source_inspected,
        not_inspected: source_not_inspected,
        by_class,
        excluded_dirs: input.excluded_dirs.to_vec(),
        skipped_files: all_skipped,
        skipped_files_overflow,
        coverage_pct,
    }
}

fn build_class_summaries(
    class_totals: BTreeMap<String, (usize, usize, BTreeSet<String>)>,
) -> Vec<FileClassSummary> {
    class_totals
        .into_iter()
        .map(|(class, (count, inspected, reasons))| {
            let reason_not_inspected = if inspected < count && !reasons.is_empty() {
                Some(reasons.into_iter().collect::<Vec<_>>().join("; "))
            } else {
                None
            };
            FileClassSummary {
                class,
                count,
                inspected,
                reason_not_inspected,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Method;

    fn file(id: usize, rel_path: &str, class: &str, is_src: bool) -> FileEntry {
        FileEntry {
            id,
            rel_path: rel_path.to_owned(),
            class: class.to_owned(),
            is_source_or_config: is_src,
            size_bytes: 10,
            sha256: "0".repeat(64),
            content: "fn x() {}".to_owned(),
        }
    }

    #[test]
    fn computes_coverage_pct_excluding_binaries_and_recording_reasons() {
        let files = vec![
            file(0, "src/lib.rs", "rust", true),
            file(1, "Cargo.toml", "toml", true),
            file(2, "src/unexamined.js", "javascript", true),
        ];
        let skipped = vec![
            SkippedInput {
                path: "big.rs".to_owned(),
                class: "rust".to_owned(),
                is_source_or_config: true,
                reason: "exceeded max file size".to_owned(),
            },
            SkippedInput {
                path: "logo.png".to_owned(),
                class: "binary".to_owned(),
                is_source_or_config: false,
                reason: "binary file".to_owned(),
            },
        ];
        let excluded = vec![ExcludedDirEntry {
            path: "target".to_owned(),
            file_count: 42,
        }];
        let executions = vec![CheckExecution {
            id: "SCP-SEC-001".to_owned(),
            name: "Secret seed".to_owned(),
            method: Method::Deterministic,
            status: CheckStatus::Completed,
            reason: None,
            files_examined: vec![0, 1],
            findings_count: 0,
            duration_ms: 0,
            needs_human: false,
        }];
        let required: BTreeSet<String> = ["SCP-SEC-001".to_owned()].into_iter().collect();

        let ledger = build_ledger(&LedgerInput {
            ingested_files: &files,
            skipped_inputs: &skipped,
            excluded_dirs: &excluded,
            executions: &executions,
            required_checks: &required,
        });

        // 4 source/config files (lib.rs, Cargo.toml, unexamined.js, big.rs): 2 inspected -> 50.0%
        // logo.png is binary and excluded from coverage_pct denominator.
        assert_eq!(ledger.total_seen, 5);
        assert_eq!(ledger.inspected, 2);
        assert_eq!(ledger.not_inspected, 2);
        assert!((ledger.coverage_pct - 50.0).abs() < f64::EPSILON);
        assert_eq!(ledger.excluded_dirs.len(), 1);
        assert_eq!(ledger.skipped_files.len(), 3);
        assert_eq!(ledger.skipped_files_overflow, 0);
        assert!(ledger.checks[0].required);
    }

    #[test]
    fn caps_skipped_files_at_1000_with_overflow_count() {
        let skipped: Vec<SkippedInput> = (0..1_050)
            .map(|i| SkippedInput {
                path: format!("f{i:04}.bin"),
                class: "binary".to_owned(),
                is_source_or_config: false,
                reason: "binary file".to_owned(),
            })
            .collect();

        let ledger = build_ledger(&LedgerInput {
            ingested_files: &[],
            skipped_inputs: &skipped,
            excluded_dirs: &[],
            executions: &[],
            required_checks: &BTreeSet::new(),
        });

        assert_eq!(ledger.skipped_files.len(), MAX_SKIPPED_FILE_ENTRIES);
        assert_eq!(ledger.skipped_files_overflow, 50);
    }
}
