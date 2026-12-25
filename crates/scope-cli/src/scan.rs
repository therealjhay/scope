//! End-to-end scan pipeline assembling ingestion, checks, coverage ledger, policy, and report.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use scope_adapters::osv::{OsvOptions, run_osv_adapter};
use scope_adapters::scout::{ScoutOptions, run_scout_adapter};
use scope_core::baseline::{BaselineFile, apply_baseline};
use scope_core::check::{CheckExecution, CheckRunner, FileEntry, ScanContext};
use scope_core::ledger::{LedgerInput, SkippedInput, build_ledger};
use scope_core::model::{CheckStatus, EnvironmentInfo, InputInfo, Method, ScanReport};
use scope_core::policy::{Policy, evaluate_verdict};
use scope_ingest::{IngestLimits, IngestOptions, ingest_path};
use scope_rules::ecosystem::detect_ecosystem;
use scope_rules::parse::RustParseCache;
use scope_rules::registry::all_checks;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

/// Runtime parameters for executing `scope scan`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct ScanParams {
    /// Active policy specification (`default`, `strict`, `ci`, or TOML path).
    pub policy_spec: String,
    /// Ingestion limits after merging config and CLI overrides.
    pub limits: IngestLimits,
    /// Combined exclude globs.
    pub exclude_globs: Vec<String>,
    /// Worker thread count.
    pub threads: usize,
    /// Omit evidence snippets from output findings.
    pub no_snippets: bool,
    /// Force `fail_on_review = true` (can only tighten, never relax).
    pub fail_on_review: bool,
    /// Deterministic mode (`SCOPE_DETERMINISTIC=1`).
    pub deterministic: bool,
    /// Recorded limit/policy overrides.
    pub overrides: Vec<String>,
    /// Optional path to `.scope-baseline.toml` suppression file.
    pub baseline_path: Option<std::path::PathBuf>,
    /// Opt-in flag to invoke the local `osv-scanner` binary.
    pub enable_osv: bool,
    /// Opt-in flag to invoke the local `cargo-scout-audit` binary (compiles target code).
    pub enable_scout: bool,
}

/// Outcome of a scan: the structured report plus effective `fail_on_review` flag.
#[derive(Debug)]
pub struct ScanOutcome {
    /// Complete Schema v1 scan report.
    pub report: ScanReport,
    /// Effective `fail_on_review` setting for exit code mapping.
    pub fail_on_review: bool,
}

/// Runs the full offline scan pipeline against a directory or `.zip` archive.
///
/// # Errors
///
/// Returns an error on invalid policy, unreadable target, or hostile archive rejection.
pub fn run_scan(target: &Path, params: &ScanParams) -> Result<ScanOutcome> {
    let wall_start = Instant::now();
    let started_at = timestamp_now(params.deterministic);
    let scan_id = make_scan_id(params.deterministic);
    let policy = Policy::load(&params.policy_spec)
        .with_context(|| format!("failed to load policy '{}'", params.policy_spec))?;
    let fail_on_review = policy.verdict.fail_on_review || params.fail_on_review;
    let ingest_opts = IngestOptions {
        limits: params.limits,
        exclude_globs: params.exclude_globs.clone(),
    };
    let inventory = ingest_path(target, &ingest_opts)?;

    let (file_entries, skipped_inputs) = convert_inventory(&inventory);
    let ecosystem = detect_ecosystem(&file_entries);
    let parse_cache = RustParseCache::build(&file_entries);

    let ctx = Arc::new(
        ScanContext::new(file_entries, params.deterministic).with_shared_cache(parse_cache),
    );
    let checks = all_checks();
    let runner = CheckRunner {
        threads: params.threads,
        ..CheckRunner::default()
    };
    let mut runner_out = runner.run_all(&checks, &ctx);

    let ingest_exec = build_ingest_execution(inventory.limit_exceeded, ctx.files.len());
    let is_dir = inventory.kind == scope_core::model::InputKind::Dir;
    let osv_exec = run_optional_osv(target, is_dir, params, &mut runner_out.findings);
    let scout_exec = run_optional_scout(target, is_dir, params, &mut runner_out.findings);

    let mut all_executions = Vec::with_capacity(runner_out.executions.len() + 3);
    all_executions.push(ingest_exec);
    all_executions.extend(runner_out.executions);
    all_executions.push(osv_exec);
    all_executions.push(scout_exec);

    let needs_human: BTreeSet<String> = all_executions
        .iter()
        .filter(|e| e.needs_human)
        .map(|e| e.id.clone())
        .collect();

    let required_set = policy.required_set();
    let ledger = build_ledger(&LedgerInput {
        ingested_files: &ctx.files,
        skipped_inputs: &skipped_inputs,
        excluded_dirs: &inventory.excluded_dirs,
        executions: &all_executions,
        required_checks: &required_set,
    });

    if params.no_snippets {
        for finding in &mut runner_out.findings {
            finding.evidence = None;
        }
    }

    let baseline_res = apply_optional_baseline(
        runner_out.findings,
        params.baseline_path.as_deref(),
        params.deterministic,
    )?;
    let (active_findings, suppressed_findings) = baseline_res;

    let verdict = evaluate_verdict(&policy, &ledger, &active_findings, &needs_human);

    let completed_at = timestamp_now(params.deterministic);
    let duration_ms = elapsed_ms(wall_start, params.deterministic);

    let (schema_version, scope_version, rules_version) = ScanReport::default_versions();
    let report = ScanReport {
        schema_version,
        scope_version,
        rules_version,
        scan_id,
        started_at,
        completed_at,
        duration_ms,
        input: InputInfo {
            kind: inventory.kind,
            label: inventory.label,
            tree_hash: inventory.tree_hash,
        },
        policy: policy.info(),
        environment: EnvironmentInfo::current(),
        network_context: if params.enable_osv {
            "osv.dev (adapter.osv)".to_owned()
        } else {
            "none".to_owned()
        },
        ecosystem,
        ledger,
        findings: active_findings,
        suppressed: suppressed_findings,
        overrides: params.overrides.clone(),
        verdict,
        limitations: ScanReport::default_limitations(),
    };

    Ok(ScanOutcome {
        report,
        fail_on_review,
    })
}

fn run_optional_osv(
    target: &Path,
    is_dir: bool,
    params: &ScanParams,
    findings: &mut Vec<scope_core::model::Finding>,
) -> CheckExecution {
    let osv_out = run_osv_adapter(
        target,
        is_dir,
        &OsvOptions {
            enabled: params.enable_osv,
            deterministic: params.deterministic,
            ..OsvOptions::default()
        },
    );
    if !osv_out.findings.is_empty() {
        findings.extend(osv_out.findings);
        findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    }
    osv_out.execution
}

fn run_optional_scout(
    target: &Path,
    is_dir: bool,
    params: &ScanParams,
    findings: &mut Vec<scope_core::model::Finding>,
) -> CheckExecution {
    let scout_out = run_scout_adapter(
        target,
        is_dir,
        &ScoutOptions {
            enabled: params.enable_scout,
            deterministic: params.deterministic,
            ..ScoutOptions::default()
        },
    );
    if !scout_out.findings.is_empty() {
        findings.extend(scout_out.findings);
        findings.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    }
    scout_out.execution
}

fn apply_optional_baseline(
    findings: Vec<scope_core::model::Finding>,
    baseline_path: Option<&Path>,
    deterministic: bool,
) -> Result<(
    Vec<scope_core::model::Finding>,
    Vec<scope_core::model::Finding>,
)> {
    if let Some(bp) = baseline_path {
        let baseline = BaselineFile::load(bp)?;
        let today = today_iso(deterministic);
        let outcome = apply_baseline(findings, &baseline, &today);
        Ok((outcome.active, outcome.suppressed))
    } else {
        Ok((findings, Vec::new()))
    }
}

fn convert_inventory(inventory: &scope_ingest::Inventory) -> (Vec<FileEntry>, Vec<SkippedInput>) {
    let file_entries = inventory
        .files
        .iter()
        .map(|f| FileEntry {
            id: f.id.0,
            rel_path: f.rel_path.clone(),
            class: f.class.as_str().to_owned(),
            is_source_or_config: f.class.is_source_or_config(),
            size_bytes: f.size_bytes,
            sha256: f.sha256.clone(),
            content: f.content.clone(),
        })
        .collect();

    let skipped_inputs = inventory
        .not_inspected
        .iter()
        .map(|n| SkippedInput {
            path: n.path.clone(),
            class: n.class.as_str().to_owned(),
            is_source_or_config: n.class.is_source_or_config(),
            reason: n.reason.clone(),
        })
        .collect();

    (file_entries, skipped_inputs)
}

fn build_ingest_execution(limit_exceeded: bool, file_count: usize) -> CheckExecution {
    CheckExecution {
        id: "ingest.inventory".to_owned(),
        name: "Safe file and archive ingestion".to_owned(),
        method: Method::Deterministic,
        status: if limit_exceeded {
            CheckStatus::Failed
        } else {
            CheckStatus::Completed
        },
        reason: if limit_exceeded {
            Some("scan limit exceeded (max_files, max_total_bytes, or max_depth)".to_owned())
        } else {
            None
        },
        files_examined: (0..file_count).collect(),
        findings_count: 0,
        duration_ms: 0,
        needs_human: false,
    }
}

fn today_iso(deterministic: bool) -> String {
    if deterministic {
        return "2026-12-23".to_owned();
    }
    let dt = OffsetDateTime::now_utc();
    format!(
        "{:04}-{:02}-{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day()
    )
}

fn make_scan_id(deterministic: bool) -> String {
    if deterministic {
        "00000000-0000-0000-0000-000000000000".to_owned()
    } else {
        Uuid::new_v4().to_string()
    }
}

fn elapsed_ms(start: Instant, deterministic: bool) -> u64 {
    if deterministic {
        0
    } else {
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

fn timestamp_now(deterministic: bool) -> String {
    if deterministic {
        return "1970-01-01T00:00:00Z".to_owned();
    }
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}
