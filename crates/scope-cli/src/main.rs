//! Command-line entry point for SCOPE (Stellar Contract and Operations Protection Engine).
//!
//! Uses `Cli::try_parse()` so all argument-parsing errors exit with code `1` rather than
//! `clap`'s default `2`, avoiding collision with verdict `BLOCKED` (PRD section 6.5).

#![forbid(unsafe_code)]

mod config;
mod onchain;
mod output;
mod render;
mod sarif;
mod scan;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use scope_adapters::osv::detect_osv_version;
use scope_adapters::scout::detect_scout_version;
use scope_core::check::CheckRunner;
use scope_core::model::ScanReport;
use scope_core::policy::{Policy, evaluate_verdict};
use scope_core::{RULES_VERSION, SCHEMA_VERSION, SCOPE_VERSION};
use scope_ingest::IngestLimits;
use scope_rules::explain::{find_explanation, format_explanation};
use scope_rules::registry::IMPLEMENTED_RULES;
use scope_xdr::{MAX_XDR_INPUT_BYTES, inspect_xdr_bytes, render_xdr_human};
use serde::Serialize;

use crate::config::{DEFAULT_SCOPE_TOML, ProjectConfig};
use crate::onchain::{
    AttestParams, VerifyOnchainParams, cmd_attest, cmd_verify_onchain, detect_stellar_version,
};
use crate::output::write_atomic;
use crate::render::{RenderOptions, format_verdict_line, render_human};
use crate::sarif::render_sarif;
use crate::scan::{ScanParams, run_scan};

#[derive(Debug, Parser)]
#[command(
    name = "scope",
    about = "SCOPE — Stellar Contract and Operations Protection Engine",
    long_about = "Local-first static security inspection for Stellar and Soroban projects.\nTrust nothing. Verify everything. Report what you did not check.",
    disable_version_flag = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Inspect a local directory or .zip archive without compiling or executing code.
    Scan(ScanArgs),
    /// Print SCOPE, rules, schema, and platform version metadata.
    Version {
        /// Output version metadata as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect local runtime environment, embedded policies, and default limits.
    Doctor,
    /// Create a commented scope.toml project configuration file.
    Init {
        /// Overwrite an existing scope.toml file.
        #[arg(long)]
        force: bool,
    },
    /// Inspect built-in security rules.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Re-evaluate a saved Schema v1 JSON report against a named or custom policy (no new checks run).
    Verify {
        /// Path to a saved SCOPE JSON report.
        report: PathBuf,
        /// Policy name (default, strict, ci) or TOML policy file path.
        #[arg(long, default_value = "default")]
        policy: String,
        /// Exit with code 4 on `REVIEW_REQUIRED`.
        #[arg(long)]
        fail_on_review: bool,
    },
    /// Decode and inspect a Stellar `TransactionEnvelope` XDR file or stdin (`-`) read-only.
    InspectXdr {
        /// Path to a base64 or raw XDR file, or `-` to read from stdin (max 1 MiB).
        input: String,
        /// Output format (human or json).
        #[arg(long, value_enum, default_value_t = RulesListFormat::Human)]
        format: RulesListFormat,
    },
    /// Submit a SCOPE report attestation to `scope-registry` via the local `stellar` CLI (opt-in network).
    Attest {
        /// Path to a saved SCOPE Schema v1 JSON report.
        report: PathBuf,
        /// 64-character hex SHA-256 Wasm hash of the attested contract.
        #[arg(long)]
        wasm_hash: String,
        /// Stellar network name configured in `stellar` CLI (e.g., testnet).
        #[arg(long, default_value = "testnet")]
        network: String,
        /// `stellar` CLI identity alias used to sign (raw secret keys are rejected).
        #[arg(long)]
        source: String,
        /// `scope-registry` contract ID (defaults to `SCOPE_REGISTRY_CONTRACT_ID` or deployments/testnet.json).
        #[arg(long)]
        contract_id: Option<String>,
        /// Optional output path for the report updated with `network_context` (defaults to updating `<REPORT>` in place).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Output format (human or json).
        #[arg(long, value_enum, default_value_t = RulesListFormat::Human)]
        format: RulesListFormat,
    },
    /// Verify a saved SCOPE report against `scope-registry` on-chain (read-only, no key required).
    VerifyOnchain {
        /// Path to a saved SCOPE Schema v1 JSON report.
        report: PathBuf,
        /// 64-character hex SHA-256 Wasm hash of the contract.
        #[arg(long)]
        wasm_hash: String,
        /// Attester Stellar public key (`G...`; defaults to `SCOPE_ATTESTER_PUBLIC_KEY` or deployments/demo-run.json).
        #[arg(long)]
        attester: Option<String>,
        /// Stellar network name configured in `stellar` CLI (e.g., testnet).
        #[arg(long, default_value = "testnet")]
        network: String,
        /// `scope-registry` contract ID (defaults to `SCOPE_REGISTRY_CONTRACT_ID` or deployments/testnet.json).
        #[arg(long)]
        contract_id: Option<String>,
        /// Output format (human or json).
        #[arg(long, value_enum, default_value_t = RulesListFormat::Human)]
        format: RulesListFormat,
    },
}

#[derive(Debug, Subcommand)]
enum RulesAction {
    /// List implemented rules with severity, method, phase, and status.
    List {
        /// Output format (human or json).
        #[arg(long, value_enum, default_value_t = RulesListFormat::Human)]
        format: RulesListFormat,
    },
    /// Show detailed rationale, detection scope, limits, example, and fix for a rule.
    Explain {
        /// Rule ID (e.g., SCP-AUTH-001).
        id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RulesListFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
struct ScanArgs {
    /// Directory or .zip file to inspect.
    path: PathBuf,
    /// Built-in policy name (default, strict, ci) or TOML policy file path.
    #[arg(long)]
    policy: Option<String>,
    /// Output format (human or json).
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
    /// Write report atomically to FILE (stdout receives only a one-line verdict summary).
    #[arg(long)]
    output: Option<PathBuf>,
    /// Write privacy-safe opt-in summary (version, verdict, coverage %, rule counts only) to FILE.
    #[arg(long)]
    summary_out: Option<PathBuf>,
    /// Omit evidence snippets from all output.
    #[arg(long)]
    no_snippets: bool,
    /// Include info-level findings in human output.
    #[arg(long)]
    include_info: bool,
    /// Exit with code 4 on `REVIEW_REQUIRED` (can only tighten policy, never relax).
    #[arg(long)]
    fail_on_review: bool,
    /// Additional glob pattern to exclude (repeatable).
    #[arg(long)]
    exclude: Vec<String>,
    /// Suppression baseline TOML file (defaults to `.scope-baseline.toml` in scan root if present).
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Worker thread count (default: min(cores, 8)).
    #[arg(long)]
    threads: Option<usize>,
    /// Print only the verdict summary line.
    #[arg(long, conflicts_with = "verbose")]
    quiet: bool,
    /// Print per-check timing details.
    #[arg(long, conflicts_with = "quiet")]
    verbose: bool,
    /// Color output mode (auto, always, never).
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
    /// Override maximum individual file size in bytes.
    #[arg(long)]
    max_file_size: Option<u64>,
    /// Override maximum files inspected per scan.
    #[arg(long)]
    max_files: Option<usize>,
    /// Override maximum total bytes read per scan.
    #[arg(long)]
    max_total_bytes: Option<u64>,
    /// Opt in to invoking local `osv-scanner` for dependency vulnerability lookup (uses network via osv.dev).
    #[arg(long)]
    enable_osv: bool,
    /// Opt in to invoking local `cargo-scout-audit` (WARNING: compiles target Rust crate and runs build scripts).
    #[arg(long)]
    enable_scout: bool,
}

#[derive(Debug, Serialize)]
struct VersionPayload<'a> {
    scope_version: &'a str,
    rules_version: &'a str,
    schema_version: &'a str,
    os: &'a str,
    arch: &'a str,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            // `--help` exits 0; every argument-parsing error maps to exit code 1 (not 2).
            let code = if err.use_stderr() {
                let _ = err.print();
                ExitCode::from(1)
            } else {
                let _ = err.print();
                ExitCode::SUCCESS
            };
            return code;
        }
    };

    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(1)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Command::Version { json } => {
            cmd_version(json)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Doctor => {
            cmd_doctor();
            Ok(ExitCode::SUCCESS)
        }
        Command::Init { force } => {
            cmd_init(force)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules {
            action: RulesAction::List { format },
        } => {
            cmd_rules_list(format)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Rules {
            action: RulesAction::Explain { id },
        } => {
            let Some(exp) = find_explanation(&id) else {
                bail!("unknown rule ID '{id}'; run `scope rules list` to see available rules");
            };
            print!("{}", format_explanation(exp));
            Ok(ExitCode::SUCCESS)
        }
        Command::Verify {
            report,
            policy,
            fail_on_review,
        } => cmd_verify(&report, &policy, fail_on_review),
        Command::InspectXdr { input, format } => {
            cmd_inspect_xdr(&input, format)?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Attest {
            report,
            wasm_hash,
            network,
            source,
            contract_id,
            output,
            format,
        } => cmd_attest(&AttestParams {
            report,
            wasm_hash,
            network,
            source,
            contract_id,
            output,
            format,
        }),
        Command::VerifyOnchain {
            report,
            wasm_hash,
            attester,
            network,
            contract_id,
            format,
        } => cmd_verify_onchain(&VerifyOnchainParams {
            report,
            wasm_hash,
            attester,
            network,
            contract_id,
            format,
        }),
        Command::Scan(args) => cmd_scan(args),
    }
}

fn cmd_version(json: bool) -> Result<()> {
    if json {
        let payload = VersionPayload {
            scope_version: SCOPE_VERSION,
            rules_version: RULES_VERSION,
            schema_version: SCHEMA_VERSION,
            os: env::consts::OS,
            arch: env::consts::ARCH,
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "scope {SCOPE_VERSION} (rules {RULES_VERSION}, schema {SCHEMA_VERSION}, {}/{})",
            env::consts::OS,
            env::consts::ARCH
        );
    }
    Ok(())
}

fn cmd_doctor() {
    let limits = IngestLimits::default();
    println!("SCOPE doctor");
    println!("  scope_version:    {SCOPE_VERSION}");
    println!("  rules_version:    {RULES_VERSION}");
    println!("  schema_version:   {SCHEMA_VERSION}");
    println!(
        "  platform:         {}/{}",
        env::consts::OS,
        env::consts::ARCH
    );
    println!("  embedded_policies: default, strict, ci");
    println!(
        "  network:          none for scan (opt-in only for --enable-osv, attest, verify-onchain)"
    );
    match detect_stellar_version() {
        Some(ver) => println!("  stellar_cli:      available ({ver})"),
        None => println!("  stellar_cli:      unavailable (stellar not found on PATH)"),
    }
    match detect_osv_version("osv-scanner") {
        Some(ver) => println!("  adapter.osv:      available (osv-scanner {ver})"),
        None => println!("  adapter.osv:      unavailable (osv-scanner not found on PATH)"),
    }
    match detect_scout_version("cargo-scout-audit") {
        Some(ver) => println!("  adapter.scout:    available ({ver})"),
        None => println!("  adapter.scout:    unavailable (cargo-scout-audit not found on PATH)"),
    }
    println!("  max_files:        {}", limits.max_files);
    println!("  max_file_size:    {} bytes", limits.max_file_size);
    println!("  max_total_bytes:  {} bytes", limits.max_total_bytes);
    println!("  max_depth:        {}", limits.max_depth);
}

fn cmd_init(force: bool) -> Result<()> {
    let target = Path::new("scope.toml");
    if target.exists() && !force {
        bail!("scope.toml already exists; pass --force to overwrite it");
    }
    write_atomic(target, DEFAULT_SCOPE_TOML.as_bytes())?;
    println!("{}", target.display());
    Ok(())
}

fn cmd_rules_list(format: RulesListFormat) -> Result<()> {
    match format {
        RulesListFormat::Json => {
            println!("{}", serde_json::to_string_pretty(IMPLEMENTED_RULES)?);
        }
        RulesListFormat::Human => {
            println!(
                "{:<16} {:<10} {:<14} {:<10} {:<13} TITLE",
                "ID", "SEVERITY", "METHOD", "PHASE", "STATUS"
            );
            for rule in IMPLEMENTED_RULES {
                println!(
                    "{:<16} {:<10?} {:<14?} {:<10} {:<13?} {}",
                    rule.id, rule.severity, rule.method, rule.phase, rule.status, rule.title
                );
            }
        }
    }
    Ok(())
}

fn cmd_inspect_xdr(input: &str, format: RulesListFormat) -> Result<()> {
    let limit = (MAX_XDR_INPUT_BYTES as u64).saturating_add(1);
    let mut raw = Vec::new();
    if input == "-" {
        io::stdin()
            .take(limit)
            .read_to_end(&mut raw)
            .context("failed to read XDR input from stdin")?;
    } else {
        let file =
            fs::File::open(input).with_context(|| format!("failed to open XDR input '{input}'"))?;
        file.take(limit)
            .read_to_end(&mut raw)
            .with_context(|| format!("failed to read XDR input '{input}'"))?;
    }

    let report = inspect_xdr_bytes(&raw)?;
    match format {
        RulesListFormat::Json => {
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        RulesListFormat::Human => {
            print!("{}", render_xdr_human(&report));
        }
    }
    Ok(())
}

fn cmd_verify(report_path: &Path, policy_spec: &str, fail_on_review: bool) -> Result<ExitCode> {
    let raw = fs::read_to_string(report_path)
        .with_context(|| format!("failed to read report '{}'", report_path.display()))?;

    let val: serde_json::Value = serde_json::from_str(&raw)
        .with_context(|| format!("invalid JSON in report '{}'", report_path.display()))?;
    let version = val
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("<missing>");
    if version != SCHEMA_VERSION {
        bail!("unsupported report schema_version '{version}' (supported: '{SCHEMA_VERSION}')");
    }

    let report: ScanReport = serde_json::from_value(val).with_context(|| {
        format!(
            "report '{}' does not match Schema v1",
            report_path.display()
        )
    })?;

    let policy = Policy::load(policy_spec)
        .with_context(|| format!("failed to load policy '{policy_spec}'"))?;
    let effective_fail_on_review = policy.verdict.fail_on_review || fail_on_review;
    let verdict = evaluate_verdict(
        &policy,
        &report.ledger,
        &report.findings,
        &std::collections::BTreeSet::new(),
    );

    println!("SCOPE verify (policy {}@{})", policy.id, policy.version);
    println!("Note: no new checks ran; verdict re-evaluated from saved report evidence.");
    if verdict.reasons.is_empty() {
        println!("VERDICT: {:?}", verdict.value);
    } else {
        println!(
            "VERDICT: {:?}   decided by: {}",
            verdict.value,
            verdict.reasons.join("; ")
        );
    }

    Ok(ExitCode::from(
        verdict.value.exit_code(effective_fail_on_review),
    ))
}

#[derive(Debug, Serialize)]
struct OptInSummary<'a> {
    scope_version: &'a str,
    verdict: scope_core::model::VerdictValue,
    coverage_pct: f64,
    finding_counts_by_rule: BTreeMap<&'a str, usize>,
}

fn cmd_scan(args: ScanArgs) -> Result<ExitCode> {
    let deterministic = env::var("SCOPE_DETERMINISTIC").is_ok_and(|v| v == "1");

    let project_cfg = if args.path.is_dir() {
        ProjectConfig::load_if_present(&args.path)?
    } else {
        None
    };

    let mut limits = IngestLimits::default();
    let mut overrides = Vec::new();
    let mut exclude_globs = Vec::new();
    let mut policy_spec = "default".to_owned();
    let mut include_info = args.include_info;
    let mut threads = CheckRunner::default().threads;

    if let Some(cfg) = project_cfg {
        cfg.apply_limits(&mut limits, &mut overrides);
        exclude_globs.extend(cfg.exclude);
        if let Some(p) = cfg.policy {
            policy_spec = p;
        }
        if let Some(info) = cfg.include_info {
            include_info = include_info || info;
        }
        if let Some(t) = cfg.threads {
            threads = t;
        }
    }

    if let Some(p) = args.policy {
        policy_spec = p;
    }
    if let Some(t) = args.threads {
        threads = t;
    }
    exclude_globs.extend(args.exclude);

    if let Some(v) = args.max_file_size {
        limits.max_file_size = v;
        overrides.push(format!("--max-file-size={v}"));
    }
    if let Some(v) = args.max_files {
        limits.max_files = v;
        overrides.push(format!("--max-files={v}"));
    }
    if let Some(v) = args.max_total_bytes {
        limits.max_total_bytes = v;
        overrides.push(format!("--max-total-bytes={v}"));
    }
    if args.fail_on_review {
        overrides.push("--fail-on-review".to_owned());
    }

    let baseline_path = resolve_baseline_path(&args.path, args.baseline);

    if args.enable_osv {
        eprintln!(
            "note: --enable-osv active; invoking local osv-scanner (queries osv.dev with dependency metadata only; no source code uploaded)"
        );
    }
    if args.enable_scout {
        eprintln!(
            "warning: --enable-scout active; invoking local cargo-scout-audit (compiles target Rust code and executes build.rs / proc macros)"
        );
    }

    let params = ScanParams {
        policy_spec,
        limits,
        exclude_globs,
        threads: threads.max(1),
        no_snippets: args.no_snippets,
        fail_on_review: args.fail_on_review,
        deterministic,
        overrides,
        baseline_path,
        enable_osv: args.enable_osv,
        enable_scout: args.enable_scout,
    };

    let outcome = run_scan(&args.path, &params)?;
    let _ = args.color;

    let rendered = match args.format {
        OutputFormat::Json => format!("{}\n", serde_json::to_string_pretty(&outcome.report)?),
        OutputFormat::Sarif => render_sarif(&outcome.report)?,
        OutputFormat::Human => render_human(
            &outcome.report,
            RenderOptions {
                include_info,
                quiet: args.quiet,
                verbose: args.verbose,
            },
        ),
    };

    if let Some(summary_path) = args.summary_out {
        write_opt_in_summary(&summary_path, &outcome.report)?;
    }

    if let Some(out_path) = args.output {
        write_atomic(&out_path, rendered.as_bytes())?;
        println!("{}", format_verdict_line(&outcome.report));
    } else {
        print!("{rendered}");
    }

    let exit = outcome
        .report
        .verdict
        .value
        .exit_code(outcome.fail_on_review);
    Ok(ExitCode::from(exit))
}

fn resolve_baseline_path(target: &Path, explicit: Option<PathBuf>) -> Option<PathBuf> {
    if explicit.is_some() {
        return explicit;
    }
    if target.is_dir() {
        let candidate = target.join(".scope-baseline.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn write_opt_in_summary(path: &Path, report: &ScanReport) -> Result<()> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &report.findings {
        *counts.entry(f.rule_id.as_str()).or_insert(0) += 1;
    }
    let summary = OptInSummary {
        scope_version: &report.scope_version,
        verdict: report.verdict.value,
        coverage_pct: report.ledger.coverage_pct,
        finding_counts_by_rule: counts,
    };
    let summary_json = format!("{}\n", serde_json::to_string_pretty(&summary)?);
    write_atomic(path, summary_json.as_bytes())
}
