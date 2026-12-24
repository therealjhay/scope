//! Check trait and parallel runner with panic isolation, timeouts, and deterministic ordering
//! (PRD section 4.3).

#![forbid(unsafe_code)]

use std::any::Any;
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::model::{CheckStatus, Finding, Method};

/// Default per-check wall-clock budget (PRD section 9.1: 30 seconds).
pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Read-only view of an inspected file shared across all checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Stable file index within the scan inventory.
    pub id: usize,
    /// Sanitized `/`-normalized relative path.
    pub rel_path: String,
    /// File class name (e.g., `"rust"`, `"toml"`, `"env"`).
    pub class: String,
    /// Whether this class counts toward `coverage_pct`.
    pub is_source_or_config: bool,
    /// Exact byte length.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
    /// UTF-8 file contents (read once).
    pub content: String,
}

/// Shared read-only scan context passed to every [`Check`].
#[derive(Debug)]
pub struct ScanContext {
    /// Inspected UTF-8 text/source/config files sorted by `rel_path`.
    pub files: Vec<FileEntry>,
    /// Whether deterministic mode (`SCOPE_DETERMINISTIC=1`) is active.
    pub deterministic: bool,
    /// Optional opaque shared cache (e.g., parsed `syn::File` ASTs in Phase 2).
    pub shared_cache: Option<Arc<dyn Any + Send + Sync>>,
}

impl ScanContext {
    /// Creates a new read-only `ScanContext`.
    #[must_use]
    pub fn new(files: Vec<FileEntry>, deterministic: bool) -> Self {
        Self {
            files,
            deterministic,
            shared_cache: None,
        }
    }

    /// Attaches a shared read-only cache (such as a parsed AST map).
    #[must_use]
    pub fn with_shared_cache(mut self, cache: Arc<dyn Any + Send + Sync>) -> Self {
        self.shared_cache = Some(cache);
        self
    }
}

/// Result returned by a single [`Check::run`] invocation.
#[derive(Debug, Clone)]
pub struct CheckResult {
    /// Execution status.
    pub status: CheckStatus,
    /// Optional human-readable reason (failure, skip, non-applicability, or skipped test count).
    pub reason: Option<String>,
    /// File IDs examined by this check.
    pub files_examined: Vec<usize>,
    /// Findings emitted by this check.
    pub findings: Vec<Finding>,
    /// If `true`, policy evaluates this check as requiring human review (`REVIEW_REQUIRED`).
    pub needs_human: bool,
}

impl CheckResult {
    /// Convenience constructor for a completed check.
    #[must_use]
    pub const fn completed(files_examined: Vec<usize>, findings: Vec<Finding>) -> Self {
        Self {
            status: CheckStatus::Completed,
            reason: None,
            files_examined,
            findings,
            needs_human: false,
        }
    }

    /// Convenience constructor for a failed check.
    #[must_use]
    pub fn failed(reason: impl Into<String>) -> Self {
        Self {
            status: CheckStatus::Failed,
            reason: Some(reason.into()),
            files_examined: Vec::new(),
            findings: Vec::new(),
            needs_human: false,
        }
    }
}

/// Uniform interface implemented by every built-in rule and future adapter (PRD section 4.3).
pub trait Check: Send + Sync {
    /// Stable identifier (e.g., `SCP-SEC-001`, `soroban.parse`).
    fn id(&self) -> &'static str;
    /// Human-readable check name.
    fn name(&self) -> &'static str;
    /// Analysis method (`Deterministic`, `Heuristic`, or `Scanner`).
    fn method(&self) -> Method;
    /// Returns `true` if this check applies to the current project.
    fn applies(&self, ctx: &ScanContext) -> bool;
    /// Executes the check against the shared read-only context.
    fn run(&self, ctx: &ScanContext) -> CheckResult;
}

/// Recorded execution metadata for a single check after runner isolation.
#[derive(Debug, Clone)]
pub struct CheckExecution {
    /// Stable check ID.
    pub id: String,
    /// Human-readable check name.
    pub name: String,
    /// Analysis method.
    pub method: Method,
    /// Execution status (`Completed`, `Failed`, `NotApplicable`, etc.).
    pub status: CheckStatus,
    /// Optional explanation.
    pub reason: Option<String>,
    /// File IDs examined completely by this check.
    pub files_examined: Vec<usize>,
    /// Number of findings emitted.
    pub findings_count: usize,
    /// Elapsed wall-clock time in ms (`0` in deterministic mode).
    pub duration_ms: u64,
    /// Whether `needs_human` was flagged by the check.
    pub needs_human: bool,
}

/// Aggregated deterministic output of [`CheckRunner::run_all`].
#[derive(Debug, Clone)]
pub struct RunnerOutput {
    /// Per-check execution records sorted in stable check-ID order.
    pub executions: Vec<CheckExecution>,
    /// All findings sorted canonically by `(file, line_start, rule_id, id)`.
    pub findings: Vec<Finding>,
}

/// Parallel check runner enforcing panic isolation, wall-clock timeouts, and deterministic sorting.
#[derive(Debug, Clone, Copy)]
pub struct CheckRunner {
    /// Worker thread count (`min(cores, 8)` by default).
    pub threads: usize,
    /// Per-check wall-clock budget.
    pub per_check_timeout: Duration,
}

impl Default for CheckRunner {
    fn default() -> Self {
        let cores = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self {
            threads: cores.min(8),
            per_check_timeout: DEFAULT_CHECK_TIMEOUT,
        }
    }
}

impl CheckRunner {
    /// Runs all checks in parallel with panic and timeout isolation, returning deterministically
    /// ordered executions and findings independent of thread scheduling.
    #[must_use]
    pub fn run_all(&self, checks: &[Arc<dyn Check>], ctx: &Arc<ScanContext>) -> RunnerOutput {
        let thread_count = self.threads.max(1);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(thread_count)
            .build();

        let raw_results: Vec<(CheckExecution, Vec<Finding>)> = match pool {
            Ok(tp) => tp.install(|| {
                checks
                    .par_iter()
                    .map(|check| self.run_single(check, ctx))
                    .collect()
            }),
            Err(_) => checks
                .iter()
                .map(|check| self.run_single(check, ctx))
                .collect(),
        };

        // Reassemble in input order (or by check ID) and sort findings canonically.
        let mut by_id: BTreeMap<String, CheckExecution> = BTreeMap::new();
        let mut all_findings: Vec<Finding> = Vec::new();

        for (exec, findings) in raw_results {
            by_id.insert(exec.id.clone(), exec);
            all_findings.extend(findings);
        }

        all_findings.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line_start.cmp(&b.line_start))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.id.cmp(&b.id))
        });

        RunnerOutput {
            executions: by_id.into_values().collect(),
            findings: all_findings,
        }
    }

    fn run_single(
        &self,
        check: &Arc<dyn Check>,
        ctx: &Arc<ScanContext>,
    ) -> (CheckExecution, Vec<Finding>) {
        let id = check.id().to_owned();
        let name = check.name().to_owned();
        let method = check.method();
        let start = Instant::now();

        let applies = catch_unwind(AssertUnwindSafe(|| check.applies(ctx)));
        match applies {
            Err(_) => {
                return (
                    CheckExecution {
                        id,
                        name,
                        method,
                        status: CheckStatus::Failed,
                        reason: Some("internal error".to_owned()),
                        files_examined: Vec::new(),
                        findings_count: 0,
                        duration_ms: elapsed_ms(start, ctx.deterministic),
                        needs_human: false,
                    },
                    Vec::new(),
                );
            }
            Ok(false) => {
                return (
                    CheckExecution {
                        id,
                        name,
                        method,
                        status: CheckStatus::NotApplicable,
                        reason: Some("not applicable to target".to_owned()),
                        files_examined: Vec::new(),
                        findings_count: 0,
                        duration_ms: elapsed_ms(start, ctx.deterministic),
                        needs_human: false,
                    },
                    Vec::new(),
                );
            }
            Ok(true) => {}
        }

        let (tx, rx) = mpsc::channel();
        let check_clone = Arc::clone(check);
        let ctx_clone = Arc::clone(ctx);

        thread::spawn(move || {
            let outcome = catch_unwind(AssertUnwindSafe(|| check_clone.run(&ctx_clone)));
            let _ = tx.send(outcome);
        });

        match rx.recv_timeout(self.per_check_timeout) {
            Ok(Ok(mut result)) => {
                result.files_examined.sort_unstable();
                result.files_examined.dedup();
                let findings_count = result.findings.len();
                (
                    CheckExecution {
                        id,
                        name,
                        method,
                        status: result.status,
                        reason: result.reason,
                        files_examined: result.files_examined,
                        findings_count,
                        duration_ms: elapsed_ms(start, ctx.deterministic),
                        needs_human: result.needs_human,
                    },
                    result.findings,
                )
            }
            Ok(Err(_panic_payload)) => {
                // PRD 4.3: never print panic message because it may contain scanned content.
                (
                    CheckExecution {
                        id,
                        name,
                        method,
                        status: CheckStatus::Failed,
                        reason: Some("internal error".to_owned()),
                        files_examined: Vec::new(),
                        findings_count: 0,
                        duration_ms: elapsed_ms(start, ctx.deterministic),
                        needs_human: false,
                    },
                    Vec::new(),
                )
            }
            Err(_) => (
                CheckExecution {
                    id,
                    name,
                    method,
                    status: CheckStatus::Failed,
                    reason: Some("timeout".to_owned()),
                    files_examined: Vec::new(),
                    findings_count: 0,
                    duration_ms: elapsed_ms(start, ctx.deterministic),
                    needs_human: false,
                },
                Vec::new(),
            ),
        }
    }
}

fn elapsed_ms(start: Instant, deterministic: bool) -> u64 {
    if deterministic {
        0
    } else {
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Confidence, FindingStatus, Severity};

    struct PanickingCheck;
    impl Check for PanickingCheck {
        fn id(&self) -> &'static str {
            "test.panic"
        }
        fn name(&self) -> &'static str {
            "Panicking check"
        }
        fn method(&self) -> Method {
            Method::Deterministic
        }
        fn applies(&self, _ctx: &ScanContext) -> bool {
            true
        }
        fn run(&self, _ctx: &ScanContext) -> CheckResult {
            #[allow(clippy::panic)]
            {
                panic!("sensitive secret should never appear");
            }
        }
    }

    struct SlowCheck;
    impl Check for SlowCheck {
        fn id(&self) -> &'static str {
            "test.slow"
        }
        fn name(&self) -> &'static str {
            "Slow check"
        }
        fn method(&self) -> Method {
            Method::Heuristic
        }
        fn applies(&self, _ctx: &ScanContext) -> bool {
            true
        }
        fn run(&self, _ctx: &ScanContext) -> CheckResult {
            thread::sleep(Duration::from_millis(800));
            CheckResult::completed(vec![], vec![])
        }
    }

    struct DummyFindingCheck {
        id: &'static str,
        file: &'static str,
        line: usize,
    }
    impl Check for DummyFindingCheck {
        fn id(&self) -> &'static str {
            self.id
        }
        fn name(&self) -> &'static str {
            "Dummy finding check"
        }
        fn method(&self) -> Method {
            Method::Deterministic
        }
        fn applies(&self, _ctx: &ScanContext) -> bool {
            true
        }
        fn run(&self, _ctx: &ScanContext) -> CheckResult {
            let f = Finding {
                id: Finding::compute_fingerprint(self.id, self.file, "snippet", 0),
                rule_id: self.id.to_owned(),
                title: "t".to_owned(),
                description: "d".to_owned(),
                remediation: "r".to_owned(),
                category: Category::Config,
                severity: Severity::Low,
                confidence: Confidence::High,
                method: Method::Deterministic,
                file: self.file.to_owned(),
                line_start: self.line,
                col_start: 1,
                line_end: self.line,
                evidence: Some("snippet".to_owned()),
                references: vec![],
                status: FindingStatus::Active,
                suppression: None,
            };
            CheckResult::completed(vec![0], vec![f])
        }
    }

    #[test]
    fn panic_and_timeout_become_failed_without_crashing() {
        let ctx = Arc::new(ScanContext::new(vec![], true));
        let checks: Vec<Arc<dyn Check>> = vec![Arc::new(PanickingCheck), Arc::new(SlowCheck)];
        let runner = CheckRunner {
            threads: 2,
            per_check_timeout: Duration::from_millis(300),
        };

        let out = runner.run_all(&checks, &ctx);
        assert_eq!(out.executions.len(), 2);

        let panic_exec = out.executions.iter().find(|e| e.id == "test.panic");
        assert!(panic_exec.is_some());
        if let Some(p) = panic_exec {
            assert_eq!(p.status, CheckStatus::Failed);
            assert_eq!(p.reason.as_deref(), Some("internal error"));
        }

        let slow_exec = out.executions.iter().find(|e| e.id == "test.slow");
        assert!(slow_exec.is_some());
        if let Some(s) = slow_exec {
            assert_eq!(s.status, CheckStatus::Failed);
            assert_eq!(s.reason.as_deref(), Some("timeout"));
        }
    }

    #[test]
    fn output_ordering_is_independent_of_thread_count() {
        let ctx = Arc::new(ScanContext::new(vec![], true));
        let checks: Vec<Arc<dyn Check>> = vec![
            Arc::new(DummyFindingCheck {
                id: "rule.b",
                file: "src/z.rs",
                line: 20,
            }),
            Arc::new(DummyFindingCheck {
                id: "rule.a",
                file: "src/a.rs",
                line: 10,
            }),
            Arc::new(DummyFindingCheck {
                id: "rule.c",
                file: "src/a.rs",
                line: 5,
            }),
        ];

        let out_1 = CheckRunner {
            threads: 1,
            per_check_timeout: DEFAULT_CHECK_TIMEOUT,
        }
        .run_all(&checks, &ctx);

        let out_4 = CheckRunner {
            threads: 4,
            per_check_timeout: DEFAULT_CHECK_TIMEOUT,
        }
        .run_all(&checks, &ctx);

        assert_eq!(out_1.findings, out_4.findings);
        assert_eq!(out_1.findings[0].file, "src/a.rs");
        assert_eq!(out_1.findings[0].line_start, 5);
        assert_eq!(out_1.findings[1].line_start, 10);
        assert_eq!(out_1.findings[2].file, "src/z.rs");
    }
}
