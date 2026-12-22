//! Project configuration `scope.toml` loader and `scope init` template (PRD section 7.3).

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use scope_ingest::IngestLimits;
use serde::Deserialize;

/// Default commented `scope.toml` written by `scope init` (PRD section 7.1 & 7.3).
pub const DEFAULT_SCOPE_TOML: &str = r#"# SCOPE project configuration (PRD v1.1 section 7.3)
# Unknown keys are rejected. Loosening default limits is recorded in report overrides.

# Built-in policy: "default", "strict", "ci", or a path to a custom TOML policy.
policy = "default"

# Additional glob patterns to exclude (counts appear in the coverage ledger).
exclude = []

# Show info-level findings by default.
include_info = false

# Worker threads (default: min(cores, 8)).
# threads = 4

[limits]
# max_files = 20000
# max_file_size = 2097152
# max_total_bytes = 268435456
# max_depth = 64
"#;

/// Optional `[limits]` overrides in `scope.toml`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
pub struct LimitsConfig {
    /// Override `max_files`.
    pub max_files: Option<usize>,
    /// Override `max_file_size` in bytes.
    pub max_file_size: Option<u64>,
    /// Override `max_total_bytes` in bytes.
    pub max_total_bytes: Option<u64>,
    /// Override `max_depth`.
    pub max_depth: Option<usize>,
}

/// Project configuration loaded from `scope.toml`.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    /// Policy name or file path.
    pub policy: Option<String>,
    /// Extra exclude globs.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Whether to include `info` findings in human output.
    pub include_info: Option<bool>,
    /// Worker thread count.
    pub threads: Option<usize>,
    /// Ingestion limit overrides.
    #[serde(default)]
    pub limits: LimitsConfig,
}

impl ProjectConfig {
    /// Loads `scope.toml` from `dir` if present; returns `None` if absent.
    ///
    /// # Errors
    ///
    /// Returns an error if `scope.toml` exists but cannot be read or contains unknown keys.
    pub fn load_if_present(dir: &Path) -> Result<Option<Self>> {
        let path = dir.join("scope.toml");
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("failed to read {}", path.display()))?;
        let parsed: Self = toml::from_str(&raw)
            .with_context(|| format!("invalid configuration in {}", path.display()))?;
        Ok(Some(parsed))
    }

    /// Applies `scope.toml` limit overrides onto `limits`, recording any loosened values in
    /// `overrides` (PRD section 7.3).
    pub fn apply_limits(&self, limits: &mut IngestLimits, overrides: &mut Vec<String>) {
        let defaults = IngestLimits::default();
        if let Some(v) = self.limits.max_files {
            if v > defaults.max_files {
                overrides.push(format!("scope.toml: limits.max_files={v}"));
            }
            limits.max_files = v;
        }
        if let Some(v) = self.limits.max_file_size {
            if v > defaults.max_file_size {
                overrides.push(format!("scope.toml: limits.max_file_size={v}"));
            }
            limits.max_file_size = v;
        }
        if let Some(v) = self.limits.max_total_bytes {
            if v > defaults.max_total_bytes {
                overrides.push(format!("scope.toml: limits.max_total_bytes={v}"));
            }
            limits.max_total_bytes = v;
        }
        if let Some(v) = self.limits.max_depth {
            if v > defaults.max_depth {
                overrides.push(format!("scope.toml: limits.max_depth={v}"));
            }
            limits.max_depth = v;
        }
    }
}
