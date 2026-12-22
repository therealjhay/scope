//! Safe directory and archive ingestion, resource limits, and file classification for SCOPE.

#![forbid(unsafe_code)]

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
}

impl Default for IngestLimits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_file_size: 2 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 64,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_limits_match_prd() {
        let limits = IngestLimits::default();
        assert_eq!(limits.max_files, 20_000);
        assert_eq!(limits.max_file_size, 2 * 1024 * 1024);
        assert_eq!(limits.max_total_bytes, 256 * 1024 * 1024);
        assert_eq!(limits.max_depth, 64);
    }
}
