//! File classification based on extension and UTF-8 / NUL-byte content inspection.

#![forbid(unsafe_code)]

use std::path::Path;

/// Coarse file class used by checks and the coverage ledger (PRD section 5.2 & 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileClass {
    /// Rust source (`.rs`).
    Rust,
    /// TOML manifests and lockfiles (`.toml`, `Cargo.lock`).
    Toml,
    /// JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`).
    JavaScript,
    /// TypeScript (`.ts`, `.tsx`, `.mts`, `.cts`).
    TypeScript,
    /// JSON data (`.json`).
    Json,
    /// YAML config (`.yml`, `.yaml`).
    Yaml,
    /// Environment files (`.env`, `.env.*`).
    Env,
    /// Other UTF-8 text files (`.md`, `.txt`, `.sh`, etc.).
    Text,
    /// Nested archive (`.zip`, `.tar`, `.gz`, `.tgz`) — never expanded.
    Archive,
    /// Binary or media file — excluded from text rules and `coverage_pct`.
    Binary,
    /// Non-regular or unknown file class.
    Unknown,
}

impl FileClass {
    /// Stable lowercase class name for the coverage ledger.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Toml => "toml",
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Env => "env",
            Self::Text => "text",
            Self::Archive => "archive",
            Self::Binary => "binary",
            Self::Unknown => "unknown",
        }
    }

    /// Returns `true` if this class counts toward `coverage_pct` (PRD section 5.2).
    ///
    /// Binary, media, archive, and unknown files are counted separately and excluded
    /// from the source/config coverage percentage.
    #[must_use]
    pub const fn is_source_or_config(self) -> bool {
        matches!(
            self,
            Self::Rust
                | Self::Toml
                | Self::JavaScript
                | Self::TypeScript
                | Self::Json
                | Self::Yaml
                | Self::Env
                | Self::Text
        )
    }
}

/// Classifies a file from its path and raw bytes (never trusts extension alone for binary check).
#[must_use]
pub fn classify_file(rel_path: &Path, bytes: &[u8]) -> FileClass {
    let file_name = rel_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let ext = rel_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    if matches!(
        ext.as_deref(),
        Some("zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar")
    ) {
        return FileClass::Archive;
    }

    if matches!(
        ext.as_deref(),
        Some(
            "wasm"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "ico"
                | "pdf"
                | "exe"
                | "dll"
                | "so"
                | "dylib"
                | "o"
                | "a"
                | "class"
                | "mp3"
                | "mp4"
                | "mov"
                | "woff"
                | "woff2"
                | "ttf"
                | "otf"
                | "xdr"
        )
    ) {
        return FileClass::Binary;
    }

    // Content check: NUL byte or invalid UTF-8 indicates binary.
    if bytes.contains(&0u8) || std::str::from_utf8(bytes).is_err() {
        return FileClass::Binary;
    }

    if file_name == "Cargo.lock" {
        return FileClass::Toml;
    }
    if file_name == ".env" || file_name.starts_with(".env.") {
        return FileClass::Env;
    }

    match ext.as_deref() {
        Some("rs") => FileClass::Rust,
        Some("toml") => FileClass::Toml,
        Some("js" | "mjs" | "cjs" | "jsx") => FileClass::JavaScript,
        Some("ts" | "tsx" | "mts" | "cts") => FileClass::TypeScript,
        Some("json") => FileClass::Json,
        Some("yml" | "yaml") => FileClass::Yaml,
        Some("env") => FileClass::Env,
        _ => FileClass::Text,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_source_and_binary_files() {
        assert_eq!(
            classify_file(Path::new("src/lib.rs"), b"pub fn a() {}"),
            FileClass::Rust
        );
        assert_eq!(
            classify_file(Path::new("Cargo.lock"), b"version = 4"),
            FileClass::Toml
        );
        assert_eq!(
            classify_file(Path::new("config/.env.dev"), b"KEY=1"),
            FileClass::Env
        );
        assert_eq!(
            classify_file(Path::new("src/fake.rs"), &[0x00, 0xFF, 0xFE]),
            FileClass::Binary
        );
        assert_eq!(
            classify_file(Path::new("nested.zip"), b"PK\x03\x04"),
            FileClass::Archive
        );
    }
}
