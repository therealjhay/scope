//! Shared Rust syntax parse cache, Soroban AST extraction, `soroban.parse` check,
//! and test-code filtering (PRD sections 4.3, 8.2, and P2-02).
//!
//! Each `.rs` file is parsed with `syn::parse_file` **exactly once** into a `Send + Sync`
//! [`ParsedRustFile`] summary reused concurrently by all Soroban checks across Rayon threads.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use scope_core::check::{Check, CheckResult, FileEntry, ScanContext};
use scope_core::model::{CheckStatus, Method};
use syn::spanned::Spanned as _;
use syn::visit::{self, Visit};

use crate::ecosystem::detect_ecosystem;
use crate::manifest::{is_cargo_toml, parent_dir};

/// Stable check ID for the Soroban Rust syntax parser check.
pub const CHECK_ID: &str = "soroban.parse";

/// Soroban storage tier detected in a `storage().<tier>()` chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageTier {
    /// `env.storage().persistent()`
    Persistent,
    /// `env.storage().instance()`
    Instance,
    /// `env.storage().temporary()`
    Temporary,
}

/// A `set` or `remove` call on a Soroban storage tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateWriteInfo {
    /// Storage tier (`Persistent`, `Instance`, or `Temporary`).
    pub tier: StorageTier,
    /// Method name (`"set"` or `"remove"`).
    pub method: String,
    /// 1-based line number of the write call.
    pub line: usize,
    /// 1-based column number of the write call.
    pub col: usize,
}

/// Extracted summary of a `pub fn` inside a `#[contractimpl]` block.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractFnInfo {
    /// Function identifier name.
    pub name: String,
    /// 1-based line number of the function signature.
    pub sig_line: usize,
    /// Trimmed source line of the function signature (for evidence).
    pub sig_text: String,
    /// Direct storage writes inside this function body.
    pub state_writes: Vec<StateWriteInfo>,
    /// Whether `require_auth` or `require_auth_for_args` is called directly in this body.
    pub has_auth: bool,
    /// Whether storage `has` or `get` is called directly in this body.
    pub has_storage_read: bool,
    /// Function/method names invoked directly in this body (for one-level helper lookup).
    pub called_fns: BTreeSet<String>,
    /// 1-based `(line, col)` of `update_current_contract_wasm` calls.
    pub upgrade_calls: Vec<(usize, usize)>,
    /// Function parameter identifiers typed as `Address`.
    pub address_params: BTreeSet<String>,
    /// Generated `*Client::new(..., &arg)` identifier arguments `(ident, line, col)`.
    pub client_ctor_args: Vec<(String, usize, usize)>,
    /// Whether the body contains a comparison operator (`==`, `!=`, `<`, `<=`, `>`, `>=`).
    pub has_comparison: bool,
    /// Whether the body grows a collection (`push_back`, `push_front`, `push`, `insert`, `append`).
    pub has_collection_growth: bool,
    /// Whether the body calls `.len()`.
    pub has_len_check: bool,
    /// Narrowing integer `as` casts `(ident, from_ty, to_ty, line, col)`.
    pub narrowing_casts: Vec<(String, String, String, usize, usize)>,
}

/// Extracted summary of any non-test function or method (used for one-level helper resolution).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperFnInfo {
    /// Function or method identifier name.
    pub name: String,
    /// Direct storage writes inside this helper body.
    pub state_writes: Vec<StateWriteInfo>,
    /// Whether `require_auth` or `require_auth_for_args` is called in this helper.
    pub has_auth: bool,
    /// Whether storage `has` or `get` is called in this helper.
    pub has_storage_read: bool,
}

/// `Send + Sync` extracted representation of one parsed Rust source file (excluding `#[cfg(test)]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRustFile {
    /// Public functions inside `#[contractimpl]` blocks.
    pub contract_fns: Vec<ContractFnInfo>,
    /// All non-test functions/methods in the file (for one-level same-crate helper lookup).
    pub helpers: Vec<HelperFnInfo>,
    /// All non-test storage writes in the file.
    pub all_state_writes: Vec<StateWriteInfo>,
    /// Whether any non-test code in the file calls `.extend_ttl(...)`.
    pub has_extend_ttl: bool,
}

/// Outcome of parsing a single `.rs` file once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedFile {
    /// Successfully parsed and extracted.
    Ok(ParsedRustFile),
    /// Syntax error message.
    Err(String),
}

/// Shared read-only cache of parsed Rust files, built once per scan and reused concurrently
/// by every Soroban rule without re-parsing (PRD section 4.3).
#[derive(Debug)]
pub struct RustParseCache {
    files: BTreeMap<usize, ParsedFile>,
    parse_calls: AtomicUsize,
}

impl RustParseCache {
    /// Parses every `.rs` file in `files` exactly once and returns a shared read-only cache.
    #[must_use]
    pub fn build(files: &[FileEntry]) -> Arc<Self> {
        let mut parsed = BTreeMap::new();
        let counter = AtomicUsize::new(0);

        for file in files {
            if file.class != "rust" {
                continue;
            }
            counter.fetch_add(1, Ordering::Relaxed);
            match syn::parse_file(&file.content) {
                Ok(ast) => {
                    let extracted = extract_rust_file(&ast, &file.content);
                    parsed.insert(file.id, ParsedFile::Ok(extracted));
                }
                Err(err) => {
                    parsed.insert(file.id, ParsedFile::Err(err.to_string()));
                }
            }
        }

        Arc::new(Self {
            files: parsed,
            parse_calls: counter,
        })
    }

    /// Retrieves the shared [`RustParseCache`] from [`ScanContext::shared_cache`], if present.
    #[must_use]
    pub fn from_context(ctx: &ScanContext) -> Option<&Self> {
        ctx.shared_cache
            .as_deref()
            .and_then(|any| any.downcast_ref::<Self>())
    }

    /// Looks up the cached parse outcome for `file_id`.
    #[must_use]
    pub fn get(&self, file_id: usize) -> Option<&ParsedFile> {
        self.files.get(&file_id)
    }

    /// Returns the total number of `syn::parse_file` invocations performed to build this cache.
    #[must_use]
    pub fn parse_call_count(&self) -> usize {
        self.parse_calls.load(Ordering::Relaxed)
    }
}

/// Returns `true` if `rel_path` is a test file per PRD section 8.2:
/// under a `tests` or `test` directory, or named `test.rs`.
#[must_use]
pub fn is_test_file_path(rel_path: &str) -> bool {
    let parts: Vec<&str> = rel_path.split('/').collect();
    if parts.last().copied() == Some("test.rs") {
        return true;
    }
    if parts.len() > 1 {
        return parts[..parts.len() - 1]
            .iter()
            .any(|seg| matches!(*seg, "test" | "tests"));
    }
    false
}

/// Returns `true` if any attribute on an item is `#[cfg(test)]`.
#[must_use]
pub fn has_cfg_test_attr(attrs: &[syn::Attribute]) -> bool {
    for attr in attrs {
        if attr.path().is_ident("cfg")
            && let syn::Meta::List(list) = &attr.meta
        {
            let tokens = list.tokens.to_string();
            if tokens
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| tok == "test")
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if any attribute's last path segment is `contractimpl` (PRD section 8.2).
#[must_use]
pub fn has_contractimpl_attr(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|seg| seg.ident == "contractimpl")
    })
}

/// Finds the nearest ancestor directory containing a `Cargo.toml` for `rel_path` (PRD 8.2
/// crate boundary).
#[must_use]
pub fn crate_root_for_file(rel_path: &str, files: &[FileEntry]) -> String {
    let manifest_dirs: Vec<&str> = files
        .iter()
        .filter(|f| is_cargo_toml(f))
        .map(|f| parent_dir(&f.rel_path))
        .collect();

    let mut cursor = parent_dir(rel_path);
    loop {
        if manifest_dirs.contains(&cursor) {
            return if cursor.is_empty() {
                ".".to_owned()
            } else {
                cursor.to_owned()
            };
        }
        if cursor.is_empty() {
            return ".".to_owned();
        }
        cursor = parent_dir(cursor);
    }
}

fn extract_rust_file(ast: &syn::File, source: &str) -> ParsedRustFile {
    let lines: Vec<&str> = source.lines().collect();
    let mut extractor = FileExtractor {
        lines: &lines,
        out: ParsedRustFile {
            contract_fns: Vec::new(),
            helpers: Vec::new(),
            all_state_writes: Vec::new(),
            has_extend_ttl: false,
        },
    };
    extractor.visit_file(ast);
    extractor.out
}

struct FileExtractor<'a> {
    lines: &'a [&'a str],
    out: ParsedRustFile,
}

impl<'ast> Visit<'ast> for FileExtractor<'_> {
    fn visit_item_mod(&mut self, node: &'ast syn::ItemMod) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        let body = analyze_block(&node.block, &BTreeMap::new());
        self.out.has_extend_ttl |= body.has_extend_ttl;
        self.out.all_state_writes.extend(body.state_writes.clone());
        self.out.helpers.push(HelperFnInfo {
            name: node.sig.ident.to_string(),
            state_writes: body.state_writes,
            has_auth: body.has_auth,
            has_storage_read: body.has_storage_read,
        });
    }

    fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
        if has_cfg_test_attr(&node.attrs) {
            return;
        }
        let is_contract = has_contractimpl_attr(&node.attrs);

        for item in &node.items {
            if let syn::ImplItem::Fn(method) = item {
                if has_cfg_test_attr(&method.attrs) {
                    continue;
                }
                let (address_params, int_params) = extract_sig_params(&method.sig);
                let body = analyze_block(&method.block, &int_params);
                self.out.has_extend_ttl |= body.has_extend_ttl;
                self.out.all_state_writes.extend(body.state_writes.clone());

                let fn_name = method.sig.ident.to_string();
                self.out.helpers.push(HelperFnInfo {
                    name: fn_name.clone(),
                    state_writes: body.state_writes.clone(),
                    has_auth: body.has_auth,
                    has_storage_read: body.has_storage_read,
                });

                if is_contract && matches!(method.vis, syn::Visibility::Public(_)) {
                    let sig_line = method.sig.span().start().line.max(1);
                    let sig_text = self
                        .lines
                        .get(sig_line.saturating_sub(1))
                        .map_or_else(|| format!("pub fn {fn_name}"), |l| l.trim().to_owned());
                    self.out.contract_fns.push(ContractFnInfo {
                        name: fn_name,
                        sig_line,
                        sig_text,
                        state_writes: body.state_writes,
                        has_auth: body.has_auth,
                        has_storage_read: body.has_storage_read,
                        called_fns: body.called_fns,
                        upgrade_calls: body.upgrade_calls,
                        address_params,
                        client_ctor_args: body.client_ctor_args,
                        has_comparison: body.has_comparison,
                        has_collection_growth: body.has_collection_growth,
                        has_len_check: body.has_len_check,
                        narrowing_casts: body.narrowing_casts,
                    });
                }
            }
        }
    }
}

fn extract_sig_params(sig: &syn::Signature) -> (BTreeSet<String>, BTreeMap<String, String>) {
    let mut address_params = BTreeSet::new();
    let mut int_params = BTreeMap::new();
    for input in &sig.inputs {
        let syn::FnArg::Typed(pat_ty) = input else {
            continue;
        };
        let syn::Pat::Ident(pat_ident) = &*pat_ty.pat else {
            continue;
        };
        let param_name = pat_ident.ident.to_string();
        if let Some(ty_ident) = last_type_ident(&pat_ty.ty) {
            if ty_ident == "Address" {
                address_params.insert(param_name.clone());
            }
            if int_bit_width(&ty_ident).is_some() {
                int_params.insert(param_name, ty_ident);
            }
        }
    }
    (address_params, int_params)
}

fn last_type_ident(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(tp) => tp.path.segments.last().map(|s| s.ident.to_string()),
        syn::Type::Reference(tr) => last_type_ident(&tr.elem),
        _ => None,
    }
}

fn int_bit_width(ty: &str) -> Option<u8> {
    match ty {
        "i8" | "u8" => Some(8),
        "i16" | "u16" => Some(16),
        "i32" | "u32" => Some(32),
        "i64" | "u64" => Some(64),
        "i128" | "u128" => Some(128),
        _ => None,
    }
}

#[allow(clippy::struct_excessive_bools)]
struct BodyAnalysis {
    state_writes: Vec<StateWriteInfo>,
    has_auth: bool,
    has_storage_read: bool,
    has_extend_ttl: bool,
    called_fns: BTreeSet<String>,
    upgrade_calls: Vec<(usize, usize)>,
    client_ctor_args: Vec<(String, usize, usize)>,
    has_comparison: bool,
    has_collection_growth: bool,
    has_len_check: bool,
    narrowing_casts: Vec<(String, String, String, usize, usize)>,
}

fn analyze_block(block: &syn::Block, int_params: &BTreeMap<String, String>) -> BodyAnalysis {
    let mut visitor = BodyVisitor {
        int_params,
        state_writes: Vec::new(),
        has_auth: false,
        has_storage_read: false,
        has_extend_ttl: false,
        called_fns: BTreeSet::new(),
        upgrade_calls: Vec::new(),
        client_ctor_args: Vec::new(),
        has_comparison: false,
        has_collection_growth: false,
        has_len_check: false,
        narrowing_casts: Vec::new(),
    };
    visitor.visit_block(block);
    BodyAnalysis {
        state_writes: visitor.state_writes,
        has_auth: visitor.has_auth,
        has_storage_read: visitor.has_storage_read,
        has_extend_ttl: visitor.has_extend_ttl,
        called_fns: visitor.called_fns,
        upgrade_calls: visitor.upgrade_calls,
        client_ctor_args: visitor.client_ctor_args,
        has_comparison: visitor.has_comparison,
        has_collection_growth: visitor.has_collection_growth,
        has_len_check: visitor.has_len_check,
        narrowing_casts: visitor.narrowing_casts,
    }
}

#[allow(clippy::struct_excessive_bools)]
struct BodyVisitor<'a> {
    int_params: &'a BTreeMap<String, String>,
    state_writes: Vec<StateWriteInfo>,
    has_auth: bool,
    has_storage_read: bool,
    has_extend_ttl: bool,
    called_fns: BTreeSet<String>,
    upgrade_calls: Vec<(usize, usize)>,
    client_ctor_args: Vec<(String, usize, usize)>,
    has_comparison: bool,
    has_collection_growth: bool,
    has_len_check: bool,
    narrowing_casts: Vec<(String, String, String, usize, usize)>,
}

impl<'ast> Visit<'ast> for BodyVisitor<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method_name = node.method.to_string();
        self.called_fns.insert(method_name.clone());

        if matches!(
            method_name.as_str(),
            "require_auth" | "require_auth_for_args"
        ) {
            self.has_auth = true;
        }
        if method_name == "extend_ttl" {
            self.has_extend_ttl = true;
        }
        if method_name == "update_current_contract_wasm" {
            let start = node.method.span().start();
            self.upgrade_calls
                .push((start.line.max(1), start.column + 1));
        }
        if method_name == "len" {
            self.has_len_check = true;
        }
        if matches!(
            method_name.as_str(),
            "push_back" | "push_front" | "push" | "insert" | "append"
        ) {
            self.has_collection_growth = true;
        }

        if let Some(tier) = storage_tier_in_receiver(&node.receiver) {
            if matches!(method_name.as_str(), "set" | "remove") {
                let start = node.method.span().start();
                self.state_writes.push(StateWriteInfo {
                    tier,
                    method: method_name,
                    line: start.line.max(1),
                    col: start.column + 1,
                });
            } else if matches!(method_name.as_str(), "has" | "get") {
                self.has_storage_read = true;
            }
        }

        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*node.func {
            let segs: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect();
            if let Some(last) = segs.last() {
                self.called_fns.insert(last.clone());
            }
            if segs.len() >= 2
                && segs[segs.len() - 1] == "new"
                && segs[segs.len() - 2].ends_with("Client")
            {
                for arg in &node.args {
                    if let Some(ident) = extract_arg_ident(arg) {
                        let start = arg.span().start();
                        self.client_ctor_args
                            .push((ident, start.line.max(1), start.column + 1));
                    }
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(
            node.op,
            syn::BinOp::Eq(_)
                | syn::BinOp::Ne(_)
                | syn::BinOp::Lt(_)
                | syn::BinOp::Le(_)
                | syn::BinOp::Gt(_)
                | syn::BinOp::Ge(_)
        ) {
            self.has_comparison = true;
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_cast(&mut self, node: &'ast syn::ExprCast) {
        if let Some(ident) = extract_arg_ident(&node.expr)
            && let Some(from_ty) = self.int_params.get(&ident)
            && let Some(to_ty) = last_type_ident(&node.ty)
            && let (Some(from_bits), Some(to_bits)) =
                (int_bit_width(from_ty), int_bit_width(&to_ty))
            && from_bits > to_bits
        {
            let start = node.as_token.span().start();
            self.narrowing_casts.push((
                ident,
                from_ty.clone(),
                to_ty,
                start.line.max(1),
                start.column + 1,
            ));
        }
        visit::visit_expr_cast(self, node);
    }
}

fn extract_arg_ident(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(p) if p.path.segments.len() == 1 => {
            p.path.segments.first().map(|s| s.ident.to_string())
        }
        syn::Expr::Reference(r) => extract_arg_ident(&r.expr),
        syn::Expr::Paren(p) => extract_arg_ident(&p.expr),
        _ => None,
    }
}

/// Detects `...storage().persistent()`, `...storage().instance()`, or `...storage().temporary()`.
fn storage_tier_in_receiver(expr: &syn::Expr) -> Option<StorageTier> {
    let syn::Expr::MethodCall(tier_call) = expr else {
        return None;
    };
    let tier = match tier_call.method.to_string().as_str() {
        "persistent" => StorageTier::Persistent,
        "instance" => StorageTier::Instance,
        "temporary" => StorageTier::Temporary,
        _ => return None,
    };

    if let syn::Expr::MethodCall(storage_call) = &*tier_call.receiver
        && storage_call.method == "storage"
    {
        return Some(tier);
    }
    None
}

/// Required check verifying all Rust files in a Soroban project parse cleanly with `syn`.
///
/// Any syntax error yields `CheckStatus::Failed`, which causes the default policy to emit
/// `INCOMPLETE` (PRD P2-02 and demo scenario S5).
#[derive(Debug, Default)]
pub struct SorobanParseCheck;

impl Check for SorobanParseCheck {
    fn id(&self) -> &'static str {
        CHECK_ID
    }

    fn name(&self) -> &'static str {
        "Soroban Rust syntax parse"
    }

    fn method(&self) -> Method {
        Method::Deterministic
    }

    fn applies(&self, ctx: &ScanContext) -> bool {
        detect_ecosystem(&ctx.files).detected
    }

    fn run(&self, ctx: &ScanContext) -> CheckResult {
        let Some(cache) = RustParseCache::from_context(ctx) else {
            return CheckResult::failed("shared Rust parse cache not initialized");
        };

        let mut examined = Vec::new();
        let mut failed_files = Vec::new();

        for file in &ctx.files {
            if file.class != "rust" {
                continue;
            }
            match cache.get(file.id) {
                Some(ParsedFile::Ok(_)) => examined.push(file.id),
                Some(ParsedFile::Err(msg)) => {
                    failed_files.push(format!("{}: {msg}", file.rel_path));
                }
                None => {
                    failed_files.push(format!("{}: missing from parse cache", file.rel_path));
                }
            }
        }

        if !failed_files.is_empty() {
            return CheckResult {
                status: CheckStatus::Failed,
                reason: Some(format!(
                    "failed to parse {} Rust file(s): {}",
                    failed_files.len(),
                    failed_files.join("; ")
                )),
                files_examined: examined,
                findings: Vec::new(),
                needs_human: false,
            };
        }

        CheckResult::completed(examined, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rs_file(id: usize, rel_path: &str, content: &str) -> FileEntry {
        FileEntry {
            id,
            rel_path: rel_path.to_owned(),
            class: "rust".to_owned(),
            is_source_or_config: true,
            size_bytes: content.len() as u64,
            sha256: "0".repeat(64),
            content: content.to_owned(),
        }
    }

    fn soroban_manifest(id: usize) -> FileEntry {
        FileEntry {
            id,
            rel_path: "Cargo.toml".to_owned(),
            class: "toml".to_owned(),
            is_source_or_config: true,
            size_bytes: 64,
            sha256: "0".repeat(64),
            content: "[package]\nname = \"v\"\n[dependencies]\nsoroban-sdk = \"30.0.0\"\n"
                .to_owned(),
        }
    }

    #[test]
    fn parses_each_rust_file_once_and_fails_on_syntax_error() {
        let files = vec![
            soroban_manifest(0),
            rs_file(1, "src/lib.rs", "pub fn ok() {}"),
            rs_file(2, "src/broken.rs", "pub fn nope( {"),
        ];
        let cache = RustParseCache::build(&files);
        assert_eq!(cache.parse_call_count(), 2);

        let shared: Arc<dyn std::any::Any + Send + Sync> = cache.clone();
        let ctx = ScanContext::new(files, true).with_shared_cache(shared);
        assert!(SorobanParseCheck.applies(&ctx));
        let res = SorobanParseCheck.run(&ctx);
        assert_eq!(res.status, CheckStatus::Failed);
        assert_eq!(res.files_examined, vec![1]);

        let _ = SorobanParseCheck.run(&ctx);
        assert_eq!(cache.parse_call_count(), 2);
    }

    #[test]
    fn identifies_test_paths_and_cfg_test_attrs() {
        assert!(is_test_file_path("src/test.rs"));
        assert!(is_test_file_path("tests/integration.rs"));
        assert!(is_test_file_path("contracts/vault/test/helper.rs"));
        assert!(!is_test_file_path("src/lib.rs"));
        assert!(!is_test_file_path("src/testing_utils.rs"));

        let ast = syn::parse_file("#[cfg(test)]\nmod tests {}\npub fn prod() {}").ok();
        assert!(ast.is_some());
        if let Some(file) = ast {
            if let syn::Item::Mod(m) = &file.items[0] {
                assert!(has_cfg_test_attr(&m.attrs));
            }
            if let syn::Item::Fn(f) = &file.items[1] {
                assert!(!has_cfg_test_attr(&f.attrs));
            }
        }
    }
}
