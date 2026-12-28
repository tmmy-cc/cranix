//! The evaluator: forces thunks, applies functions and implements the
//! language's operators and coercions.

use std::cell::{Cell, OnceCell, RefCell};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use cranix_core::{DrvHash, FileIngestion, StorePath};
use cranix_store::Store;

use crate::ast::{BinOp, Pos};
use crate::compile::{AttrsDef, Compiler, Expr, Key, LambdaDef};
use crate::derivation::DrvRecord;
use crate::hash::{HashMap, HashSet};
pub use crate::parser::Deprecation;
use crate::parser::{Parser, canon_path};
use crate::profiler::Func;
use crate::value::*;

pub use crate::error::{ErrKind, EvalError, Frame, R, err, err_at, err_hint, err_kind};

/// The default of the `max-call-depth` setting, as in Nix.
pub const DEFAULT_MAX_CALL_DEPTH: usize = 10_000;

pub struct Syms {
    pub out_path: Sym,
    pub to_string: Sym,
    pub functor: Sym,
    pub overrides: Sym,
    pub ty: Sym,
    pub drv_path: Sym,
    pub name: Sym,
    pub value: Sym,
    pub file: Sym,
    pub line: Sym,
    pub column: Sym,
}

pub struct Options {
    pub search_path: Vec<(String, String)>,
    pub system: String,
    pub pure: bool,
    pub trace_verbose: bool,
    /// Enabled experimental features, e.g. `ca-derivations`.
    pub experimental_features: BTreeSet<String>,
    /// Turns a search path entry that is no absolute path, such as
    /// `flake:nixpkgs`, into one. Called on the first lookup that needs it.
    pub resolve_search: Option<Box<SearchResolver>>,
    /// What to do about each deprecated construct; absent ones are
    /// allowed silently, as in Nix.
    pub deprecations: BTreeMap<Deprecation, Lint>,
    /// The `lint-*` literal settings of Nix 2.35 that are not `ignore`.
    pub literal_lints: BTreeMap<crate::parser::LiteralLint, Lint>,
    /// The `max-call-depth` setting, which bounds function calls.
    pub max_call_depth: usize,
}

/// How a deprecated construct is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lint {
    Warn,
    Error,
}

pub type SearchResolver = dyn Fn(&Store, &str) -> Result<String, String>;

impl Options {
    /// Fails like Nix when experimental feature `name` is disabled.
    pub fn require_feature(&self, name: &str) -> R<()> {
        if self.experimental_features.contains(name) {
            Ok(())
        } else {
            err(disabled_feature(name))
        }
    }
}

/// Nix's message for the use of the disabled feature `name`.
pub(crate) fn disabled_feature(name: &str) -> String {
    format!(
        "experimental Nix feature '{name}' is disabled; add '--extra-experimental-features {name}' to enable it"
    )
}

/// The text positions refer to.
#[derive(Clone)]
pub enum Source {
    Text(Rc<str>),
    /// An imported file. Only messages and `unsafeGetAttrPos` need its text
    /// again, so it is read again for those, as Nix does.
    File(Rc<str>),
}

impl Source {
    /// The text, which is empty when the file is gone.
    pub fn text(&self) -> Rc<str> {
        match self {
            Source::Text(t) => t.clone(),
            Source::File(p) => std::fs::read_to_string(&**p).unwrap_or_default().into(),
        }
    }
}

/// Where the lines of a text start, and how long it is.
struct LineStarts {
    starts: Vec<u32>,
    len: u32,
}

/// The directory of the file `path`.
fn source_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => ".",
    }
}

pub struct Eval {
    pub store: Store,
    pub opts: Options,
    pub files: RefCell<Vec<(String, Source)>>,
    /// Where the lines of a file start, by its number, once a position in it
    /// was asked for.
    line_starts: RefCell<HashMap<u32, LineStarts>>,
    pub syms: Syms,
    globals: Vec<Sym>,
    base_env: OnceCell<Env>,
    import_cache: RefCell<HashMap<String, Value>>,
    /// Directories that files were imported from, without links.
    import_dirs: RefCell<HashMap<PathBuf, PathBuf>>,
    /// Directories in the store that are reached without following a link.
    pub(crate) store_dirs: RefCell<HashSet<String>>,
    ast_cache: Option<crate::astcache::AstCache>,
    vm: bool,
    pub path_cache: RefCell<HashMap<String, StorePath>>,
    /// What closures need of the derivations instantiated (or read) during
    /// this evaluation, whose files a read-only evaluation does not write.
    pub(crate) drvs: RefCell<HashMap<Rc<StorePath>, DrvRecord>>,
    /// `hashDerivationModulo` results, keyed by `.drv` path.
    pub drv_hashes: RefCell<HashMap<StorePath, DrvHash>>,
    pub regex_cache: RefCell<[HashMap<String, Rc<regex::Regex>>; 2]>,
    /// Resolved search path entries; `None` when resolving failed.
    search_resolved: RefCell<HashMap<String, Option<String>>>,
    /// Whether a derivation may be built because its output is read
    /// (`allow-import-from-derivation`).
    pub allow_ifd: Cell<bool>,
    /// Whether outputs that are there may be read all the same.
    pub present_ifd: Cell<bool>,
    /// What may be read.
    pub(crate) access: crate::access::Access,
    /// Warns of every such build (`trace-import-from-derivation`).
    pub trace_ifd: Cell<bool>,
    /// `abort-on-warn`: whether `builtins.warn` ends the evaluation.
    pub abort_on_warn: Cell<bool>,
    /// Computes the paths of derivations, texts and copied sources without
    /// writing them to the store, as Nix's read-only mode.
    pub read_only: Cell<bool>,
    depth: Cell<usize>,
    /// The evaluation profiler, when `eval-profiler` turns it on, and the
    /// file its profile goes to.
    profiler: RefCell<Option<(crate::profiler::Profiler, std::fs::File)>>,
    profiling: Cell<bool>,
    /// Steps (thunks forced, functions called) left before evaluation
    /// fails; unlimited unless [`Eval::limit`] sets it.
    steps_left: Cell<u64>,
    /// Asked at every step while a limit is set; `true` stops evaluation,
    /// e.g. once it has used too much memory.
    stop: Cell<Option<fn() -> bool>>,
}

pub struct CoerceOpts {
    /// Also coerce null, Booleans, numbers and lists (`toString`).
    pub more: bool,
    /// Copy path values to the store.
    pub copy: bool,
}

impl Eval {
    pub fn new(store: Store, opts: Options) -> Rc<Eval> {
        let (names, values) = crate::builtins::globals(&opts);
        let ev = Rc::new(Eval {
            store,
            opts,
            files: RefCell::new(Vec::new()),
            line_starts: RefCell::default(),
            syms: Syms {
                out_path: Sym::new("outPath"),
                to_string: Sym::new("__toString"),
                functor: Sym::new("__functor"),
                overrides: Sym::new("__overrides"),
                ty: Sym::new("type"),
                drv_path: Sym::new("drvPath"),
                name: Sym::new("name"),
                value: Sym::new("value"),
                file: Sym::new("file"),
                line: Sym::new("line"),
                column: Sym::new("column"),
            },
            globals: names,
            base_env: OnceCell::new(),
            import_cache: RefCell::new(HashMap::default()),
            import_dirs: RefCell::default(),
            store_dirs: RefCell::default(),
            ast_cache: crate::astcache::AstCache::open(),
            vm: crate::vm::enabled(),
            path_cache: RefCell::new(HashMap::default()),
            drvs: RefCell::new(HashMap::default()),
            drv_hashes: RefCell::new(HashMap::default()),
            regex_cache: RefCell::default(),
            search_resolved: RefCell::new(HashMap::default()),
            allow_ifd: Cell::new(true),
            present_ifd: Cell::new(false),
            access: Default::default(),
            trace_ifd: Cell::new(false),
            abort_on_warn: Cell::new(false),
            read_only: Cell::new(false),
            depth: Cell::new(0),
            profiler: RefCell::new(None),
            profiling: Cell::new(false),
            steps_left: Cell::new(u64::MAX),
            stop: Cell::new(None),
        });
        let _ = ev.base_env.set(Env::new(None, values));
        ev
    }

    /// The absolute path a search path entry stands for, resolving entries
    /// such as `flake:nixpkgs` once with `Options::resolve_search`.
    pub fn resolve_search_entry(&self, entry: &str) -> Option<String> {
        if entry.starts_with('/') {
            return Some(entry.to_string());
        }
        // A relative path names a directory below the working directory.
        if !entry.contains(':') {
            let cwd = std::env::current_dir().ok()?;
            return Some(cwd.join(entry).to_string_lossy().into_owned());
        }
        if let Some(r) = self.search_resolved.borrow().get(entry) {
            return r.clone();
        }
        let r = match &self.opts.resolve_search {
            Some(f) => match f(&self.store, entry) {
                Ok(p) => {
                    if let Some((sp, _)) = self.store.dir.to_store_path(&p) {
                        self.allow(&sp);
                    }
                    Some(p)
                }
                Err(e) => {
                    eprintln!("warning: cannot resolve search path entry '{entry}': {e}");
                    None
                }
            },
            None => None,
        };
        self.search_resolved
            .borrow_mut()
            .insert(entry.to_string(), r.clone());
        r
    }

    pub fn base_env(&self) -> &Env {
        self.base_env.get().unwrap()
    }

    /// The names that are in scope everywhere.
    pub fn global_names(&self) -> impl Iterator<Item = &str> {
        self.globals.iter().map(Sym::as_str)
    }

    pub fn global(&self, name: &str) -> Option<Value> {
        let i = self.globals.iter().position(|s| s.as_str() == name)?;
        Some(self.base_env().slot(i))
    }

    // ---- positions and errors ----

    pub fn fmt_pos(&self, pos: Pos) -> String {
        let (file, line, col) = self.pos_info(pos);
        format!("{file}:{line}:{col}")
    }

    pub fn pos_info(&self, pos: Pos) -> (String, usize, usize) {
        let files = self.files.borrow();
        let Some((name, src)) = files.get(pos.file as usize) else {
            return ("«unknown»".into(), 0, 0);
        };
        let mut cache = self.line_starts.borrow_mut();
        let lines = cache.entry(pos.file).or_insert_with(|| {
            let src = src.text();
            let breaks = src.bytes().enumerate().filter(|(_, c)| *c == b'\n');
            LineStarts {
                starts: std::iter::once(0)
                    .chain(breaks.map(|(i, _)| i as u32 + 1))
                    .collect(),
                len: src.len() as u32,
            }
        });
        // A file that was changed meanwhile may be shorter.
        let offset = pos.offset.min(lines.len);
        let line = lines.starts.partition_point(|s| *s <= offset);
        let col = offset - lines.starts[line - 1] + 1;
        (name.clone(), line, col as usize)
    }

    /// Applies the `__overrides` attribute of a recursive set: each of its
    /// attributes replaces the one of the same name, in the set and in the
    /// scope its bindings see, or is added.
    fn apply_overrides(
        &self,
        def: &crate::compile::AttrsDef,
        env: &Env,
        entries: &mut Vec<(Sym, Value, Option<Pos>)>,
    ) -> R<()> {
        let key = &self.syms.overrides;
        // A dynamic attribute of this name is like any other.
        if def.names.find(key).is_none() {
            return Ok(());
        }
        let Some((_, v, _)) = entries.iter().find(|(k, ..)| k == key) else {
            return Ok(());
        };
        let v = v.clone();
        let ov = self.with_frame(self.force_attrs(&v), || {
            Frame::new("while evaluating the `__overrides` attribute", None)
        })?;
        for (k, x) in ov.iter() {
            if let Some(slot) = def.names.find(k) {
                env.set(slot, x.get());
            }
            let entry = (k.clone(), x.get(), ov.position(k));
            match entries.binary_search_by(|e| e.0.cmp(k)) {
                Ok(i) => entries[i] = entry,
                Err(i) => entries.insert(i, entry),
            }
        }
        Ok(())
    }

    /// Adds a frame to the trace of an error passing through.
    fn with_frame<T>(&self, r: R<T>, frame: impl FnOnce() -> Frame) -> R<T> {
        r.map_err(|mut e| {
            e.trace.push(frame());
            e
        })
    }

    /// Gives an error raised directly by the construct at `pos`, one that
    /// has no position and has passed no frame yet, that position.
    fn locate<T>(&self, r: R<T>, pos: Pos) -> R<T> {
        r.map_err(|mut e| {
            if e.pos.is_none() && e.trace.is_empty() {
                e.pos = Some(pos);
            }
            e
        })
    }

    // ---- parsing and import ----

    pub fn parse(&self, src: &str, file_name: &str, base_dir: &str) -> R<&'static Expr> {
        self.parse_scoped(src, file_name, base_dir, &[])
    }

    /// [`Eval::parse`] with the names `scope` in a scope in front of the
    /// globals.
    pub fn parse_scoped(
        &self,
        src: &str,
        file_name: &str,
        base_dir: &str,
        scope: &[&[Sym]],
    ) -> R<&'static Expr> {
        let ast = self.syntax_tree(src, file_name, base_dir, false)?;
        self.compile(ast, scope)
    }

    /// The parsed expression, as `nix-instantiate --parse` prints it.
    pub fn show_parsed(&self, src: &str, file_name: &str, base_dir: &str) -> R<String> {
        let ast = self.syntax_tree(src, file_name, base_dir, true)?;
        self.compile(ast.clone(), &[])?;
        crate::show::show(ast).map_err(|e| self.compile_error(e))
    }

    /// [`Eval::show_parsed`] of the file or directory `path`.
    pub fn show_parsed_file(&self, path: &str) -> R<String> {
        let path = self.import_path(path)?;
        let (src, dir) = self.import_source(&path)?;
        self.show_parsed(&src, &path, &dir)
    }

    /// The cache of syntax trees. A cached tree does not know which
    /// deprecated constructs it has.
    fn tree_cache(&self) -> Option<&crate::astcache::AstCache> {
        let lints = !self.opts.deprecations.is_empty() || !self.opts.literal_lints.is_empty();
        self.ast_cache.as_ref().filter(|_| !lints)
    }

    /// The syntax tree of `src`, with strings as written if `split` is set.
    pub(crate) fn syntax_tree(
        &self,
        src: &str,
        file_name: &str,
        base_dir: &str,
        split: bool,
    ) -> R<crate::ast::Ast> {
        let file = {
            let mut files = self.files.borrow_mut();
            files.push((file_name.to_string(), Source::Text(src.into())));
            (files.len() - 1) as u32
        };
        let cache = self.tree_cache().filter(|c| !split && c.wants(src));
        let key = cache.map(|_| {
            let home = std::env::var("HOME").unwrap_or_default();
            crate::astcache::AstCache::key(src, base_dir, &home)
        });
        let cached = cache.zip(key.as_deref()).and_then(|(c, k)| c.load(k, file));
        Ok(match cached {
            Some(ast) => ast,
            None => {
                let mut parser = Parser::new(src, file, base_dir);
                parser.split_strings = split;
                parser.pipe_operators = self.opts.experimental_features.contains("pipe-operators");
                let ast = parser.parse_file().map_err(|e| {
                    let mut err = EvalError::new(ErrKind::Other, e.msg);
                    err.pos = Some(Pos {
                        file,
                        offset: e.offset as u32,
                    });
                    Box::new(err)
                })?;
                let found: Vec<_> = parser
                    .deprecated
                    .iter()
                    .map(|&(d, offset)| {
                        (
                            d,
                            Pos {
                                file,
                                offset: offset as u32,
                            },
                        )
                    })
                    .collect();
                self.report_deprecated(&found)?;
                for (l, lit, offset) in &parser.lints {
                    let pos = Pos {
                        file,
                        offset: *offset as u32,
                    };
                    match self.opts.literal_lints.get(l) {
                        None => {}
                        Some(Lint::Warn) => {
                            let at = self.show_pos(pos, "       ");
                            eprintln!(
                                "warning: {} ({}){}",
                                l.message(lit, false),
                                l.setting(),
                                at.replace("\n     ", "\n       ")
                            )
                        }
                        Some(Lint::Error) => {
                            let mut e = EvalError::new(
                                ErrKind::Other,
                                format!("{} ({})", l.message(lit, true), l.setting()),
                            );
                            e.pos = Some(pos);
                            return Err(Box::new(e));
                        }
                    }
                }
                // The cache is also read where the feature is off.
                if let Some((c, k)) = cache.zip(key.as_deref())
                    && !parser.has_pipes
                {
                    c.store(k, &ast);
                }
                ast
            }
        })
    }

    /// Resolves the variables of `ast`, with the names `scope` in a scope in
    /// front of the globals.
    pub(crate) fn compile(&self, ast: crate::ast::Ast, scope: &[&[Sym]]) -> R<&'static Expr> {
        let mut compiler = Compiler::new(&self.globals).lint_rec_shadowing(
            self.opts
                .deprecations
                .contains_key(&Deprecation::RecShadowing),
        );
        for names in scope.iter().filter(|s| !s.is_empty()) {
            compiler = compiler.with_scope(names.iter().cloned());
        }
        let e = compiler.compile(ast).map_err(|e| self.compile_error(e))?;
        self.report_deprecated(&compiler.deprecated.take())?;
        Ok(if self.vm { crate::vm::lower(e) } else { e })
    }

    fn compile_error(&self, e: crate::compile::CompileError) -> Box<EvalError> {
        let msg = match e.prev {
            Some(p) => format!("{} at {}", e.msg, self.fmt_pos(p)),
            None => e.msg,
        };
        let mut err = EvalError::new(ErrKind::Other, msg);
        err.pos = Some(e.pos);
        err.hint = e.hint;
        Box::new(err)
    }

    /// Warns about, or fails on, the deprecated constructs `found`, as
    /// `deprecation-warnings` and `deprecation-errors` say.
    fn report_deprecated(&self, found: &[(Deprecation, Pos)]) -> R<()> {
        for &(d, pos) in found {
            match self.opts.deprecations.get(&d) {
                None => {}
                Some(Lint::Warn) => eprintln!(
                    "warning: {} [{}]\n       at {}",
                    d.message(),
                    d.name(),
                    self.fmt_pos(pos)
                ),
                Some(Lint::Error) => {
                    let mut e = EvalError::new(ErrKind::Other, d.message());
                    e.pos = Some(pos);
                    e.hint = Some(format!(
                        "Remove '{}' from deprecation-errors to accept it.",
                        d.name()
                    ));
                    return Err(Box::new(e));
                }
            }
        }
        Ok(())
    }

    pub fn eval_string(&self, src: &str, base_dir: &str) -> R<Value> {
        let e = self.parse(src, "«string»", base_dir)?;
        self.eval(e, &self.base_env().clone())
    }

    /// Forgets the files imported so far, so that the next import reads them
    /// again.
    pub fn reset_file_cache(&self) {
        self.import_cache.borrow_mut().clear();
        self.import_dirs.borrow_mut().clear();
        self.path_cache.borrow_mut().clear();
    }

    pub fn import(&self, path: &str) -> R<Value> {
        let path = self.import_path(path)?;
        let name = self.path_display(&path);
        // Files reached through symlinks share one cache entry, as in Nix.
        let host = match crate::parser::real_path(&path) {
            p if p.starts_with("/__corepkgs__/") => p.into(),
            p => self.host_path(p, true)?,
        };
        let (key, meta) = match self.without_links(&host) {
            Some((real, meta)) => (real.to_string_lossy().into_owned(), Some(meta)),
            None => (path.clone(), None),
        };
        if let Some(v) = self.import_cache.borrow().get(&key) {
            return Ok(v.clone());
        }
        let e = self.compile(self.file_tree(&path, &name, &key, meta)?, &[])?;
        let v = self.eval(e, &self.base_env().clone())?;
        self.import_cache.borrow_mut().insert(key, v.clone());
        Ok(v)
    }

    /// The file at `path` without the links on the way to it.
    fn without_links(&self, path: &Path) -> Option<(PathBuf, std::fs::Metadata)> {
        let meta = std::fs::symlink_metadata(path).ok()?;
        let (Some(dir), Some(name), false) = (path.parent(), path.file_name(), meta.is_symlink())
        else {
            let real = std::fs::canonicalize(path).ok()?;
            let meta = std::fs::metadata(&real).ok()?;
            return Some((real, meta));
        };
        if let Some(real) = self.import_dirs.borrow().get(dir) {
            return Some((real.join(name), meta));
        }
        let real = std::fs::canonicalize(dir).ok()?;
        let file = real.join(name);
        self.import_dirs.borrow_mut().insert(dir.into(), real);
        Some((file, meta))
    }

    /// The syntax tree of the file at `path`, which `meta` describes and
    /// which is `key` without links.
    fn file_tree(
        &self,
        path: &str,
        name: &str,
        key: &str,
        meta: Option<std::fs::Metadata>,
    ) -> R<crate::ast::Ast> {
        // A pipe gives its text once, and what comes with cranix is no file.
        let meta = meta.filter(|m| m.is_file() && !key.starts_with("/__corepkgs__/"));
        let file = self.files.borrow().len();
        let dir = source_dir(crate::parser::real_path(path));
        let home = std::env::var("HOME").unwrap_or_default();
        let known = self
            .tree_cache()
            .zip(meta.as_ref())
            .and_then(|(c, m)| Some((c, crate::astcache::AstCache::file_key(key, m, dir, &home)?)));
        if let Some((c, k)) = &known
            && let Some(ast) = c.load(k, file as u32)
        {
            let src = Source::File(key.into());
            self.files.borrow_mut().push((name.to_string(), src));
            return Ok(ast);
        }
        let (src, dir) = self.import_source(path)?;
        let ast = self.syntax_tree(&src, name, &dir, false)?;
        if let Some((c, k)) = known {
            c.link(&crate::astcache::AstCache::key(&src, &dir, &home), &k);
        }
        drop(src);
        if meta.is_some()
            && let Some((_, src)) = self.files.borrow_mut().get_mut(file)
        {
            *src = Source::File(key.into());
        }
        Ok(ast)
    }

    /// Evaluates the file at `path` with the attributes of `scope` as
    /// variables in front of the builtins.
    pub fn scoped_import(&self, path: &str, scope: &Attrs) -> R<Value> {
        let path = self.import_path(path)?;
        let name = self.path_display(&path);
        let (src, dir) = self.import_source(&path)?;
        let names: Vec<Sym> = scope.iter().map(|(k, _)| k.clone()).collect();
        let e = self.parse_scoped(&src, &name, &dir, &[&names])?;
        // An empty scope adds no compile-time scope (see `parse_scoped`),
        // so it must not add an environment either.
        let env = if names.is_empty() {
            self.base_env().clone()
        } else {
            Env::new(
                Some(self.base_env().clone()),
                scope.iter().map(|(_, v)| v.get()).collect(),
            )
        };
        self.eval(e, &env)
    }

    /// Imports `path`, whose expression has to be a set, as that of a
    /// `flake.nix`.
    pub fn import_set(&self, path: &str) -> R<Value> {
        let (src, dir) = self.import_source(path)?;
        let e = self.parse(&src, path, &dir)?;
        let e = match e {
            Expr::Code(c) => c.source(),
            e => e,
        };
        if !matches!(e, Expr::Attrs(_)) {
            return err(format!("file '{path}' must be an attribute set"));
        }
        self.import(path)
    }

    /// Forces `v` if that takes no computation: it is a literal set, list
    /// or function. Nix reads the parts of a `flake.nix` that it needs
    /// before the inputs are there this way; others stay thunks.
    pub fn force_trivial(&self, v: &Value) -> R<Value> {
        let Value::Thunk(t) = v else {
            return Ok(v.clone());
        };
        if let Some((e, _)) = t.pending() {
            let e = match e {
                Expr::Code(c) => c.source(),
                e => e,
            };
            let trivial = match e {
                Expr::Attrs(a) => a.dynamics.is_empty(),
                Expr::Const(_) | Expr::List(_) | Expr::Lambda(_) => true,
                // Another name of a value that has one already.
                Expr::Local { .. } => true,
                _ => false,
            };
            if !trivial {
                return Ok(v.clone());
            }
        }
        self.force(v)
    }

    /// The file to import: a directory names its `default.nix`. A search
    /// path value is reported as the accessor shows it and is never read
    /// from the host.
    fn import_path(&self, path: &str) -> R<String> {
        if let Some((label, shown, real)) = crate::parser::search_path_parts(path) {
            if real == "/__corepkgs__" {
                // The accessor root is a directory, and has no default.nix.
                let file = format!("{label}{}/default.nix>", shown.trim_end_matches('/'));
                return err(format!("file '{file}' does not exist"));
            }
            if !crate::parser::has_file(real) {
                return err(format!(
                    "path '{}' does not exist",
                    crate::parser::shown_form(path)
                        .unwrap_or_else(|| crate::parser::displayed_path(path).to_string())
                ));
            }
            return Ok(path.to_string());
        }
        let path = canon_path(path);
        if self.host_path(&path, true)?.is_dir() {
            Ok(format!("{path}/default.nix"))
        } else {
            Ok(path)
        }
    }

    /// The text of a file to import and the directory it is in.
    fn import_source(&self, path: &str) -> R<(String, String)> {
        // A search path value reads the file behind it.
        let path = crate::parser::real_path(path);
        let src = match path
            .strip_prefix("/__corepkgs__/")
            .and_then(crate::builtins::corepkg)
        {
            Some(s) => s.to_string(),
            None => {
                let real = self.host_path(path, true)?;
                std::fs::read_to_string(&real).or_else(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => err(format!("path '{path}' does not exist")),
                    _ => err(format!("reading '{path}': {e}")),
                })?
            }
        };
        Ok((src, source_dir(path).to_string()))
    }

    // ---- core evaluation ----

    /// Creates a lazy value for `e` in `env`. `filled` says whether slots
    /// of `env` itself may be read already.
    fn lazy(&self, e: &'static Expr, env: &Env, filled: bool) -> Value {
        match e {
            Expr::Const(v) => v.clone(),
            Expr::Lambda(def) => Value::lambda(def, env.clone()),
            Expr::Local { up, idx } if *up > 0 || filled => lookup(env, *up).alias(*idx as usize),
            _ => Value::lazy(e, env.clone()),
        }
    }

    /// Forces slot `i` of `en` and stores the result in the slot, so the
    /// slot no longer keeps the thunk's allocation alive.
    pub(crate) fn force_slot(&self, en: &Env, i: usize) -> R<Value> {
        // SAFETY: `en` keeps the slot.
        unsafe { self.force_place(en.place(i)) }
    }

    /// Forces a set entry or list item and stores the result in it, so it
    /// no longer keeps the thunk's allocation alive.
    pub(crate) fn force_item(&self, it: &Item) -> R<Value> {
        // SAFETY: whoever lends `it` keeps the set or list it is in.
        unsafe { self.force_place(it.place()) }
    }

    /// Forces the value at `at` and stores the result there.
    ///
    /// # Safety
    /// `at` is an item or a slot, and stays one during the call.
    unsafe fn force_place(&self, at: *mut Value) -> R<Value> {
        // SAFETY: no reference to the value at `at` is held while evaluator
        // code runs, which may read and write it.
        unsafe {
            let v = match &*at {
                Value::Lazy(..) | Value::LazyAttr(..) => {
                    self.count_step()?;
                    crate::stack::check()?;
                    let waiting = std::ptr::replace(at, Value::Busy);
                    let r = match &waiting {
                        Value::Lazy(code, env) => self.eval(code.expr(), env),
                        Value::LazyAttr(map, name) => self.map_attr(&map.call(), name),
                        _ => unreachable!(),
                    };
                    // A reader in the meantime left a thunk to complete.
                    let shared = match &*at {
                        Value::Thunk(t) if t.is_blackhole() => Some(t.clone()),
                        _ => None,
                    };
                    let now = match (&r, shared) {
                        (Ok(v), Some(t)) => {
                            t.put(ThunkState::Done(v.clone()));
                            match v {
                                Value::List(_) => Value::Thunk(t),
                                v => v.clone(),
                            }
                        }
                        (Ok(v @ Value::List(_)), None) => {
                            waiting.variable().unwrap_or_else(|| v.clone())
                        }
                        (Ok(v), None) => v.clone(),
                        (Err(_), Some(t)) => {
                            t.put(waiting.state());
                            Value::Thunk(t)
                        }
                        (Err(_), None) => waiting,
                    };
                    drop(std::ptr::replace(at, now));
                    return r;
                }
                Value::Busy => return err("infinite recursion encountered"),
                Value::Thunk(t) => t.clone(),
                v => return Ok(v.clone()),
            };
            let r = self.force_thunk(&v)?;
            // The thunk tells printing that its places are one list. `v` and
            // the place refer to it in any case.
            if matches!(r, Value::List(_)) && v.refs() > 2 {
                return Ok(r);
            }
            drop(std::ptr::replace(at, r.clone()));
            Ok(r)
        }
    }

    /// Forces a value, or a set entry or list item, which then keeps the
    /// result.
    #[inline]
    pub fn force<V: Force + ?Sized>(&self, v: &V) -> R<Value> {
        v.force_in(self)
    }

    fn force_value(&self, v: &Value) -> R<Value> {
        match v {
            Value::Thunk(t) => self.force_thunk(t),
            Value::Lazy(code, env) => {
                self.count_step()?;
                crate::stack::check()?;
                self.eval(code.expr(), env)
            }
            Value::LazyAttr(map, name) => {
                self.count_step()?;
                crate::stack::check()?;
                self.map_attr(&map.call(), name)
            }
            v => Ok(v.clone()),
        }
    }

    /// Limits evaluation to `steps` more steps, and stops it early when
    /// `stop` returns `true`. Used to evaluate untrusted input such as
    /// fuzzer output.
    pub fn limit(&self, steps: u64, stop: Option<fn() -> bool>) {
        self.steps_left.set(steps);
        self.stop.set(stop);
    }

    #[inline]
    pub(crate) fn count_step(&self) -> R<()> {
        let n = self.steps_left.get();
        if n == u64::MAX {
            return Ok(());
        }
        if self.stop.get().is_some_and(|f| f()) {
            return crate::error::err_kind(ErrKind::Interrupted, cranix_store::interrupt::MESSAGE);
        }
        if n == 0 {
            return err("evaluation limit reached");
        }
        self.steps_left.set(n - 1);
        Ok(())
    }

    /// Applies the function of a `mapAttrs` to the attribute `name`.
    fn map_attr(&self, call: &MapCall, name: &Sym) -> R<Value> {
        let (f, set) = &**call;
        let x = set.get(name).expect("an attribute of the mapped set");
        let f = self.force(f)?;
        self.call2(&f, name.as_value(), x)
    }

    fn force_thunk(&self, t: &ThunkRef) -> R<Value> {
        if let Some(v) = t.peek() {
            return Ok(v);
        }
        self.count_step()?;
        crate::stack::check()?;
        let st = t.take();
        let r = match &st {
            ThunkState::Pending(e, env) => self.eval(e, env),
            ThunkState::App(f, x) => self.force(&**f).and_then(|f| self.call(&f, x.clone())),
            ThunkState::AttrApp(app) => {
                let (f, name, x) = &**app;
                self.force(&**f)
                    .and_then(|f| self.call2(&f, name.as_value(), x.clone()))
            }
            ThunkState::MapAttr(call, name) => self.map_attr(call, name),
            ThunkState::Native(f) => f(self).and_then(|v| self.force(&v)),
            ThunkState::Blackhole => {
                return err("infinite recursion encountered");
            }
            ThunkState::Done(_) => unreachable!(),
        };
        match r {
            Ok(v) => {
                t.put(ThunkState::Done(v.clone()));
                Ok(v)
            }
            Err(e) => {
                t.put(st);
                Err(e)
            }
        }
    }

    pub fn eval(&self, e: &'static Expr, env: &Env) -> R<Value> {
        match e {
            Expr::Const(v) => Ok(v.clone()),
            Expr::Local { up, idx } => self.force_slot(lookup(env, *up), *idx as usize),
            Expr::WithVar { name, at, pos } => {
                let mut cur = Some(env);
                while let Some(en) = cur {
                    if let Some(attrs) = en.with_attrs() {
                        let a = self.force_attrs(&attrs)?;
                        if let Some(v) = a.get_hinted(name, at) {
                            return self.force_item(v);
                        }
                    }
                    cur = en.parent();
                }
                self.undefined_with_var(name, *pos, env)
            }
            Expr::Select {
                e,
                path,
                default,
                pos,
            } => {
                let v = self.eval(e, env)?;
                self.select(v, path, *default, env, *pos)
            }
            Expr::HasAttr { e, path } => {
                let v = self.eval(e, env)?;
                self.has_attr(v, path, env)
            }
            Expr::Attrs(def) => self.make_attrs(def, env),
            Expr::Let { slots, body } => self.eval(body, &self.let_env(slots, env)),
            Expr::List(items) => Ok(self.make_list(items, env)),
            Expr::Lambda(def) => Ok(Value::lambda(def, env.clone())),
            Expr::App { f, args, pos } => {
                let mut fv = self.eval(f, env)?;
                for a in args.iter() {
                    let arg = self.lazy(a, env, true);
                    fv = self.locate(self.call_at(&fv, arg, Some(*pos)), *pos)?;
                }
                Ok(fv)
            }
            Expr::With { attrs, body } => self.eval(body, &self.with_env(attrs, env)),
            Expr::If { c, t, e, pos } => {
                let cv = self.with_frame(self.eval(c, env), || Self::cond_frame(*pos))?;
                if self.if_cond(cv, *pos)? {
                    self.eval(t, env)
                } else {
                    self.eval(e, env)
                }
            }
            Expr::Assert { c, body, pos } => {
                let cv = self.with_frame(self.eval(c, env), || self.assert_frame(*pos))?;
                self.assert_check(cv, *pos)?;
                self.eval(body, env)
            }
            Expr::BinOp {
                op,
                l,
                r,
                pos,
                left,
            } => self
                .binop(*op, l, r, env, *left, *pos)
                .map_err(|e| binop_error(e, *op, *pos)),
            Expr::Not(e, pos) => {
                let v = self.eval(e, env)?;
                self.not(v, *pos)
            }
            Expr::Neg(e, pos) => {
                let v = self.eval(e, env)?;
                self.neg(v, *pos)
            }
            Expr::Concat { parts, path, pos } => {
                if *path {
                    let mut s = match self.eval(parts[0], env)? {
                        Value::Str(s) => s.s.to_string(),
                        _ => unreachable!(),
                    };
                    for p in &parts[1..] {
                        let v = self.eval(p, env)?;
                        self.path_part(&mut s, &v, *pos)?;
                    }
                    return Ok(Value::Path(canon_path(&s).into()));
                }
                let mut s = String::new();
                let mut ctx = Context::new();
                for p in parts.iter() {
                    let v = self.eval(p, env)?;
                    self.str_part(&mut s, &mut ctx, &v, *pos)?;
                }
                Ok(Value::str_ctx(s, ctx))
            }
            Expr::CurPos(pos) => Ok(self.pos_value(*pos)),
            Expr::Code(chunk) => self.run(chunk, env),
        }
    }

    // ---- operations shared by the tree walker and the VM ----

    pub(crate) fn select(
        &self,
        mut v: Value,
        path: &[Key],
        default: Option<&'static Expr>,
        env: &Env,
        pos: Pos,
    ) -> R<Value> {
        for k in path {
            let made;
            let (k, at) = match k {
                Key::Static(name, at) => (name, at),
                Key::Dynamic(e) => {
                    made = (self.dynamic_key(e, env)?, Cell::new(0));
                    (&made.0, &made.1)
                }
            };
            match v {
                Value::Attrs(a) => {
                    match a.get_hinted(k, at) {
                        Some(x) => {
                            // A black hole reached here means the attribute
                            // depends on itself, so point at the selection.
                            let r = self.locate(self.force_item(x), pos);
                            v = self.with_frame(r, || {
                                Frame::new(
                                    format!("while evaluating the attribute '{k}'"),
                                    Some(pos),
                                )
                            })?;
                        }
                        None => {
                            if let Some(d) = default {
                                return self.eval(d, env);
                            }
                            let hint = crate::error::did_you_mean(
                                k.as_str(),
                                a.iter().map(|(s, _)| s.as_str()),
                            );
                            return err_hint(Some(pos), format!("attribute '{k}' missing"), hint);
                        }
                    }
                }
                v => {
                    if let Some(d) = default {
                        return self.eval(d, env);
                    }
                    return err_at(
                        pos,
                        format!(
                            "expected a set but found {} while selecting the attribute '{k}': {}",
                            v.describe(),
                            self.preview(&v)
                        ),
                    );
                }
            }
        }
        Ok(v)
    }

    pub(crate) fn has_attr(&self, mut v: Value, path: &[Key], env: &Env) -> R<Value> {
        // Each path element is forced only when the next one is looked up
        // in it, so the value at the end of the path stays lazy.
        for (i, k) in path.iter().enumerate() {
            let made;
            let (k, at) = match k {
                Key::Static(name, at) => (name, at),
                Key::Dynamic(e) => {
                    made = (self.dynamic_key(e, env)?, Cell::new(0));
                    (&made.0, &made.1)
                }
            };
            let Value::Attrs(a) = v else {
                return Ok(Value::Bool(false));
            };
            v = match a.get_hinted(k, at) {
                Some(_) if i + 1 == path.len() => return Ok(Value::Bool(true)),
                Some(x) => self.force_item(x)?,
                None => return Ok(Value::Bool(false)),
            };
        }
        Ok(Value::Bool(true))
    }

    pub(crate) fn make_attrs(&self, def: &'static AttrsDef, env: &Env) -> R<Value> {
        let env2 = if def.new_env {
            let n = def.slots.len();
            let en = Env::empty(env.clone(), n);
            for (i, s) in def.slots.iter().enumerate() {
                let v = if def.rec {
                    self.lazy(s, &en, false)
                } else {
                    self.lazy(s, env, true)
                };
                en.set(i, v);
            }
            en
        } else {
            env.clone()
        };
        let lazy = |e: &'static Expr| self.lazy(e, &env2, true);
        if def.dynamics.is_empty() && !(def.rec && def.names.find(&self.syms.overrides).is_some()) {
            let item = |i: usize| Item::new(lazy(def.statics[i]));
            return Ok(Value::Attrs(Attrs::build(def.names.clone(), item)));
        }
        let names = def.names.list().iter().enumerate();
        let mut entries: Vec<(Sym, Value, Option<Pos>)> = names
            .map(|(i, k)| (k.clone(), lazy(def.statics[i]), def.names.position(i)))
            .collect();
        for (k, v, pos) in def.dynamics.iter() {
            let kv = self.eval(k, &env2)?;
            if let Value::Null = kv {
                continue;
            }
            let ks = Sym::new(&self.force_str(&kv)?.s);
            entries.push((ks, lazy(v), Some(*pos)));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some(w) = entries.windows(2).find(|w| w[0].0 == w[1].0) {
            return err(format!("dynamic attribute '{}' already defined", w[0].0));
        }
        if def.rec {
            self.apply_overrides(def, &env2, &mut entries)?;
        }
        Ok(Value::Attrs(Attrs::from_defined(entries)))
    }

    pub(crate) fn let_env(&self, slots: &'static [&'static Expr], env: &Env) -> Env {
        let en = Env::empty(env.clone(), slots.len());
        for (i, s) in slots.iter().enumerate() {
            en.set(i, self.lazy(s, &en, false));
        }
        en
    }

    pub(crate) fn with_env(&self, attrs: &'static Expr, env: &Env) -> Env {
        Env::with(env.clone(), self.lazy(attrs, env, true))
    }

    pub(crate) fn make_list(&self, items: &'static [&'static Expr], env: &Env) -> Value {
        Value::list(items.iter().map(|i| self.lazy(i, env, true)).collect())
    }

    pub(crate) fn closure(&self, def: &'static LambdaDef, env: &Env) -> Value {
        Value::lambda(def, env.clone())
    }

    pub(crate) fn lazy_arg(&self, e: &'static Expr, env: &Env) -> Value {
        self.lazy(e, env, true)
    }

    pub(crate) fn cond_frame(pos: Pos) -> Frame {
        Frame::detail("while evaluating a branch condition", Some(pos))
    }

    pub(crate) fn assert_frame(&self, pos: Pos) -> Frame {
        Frame::detail(
            format!(
                "while evaluating the condition of the assertion '{}'",
                self.assert_text(pos)
            ),
            Some(pos),
        )
    }

    /// The error for `v` in a place that takes `what`, which `frame` names.
    fn expected<T>(&self, what: &str, v: &Value, frame: Frame) -> R<T> {
        let found = v.describe();
        let mut e = EvalError::new(
            ErrKind::Other,
            format!("expected {what} but found {found}: {}", self.preview(v)),
        );
        e.trace.push(frame);
        Err(Box::new(e))
    }

    pub(crate) fn add_frame<T>(&self, r: R<T>, frame: impl FnOnce() -> Frame) -> R<T> {
        self.with_frame(r, frame)
    }

    pub(crate) fn locate_at<T>(&self, r: R<T>, pos: Pos) -> R<T> {
        self.locate(r, pos)
    }

    pub(crate) fn if_cond(&self, v: Value, pos: Pos) -> R<bool> {
        match v {
            Value::Bool(b) => Ok(b),
            v => self.expected(
                "a Boolean",
                &v,
                Frame::new("while evaluating a branch condition", Some(pos)),
            ),
        }
    }

    pub(crate) fn assert_check(&self, v: Value, pos: Pos) -> R<()> {
        match v {
            Value::Bool(true) => Ok(()),
            Value::Bool(false) => {
                let mut e = EvalError::new(
                    ErrKind::Assert,
                    format!("assertion '{}' failed", self.assert_text(pos)),
                );
                e.pos = Some(pos);
                Err(Box::new(e))
            }
            v => self.expected(
                "a Boolean",
                &v,
                Frame {
                    detail: false,
                    ..self.assert_frame(pos)
                },
            ),
        }
    }

    pub(crate) fn not(&self, v: Value, pos: Pos) -> R<Value> {
        match v {
            Value::Bool(b) => Ok(Value::Bool(!b)),
            v => self.expected(
                "a Boolean",
                &v,
                Frame::new("in the argument of the not operator", Some(pos)),
            ),
        }
    }

    pub(crate) fn neg(&self, v: Value, pos: Pos) -> R<Value> {
        match v {
            Value::Int(n) => n
                .checked_neg()
                .map(Value::Int)
                .ok_or(())
                .or_else(|_| err_at(pos, format!("integer overflow in subtracting 0 - {n}"))),
            // `0 - f` in Nix, so there is no negative zero.
            Value::Float(f) => Ok(Value::Float(0.0 - f)),
            v => err_at(
                pos,
                format!("cannot negate {}: {}", v.describe(), self.preview(&v)),
            ),
        }
    }

    pub(crate) fn path_part(&self, s: &mut String, v: &Value, pos: Pos) -> R<()> {
        let mut ctx = Context::new();
        let o = CoerceOpts {
            more: false,
            copy: false,
        };
        self.locate(self.append_string(s, v, &o, &mut ctx), pos)?;
        if !ctx.is_empty() {
            return err_at(
                pos,
                "a string that refers to a store path cannot be appended to a path",
            );
        }
        Ok(())
    }

    pub(crate) fn str_part(&self, s: &mut String, ctx: &mut Context, v: &Value, pos: Pos) -> R<()> {
        let o = CoerceOpts {
            more: false,
            copy: true,
        };
        self.locate(self.append_string(s, v, &o, ctx), pos)
    }

    /// Checks an operand of `&&`, `||` or `->`.
    pub(crate) fn bool_operand(&self, v: Value, side: &str, op: BinOp, pos: Pos) -> R<bool> {
        match v {
            Value::Bool(b) => Ok(b),
            v => self.expected("a Boolean", &v, operand_frame(side, op, pos)),
        }
    }

    /// A position as `{ file, line, column }`, or null like Nix when the
    /// code is not from a file (`--expr`, stdin, the REPL).
    pub fn pos_value(&self, pos: Pos) -> Value {
        let (file, line, col) = self.pos_info(pos);
        // Nix's own files have a path, unlike other text.
        let file = file.strip_prefix("«nix-internal»").unwrap_or(&file);
        if file.starts_with('«') {
            return Value::Null;
        }
        Value::attrs(Attrs::from_unsorted(vec![
            (self.syms.file.clone(), Value::str(file)),
            (self.syms.line.clone(), Value::Int(line as i64)),
            (self.syms.column.clone(), Value::Int(col as i64)),
        ]))
    }

    fn dynamic_key(&self, e: &'static Expr, env: &Env) -> R<Sym> {
        let v = self.eval(e, env)?;
        Ok(Sym::new(&self.force_str(&v)?.s))
    }

    /// Evaluates an operand of `&&`, `||` or `->`.
    fn eval_bool(&self, e: &'static Expr, env: &Env, side: &str, op: BinOp, pos: Pos) -> R<bool> {
        let v = self.eval(e, env)?;
        self.bool_operand(v, side, op, pos)
    }

    /// Source text of the condition of the `assert` at `pos`.
    pub fn assert_text(&self, pos: Pos) -> String {
        let files = self.files.borrow();
        let Some((_, src)) = files.get(pos.file as usize) else {
            return String::new();
        };
        crate::parser::assert_condition(&src.text(), pos.offset as usize).unwrap_or_default()
    }

    /// Error for a variable that neither the static scope nor any `with`
    /// in `env` binds, suggesting names from those `with` sets.
    fn undefined_with_var(&self, name: &Sym, pos: Pos, env: &Env) -> R<Value> {
        let mut names: Vec<Sym> = Vec::new();
        let mut cur = Some(env);
        while let Some(en) = cur {
            if let Some(attrs) = en.with_attrs()
                && let Ok(a) = self.force_attrs(&attrs)
            {
                names.extend(a.iter().map(|(k, _)| k.clone()));
            }
            cur = en.parent();
        }
        let hint = crate::error::did_you_mean(name.as_str(), names.iter().map(|s| s.as_str()));
        err_hint(Some(pos), format!("undefined variable '{name}'"), hint)
    }

    // ---- function application ----

    pub fn call(&self, f: &Value, arg: Value) -> R<Value> {
        self.call_at(f, arg, None)
    }

    /// Applies `f` to `arg`; `site` is the position of the application in
    /// the source, if there is one.
    pub fn call_at(&self, f: &Value, arg: Value, site: Option<Pos>) -> R<Value> {
        // A function of one variable evaluates its argument in its scope,
        // and one with a set pattern right away. Others may use it twice.
        let arg = match f {
            Value::Lambda(..) => arg,
            _ => arg.shared(),
        };
        match f {
            Value::Lambda(def, scope) => {
                let def = def.get();
                let r = self.call_lambda(def, scope, arg, site);
                r.map_err(|mut e| {
                    e.trace.push(Frame::detail(
                        format!("while calling {}", Self::fn_name(def)),
                        Some(def.pos),
                    ));
                    if site.is_some() {
                        e.trace.push(Frame::detail("from call site", site));
                    }
                    e
                })
            }
            Value::PrimOp(app) => {
                let (op, given) = (app.op(), app.args());
                if given.len() + 1 == op.arity {
                    let mut args = [const { Value::Null }; PrimOp::MAX_ARITY];
                    args[..given.len()].clone_from_slice(given);
                    args[given.len()] = arg;
                    self.profile_enter(Func::Primop(op.name, site));
                    let r = (op.f)(self, &args[..op.arity]);
                    self.profile_leave();
                    self.with_frame(r, || {
                        Frame::new(format!("while calling the '{}' builtin", op.name), site)
                    })
                } else {
                    Ok(Value::PrimOp(app.with(arg)))
                }
            }
            Value::Attrs(a) => match a.get(&self.syms.functor) {
                Some(fun) => {
                    let fun = self.force(&fun)?;
                    let g = self.call_at(&fun, f.clone(), site)?;
                    self.call_at(&g, arg, site)
                }
                None => err(format!(
                    "attempt to call something which is not a function but a set: {}",
                    self.preview(f)
                )),
            },
            Value::Thunk(_) | Value::Lazy(..) | Value::LazyAttr(..) => {
                let f = self.force(f)?;
                self.call_at(&f, arg, site)
            }
            v => err(format!(
                "attempt to call something which is not a function but {}: {}",
                v.describe(),
                self.preview(v)
            )),
        }
    }

    pub fn call2(&self, f: &Value, a: Value, b: Value) -> R<Value> {
        let g = self.call(f, a)?;
        self.call(&g, b)
    }

    fn fn_name(def: &LambdaDef) -> String {
        match &def.name {
            Some(n) => format!("'{n}'"),
            None => "anonymous lambda".to_string(),
        }
    }

    fn call_lambda(
        &self,
        def: &'static LambdaDef,
        scope: &Env,
        arg: Value,
        site: Option<Pos>,
    ) -> R<Value> {
        let d = self.depth.get();
        if d >= self.opts.max_call_depth {
            return crate::error::err_kind(
                crate::error::ErrKind::Overflow,
                "stack overflow; max-call-depth exceeded",
            );
        }
        self.count_step()?;
        crate::stack::check()?;
        self.depth.set(d + 1);
        self.profile_enter(Func::Lambda(def, site));
        let r = self.call_lambda_inner(def, scope, arg, site);
        self.profile_leave();
        self.depth.set(d);
        r
    }

    /// Profiles this evaluation, writing the profile to `file` when the
    /// evaluator is dropped; `hz` is the sampling rate. The file is
    /// created now, so that a file that cannot be written is reported
    /// before the evaluation starts.
    pub fn start_profiler(&self, hz: u64, file: &str) -> Result<(), String> {
        let out = std::fs::File::create(file).map_err(|e| {
            let e = e.to_string();
            let why = e.split(" (os error").next().unwrap_or(&e);
            format!("opening file \"{file}\": {why}")
        })?;
        *self.profiler.borrow_mut() = Some((crate::profiler::Profiler::new(hz), out));
        self.profiling.set(true);
        Ok(())
    }

    fn profile_enter(&self, f: Func) {
        if self.profiling.get()
            && let Some((p, _)) = self.profiler.borrow_mut().as_mut()
        {
            // A frame is named by where the function is called from, or
            // by where it is defined when there is no call site.
            p.enter(f, |f| match f {
                Func::Primop(name, site) => match site {
                    Some(s) => format!("{}:primop {name}", self.fmt_pos(s)),
                    None => format!("primop {name}"),
                },
                Func::Lambda(def, site) => {
                    let pos = self.fmt_pos(site.unwrap_or(def.pos));
                    match &def.name {
                        Some(n) => format!("{pos}:{n}"),
                        None => pos,
                    }
                }
            });
        }
    }

    fn profile_leave(&self) {
        if self.profiling.get()
            && let Some((p, _)) = self.profiler.borrow_mut().as_mut()
        {
            p.leave();
        }
    }

    /// An error in matching the argument of a call to the function `def`:
    /// raised at the function, with the call site in the trace.
    fn arg_error<T>(
        &self,
        def: &LambdaDef,
        site: Option<Pos>,
        msg: String,
        hint: Option<String>,
    ) -> R<T> {
        let mut e = EvalError::new(ErrKind::Other, msg);
        e.pos = Some(def.pos);
        e.hint = hint;
        if site.is_some() {
            e.trace.push(Frame::new("from call site", site));
        }
        Err(Box::new(e))
    }

    fn call_lambda_inner(
        &self,
        def: &'static LambdaDef,
        scope: &Env,
        arg: Value,
        site: Option<Pos>,
    ) -> R<Value> {
        let Some(formals) = &def.formals else {
            let en = Env::one(scope.clone(), arg);
            return self.eval(def.body, &en);
        };
        let name = || match &def.name {
            Some(n) => format!("function '{n}'"),
            None => "function 'anonymous lambda'".to_string(),
        };
        let mut attrs = match self.force(&arg) {
            Ok(Value::Attrs(a)) => a,
            r => {
                let r = match r {
                    Ok(v) => err(format!(
                        "{} called with {} but expects a set: {}",
                        name(),
                        v.describe(),
                        self.preview(&v)
                    )),
                    Err(e) => Err(e),
                };
                return r.map_err(|mut e| {
                    e.trace.push(Frame::new(
                        "while evaluating the value passed for the lambda argument",
                        Some(def.pos),
                    ));
                    if site.is_some() {
                        e.trace.push(Frame::new("from call site", site));
                    }
                    e
                });
            }
        };
        drop(arg);
        let (count, whole) = (attrs.len(), def.arg.is_some().then(|| attrs.clone()));
        let en = Env::empty(scope.clone(), def.n_slots);
        let mut matched = 0;
        for (i, (fname, default)) in formals.entries.iter().enumerate() {
            match attrs.take(fname) {
                Some(v) => {
                    matched += 1;
                    en.set(i, v.unthunked());
                }
                None => match default {
                    Some(d) => en.set(i, self.lazy(d, &en, false)),
                    None => {
                        // Only names the function does not take can be misspellings.
                        let passed: Vec<&str> = attrs
                            .iter()
                            .map(|(k, _)| k.as_str())
                            .filter(|k| !formals.entries.iter().any(|(n, _)| n.as_str() == *k))
                            .collect();
                        let hint =
                            crate::error::close_matches(fname.as_str(), passed.iter().copied())
                                .first()
                                .map(|p| {
                                    format!("Did you mean to pass '{fname}' instead of '{p}'?")
                                });
                        return self.arg_error(
                            def,
                            site,
                            format!("{} called without required argument '{fname}'", name()),
                            hint,
                        );
                    }
                },
            }
        }
        if !formals.ellipsis && matched != count {
            let extra = attrs
                .iter()
                .find(|(k, _)| !formals.entries.iter().any(|(n, _)| n == *k))
                .unwrap();
            let valid: Vec<&str> = formals.entries.iter().map(|(n, _)| n.as_str()).collect();
            let hint =
                crate::error::did_you_mean(extra.0.as_str(), valid.iter().copied()).or_else(|| {
                    Some(match valid.len() {
                        0 => "The function takes no arguments.".to_string(),
                        _ => format!("The function accepts {}.", crate::error::and_list(&valid)),
                    })
                });
            return self.arg_error(
                def,
                site,
                format!("{} called with unexpected argument '{}'", name(), extra.0),
                hint,
            );
        }
        if let Some(whole) = whole {
            en.set(def.n_slots - 1, Value::Attrs(whole));
        }
        self.eval(def.body, &en)
    }

    // ---- typed forcing ----

    pub fn force_attrs(&self, v: &(impl Force + ?Sized)) -> R<Attrs> {
        match self.force(v)? {
            Value::Attrs(a) => Ok(a),
            v => self.type_error("a set", &v),
        }
    }

    pub fn force_list(&self, v: &(impl Force + ?Sized)) -> R<List> {
        match self.force(v)? {
            Value::List(l) => Ok(l),
            v => self.type_error("a list", &v),
        }
    }

    pub fn force_int(&self, v: &(impl Force + ?Sized)) -> R<i64> {
        match self.force(v)? {
            Value::Int(n) => Ok(n),
            v => self.type_error("an integer", &v),
        }
    }

    pub fn force_bool(&self, v: &(impl Force + ?Sized)) -> R<bool> {
        match self.force(v)? {
            Value::Bool(b) => Ok(b),
            v => self.type_error("a Boolean", &v),
        }
    }

    pub fn force_str(&self, v: &(impl Force + ?Sized)) -> R<StrRef> {
        match self.force(v)? {
            Value::Str(s) => Ok(s),
            v => self.type_error("a string", &v),
        }
    }

    /// A string without context (attribute names, regexes, …).
    pub fn force_plain_str(&self, v: &(impl Force + ?Sized)) -> R<String> {
        Ok(self.force_str(v)?.s.to_string())
    }

    pub fn force_fn(&self, v: &(impl Force + ?Sized)) -> R<Value> {
        let v = self.force(v)?;
        match &v {
            Value::Lambda(..) | Value::PrimOp(_) => Ok(v),
            Value::Attrs(a) if a.get(&self.syms.functor).is_some() => Ok(v),
            _ => self.type_error("a function", &v),
        }
    }

    /// Forces `v` and everything reachable from it. Entries and items keep
    /// their thunks, which printing uses to tell a shared short list from
    /// a copy of it, as Nix does by the value's address.
    pub fn deep_force(&self, v: &Value) -> R<Value> {
        let v = self.force(v)?;
        let mut seen = HashSet::default();
        self.deep_force_inner(&v, &mut seen)?;
        Ok(v)
    }

    fn deep_force_inner(&self, v: &Value, seen: &mut HashSet<usize>) -> R<()> {
        match v {
            Value::Attrs(a) => {
                if !seen.insert(a.addr()) {
                    return Ok(());
                }
                for (k, x) in a.iter() {
                    let x = self.with_frame(self.force(&x.get()), || {
                        Frame::new(format!("while evaluating the attribute '{k}'"), None)
                    })?;
                    self.deep_force_inner(&x, seen)?;
                }
            }
            Value::List(l) => {
                if !seen.insert(l.addr()) {
                    return Ok(());
                }
                for (i, x) in l.iter().enumerate() {
                    let x = self.with_frame(self.force(&x.get()), || {
                        Frame::detail(format!("while evaluating list element {i}"), None)
                    })?;
                    self.deep_force_inner(&x, seen)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn is_derivation(&self, a: &Attrs) -> R<bool> {
        match a.item(&self.syms.ty) {
            Some(t) => match self.force(t)? {
                Value::Str(s) => Ok(s.s == *"derivation"),
                _ => Ok(false),
            },
            None => Ok(false),
        }
    }

    // ---- coercion ----

    pub fn coerce_to_string(
        &self,
        v: &(impl Force + ?Sized),
        o: &CoerceOpts,
        ctx: &mut Context,
    ) -> R<String> {
        let mut out = String::new();
        self.append_string(&mut out, v, o, ctx)?;
        Ok(out)
    }

    /// [`Eval::coerce_to_string`], adding the text to `out`.
    pub fn append_string(
        &self,
        out: &mut String,
        v: &(impl Force + ?Sized),
        o: &CoerceOpts,
        ctx: &mut Context,
    ) -> R<()> {
        let v = self.force(v)?;
        match &v {
            Value::Str(s) => {
                ctx.union(&s.ctx);
                out.push_str(&s.s);
            }
            Value::Path(p) => {
                if o.copy {
                    let sp = self.copy_path_to_store(p)?;
                    let s = self.store.dir.print(&sp);
                    out.push_str(&s);
                    ctx.insert(CtxElem::Opaque(s.as_str().into()));
                } else {
                    out.push_str(crate::parser::displayed_path(p));
                }
            }
            Value::Attrs(a) => {
                if let Some(f) = a.get(&self.syms.to_string) {
                    let f = self.force(&f)?;
                    let r = self.call(&f, v.clone())?;
                    return self.append_string(out, &r, o, ctx);
                }
                if let Some(p) = a.item(&self.syms.out_path) {
                    return self.append_string(out, p, o, ctx);
                }
                return err(format!(
                    "cannot coerce a set to a string: {}",
                    self.preview(&v)
                ));
            }
            Value::Null | Value::Bool(false) if o.more => {}
            Value::Bool(true) if o.more => out.push('1'),
            Value::Int(n) if o.more => out.push_str(&n.to_string()),
            Value::Float(f) if o.more => out.push_str(&format!("{f:.6}")),
            Value::List(l) if o.more => {
                for (i, x) in l.iter().enumerate() {
                    self.append_string(out, x, o, ctx)?;
                    if i + 1 < l.len() {
                        let x = self.force(x)?;
                        if !matches!(&x, Value::List(l2) if l2.is_empty()) {
                            out.push(' ');
                        }
                    }
                }
            }
            v => {
                return err(format!(
                    "cannot coerce {} to a string: {}",
                    v.describe(),
                    self.preview(v)
                ));
            }
        }
        Ok(())
    }

    /// Coerces to a path string, requiring an absolute path. A search path
    /// value keeps its accessor form, so readers and messages can show
    /// `<nix/...>` and find the file behind it.
    pub fn coerce_to_path_value(&self, v: &Value, ctx: &mut Context) -> R<String> {
        let v = self.force(v)?;
        if let Value::Path(p) = &v {
            return Ok(p.to_string());
        }
        let s = self.coerce_to_string(
            &v,
            &CoerceOpts {
                more: false,
                copy: false,
            },
            ctx,
        )?;
        if !s.starts_with('/') {
            return err(format!("string '{s}' doesn't represent an absolute path"));
        }
        Ok(s)
    }

    /// Coerces to the real path of a value, requiring an absolute path.
    /// Readers open the file this names; a search path value without one
    /// cannot be read.
    pub fn coerce_to_path(&self, v: &Value, ctx: &mut Context) -> R<String> {
        let p = self.coerce_to_path_value(v, ctx)?;
        let real = crate::parser::real_path(&p);
        if !crate::parser::has_file(real) {
            return err(format!("path '{}' does not exist", self.path_display(&p)));
        }
        Ok(real.to_string())
    }

    /// The form a path is shown as in messages: `<nix/...>` for a search
    /// path value, the path itself otherwise.
    pub fn path_display(&self, p: &str) -> String {
        crate::parser::shown_form(p).unwrap_or_else(|| crate::parser::displayed_path(p).to_string())
    }

    /// Adds a file of `contents` to the store, or only names it in
    /// read-only mode.
    pub(crate) fn store_text(
        &self,
        name: &str,
        contents: &[u8],
        refs: &std::collections::BTreeSet<StorePath>,
    ) -> Result<StorePath, String> {
        if self.read_only.get() {
            let hash = cranix_core::hash::Hash::sha256(contents);
            return self.store.dir.make_text_path(name, &hash, refs);
        }
        self.store.add_text(name, contents, refs)
    }

    /// Copies `src` to the store, or only names the copy in read-only mode.
    pub(crate) fn store_copy(
        &self,
        src: &std::path::Path,
        name: &str,
        method: FileIngestion,
        filter: Option<cranix_core::nar::Filter<'_>>,
        refs: &std::collections::BTreeSet<StorePath>,
    ) -> Result<StorePath, String> {
        if self.read_only.get() {
            return self.store.path_of_copy(src, name, method, filter, refs);
        }
        self.store
            .add_path_with_references(src, name, method, filter, refs)
    }

    /// Fails when `p` is a path that read-only mode has only named.
    pub(crate) fn check_written(&self, p: &StorePath) -> R<()> {
        if self.read_only.get() && !self.store.is_valid(p) {
            return err(format!("path '{}' is not valid", self.store.dir.print(p)));
        }
        Ok(())
    }

    pub fn copy_path_to_store(&self, p: &str) -> R<StorePath> {
        if let Some(sp) = self.path_cache.borrow().get(p) {
            return Ok(sp.clone());
        }
        let refs = std::collections::BTreeSet::new();
        let shown = crate::parser::displayed_path(p);
        let display = self.path_display(p);
        let name = shown.rsplit('/').next().unwrap_or("source");
        let name = if name.is_empty() { "source" } else { name };
        let real = crate::parser::real_path(p);
        let sp = if !crate::parser::has_file(real) {
            return err(format!("path '{display}' does not exist"));
        } else if real == "/__corepkgs__" {
            // The accessor root: a directory holding its one file.
            let dir = self.scratch_dir("cranix-corepkgs")?;
            let core = crate::builtins::corepkg("fetchurl.nix").unwrap_or_default();
            let sp = std::fs::write(dir.join("fetchurl.nix"), core)
                .map_err(|e| format!("copying '{display}' to the store: {e}"))
                .and_then(|()| {
                    self.store_copy(&dir, name, FileIngestion::Recursive, None, &refs)
                        .map_err(|e| format!("copying '{display}' to the store: {e}"))
                });
            let _ = std::fs::remove_dir_all(&dir);
            sp.or_else(err)?
        } else if let Some(core) = real
            .strip_prefix("/__corepkgs__/")
            .and_then(crate::builtins::corepkg)
        {
            // A corepkg is a memory file: copy it like any other file, from
            // a scratch file, since the store copies from the file system.
            let tmp = self.scratch_file("cranix-corepkg", core.as_bytes())?;
            let r = self.store_copy(&tmp, name, FileIngestion::Recursive, None, &refs);
            let _ = std::fs::remove_file(&tmp);
            r.or_else(|e| err(format!("copying '{display}' to the store: {e}")))?
        } else {
            let real = self.checked_path(real, false)?;
            let host = self.store.resolve(&real);
            if host.symlink_metadata().is_err() {
                return err(format!("path '{display}' does not exist"));
            }
            // What may not be read of a directory is left out.
            let mut readable = |path: &std::path::Path, _: &std::fs::Metadata| {
                let below = path.strip_prefix(&host).unwrap_or(path);
                let path = crate::parser::canon_path(&format!("{real}/{}", below.display()));
                Ok(self.may_read(&path))
            };
            let filter = self
                .is_partial(&real)
                .then_some(&mut readable as cranix_core::nar::Filter<'_>);
            self.store_copy(&host, name, FileIngestion::Recursive, filter, &refs)
                .or_else(|e| err(format!("copying '{display}' to the store: {e}")))?
        };
        self.allow(&sp);
        self.path_cache
            .borrow_mut()
            .insert(p.to_string(), sp.clone());
        Ok(sp)
    }

    /// A new, empty scratch directory under the temporary directory.
    pub(crate) fn scratch_dir(&self, prefix: &str) -> R<std::path::PathBuf> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SCRATCH: AtomicU64 = AtomicU64::new(0);
        loop {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                SCRATCH.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&p) {
                Ok(()) => return Ok(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return err(format!("creating '{}': {e}", p.display())),
            }
        }
    }

    /// A new scratch file holding `bytes`, created so that no pre-existing
    /// link or file is written through.
    pub(crate) fn scratch_file(&self, prefix: &str, bytes: &[u8]) -> R<std::path::PathBuf> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SCRATCH: AtomicU64 = AtomicU64::new(0);
        loop {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                SCRATCH.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
            {
                Ok(mut f) => match f.write_all(bytes) {
                    Ok(()) => return Ok(p),
                    Err(e) => return err(format!("writing '{}': {e}", p.display())),
                },
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return err(format!("creating '{}': {e}", p.display())),
            }
        }
    }

    // ---- operators ----

    fn binop(
        &self,
        op: BinOp,
        l: &'static Expr,
        r: &'static Expr,
        env: &Env,
        left: u32,
        pos: Pos,
    ) -> R<Value> {
        let lhs = |s: &Self| s.eval_bool(l, env, "left", op, pos);
        let rhs = |s: &Self| s.eval_bool(r, env, "right", op, pos);
        match op {
            BinOp::And => return Ok(Value::Bool(lhs(self)? && rhs(self)?)),
            BinOp::Or => return Ok(Value::Bool(lhs(self)? || rhs(self)?)),
            BinOp::Impl => return Ok(Value::Bool(!lhs(self)? || rhs(self)?)),
            _ => {}
        }
        let a = self.eval(l, env)?;
        let b = self.eval(r, env)?;
        self.binop_values(op, a, b, left, pos)
    }

    /// `a op b`, for an operand `a` at the offset `left` of the file and an
    /// operator at `pos`.
    pub(crate) fn binop_values(
        &self,
        op: BinOp,
        a: Value,
        b: Value,
        left: u32,
        pos: Pos,
    ) -> R<Value> {
        match op {
            BinOp::Eq => Ok(Value::Bool(self.eq(&a, &b)?)),
            BinOp::Neq => Ok(Value::Bool(!self.eq(&a, &b)?)),
            BinOp::Lt => Ok(Value::Bool(self.compare(&a, &b)? == Ordering::Less)),
            BinOp::Gt => Ok(Value::Bool(self.compare(&b, &a)? == Ordering::Less)),
            BinOp::Le => Ok(Value::Bool(self.compare(&b, &a)? != Ordering::Less)),
            BinOp::Ge => Ok(Value::Bool(self.compare(&a, &b)? != Ordering::Less)),
            BinOp::Update => {
                let x = self.operand_attrs(&a, "left", pos)?;
                let y = self.operand_attrs(&b, "right", pos)?;
                // The sets of the operands may have no other use.
                drop((a, b));
                Ok(Value::Attrs(Attrs::update(x, y)))
            }
            BinOp::Concat => {
                let x = self.operand_list(&a, pos)?;
                let y = self.operand_list(&b, pos)?;
                if x.is_empty() {
                    return Ok(Value::List(y));
                }
                if y.is_empty() {
                    return Ok(Value::List(x));
                }
                let mut v = Vec::with_capacity(x.len() + y.len());
                v.extend(x.iter().cloned());
                v.extend(y.iter().cloned());
                Ok(Value::items(v))
            }
            BinOp::Add => self.add(&a, &b, left, pos),
            BinOp::Sub | BinOp::Mul | BinOp::Div => self.arith(op, &a, &b),
            _ => unreachable!(),
        }
    }

    fn operand_attrs(&self, v: &Value, side: &str, pos: Pos) -> R<Attrs> {
        match v {
            Value::Attrs(a) => Ok(a.clone()),
            v => self.expected("a set", v, operand_frame(side, BinOp::Update, pos)),
        }
    }

    fn operand_list(&self, v: &Value, pos: Pos) -> R<List> {
        match v {
            Value::List(l) => Ok(l.clone()),
            v => self.expected(
                "a list",
                v,
                Frame::new(
                    "while evaluating one of the elements to concatenate",
                    Some(pos),
                ),
            ),
        }
    }

    /// `a + b`, for operands at the offset `left` and at `right`.
    fn add(&self, a: &Value, b: &Value, left: u32, right: Pos) -> R<Value> {
        let left = Pos {
            offset: left,
            ..right
        };
        let segment = |r: R<()>, pos| {
            r.map_err(|mut e| {
                if e.trace.is_empty() && e.msg.starts_with("cannot coerce") {
                    e.trace
                        .push(Frame::new("while evaluating a path segment", Some(pos)));
                }
                e
            })
        };
        match (a, b) {
            (Value::Int(_) | Value::Float(_), Value::Int(_) | Value::Float(_)) => {
                self.arith(BinOp::Add, a, b)
            }
            (Value::Int(_) | Value::Float(_), _) => {
                err(format!("cannot add {} to {}", b.describe(), a.describe()))
            }
            (Value::Path(p), _) => {
                let mut ctx = Context::new();
                let o = CoerceOpts {
                    more: false,
                    copy: false,
                };
                // Nix concatenates the path as its accessor shows it and
                // drops the accessor, so `<nix/fetchurl.nix> + "x"` is a
                // plain `/fetchurl.nixx`, not a search path value.
                let mut s = crate::parser::displayed_path(p).to_string();
                segment(self.append_string(&mut s, b, &o, &mut ctx), right)?;
                if !ctx.is_empty() {
                    return err(
                        "a string that refers to a store path cannot be appended to a path",
                    );
                }
                Ok(Value::Path(canon_path(&s).into()))
            }
            _ => {
                let mut ctx = Context::new();
                let o = CoerceOpts {
                    more: false,
                    copy: true,
                };
                let mut s = String::new();
                segment(self.append_string(&mut s, a, &o, &mut ctx), left)?;
                segment(self.append_string(&mut s, b, &o, &mut ctx), right)?;
                Ok(Value::str_ctx(s, ctx))
            }
        }
    }

    /// The operation of the builtins `add`, `sub`, `mul` and `div`.
    pub fn arith(&self, op: BinOp, a: &Value, b: &Value) -> R<Value> {
        let (doing, sign, noun) = match op {
            BinOp::Add => ("adding", '+', "argument of the addition"),
            BinOp::Sub => ("subtracting", '-', "argument of the subtraction"),
            BinOp::Mul => ("multiplying", '*', "argument of the multiplication"),
            _ => ("dividing", '/', "operand of the division"),
        };
        match (a, b) {
            (Value::Int(x), Value::Int(y)) => {
                let r = match op {
                    BinOp::Add => x.checked_add(*y),
                    BinOp::Sub => x.checked_sub(*y),
                    BinOp::Mul => x.checked_mul(*y),
                    _ => {
                        if *y == 0 {
                            return err("division by zero");
                        }
                        x.checked_div(*y)
                    }
                };
                r.map(Value::Int)
                    .ok_or(())
                    .or_else(|_| err(format!("integer overflow in {doing} {x} {sign} {y}")))
            }
            (Value::Int(_) | Value::Float(_), Value::Int(_) | Value::Float(_)) => {
                let x = num(a);
                let y = num(b);
                Ok(Value::Float(match op {
                    BinOp::Add => x + y,
                    BinOp::Sub => x - y,
                    BinOp::Mul => x * y,
                    _ => {
                        if y == 0.0 {
                            return err("division by zero");
                        }
                        x / y
                    }
                }))
            }
            _ => {
                let number = |v: &Value| matches!(v, Value::Int(_) | Value::Float(_));
                let float = |v: &Value| matches!(v, Value::Float(_));
                // Nix looks at the divisor first, as a float.
                let divisor = op == BinOp::Div && !number(b);
                let (v, which) = match divisor || number(a) {
                    true => (b, "second"),
                    false => (a, "first"),
                };
                let what = match divisor || float(a) || float(b) {
                    true => "a float",
                    false => "an integer",
                };
                let frame = format!("while evaluating the {which} {noun}");
                self.expected(what, v, frame.into())
            }
        }
    }

    /// Equality of two values that sit in lists, sets or `elem`: once
    /// forced, the same value in memory (one function, set or list) is equal
    /// to itself without comparing its contents, as in Nix.
    pub fn eq_member(&self, a: &Value, b: &Value) -> R<bool> {
        let a = self.force(a)?;
        let b = self.force(b)?;
        if same_value(&a, &b) {
            return Ok(true);
        }
        self.eq(&a, &b)
    }

    pub fn eq(&self, a: &Value, b: &Value) -> R<bool> {
        let a = self.force(a)?;
        let b = self.force(b)?;
        Ok(match (&a, &b) {
            (Value::Int(x), Value::Int(y)) => x == y,
            (Value::Int(_) | Value::Float(_), Value::Int(_) | Value::Float(_)) => {
                num(&a) == num(&b)
            }
            (Value::Bool(x), Value::Bool(y)) => x == y,
            (Value::Null, Value::Null) => true,
            (Value::Str(x), Value::Str(y)) => x.s == y.s,
            (Value::Path(x), Value::Path(y)) => x == y,
            // Two operands are compared by content even when they are one
            // value; only members compare by identity, as in Nix.
            (Value::List(x), Value::List(y)) => {
                if x.len() != y.len() {
                    return Ok(false);
                }
                for (p, q) in x.iter().zip(y.iter()) {
                    if !self.eq_member(&p.get(), &q.get())? {
                        return Ok(false);
                    }
                }
                true
            }
            (Value::Attrs(x), Value::Attrs(y)) => {
                if self.is_derivation(x)?
                    && self.is_derivation(y)?
                    && let (Some(p), Some(q)) =
                        (x.get(&self.syms.out_path), y.get(&self.syms.out_path))
                {
                    return self.eq(&p, &q);
                }
                if x.len() != y.len() {
                    return Ok(false);
                }
                // Walk one side in key order and probe the other, so layered
                // sets are compared without caching a merged copy.
                for (k, v1) in x.iter() {
                    match y.get(k) {
                        Some(v2) if self.eq_member(&v1.get(), &v2)? => {}
                        _ => return Ok(false),
                    }
                }
                true
            }
            _ => false,
        })
    }

    pub fn compare(&self, a: &Value, b: &Value) -> R<Ordering> {
        let a = self.force(a)?;
        let b = self.force(b)?;
        match (&a, &b) {
            (Value::Int(x), Value::Int(y)) => Ok(x.cmp(y)),
            (Value::Int(_) | Value::Float(_), Value::Int(_) | Value::Float(_)) => {
                Ok(num(&a).partial_cmp(&num(&b)).unwrap_or(Ordering::Equal))
            }
            (Value::Str(x), Value::Str(y)) => Ok(x.s.as_bytes().cmp(y.s.as_bytes())),
            (Value::Path(x), Value::Path(y)) => Ok(crate::parser::displayed_path(x)
                .as_bytes()
                .cmp(crate::parser::displayed_path(y).as_bytes())),
            (Value::List(x), Value::List(y)) => {
                for (p, q) in x.iter().zip(y.iter()) {
                    if self.eq_member(&p.get(), &q.get())? {
                        continue;
                    }
                    let r = self.compare(&p.get(), &q.get());
                    return self.with_frame(r, || Frame::from("while comparing two list elements"));
                }
                Ok(x.len().cmp(&y.len()))
            }
            _ => {
                let (x, y) = (a.describe(), b.describe());
                let values = format!("{} and {}", self.preview(&a), self.preview(&b));
                err(match x == y {
                    true => format!(
                        "cannot compare {x} with {y}; values of that type are incomparable (values are {values})"
                    ),
                    false => format!("cannot compare {x} with {y}; values are {values}"),
                })
            }
        }
    }
}

/// Something [`Eval::force`] takes: a value, or a set entry or list item,
/// which stores the forced value in place of its thunk.
pub trait Force {
    fn force_in(&self, ev: &Eval) -> R<Value>;
}

impl Force for Value {
    #[inline]
    fn force_in(&self, ev: &Eval) -> R<Value> {
        ev.force_value(self)
    }
}

impl Force for Item {
    #[inline]
    fn force_in(&self, ev: &Eval) -> R<Value> {
        ev.force_item(self)
    }
}

/// Whether `a` and `b` are the same value in memory: the same thunk, or
/// thunks forced already to the same function, primop, set or list.
fn same_value(a: &Value, b: &Value) -> bool {
    if let (Value::Thunk(x), Value::Thunk(y)) = (a, b)
        && ThunkRef::ptr_eq(x, y)
    {
        return true;
    }
    let resolve = |v: &Value| -> Option<Value> {
        let mut v = v.clone();
        for _ in 0..64 {
            match &v {
                Value::Thunk(t) => v = t.peek()?,
                _ => return Some(v),
            }
        }
        None
    };
    let (Some(a), Some(b)) = (resolve(a), resolve(b)) else {
        return false;
    };
    match (&a, &b) {
        (Value::Lambda(f, x), Value::Lambda(g, y)) => f.addr() == g.addr() && x.ptr_eq(y),
        (Value::PrimOp(x), Value::PrimOp(y)) => x.ptr_eq(y),
        (Value::Attrs(x), Value::Attrs(y)) => x.ptr_eq(y),
        (Value::List(x), Value::List(y)) => x.ptr_eq(y),
        _ => false,
    }
}

fn num(v: &Value) -> f64 {
    match v {
        Value::Int(n) => *n as f64,
        Value::Float(f) => *f,
        _ => 0.0,
    }
}

fn lookup(env: &Env, up: u32) -> &Env {
    let mut e = env;
    for _ in 0..up {
        e = e.parent().expect("environment depth mismatch");
    }
    e
}

/// How errors refer to an operator.
/// The frame for a wrong operand of `op` at `pos`.
fn operand_frame(side: &str, op: BinOp, pos: Pos) -> Frame {
    let op = match op {
        BinOp::And => "AND (&&)",
        BinOp::Or => "OR (||)",
        BinOp::Impl => "IMPL (->)",
        _ => "update (//)",
    };
    Frame::new(
        format!("in the {side} operand of the {op} operator"),
        Some(pos),
    )
}

/// The builtin that Nix has for the operator.
pub(crate) fn builtin_of(op: BinOp) -> Option<&'static str> {
    match op {
        BinOp::Sub => Some("sub"),
        BinOp::Mul => Some("mul"),
        BinOp::Div => Some("div"),
        BinOp::Lt | BinOp::Gt | BinOp::Le | BinOp::Ge => Some("lessThan"),
        _ => None,
    }
}

/// An error from an operator at `pos` or from its operands.
#[cold]
fn binop_error(mut e: Box<EvalError>, op: BinOp, pos: Pos) -> Box<EvalError> {
    match builtin_of(op) {
        Some(name) => e.trace.push(builtin_frame(name, pos)),
        None if e.pos.is_none() && e.trace.is_empty() => e.pos = Some(pos),
        None => {}
    }
    e
}

pub(crate) fn builtin_frame(name: &str, pos: Pos) -> Frame {
    Frame::new(format!("while calling the '{name}' builtin"), Some(pos))
}

impl Drop for Eval {
    fn drop(&mut self) {
        if let Some((p, mut file)) = self.profiler.get_mut().take()
            && let Err(e) = std::io::Write::write_all(&mut file, p.folded().as_bytes())
        {
            eprintln!("error: writing the evaluation profile: {e}");
        }
    }
}
