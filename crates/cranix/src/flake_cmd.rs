//! Flake commands (`cranix flake …`) and flake installables (`.#attr`,
//! `nixpkgs#hello`) for `eval`, `build`, `run`, `develop` and `shell`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use cranix_core::StorePath;
use cranix_eval::error::ErrKind;
use cranix_eval::eval::err;
use cranix_eval::flake::lockfile::{Edge, Node, parse_input_path, print_input_path};
use cranix_eval::flake::{self, FlakeRef, LockFlags, LockedFlake, flakeref};
use cranix_eval::value::Sym;
use cranix_eval::{Eval, EvalError, Options, R, Value};
use cranix_fetchers::Attr;
use cranix_store::build::BuildOptions;
use cranix_store::cancel::Failures;
use cranix_store::wanted::Wanted;

use crate::Cli;

/// Options shared by commands that lock flakes.
pub struct FlakeFlags {
    pub lock: LockFlags,
    pub impure: bool,
}

/// Removes the flake-related options from `args`.
pub fn take_flake_flags(args: &mut Vec<String>) -> Result<FlakeFlags, String> {
    let mut f = FlakeFlags {
        lock: LockFlags::cli(),
        impure: false,
    };
    let mut rest = Vec::new();
    let mut it = std::mem::take(args).into_iter();
    while let Some(a) = it.next() {
        let mut val = |n: &str| it.next().ok_or_else(|| format!("{n} requires an argument"));
        match a.as_str() {
            "--impure" => f.impure = true,
            "--no-write-lock-file" => f.lock.write_lock_file = false,
            "--no-update-lock-file" => f.lock.update_lock_file = false,
            "--recreate-lock-file" => f.lock.recreate_lock_file = true,
            "--commit-lock-file" => f.lock.commit_lock_file = true,
            "--no-registries" => f.lock.use_registries = Some(false),
            "--refresh" => cranix_fetchers::set_settings(|s| s.tarball_ttl = 0),
            "--reference-lock-file" => f.lock.reference_lock_file = Some(val(&a)?),
            "--output-lock-file" => f.lock.output_lock_file = Some(val(&a)?),
            "--update-input" => {
                let p = parse_input_path(&val(&a)?)?;
                if p.is_empty() {
                    return Err("--update-input was passed a zero-length input path, which would refer to the flake itself, not an input".into());
                }
                f.lock.input_updates.insert(p);
            }
            "--override-input" => {
                let p = parse_input_path(&val(&a)?)?;
                if p.is_empty() {
                    return Err("--override-input: input path to be overridden cannot be zero-length; it would refer to the flake itself, not an input".into());
                }
                let r = flakeref::parse(&val(&a)?, Some(&crate::cwd()), true, true)?;
                f.lock.input_overrides.push((p, r));
            }
            "--override-flake" => {
                let from = flakeref::parse(&val(&a)?, Some(&crate::cwd()), true, true)?;
                let to = flakeref::parse(&val(&a)?, Some(&crate::cwd()), true, true)?;
                let mut extra = cranix_fetchers::Attrs::new();
                if !to.subdir.is_empty() {
                    extra.insert("dir".into(), Attr::Str(to.subdir.clone()));
                }
                cranix_fetchers::registry::override_registry(from.input, to.input, extra);
            }
            _ => rest.push(a),
        }
    }
    *args = rest;
    Ok(f)
}

/// Whether a command line argument names a flake installable.
pub fn is_installable(s: &str) -> bool {
    s.contains('#')
        || [
            "github:",
            "gitlab:",
            "sourcehut:",
            "git+",
            "path:",
            "flake:",
            "tarball+",
            "file+",
        ]
        .iter()
        .any(|p| s.starts_with(p))
}

pub fn new_eval(cli: &Cli, impure: bool) -> Result<Rc<Eval>, String> {
    let store = crate::open_store(cli)?;
    let pure = cli.pure || !impure;
    let search_path = if pure { Vec::new() } else { cli.search.clone() };
    let ev = Eval::new(
        store,
        Options {
            search_path,
            system: cli.system().to_string(),
            pure,
            trace_verbose: false,
            experimental_features: cli.settings.experimental_features.clone(),
            resolve_search: None,
            deprecations: Default::default(),
            literal_lints: crate::literal_lints(&cli.settings),
            max_call_depth: crate::max_call_depth(&cli.settings),
        },
    );
    crate::start_eval_profiler(&ev, cli)?;
    Ok(ev)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Eval,
    Build,
    Run,
    Develop,
    Repl,
}

fn defaults(kind: Kind, sys: &str) -> (Vec<String>, Vec<String>) {
    let pkgs = vec![format!("packages.{sys}."), format!("legacyPackages.{sys}.")];
    let pkg_default = vec![
        format!("packages.{sys}.default"),
        format!("defaultPackage.{sys}"),
    ];
    match kind {
        Kind::Eval | Kind::Build => (pkg_default, pkgs),
        // All outputs of the flake.
        Kind::Repl => (vec![String::new()], pkgs),
        Kind::Run => {
            let mut d = vec![format!("apps.{sys}.default"), format!("defaultApp.{sys}")];
            d.extend(pkg_default);
            let mut p = vec![format!("apps.{sys}.")];
            p.extend(pkgs);
            (d, p)
        }
        Kind::Develop => {
            let mut d = vec![
                format!("devShells.{sys}.default"),
                format!("devShell.{sys}"),
            ];
            d.extend(pkg_default);
            let mut p = vec![format!("devShells.{sys}.")];
            p.extend(pkgs);
            (d, p)
        }
    }
}

/// Splits an attribute path, honouring double quotes.
pub fn parse_attr_path(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in s.chars() {
        match c {
            '"' => quoted = !quoted,
            '.' if !quoted => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn select(ev: &Eval, v: &Value, path: &[String]) -> R<Option<Value>> {
    let mut v = v.clone();
    for k in path {
        let a = match ev.force(&v)? {
            Value::Attrs(a) => a,
            _ => return Ok(None),
        };
        match a.get(&Sym::new(k)) {
            Some(x) => v = x.clone(),
            None => return Ok(None),
        }
    }
    Ok(Some(ev.force(&v)?))
}

pub struct Selected {
    pub value: Value,
    /// The attribute path that was found.
    pub attr_path: String,
}

/// Locks and evaluates `spec` (`flakeref#attrpath`), trying Nix's
/// default attribute paths and prefixes for `kind`.
pub fn eval_installable(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    spec: &str,
    kind: Kind,
) -> R<Selected> {
    let inst = lock_installable(ev, flags, spec)?;
    eval_locked(ev, cli, &inst, kind)
}

/// A flake installable with its flake locked.
pub struct Installable {
    pub flake_ref: FlakeRef,
    pub frag: String,
    pub locked: LockedFlake,
}

pub fn lock_installable(ev: &Eval, flags: &FlakeFlags, spec: &str) -> R<Installable> {
    let (r, frag) =
        flakeref::parse_with_fragment(spec, Some(&crate::cwd()), false, true).or_else(err)?;
    let mut lock = flags.lock.clone();
    if ev.opts.pure {
        lock.allow_unlocked = true;
    }
    let locked = flake::lock_flake(ev, &r, &lock)?;
    Ok(Installable {
        flake_ref: r,
        frag,
        locked,
    })
}

/// Evaluates the installable's attribute, trying Nix's default attribute
/// paths and prefixes for `kind`.
pub fn eval_locked(ev: &Eval, cli: &Cli, inst: &Installable, kind: Kind) -> R<Selected> {
    let (r, frag) = (&inst.flake_ref, &inst.frag);
    let outputs = flake::call_flake(ev, &inst.locked)?;
    let (defs, prefixes) = defaults(kind, cli.system());
    let candidates: Vec<String> = if frag.is_empty() {
        defs
    } else if let Some(f) = frag.strip_prefix('.') {
        vec![f.to_string()]
    } else {
        prefixes
            .iter()
            .map(|p| format!("{p}{frag}"))
            .chain([frag.clone()])
            .collect()
    };
    for c in &candidates {
        if let Some(v) = select(ev, &outputs, &parse_attr_path(c))? {
            return Ok(Selected {
                value: v,
                attr_path: c.clone(),
            });
        }
    }
    let quoted: Vec<String> = candidates.iter().map(|c| format!("'{c}'")).collect();
    let list = match quoted.split_last() {
        Some((last, init)) if !init.is_empty() => format!("{} or {last}", init.join(", ")),
        _ => quoted.join(""),
    };
    err(format!("flake '{}' does not provide attribute {list}", r))
}

/// Derivations named by a value, with the output each one selects.
pub fn drvs_of(ev: &Eval, v: &Value) -> R<Vec<(StorePath, String)>> {
    let mut out = Vec::new();
    crate::collect_drvs(ev, v, &mut out)?;
    Ok(out)
}

/// The paths of the outputs `wanted` when every one of them is already
/// present in this store or the host store.
pub fn present_outputs(
    ev: &Eval,
    wanted: &Wanted,
) -> Option<BTreeMap<StorePath, BTreeMap<String, StorePath>>> {
    let mut res = BTreeMap::new();
    for (d, names) in wanted.iter() {
        let drv = ev.store.read_derivation(d).ok()?;
        if names
            .into_iter()
            .flatten()
            .any(|n| !drv.outputs.contains_key(n))
        {
            return None;
        }
        let mut outs = BTreeMap::new();
        for (name, o) in drv.outputs.iter().filter(|(n, _)| wanted.wants(d, n)) {
            let p = o.path.clone()?;
            if !ev.store.is_valid(&p) && !ev.store.resolve(&ev.store.dir.print(&p)).exists() {
                return None;
            }
            outs.insert(name.clone(), p);
        }
        res.insert(d.clone(), outs);
    }
    Some(res)
}

/// Makes sure the outputs exist, building only what is missing from this
/// store and the host store: through a daemon given with `--store`,
/// locally, or on the configured remote builders.
pub fn realise(ev: &Eval, cli: &Cli, drvs: &[(StorePath, String)]) -> Result<Vec<String>, String> {
    realise_opt(ev, cli, drvs, false)
}

fn realise_opt(
    ev: &Eval,
    cli: &Cli,
    drvs: &[(StorePath, String)],
    best_effort: bool,
) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    let mut missing = Vec::new();
    for (d, o) in drvs {
        let drv = ev.store.read_derivation(d)?;
        let out = drv
            .outputs
            .get(o)
            .and_then(|x| x.path.clone())
            .ok_or_else(|| format!("derivation has no output '{o}'"))?;
        let s = ev.store.dir.print(&out);
        if !ev.store.is_valid(&out) && !ev.store.resolve(&s).exists() {
            missing.push((d.clone(), o.clone()));
        }
        paths.push(s);
    }
    if !missing.is_empty() {
        match build_missing(ev, cli, &missing) {
            Err(BuildError::Impossible(e)) if best_effort => cranix_fetchers::warn(e),
            Err(BuildError::Impossible(e) | BuildError::Failed(e)) => return Err(e),
            Ok(()) => {}
        }
    }
    Ok(paths)
}

enum BuildError {
    /// Nothing is configured that could build here.
    Impossible(String),
    Failed(String),
}

/// Builds `missing`: through the store `--store` names when it is a
/// daemon, else in this store, which substitutes what it can and hands
/// builds to the configured remote builders.
fn build_missing(ev: &Eval, cli: &Cli, missing: &[(StorePath, String)]) -> Result<(), BuildError> {
    let wanted: Wanted = missing.iter().collect();
    build_with(ev, cli, &wanted, crate::build_options(cli))
}

fn build_with(
    ev: &Eval,
    cli: &Cli,
    wanted: &Wanted,
    mut opts: BuildOptions,
) -> Result<(), BuildError> {
    if let Some(u) = &cli.remote {
        let mut session = crate::remote::Session::open(u).map_err(BuildError::Failed)?;
        session
            .realise(&ev.store, wanted, &opts)
            .map_err(BuildError::Failed)?;
        return Ok(());
    }
    crate::remote::configure_builders(&mut opts, &cli.settings.builders)
        .map_err(BuildError::Failed)?;
    let res = ev.store.realise_outputs(wanted, &opts);
    if res.is_err() && !ev.store.can_build() && opts.hook.is_none() {
        let names: Vec<String> = wanted
            .drvs()
            .map(|d| format!("'{}'", ev.store.dir.print(d)))
            .collect();
        return Err(BuildError::Impossible(format!(
            "cannot build {}: this store keeps '{}' paths elsewhere, so it cannot run builders, and no remote builders are configured; \
             build through the Nix daemon with --store daemon, set 'builders', or use a store that can build with --store DIR",
            names.join(", "),
            ev.store.dir.as_str()
        )));
    }
    res.map_err(BuildError::Failed)?;
    Ok(())
}

/// `%F %T` of a timestamp in UTC, or in local time like `localtime(3)`.
fn date(t: u64, local: bool) -> String {
    let secs = if local {
        let tt = t as libc::time_t;
        // SAFETY: localtime_r only writes the zero-initialised `tm` we pass.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::localtime_r(&tt, &mut tm) }.is_null() {
            t as i64
        } else {
            t as i64 + tm.tm_gmtoff
        }
    } else {
        t as i64
    };
    let d = cranix_fetchers::format_date_signed(secs);
    format!(
        "{}-{}-{} {}:{}:{}",
        &d[0..4],
        &d[4..6],
        &d[6..8],
        &d[8..10],
        &d[10..12],
        &d[12..14]
    )
}

/// Parses `s` as a flake reference the way the command line does: a local
/// path is resolved against the working directory.
pub fn parse_flake_reference(s: &str, allow_missing: bool) -> Result<FlakeRef, String> {
    flakeref::parse(s, Some(&crate::cwd()), allow_missing, true)
}

fn flake_ref_arg(args: &[String]) -> Result<FlakeRef, String> {
    let s = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .cloned()
        .unwrap_or_else(|| ".".into());
    flakeref::parse(&s, Some(&crate::cwd()), false, true)
}

fn input_tree(node: &Rc<Node>, prefix: &str, out: &mut String, visited: &mut Vec<*const Node>) {
    let inputs = node.inputs.borrow().clone();
    let n = inputs.len();
    for (i, (k, e)) in inputs.iter().enumerate() {
        let last = i + 1 == n;
        let branch = if last { "└───" } else { "├───" };
        match e {
            Edge::Node(c) => {
                let l = c.locked.as_ref().unwrap();
                let lm = match l.locked.input.get_last_modified() {
                    Ok(Some(t)) => format!(" ({})", date(t, false)),
                    _ => String::new(),
                };
                out.push_str(&format!(
                    "{prefix}{branch}\x1b[1m{k}\x1b[0m: {}{lm}\n",
                    l.locked
                ));
                if !visited.contains(&Rc::as_ptr(c)) {
                    visited.push(Rc::as_ptr(c));
                    let p = format!("{prefix}{}", if last { "    " } else { "│   " });
                    input_tree(c, &p, out, visited);
                }
            }
            Edge::Follows(f) => out.push_str(&format!(
                "{prefix}{branch}\x1b[1m{k}\x1b[0m follows input '{}'\n",
                print_input_path(f)
            )),
        }
    }
}

/// Rejects what the command does not take: flags other than `flags`, and
/// more than one argument.
fn check_args(args: &[String], flags: &[&str]) -> Result<(), String> {
    let mut positional = 0;
    for a in args {
        if a.starts_with('-') {
            if !flags.contains(&a.as_str()) {
                return Err(format!("unrecognised flag '{a}'"));
            }
        } else {
            positional += 1;
            if positional > 1 {
                return Err(format!("unexpected argument '{a}'"));
            }
        }
    }
    Ok(())
}

/// `--out-link LINK` (or `-o LINK`) and the arguments without it.
fn take_out_link(args: &[String]) -> Result<(Vec<String>, Option<String>), String> {
    let mut rest = Vec::new();
    let mut link = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out-link" | "-o" => {
                link = Some(
                    it.next()
                        .ok_or_else(|| format!("flag '{a}' requires an argument"))?
                        .clone(),
                )
            }
            _ => rest.push(a.clone()),
        }
    }
    Ok((rest, link))
}

/// The URL to clone an input from and the branch to check out.
fn clone_source(input: &cranix_fetchers::Input) -> Result<(String, Option<String>), String> {
    let get = |k: &str| {
        cranix_fetchers::attrs::get_str(&input.attrs, k)
            .ok()
            .flatten()
    };
    let branch = get("ref").map(|r| {
        r.strip_prefix("refs/heads/")
            .or_else(|| r.strip_prefix("refs/tags/"))
            .unwrap_or(&r)
            .to_string()
    });
    let url = match input.ty().as_str() {
        "git" => {
            if get("rev").is_some() {
                return Err("cloning a specific revision is not implemented".into());
            }
            get("url").ok_or("the Git input has no 'url'")?
        }
        t @ ("github" | "gitlab" | "sourcehut") => {
            if get("rev").is_some() && branch.is_none() {
                return Err(format!(
                    "Git input '{input}' has a commit hash but no branch/tag name"
                ));
            }
            let owner = get("owner").ok_or("the input has no 'owner'")?;
            let repo = get("repo").ok_or("the input has no 'repo'")?;
            let host = get("host");
            match t {
                "github" => format!(
                    "https://{}/{owner}/{repo}.git",
                    host.as_deref().unwrap_or("github.com")
                ),
                "gitlab" => format!(
                    "https://{}/{owner}/{repo}.git",
                    host.as_deref().unwrap_or("gitlab.com")
                ),
                _ => format!(
                    "https://{}/{owner}/{repo}",
                    host.as_deref().unwrap_or("git.sr.ht")
                ),
            }
        }
        t => return Err(format!("cannot clone input of type '{t}'")),
    };
    Ok((url, branch))
}

/// The inputs of `node` as `flake archive --json` lists them, fetched
/// unless this is a dry run. Their paths are added to `sources`.
fn archive_inputs(
    ev: &Eval,
    node: &cranix_eval::flake::lockfile::Node,
    dry_run: bool,
    sources: &mut Vec<String>,
) -> Result<serde_json::Value, String> {
    use cranix_eval::flake::lockfile::Edge;
    let mut out = serde_json::Map::new();
    for (name, edge) in node.inputs.borrow().iter() {
        let Edge::Node(n) = edge else { continue };
        let Some(l) = &n.locked else { continue };
        let mut entry = serde_json::json!({ "inputs": archive_inputs(ev, n, dry_run, sources)? });
        // A relative path is part of its parent's source.
        if l.locked.input.relative_path().is_none() {
            let sp = match dry_run {
                true => l.locked.input.compute_store_path(&ev.store)?,
                false => l.locked.fetch_tree(&ev.store)?.0,
            };
            let sp = ev.store.dir.print(&sp);
            sources.push(sp.clone());
            entry["path"] = sp.into();
        }
        out.insert(name.clone(), entry);
    }
    Ok(out.into())
}

fn metadata(ev: &Eval, lf: &LockedFlake, json: bool) -> R<String> {
    let f = &lf.flake;
    let path = ev.store.dir.print(&f.store_path);
    let input = &f.locked_ref.input;
    if json {
        let mut j = serde_json::Map::new();
        if let Some(d) = &f.description {
            j.insert("description".into(), d.clone().into());
        }
        j.insert(
            "original".into(),
            cranix_fetchers::attrs::to_json(&f.original_ref.to_attrs()),
        );
        j.insert("originalUrl".into(), f.original_ref.to_string().into());
        j.insert(
            "resolved".into(),
            cranix_fetchers::attrs::to_json(&f.resolved_ref.to_attrs()),
        );
        j.insert("resolvedUrl".into(), f.resolved_ref.to_string().into());
        if let Some(fp) = lf.fingerprint(&ev.store) {
            j.insert("fingerprint".into(), fp.into());
        }
        let mut locked = cranix_fetchers::attrs::to_json(&f.locked_ref.to_attrs());
        // Nix 2.35 marks the fetched input final.
        if let Some(o) = locked.as_object_mut() {
            o.insert("__final".into(), true.into());
        }
        j.insert("locked".into(), locked);
        j.insert("url".into(), f.locked_ref.to_string().into());
        if let Ok(Some(r)) = input.get_rev() {
            j.insert("revision".into(), r.into());
        }
        if let Ok(Some(d)) = cranix_fetchers::attrs::get_str(&input.attrs, "dirtyRev") {
            j.insert("dirtyRevision".into(), d.into());
        }
        if let Ok(Some(n)) = input.get_rev_count() {
            j.insert("revCount".into(), n.into());
        }
        if let Ok(Some(n)) = input.get_last_modified() {
            j.insert("lastModified".into(), n.into());
        }
        j.insert("path".into(), path.into());
        j.insert("locks".into(), lf.lock_file.to_json().0);
        return Ok(serde_json::Value::Object(j).to_string());
    }
    let mut s = String::new();
    let mut field = |label: &str, v: String| {
        s.push_str(&format!(
            "\x1b[1m{label}:\x1b[0m{}{v}\n",
            " ".repeat(15 - label.len() - 1)
        ));
    };
    field("Resolved URL", f.resolved_ref.to_string());
    if input.is_locked() {
        field("Locked URL", f.locked_ref.to_string());
    }
    if let Some(d) = &f.description {
        field("Description", d.clone());
    }
    field("Path", path);
    if let Ok(Some(r)) = input.get_rev() {
        field("Revision", r);
    }
    if let Ok(Some(d)) = cranix_fetchers::attrs::get_str(&input.attrs, "dirtyRev") {
        field("Revision", d);
    }
    if let Ok(Some(n)) = input.get_rev_count() {
        field("Revisions", n.to_string());
    }
    if let Ok(Some(n)) = input.get_last_modified() {
        field("Last modified", date(n, true));
    }
    if let Some(fp) = lf.fingerprint(&ev.store) {
        field("Fingerprint", fp);
    }
    let root = &lf.lock_file.root;
    if !root.inputs.borrow().is_empty() {
        s.push_str("\x1b[1mInputs:\x1b[0m\n");
    }
    input_tree(root, "", &mut s, &mut vec![Rc::as_ptr(root)]);
    // Bold labels, as Nix prints them, unless NO_COLOR asks for none.
    if crate::no_color() {
        s = s.replace("\x1b[1m", "").replace("\x1b[0m", "");
    }
    Ok(s.trim_end().to_string())
}

struct Show<'a> {
    ev: &'a Eval,
    system: &'a str,
    all_systems: bool,
    legacy: bool,
    json: bool,
    color: bool,
}

const TREE_CONN: &str = "├───";
const TREE_LAST: &str = "└───";
const TREE_LINE: &str = "│   ";
const TREE_NULL: &str = "    ";

impl Show<'_> {
    fn c(&self, code: &str) -> &'static str {
        if !self.color {
            return "";
        }
        match code {
            "green" => "\x1b[32;1m",
            "bold" => "\x1b[1m",
            "warn" => "\x1b[35;1m",
            _ => "\x1b[0m",
        }
    }

    /// Lines are written as they are produced, so an evaluation error
    /// leaves the tree printed so far, as in Nix.
    fn line(&mut self, s: String) {
        if !self.json {
            let mut o = std::io::stdout().lock();
            let _ = writeln!(o, "{s}");
            let _ = o.flush();
        }
    }

    fn omitted(&mut self, header: &str, path: &[String], flag: &str) {
        if self.json {
            cranix_fetchers::warn(format!("{} omitted (use '{flag}' to show)", path.join(".")));
        } else {
            let s = format!(
                "{header} {}omitted{} (use '{flag}' to show)",
                self.c("warn"),
                self.c("normal")
            );
            self.line(s);
        }
    }

    /// The attributes of the output at `path`, failing as Nix's evaluation
    /// cache cursors do for other values.
    fn attrs(&self, v: &Value, path: &[String]) -> R<Rc<cranix_eval::value::Attrs>> {
        match self.ev.force(v)? {
            Value::Attrs(a) => Ok(a),
            _ => err(format!("'{}' is not an attribute set", path.join("."))),
        }
    }

    fn is_drv(&self, v: &Value) -> R<bool> {
        match self.ev.force(v)? {
            Value::Attrs(a) => self.ev.is_derivation(&a),
            _ => Ok(false),
        }
    }

    fn get_str(&self, v: &Value, path: &[String], k: &str) -> R<String> {
        let a = self.attrs(v, path)?;
        match a.get_str(k) {
            Some(x) => self.ev.force_plain_str(&x),
            None => {
                let mut p = path.to_vec();
                p.push(k.to_string());
                err(format!("attribute '{}' does not exist", p.join(".")))
            }
        }
    }

    fn has_content(&self, v: &Value, path: &[String]) -> R<bool> {
        let r: R<bool> = (|| {
            let p0 = path[0].as_str();
            let deep = matches!(
                p0,
                "apps" | "checks" | "devShells" | "legacyPackages" | "packages"
            ) && (path.len() == 1 || path.len() == 2);
            let shallow = path.len() == 1
                && matches!(
                    p0,
                    "formatter" | "nixosConfigurations" | "nixosModules" | "overlays"
                );
            if deep || shallow {
                for (k, x) in self.attrs(v, path)?.iter() {
                    let mut p2 = path.to_vec();
                    p2.push(k.as_str().to_string());
                    if self.has_content(&x.get(), &p2)? {
                        return Ok(true);
                    }
                }
                return Ok(false);
            }
            Ok(true)
        })();
        match r {
            // Nix takes these for errors of the flake.
            Err(e) if crate::flake_check::is_ifd_error(&e) => Err(e),
            r => Ok(r.unwrap_or(true)),
        }
    }

    fn show_drv(
        &mut self,
        v: &Value,
        path: &[String],
        header: &str,
        j: &mut serde_json::Map<String, serde_json::Value>,
    ) -> R<()> {
        let name = self.get_str(v, path, "name")?;
        if self.json {
            let a = self.attrs(v, path)?;
            let mut desc = None;
            if let Some(m) = a.get_str("meta")
                && let Value::Attrs(m) = self.ev.force(&m)?
                && let Some(d) = m.get_str("description")
            {
                desc = Some(self.ev.force_plain_str(&d)?);
            }
            j.insert("type".into(), "derivation".into());
            j.insert("name".into(), name.into());
            // Nix 2.35 always writes it, empty without meta.description.
            j.insert("description".into(), desc.unwrap_or_default().into());
        } else {
            let p0 = path.first().map_or("", |s| s.as_str());
            let what = if (path.len() == 2 && p0 == "devShell")
                || (path.len() >= 2 && p0 == "devShells")
            {
                "development environment"
            } else if (path.len() == 3 && p0 == "checks") || (!path.is_empty() && p0 == "hydraJobs")
            {
                "derivation"
            } else {
                "package"
            };
            self.line(format!("{header}: {what} '{name}'"));
        }
        Ok(())
    }

    fn recurse(
        &mut self,
        v: &Value,
        path: &[String],
        header: &str,
        next: &str,
        j: &mut serde_json::Map<String, serde_json::Value>,
    ) -> R<()> {
        self.line(header.to_string());
        let a = self.attrs(v, path)?;
        let mut kids: Vec<(String, Value)> = Vec::new();
        for (k, x) in a.iter() {
            let mut p2 = path.to_vec();
            p2.push(k.as_str().to_string());
            if self.has_content(&x.get(), &p2)? {
                kids.push((k.as_str().to_string(), x.get()));
            }
        }
        let n = kids.len();
        for (i, (k, x)) in kids.into_iter().enumerate() {
            let last = i + 1 == n;
            let mut p2 = path.to_vec();
            p2.push(k.clone());
            let h = format!(
                "{}{next}{}{}{}{k}{}",
                self.c("green"),
                if last { TREE_LAST } else { TREE_CONN },
                self.c("normal"),
                self.c("bold"),
                self.c("normal")
            );
            let nx = format!("{next}{}", if last { TREE_NULL } else { TREE_LINE });
            let j2 = self.visit(&x, &p2, &h, &nx)?;
            if self.json {
                j.insert(k, j2);
            }
        }
        Ok(())
    }

    fn visit(
        &mut self,
        v: &Value,
        path: &[String],
        header: &str,
        next: &str,
    ) -> R<serde_json::Value> {
        let mut j = serde_json::Map::new();
        let r = self.visit_inner(v, path, header, next, &mut j);
        let r = match r {
            // Of one derivation, not of the set it is in: those catch the
            // errors of their members themselves.
            Err(e) if crate::flake_check::is_ifd_error(&e) && self.leaves_out_ifd(path) => {
                let left_out = "omitted due to use of import from derivation";
                match self.json {
                    true => cranix_fetchers::warn(format!("{} {left_out}", path.join("."))),
                    false => self.line(format!(
                        "{header} {}{left_out}{}",
                        self.c("warn"),
                        self.c("normal")
                    )),
                }
                Ok(())
            }
            r => r,
        };
        if let Err(e) = r
            && (path.first().is_none_or(|p| p != "legacyPackages")
                || crate::flake_check::is_ifd_error(&e))
        {
            return Err(e);
        }
        Ok(serde_json::Value::Object(j))
    }

    /// Whether what is at `path` is left out of the tree when evaluating it
    /// needs an import from a derivation.
    fn leaves_out_ifd(&self, path: &[String]) -> bool {
        let p0 = path.first().map_or("", |s| s.as_str());
        match path.len() {
            0 => false,
            1 => p0 == "hydraJobs",
            2 => matches!(
                p0,
                "defaultPackage" | "devShell" | "formatter" | "hydraJobs" | "legacyPackages"
            ),
            3 => matches!(
                p0,
                "checks" | "packages" | "devShells" | "hydraJobs" | "legacyPackages"
            ),
            _ => matches!(p0, "hydraJobs" | "legacyPackages"),
        }
    }

    fn visit_inner(
        &mut self,
        v: &Value,
        path: &[String],
        header: &str,
        next: &str,
        j: &mut serde_json::Map<String, serde_json::Value>,
    ) -> R<()> {
        let p0 = path.first().map_or("", |s| s.as_str());
        let len = path.len();
        let other_system = len >= 2 && !self.all_systems && path[1] != self.system;
        if len == 0
            || (len == 1
                && matches!(
                    p0,
                    "defaultPackage"
                        | "devShell"
                        | "formatter"
                        | "nixosConfigurations"
                        | "nixosModules"
                        | "defaultApp"
                        | "templates"
                        | "overlays"
                ))
            || ((len == 1 || len == 2)
                && matches!(p0, "checks" | "packages" | "devShells" | "apps"))
        {
            self.recurse(v, path, header, next, j)
        } else if (len == 2 && matches!(p0, "defaultPackage" | "devShell" | "formatter"))
            || (len == 3 && matches!(p0, "checks" | "packages" | "devShells"))
        {
            if other_system {
                self.omitted(header, path, "--all-systems");
                Ok(())
            } else if self.is_drv(v)? {
                self.show_drv(v, path, header, j)
            } else {
                // Nix 2.35 warns and goes on.
                cranix_fetchers::warn(format!("{}.name is not a derivation", path.join(".")));
                Ok(())
            }
        } else if len > 0 && p0 == "hydraJobs" {
            if self.is_drv(v)? {
                self.show_drv(v, path, header, j)
            } else {
                self.recurse(v, path, header, next, j)
            }
        } else if len > 0 && p0 == "legacyPackages" {
            if len == 1 {
                self.recurse(v, path, header, next, j)
            } else if !self.legacy {
                self.omitted(header, path, "--legacy");
                Ok(())
            } else if other_system {
                self.omitted(header, path, "--all-systems");
                Ok(())
            } else if self.is_drv(v)? {
                self.show_drv(v, path, header, j)
            } else if len <= 2 {
                self.recurse(v, path, header, next, j)
            } else {
                Ok(())
            }
        } else if (len == 2 && p0 == "defaultApp") || (len == 3 && p0 == "apps") {
            let a = self.attrs(v, path)?;
            let is_app = match a.get_str("type") {
                Some(t) => self.ev.force_plain_str(&t)? == "app",
                None => false,
            };
            if !is_app {
                return err("not an app definition");
            }
            let mut desc = None;
            if let Some(m) = a.get_str("meta")
                && let Value::Attrs(m) = self.ev.force(&m)?
                && let Some(d) = m.get_str("description")
            {
                desc = Some(self.ev.force_plain_str(&d)?);
            }
            if self.json {
                j.insert("type".into(), "app".into());
                if let Some(d) = desc {
                    j.insert("description".into(), d.into());
                }
            } else {
                let d = desc.unwrap_or_else(|| "no description".into());
                let s = format!("{header}: app: {}{d}{}", self.c("bold"), self.c("normal"));
                self.line(s);
            }
            Ok(())
        } else if (len == 1 && p0 == "defaultTemplate") || (len == 2 && p0 == "templates") {
            let d = self.get_str(v, path, "description")?;
            if self.json {
                j.insert("type".into(), "template".into());
                j.insert("description".into(), d.into());
            } else {
                let s = format!(
                    "{header}: template: {}{d}{}",
                    self.c("bold"),
                    self.c("normal")
                );
                self.line(s);
            }
            Ok(())
        } else {
            let (ty, desc) = if (len == 1 && p0 == "overlay") || (len == 2 && p0 == "overlays") {
                ("nixpkgs-overlay", "Nixpkgs overlay")
            } else if len == 2 && p0 == "nixosConfigurations" {
                ("nixos-configuration", "NixOS configuration")
            } else if (len == 1 && p0 == "nixosModule") || (len == 2 && p0 == "nixosModules") {
                ("nixos-module", "NixOS module")
            } else {
                ("unknown", "unknown")
            };
            if self.json {
                j.insert("type".into(), ty.into());
            } else {
                let s = format!("{header}: {}{desc}{}", self.c("warn"), self.c("normal"));
                self.line(s);
            }
            Ok(())
        }
    }
}

/// `flake show`: the tree (or JSON) of a flake's outputs, as Nix prints it.
fn show(
    ev: &Eval,
    cli: &Cli,
    lf: &LockedFlake,
    outputs: &Value,
    all_systems: bool,
    legacy: bool,
    json: bool,
    pretty: bool,
) -> R<String> {
    // Nix writes the colours regardless of where stdout goes; NO_COLOR
    // turns them off.
    let color = !json && !crate::no_color();
    let mut s = Show {
        ev,
        system: cli.system(),
        all_systems,
        legacy,
        json,
        color,
    };
    let outs = match ev.force_attrs(outputs)?.get_str("outputs") {
        Some(o) => o.clone(),
        None => outputs.clone(),
    };
    let header = format!("{}{}{}", s.c("bold"), lf.flake.locked_ref, s.c("normal"));
    let j = s.visit(&outs, &[], &header, "")?;
    Ok(if json {
        if pretty && let Ok(value) = serde_json::from_str::<serde_json::Value>(&j.to_string()) {
            return Ok(format!("{}\n", crate::JsonPretty(true).render(&value)));
        }
        format!("{j}\n")
    } else {
        String::new()
    })
}

struct CheckOptions {
    build: bool,
    all_systems: bool,
    keep_going: bool,
    print_paths: bool,
    /// Prefix of the links to the results.
    link: Option<String>,
}

/// `flake check`: checks the outputs of a flake and builds its checks.
fn check_flake(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    r: &cranix_eval::flake::flakeref::FlakeRef,
    o: &CheckOptions,
) -> R<()> {
    use crate::flake_check::{Checked, Checker};
    let given = |name: &str| crate::given_bool(cli, name).or_else(err);
    let keep_going = o.keep_going || cli.settings.build_options().keep_going;
    let default_ifd = match given("allow-import-from-derivation")? {
        Some(_) => None,
        None => {
            ev.allow_ifd.set(o.build);
            Some(o.build)
        }
    };
    let lf = flake::lock_flake(ev, r, &flags.lock)?;
    // A check that passed for this locked flake is cached with what it
    // found, like other evaluations.
    // Hydra jobs may import from derivations only when the setting is given.
    let kind = format!("check {} {}", o.all_systems, default_ifd.is_some());
    let cache = crate::eval_cache::EvalCache::open(cli, ev, flags.impure, &lf, &kind, "v3");
    let cached = cache.as_ref().and_then(|c| c.get()).and_then(|v| {
        let found: Checked = Checked::from_json(ev, &v)?;
        let valid = found.checks.keys().all(|d| ev.store.is_valid(d));
        valid.then_some(found)
    });
    let report = |e: &cranix_eval::EvalError| eprintln!("{}", crate::render_error(ev, cli, e));
    let found = match cached {
        Some(found) => {
            found.warnings.iter().for_each(cranix_fetchers::warn);
            found
        }
        None => {
            let checker = Checker {
                ev,
                system: cli.system(),
                all_systems: o.all_systems,
                report: keep_going.then_some(&report),
                default_ifd,
                found: Checked::default(),
            };
            let before = cranix_fetchers::messages();
            let found = checker.run(&flake::call_flake(ev, &lf)?)?;
            // What the evaluation itself printed has to appear every time.
            let silent = cranix_fetchers::messages() - before == found.warnings.len();
            if let Some(c) = cache.as_ref().filter(|_| silent && !found.failed) {
                c.put(found.to_json(ev));
            }
            found
        }
    };
    let mut failed = found.failed;
    let mut outputs = Vec::new();
    if o.build && !found.checks.is_empty() {
        let results = o.print_paths || o.link.is_some();
        let mut drvs: Vec<StorePath> = found.checks.keys().cloned().collect();
        if !results {
            // What a cache has builds, and is not needed here.
            drvs = to_build(ev, cli, &drvs);
        }
        let failures = Arc::new(Mutex::new(Failures::default()));
        let mut opts = crate::build_options(cli);
        opts.keep_going |= keep_going;
        opts.failures = Some(failures.clone());
        let built = match drvs.is_empty() {
            true => Ok(()),
            false => build_with(ev, cli, &Wanted::all(&drvs), opts),
        };
        if let Err(BuildError::Failed(e) | BuildError::Impossible(e)) = built {
            let failures = std::mem::take(&mut *failures.lock().unwrap());
            // The checks that failed themselves come first, and a failure
            // behind several checks is shown with the first of them.
            drvs.sort_by_key(|d| !failures.failed.contains_key(d));
            let mut told: BTreeSet<StorePath> = match keep_going {
                true => failures
                    .failed
                    .keys()
                    .filter(|d| drvs.contains(d))
                    .cloned()
                    .collect(),
                false => BTreeSet::new(),
            };
            for d in &drvs {
                let blocked = || failures.blocked_message(&ev.store.dir, d, &mut told);
                let Some(e) = failures.failed.get(d).cloned().or_else(blocked) else {
                    continue;
                };
                let e = e.strip_prefix("error: ").unwrap_or(&e);
                for path in &found.checks[d] {
                    let e = EvalError::new(
                        ErrKind::Other,
                        format!(
                            "failed to build attribute '{path}', build of '{}^*' failed: {e}",
                            ev.store.dir.print(d)
                        ),
                    );
                    match keep_going {
                        true => report(&e),
                        false => return Err(Box::new(e)),
                    }
                    failed = true;
                }
            }
            if !failed {
                return err(e.strip_prefix("error: ").unwrap_or(&e));
            }
        }
        if results && !failed {
            for (n, d) in found.checks.keys().enumerate() {
                let drv = ev.store.read_derivation(d).or_else(err)?;
                for name in drv.outputs.keys() {
                    if let Some(p) = ev.store.output_path(d, &drv, name).or_else(err)? {
                        outputs.push((n, name.clone(), p));
                    }
                }
            }
        }
    }
    if failed {
        return err("some errors were encountered during the evaluation");
    }
    if !found.omitted.is_empty() {
        let omitted: Vec<&str> = found.omitted.iter().map(String::as_str).collect();
        cranix_fetchers::warn(format!(
            "The check omitted these incompatible systems: {}\nUse '--all-systems' to check all.",
            omitted.join(", ")
        ));
    }
    for (n, name, p) in &outputs {
        let p = ev.store.dir.print(p);
        if o.print_paths {
            println!("{p}");
        }
        let Some(link) = &o.link else { continue };
        let mut link = match n {
            0 => link.clone(),
            n => format!("{link}-{n}"),
        };
        if name != "out" {
            link = format!("{link}-{name}");
        }
        link_result(ev, &link, &p).or_else(err)?;
    }
    Ok(())
}

/// Makes `link` a link to the store path `target` that keeps it from being
/// collected.
fn link_result(ev: &Eval, link: &str, target: &str) -> Result<(), String> {
    let link = crate::profiles::absolute(Path::new(link))?;
    if link.is_symlink() {
        std::fs::remove_file(&link).map_err(|e| format!("removing '{}': {e}", link.display()))?;
    }
    std::os::unix::fs::symlink(target, &link)
        .map_err(|e| format!("creating '{}': {e}", link.display()))?;
    ev.store.add_indirect_root(&link)
}

/// Those of `drvs` that no store or cache has all outputs of.
fn to_build(ev: &Eval, cli: &Cli, drvs: &[StorePath]) -> Vec<StorePath> {
    if cli.remote.is_some() {
        return drvs.to_vec();
    }
    let missing = ev.store.query_missing(
        &Wanted::all(drvs),
        &[],
        crate::build_options(cli).substitute,
    );
    let of = |d: &&StorePath| missing.build.contains(d);
    drvs.iter().filter(of).cloned().collect()
}

fn copy_template(src: &Path, dst: &Path, created: &mut Vec<String>) -> Result<(), String> {
    for e in std::fs::read_dir(src).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let from = e.path();
        let to = dst.join(e.file_name());
        let md = std::fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if md.is_dir() {
            std::fs::create_dir_all(&to).map_err(|e| e.to_string())?;
            copy_template(&from, &to, created)?;
        } else if to.symlink_metadata().is_ok() {
            if std::fs::read(&from).ok() != std::fs::read(&to).ok() {
                return Err(format!(
                    "refusing to overwrite existing file '{}'\n please merge it manually with '{}'",
                    to.display(),
                    from.display()
                ));
            }
        } else {
            if md.is_symlink() {
                std::os::unix::fs::symlink(
                    std::fs::read_link(&from).map_err(|e| e.to_string())?,
                    &to,
                )
                .map_err(|e| e.to_string())?;
            } else {
                std::fs::copy(&from, &to).map_err(|e| e.to_string())?;
                use std::os::unix::fs::PermissionsExt;
                let exec = md.permissions().mode() & 0o100 != 0;
                std::fs::set_permissions(
                    &to,
                    std::fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
                )
                .map_err(|e| e.to_string())?;
            }
            created.push(to.display().to_string());
        }
    }
    Ok(())
}

pub fn cmd_flake(
    cli: &Cli,
    args: &[String],
    json_pretty: &crate::JsonPretty,
) -> Result<(), String> {
    let mut args = args.to_vec();
    if matches!(args.first().map(String::as_str), Some("lock" | "update"))
        && let Some(f) = args.iter().find(|a| *a == "--no-write-lock-file")
    {
        return Err(format!("unrecognised flag '{f}'"));
    }
    let flags = take_flake_flags(&mut args)?;
    let sub = if args.is_empty() {
        String::new()
    } else {
        args.remove(0)
    };
    let has = |f: &str| args.iter().any(|a| a == f);
    let positional: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    let ev = new_eval(cli, flags.impure)?;
    let r: R<()> = (|| {
        match sub.as_str() {
            "metadata" | "info" => {
                if sub == "info" {
                    eprintln!(
                        "warning: 'nix flake info' is a deprecated alias for 'nix flake metadata'"
                    );
                }
                let r = flake_ref_arg(&positional).or_else(err)?;
                let lf = flake::lock_flake(&ev, &r, &flags.lock)?;
                if has("--json") {
                    let text = metadata(&ev, &lf, true)?;
                    match serde_json::from_str::<serde_json::Value>(&text) {
                        Ok(v) => crate::print_json(json_pretty, &v),
                        Err(_) => println!("{text}"),
                    }
                } else {
                    println!("{}", metadata(&ev, &lf, false)?);
                }
            }
            // `flake archive`: fetches the flake and its inputs into the
            // store, and copies them to another one with `--to`.
            "archive" => {
                let mut rest = Vec::new();
                let mut to = None;
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    match (a.as_str(), it.len()) {
                        ("--to", 0) => {
                            return err(
                                "flag '--to' requires 1 argument(s), but only 0 were given",
                            );
                        }
                        ("--to", _) => to = it.next().cloned(),
                        _ => rest.push(a.clone()),
                    }
                }
                check_args(&rest, &["--json", "--dry-run", "--no-check-sigs"]).or_else(err)?;
                let r = flake_ref_arg(&rest).or_else(err)?;
                let lf = flake::lock_flake(&ev, &r, &flags.lock)?;
                let mut sources = vec![ev.store.dir.print(&lf.flake.store_path)];
                let dry_run = has("--dry-run");
                let inputs =
                    archive_inputs(&ev, &lf.lock_file.root, dry_run, &mut sources).or_else(err)?;
                if has("--json") {
                    crate::print_json(
                        json_pretty,
                        &serde_json::json!({"path": sources[0], "inputs": inputs}),
                    );
                }
                if let Some(to) = to.filter(|_| !dry_run) {
                    let mut copy = vec!["--to".to_string(), to];
                    if has("--no-check-sigs") {
                        copy.push("--no-check-sigs".into());
                    }
                    copy.extend(sources);
                    crate::copy_cmd::cmd_copy(cli, &copy).or_else(err)?;
                }
            }
            // `flake prefetch REF`: downloads the tree of a flake reference
            // into the store and says where it is and what it hashes to.
            "prefetch" => {
                let (rest, link) = take_out_link(&args).or_else(err)?;
                check_args(&rest, &["--json"]).or_else(err)?;
                let r = flake_ref_arg(&rest).or_else(err)?;
                let resolved = r.resolve(&ev.store, false).or_else(err)?;
                let (path, locked) = resolved.fetch_tree(&ev.store).or_else(err)?;
                let hash = locked
                    .input
                    .get_nar_hash()
                    .ok()
                    .flatten()
                    .map(|h| h.to_sri())
                    .unwrap_or_default();
                let printed = ev.store.dir.print(&path);
                // The hash is printed on its own.
                let mut locked = locked;
                locked.input.attrs.remove("narHash");
                if has("--json") {
                    crate::print_json(
                        json_pretty,
                        &serde_json::json!({
                            "hash": hash,
                            "locked": cranix_fetchers::attrs::to_json(&locked.to_attrs()),
                            "original": cranix_fetchers::attrs::to_json(&resolved.to_attrs()),
                            "storePath": printed,
                        }),
                    );
                } else {
                    eprintln!("Downloaded '{locked}' to '{printed}' (hash '{hash}').");
                }
                if let Some(link) = link {
                    link_result(&ev, &link, &printed).or_else(err)?;
                }
            }
            // `flake prefetch-inputs`: fetches every locked input into the
            // store.
            "prefetch-inputs" => {
                let r = flake_ref_arg(&positional).or_else(err)?;
                let lf = flake::lock_flake(&ev, &r, &flags.lock)?;
                archive_inputs(&ev, &lf.lock_file.root, false, &mut Vec::new()).or_else(err)?;
            }
            // `flake clone REF --dest DIR`: a Git clone of the repository
            // the flake lives in.
            "clone" => {
                let mut dest = None;
                let mut rest = Vec::new();
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    match a.as_str() {
                        "--dest" | "-f" => match it.next() {
                            Some(d) => dest = Some(d.clone()),
                            None => return err(format!("flag '{a}' requires an argument")),
                        },
                        _ => rest.push(a.clone()),
                    }
                }
                let Some(dest) = dest else {
                    return err("missing flag '--dest'");
                };
                check_args(&rest, &[]).or_else(err)?;
                let r = flake_ref_arg(&rest).or_else(err)?;
                let resolved = r.resolve(&ev.store, false).or_else(err)?;
                // A directory is copied.
                if resolved.input.ty() == "path"
                    && let Some(src) =
                        cranix_fetchers::attrs::get_str(&resolved.input.attrs, "path")
                            .ok()
                            .flatten()
                {
                    if Path::new(&dest).exists() {
                        return err(format!("cannot clone into existing path \"{dest}\""));
                    }
                    let status = std::process::Command::new("cp")
                        .args(["-R", &src, &dest])
                        .status()
                        .or_else(|e| err(format!("running cp: {e}")))?;
                    if !status.success() {
                        return err(format!("program 'cp' {status}"));
                    }
                    return Ok(());
                }
                let (url, branch) = clone_source(&resolved.input).or_else(err)?;
                let mut cmd = std::process::Command::new("git");
                cmd.arg("clone").arg(&url);
                if let Some(b) = branch {
                    cmd.args(["--branch", &b]);
                }
                cmd.arg(&dest);
                let status = cmd.status().or_else(|e| err(format!("running git: {e}")))?;
                if !status.success() {
                    return err(format!("program 'git' {status}"));
                }
            }
            "lock" => {
                let r = flake_ref_arg(&positional).or_else(err)?;
                let mut l = flags.lock.clone();
                l.write_lock_file = true;
                l.fail_on_unlocked = true;
                flake::lock_flake(&ev, &r, &l)?;
            }
            "update" => {
                // `flake update [INPUTS...] [--flake REF]`
                let mut l = flags.lock.clone();
                let mut fref = ".".to_string();
                let mut inputs = Vec::new();
                let mut it = args.iter();
                while let Some(a) = it.next() {
                    if a == "--flake" {
                        fref = it.next().cloned().unwrap_or(fref);
                    } else if !a.starts_with('-') {
                        inputs.push(a.clone());
                    }
                }
                if inputs.is_empty() {
                    l.recreate_lock_file = true;
                } else {
                    for i in inputs {
                        let p = parse_input_path(&i).or_else(err)?;
                        if p.is_empty() {
                            return err(
                                "input path to be updated cannot be zero-length; it would refer to the flake itself, not an input",
                            );
                        }
                        l.input_updates.insert(p);
                    }
                }
                let r = flakeref::parse(&fref, Some(&crate::cwd()), false, true).or_else(err)?;
                flake::lock_flake(&ev, &r, &l)?;
            }
            "show" => {
                let r = flake_ref_arg(&positional).or_else(err)?;
                let lf = flake::lock_flake(&ev, &r, &flags.lock)?;
                if crate::given_bool(cli, "allow-import-from-derivation")
                    .or_else(err)?
                    .is_none()
                {
                    ev.allow_ifd.set(false);
                }
                let out = flake::call_flake(&ev, &lf)?;
                print!(
                    "{}",
                    show(
                        &ev,
                        cli,
                        &lf,
                        &out,
                        has("--all-systems"),
                        has("--legacy"),
                        has("--json"),
                        json_pretty.0,
                    )?
                );
            }
            "check" => {
                let (rest, link) = take_out_link(&args).or_else(err)?;
                let known = [
                    "--no-build",
                    "--all-systems",
                    "--print-out-paths",
                    "-k",
                    "--keep-going",
                ];
                check_args(&rest, &known).or_else(err)?;
                let r = flake_ref_arg(&rest).or_else(err)?;
                check_flake(
                    &ev,
                    cli,
                    &flags,
                    &r,
                    &CheckOptions {
                        build: !has("--no-build"),
                        all_systems: has("--all-systems"),
                        keep_going: has("-k") || has("--keep-going"),
                        print_paths: has("--print-out-paths"),
                        link,
                    },
                )?;
            }
            "init" | "new" => {
                let mut tmpl = "templates".to_string();
                let mut it = args.iter();
                let mut dest = crate::cwd();
                while let Some(a) = it.next() {
                    if a == "-t" || a == "--template" {
                        tmpl = it.next().cloned().unwrap_or(tmpl);
                    } else if sub == "new" && !a.starts_with('-') {
                        dest = if a.starts_with('/') {
                            a.clone()
                        } else {
                            format!("{}/{a}", crate::cwd())
                        };
                    }
                }
                let (r, frag) =
                    flakeref::parse_with_fragment(&tmpl, Some(&crate::cwd()), false, true)
                        .or_else(err)?;
                let lf = flake::lock_flake(&ev, &r, &flags.lock)?;
                let out = flake::call_flake(&ev, &lf)?;
                let cands: Vec<String> = if frag.is_empty() {
                    vec!["templates.default".into(), "defaultTemplate".into()]
                } else {
                    vec![format!("templates.{frag}"), frag.clone()]
                };
                let mut found = None;
                for c in &cands {
                    if let Some(v) = select(&ev, &out, &parse_attr_path(c))? {
                        found = Some(v);
                        break;
                    }
                }
                let t = found
                    .ok_or(())
                    .or_else(|_| err(format!("flake '{}' does not provide a template", r)))?;
                let ta = ev.force_attrs(&t)?;
                let p = ta
                    .get_str("path")
                    .ok_or(())
                    .or_else(|_| err("template has no 'path' attribute"))?;
                let src = ev.coerce_to_path(&p, &mut Default::default())?;
                std::fs::create_dir_all(&dest).or_else(|e| err(e.to_string()))?;
                let mut created = Vec::new();
                copy_template(&ev.store.resolve(&src), Path::new(&dest), &mut created)
                    .or_else(err)?;
                for c in &created {
                    eprintln!("wrote: {c}");
                }
                if let Some(m) = ta.get_str("welcomeText") {
                    eprintln!("{}", ev.force_plain_str(&m)?);
                }
                if std::path::Path::new(&dest).join(".git").exists() && !created.is_empty() {
                    let _ = std::process::Command::new("git")
                        .arg("-C")
                        .arg(&dest)
                        .args(["add", "--intent-to-add", "--force", "--"])
                        .args(&created)
                        .status();
                }
            }
            "" => {
                return err("usage: cranix flake metadata|show|lock|update|check|init|new [FLAKE]");
            }
            s => return err(format!("unknown flake subcommand '{s}'")),
        }
        Ok(())
    })();
    r.map_err(|e| crate::render_error(&ev, cli, &e))
}

/// `cranix eval INSTALLABLE`.
/// The value of an installable as `eval` prints it: JSON, raw, or Nix
/// syntax.
pub fn eval_installable_text(
    cli: &Cli,
    spec: &str,
    flags: &FlakeFlags,
    output: &crate::eval_cmd::Output,
) -> Result<String, String> {
    let ev = new_eval(cli, flags.impure)?;
    let r = (|| -> R<String> {
        let inst = lock_installable(&ev, flags, spec)?;
        let cache = output.cache_name().and_then(|name| {
            crate::eval_cache::EvalCache::open(
                cli,
                &ev,
                flags.impure,
                &inst.locked,
                name,
                &inst.frag,
            )
        });
        if let Some(serde_json::Value::String(s)) = cache.as_ref().and_then(|c| c.get())
            && crate::eval_cache::drvs_valid(&ev, &s)
        {
            return Ok(s);
        }
        let before = cranix_fetchers::messages();
        let sel = eval_locked(&ev, cli, &inst, Kind::Eval)?;
        let s = output.text(&ev, &sel.value)?;
        // What the evaluation itself printed has to appear every time, and
        // an error that was printed in place of a value may not last.
        let silent = cranix_fetchers::messages() == before && !s.contains("«error: ");
        if let Some(c) = cache.as_ref().filter(|_| silent) {
            c.put(serde_json::Value::String(s.clone()));
        }
        Ok(s)
    })();
    r.map_err(|e| e.to_string())
}

fn main_program(ev: &Eval, v: &Value) -> R<String> {
    let a = ev.force_attrs(v)?;
    if let Some(m) = a.get_str("meta")
        && let Value::Attrs(m) = ev.force(&m)?
        && let Some(p) = m.get_str("mainProgram")
    {
        return ev.force_plain_str(&p);
    }
    if let Some(p) = a.get_str("pname") {
        return ev.force_plain_str(&p);
    }
    let name = ev.force_plain_str(
        &(a.get_str("name")
            .ok_or(())
            .or_else(|_| err("derivation has no name"))?),
    )?;
    let parsed = ev.call(&ev.global("__parseDrvName").unwrap(), Value::str(name))?;
    ev.force_plain_str(&(ev.force_attrs(&parsed)?.get_str("name").unwrap()))
}

/// How a program is started: [`exec`] or [`run_and_wait`].
pub type Start = fn(&str, &[String], &BTreeMap<String, String>) -> Result<(), String>;

/// Runs `prog` and returns when it ends.
pub fn run_and_wait(
    prog: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
) -> Result<(), String> {
    let status = std::process::Command::new(prog)
        .args(args)
        .envs(env)
        .status()
        .map_err(|e| format!("unable to execute '{prog}': {e}"))?;
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(0), _) => Ok(()),
        (Some(c), _) => Err(format!("program '{prog}' failed with exit code {c}")),
        (_, s) => Err(format!(
            "program '{prog}' failed due to signal {}",
            s.unwrap_or_default()
        )),
    }
}

/// Replaces this process with `prog`.
pub fn exec(prog: &str, args: &[String], env: &BTreeMap<String, String>) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let e = std::process::Command::new(prog).args(args).envs(env).exec();
    Err(format!("unable to execute '{prog}': {e}"))
}

/// `run`, `shell` and `develop`.
pub fn cmd_run_like(cli: &Cli, cmd: &str, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let flags = take_flake_flags(&mut args)?;
    let (mine, passthru): (Vec<String>, Vec<String>) = match args.iter().position(|a| a == "--") {
        Some(i) => (args[..i].to_vec(), args[i + 1..].to_vec()),
        None if cmd == "run" && !args.is_empty() => {
            let first = args.iter().position(|a| !a.starts_with('-')).unwrap_or(0);
            (
                args[..=first.min(args.len() - 1)].to_vec(),
                args[first + 1..].to_vec(),
            )
        }
        None => (args.clone(), Vec::new()),
    };
    let mut command: Option<Vec<String>> = None;
    let mut profile: Option<String> = None;
    let mut specs = Vec::new();
    let mut it = mine.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-c" | "--command" => {
                let mut c: Vec<String> = it.by_ref().cloned().collect();
                c.extend(passthru.iter().cloned());
                command = Some(c);
                break;
            }
            // `print-dev-env --profile P`, as direnv's `use flake` calls it.
            "--profile" => profile = it.next().cloned(),
            a if a.starts_with('-') => {}
            a => specs.push(a.to_string()),
        }
    }
    if specs.is_empty() {
        specs.push(".".into());
    }
    let ev = new_eval(cli, flags.impure)?;
    let kind = match cmd {
        "run" => Kind::Run,
        "develop" | "print-dev-env" => Kind::Develop,
        _ => Kind::Build,
    };
    let r: Result<(), String> = (|| {
        match cmd {
            "run" => {
                let sel = eval_installable(&ev, cli, &flags, &specs[0], kind)
                    .map_err(|e| e.to_string())?;
                let a = ev.force_attrs(&sel.value).map_err(|e| e.to_string())?;
                let is_app = matches!(a.get_str("type").map(|t| ev.force(&t)), Some(Ok(Value::Str(ref s))) if s.s == "app");
                let prog = if is_app {
                    let p = a
                        .get_str("program")
                        .ok_or("app has no 'program' attribute")?;
                    let mut ctx = Default::default();
                    let s = ev
                        .coerce_to_string(
                            &p,
                            &cranix_eval::eval::CoerceOpts {
                                more: false,
                                copy: true,
                            },
                            &mut ctx,
                        )
                        .map_err(|e| e.to_string())?;
                    let drvs: Vec<(StorePath, String)> = ctx
                        .iter()
                        .filter_map(|c| match c {
                            cranix_eval::value::CtxElem::Built { drv, output } => {
                                Some((ev.store.dir.parse(drv).ok()?, output.to_string()))
                            }
                            _ => None,
                        })
                        .collect();
                    realise(&ev, cli, &drvs)?;
                    s
                } else {
                    let drvs = drvs_of(&ev, &sel.value).map_err(|e| e.to_string())?;
                    let outs = realise(&ev, cli, &drvs)?;
                    let mp = main_program(&ev, &sel.value).map_err(|e| e.to_string())?;
                    format!("{}/bin/{mp}", outs[0])
                };
                let real = ev.store.resolve(&prog);
                exec(&real.to_string_lossy(), &passthru, &BTreeMap::new())
            }
            "shell" => {
                let mut bins = Vec::new();
                for s in &specs {
                    let sel =
                        eval_installable(&ev, cli, &flags, s, kind).map_err(|e| e.to_string())?;
                    let drvs = drvs_of(&ev, &sel.value).map_err(|e| e.to_string())?;
                    for o in realise(&ev, cli, &drvs)? {
                        bins.push(format!("{}/bin", ev.store.resolve(&o).display()));
                    }
                }
                let path = std::env::var("PATH").unwrap_or_default();
                let mut env = BTreeMap::new();
                env.insert("PATH".to_string(), format!("{}:{path}", bins.join(":")));
                match command {
                    Some(c) if !c.is_empty() => exec(&c[0], &c[1..], &env),
                    _ => exec(
                        &std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into()),
                        &[],
                        &env,
                    ),
                }
            }
            "print-dev-env" => {
                let (drv_path, _) = dev_drv(&ev, cli, &flags, &specs[0])?;
                let (rc, _, _) = dev_env(&ev, cli, &drv_path)?;
                // The profile gets a generation with the environment's
                // shell code, which nix-direnv links as its GC root.
                if let Some(p) = &profile {
                    let sp = ev
                        .store
                        .add_text("dev-env", rc.as_bytes(), &Default::default())?;
                    let p = crate::profiles::absolute(std::path::Path::new(p))?;
                    crate::profiles::set_generation(cli, &ev.store, &p, &ev.store.dir.print(&sp))?;
                }
                print!("{rc}");
                Ok(())
            }
            _ => develop(&ev, cli, &flags, &specs[0], command),
        }
    })();
    r
}

/// The derivation `spec` names: a `.drv` path, as `nix-shell FILE`
/// passes it, needs no evaluation and has no flake; otherwise the flake
/// installable's derivation.
fn dev_drv(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    spec: &str,
) -> Result<(StorePath, Option<Installable>), String> {
    let d = spec.strip_suffix("^*").unwrap_or(spec);
    if d.starts_with('/') && d.ends_with(".drv") {
        return Ok((ev.store.dir.parse(d)?, None));
    }
    let inst = lock_installable(ev, flags, spec).map_err(|e| e.to_string())?;
    let sel = eval_locked(ev, cli, &inst, Kind::Develop).map_err(|e| e.to_string())?;
    let drvs = drvs_of(ev, &sel.value).map_err(|e| e.to_string())?;
    let (drv_path, _) = drvs
        .into_iter()
        .next()
        .ok_or("installable is not a derivation")?;
    Ok((drv_path, Some(inst)))
}

/// The shell code of a derivation's build environment, with its inputs
/// built: the variables, `stdenv/setup` and the `shellHook`, as both
/// `develop` and `print-dev-env` (direnv's `use flake`) use it. Also the
/// build directory and the derivation.
pub fn dev_env(
    ev: &Eval,
    cli: &Cli,
    drv_path: &StorePath,
) -> Result<(String, std::path::PathBuf, cranix_core::Derivation), String> {
    let drv = ev.store.read_derivation(drv_path)?;
    let mut inputs = Vec::new();
    for (d, outs) in &drv.input_drvs {
        for o in outs {
            inputs.push((d.clone(), o.clone()));
        }
    }
    realise_opt(ev, cli, &inputs, true)?;
    let tmp = std::env::temp_dir().join(format!("cranix-develop-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let mut rc = String::from("unset shellHook\n");
    let cwd = crate::cwd();
    for (k, v) in &drv.env {
        let v = if drv.outputs.contains_key(k) {
            format!("{cwd}/outputs/{k}")
        } else {
            v.clone()
        };
        rc.push_str(&format!("export {k}={}\n", shell_quote(&v)));
    }
    // A build directory made when the code runs, as Nix does: direnv
    // caches the code of print-dev-env and sources it long after this
    // process and its directories are gone.
    rc.push_str(
        "export NIX_BUILD_TOP=\"$(mktemp -d -t nix-shell.XXXXXX)\"\nexport TMPDIR=\"$NIX_BUILD_TOP\" TEMPDIR=\"$NIX_BUILD_TOP\" TMP=\"$NIX_BUILD_TOP\" TEMP=\"$NIX_BUILD_TOP\"\nexport IN_NIX_SHELL=impure\nunset NIX_ENFORCE_PURITY\n",
    );
    rc.push_str(
        "if [ -n \"$stdenv\" ] && [ -e \"$stdenv/setup\" ]; then source \"$stdenv/setup\"; fi\n",
    );
    rc.push_str("export PATH=\"$PATH${ORIG_PATH:+:$ORIG_PATH}\"\nunset ORIG_PATH\n");
    rc.push_str("eval \"${shellHook:-}\"\n");
    Ok((rc, tmp, drv))
}

/// Starts a shell in the environment that `dev_env` describes, as
/// `nix-shell` does for a derivation: its variables, `stdenv/setup`, the
/// `shellHook` and the build directory, in an interactive bash.
pub fn run_shell(
    ev: &Eval,
    cli: &Cli,
    drv: &cranix_core::Derivation,
    rc: &str,
    tmp: &std::path::Path,
    command: Option<Vec<String>>,
    start: Start,
) -> Result<(), String> {
    // As `nix-shell`: the prompt settings, and the `$SHELL` of the
    // derivation's environment.
    let rc = shell_rc(cli, None, &mut rc.to_string(), command.as_deref());
    let bash = drv
        .env
        .get("SHELL")
        .filter(|s| ev.store.resolve(s).exists())
        .map(|s| ev.store.resolve(s).to_string_lossy().into_owned());
    run_shell_impl(&rc, tmp, command, bash, start)
}

/// `nix develop`: the derivation's environment with its inputs built and
/// `stdenv/setup` sourced, then its `shellHook`, in an interactive bash
/// (from the flake's `nixpkgs` input, as in Nix) or running `--command`.
fn develop(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    spec: &str,
    command: Option<Vec<String>>,
) -> Result<(), String> {
    let (drv_path, inst) = dev_drv(ev, cli, flags, spec)?;
    let (mut rc, tmp, drv) = dev_env(ev, cli, &drv_path)?;
    let command = command.filter(|c| !c.is_empty());
    let rc = shell_rc(cli, inst.as_ref(), &mut rc, command.as_deref());
    let bash = inst
        .as_ref()
        .and_then(|i| interactive_bash(ev, cli, flags, i))
        .unwrap_or_else(|| {
            drv.env
                .get("SHELL")
                .filter(|s| ev.store.resolve(s).exists())
                .map(|s| ev.store.resolve(s).to_string_lossy().into_owned())
                .unwrap_or_else(|| "bash".into())
        });
    run_shell_impl(&rc, &tmp, command, Some(bash), exec)
}

/// The shell code that starts the environment of `drv`: the variables of
/// `dev_env`'s code, the shell's prompt settings, and the command to run.
pub fn shell_rc(
    cli: &Cli,
    inst: Option<&Installable>,
    rc: &mut String,
    command: Option<&[String]>,
) -> String {
    match command {
        Some(c) => rc.push_str(&format!(
            "exec {}\n",
            c.iter()
                .map(|x| shell_quote(x))
                .collect::<Vec<_>>()
                .join(" ")
        )),
        None => {
            *rc = format!(
                "[ -n \"$PS1\" ] && [ -e ~/.bashrc ] && source ~/.bashrc;\nshopt -u expand_aliases\n{rc}\nshopt -s expand_aliases\n"
            );
            // The flake's `nixConfig` overrides the configuration.
            let setting =
                |k: &str, dflt: &str| match inst.and_then(|i| i.locked.flake.config.get(k)) {
                    Some(flake::ConfigValue::Str(v)) => v.clone(),
                    _ => dflt.to_string(),
                };
            let st = &cli.settings;
            let (p, pre, suf) = (
                setting("bash-prompt", &st.bash_prompt),
                setting("bash-prompt-prefix", &st.bash_prompt_prefix),
                setting("bash-prompt-suffix", &st.bash_prompt_suffix),
            );
            if !p.is_empty() {
                rc.push_str(&format!("[ -n \"$PS1\" ] && PS1={};\n", shell_quote(&p)));
            }
            if !pre.is_empty() {
                rc.push_str(&format!(
                    "[ -n \"$PS1\" ] && PS1={}\"$PS1\";\n",
                    shell_quote(&pre)
                ));
            }
            if !suf.is_empty() {
                rc.push_str(&format!("[ -n \"$PS1\" ] && PS1+={};\n", shell_quote(&suf)));
            }
        }
    }
    rc.clone()
}

/// Writes `rc` next to `tmp` and starts `bash` with it: interactively on a
/// terminal, through `$BASH_ENV` off one, or running `command`.
fn run_shell_impl(
    rc: &str,
    tmp: &Path,
    command: Option<Vec<String>>,
    bash: Option<String>,
    start: Start,
) -> Result<(), String> {
    let rcfile = tmp.join("rc");
    std::fs::File::create(&rcfile)
        .and_then(|mut f| f.write_all(rc.as_bytes()))
        .map_err(|e| e.to_string())?;
    let rcpath = rcfile.to_string_lossy().into_owned();
    let bash = bash.unwrap_or_else(|| "bash".into());
    let mut env = BTreeMap::new();
    env.insert(
        "ORIG_PATH".into(),
        std::env::var("PATH").unwrap_or_default(),
    );
    env.insert("SHELL".into(), bash.clone());
    if command.is_some() {
        return start(&bash, &[rcpath], &env);
    }
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        start(&bash, &["--rcfile".into(), rcpath], &env)
    } else {
        // Commands piped in run in a non-interactive bash, which reads
        // `$BASH_ENV` instead of an rc file.
        env.insert("BASH_ENV".into(), rcpath);
        start(&bash, &[], &env)
    }
}

/// `bashInteractive` from the flake's `nixpkgs` input (or the `nixpkgs`
/// registry entry), built if needed, as `nix develop` uses it.
fn interactive_bash(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    inst: &Installable,
) -> Option<String> {
    let input = match inst.locked.lock_file.root.inputs.borrow().get("nixpkgs") {
        Some(flake::lockfile::Edge::Node(n)) => n.locked.as_ref().map(|l| l.locked.to_string()),
        _ => None,
    };
    let spec = format!(
        "{}#legacyPackages.{}.bashInteractive",
        input.unwrap_or_else(|| "flake:nixpkgs".into()),
        cli.system()
    );
    let r: Result<String, String> = (|| {
        let sel =
            eval_installable(ev, cli, flags, &spec, Kind::Build).map_err(|e| e.to_string())?;
        let drvs = drvs_of(ev, &sel.value).map_err(|e| e.to_string())?;
        let outs = realise(ev, cli, &drvs)?;
        let bash = ev
            .store
            .resolve(&format!("{}/bin/bash", outs.first().ok_or("no output")?));
        Ok(bash.to_string_lossy().into_owned())
    })();
    r.ok().filter(|b| std::path::Path::new(b).exists())
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Resolves a `flake:` search path entry (`nixpkgs=flake:nixpkgs`) to the
/// store path of the fetched flake, as Nix does on the first lookup.
pub fn resolve_search_entry(store: &cranix_store::Store, entry: &str) -> Result<String, String> {
    let r = entry
        .strip_prefix("flake:")
        .ok_or_else(|| format!("unsupported search path entry '{entry}'"))?;
    let fr = flakeref::parse(r, None, true, true)?;
    let fr = if fr.input.is_direct() {
        fr
    } else {
        fr.resolve(store, false)?
    };
    let (sp, _) = fr.fetch_tree(store)?;
    let p = store.dir.print(&sp);
    Ok(if fr.subdir.is_empty() {
        p
    } else {
        format!("{p}/{}", fr.subdir)
    })
}
