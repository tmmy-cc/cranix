//! The installables of a command line, and the store they are looked up in.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use cranix_core::derivation::{Derivation, downstream_placeholder};
use cranix_core::store_path::FileIngestion;
use cranix_core::{Hash, NarInfo, StoreDir, StorePath, nar};
use cranix_eval::ast::Pos;
use cranix_eval::error::Frame;
use cranix_eval::eval::err;
use cranix_eval::flake::flakeref;
use cranix_eval::value::CtxElem;
use cranix_eval::{Eval, R, Value, print};
use cranix_store::binary_cache::BinaryCache;
use cranix_store::realisation::{DrvOutput, Realisation};
use cranix_store::wanted::Wanted;
use cranix_store::{Missing, PathInfo, Registered, Store};

use crate::eval_cache::EvalCache;
use crate::flake_cmd::{self, FlakeFlags};
use crate::{Cli, remote, render_error};

/// Where installables are taken from: a file or an expression, or else the
/// flakes and store paths they name.
#[derive(Default)]
pub struct Source {
    pub file: Option<String>,
    pub expr: Option<String>,
    pub flags: FlakeFlags,
}

/// Removes the options that name a [`Source`] from `args`.
pub fn take_source(args: &mut Vec<String>) -> Result<Source, String> {
    let flags = flake_cmd::take_flake_flags(args)?;
    let mut s = Source {
        file: None,
        expr: None,
        flags,
    };
    let mut rest = Vec::new();
    let mut it = std::mem::take(args).into_iter();
    while let Some(a) = it.next() {
        let to = match a.as_str() {
            "-f" | "--file" => &mut s.file,
            "--expr" => &mut s.expr,
            _ => {
                rest.push(a);
                continue;
            }
        };
        *to = Some(it.next().ok_or_else(|| no_value(&a))?);
    }
    if s.file.is_some() && s.expr.is_some() {
        return Err("'--file' and '--expr' are exclusive".into());
    }
    *args = rest;
    Ok(s)
}

/// The installables that `--stdin` reads, with white space between them.
pub fn from_stdin() -> Result<Vec<String>, String> {
    let text = std::io::read_to_string(std::io::stdin())
        .map_err(|e| format!("reading standard input: {e}"))?;
    Ok(text.split_whitespace().map(String::from).collect())
}

/// Whether `a` only says how much is printed.
pub fn is_verbosity(a: &str) -> bool {
    a == "--debug"
        || a.strip_prefix('-')
            .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c == b'v'))
}

/// Says that the option `a` lacks its value.
pub fn no_value(a: &str) -> String {
    format!("flag '{a}' requires 1 argument(s), but only 0 were given")
}

/// The installables among `args`, which may have no other options than
/// `--stdin` and those that only say how much is printed.
pub fn only_specs(args: Vec<String>) -> Result<Vec<String>, String> {
    let mut specs = Vec::new();
    let mut stdin = false;
    for a in args {
        match a.as_str() {
            "--stdin" => stdin = true,
            "-L" | "--print-build-logs" => {}
            _ if is_verbosity(&a) => {}
            _ if a.starts_with('-') => return Err(unknown_flag(&a)),
            _ => specs.push(a),
        }
    }
    if stdin {
        specs.extend(from_stdin()?);
    }
    Ok(specs)
}

/// What messages call the installable `spec`.
pub fn what(cli: &Cli, source: &Source, spec: &str) -> String {
    if source.is_value() || spec.starts_with('/') && !spec.contains('#') && spec.contains("/store/")
    {
        return spec.to_string();
    }
    match flakeref::parse_with_fragment(split_outputs(spec).0, Some(&crate::cwd()), true, true) {
        Ok((r, frag)) if frag.is_empty() => {
            format!("{r}#packages.{}.default", cli.system())
        }
        Ok((r, frag)) => format!("{r}#{}", frag.trim_start_matches('.')),
        Err(_) => spec.to_string(),
    }
}

/// The value of the installable `spec`, looked for where `kind` is.
pub fn value_of(
    ev: &Eval,
    cli: &Cli,
    source: &Source,
    spec: &str,
    kind: flake_cmd::Kind,
) -> R<Value> {
    let spec = split_outputs(spec).0;
    if source.is_value() {
        return source.select(ev, cli, &mut None, spec);
    }
    if names_store_path(&ev.store.dir, spec) {
        return err(format!(
            "installable '{spec}' does not correspond to a Nix language value"
        ));
    }
    flake_cmd::eval_installable(ev, cli, &source.flags, spec, kind).map(|s| s.value)
}

pub fn unknown_flag(a: &str) -> String {
    format!("unrecognised flag '{a}'")
}

/// What an installable stands for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Item {
    /// A store path, and what the command line calls it.
    Path(StorePath, String),
    /// Outputs of a derivation; `None` for all of them.
    Built(StorePath, Option<BTreeSet<String>>),
}

/// What a store knows of a path.
#[derive(Clone)]
pub struct Entry {
    pub info: PathInfo,
    pub reg: Registered,
    /// The rest of what a binary cache says.
    pub cached: Option<NarInfo>,
}

/// The store a command reads: a local one, a daemon or a binary cache.
pub struct View {
    dir: StoreDir,
    /// The local store. Next to a daemon it is the one of the user, which
    /// holds what was evaluated and added here.
    local: Option<Store>,
    daemon: Option<remote::Session>,
    /// Where evaluation keeps the derivations for `daemon` when a setting
    /// names it.
    evaluated: Option<Store>,
    cache: Option<(BinaryCache, String)>,
    /// The evaluator, whose store holds the derivations it made.
    ev: Option<Rc<Eval>>,
    known: BTreeMap<StorePath, Option<Rc<Entry>>>,
    /// The paths of derivation outputs that were looked up.
    outputs_of: BTreeMap<(StorePath, String), Option<StorePath>>,
}

impl View {
    pub fn open(cli: &Cli) -> Result<View, String> {
        let mut v = View {
            dir: StoreDir::default(),
            local: None,
            daemon: None,
            evaluated: None,
            cache: None,
            ev: None,
            known: BTreeMap::new(),
            outputs_of: BTreeMap::new(),
        };
        if let Some(u) = crate::store_url(cli) {
            let cache = crate::open_cache(&u, &cli.settings)?;
            v.dir = StoreDir::new(cache.info()?.store_dir);
            v.cache = Some((cache, u));
        } else if let Some(u) = &cli.remote {
            let mut s = remote::Session::with_settings(u, cli)?;
            v.dir = s.store_dir()?;
            v.daemon = Some(s);
            // A home directory that cannot be written to has none.
            v.evaluated = remote::eval_store(u).ok();
        } else {
            let store = crate::open_store(cli)?;
            v.dir = store.dir.clone();
            if cli.store.is_none()
                && let Some(u) = crate::auto_daemon()
            {
                v.daemon = Some(remote::Session::with_settings(&u, cli)?);
            }
            v.local = Some(store);
        }
        Ok(v)
    }

    pub fn dir(&self) -> &StoreDir {
        &self.dir
    }

    /// What is known of `p`, if it is valid.
    pub fn info(&mut self, p: &StorePath) -> Result<Option<Rc<Entry>>, String> {
        if let Some(e) = self.known.get(p) {
            return Ok(e.clone());
        }
        let e = self.lookup(p)?.map(Rc::new);
        self.known.insert(p.clone(), e.clone());
        Ok(e)
    }

    fn lookup(&mut self, p: &StorePath) -> Result<Option<Entry>, String> {
        if let Some(s) = &mut self.daemon
            && let Some((info, reg)) = s.query_registered(p)?
        {
            return Ok(Some(Entry {
                info,
                reg,
                cached: None,
            }));
        }
        if let Some(s) = &self.local
            && let Some(info) = s.query_info(p)?
        {
            let reg = s.query_registered(p)?;
            return Ok(Some(Entry {
                info,
                reg,
                cached: None,
            }));
        }
        let Some((cache, _)) = &self.cache else {
            return Ok(None);
        };
        let ni = cache.query_narinfo(&self.dir, p.hash_part())?;
        Ok(ni.filter(|ni| ni.path == *p).map(|ni| Entry {
            info: PathInfo {
                path: ni.path.clone(),
                nar_hash: ni.nar_hash.clone(),
                nar_size: ni.nar_size,
                references: ni.references.clone(),
                deriver: ni.deriver.clone(),
                ca: ni.ca.clone(),
            },
            reg: Registered {
                sigs: ni.sigs.clone(),
                ..Registered::default()
            },
            cached: Some(ni),
        }))
    }

    /// What is known of `p`, which has to be valid.
    pub fn valid(&mut self, p: &StorePath) -> Result<Rc<Entry>, String> {
        self.info(p)?
            .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(p)))
    }

    /// Says which of `paths`, which nothing builds, are not valid. Returns
    /// the first of them.
    pub fn missing<'a>(
        &mut self,
        paths: impl IntoIterator<Item = &'a StorePath>,
    ) -> Result<Option<StorePath>, String> {
        let mut missing = BTreeSet::new();
        for p in paths {
            if self.info(p)?.is_none() {
                missing.insert(p.clone());
            }
        }
        if !missing.is_empty() {
            eprintln!("don't know how to build these paths:");
        }
        for p in &missing {
            eprintln!("  {}", self.dir.print(p));
        }
        Ok(missing.pop_first())
    }

    /// Fails unless `paths`, which nothing builds, are valid.
    pub fn need<'a>(
        &mut self,
        paths: impl IntoIterator<Item = &'a StorePath>,
    ) -> Result<(), String> {
        for p in paths {
            if self.info(p)?.is_none() {
                return Err(format!(
                    "path '{}' is required, but there is no substituter that can build it",
                    self.dir.print(p)
                ));
            }
        }
        Ok(())
    }

    /// Adds signatures to a valid path.
    pub fn add_signatures(&mut self, p: &StorePath, sigs: &[String]) -> Result<(), String> {
        self.known.remove(p);
        if let Some(s) = &mut self.daemon
            && s.query_path_info(p)?.is_some()
        {
            return s.add_signatures(p, sigs);
        }
        match &self.local {
            Some(s) => s.add_signatures(p, sigs),
            None => Err(self.unsupported("addSignatures")),
        }
    }

    /// Every valid path.
    pub fn all(&mut self) -> Result<BTreeSet<StorePath>, String> {
        if let Some((cache, _)) = &self.cache {
            let all = cache.all_paths(&self.dir)?;
            return all
                .map(BTreeSet::from_iter)
                .ok_or_else(|| self.unsupported("queryAllValidPaths"));
        }
        match (&mut self.daemon, &self.local) {
            (Some(s), _) => s.query_all_valid_paths(),
            (None, Some(s)) => Ok(s.valid_paths()?.into_iter().collect()),
            (None, None) => Ok(BTreeSet::new()),
        }
    }

    /// The closure of `p`, if all of it is valid.
    pub fn whole_closure(&mut self, p: &StorePath) -> Result<Option<Vec<Rc<Entry>>>, String> {
        let mut seen = BTreeSet::from([p.clone()]);
        let mut todo = vec![p.clone()];
        let mut out = Vec::new();
        while let Some(p) = todo.pop() {
            let Some(e) = self.info(&p)? else {
                return Ok(None);
            };
            for r in &e.info.references {
                if seen.insert(r.clone()) {
                    todo.push(r.clone());
                }
            }
            out.push(e);
        }
        Ok(Some(out))
    }

    pub fn closure(
        &mut self,
        roots: impl IntoIterator<Item = StorePath>,
    ) -> Result<BTreeSet<StorePath>, String> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<StorePath> = roots.into_iter().collect();
        while let Some(p) = todo.pop() {
            if seen.contains(&p) {
                continue;
            }
            let e = self.valid(&p)?;
            todo.extend(e.info.references.iter().cloned());
            seen.insert(p);
        }
        Ok(seen)
    }

    /// Whether this is a binary cache, whose list of all paths is in the
    /// order of their hash parts.
    pub fn is_cache(&self) -> bool {
        self.cache.is_some()
    }

    /// `paths` with each after the ones it refers to, as Nix lists them.
    pub fn sorted(&mut self, paths: &BTreeSet<StorePath>) -> Result<Vec<StorePath>, String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for p in paths {
            // The path, and whether what it refers to is listed.
            let mut todo = vec![(p.clone(), false)];
            while let Some((p, done)) = todo.pop() {
                if done {
                    out.push(p);
                    continue;
                }
                if !seen.insert(p.clone()) {
                    continue;
                }
                todo.push((p.clone(), true));
                if let Some(e) = self.info(&p)? {
                    let refs = e.info.references.iter().rev();
                    todo.extend(
                        refs.filter(|r| paths.contains(*r))
                            .map(|r| (r.clone(), false)),
                    );
                }
            }
        }
        Ok(out)
    }

    pub fn read_derivation(&mut self, p: &StorePath) -> Result<Derivation, String> {
        let stores = [
            self.ev.as_ref().map(|e| &e.store),
            self.local.as_ref(),
            self.evaluated.as_ref(),
        ];
        for s in stores.into_iter().flatten() {
            if s.dir == self.dir && s.is_valid(p) {
                return s.read_derivation(p);
            }
        }
        let remote = self.daemon.is_some() || self.cache.is_some();
        if remote && let Some(e) = self.info(p)? {
            let shown = self.dir.print(p);
            let tmp = crate::private_temp_dir("cranix-drv")?;
            let file = tmp.join("drv");
            let text = self.fetch(&e, &file).and_then(|()| {
                let io = |e| format!("reading '{shown}': {e}");
                // A link would lead out of the directory.
                if !std::fs::symlink_metadata(&file).map_err(io)?.is_file() {
                    return Err(format!("path '{shown}' is not a regular file"));
                }
                std::fs::read_to_string(&file).map_err(io)
            });
            let _ = std::fs::remove_dir_all(&tmp);
            let name = p.name().strip_suffix(".drv").unwrap_or(p.name());
            return Derivation::parse(&self.dir, name, &text?)
                .map_err(|e| format!("parsing derivation '{shown}': {e}"));
        }
        Err(format!("path '{}' is not valid", self.dir.print(p)))
    }

    /// Unpacks a path of the daemon or the cache to `dest`.
    fn fetch(&mut self, e: &Entry, dest: &Path) -> Result<(), String> {
        if let Some(s) = &mut self.daemon {
            let shown = self.dir.print(&e.info.path);
            cranix_store::pipe::piped(
                |w| s.nar_from_path(&e.info.path, w),
                |nar| nar::restore(nar, dest).map_err(|x| format!("unpacking '{shown}': {x}")),
            )?;
        } else if let (Some((cache, _)), Some(ni)) = (&self.cache, &e.cached) {
            cache.fetch_nar(&self.dir, ni, dest)?;
        }
        Ok(())
    }

    /// The valid paths that refer to `p`.
    pub fn referrers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
        match (&mut self.daemon, &self.local) {
            (Some(s), _) => s.query_referrers(p),
            (None, Some(s)) => s.referring_paths(p),
            (None, None) => Err(self.unsupported("queryReferrers")),
        }
    }

    /// The valid derivations with the output `p`.
    pub fn valid_derivers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
        match (&mut self.daemon, &self.local) {
            (Some(s), _) => s.query_valid_derivers(p),
            (None, Some(s)) => s.valid_derivers(p),
            (None, None) => Err(self.unsupported("queryValidDerivers")),
        }
    }

    /// The roots of the garbage collector, with the path each keeps.
    pub fn roots(&mut self) -> Result<BTreeSet<(String, StorePath)>, String> {
        match (&mut self.daemon, &self.local) {
            (Some(s), _) => Ok(s.find_roots()?.into_iter().collect()),
            (None, Some(s)) => Ok(s
                .list_roots()?
                .into_iter()
                .map(|(link, p)| (link.to_string_lossy().into_owned(), p))
                .collect()),
            (None, None) => Err(self.unsupported("findRoots")),
        }
    }

    fn unsupported(&self, what: &str) -> String {
        let url = self.cache.as_ref().map_or("", |(_, url)| url);
        format!(
            "operation '{what}' is not supported by store '{}'",
            cranix_store::binary_cache::redact_url(url)
        )
    }

    /// The path of an output of a derivation, if it is known. Outputs that
    /// depend on content-addressed ones are those of the derivation with
    /// its inputs resolved.
    pub fn output_path(
        &mut self,
        drv: &StorePath,
        d: &Derivation,
        output: &str,
    ) -> Result<Option<StorePath>, String> {
        if let Some(p) = d.outputs.get(output).and_then(|o| o.path.clone()) {
            return Ok(Some(p));
        }
        if let Some(p) = self.realised(drv, output)? {
            return Ok(Some(p));
        }
        if d.input_drvs.is_empty() {
            return Ok(None);
        }
        let mut inputs = BTreeMap::new();
        for (i, outs) in &d.input_drvs {
            for o in outs {
                let key = (i.clone(), o.clone());
                let p = match self.outputs_of.get(&key) {
                    Some(p) => p.clone(),
                    None => {
                        let of = self.read_derivation(i)?;
                        self.output_path(i, &of, o)?
                    }
                };
                self.outputs_of.insert(key.clone(), p.clone());
                let Some(p) = p else { return Ok(None) };
                inputs.insert(key, p);
            }
        }
        let resolved = d.resolve(&self.dir, &inputs)?;
        if let Some(p) = resolved.outputs.get(output).and_then(|o| o.path.clone()) {
            return Ok(Some(p));
        }
        let drv = self.dir.make_text_path(
            &format!("{}.drv", resolved.name),
            &Hash::sha256(resolved.to_aterm(&self.dir).as_bytes()),
            &resolved.references(),
        )?;
        self.realised(&drv, output)
    }

    /// What the store knows of the builds that made `paths`. A daemon of
    /// this machine keeps that in a database that can be read.
    pub fn realisations(
        &mut self,
        paths: &BTreeSet<StorePath>,
    ) -> Result<Vec<Realisation>, String> {
        if let Some(s) = &mut self.daemon {
            if !s.is_local() {
                return Ok(Vec::new());
            }
            // Users that may not read the database do without.
            let trace = Store::trace_store(&s.store_dir()?).ok().flatten();
            return Ok(trace
                .and_then(|s| s.realisations_of(paths).ok())
                .unwrap_or_default());
        }
        match (&self.cache, &self.local) {
            (None, Some(s)) => s.realisations_of(paths),
            _ => Ok(Vec::new()),
        }
    }

    /// The path that output `output` of `drv` was built to.
    fn realised(&mut self, drv: &StorePath, output: &str) -> Result<Option<StorePath>, String> {
        if let Some(s) = &mut self.daemon {
            return s.query_realisation(drv, output);
        }
        let id = DrvOutput::new(drv.clone(), output);
        let r = match (&self.cache, &self.local) {
            (Some((cache, _)), _) => cache.query_realisation(&id)?,
            (None, Some(s)) => s.query_realisation(&id)?,
            (None, None) => None,
        };
        Ok(r.map(|r| r.out_path))
    }

    /// The outputs `items` name of each derivation, with their paths.
    fn named(
        &mut self,
        drv: &StorePath,
        outputs: Option<&BTreeSet<String>>,
    ) -> Result<Vec<(String, Option<StorePath>)>, String> {
        let d = self.read_derivation(drv)?;
        let names = match outputs {
            Some(o) => o.clone(),
            None => d.outputs.keys().cloned().collect(),
        };
        names
            .into_iter()
            .map(|n| {
                if !d.outputs.contains_key(&n) {
                    return Err(format!(
                        "the derivation '{}' doesn't have an output named '{n}'",
                        self.dir.print(drv)
                    ));
                }
                let p = self.output_path(drv, &d, &n)?;
                Ok((n, p))
            })
            .collect()
    }

    /// Tells what building the items that are not valid would do.
    pub fn show_missing(&mut self, cli: &Cli, items: &[Item]) -> Result<(), String> {
        let mut wanted = Wanted::default();
        let mut opaque = Vec::new();
        for i in items {
            match i {
                Item::Path(p, _) if self.info(p)?.is_none() => opaque.push(p.clone()),
                Item::Path(..) => {}
                Item::Built(d, outs) => {
                    for (n, p) in self.named(d, outs.as_ref())? {
                        let valid = match p {
                            Some(p) => self.info(&p)?.is_some(),
                            None => false,
                        };
                        if !valid {
                            wanted.add(d, Some(&BTreeSet::from([n])));
                        }
                    }
                }
            }
        }
        if wanted.drvs().next().is_none() && opaque.is_empty() {
            return Ok(());
        }
        let ev = self.ev.as_ref().map(|e| &e.store);
        if let Some(s) = &mut self.daemon {
            let m = s.missing(ev.or(self.local.as_ref()), &wanted, &opaque)?;
            // What the daemon was just given.
            self.known.clear();
            let order = self.sorted(&m.build)?;
            crate::print_plan(&self.dir, &m, &order);
            return Ok(());
        }
        let store = self.local.as_ref().or(ev);
        let m = match &self.local {
            Some(s) => {
                s.query_missing(&wanted, &opaque, crate::build_options(cli).substitution())?
            }
            None => Missing {
                build: wanted.drvs().cloned().collect(),
                unknown: opaque.into_iter().collect(),
                ..Missing::default()
            },
        };
        let order = match store {
            Some(s) => s.build_order(&m),
            None => m.build.iter().cloned().collect(),
        };
        crate::print_plan(&self.dir, &m, &order);
        Ok(())
    }

    /// The store paths `items` stand for.
    pub fn outputs(&mut self, items: &[Item]) -> Result<BTreeSet<StorePath>, String> {
        let mut out = BTreeSet::new();
        for i in items {
            match i {
                Item::Path(p, _) => {
                    out.insert(p.clone());
                }
                Item::Built(d, outs) => {
                    for (n, p) in self.named(d, outs.as_ref())? {
                        out.insert(p.ok_or_else(|| {
                            format!(
                                "cannot operate on output '{n}' of the unbuilt derivation '{}'",
                                self.dir.print(d)
                            )
                        })?);
                    }
                }
            }
        }
        Ok(out)
    }

    /// The valid outputs of the derivations in the closure of `paths`.
    pub fn outputs_within(&mut self, paths: &[StorePath]) -> Result<Vec<StorePath>, String> {
        let mut out = Vec::new();
        for p in self.closure(paths.iter().cloned())? {
            if !p.name().ends_with(".drv") {
                continue;
            }
            let drv = self.read_derivation(&p)?;
            for o in drv.outputs.keys() {
                if let Some(o) = self.output_path(&p, &drv, o)?
                    && self.info(&o)?.is_some()
                {
                    out.push(o);
                }
            }
        }
        Ok(out)
    }

    /// The derivations of `items`: a path that is none stands for its
    /// deriver.
    pub fn derivers(&mut self, items: &[Item]) -> Result<BTreeSet<StorePath>, String> {
        let mut out = BTreeSet::new();
        for i in items {
            out.insert(match i {
                Item::Built(d, _) => d.clone(),
                Item::Path(p, _) if p.name().ends_with(".drv") => p.clone(),
                Item::Path(p, what) => {
                    let mut known = match &mut self.daemon {
                        Some(s) => s.query_valid_derivers(p)?,
                        None => BTreeSet::new(),
                    };
                    if known.is_empty()
                        && let Some(s) = &self.local
                    {
                        known = s.valid_derivers(p)?;
                    }
                    known
                        .pop_first()
                        .ok_or_else(|| format!("'{what}' does not have a known deriver"))?
                }
            });
        }
        if let (Some(ev), Some(s)) = (&self.ev, &mut self.daemon) {
            let made: Vec<StorePath> = out
                .iter()
                .filter(|d| ev.store.is_valid(d))
                .cloned()
                .collect();
            s.copy_closure(&ev.store, &made)?;
            self.known.clear();
        }
        Ok(out)
    }
}

/// The outputs named after `^`: `None` when there is no `^`, `Some(None)`
/// for all of them.
pub type Outputs = Option<Option<BTreeSet<String>>>;

pub fn split_outputs(s: &str) -> (&str, Outputs) {
    let Some((prefix, outs)) = s.rsplit_once('^') else {
        return (s, None);
    };
    if outs == "*" {
        return (prefix, Some(None));
    }
    let names: BTreeSet<String> = outs.split(',').map(String::from).collect();
    let valid = |n: &String| {
        !n.is_empty()
            && n.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"+-._?=".contains(&c))
    };
    match names.iter().all(valid) {
        true => (prefix, Some(Some(names))),
        false => (s, None),
    }
}

/// The store path an argument names, also through links such as `./result`.
/// Only the last part of a path is followed, as in Nix.
fn store_path(dir: &StoreDir, s: &str) -> Option<StorePath> {
    if let Ok(p) = crate::parse_store_path(dir, s) {
        return Some(p);
    }
    if !s.contains('/') {
        return None;
    }
    let mut at = normal(&std::path::absolute(s).ok()?);
    for _ in 0..40 {
        if let Some((p, _)) = dir.to_store_path(&at.to_string_lossy()) {
            return Some(p);
        }
        at = normal(&at.parent()?.join(std::fs::read_link(&at).ok()?));
    }
    None
}

/// Whether an installable is a store path or outputs of one.
pub fn names_store_path(dir: &StoreDir, spec: &str) -> bool {
    store_path(dir, spec.split('^').next().unwrap_or(spec)).is_some()
}

/// `p` without `.`, `..` and a slash at the end, going by its text alone.
fn normal(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// The items that `specs` name, or the default package of the flake here
/// when there are none, with the store they are looked up in.
pub fn resolve(
    cli: &Cli,
    source: &Source,
    mut specs: Vec<String>,
) -> Result<(View, Vec<Item>), String> {
    let mut view = View::open(cli)?;
    if specs.is_empty() {
        specs.push(".".into());
    }
    let mut ev = view.ev.take();
    let items = items_of(cli, source, &specs, &view.dir, &mut ev)?;
    view.ev = ev;
    Ok((view, items.into_iter().flatten().collect()))
}

/// The items that each of `specs` names. `ev` is made when one has to be
/// evaluated.
pub fn items_of(
    cli: &Cli,
    source: &Source,
    specs: &[String],
    dir: &StoreDir,
    ev: &mut Option<Rc<Eval>>,
) -> Result<Vec<Vec<Item>>, String> {
    let from_value = source.is_value();
    // The value of `--file` or `--expr`.
    let mut top = None;
    let mut all = Vec::new();
    for spec in specs {
        let mut items = Vec::new();
        let (prefix, outputs) = split_outputs(spec);
        if outputs.is_none() && spec.contains('^') {
            return Err(format!("invalid extended outputs specifier '{spec}'"));
        }
        let base = spec.split('^').next().unwrap_or(spec);
        if !from_value && let Some(p) = store_path(dir, base) {
            all.push(vec![match outputs {
                None => {
                    let what = dir.print(&p);
                    Item::Path(p, what)
                }
                Some(o) if p.name().ends_with(".drv") => Item::Built(p, o),
                Some(_) => {
                    return Err(format!(
                        "error parsing derivation '{}': store path '{p}' is not a valid derivation path",
                        dir.print(&p)
                    ));
                }
            }]);
            continue;
        }
        let ev = match ev {
            Some(ev) => ev.clone(),
            None => {
                let new = eval_for(cli, source)?;
                if new.store.dir != *dir {
                    return Err(format!(
                        "cannot evaluate for the store directory '{}' with a store whose directory is '{}'",
                        dir.as_str(),
                        new.store.dir.as_str()
                    ));
                }
                *ev = Some(new.clone());
                new
            }
        };
        let r = if from_value {
            source
                .select_at(&ev, cli, &mut top, prefix)
                .and_then(|v| attr_items(&ev, cli, prefix, v, &outputs, &mut items))
        } else {
            flake_spec_items(&ev, cli, &source.flags, prefix, &outputs, &mut items)
        };
        r.map_err(|e| render_error(&ev, cli, &e))?;
        all.push(items);
    }
    Ok(all)
}

/// The items of the flake installable `spec`: from the evaluation cache when
/// it holds a derivation that is valid in the store.
fn flake_spec_items(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    spec: &str,
    outputs: &Outputs,
    items: &mut Vec<Item>,
) -> R<()> {
    let inst = flake_cmd::lock_installable(ev, flags, spec)?;
    let cache = EvalCache::open(cli, ev, flags.impure, &inst.locked, "item", &inst.frag);
    let hit = cache.as_ref().and_then(|c| c.get()).and_then(|v| {
        let d = ev.store.dir.parse(v.get(0)?.as_str()?).ok()?;
        let outs: Option<BTreeSet<String>> = v
            .get(1)?
            .as_array()?
            .iter()
            .map(|o| Some(o.as_str()?.to_string()))
            .collect();
        ev.store.is_valid(&d).then_some((d, outs?))
    });
    if let Some((d, chosen)) = hit {
        items.push(Item::Built(d, outputs.clone().unwrap_or(Some(chosen))));
        return Ok(());
    }
    let sel = flake_cmd::eval_locked(ev, cli, &inst, flake_cmd::Kind::Build)?;
    flake_items(ev, spec, &sel, outputs, items)?;
    if let (Some(c), None, [Item::Built(d, Some(outs))]) = (&cache, outputs, &items[..]) {
        c.put(serde_json::json!([ev.store.dir.print(d), outs]));
    }
    Ok(())
}

/// An evaluator for `source`. With a binary cache as the store, the local
/// one takes what is evaluated.
pub fn eval_for(cli: &Cli, source: &Source) -> Result<Rc<Eval>, String> {
    let here;
    let cli = match crate::store_url(cli) {
        Some(_) => {
            here = Cli {
                store: None,
                ..cli.clone()
            };
            &here
        }
        None => cli,
    };
    match source.is_value() {
        true => crate::new_eval(cli),
        false => flake_cmd::new_eval(cli, source.flags.impure),
    }
}

impl Source {
    /// Whether the installables are attributes of a file or an expression.
    pub fn is_value(&self) -> bool {
        self.file.is_some() || self.expr.is_some()
    }

    /// The attribute `path` of the value, which `top` keeps between calls.
    pub fn select(&self, ev: &Eval, cli: &Cli, top: &mut Option<Value>, path: &str) -> R<Value> {
        let (v, _) = self.select_at(ev, cli, top, path)?;
        crate::auto_call(ev, cli, v)
    }

    /// [`Source::select`] with where the attribute is defined, and without
    /// calling a function.
    fn select_at(
        &self,
        ev: &Eval,
        cli: &Cli,
        top: &mut Option<Value>,
        path: &str,
    ) -> R<(Value, Option<Pos>)> {
        crate::check_argument_files(cli)?;
        let v = match top {
            Some(v) => v.clone(),
            None => source_value(ev, self)?,
        };
        *top = Some(v.clone());
        let path = if path == "." { "" } else { path };
        crate::select_attr_at(ev, cli, v, path)
    }

    /// The value of the file or expression.
    pub fn value(&self, ev: &Eval) -> R<Value> {
        source_value(ev, self)
    }
}

fn source_value(ev: &Eval, source: &Source) -> R<Value> {
    let v = match (&source.expr, &source.file) {
        (Some(e), _) => ev.eval_string(e, &crate::cwd())?,
        (None, Some(f)) if f == "-" => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .or_else(|e| err(format!("reading standard input: {e}")))?;
            ev.eval_string(&text, &crate::cwd())?
        }
        (None, Some(f)) => crate::import_file(ev, f)?,
        (None, None) => return err("no file or expression to evaluate"),
    };
    ev.force(&v)
}

/// The item of a path, or of a string that is one store path or output.
fn single_item(ev: &Eval, what: &str, v: &Value) -> R<Option<Item>> {
    let parse = |s: &str| ev.store.dir.parse(s).or_else(err);
    Ok(Some(match v {
        Value::Path(p) => {
            let p = p.to_string();
            let real = ev.store.resolve(cranix_eval::parser::real_path(&p));
            let p = ev
                .store
                .add_path(&real, "source", FileIngestion::Recursive, None)
                .or_else(|e| {
                    err(format!(
                        "copying '{}' to the store: {e}",
                        ev.path_display(&p)
                    ))
                })?;
            Item::Path(p, what.into())
        }
        Value::Str(s) => {
            let ctx: Vec<CtxElem> = s.ctx.iter().cloned().collect();
            match &ctx[..] {
                [CtxElem::Opaque(p)] => {
                    let path = parse(p)?;
                    let named = ev.store.dir.to_store_path(&s.s).map(|(p, _)| p);
                    if named.as_ref() != Some(&path) {
                        return err(format!(
                            "path string '{}' has context with the different path '{p}'",
                            &s.s
                        ));
                    }
                    Item::Path(path, what.into())
                }
                [CtxElem::DrvDeep(_)] => {
                    return err(format!(
                        "string '{}' has a context which refers to a complete source and binary closure. This is not supported at this time",
                        &s.s
                    ));
                }
                [CtxElem::Built { drv, output }] => {
                    let path = parse(drv)?;
                    let d = ev.store.read_derivation(&path).or_else(err)?;
                    let made = d.outputs.get(&output.to_string());
                    let want = match made.and_then(|o| o.path.as_ref()) {
                        Some(p) => ev.store.dir.print(p),
                        None => downstream_placeholder(&path, output),
                    };
                    if want.as_str() != &s.s {
                        return err(format!(
                            "string '{}' has context with the output '{output}' from derivation '{drv}', but the string is not the right placeholder for this derivation output. It should be '{want}'",
                            &s.s
                        ));
                    }
                    Item::Built(path, Some(BTreeSet::from([output.to_string()])))
                }
                ctx => {
                    return err(format!(
                        "string '{}' has {} entries in its context. It should only have exactly one entry",
                        &s.s,
                        ctx.len()
                    ));
                }
            }
        }
        _ => return Ok(None),
    }))
}

/// The derivation path of a derivation.
pub(crate) fn drv_path(ev: &Eval, a: &cranix_eval::value::Attrs) -> R<StorePath> {
    let Some(d) = a.get_str("drvPath") else {
        return err("derivation without drvPath");
    };
    ev.store.dir.parse(&ev.force_str(&d)?.s).or_else(err)
}

/// The names in `outputs` or `meta.outputsToInstall`, if there are any.
fn names(ev: &Eval, v: Option<Value>) -> R<Option<BTreeSet<String>>> {
    let Some(v) = v else { return Ok(None) };
    let mut out = BTreeSet::new();
    for x in ev.force_list(&v)?.iter() {
        out.insert(ev.force_text(&x.get())?);
    }
    Ok(Some(out))
}

/// The output a derivation such as `pkg.dev` of nixpkgs selects, or else
/// what its `meta.outputsToInstall` lists.
fn chosen_outputs(ev: &Eval, a: &cranix_eval::value::Attrs) -> R<Option<BTreeSet<String>>> {
    if let Some(v) = a.get_str("outputSpecified") {
        if ev.force_bool(&v)?
            && let Some(o) = a.get_str("outputName")
        {
            return Ok(Some(BTreeSet::from([ev.force_text(&o)?])));
        }
        return Ok(None);
    }
    let Some(meta) = a.get_str("meta") else {
        return Ok(None);
    };
    names(ev, ev.force_attrs(&meta)?.get_str("outputsToInstall"))
}

/// The items of the evaluated flake attribute `s`.
pub fn flake_items(
    ev: &Eval,
    what: &str,
    s: &flake_cmd::Selected,
    outputs: &Outputs,
    items: &mut Vec<Item>,
) -> R<()> {
    let v = ev.force(&s.value)?;
    if let Value::Attrs(a) = &v
        && ev.is_derivation(a)?
    {
        let outs = match outputs {
            Some(o) => o.clone(),
            None => Some(
                chosen_outputs(ev, a)?
                    .filter(|o| !o.is_empty())
                    .unwrap_or_else(|| BTreeSet::from(["out".to_string()])),
            ),
        };
        items.push(Item::Built(drv_path(ev, a)?, outs));
        return Ok(());
    }
    match single_item(ev, what, &v)? {
        Some(i) => items.push(i),
        None => {
            return err(format!(
                "expected flake output attribute '{}' to be a derivation or path but found {}: {}",
                s.attr_path,
                v.describe(),
                print::print_value(ev, &v, false)?
            ));
        }
    }
    Ok(())
}

/// The items of the attribute `what`, which has the value and position `at`.
fn attr_items(
    ev: &Eval,
    cli: &Cli,
    what: &str,
    at: (Value, Option<Pos>),
    outputs: &Outputs,
    items: &mut Vec<Item>,
) -> R<()> {
    let v = ev.force(&at.0)?;
    let single = single_item(ev, what, &v).map_err(|mut e| {
        let frame = format!(
            "while evaluating the attribute '{}'",
            if what == "." { "" } else { what }
        );
        e.trace.push(Frame::new(frame, at.1));
        e
    });
    if let Some(i) = single? {
        items.push(i);
        return Ok(());
    }
    crate::walk_drvs(ev, cli, &v, "", &mut |x, _| {
        let Value::Attrs(a) = ev.force(x)? else {
            return Ok(false);
        };
        if !ev.is_derivation(&a)? {
            return Ok(false);
        }
        let outs = match outputs {
            Some(o) => o.clone(),
            None => {
                let out = || BTreeSet::from(["out".to_string()]);
                let all = names(ev, a.get_str("outputs"))?.unwrap_or_else(out);
                let chosen = chosen_outputs(ev, &a)?;
                if chosen.iter().flatten().any(|o| !all.contains(o)) {
                    return err("this derivation has bad 'meta.outputsToInstall'");
                }
                let outs = chosen.unwrap_or(all);
                Some(if outs.is_empty() { out() } else { outs })
            }
        };
        items.push(Item::Built(drv_path(ev, &a)?, outs));
        Ok(true)
    })?;
    // In the order of the derivations' paths, each of them once.
    let mut made: BTreeMap<StorePath, BTreeSet<String>> = BTreeMap::new();
    let mut all = Vec::new();
    for i in items.drain(..) {
        match i {
            Item::Built(d, Some(outs)) => made.entry(d).or_default().extend(outs),
            i => all.push(i),
        }
    }
    items.extend(made.into_iter().map(|(d, outs)| Item::Built(d, Some(outs))));
    items.append(&mut all);
    Ok(())
}
