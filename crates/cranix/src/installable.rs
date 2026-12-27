//! The installables of a command line, and the store they are looked up in.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use cranix_core::derivation::Derivation;
use cranix_core::store_path::FileIngestion;
use cranix_core::{NarInfo, StoreDir, StorePath, nar};
use cranix_eval::eval::err;
use cranix_eval::value::CtxElem;
use cranix_eval::{Eval, R, Value, print};
use cranix_store::binary_cache::BinaryCache;
use cranix_store::wanted::Wanted;
use cranix_store::{Missing, PathInfo, Registered, Store};

use crate::flake_cmd::{self, FlakeFlags};
use crate::{Cli, remote, render_error};

/// Where installables are taken from: a file or an expression, or else the
/// flakes and store paths they name.
pub struct Source {
    file: Option<String>,
    expr: Option<String>,
    flags: FlakeFlags,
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
        *to = Some(
            it.next()
                .ok_or_else(|| format!("'{a}' requires an argument"))?,
        );
    }
    if s.file.is_some() && s.expr.is_some() {
        return Err("'--file' and '--expr' are exclusive".into());
    }
    *args = rest;
    Ok(s)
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
    local: Option<Store>,
    /// A daemon, asked for what `local` does not have.
    daemon: Option<remote::Session>,
    cache: Option<(BinaryCache, String)>,
    /// The evaluator, whose store holds the derivations it made.
    ev: Option<Rc<Eval>>,
    known: BTreeMap<StorePath, Option<Rc<Entry>>>,
}

impl View {
    pub fn open(cli: &Cli) -> Result<View, String> {
        let mut v = View {
            dir: StoreDir::default(),
            local: None,
            daemon: None,
            cache: None,
            ev: None,
            known: BTreeMap::new(),
        };
        if let Some(u) = crate::store_url(cli) {
            let cache = crate::open_cache(&u, &cli.settings)?;
            v.dir = StoreDir::new(cache.info()?.store_dir);
            v.cache = Some((cache, u));
        } else if let Some(u) = &cli.remote {
            let mut s = remote::Session::open(u)?;
            v.dir = s.store_dir()?;
            v.daemon = Some(s);
        } else {
            let store = crate::open_store(cli)?;
            v.dir = store.dir.clone();
            // The store of a user who builds through the daemon holds only
            // what was evaluated and added here.
            if cli.store.is_none()
                && let Some(u) = crate::auto_daemon()
            {
                v.daemon = Some(remote::Session::open(&u)?);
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
        if let Some(s) = &mut self.daemon {
            return Ok(s.query_registered(p)?.map(|(info, reg)| Entry {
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

    /// Every valid path.
    pub fn all(&mut self) -> Result<BTreeSet<StorePath>, String> {
        if let Some((cache, url)) = &self.cache {
            let all = cache.all_paths(&self.dir)?;
            return all.map(BTreeSet::from_iter).ok_or_else(|| {
                format!(
                    "operation 'queryAllValidPaths' is not supported by store '{}'",
                    cranix_store::binary_cache::redact_url(url)
                )
            });
        }
        let mut all = BTreeSet::new();
        if let Some(s) = &self.local {
            all.extend(s.valid_paths()?);
        }
        if let Some(s) = &mut self.daemon {
            all.extend(s.query_all_valid_paths()?);
        }
        Ok(all)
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
        let stores = [self.ev.as_ref().map(|e| &e.store), self.local.as_ref()];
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
                std::fs::read_to_string(&file).map_err(|e| format!("reading '{shown}': {e}"))
            });
            let _ = std::fs::remove_dir_all(&tmp);
            let name = p.name().strip_suffix(".drv").unwrap_or(p.name());
            return Derivation::parse(&self.dir, name, &text?)
                .map_err(|e| format!("parsing derivation '{shown}': {e}"));
        }
        match &self.local {
            Some(s) => s.read_derivation(p),
            None => Err(format!("path '{}' is not valid", self.dir.print(p))),
        }
    }

    /// Unpacks a path of the daemon or the cache to `dest`.
    fn fetch(&mut self, e: &Entry, dest: &Path) -> Result<(), String> {
        if let Some(s) = &mut self.daemon {
            let mut data = Vec::new();
            s.nar_from_path(&e.info.path, &mut data)?;
            nar::restore(std::io::Cursor::new(data), dest)
                .map_err(|x| format!("unpacking '{}': {x}", self.dir.print(&e.info.path)))?;
        } else if let (Some((cache, _)), Some(ni)) = (&self.cache, &e.cached) {
            cache.fetch_nar(&self.dir, ni, dest)?;
        }
        Ok(())
    }

    /// The path of an output of a derivation, if it is known.
    fn output_path(
        &mut self,
        drv: &StorePath,
        d: &Derivation,
        output: &str,
    ) -> Result<Option<StorePath>, String> {
        if let Some(p) = d.outputs.get(output).and_then(|o| o.path.clone()) {
            return Ok(Some(p));
        }
        let stores = [self.local.as_ref(), self.ev.as_ref().map(|e| &e.store)];
        for s in stores.into_iter().flatten() {
            if s.dir == self.dir
                && s.is_valid(drv)
                && let Some(p) = s.output_path(drv, d, output)?
            {
                return Ok(Some(p));
            }
        }
        Ok(None)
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
            crate::print_missing(&self.dir, &m, &order);
            return Ok(());
        }
        let store = self.local.as_ref().or(ev);
        let m = match &self.local {
            Some(s) => s.query_missing(&wanted, &opaque, crate::build_options(cli).substitute),
            None => Missing {
                build: wanted.drvs().cloned().collect(),
                unknown: opaque.into_iter().collect(),
                ..Missing::default()
            },
        };
        let order = match store {
            Some(s) => s.build_order(&m.build),
            None => m.build.iter().cloned().collect(),
        };
        crate::print_missing(&self.dir, &m, &order);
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

    /// The derivations of `items`: a path that is none stands for its
    /// deriver.
    pub fn derivers(&mut self, items: &[Item]) -> Result<BTreeSet<StorePath>, String> {
        let mut out = BTreeSet::new();
        for i in items {
            out.insert(match i {
                Item::Built(d, _) => d.clone(),
                Item::Path(p, _) if p.name().ends_with(".drv") => p.clone(),
                Item::Path(p, what) => {
                    let mut known = match &self.local {
                        Some(s) => s.valid_derivers(p)?,
                        None => BTreeSet::new(),
                    };
                    if let Some(s) = &mut self.daemon {
                        known.extend(s.query_valid_derivers(p)?);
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
        }
        Ok(out)
    }
}

/// The outputs named after `^`: `None` when there is no `^`, `Some(None)`
/// for all of them.
type Outputs = Option<Option<BTreeSet<String>>>;

fn split_outputs(s: &str) -> (&str, Outputs) {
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
fn store_path(dir: &StoreDir, s: &str) -> Option<StorePath> {
    crate::parse_store_path(dir, s).ok().or_else(|| {
        let target = std::fs::canonicalize(s).ok().filter(|_| s.contains('/'))?;
        Some(dir.to_store_path(&target.to_string_lossy())?.0)
    })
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
    let from_value = source.file.is_some() || source.expr.is_some();
    let mut items = Vec::new();
    // The value of `--file` or `--expr`.
    let mut top = None;
    for spec in &specs {
        let (prefix, outputs) = split_outputs(spec);
        let base = spec.split('^').next().unwrap_or(spec);
        if !from_value && let Some(p) = store_path(&view.dir, base) {
            items.push(match outputs {
                None if spec.contains('^') => {
                    return Err(format!("invalid extended outputs specifier '{spec}'"));
                }
                None => {
                    let what = view.dir.print(&p);
                    Item::Path(p, what)
                }
                Some(o) if p.name().ends_with(".drv") => Item::Built(p, o),
                Some(_) => {
                    return Err(format!(
                        "error parsing derivation '{}': store path '{p}' is not a valid derivation path",
                        view.dir.print(&p)
                    ));
                }
            });
            continue;
        }
        let ev = match &view.ev {
            Some(ev) => ev.clone(),
            None => {
                let ev = eval_for(cli, source)?;
                view.ev = Some(ev.clone());
                ev
            }
        };
        let r = if from_value {
            let v = match &top {
                Some(v) => Ok(Value::clone(v)),
                None => source_value(&ev, cli, source),
            };
            v.and_then(|v| {
                top = Some(v.clone());
                let path = if prefix == "." { "" } else { prefix };
                let v = crate::select_attr(&ev, cli, v, path)?;
                attr_items(&ev, prefix, &v, &outputs, &mut items)
            })
        } else {
            flake_cmd::eval_installable(&ev, cli, &source.flags, prefix, flake_cmd::Kind::Build)
                .and_then(|s| flake_items(&ev, prefix, &s, &outputs, &mut items))
        };
        r.map_err(|e| render_error(&ev, cli, &e))?;
    }
    Ok((view, items))
}

/// An evaluator for `source`. With a binary cache as the store, the local
/// one takes what is evaluated.
fn eval_for(cli: &Cli, source: &Source) -> Result<Rc<Eval>, String> {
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
    match source.file.is_some() || source.expr.is_some() {
        true => crate::new_eval(cli),
        false => flake_cmd::new_eval(cli, source.flags.impure),
    }
}

fn source_value(ev: &Eval, cli: &Cli, source: &Source) -> R<Value> {
    let v = match (&source.expr, &source.file) {
        (Some(e), _) => ev.eval_string(e, &crate::cwd())?,
        (None, Some(f)) if f == "-" => {
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .or_else(|e| err(format!("reading standard input: {e}")))?;
            ev.eval_string(&text, &crate::cwd())?
        }
        (None, Some(f)) if Path::new(f).is_absolute() => ev.import(f)?,
        (None, Some(f)) => ev.import(&format!("{}/{f}", crate::cwd()))?,
        (None, None) => return err("no file or expression to evaluate"),
    };
    crate::auto_call(ev, cli, v)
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
                [CtxElem::Opaque(p)] => Item::Path(parse(p)?, what.into()),
                [CtxElem::DrvDeep(_)] => {
                    return err(format!(
                        "string '{}' has a context which refers to a complete source and binary closure. This is not supported at this time",
                        s.s
                    ));
                }
                [CtxElem::Built { drv, output }] => {
                    Item::Built(parse(drv)?, Some(BTreeSet::from([output.to_string()])))
                }
                ctx => {
                    return err(format!(
                        "string '{}' has {} entries in its context. It should only have exactly one entry",
                        s.s,
                        ctx.len()
                    ));
                }
            }
        }
        _ => return Ok(None),
    }))
}

/// The derivation path of a derivation.
fn drv_path(ev: &Eval, a: &cranix_eval::value::Attrs) -> R<StorePath> {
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
        out.insert(ev.force_plain_str(&x.get())?);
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
            return Ok(Some(BTreeSet::from([ev.force_plain_str(&o)?])));
        }
        return Ok(None);
    }
    let Some(meta) = a.get_str("meta") else {
        return Ok(None);
    };
    names(ev, ev.force_attrs(&meta)?.get_str("outputsToInstall"))
}

fn flake_items(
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

fn attr_items(ev: &Eval, what: &str, v: &Value, outputs: &Outputs, items: &mut Vec<Item>) -> R<()> {
    let v = ev.force(v)?;
    if let Some(i) = single_item(ev, what, &v)? {
        items.push(i);
        return Ok(());
    }
    let mut add = |a: &cranix_eval::value::Attrs| -> R<()> {
        let outs = match outputs {
            Some(o) => o.clone(),
            None => match chosen_outputs(ev, a)? {
                Some(o) => Some(o),
                None => Some(
                    names(ev, a.get_str("outputs"))?
                        .unwrap_or_else(|| BTreeSet::from(["out".to_string()])),
                ),
            },
        };
        items.push(Item::Built(drv_path(ev, a)?, outs));
        Ok(())
    };
    match &v {
        Value::Attrs(a) if ev.is_derivation(a)? => add(a),
        Value::Attrs(a) => {
            for (_, x) in a.iter() {
                if let Value::Attrs(b) = &ev.force(&x.get())?
                    && ev.is_derivation(b)?
                {
                    add(b)?;
                }
            }
            Ok(())
        }
        Value::List(l) => {
            for x in l.iter() {
                if let Value::Attrs(b) = &ev.force(&x.get())?
                    && ev.is_derivation(b)?
                {
                    add(b)?;
                }
            }
            Ok(())
        }
        _ => err("expression does not evaluate to a derivation (or a set or list of those)"),
    }
}
