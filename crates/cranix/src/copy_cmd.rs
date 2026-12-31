//! `copy`: uploads closures to a binary cache or a directory of NARs, with
//! the filters of `cranix_store::select`, and substitutes closures from a
//! cache.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cranix_core::nar;
use cranix_core::signing::{PublicKey, SignerRef};
use cranix_core::{StoreDir, StorePath};
use cranix_daemon::client::StoreUri;
use cranix_daemon::remote_store::{self, RemoteStore};
use cranix_store::activity::{Act, Field, act, lvl};
use cranix_store::binary_cache::{BinaryCache, read_signers, redact_url};
use cranix_store::build::BuildLogger;
use cranix_store::pipe::piped;
use cranix_store::realisation::Realisation;
use cranix_store::select::{Filter, Reason, Selection, Selector};
use cranix_store::substitute::{Substituters, default_keys, open_cache};
use cranix_store::{PathInfo, Registered, Store};

use crate::installable::{self, Item, Source, View};
use crate::objects::Objects;
use crate::store_paths::{Operands, at_store};
use crate::{Cli, flake_cmd, open_local_store, parse_store_path};

const USAGE: &str = "usage: cranix copy (--to URL | --to-nars DIR) [--dry-run] [--type TYPES] [--exclude-host GLOB]...
                   [--exclude-name GLOB]... [--exclude-class system|test] [--exclude-local] [--include-outputs]
                   [--no-check-sigs] [--profile PATH] [--out-link LINK] [--file FILE | --expr E] INSTALLABLE...
       cranix copy --from URL [--no-check-sigs] [--profile PATH] [--out-link LINK] [--file FILE | --expr E] INSTALLABLE...";

pub fn cmd_copy(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut to = None;
    let mut to_nars = None;
    let mut from = None;
    let mut dry_run = false;
    let mut include_outputs = false;
    let mut profile: Option<String> = None;
    let mut out_link: Option<String> = None;
    let mut filter = Filter::default();
    let mut check_sigs = cli.settings.require_sigs;
    let mut substitute = false;
    let mut args = args.to_vec();
    let mut of = Operands::new(&mut args, true)?;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| installable::no_value(a));
        match a.as_str() {
            "--to" => to = Some(value()?),
            "--to-nars" => to_nars = Some(PathBuf::from(value()?)),
            "--from" => from = Some(value()?),
            "--no-check-sigs" => check_sigs = false,
            "--dry-run" => dry_run = true,
            "--include-outputs" => include_outputs = true,
            "--profile" => profile = Some(value()?),
            "-o" | "--out-link" => out_link = Some(value()?),
            "-s" | "--substitute-on-destination" => substitute = true,
            "--type" => filter.add_types(&value()?)?,
            "--exclude-host" => filter.hosts.push(value()?),
            "--exclude-name" => filter.names.push(value()?),
            "--exclude-class" => filter.add_classes(&value()?)?,
            "--exclude-local" => filter.local = true,
            _ => of.accept(a).map_err(|e| format!("copy: {e}\n{USAGE}"))?,
        }
    }
    if to.is_none() && to_nars.is_none() && from.is_none() {
        return Err(crate::usage_error(
            "nix",
            "you must pass '--from' and/or '--to'",
        ));
    }
    of.complete()?;
    for p in of.specs.iter().filter(|p| p.starts_with('/')) {
        if !of.source.is_value() && !p.contains(['^', '#', '?']) && !p.contains("/store/") {
            std::fs::symlink_metadata(p)
                .map_err(|_| format!("getting status of \"{p}\": No such file or directory"))?;
        }
    }
    let dir = open_local_store(cli)?.dir.clone();
    let plain = |p: &String| {
        parse_store_path(&dir, p).is_ok()
            || p.starts_with('/')
                && !p.contains(['^', '#'])
                && !Path::new(p).join("flake.nix").exists()
    };
    let is_plain = !of.source.is_value() && of.specs.iter().all(plain);
    // What a link to each path is named after.
    let mut names: Vec<(usize, String)> = Vec::new();
    // The outputs of derivations. What their builds made goes along.
    let mut realised: BTreeSet<StorePath> = BTreeSet::new();
    let mut paths = of.specs.clone();
    if !is_plain && !of.derivation {
        let made = installed_paths(cli, &of.source, &of.specs, from.is_some())?;
        names = (made.iter())
            .map(|m| (m.number, m.output.clone()))
            .collect();
        paths = made.into_iter().map(|m| m.path).collect();
        let made = paths.iter().filter(|p| !of.specs.contains(p));
        realised = made
            .filter_map(|p| parse_store_path(&dir, p).ok())
            .collect();
    }
    let links = Links {
        profile,
        out_link,
        names,
    };
    // Between two stores that are both elsewhere, and for what the ways
    // below do not know.
    let elsewhere = |u: &Option<String>| -> Result<bool, String> {
        Ok(match u {
            Some(u) => local_store(u)?.is_none(),
            None => false,
        })
    };
    let whole = filter.is_empty() && !dry_run && to_nars.is_none();
    if from.is_none() && whole && is_plain && !of.derivation {
        let given = paths.iter().filter_map(|p| parse_store_path(&dir, p).ok());
        let given: Vec<StorePath> = given.collect();
        let store = crate::open_store(cli)?;
        if cli.remote.is_some() || given.iter().any(|p| !store.hold(p)) {
            crate::remote::fetch(&store, cli, &given, None)?;
        }
    }
    let both = from.is_some() && to.is_some() && (elsewhere(&from)? || elsewhere(&to)?)
        // The daemon has the paths.
        || from.is_none() && to.is_some() && cli.remote.is_some() && whole;
    if both || of.all || of.derivation || !of.recursive || substitute {
        if !whole {
            return Err(format!(
                "copy: filters, --dry-run and --to-nars apply to whole closures of this store\n{USAGE}"
            ));
        }
        let source = from
            .as_ref()
            .map_or_else(|| cli.clone(), |u| at_store(cli, u));
        let dest = to
            .as_ref()
            .map_or_else(|| cli.clone(), |u| at_store(cli, u));
        let recursive = std::mem::take(&mut of.recursive);
        let of_paths = of.derivation || of.all;
        if !of_paths {
            of.source.file = None;
            of.source.expr = None;
            of.specs = paths.clone();
        }
        let mut wanted = of.paths(&source)?.1;
        // In the order they were asked for.
        let named = paths.iter().map(|p| parse_store_path(&dir, p));
        let named = named.collect::<Result<Vec<_>, _>>();
        let tops = match named {
            Ok(p) if !of_paths => p,
            _ => wanted.clone(),
        };
        if include_outputs {
            wanted.extend(View::open(&source)?.outputs_within(&wanted)?);
        }
        let check_sigs = check_sigs && !to.as_deref().is_some_and(takes_unsigned);
        let keys = check_sigs.then(|| default_keys(&cli.settings));
        between(
            &source,
            &dest,
            &wanted,
            &realised,
            recursive,
            keys.as_deref(),
            substitute,
        )?;
        if links.is_empty() {
            return Ok(());
        }
        if dest.remote.is_some() || crate::store_url(&dest).is_some() {
            return Err("'--out-link' is not supported for this Nix store".into());
        }
        return links.make(&dest, &open_local_store(&dest)?, &tops);
    }
    let mut store = open_local_store(cli)?;
    let mut roots: Vec<StorePath> = paths
        .iter()
        .map(|p| parse_store_path(&store.dir, p))
        .collect::<Result<_, _>>()?;
    // The daemon has the paths; its store is copied from through this one.
    if from.is_none()
        && let Some(daemon) = &cli.remote
        && roots.iter().any(|p| !store.is_valid(p))
    {
        copy_from_ssh(&store, &roots, daemon, None)?;
    }
    if include_outputs {
        if from.is_some() {
            return Err("copy: --include-outputs applies to --to".into());
        }
        if let Some(daemon) = &cli.remote {
            let outputs = outputs_in(&store, &roots)?;
            let there = crate::remote::Session::open(daemon)?.query_valid_paths(&outputs)?;
            let there: Vec<StorePath> = there.into_iter().collect();
            copy_from_ssh(&store, &there, daemon, None)?;
        }
        roots = with_outputs(&store, roots)?;
    }
    let tops: Vec<StorePath> = top_paths(&store, &paths)
        .unwrap_or_default()
        .into_iter()
        .filter(|p| from.is_some() || store.is_valid(p))
        .collect();
    // A store at a path, `local?root=DIR`: the local-store copies below.
    let tops_local = tops.clone();
    // Without one of them, the copy is between this store and the other.
    let local_dest: Option<Option<Params>> = match to.as_deref() {
        None => Some(None),
        Some(u) => local_store(u)?.map(Some),
    };
    let local_source: Option<Option<Params>> = match from.as_deref() {
        None => Some(None),
        Some(u) => local_store(u)?.map(Some),
    };
    // The keys that the paths of another store have to be signed by.
    let check_sigs = check_sigs && !to.as_deref().is_some_and(takes_unsigned);
    let keys = check_sigs.then(|| default_keys(&cli.settings));
    if let (Some(t), Some(f)) = (local_dest, local_source)
        && filter.is_empty()
        && !dry_run
        && to_nars.is_none()
    {
        // The store of `--store`, or that of this machine.
        let open = |given: Option<Params>| match given {
            Some(params) => crate::local_url::open(&params),
            None if cli.remote.is_some() => {
                crate::local_url::open(&at_root(&crate::default_root()))
            }
            None => open_local_store(cli),
        };
        let dest = match &to {
            Some(u) => Some(u.as_str()),
            None => cli.store.as_ref().and_then(|d| d.to_str()),
        };
        // As in Nix, which leaves out the root.
        let name = dest.map_or("local", crate::local_url::name);
        return copy_between_local_stores(
            cli,
            open(f)?,
            (open(t)?, name),
            (&roots, &realised),
            &tops_local,
            &links,
            keys.as_deref(),
        );
    }
    // A daemon, or a store reached over ssh:// or ssh-ng://, as
    // nix-copy-closure uses.
    let ssh = |u: &Option<String>| u.as_deref().and_then(StoreUri::parse);
    if filter.is_empty() && !dry_run && to_nars.is_none() {
        match (ssh(&to), ssh(&from)) {
            (Some(uri), None) if from.is_none() => {
                return copy_to_ssh(&store, &roots, &uri, keys.is_some());
            }
            (None, Some(uri)) if to.is_none() => {
                copy_from_ssh(&store, &roots, &uri, keys.as_deref())?;
                return links.make(cli, &store, &tops_local);
            }
            _ => {}
        }
    }
    match (to, to_nars, from) {
        (Some(_), Some(_), _) => Err(format!(
            "copy: --to and --to-nars exclude each other\n{USAGE}"
        )),
        (to, nars, None) if to.is_some() || nars.is_some() => {
            let sel = Selector::new(&store, filter).select(&roots)?;
            report(&store, &sel, dry_run);
            if dry_run {
                return Ok(());
            }
            match (to, nars) {
                (Some(url), _) => upload(cli, &store, &sel, &url)?,
                (_, Some(dir)) => export_nars(&store, &sel, &dir)?,
                _ => unreachable!(),
            }
            links.make(cli, &store, &tops)
        }
        (None, None, Some(from)) if filter.is_empty() && !dry_run => {
            let s = &cli.settings;
            let cache = open_cache(&from, s)?;
            let keys = default_keys(s);
            // Also what this store has must be in the other one.
            for p in roots.iter().filter(|p| store.is_valid(p)) {
                if cache.query_narinfo(&store.dir, p.hash_part())?.is_none() {
                    eprintln!(
                        "don't know how to build these paths:\n  {}",
                        store.dir.print(p)
                    );
                    return Err(format!(
                        "path '{}' is required, but there is no substituter that can build it",
                        store.dir.print(p)
                    ));
                }
            }
            store.set_substituters(
                Substituters::new(vec![cache], keys, check_sigs, s.max_substitution_jobs)
                    .narinfo_ttls(s.narinfo_cache_positive_ttl, s.narinfo_cache_negative_ttl),
            );
            let failed = store.substitute_paths(&roots)?;
            if let Some(p) = failed.first() {
                return Err(format!(
                    "path '{}' is not available from '{}'",
                    store.dir.print(p),
                    redact_url(&from)
                ));
            }
            links.make(cli, &store, &tops)
        }
        (None, None, Some(_)) => Err(format!(
            "copy: filters and --dry-run apply to --to and --to-nars\n{USAGE}"
        )),
        _ => Err(USAGE.into()),
    }
}

/// Shows only what is said outside of activities, such as errors.
#[derive(Debug)]
struct OnlyErrors;

impl BuildLogger for OnlyErrors {
    fn start(&self, _: u64, _: &str, _: &str) {}
    fn line(&self, _: u64, _: &str) {}
    fn stop(&self, _: u64) {}
    fn message(&self, text: &str) {
        eprintln!("{text}");
    }
    fn start_activity(&self, _: u64, _: u64, _: u64, _: &str, _: &[Field], _: u64) {}
}

/// Shows that paths are copied.
struct Copying {
    /// `None` shows nothing.
    all: Option<Act>,
    count: u64,
    done: AtomicU64,
    /// Where the paths come from, if it is worth a word, and go to.
    from: String,
    to: String,
}

impl Copying {
    fn start(count: usize, from: &str, to: &str, quiet: bool) -> Copying {
        let text = format!("copying {count} paths");
        // Nix is silent when there is nothing to do.
        let shown = !quiet && (count > 0 || crate::multicall::program().is_none());
        let all = shown.then(|| Act::at(lvl::INFO, None, act::COPY_PATHS, &text, &[], 0));
        let copying = Copying {
            all,
            count: count as u64,
            done: AtomicU64::new(0),
            from: from.to_string(),
            to: to.to_string(),
        };
        copying.progress();
        copying
    }

    fn progress(&self) {
        if let Some(all) = &self.all {
            all.progress(self.done.load(Ordering::Relaxed), self.count, 0, 0);
        }
    }

    /// The copy of `info`, until the result is dropped.
    fn path<'a>(&'a self, dir: &StoreDir, info: &PathInfo) -> CopyingPath<'a> {
        let act = self.all.as_ref().map(|all| {
            let path = dir.print(&info.path);
            let place = |word: &str, place: &str| match place {
                "" => String::new(),
                p => format!(" {word} '{p}'"),
            };
            // As in Nix, which leaves out the store of this machine.
            let to = match self.to.as_str() {
                "local" if !self.from.is_empty() => "",
                to => to,
            };
            let (from, to) = (place("from", &self.from), place("to", to));
            let here = |p: &str| if p.is_empty() { "local" } else { p }.to_string();
            let fields = [
                path.as_str().into(),
                here(&self.from).as_str().into(),
                here(&self.to).as_str().into(),
            ];
            let text = format!("copying path '{path}'{from}{to}");
            Act::start(None, act::COPY_PATH, &text, &fields, all.id)
        });
        let path = CopyingPath {
            copying: self,
            act,
            size: info.nar_size,
            done: 0,
            shown: None,
        };
        path.progress();
        path
    }
}

struct CopyingPath<'a> {
    copying: &'a Copying,
    act: Option<Act>,
    size: u64,
    done: u64,
    /// When the progress was last shown.
    shown: Option<Instant>,
}

impl<'a> CopyingPath<'a> {
    fn progress(&self) {
        if let Some(a) = &self.act {
            a.progress(self.done, self.size, 0, 0);
        }
    }

    /// Writes to `w` what is copied, and counts it.
    fn counted<'b>(&'b mut self, w: &'b mut dyn Write) -> Counted<'b, 'a> {
        Counted { path: self, w }
    }

    /// Says that the path was copied.
    fn finish(mut self) {
        self.done = self.size;
        self.progress();
        self.copying.done.fetch_add(1, Ordering::Relaxed);
        self.copying.progress();
    }
}

struct Counted<'b, 'a> {
    path: &'b mut CopyingPath<'a>,
    w: &'b mut dyn Write,
}

impl Write for Counted<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.w.write(buf)?;
        self.path.done += n as u64;
        let due = |t: Instant| t.elapsed() > Duration::from_millis(50);
        if self.path.shown.is_none_or(due) {
            self.path.shown = Some(Instant::now());
            self.path.progress();
        }
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }
}

/// A store that paths are copied to.
enum Dest {
    Local(Box<Store>),
    Remote(Box<dyn RemoteStore>),
    Cache(Box<BinaryCache>, Vec<SignerRef>),
}

/// Copies `paths`, which come after those they refer to, from the store of
/// `source` to that of `dest`, whatever kind each of them is, with their
/// closures if `recursive` is set. What the destination has is left out,
/// after it got what it can from its substituters if `substitute` is set.
/// Paths have to be signed by one of `keys`, if there are any. What builds
/// made to get `realised`, some of the paths, is recorded there as well.
pub fn between(
    source: &Cli,
    dest: &Cli,
    paths: &[StorePath],
    realised: &BTreeSet<StorePath>,
    recursive: bool,
    keys: Option<&[PublicKey]>,
    substitute: bool,
) -> Result<(), String> {
    let mut view = View::open(source)?;
    view.need(paths)?;
    let mut wanted: BTreeSet<StorePath> = paths.iter().cloned().collect();
    if recursive {
        wanted = view.closure(wanted)?;
    }
    let dir = view.dir().clone();
    let (mut to, name) = if let Some(uri) = &dest.remote {
        let mut remote = crate::remote::Session::with_settings(uri, dest)?.into_conn();
        remote.set_store_dir(dir.clone());
        (Dest::Remote(remote), uri.to_string())
    } else if let Some(url) = crate::store_url(dest) {
        let s = &dest.settings;
        let cache = open_cache(&url, s)?;
        // Later builds learn that the cache has the paths.
        let (positive, negative) = (s.narinfo_cache_positive_ttl, s.narinfo_cache_negative_ttl);
        let this = Cli {
            store: None,
            ..dest.clone()
        };
        let cache = match open_local_store(&this) {
            Ok(store) => {
                let disk = store.narinfo_cache(&cache.url, positive, negative);
                cache.with_narinfo_cache(disk)
            }
            Err(_) => cache,
        };
        cache.init_for_writing(&dir)?;
        let files = dest.settings.secret_key_files.iter().map(String::as_str);
        let signers = read_signers(files.chain(cache.secret_keys()), &dest.settings)?;
        let name = cache.shown().to_string();
        (Dest::Cache(Box::new(cache), signers), name)
    } else {
        let store = open_local_store(dest)?;
        let url = dest.store.as_ref().and_then(|d| d.to_str());
        let name = match url {
            Some(u) if crate::local_url::is_local(u) => crate::local_url::name(u).to_string(),
            _ if store.dir.as_str() == "/nix/store" => "local".to_string(),
            _ => format!("{}/", store.dir.as_str()),
        };
        (Dest::Local(Box::new(store)), name)
    };
    let present: BTreeSet<StorePath> = match &mut to {
        Dest::Remote(r) if substitute => r.substitute_and_query(&wanted)?,
        Dest::Remote(r) => r.query_valid_paths(&wanted)?,
        Dest::Local(s) => wanted.iter().filter(|p| s.hold(p)).cloned().collect(),
        Dest::Cache(c, _) => {
            let all: Vec<&StorePath> = wanted.iter().collect();
            let there = in_order(
                &vec![Vec::new(); all.len()],
                dest.settings.http_connections()?,
                |i| c.file_exists(&format!("{}.narinfo", all[i].hash_part())),
            )?;
            let there = all.into_iter().zip(there).filter(|(_, t)| *t);
            there.map(|(p, _)| p.clone()).collect()
        }
    };
    let missing = wanted.difference(&present).cloned().collect();
    let missing = view.sorted(&missing)?;
    let from = match (&source.remote, crate::store_url(source)) {
        // The daemon of this machine stands for its store.
        (Some(uri), _) if !matches!(uri.kind, cranix_daemon::client::UriKind::Unix(_)) => {
            uri.to_string()
        }
        (None, Some(url)) => redact_url(&url).to_string(),
        _ => String::new(),
    };
    // A cache serves many paths at a time. They come with their closures.
    let at_once = match (&mut to, crate::store_url(source)) {
        (Dest::Local(s), Some(url)) if recursive => Some((s, open_cache(&url, &source.settings)?)),
        _ => None,
    };
    if let Some((store, cache)) = at_once {
        if !source.quiet {
            crate::progress::info(&format!("copying {} paths...", missing.len()));
        }
        for p in &missing {
            let entry = view.valid(p)?;
            let trusted = |k: &[PublicKey]| entry.info.is_trusted(&dir, k, &entry.reg.sigs);
            if keys.is_some_and(|k| !trusted(k)) {
                return Err(unsigned(&dir, p));
            }
        }
        let s = &source.settings;
        store.set_substituters(
            Substituters::new(vec![cache], Vec::new(), false, s.max_substitution_jobs)
                // The cache has them, whatever it said before.
                .narinfo_ttls(s.narinfo_cache_positive_ttl, 0),
        );
        let logger: Option<Arc<dyn BuildLogger>> = match source.quiet {
            true => Some(Arc::new(OnlyErrors)),
            false => None,
        };
        let failed = store.substitute_paths_logged(&missing, logger.as_ref())?;
        return match failed.first() {
            Some(p) => Err(format!(
                "path '{}' could not be copied from '{from}'",
                dir.print(p)
            )),
            None => Ok(()),
        };
    }
    let copying = Copying::start(missing.len(), &from, &name, source.quiet);
    let mut objects = Objects::open(source)?;
    if let Dest::Cache(c, signers) = &to {
        // The numbers of the paths that each one refers to, which come first.
        let mut numbers = HashMap::new();
        let mut after = Vec::new();
        let mut entries = Vec::new();
        for p in &missing {
            let entry = view.valid(p)?;
            let refs = entry.info.references.iter();
            after.push(refs.filter_map(|r| numbers.get(r).copied()).collect());
            numbers.insert(p.clone(), entries.len());
            entries.push((entry.info.clone(), entry.reg.sigs.clone()));
        }
        let objects = Mutex::new(&mut objects);
        in_order(&after, dest.settings.http_connections()?, |i| {
            let (info, sigs) = &entries[i];
            let path = copying.path(&dir, info);
            let object = objects.lock().unwrap().object(&info.path)?;
            c.add_path(&dir, &object.files, info, sigs, signers)?;
            path.finish();
            Ok(())
        })?;
    }
    for p in &missing {
        if matches!(to, Dest::Cache(..)) {
            break;
        }
        cranix_store::interrupt::check()?;
        let entry = view.valid(p)?;
        let info = &entry.info;
        let reg = Registered {
            ultimate: false,
            ..entry.reg.clone()
        };
        let trusted = |k: &[PublicKey]| info.is_trusted(&dir, k, &reg.sigs);
        if matches!(to, Dest::Local(_)) && keys.is_some_and(|k| !trusted(k)) {
            return Err(unsigned(&dir, p));
        }
        let mut path = copying.path(&dir, info);
        let object = objects.object(p)?;
        match &mut to {
            Dest::Local(s) => piped(
                |w| nar::dump(&object.files, &mut path.counted(w)).map_err(|e| e.to_string()),
                |nar| s.import_from(info, &reg, nar),
            )?,
            Dest::Remote(r) => r.add_paths(
                &[(info.clone(), reg.clone())],
                &|_: &PathInfo, w: &mut dyn Write| nar::dump(&object.files, w),
                keys.is_some(),
            )?,
            Dest::Cache(..) => {}
        }
        path.finish();
    }
    // What the builds of these paths made follows them.
    for r in view.realisations(&wanted)? {
        if let Dest::Cache(c, signers) = &to {
            c.add_realisation(&r, signers)?;
            continue;
        }
        // Another machine checks what it gets.
        let keys = keys.filter(|_| matches!(to, Dest::Local(_)));
        register(&r, realised, keys, |r| match &mut to {
            Dest::Local(s) => s.register_realisation(r),
            Dest::Remote(s) => s.register_realisation(r),
            Dest::Cache(..) => Ok(()),
        })?;
    }
    Ok(())
}

/// Records `r` with `f` when it has to do with `realised`, the outputs of
/// derivations that are copied. The paths are of use without what is known
/// of others, so a destination may refuse that.
fn register(
    r: &Realisation,
    realised: &BTreeSet<StorePath>,
    keys: Option<&[PublicKey]>,
    f: impl FnOnce(&Realisation) -> Result<(), String>,
) -> Result<(), String> {
    if realised.is_empty() {
        return Ok(());
    }
    let done = match keys.is_none_or(|k| r.is_signed_by(k)) {
        true => f(r),
        false => Err(format!(
            "cannot register realisation '{}' because it lacks a signature by a trusted key",
            r.out_path
        )),
    };
    match realised.contains(&r.out_path) {
        true => done,
        false => Ok(()),
    }
}

/// The parameters of a local store URL.
type Params = std::collections::BTreeMap<String, String>;

/// Copies the closure of `roots` into the local store at `dst`, reading
/// the source store's files when they are there and its narinfo when not.
fn copy_between_local_stores(
    cli: &Cli,
    mut src: Store,
    (mut dst, name): (Store, &str),
    (roots, realised): (&[StorePath], &BTreeSet<StorePath>),
    tops: &[StorePath],
    links: &Links,
    keys: Option<&[PublicKey]>,
) -> Result<(), String> {
    src.set_substituters(Substituters::new(Vec::new(), Vec::new(), false, 1));
    dst.set_substituters(Substituters::new(Vec::new(), Vec::new(), false, 1));
    let closure = src.closure(roots.iter().cloned().collect::<BTreeSet<_>>())?;
    dst.add_temp_roots(&closure)?;
    let missing = closure.iter().filter(|p| !dst.is_valid(p)).cloned();
    let missing: Vec<StorePath> = missing.collect();
    let copying = Copying::start(missing.len(), "", name, false);
    // References come before the paths that refer to them.
    for (info, reg) in src.infos_to_send(&missing.iter().cloned().collect())? {
        check_signature(&dst, &info, &reg, keys)?;
        let p = info.path.clone();
        let real = src.readable_path(&p);
        let files = if real.exists() {
            real
        } else {
            // A source Nix 2.35 fetched without copying it: the files of
            // the store at the same path, as Nix copies them from there.
            let host = Path::new(src.dir.as_str()).join(p.base_name());
            if !host.exists() {
                return Err(format!(
                    "path '{}' is not available: neither the source store nor '{}' has its files",
                    src.dir.print(&p),
                    src.dir.as_str()
                ));
            }
            host
        };
        let mut path = copying.path(&src.dir, &info);
        piped(
            |w| nar::dump(&files, &mut path.counted(w)).map_err(|e| e.to_string()),
            |nar| dst.import_from(&info, &reg, nar),
        )?;
        path.finish();
    }
    for r in src.realisations_of(&closure)? {
        register(&r, realised, keys, |r| dst.register_realisation(r))?;
    }
    links.make(cli, &dst, tops)
}

/// Whether a store of this machine is asked to do without signatures.
fn takes_unsigned(uri: &str) -> bool {
    let params = local_store(uri).ok().flatten().unwrap_or_default();
    params.get("require-sigs").is_some_and(|v| v == "false")
}

/// The parameters of the local store that `uri` names. Other stores are
/// `None`.
fn local_store(uri: &str) -> Result<Option<Params>, String> {
    if let Some(params) = crate::local_url::parse(uri)? {
        return Ok(Some(params));
    }
    // A directory at the root of a store, as Nix takes a bare path.
    Ok(crate::local_url::directory(uri).map(|root| at_root(&root)))
}

fn at_root(root: &Path) -> Params {
    Params::from([("root".into(), root.to_string_lossy().into_owned())])
}

/// The store paths of the installables `specs`: those of a store that is
/// copied from are not made here.
fn installed_paths(
    cli: &Cli,
    source: &Source,
    specs: &[String],
    from: bool,
) -> Result<Vec<flake_cmd::Made>, String> {
    let ev = installable::eval_for(cli, source)?;
    if !from {
        return flake_cmd::realise_outputs(&ev, cli, source, specs);
    }
    let dir = ev.store.dir.clone();
    let mut out = Vec::new();
    let items = installable::items_of(cli, source, specs, &dir, &mut Some(ev.clone()))?;
    for (number, i) in items.into_iter().flatten().enumerate() {
        let made = |p: &StorePath, output: &str| flake_cmd::Made {
            path: dir.print(p),
            number,
            output: output.into(),
        };
        let (d, outs) = match i {
            Item::Path(p, _) => {
                out.push(made(&p, "out"));
                continue;
            }
            Item::Built(d, outs) => (d, outs),
        };
        let drv = ev.store.read_derivation(&d)?;
        for o in outs.unwrap_or_else(|| drv.outputs.keys().cloned().collect()) {
            let p = ev.store.output_path(&d, &drv, &o)?.ok_or_else(|| {
                format!(
                    "the path of output '{o}' of '{}' is not known before it is built",
                    dir.print(&d)
                )
            })?;
            out.push(made(&p, &o));
        }
    }
    Ok(out)
}

/// The paths a profile or an out link would point at: the ones asked for,
/// with a derivation standing for its output.
fn top_paths(store: &Store, paths: &[String]) -> Result<Vec<StorePath>, String> {
    paths
        .iter()
        .map(|p| {
            let sp = parse_store_path(&store.dir, p)?;
            if !sp.name().ends_with(".drv") {
                return Ok(sp);
            }
            let drv = store.read_derivation(&sp)?;
            drv.outputs
                .get("out")
                .and_then(|o| o.path.clone())
                .ok_or_else(|| format!("derivation '{}' has no output 'out'", store.dir.print(&sp)))
        })
        .collect()
}

/// What points at the copied paths afterwards.
struct Links {
    /// `--profile`, which gets a new generation.
    profile: Option<String>,
    /// `--out-link`, which the links are named after.
    out_link: Option<String>,
    /// The number and the output of each path, where they are known.
    names: Vec<(usize, String)>,
}

impl Links {
    fn is_empty(&self) -> bool {
        self.profile.is_none() && self.out_link.is_none()
    }

    fn make(&self, cli: &Cli, store: &Store, tops: &[StorePath]) -> Result<(), String> {
        if let Some(p) = &self.profile {
            let [top] = tops else {
                return Err(format!(
                    "'--profile' requires that the arguments produce a single store path, but there are {}",
                    tops.len()
                ));
            };
            let p = crate::profiles::absolute(Path::new(p))?;
            crate::profiles::set_generation(cli, store, &p, &store.dir.print(top))?;
        }
        let Some(base) = &self.out_link else {
            return Ok(());
        };
        for (i, top) in tops.iter().enumerate() {
            let (number, output) = match self.names.get(i) {
                Some((n, o)) => (*n, o.as_str()),
                None => (i, "out"),
            };
            let link = crate::build_cmd::link_name(base, number, 1, output);
            let link = crate::profiles::absolute(Path::new(&link))?;
            flake_cmd::place_link(&link, &store.dir.print(top))?;
            store.add_indirect_root(&link)?;
        }
        Ok(())
    }
}

/// `roots` with the valid outputs of every derivation in their closure,
/// as Nix's `--include-outputs`.
fn with_outputs(store: &Store, roots: Vec<StorePath>) -> Result<Vec<StorePath>, String> {
    let outputs = outputs_in(store, &roots)?;
    let valid = outputs.into_iter().filter(|o| store.is_valid(o));
    Ok(roots.into_iter().chain(valid).collect())
}

/// The outputs of the derivations in the closure of `roots`.
fn outputs_in(store: &Store, roots: &[StorePath]) -> Result<BTreeSet<StorePath>, String> {
    let closure = store.closure(roots.iter().cloned().collect::<BTreeSet<_>>())?;
    let mut out = BTreeSet::new();
    for p in closure.iter().filter(|p| p.name().ends_with(".drv")) {
        let drv = store.read_derivation(p)?;
        out.extend(drv.outputs.values().filter_map(|o| o.path.clone()));
    }
    Ok(out)
}

/// Copies the closure of `roots` to the store at `uri`, references
/// first, leaving out what it has.
fn copy_to_ssh(
    store: &Store,
    roots: &[StorePath],
    uri: &StoreUri,
    check_sigs: bool,
) -> Result<(), String> {
    let mut remote = remote_store::open(uri)?;
    remote.set_store_dir(store.dir.clone());
    let closure = store.closure(roots.iter().cloned().collect::<BTreeSet<_>>())?;
    let present = remote.query_valid_paths(&closure)?;
    let missing: BTreeSet<StorePath> = closure.difference(&present).cloned().collect();
    let infos = store.infos_to_send(&missing)?;
    let copying = Copying::start(infos.len(), "", &uri.to_string(), false);
    let nar_of = |info: &PathInfo, w: &mut dyn Write| {
        let mut path = copying.path(&store.dir, info);
        nar::dump(&store.readable_path(&info.path), &mut path.counted(w))?;
        path.finish();
        Ok(())
    };
    remote.add_paths(&infos, &nar_of, check_sigs)
}

fn unsigned(dir: &StoreDir, p: &StorePath) -> String {
    format!(
        "cannot add path '{}' because it lacks a signature by a trusted key",
        dir.print(p)
    )
}

/// Refuses a path of another store that is neither content-addressed nor
/// signed by one of `keys`; `None` takes every path.
fn check_signature(
    store: &Store,
    info: &PathInfo,
    reg: &Registered,
    keys: Option<&[PublicKey]>,
) -> Result<(), String> {
    match keys {
        Some(keys) if !info.is_trusted(&store.dir, keys, &reg.sigs) => {
            Err(unsigned(&store.dir, &info.path))
        }
        _ => Ok(()),
    }
}

/// Copies the closure of `roots` from the store at `uri` into `store`,
/// references first, leaving out what it has. The paths have to be signed
/// by one of `keys`, if there are any.
pub(crate) fn copy_from_ssh(
    store: &Store,
    roots: &[StorePath],
    uri: &StoreUri,
    keys: Option<&[PublicKey]>,
) -> Result<(), String> {
    let mut remote = remote_store::open(uri)?;
    remote.set_store_dir(store.dir.clone());
    let mut infos: BTreeMap<StorePath, (PathInfo, Registered)> = BTreeMap::new();
    let mut todo: Vec<StorePath> = roots.to_vec();
    while let Some(p) = todo.pop() {
        if infos.contains_key(&p) || store.hold(&p) {
            continue;
        }
        let (info, reg) = remote
            .query_registered(&p)?
            .ok_or_else(|| format!("path '{}' is not valid on '{uri}'", store.dir.print(&p)))?;
        todo.extend(info.references.iter().filter(|r| **r != p).cloned());
        let reg = Registered {
            ultimate: false,
            ..reg
        };
        infos.insert(p, (info, reg));
    }
    let copying = Copying::start(infos.len(), &uri.to_string(), "", false);
    // References before the paths that refer to them.
    let mut done = BTreeSet::new();
    while done.len() < infos.len() {
        let before = done.len();
        for (p, (info, reg)) in &infos {
            if done.contains(p)
                || info
                    .references
                    .iter()
                    .any(|r| r != p && infos.contains_key(r) && !done.contains(r))
            {
                continue;
            }
            check_signature(store, info, reg, keys)?;
            let mut path = copying.path(&store.dir, info);
            piped(
                |w| remote.nar_from_path(p, &mut path.counted(w)),
                |nar| store.import_from(info, reg, nar),
            )?;
            path.finish();
            done.insert(p.clone());
        }
        if done.len() == before {
            return Err(format!(
                "the paths from '{uri}' refer to each other in a cycle"
            ));
        }
    }
    Ok(())
}

/// Prints what a selection left out, and with `dry_run` what it takes,
/// one path per line on standard output.
fn report(store: &Store, sel: &Selection, dry_run: bool) {
    let missing: Vec<&StorePath> = sel
        .left_out
        .iter()
        .filter(|(_, r)| **r == Reason::Missing)
        .map(|(p, _)| p)
        .collect();
    if !missing.is_empty() {
        eprintln!(
            "warning: leaving out {} paths that are not in the local store:",
            missing.len()
        );
        for p in &missing {
            eprintln!("  {}", store.dir.print(p));
        }
    }
    if !dry_run {
        return;
    }
    let mut out = std::io::stdout().lock();
    for (p, ty) in &sel.take {
        let why = ty.map_or("reference".to_string(), |t| t.name().to_string());
        writeln!(out, "copy {} ({why})", store.dir.print(p)).ok();
    }
    for (p, r) in &sel.left_out {
        writeln!(out, "skip {}: {r}", store.dir.print(p)).ok();
    }
}

pub fn upload(cli: &Cli, store: &Store, sel: &Selection, url: &str) -> Result<(), String> {
    let s = &cli.settings;
    let cache = open_cache(url, s)?;
    // Uploads replace what the store remembers about this cache.
    let disk = store.narinfo_cache(
        &cache.url,
        s.narinfo_cache_positive_ttl,
        s.narinfo_cache_negative_ttl,
    );
    let cache = cache.with_narinfo_cache(disk);
    cache.init_for_writing(&store.dir)?;
    let mut key_files: Vec<&str> = s.secret_key_files.iter().map(String::as_str).collect();
    key_files.extend(cache.secret_keys());
    let keys = read_signers(key_files, s)?;
    let paths: Vec<&StorePath> = sel.take.iter().map(|(p, _)| p).collect();
    let connections = s.http_connections()?;
    let known = in_order(&vec![Vec::new(); paths.len()], connections, |i| {
        cache.file_exists(&format!("{}.narinfo", paths[i].hash_part()))
    })?;
    let mut infos = Vec::new();
    let mut numbers = HashMap::new();
    // The numbers of the paths that each one refers to, which come first.
    let mut references = Vec::new();
    for (p, _) in paths.iter().zip(known).filter(|(_, known)| !known) {
        let info = store
            .query_info(p)?
            .ok_or_else(|| format!("path '{}' is not valid", store.dir.print(p)))?;
        let refs = info.references.iter().filter_map(|r| numbers.get(r));
        references.push(refs.copied().collect::<Vec<usize>>());
        numbers.insert((*p).clone(), infos.len());
        infos.push(info);
    }
    let copying = Copying::start(infos.len(), "", &cache.shown(), false);
    in_order(&references, connections, |i| {
        let (p, info) = (&infos[i].path, &infos[i]);
        let path = copying.path(&store.dir, info);
        let sigs = store.query_sigs(p)?;
        cache.add_path(&store.dir, &store.readable_path(p), info, &sigs, &keys)?;
        path.finish();
        Ok(())
    })?;
    // Realisations of the copied outputs follow their paths.
    let taken = paths.into_iter().cloned().collect();
    for r in store.realisations_of(&taken)? {
        cache.add_realisation(&r, &keys)?;
    }
    Ok(())
}

/// Calls `f` with each number below `after.len()` on up to `jobs` threads,
/// with a number `n` once the calls with those in `after[n]` have returned.
/// These are lower than `n`. After a failure no more calls begin.
fn in_order<T: Send>(
    after: &[Vec<usize>],
    jobs: usize,
    f: impl Fn(usize) -> Result<T, String> + Sync,
) -> Result<Vec<T>, String> {
    struct State<T> {
        ready: VecDeque<usize>,
        /// How many calls each number still waits for.
        waits: Vec<usize>,
        running: usize,
        done: Vec<Option<T>>,
        failed: Option<String>,
    }
    let mut then: Vec<Vec<usize>> = vec![Vec::new(); after.len()];
    for (n, before) in after.iter().enumerate() {
        for b in before {
            then[*b].push(n);
        }
    }
    let waits: Vec<usize> = after.iter().map(Vec::len).collect();
    let state = Mutex::new(State {
        ready: (0..after.len()).filter(|n| waits[*n] == 0).collect(),
        waits,
        running: 0,
        done: after.iter().map(|_| None).collect(),
        failed: None,
    });
    let changed = Condvar::new();
    let work = || {
        let mut s = state.lock().unwrap();
        loop {
            if s.failed.is_some() {
                return;
            }
            let Some(n) = s.ready.pop_front() else {
                if s.running == 0 {
                    return;
                }
                s = changed.wait(s).unwrap();
                continue;
            };
            s.running += 1;
            drop(s);
            let call = || cranix_store::interrupt::check().and_then(|()| f(n));
            // The other threads wait for this call, also if it panics.
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(call));
            s = state.lock().unwrap();
            s.running -= 1;
            let r = match r {
                Ok(r) => r,
                Err(panic) => {
                    s.failed = Some("a thread panicked".into());
                    changed.notify_all();
                    drop(s);
                    std::panic::resume_unwind(panic);
                }
            };
            match r {
                Ok(v) => {
                    s.done[n] = Some(v);
                    for t in &then[n] {
                        s.waits[*t] -= 1;
                        if s.waits[*t] == 0 {
                            s.ready.push_back(*t);
                        }
                    }
                }
                Err(e) => s.failed = s.failed.take().or(Some(e)),
            }
            changed.notify_all();
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..jobs.max(1).min(after.len()) {
            scope.spawn(work);
        }
    });
    let s = state.into_inner().unwrap();
    match s.failed {
        Some(e) => Err(e),
        None => Ok(s.done.into_iter().flatten().collect()),
    }
}

/// Writes each selected path as `DIR/<name>.nar`, with `DIR/index.json`
/// listing their metadata in upload order.
fn export_nars(store: &Store, sel: &Selection, dir: &std::path::Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    let mut index = Vec::new();
    for (p, _) in &sel.take {
        let info = store
            .query_info(p)?
            .ok_or_else(|| format!("path '{}' is not valid", store.dir.print(p)))?;
        let file = dir.join(format!("{p}.nar"));
        let f =
            fs::File::create(&file).map_err(|e| format!("creating '{}': {e}", file.display()))?;
        let mut w = std::io::BufWriter::new(f);
        nar::dump(&store.readable_path(p), &mut w)
            .and_then(|_| w.flush())
            .map_err(|e| format!("writing '{}': {e}", file.display()))?;
        index.push(serde_json::json!({
            "path": store.dir.print(p),
            "nar": format!("{p}.nar"),
            "narHash": info.nar_hash.to_sri(),
            "narSize": info.nar_size,
            "references": info.references.iter().map(|r| store.dir.print(r)).collect::<Vec<_>>(),
            "deriver": info.deriver.as_ref().map(|d| store.dir.print(d)),
            "ca": info.ca,
            "signatures": store.query_sigs(p)?,
        }));
    }
    let idx = dir.join("index.json");
    fs::write(&idx, serde_json::to_string_pretty(&index).unwrap() + "\n")
        .map_err(|e| format!("writing '{}': {e}", idx.display()))?;
    eprintln!("exported {} paths to '{}'", index.len(), dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_wait_for_those_before_them() {
        // 3 needs 1 and 2, which need 0; 4 needs nothing.
        let after = [vec![], vec![0], vec![0], vec![1, 2], vec![]];
        let ended = Mutex::new(Vec::new());
        let out = in_order(&after, 3, |n| {
            let before = ended.lock().unwrap().clone();
            assert!(
                after[n].iter().all(|b| before.contains(b)),
                "{n}: {before:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
            ended.lock().unwrap().push(n);
            Ok(n * 10)
        });
        assert_eq!(out, Ok(vec![0, 10, 20, 30, 40]));
    }

    #[test]
    fn a_failure_ends_the_calls() {
        let after = [vec![], vec![0], vec![1]];
        let calls = Mutex::new(Vec::new());
        let out: Result<Vec<()>, String> = in_order(&after, 4, |n| {
            calls.lock().unwrap().push(n);
            match n {
                1 => Err("no".into()),
                _ => Ok(()),
            }
        });
        assert_eq!(out, Err("no".to_string()));
        assert_eq!(calls.into_inner().unwrap(), [0, 1]);
        assert_eq!(in_order(&[], 4, |_| Ok(())), Ok(vec![]));
    }
}
