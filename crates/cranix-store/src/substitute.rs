//! Substitution: making paths valid by downloading them, with their
//! closures, from binary caches instead of building them.
//!
//! Signatures a path arrived with are kept as `Sig:` lines in its metadata
//! file, so that copying it on to another cache preserves them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

#[cfg(test)]
use cranix_core::signing::SecretKey;
use cranix_core::signing::{PublicKey, SignerRef};
use cranix_core::{Derivation, NarInfo, StorePath};

use crate::activity::{Act, act, lvl, res};
use crate::binary_cache::BinaryCache;
use crate::build::{BuildLogger, log_message};
use crate::http::HttpClient;
use crate::interrupt;
use crate::narinfo_cache::{self, NarinfoCache};
use crate::realisation::DrvOutput;
use crate::settings::Settings;
use crate::wanted::Wanted;
use crate::{PathInfo, Registered, Result, Store, canonicalise, fsutil};

/// The most lookups remembered in memory: more than one operation's
/// prefetch needs, so that its lookups are still served from memory.
const MAX_LOOKUPS: usize = 8192;

/// The caches a store substitutes from, and how much it trusts them.
#[derive(Debug, Default)]
pub struct Substituters {
    caches: Vec<BinaryCache>,
    keys: Vec<PublicKey>,
    require_sigs: bool,
    jobs: usize,
    /// How long lookups are remembered in the store's narinfo cache.
    ttls: (u64, u64),
    /// Indices into `caches` of the usable ones, by priority; fetching
    /// `nix-cache-info` is deferred until a lookup needs it.
    order: OnceLock<Vec<usize>>,
    lookups: Mutex<HashMap<StorePath, Option<(usize, NarInfo)>>>,
}

/// The caches that did not deliver a path they offered, in one operation.
type Failed = HashMap<StorePath, HashSet<usize>>;

/// A path, and the number of the cache that offered it.
type Undelivered = (StorePath, usize);

fn inode_of(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).map_err(|e| format!("reading '{}': {e}", path.display()))?;
    Ok((m.dev(), m.ino()))
}

/// What is known of closures in the substituters.
#[derive(Default)]
pub(crate) struct Closures {
    /// Valid in the store already.
    valid: BTreeSet<StorePath>,
    /// Paths that a substituter has.
    found: BTreeMap<StorePath, NarInfo>,
    /// Paths that no substituter has, or not with their closure.
    broken: BTreeSet<StorePath>,
    /// The ones [`Store::extend_plan`] has returned.
    planned: BTreeSet<StorePath>,
}

impl Closures {
    fn known(&self, p: &StorePath) -> bool {
        self.valid.contains(p) || self.found.contains_key(p) || self.broken.contains(p)
    }
}

impl Substituters {
    pub fn new(
        caches: Vec<BinaryCache>,
        keys: Vec<PublicKey>,
        require_sigs: bool,
        jobs: usize,
    ) -> Substituters {
        Substituters {
            caches,
            keys,
            require_sigs,
            jobs: jobs.max(1),
            ttls: (
                narinfo_cache::DEFAULT_POSITIVE_TTL,
                narinfo_cache::DEFAULT_NEGATIVE_TTL,
            ),
            ..Default::default()
        }
    }

    /// Sets how long the store remembers that a cache has a path, and
    /// that it does not; 0 turns that kind of record off.
    pub fn narinfo_ttls(mut self, positive: u64, negative: u64) -> Substituters {
        self.ttls = (positive, negative);
        self
    }

    pub fn from_settings(s: &Settings) -> Result<Substituters> {
        if !s.substitute {
            return Ok(Substituters::new(
                Vec::new(),
                default_keys(s),
                s.require_sigs,
                1,
            ));
        }
        let mut caches = Vec::new();
        for u in &s.substituters {
            match open_substituter(u, s) {
                Ok(c) => caches.push(c),
                Err(e) => crate::note!("warning: ignoring substituter: {e}"),
            }
        }
        Ok(Substituters::new(
            caches,
            default_keys(s),
            s.require_sigs,
            s.max_substitution_jobs,
        )
        .narinfo_ttls(s.narinfo_cache_positive_ttl, s.narinfo_cache_negative_ttl))
    }

    pub fn is_empty(&self) -> bool {
        self.caches.is_empty()
    }

    /// The keys substitutes must be signed by.
    pub fn keys(&self) -> &[PublicKey] {
        &self.keys
    }
}

/// Opens the substituter `url`, which may be a store of this machine:
/// `auto`, `daemon`, `local?root=…` or a directory.
fn open_substituter(url: &str, s: &Settings) -> Result<BinaryCache> {
    let base = url.split('?').next().unwrap_or(url);
    let is_store = matches!(base, "auto" | "daemon" | "local")
        || base.starts_with('/')
        || base.starts_with("local://");
    match is_store {
        true => BinaryCache::open_substituter(url),
        false => open_cache(url, s),
    }
}

/// Opens the cache `url` with the HTTP client and the registry tokens
/// configured by `s`.
///
/// A registry cache with `sign-manifests=true` signs each manifest it
/// pushes with the keys of `secret-key-files`, its `secret-key` and the
/// `signer`, opened when the first manifest goes up.
pub fn open_cache(url: &str, s: &Settings) -> Result<BinaryCache> {
    let cache = BinaryCache::open(url)?
        .with_http(http_client(s))
        .with_access_tokens(&s.fetch.access_tokens);
    if !matches!(cache.param("sign-manifests"), Some("true" | "1")) {
        return Ok(cache);
    }
    if !url.starts_with("github://") {
        return Err(format!(
            "binary cache '{}': sign-manifests needs an OCI registry cache (github://)",
            cache.shown()
        ));
    }
    let mut refs: Vec<&str> = s.secret_key_files.iter().map(String::as_str).collect();
    refs.extend(cache.secret_keys());
    let signers = crate::binary_cache::read_signers(refs, s)?;
    if signers.is_empty() {
        return Err(format!(
            "binary cache '{}': sign-manifests needs secret-key-files, secret-key or signer",
            cache.shown()
        ));
    }
    Ok(cache.with_image_signers(signers))
}

/// The HTTP client for caches, configured by `s`.
pub fn http_client(s: &Settings) -> HttpClient {
    HttpClient::new()
        .netrc_file(Some(s.netrc_file.clone().into()))
        .retry(s.retry)
}

/// Parses `trusted-public-keys`, warning about malformed entries.
pub fn trusted_keys(keys: &[String]) -> Vec<PublicKey> {
    keys.iter()
        .filter_map(|k| match PublicKey::parse(k) {
            Ok(k) => Some(k),
            Err(e) => {
                crate::note!("warning: ignoring trusted public key: {e}");
                None
            }
        })
        .collect()
}

/// The keys whose signatures count: `trusted-public-keys` and the public
/// halves of the `secret-key-files` that can be read.
pub fn default_keys(s: &Settings) -> Vec<PublicKey> {
    let mut keys = trusted_keys(&s.trusted_public_keys);
    for f in &s.secret_key_files {
        let key = std::fs::read_to_string(f)
            .ok()
            .and_then(|t| cranix_core::signing::SecretKey::parse(&t).ok());
        keys.extend(key.map(|k| k.to_public()));
    }
    keys
}

/// Runs `f` on each item with up to `jobs` threads.
pub(crate) fn parallel<T: Sync>(items: &[T], jobs: usize, f: impl Fn(&T) + Sync) {
    let next = Mutex::new(0usize);
    std::thread::scope(|s| {
        for _ in 0..jobs.max(1).min(items.len()) {
            s.spawn(|| {
                loop {
                    let i = {
                        let mut n = next.lock().unwrap();
                        *n += 1;
                        *n - 1
                    };
                    match items.get(i) {
                        Some(x) => f(x),
                        None => return,
                    }
                }
            });
        }
    });
}

/// `paths`, each after those of them that it refers to.
fn references_first<'a>(
    paths: &'a HashSet<StorePath>,
    references: impl Fn(&StorePath) -> &'a BTreeSet<StorePath>,
) -> Vec<&'a StorePath> {
    let mut out = Vec::with_capacity(paths.len());
    let mut seen: HashSet<&StorePath> = HashSet::with_capacity(paths.len());
    let mut stack: Vec<(&StorePath, bool)> = Vec::new();
    for root in paths {
        stack.push((root, false));
        while let Some((p, expanded)) = stack.pop() {
            if expanded {
                out.push(p);
            } else if seen.insert(p) {
                stack.push((p, true));
                let inputs = references(p).iter().filter_map(|r| paths.get(r));
                stack.extend(inputs.map(|r| (r, false)));
            }
        }
    }
    out
}

/// What the store records of the path that `ni` describes. Fails for what Nix
/// could not read back.
pub(crate) fn recorded(ni: &NarInfo) -> Result<(PathInfo, Registered)> {
    let info = PathInfo {
        path: ni.path.clone(),
        nar_hash: ni.nar_hash.clone(),
        nar_size: ni.nar_size,
        references: ni.references.clone(),
        deriver: ni.deriver.clone(),
        ca: ni.ca.clone(),
    };
    let reg = Registered {
        sigs: ni.sigs.clone(),
        ..Registered::default()
    };
    crate::nar_import::canonical(&info, &reg)
}

impl Store {
    /// Substitutes from `s`, remembering its answers in the store's
    /// narinfo cache.
    pub fn set_substituters(&mut self, mut s: Substituters) {
        let (pos, neg) = s.ttls;
        s.caches = s
            .caches
            .into_iter()
            .map(|c| {
                let disk = self.narinfo_cache(&c.url, pos, neg);
                c.with_narinfo_cache(disk)
            })
            .collect();
        self.subst = Arc::new(s);
    }

    /// A handle on the same store that substitutes from `s`. It shares
    /// the database, locks and signing keys with this one.
    pub fn with_substituters(&self, s: Substituters) -> Store {
        let mut store = self.handle();
        store.subst = Default::default();
        store.set_substituters(s);
        store
    }

    /// The store's record of lookups in the cache at `url`.
    pub fn narinfo_cache(&self, url: &str, positive_ttl: u64, negative_ttl: u64) -> NarinfoCache {
        NarinfoCache::new(
            &self.state.join("narinfo-cache"),
            url,
            positive_ttl,
            negative_ttl,
        )
    }

    pub fn substituters(&self) -> &Substituters {
        &self.subst
    }

    /// None after an interrupt, which a later operation does not remember.
    fn cache_order(&self) -> &[usize] {
        if let Some(order) = self.subst.order.get() {
            return order;
        }
        let order = self.find_cache_order();
        match interrupt::is_pending() {
            true => &[],
            false => self.subst.order.get_or_init(|| order),
        }
    }

    fn find_cache_order(&self) -> Vec<usize> {
        let mut v = Vec::new();
        for (i, c) in self.subst.caches.iter().enumerate() {
            match c.info() {
                _ if interrupt::is_pending() => break,
                Ok(info) if info.store_dir == self.dir.as_str() => v.push((info.priority, i)),
                Ok(info) => crate::note!(
                    "warning: ignoring substituter '{}': it holds paths of '{}', not '{}'",
                    c.shown(),
                    info.store_dir,
                    self.dir.as_str()
                ),
                Err(e) => crate::note!("warning: ignoring substituter '{}': {e}", c.shown()),
            }
        }
        v.sort();
        v.into_iter().map(|(_, i)| i).collect()
    }

    /// The first cache, by priority, offering a trusted copy of `p`.
    fn lookup(&self, p: &StorePath) -> Option<(usize, NarInfo)> {
        self.lookup_except(p, &Failed::new())
    }

    /// [`Store::lookup`] without the caches that failed to deliver `p`.
    fn lookup_except(&self, p: &StorePath, failed: &Failed) -> Option<(usize, NarInfo)> {
        // What one operation passes over is not for others to know.
        let failed = failed.get(p);
        if failed.is_none()
            && let Some(r) = self.subst.lookups.lock().unwrap().get(p)
        {
            return r.clone();
        }
        let mut found = None;
        for &i in self.cache_order() {
            if failed.is_some_and(|f| f.contains(&i)) {
                continue;
            }
            let c = &self.subst.caches[i];
            match c.query_narinfo(&self.dir, p.hash_part()) {
                _ if interrupt::is_pending() => return None,
                Ok(Some(ni)) if ni.path != *p => {
                    crate::note!(
                        "warning: substituter '{}' returned the narinfo of '{}' for '{p}'",
                        c.shown(),
                        ni.path
                    )
                }
                Ok(Some(ni))
                    if self.subst.require_sigs
                        && !c.is_trusted()
                        && !ni.is_trusted(&self.dir, &self.subst.keys) =>
                {
                    crate::note!(
                        "warning: ignoring substitute for '{}' from '{}', as it's not signed by any of the keys in 'trusted-public-keys'",
                        self.dir.print(p),
                        c.shown()
                    )
                }
                Ok(Some(ni)) => match recorded(&ni) {
                    Ok(_) => {
                        found = Some((i, ni));
                        break;
                    }
                    Err(e) => crate::note!(
                        "warning: ignoring substitute for '{}' from '{}': {e}",
                        self.dir.print(p),
                        c.shown()
                    ),
                },
                Ok(None) => {}
                Err(e) => crate::note!("warning: {e}"),
            }
        }
        // The caches were not all asked then.
        if failed.is_some() || interrupt::is_pending() {
            return found;
        }
        let mut lookups = self.subst.lookups.lock().unwrap();
        // A memo for one operation's closure, not a cache for the life of a
        // daemon, which looks up new paths for ever (the narinfo cache on
        // disk remembers across operations).
        if lookups.len() >= MAX_LOOKUPS {
            lookups.clear();
        }
        lookups.insert(p.clone(), found.clone());
        found
    }

    /// Calls `fetch` with the caches that offer `p`, one after another, until
    /// one delivers it, and returns whether one did. `fetch` says apart from
    /// its own errors, which end this, what went wrong with a cache; `report`
    /// gets that.
    pub(crate) fn try_caches(
        &self,
        p: &StorePath,
        fetch: impl Fn(&BinaryCache, &NarInfo) -> Result<Result<()>>,
        report: impl Fn(&str),
    ) -> Result<bool> {
        let mut failed = Failed::new();
        while let Some((i, ni)) = self.lookup_except(p, &failed) {
            match fetch(&self.subst.caches[i], &ni)? {
                Ok(()) => return Ok(true),
                Err(e) if interrupt::is_pending() => return Err(e),
                Err(e) => report(&format!("error: {e}")),
            }
            failed.entry(p.clone()).or_default().insert(i);
        }
        interrupt::check()?;
        Ok(false)
    }

    /// The caches in the order they are asked.
    pub fn caches(&self) -> impl Iterator<Item = &BinaryCache> {
        self.cache_order().iter().map(|&i| &self.subst.caches[i])
    }

    /// Looks up `paths` in parallel so later `lookup`s hit the cache.
    fn prefetch(&self, paths: &[StorePath]) {
        let todo: Vec<StorePath> = {
            let l = self.subst.lookups.lock().unwrap();
            paths
                .iter()
                .filter(|p| !l.contains_key(*p))
                .cloned()
                .collect()
        };
        if todo.len() > 1 {
            let mut parts: Vec<&str> = todo.iter().map(|p| p.hash_part()).collect();
            for &i in self.cache_order() {
                parts = self.subst.caches[i].ask_ahead(&parts);
            }
            parallel(&todo, self.subst.jobs, |p| {
                self.lookup(p);
            });
        }
    }

    /// Whether every one of `paths` is valid or can be substituted (its
    /// references are checked when it is fetched).
    pub fn substitutable(&self, paths: &[StorePath]) -> bool {
        if self.subst.is_empty() {
            return false;
        }
        let missing: Vec<StorePath> = paths
            .iter()
            .filter(|p| !self.is_valid(p))
            .cloned()
            .collect();
        self.prefetch(&missing);
        missing.iter().all(|p| self.lookup(p).is_some())
    }

    /// The paths among `paths` that the caches offer, valid ones included.
    pub fn offered_paths(&self, paths: &[StorePath]) -> BTreeSet<StorePath> {
        if self.subst.is_empty() {
            return BTreeSet::new();
        }
        self.prefetch(paths);
        let offered = paths.iter().filter(|p| self.lookup(p).is_some());
        offered.cloned().collect()
    }

    /// The narinfos the caches offer for the invalid paths among `paths`.
    pub fn substitutable_infos(&self, paths: &[StorePath]) -> BTreeMap<StorePath, NarInfo> {
        if self.subst.is_empty() {
            return BTreeMap::new();
        }
        let missing: Vec<StorePath> = paths
            .iter()
            .filter(|p| !self.is_valid(p))
            .cloned()
            .collect();
        self.prefetch(&missing);
        missing
            .into_iter()
            .filter_map(|p| Some((p.clone(), self.lookup(&p)?.1)))
            .collect()
    }

    /// The invalid paths of the closures of `paths` that substituting them
    /// would fetch, with their narinfos; `None` if some path in them cannot
    /// be substituted.
    pub fn substitution_plan(&self, paths: &[StorePath]) -> Option<BTreeMap<StorePath, NarInfo>> {
        let mut plan = BTreeMap::new();
        let mut frontier: Vec<StorePath> = paths
            .iter()
            .filter(|p| !self.is_valid(p))
            .cloned()
            .collect();
        while !frontier.is_empty() {
            let infos = self.substitutable_infos(&frontier);
            let mut next = Vec::new();
            for p in frontier {
                if plan.contains_key(&p) {
                    continue;
                }
                let ni = infos.get(&p)?.clone();
                next.extend(
                    ni.references
                        .iter()
                        .filter(|r| **r != p && !self.is_valid(r) && !plan.contains_key(*r))
                        .cloned(),
                );
                plan.insert(p, ni);
            }
            frontier = next;
        }
        Some(plan)
    }

    /// The paths that [`Store::substitution_plan`] would add to what the
    /// earlier calls with `seen` returned; every path is looked at once.
    pub(crate) fn extend_plan(
        &self,
        seen: &mut Closures,
        paths: &[StorePath],
    ) -> Option<Vec<(StorePath, NarInfo)>> {
        self.explore(seen, paths);
        if paths.iter().any(|p| seen.broken.contains(p)) {
            return None;
        }
        let mut new = Vec::new();
        let mut todo = paths.to_vec();
        while let Some(p) = todo.pop() {
            if let Some(ni) = seen.found.get(&p)
                && seen.planned.insert(p.clone())
            {
                todo.extend(ni.references.iter().cloned());
                new.push((p, ni.clone()));
            }
        }
        Some(new)
    }

    /// Looks at the closures of `paths` as far as `seen` lacks them.
    fn explore(&self, seen: &mut Closures, paths: &[StorePath]) {
        let mut referrers: BTreeMap<StorePath, Vec<StorePath>> = BTreeMap::new();
        let mut broken = Vec::new();
        let mut frontier: BTreeSet<StorePath> = paths.iter().cloned().collect();
        while !frontier.is_empty() {
            frontier.retain(|p| !seen.known(p));
            let (valid, missing): (Vec<_>, Vec<_>) =
                frontier.into_iter().partition(|p| self.is_valid(p));
            seen.valid.extend(valid);
            let mut infos = self.substitutable_infos(&missing);
            frontier = BTreeSet::new();
            for p in missing {
                let Some(ni) = infos.remove(&p) else {
                    seen.broken.insert(p.clone());
                    broken.push(p);
                    continue;
                };
                for r in ni.references.iter().filter(|r| **r != p) {
                    if seen.broken.contains(r) {
                        broken.push(r.clone());
                    }
                    referrers.entry(r.clone()).or_default().push(p.clone());
                    frontier.insert(r.clone());
                }
                seen.found.insert(p, ni);
            }
        }
        // What refers to a path that cannot be fetched cannot be either.
        while let Some(p) = broken.pop() {
            for r in referrers.remove(&p).unwrap_or_default() {
                if seen.broken.insert(r.clone()) {
                    broken.push(r);
                }
            }
        }
    }

    /// Fetches the realisations of the outputs `wanted` of `drv` that have no
    /// static path
    /// from the caches, with the paths they name. Realisations need a
    /// signature by a trusted key when `require-sigs` is set. Returns
    /// whether every output of `drv` is known afterwards.
    pub fn substitute_realisations(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        wanted: &Wanted,
        logger: Option<&Arc<dyn BuildLogger>>,
    ) -> Result<bool> {
        if self.subst.is_empty() {
            return Ok(false);
        }
        let h = self.static_output_hash(drv)?;
        for name in wanted.of(drv_path, drv) {
            if drv.outputs[name].path.is_some()
                || self.query_output_realisation(drv_path, name)?.is_some()
            {
                continue;
            }
            let id = DrvOutput::new(drv_path.clone(), name.clone());
            let legacy = format!("sha256:{}!{name}", h.to_base16());
            let mut found = None;
            for &i in self.cache_order() {
                interrupt::check()?;
                let c = &self.subst.caches[i];
                // A cache of cranix before 2.35 files the build trace under
                // the hash modulo; Nix reads such caches for the caches it
                // already knows.
                // A legacy entry names the output by `<hash>!<name>`, not a
                // derivation path, so it is the `id` that was asked for.
                let mut looked = c.query_realisation(&id).map(|r| r.map(|r| (id.clone(), r)));
                if matches!(looked, Ok(None))
                    && let Ok(Some(r)) = c.query_realisation_legacy(&legacy)
                {
                    looked = Ok(Some((id.clone(), r)));
                }
                interrupt::check()?;
                match looked {
                    Ok(Some((asked, r))) if r.id != asked => {
                        log_message(
                            logger,
                            &format!(
                                "warning: substituter '{}' returned realisation '{}' for '{id}'",
                                c.shown(),
                                r.id
                            ),
                        );
                    }
                    Ok(Some((_, r)))
                        if self.subst.require_sigs
                            && !c.is_trusted()
                            && !r.is_signed_by(&self.subst.keys) =>
                    {
                        log_message(
                            logger,
                            &format!(
                                "warning: ignoring realisation '{id}' from '{}', as it's not signed by any of the keys in 'trusted-public-keys'",
                                c.shown()
                            ),
                        )
                    }
                    Ok(Some((_, r))) => {
                        found = Some(r);
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => log_message(logger, &format!("warning: {e}")),
                }
            }
            let Some(r) = found else { return Ok(false) };
            if !self
                .substitute_paths_logged(std::slice::from_ref(&r.out_path), logger)?
                .is_empty()
            {
                return Ok(false);
            }
            self.register_realisation(&r)?;
        }
        Ok(true)
    }

    /// Queries substitutes for many paths at once.
    pub fn query_substitutable(&self, paths: &[StorePath]) {
        if !self.subst.is_empty() {
            self.prefetch(paths);
        }
    }

    /// Makes `paths` and their closures valid by downloading what is
    /// missing, in parallel. Returns the requested paths that are still
    /// invalid afterwards.
    pub fn substitute_paths(&self, paths: &[StorePath]) -> Result<BTreeSet<StorePath>> {
        self.substitute_paths_logged(paths, None)
    }

    /// [`Store::substitute_paths`], reporting progress to `logger`.
    pub fn substitute_paths_logged(
        &self,
        paths: &[StorePath],
        logger: Option<&Arc<dyn BuildLogger>>,
    ) -> Result<BTreeSet<StorePath>> {
        let mut failed = Failed::new();
        loop {
            let (left, now) = self.substitute_once(paths, logger, &failed)?;
            if left.is_empty() || interrupt::is_pending() {
                return Ok(left);
            }
            for (p, i) in &now {
                failed.entry(p.clone()).or_default().insert(*i);
            }
            // Another cache may deliver what one did not.
            let offered = |(p, _): &Undelivered| self.lookup_except(p, &failed).is_some();
            if !now.iter().any(offered) {
                return Ok(left);
            }
        }
    }

    /// Fetches each path from the first cache that offers it and is not in
    /// `failed`. Returns the paths that are missing still, and the caches
    /// that did not deliver.
    fn substitute_once(
        &self,
        paths: &[StorePath],
        logger: Option<&Arc<dyn BuildLogger>>,
        failed: &Failed,
    ) -> Result<(BTreeSet<StorePath>, Vec<Undelivered>)> {
        // The paths that are valid already stay, as do the references of
        // the ones that are fetched.
        let _ = self.add_temp_roots(paths);
        let requested: Vec<StorePath> = paths
            .iter()
            .filter(|p| !self.is_valid(p))
            .cloned()
            .collect();
        if requested.is_empty() || self.subst.is_empty() {
            return Ok((requested.into_iter().collect(), Vec::new()));
        }

        // Work out the missing part of the closure from the narinfos.
        let mut plan: HashMap<StorePath, (usize, NarInfo)> = HashMap::new();
        let mut unavailable = BTreeSet::new();
        let mut frontier = requested.clone();
        while !frontier.is_empty() {
            self.prefetch(&frontier);
            let again: Vec<&StorePath> = frontier
                .iter()
                .filter(|p| failed.contains_key(*p))
                .collect();
            let elsewhere = Mutex::new(HashMap::new());
            parallel(&again, self.subst.jobs, |p| {
                let found = self.lookup_except(p, failed);
                elsewhere.lock().unwrap().insert((*p).clone(), found);
            });
            let mut elsewhere = elsewhere.into_inner().unwrap();
            let mut next = BTreeSet::new();
            for p in frontier {
                if plan.contains_key(&p) || unavailable.contains(&p) {
                    continue;
                }
                let found = elsewhere.remove(&p).unwrap_or_else(|| self.lookup(&p));
                match found {
                    Some(x) => {
                        self.add_temp_roots(&x.1.references)?;
                        for r in &x.1.references {
                            if *r != p && !self.is_valid(r) && !plan.contains_key(r) {
                                next.insert(r.clone());
                            }
                        }
                        plan.insert(p, x);
                    }
                    None => {
                        unavailable.insert(p);
                    }
                }
            }
            frontier = next.into_iter().collect();
        }

        let items: Vec<(&StorePath, &(usize, NarInfo))> = plan.iter().collect();
        let fetched = Mutex::new(Vec::new());
        let failed = Mutex::new(Vec::new());
        // What the copies come to, for the progress.
        let copies = Act::start(logger, act::COPY_PATHS, "", &[], 0);
        let nars: u64 = items.iter().map(|(_, (_, ni))| ni.nar_size).sum();
        let sizes = items.iter().filter_map(|(_, (_, ni))| ni.file_size);
        copies.result(res::SET_EXPECTED, &[act::COPY_PATH.into(), nars.into()]);
        let files: u64 = sizes.sum();
        let expected = [act::FILE_TRANSFER.into(), files.into()];
        copies.result(res::SET_EXPECTED, &expected);
        let counts = Mutex::new([0u64; 3]);
        let count = |change: [i64; 3]| {
            let mut c = counts.lock().unwrap();
            for (n, by) in c.iter_mut().zip(change) {
                *n = n.saturating_add_signed(by);
            }
            copies.progress(c[0], items.len() as u64, c[1], c[2]);
        };
        count([0, 0, 0]);
        parallel(&items, self.subst.jobs, |(p, (i, ni))| {
            let cache = &self.subst.caches[*i];
            let (path, from) = (self.dir.print(p), cache.shown());
            count([0, 1, 0]);
            let subst = Act::start(
                logger,
                act::SUBSTITUTE,
                "",
                &[path.as_str().into(), from.as_str().into()],
                0,
            );
            let copy = Act::start(
                logger,
                act::COPY_PATH,
                &format!("copying path '{path}' from '{from}'"),
                &[path.as_str().into(), from.as_str().into(), "local".into()],
                subst.id,
            );
            copy.progress(0, ni.nar_size, 0, 0);
            let url = format!("{from}/{}", ni.url);
            let transfer = Act::at(
                lvl::CHATTY,
                logger,
                act::FILE_TRANSFER,
                &format!("downloading '{url}'"),
                &[url.as_str().into()],
                copy.id,
            );
            let size = ni.file_size.unwrap_or(0);
            let of_file = |n| transfer.progress(n, size.max(n), 0, 0);
            let of_nar = |n| copy.progress(n, ni.nar_size, 0, 0);
            let done = self.fetch_one(cache, ni, [&of_file, &of_nar]);
            count(match &done {
                Ok(_) => [1, -1, 0],
                Err(_) => [0, -1, 1],
            });
            match done {
                Ok(Some(inode)) => {
                    of_file(size);
                    of_nar(ni.nar_size);
                    fetched.lock().unwrap().push(((*p).clone(), inode))
                }
                // Someone else made it valid meanwhile.
                Ok(None) => copy.progress(ni.nar_size, ni.nar_size, 0, 0),
                Err(e) => {
                    log_message(logger, &format!("error: {e}"));
                    failed.lock().unwrap().push(((*p).clone(), *i));
                }
            }
        });

        // Register in dependency order so every valid path has a valid
        // closure.
        let inodes: HashMap<StorePath, (u64, u64)> =
            fetched.into_inner().unwrap().into_iter().collect();
        let fetched: HashSet<StorePath> = inodes.keys().cloned().collect();
        for p in references_first(&fetched, |p| &plan[p].1.references) {
            let ni = &plan[p].1;
            if !ni.references.iter().all(|r| r == p || self.is_valid(r)) {
                continue;
            }
            // Someone else may have put the contents of another cache there
            // since, which can differ, and may have registered them.
            let real = self.real_path(p);
            let _lock = crate::lock_for_writing(&real)?;
            if self.is_valid(p)
                || inode_of(&real).ok() != Some(inodes[p])
                    && !Store::nar_hash(&real).is_ok_and(|(h, _)| h == ni.nar_hash)
            {
                continue;
            }
            let (info, reg) = recorded(ni)?;
            self.register_as(&info, &reg)?;
        }
        // Downloaded objects whose closure is incomplete stay unregistered:
        // another process may be about to register the same files, and
        // removing them would leave its path valid with nothing behind it.
        // The next substitution of the path keeps or replaces them. The
        // collector only looks at registered paths, so until then they
        // take up space.
        let left = requested.into_iter().filter(|p| !self.is_valid(p));
        Ok((left.collect(), failed.into_inner().unwrap()))
    }

    /// Unpacks the path that `cache` describes with `ni` at `dest`. A content
    /// address makes a path trusted without a signature, so the contents have
    /// to match it.
    pub(crate) fn fetch_checked(
        &self,
        cache: &BinaryCache,
        ni: &NarInfo,
        dest: &Path,
        watch: [&(dyn Fn(u64) + Sync); 2],
    ) -> Result<()> {
        cache.fetch_nar_watched(&self.dir, ni, dest, watch)?;
        let checked = self.check_offered(ni, dest);
        if checked.is_err() {
            fsutil::remove_all(dest)?;
        }
        checked
    }

    /// Fails if the store cannot record what `ni` says, or if it has a content
    /// address that the contents at `real` do not have.
    fn check_offered(&self, ni: &NarInfo, real: &Path) -> Result<()> {
        let (info, _) = recorded(ni)?;
        match info.ca {
            Some(_) => self.check_content_address_at(&info, real),
            None => Ok(()),
        }
    }

    /// Downloads one path and returns the device and inode of its top; none
    /// when it was valid already once locked.
    fn fetch_one(
        &self,
        cache: &BinaryCache,
        ni: &NarInfo,
        watch: [&(dyn Fn(u64) + Sync); 2],
    ) -> Result<Option<(u64, u64)>> {
        self.add_temp_root(&ni.path)?;
        let real = self.real_path(&ni.path);
        // Another process may be adding or collecting this path.
        let _lock = crate::lock_for_writing(&real)?;
        if self.is_valid(&ni.path) {
            return Ok(None);
        }
        // Another substituter may have put the very same contents in place
        // and not registered them yet: they stay, as replacing them would
        // take the path away from whoever is about to register it.
        if real.symlink_metadata().is_ok()
            && Store::nar_hash(&real).is_ok_and(|(h, n)| h == ni.nar_hash && n == ni.nar_size)
            && self.check_offered(ni, &real).is_ok()
        {
            // A process that stopped after the rename may not have
            // canonicalised them.
            canonicalise(&real)?;
            return inode_of(&real).map(Some);
        }
        let tmp = real.with_file_name(format!(
            ".tmp-subst-{}-{}",
            std::process::id(),
            ni.path.hash_part()
        ));
        fsutil::remove_all(&tmp)?;
        self.fetch_checked(cache, ni, &tmp, watch)?;
        fsutil::remove_all(&real)?;
        fs::rename(&tmp, &real).map_err(|e| format!("moving '{}' into the store: {e}", ni.path))?;
        fsutil::canonicalise_top(&real)?;
        inode_of(&real).map(Some)
    }

    /// Makes `p` valid, substituting it if needed.
    pub fn ensure_path(&self, p: &StorePath) -> Result<()> {
        self.ensure_path_logged(p, None)
    }

    /// [`Store::ensure_path`] for several paths, fetched together.
    pub fn ensure_paths(&self, paths: &[StorePath]) -> Result<()> {
        let missing = self.substitute_paths(paths)?;
        let mut failed: Vec<_> = paths.iter().filter(|p| missing.contains(p)).collect();
        // The order of Nix, which goes by the names.
        failed.sort_by_key(|p| p.name());
        let failed: Vec<_> = failed
            .into_iter()
            .map(|p| (self.dir.print(p), Some(self.cannot_create(p))))
            .collect();
        match failed.is_empty() {
            true => Ok(()),
            false => Err(crate::failure::report(failed, &|t| crate::note!("{t}"))),
        }
    }

    /// The error for `p`, which nothing makes valid.
    pub fn cannot_create(&self, p: &StorePath) -> String {
        let p = self.dir.print(p);
        let own = format!("path '{p}' does not exist and cannot be created");
        let nix = format!("path '{p}' is required, but there is no substituter that can build it");
        crate::failure::either(&own, &nix)
    }

    /// [`Store::ensure_path`], reporting progress to `logger`.
    pub fn ensure_path_logged(
        &self,
        p: &StorePath,
        logger: Option<&Arc<dyn BuildLogger>>,
    ) -> Result<()> {
        if self.hold(p)
            || self
                .substitute_paths_logged(std::slice::from_ref(p), logger)?
                .is_empty()
        {
            Ok(())
        } else {
            Err(self.cannot_create(p))
        }
    }

    /// Signatures recorded for a valid path.
    pub fn query_sigs(&self, p: &StorePath) -> Result<Vec<String>> {
        Ok(self.nix().query(p)?.map(|r| r.sigs).unwrap_or_default())
    }

    /// The valid derivations that have `p` as an output.
    pub fn valid_derivers(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        self.nix().valid_derivers(p)
    }

    /// When and how `p` was registered.
    pub fn query_registered(&self, p: &StorePath) -> Result<crate::Registered> {
        let r = self.nix().query(p)?;
        Ok(r.map_or_else(Default::default, |r| crate::Registered {
            time: r.registration_time,
            ultimate: r.ultimate,
            sigs: r.sigs,
        }))
    }

    /// Records the signatures in `sigs` that `p` does not have yet.
    pub fn add_signatures(&self, p: &StorePath, sigs: &[String]) -> Result<()> {
        self.nix().add_signatures(p, sigs)
    }

    /// Whether `p` was built here (Nix's "ultimate" trust), as opposed to
    /// fetched from a substituter or added.
    pub fn is_ultimate(&self, p: &StorePath) -> Result<bool> {
        Ok(self.nix().query(p)?.is_some_and(|r| r.ultimate))
    }

    /// When `p` was registered, in seconds since the epoch.
    pub fn registration_time(&self, p: &StorePath) -> Option<u64> {
        self.nix().query(p).ok()?.map(|r| r.registration_time)
    }

    /// Signs `p` with each of `keys`.
    pub fn sign_path(&self, p: &StorePath, keys: &[SignerRef]) -> Result<()> {
        self.sign_paths(std::slice::from_ref(p), keys).map(|_| ())
    }

    /// Signs `paths` with each of `keys`, asking each signer once for all
    /// of them, and returns the number of signatures added.
    pub fn sign_paths(&self, paths: &[StorePath], keys: &[SignerRef]) -> Result<usize> {
        let mut items = Vec::with_capacity(paths.len());
        for p in paths {
            let info = self
                .query_info(p)?
                .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(p)))?;
            let fp = cranix_core::signing::fingerprint(
                &self.dir,
                p,
                &info.nar_hash,
                info.nar_size,
                &info.references,
            )?;
            items.push(cranix_core::signing::PathToSign::new(fp));
        }
        let mut per_path: Vec<Vec<String>> = vec![Vec::new(); paths.len()];
        for k in keys {
            let sigs = k.sign_paths(&items)?;
            if sigs.len() != paths.len() {
                return Err(format!(
                    "signer '{}' returned {} signatures for {} paths",
                    k.key_name(),
                    sigs.len(),
                    paths.len()
                ));
            }
            for (slot, s) in per_path.iter_mut().zip(sigs) {
                slot.push(s);
            }
        }
        for (p, sigs) in paths.iter().zip(&per_path) {
            self.add_signatures(p, sigs)?;
        }
        Ok(paths.len() * keys.len())
    }
}

#[cfg(test)]
mod tests {
    use cranix_core::FileIngestion;

    use super::*;

    #[test]
    fn substitutes_closure_from_file_cache() {
        let root = std::env::temp_dir().join(format!("cranix-subst-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let src = Store::open_chroot(&root.join("src")).unwrap();
        let a = src.add_text("a", b"leaf", &BTreeSet::new()).unwrap();
        let b = src
            .add_text("b", src.dir.print(&a).as_bytes(), &[a.clone()].into())
            .unwrap();
        let key = SecretKey::from_seed("test-1", &[9; 32]);
        let cache_url = format!("file://{}/cache", root.display());
        let cache = BinaryCache::open(&cache_url).unwrap();
        cache.init_for_writing(&src.dir).unwrap();
        for p in [&a, &b] {
            let info = src.query_info(p).unwrap().unwrap();
            // Text paths are content-addressed; drop CA so the signature matters.
            let info = PathInfo { ca: None, ..info };
            cache
                .add_path(
                    &src.dir,
                    &src.real_path(p),
                    &info,
                    &[],
                    &[key.clone().signer()],
                )
                .unwrap();
        }

        // Without the key nothing is trusted.
        let mut dst = Store::open_chroot(&root.join("dst")).unwrap();
        dst.set_substituters(Substituters::new(
            vec![BinaryCache::open(&cache_url).unwrap()],
            vec![],
            true,
            4,
        ));
        assert!(!dst.substitutable(std::slice::from_ref(&b)));

        // A second handle substitutes from its own caches into the store
        // of the first.
        let plain = Store::open_chroot(&root.join("dst")).unwrap();
        let dst = plain.with_substituters(Substituters::new(
            vec![BinaryCache::open(&cache_url).unwrap()],
            vec![key.to_public()],
            true,
            4,
        ));
        assert!(!plain.substitutable(std::slice::from_ref(&b)));
        assert!(dst.substitutable(std::slice::from_ref(&b)));
        assert!(
            dst.substitute_paths(std::slice::from_ref(&b))
                .unwrap()
                .is_empty()
        );
        assert!(dst.is_valid(&a) && dst.is_valid(&b));
        assert!(dst.verify(&b).unwrap());
        assert_eq!(dst.query_sigs(&b).unwrap().len(), 1);
        assert_eq!(fs::read(dst.real_path(&a)).unwrap(), b"leaf");
        assert!(plain.is_valid(&a) && plain.is_valid(&b));
        fsutil::remove_all(&root).unwrap();
    }

    /// A content address makes a path trusted without a signature, so a cache
    /// must not get other contents into the store with it.
    #[test]
    fn contents_have_to_match_the_content_address() {
        let root = std::env::temp_dir().join(format!("cranix-subst-ca-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let src = Store::open_chroot(&root.join("src")).unwrap();
        let text = src.add_text("text", b"good", &BTreeSet::new()).unwrap();
        fs::write(root.join("file"), "good").unwrap();
        let add = |name, how| src.add_path(&root.join("file"), name, how, None).unwrap();
        let flat = add("flat", FileIngestion::Flat);
        let recursive = add("recursive", FileIngestion::Recursive);
        fs::write(root.join("bad"), "evil").unwrap();

        let url = |of: &str| format!("file://{}/{of}", root.display());
        for of in ["good", "evil"] {
            let cache = BinaryCache::open(&url(of)).unwrap();
            cache.init_for_writing(&src.dir).unwrap();
            for p in [&text, &flat, &recursive] {
                let mut info = src.query_info(p).unwrap().unwrap();
                assert!(info.ca.is_some());
                let mut real = src.real_path(p);
                if of == "evil" {
                    real = root.join("bad");
                    (info.nar_hash, info.nar_size) = Store::nar_hash(&real).unwrap();
                }
                cache.add_path(&src.dir, &real, &info, &[], &[]).unwrap();
            }
        }
        for p in [&text, &flat, &recursive] {
            let dst = Store::open_chroot(&root.join("dst")).unwrap();
            let from = |of| {
                let caches = vec![BinaryCache::open(&url(of)).unwrap()];
                dst.with_substituters(Substituters::new(caches, vec![], true, 1))
            };
            let left = from("evil").substitute_paths(std::slice::from_ref(p));
            assert_eq!(left.unwrap(), [p.clone()].into());
            assert!(!dst.is_valid(p) && !dst.real_path(p).exists());

            // Nor are such contents taken where they are in place already.
            fs::write(dst.real_path(p), "evil").unwrap();
            let left = from("evil").substitute_paths(std::slice::from_ref(p));
            assert_eq!(left.unwrap(), [p.clone()].into());
            assert!(!dst.is_valid(p));

            let left = from("good").substitute_paths(std::slice::from_ref(p));
            assert!(left.unwrap().is_empty());
            assert_eq!(fs::read(dst.real_path(p)).unwrap(), b"good");

            // A repair keeps to the same rule.
            let opts = crate::build::BuildOptions::default();
            fsutil::remove_all(&dst.real_path(p)).unwrap();
            assert!(from("evil").repair_path(p, &opts).is_err());
            assert!(!dst.real_path(p).exists());
            from("good").repair_path(p, &opts).unwrap();
            assert_eq!(fs::read(dst.real_path(p)).unwrap(), b"good");

            // A cache with other contents does not hide the next one.
            let both = |dir: &str| {
                let dst = Store::open_chroot(&root.join(dir)).unwrap();
                let caches = ["evil", "good"].map(|of| BinaryCache::open(&url(of)).unwrap());
                dst.with_substituters(Substituters::new(caches.into(), vec![], true, 1))
            };
            for dir in ["dst", "dst2"] {
                let dst = both(dir);
                if dir == "dst" {
                    fsutil::remove_all(&dst.real_path(p)).unwrap();
                    dst.repair_path(p, &opts).unwrap();
                } else {
                    let left = dst.substitute_paths(std::slice::from_ref(p));
                    assert!(left.unwrap().is_empty());
                }
                assert_eq!(fs::read(dst.real_path(p)).unwrap(), b"good");
            }
        }
        fsutil::remove_all(&root).unwrap();
    }

    /// Another store of this machine serves as a substituter, under the same
    /// rules for signatures as a cache.
    #[test]
    fn substitutes_from_a_local_store() {
        let root = std::env::temp_dir().join(format!("cranix-subst-store-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let src = Store::open_chroot(&root.join("src")).unwrap();
        let a = src.add_text("a", b"leaf", &BTreeSet::new()).unwrap();
        let name = "00000000000000000000000000000000-b";
        let b = StorePath::from_base_name(name).unwrap();
        fs::write(src.real_path(&b), src.dir.print(&a)).unwrap();
        let (nar_hash, nar_size) = Store::nar_hash(&src.real_path(&b)).unwrap();
        src.register(&PathInfo {
            path: b.clone(),
            nar_hash,
            nar_size,
            references: [a.clone()].into(),
            deriver: None,
            ca: None,
        })
        .unwrap();
        let dst = Store::open_chroot(&root.join("dst")).unwrap();
        let with = |url: String| {
            let mut s = Settings::default();
            s.set("substituters", &url).unwrap();
            dst.with_substituters(Substituters::from_settings(&s).unwrap())
        };
        let src_root = root.join("src");
        let src_root = src_root.display();
        let unsigned = with(format!("local?root={src_root}"));
        assert!(!unsigned.substitutable(std::slice::from_ref(&b)));
        assert!(with(format!("{src_root}")).substitutable(std::slice::from_ref(&a)));
        assert!(with(format!("local://{src_root}/")).substitutable(std::slice::from_ref(&a)));

        let trusted = with(format!("local?root={src_root}&trusted=1"));
        let left = trusted.substitute_paths(std::slice::from_ref(&b)).unwrap();
        assert!(left.is_empty(), "{left:?}");
        assert!(dst.verify(&a).unwrap() && dst.verify(&b).unwrap());
        assert_eq!(dst.query_info(&b).unwrap().unwrap().references, [a].into());

        // A file that is gone from the source fails the copy with the reason.
        let c = src.add_text("c", b"gone", &BTreeSet::new()).unwrap();
        fs::remove_file(src.real_path(&c)).unwrap();
        let left = trusted.substitute_paths(std::slice::from_ref(&c)).unwrap();
        assert_eq!(left, [c.clone()].into());
        assert!(!dst.real_path(&c).exists());
        fsutil::remove_all(&root).unwrap();
    }

    /// Contents that another substituter placed and has not registered yet
    /// are kept, not replaced.
    #[test]
    fn identical_unregistered_contents_stay_in_place() {
        use std::os::unix::fs::MetadataExt;
        let root = std::env::temp_dir().join(format!("cranix-subst-keep-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let src = Store::open_chroot(&root.join("src")).unwrap();
        let a = src.add_text("a", b"leaf", &BTreeSet::new()).unwrap();
        let key = SecretKey::from_seed("test-1", &[9; 32]);
        let cache_url = format!("file://{}/cache", root.display());
        let cache = BinaryCache::open(&cache_url).unwrap();
        cache.init_for_writing(&src.dir).unwrap();
        let info = PathInfo {
            ca: None,
            ..src.query_info(&a).unwrap().unwrap()
        };
        cache
            .add_path(
                &src.dir,
                &src.real_path(&a),
                &info,
                &[],
                &[key.clone().signer()],
            )
            .unwrap();
        let plain = Store::open_chroot(&root.join("dst")).unwrap();
        let dst = plain.with_substituters(Substituters::new(
            vec![BinaryCache::open(&cache_url).unwrap()],
            vec![key.to_public()],
            true,
            4,
        ));
        // Another process put the same file there, not registered yet.
        fs::copy(src.real_path(&a), dst.real_path(&a)).unwrap();
        canonicalise(&dst.real_path(&a)).unwrap();
        let before = fs::metadata(dst.real_path(&a)).unwrap().ino();
        assert!(!dst.is_valid(&a));
        assert!(
            dst.substitute_paths(std::slice::from_ref(&a))
                .unwrap()
                .is_empty()
        );
        assert!(dst.is_valid(&a) && dst.verify(&a).unwrap());
        assert_eq!(fs::metadata(dst.real_path(&a)).unwrap().ino(), before);
        fsutil::remove_all(&root).unwrap();
    }

    #[test]
    fn trusted_caches_need_no_signatures() {
        let root =
            std::env::temp_dir().join(format!("cranix-subst-trusted-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let src = Store::open_chroot(&root.join("src")).unwrap();
        let a = src.add_text("a", b"unsigned", &BTreeSet::new()).unwrap();
        let cache_url = format!("file://{}/cache", root.display());
        let cache = BinaryCache::open(&cache_url).unwrap();
        cache.init_for_writing(&src.dir).unwrap();
        // Unsigned, and without a content address to vouch for it.
        let info = PathInfo {
            ca: None,
            ..src.query_info(&a).unwrap().unwrap()
        };
        cache
            .add_path(&src.dir, &src.real_path(&a), &info, &[], &[])
            .unwrap();

        for (param, ok) in [
            ("", false),
            ("?trusted=false", false),
            ("?trusted=true", true),
        ] {
            let dir = root.join(format!("dst{}", param.len()));
            let mut dst = Store::open_chroot(&dir).unwrap();
            let mut settings = Settings::default();
            settings
                .set("substituters", &format!("{cache_url}{param}"))
                .unwrap();
            settings.set("trusted-public-keys", "").unwrap();
            settings.set("require-sigs", "true").unwrap();
            dst.set_substituters(Substituters::from_settings(&settings).unwrap());
            let failed = dst.substitute_paths(std::slice::from_ref(&a)).unwrap();
            assert_eq!(failed.is_empty(), ok, "{param}");
            assert_eq!(dst.is_valid(&a), ok, "{param}");
        }
        fsutil::remove_all(&root).unwrap();
    }
}
