//! Repairing store paths: what was changed behind the store's back is
//! fetched again, or built again when no cache has it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use cranix_core::{Derivation, Hash, NarInfo, StorePath};

use crate::binary_cache::BinaryCache;
use crate::build::BuildOptions;
use crate::{Result, Store, Verdict, fsutil};

fn hash_of(h: &Hash) -> String {
    format!("{}:{}", h.algo, h.to_nix32())
}

/// `opts` for builds that only read what is intact: what is built from
/// damaged contents would count as good.
pub(crate) fn careful(opts: &BuildOptions) -> BuildOptions {
    let mut opts = opts.clone();
    opts.intact.get_or_insert_default();
    opts
}

/// Calls `repair` for each of `todo`, and again for those that failed while
/// others were repaired, which they may be built from. Returns the errors
/// of those that are left.
fn repair_all(
    mut todo: Vec<StorePath>,
    opts: &BuildOptions,
    mut repair: impl FnMut(&StorePath) -> Result<()>,
) -> Result<Vec<String>> {
    loop {
        let (mut left, mut errors) = (Vec::new(), Vec::new());
        for p in &todo {
            crate::cancel::check_stopped(opts)?;
            if let Err(e) = repair(p) {
                left.push(p.clone());
                if !errors.contains(&e) {
                    errors.push(e);
                }
            }
        }
        crate::cancel::check_stopped(opts)?;
        if left.is_empty() || left.len() == todo.len() {
            return Ok(errors);
        }
        todo = left;
    }
}

impl Store {
    /// Fails for a build of `drv`, for a repair, that reads something
    /// damaged.
    pub(crate) fn check_build_inputs(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        inputs: &BTreeSet<StorePath>,
        opts: &BuildOptions,
    ) -> Result<()> {
        let paths = std::iter::once(drv_path).chain(drv.input_drvs.keys());
        // A resolved derivation may not be in the store.
        let paths = paths.filter(|p| self.is_valid(p)).chain(inputs);
        self.check_intact(drv_path, paths, opts)
    }

    /// Fails when one of `paths`, which the build of `drv_path` reads, is
    /// damaged, if `opts` are for a repair.
    pub(crate) fn check_intact<'a>(
        &self,
        drv_path: &StorePath,
        paths: impl IntoIterator<Item = &'a StorePath>,
        opts: &BuildOptions,
    ) -> Result<()> {
        let Some(intact) = &opts.intact else {
            return Ok(());
        };
        let known = || intact.lock().unwrap_or_else(|e| e.into_inner());
        let paths: Vec<StorePath> = {
            let known = known();
            let new = paths.into_iter().filter(|p| !known.contains(p));
            new.cloned().collect()
        };
        for some in paths.chunks(32) {
            opts.check_cancelled()?;
            for (p, verdict) in self.verify_paths(some, true)? {
                let why = match verdict {
                    Verdict::Intact => {
                        known().insert(p);
                        continue;
                    }
                    Verdict::Unreadable(e) => format!("could not be read: {e}"),
                    _ => "is damaged".into(),
                };
                return Err(format!(
                    "cannot repair the outputs of '{}': it is built from '{}', which {why}",
                    self.dir.print(drv_path),
                    self.dir.print(&p)
                ));
            }
        }
        Ok(())
    }

    /// Puts the contents of the valid path `p` back in place, from a cache
    /// or else by a build of its deriver.
    pub fn repair_path(&self, p: &StorePath, opts: &BuildOptions) -> Result<()> {
        if self.fetch_again(p, opts)? {
            return Ok(());
        }
        let shown = self.dir.print(p);
        let info = self
            .query_info(p)?
            .ok_or_else(|| format!("path '{shown}' is not valid"))?;
        let Some(drv) = info.deriver.filter(|d| self.is_valid(d)) else {
            return Err(format!("cannot repair path '{shown}'"));
        };
        // Everything the outputs need is looked at, and `p`, which may be
        // the output of another build by now.
        let mut paths = vec![p.clone()];
        let read = self.read_derivation(&drv)?;
        for name in read.outputs.keys() {
            let known = self.output_path(&drv, &read, name)?;
            paths.extend(known.filter(|o| self.is_valid(o)));
        }
        self.repair_closure(&paths, opts)
    }

    /// Repairs the paths of the closure of `paths` that were changed, each
    /// after those it refers to. One that cannot be repaired does not keep
    /// the others from it; the error names all of these.
    pub fn repair_closure(&self, paths: &[StorePath], opts: &BuildOptions) -> Result<()> {
        let opts = &careful(opts);
        let closure = self.topo_sort(&self.closure(paths.to_vec())?)?;
        let mut damaged = Vec::new();
        for (p, verdict) in self.verify_paths(&closure, true)? {
            let shown = self.dir.print(&p);
            opts.message(&format!("checking path '{shown}'..."));
            if !matches!(verdict, Verdict::Intact) {
                opts.message(&format!("path '{shown}' is corrupted or missing!"));
                damaged.push(p);
            }
        }
        // Derivers whose build failed, and how many paths were repaired by
        // then. It is repeated only after others were.
        let mut failed = BTreeMap::new();
        let mut repaired = 0;
        let errors = repair_all(damaged, opts, |p| {
            self.repair_object(p, opts, &mut failed, repaired)?;
            repaired += 1;
            Ok(())
        })?;
        match errors.is_empty() {
            true => Ok(()),
            false => Err(errors.join("\n")),
        }
    }

    /// Fetches the damaged `p` again or builds its deriver, unless that
    /// failed already when as many paths were `repaired` as now.
    fn repair_object(
        &self,
        p: &StorePath,
        opts: &BuildOptions,
        failed: &mut BTreeMap<StorePath, (usize, String)>,
        repaired: usize,
    ) -> Result<()> {
        let intact = || -> Result<bool> {
            let now = self.verify_paths(std::slice::from_ref(p), true)?;
            Ok(matches!(now[..], [(_, Verdict::Intact)]))
        };
        // The build of another output may have repaired it.
        if intact()? || self.fetch_again(p, opts)? {
            return Ok(());
        }
        let cannot = || format!("cannot repair path '{}'", self.dir.print(p));
        let deriver = self.query_info(p)?.and_then(|i| i.deriver);
        let drv = deriver.filter(|d| self.is_valid(d)).ok_or_else(cannot)?;
        if let Some((n, e)) = failed.get(&drv)
            && *n == repaired
        {
            return Err(e.clone());
        }
        if let Err(e) = self.rebuild_damaged(&drv, opts) {
            failed.insert(drv, (repaired, e.clone()));
            return Err(e);
        }
        // The deriver is what a cache said, and may make other paths.
        match intact()? {
            true => Ok(()),
            false => Err(cannot()),
        }
    }

    /// Replaces `p` by the copy of a cache; false when none has one.
    fn fetch_again(&self, p: &StorePath, opts: &BuildOptions) -> Result<bool> {
        if self.substituters().is_empty() {
            return Ok(false);
        }
        self.add_temp_root(p)?;
        let fetch = |cache: &BinaryCache, ni: &NarInfo| self.fetch_in_place(p, cache, ni);
        self.try_caches(p, fetch, |e| opts.message(e))
    }

    /// Replaces `p` by the copy of `cache`. What the cache fails to deliver
    /// is the inner error.
    fn fetch_in_place(
        &self,
        p: &StorePath,
        cache: &BinaryCache,
        ni: &NarInfo,
    ) -> Result<Result<()>> {
        let missing: Vec<StorePath> = ni.references.iter().filter(|r| *r != p).cloned().collect();
        if let Err(e) = self.ensure_paths(&missing) {
            return Ok(Err(e));
        }
        let real = self.real_path(p);
        let _lock = crate::lock_for_writing(&real)?;
        let new = real.with_file_name(format!(
            ".tmp-repair-{}-{}",
            std::process::id(),
            p.hash_part()
        ));
        fsutil::remove_all(&new)?;
        if let Err(e) = self.fetch_checked(cache, ni, &new, [&|_| {}, &|_| {}]) {
            fsutil::remove_all(&new)?;
            return Ok(Err(e));
        }
        self.put_in_place(&new, p)?;
        let (info, reg) = crate::substitute::recorded(ni)?;
        self.register_as(&info, &reg).map(Ok)
    }

    /// Moves `new` to the place of the object `p`, which stays there until
    /// then.
    pub(crate) fn put_in_place(&self, new: &std::path::Path, p: &StorePath) -> Result<()> {
        let real = self.real_path(p);
        let old = real.with_file_name(format!(".old-{}-{}", std::process::id(), p.hash_part()));
        fsutil::remove_all(&old)?;
        let there = real.symlink_metadata().is_ok();
        if there {
            crate::check::move_object(&real, &old)
                .map_err(|e| format!("moving '{}' away: {e}", real.display()))?;
        }
        if let Err(e) = crate::check::move_object(new, &real) {
            if there {
                let _ = crate::check::move_object(&old, &real);
            }
            return Err(format!("moving '{}' into the store: {e}", real.display()));
        }
        fsutil::remove_all(&old)
    }

    /// Checks that every valid path is there and, with `contents`, that its
    /// contents and the files of `.links` still have their hashes and content
    /// addresses, and
    /// repairs what is not with `repair`. `report` gets the messages of
    /// Nix. Returns whether errors are left.
    pub fn verify_store(
        &self,
        contents: bool,
        repair: Option<&BuildOptions>,
        report: &mut dyn FnMut(&str),
    ) -> Result<bool> {
        report("reading the Nix store...");
        let repair = repair.map(careful);
        let repair = repair.as_ref();
        let mut damaged = Vec::new();
        // No collection starts meanwhile. A repair may have to collect, so
        // that everything is rooted for it.
        let rooted = self.holding();
        let _held = match repair {
            None => self.nix().hold_off_gc().ok(),
            Some(_) => {
                let _ = rooted.add_temp_roots(&self.valid_paths()?);
                None
            }
        };
        report("checking path existence...");
        let mut left = false;
        let mut present = Vec::new();
        let mut gone = BTreeSet::new();
        for p in self.valid_paths()? {
            match self.real_path(&p).symlink_metadata() {
                Ok(_) => present.push(p),
                Err(_) => {
                    gone.insert(p);
                }
            }
        }
        // A path that is gone is forgotten once everything that refers to
        // it is.
        loop {
            let mut forgotten = Vec::new();
            for p in &gone {
                if self.referring_paths(p)?.iter().all(|r| r == p) {
                    forgotten.push(p.clone());
                }
            }
            if forgotten.is_empty() {
                break;
            }
            for p in forgotten {
                report(&format!(
                    "path '{}' disappeared, removing from database...",
                    self.dir.print(&p)
                ));
                self.nix().unregister(&p)?;
                gone.remove(&p);
            }
        }
        for p in &gone {
            report(&format!(
                "path '{}' disappeared, but it still has valid referrers!",
                self.dir.print(p)
            ));
            damaged.push(p.clone());
        }
        if !contents {
            return Ok(left | self.repair_damaged(damaged, repair, report)?);
        }
        report("checking link hashes...");
        left |= self.verify_links(repair.is_some(), report)?;
        report("checking store hashes...");
        for (p, verdict) in self.verify_paths(&present, true)? {
            match verdict {
                Verdict::Intact => {}
                Verdict::Modified { expected, got } => {
                    report(&format!(
                        "path '{}' was modified! expected hash '{}', got '{}'",
                        self.dir.print(&p),
                        hash_of(&expected),
                        hash_of(&got)
                    ));
                    damaged.push(p);
                }
                Verdict::Misaddressed(e) => {
                    report(&e);
                    damaged.push(p);
                }
                Verdict::Missing => left = true,
                Verdict::Unreadable(e) => {
                    report(&format!("error: {e}"));
                    left = true;
                }
            }
        }
        Ok(left | self.repair_damaged(damaged, repair, report)?)
    }

    /// Repairs `damaged` if that is wanted. Returns whether some are left.
    fn repair_damaged(
        &self,
        damaged: Vec<StorePath>,
        repair: Option<&BuildOptions>,
        report: &mut dyn FnMut(&str),
    ) -> Result<bool> {
        let Some(opts) = repair else {
            return Ok(!damaged.is_empty());
        };
        let errors = repair_all(damaged, opts, |p| self.repair_path(p, opts))?;
        for e in &errors {
            report(&format!("warning: {e}"));
        }
        Ok(!errors.is_empty())
    }

    /// Checks the files of `.links`, which are named by their hash.
    fn verify_links(&self, repair: bool, report: &mut dyn FnMut(&str)) -> Result<bool> {
        let Ok(dir) = fs::read_dir(self.real_dir().join(".links")) else {
            return Ok(false);
        };
        let mut links: Vec<_> = dir.filter_map(|e| Some(e.ok()?.path())).collect();
        links.sort();
        let mut left = false;
        for link in links {
            crate::interrupt::check()?;
            let name = link.file_name().unwrap_or_default().to_string_lossy();
            let (hash, _) = match Store::nar_hash(&link) {
                // Nothing linked to it any more.
                Err(_) if link.symlink_metadata().is_err() => continue,
                r => r?,
            };
            if hash.to_nix32() == name {
                continue;
            }
            report(&format!(
                "link \"{}\" was modified! expected hash {name}, got '{}'",
                link.display(),
                hash.to_nix32()
            ));
            if repair {
                fs::remove_file(&link)
                    .map_err(|e| format!("removing '{}': {e}", link.display()))?;
                report(&format!("removed link \"{}\"", link.display()));
            } else {
                left = true;
            }
        }
        Ok(left)
    }
}
