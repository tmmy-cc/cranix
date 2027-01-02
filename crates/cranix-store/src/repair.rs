//! Repairing store paths: what was changed behind the store's back is
//! fetched again, or built again when no cache has it.

use std::collections::BTreeSet;
use std::fs;

use cranix_core::{Hash, NarInfo, StorePath};

use crate::binary_cache::BinaryCache;
use crate::build::BuildOptions;
use crate::{Result, Store, Verdict, fsutil};

fn hash_of(h: &Hash) -> String {
    format!("{}:{}", h.algo, h.to_nix32())
}

impl Store {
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
        // Everything the outputs need is looked at, `p` first, which may
        // be the output of another build by now.
        let mut paths = vec![p.clone()];
        let read = self.read_derivation(&drv)?;
        for name in read.outputs.keys() {
            let known = self.output_path(&drv, &read, name)?;
            paths.extend(known.filter(|o| self.is_valid(o)));
        }
        self.repair_closure(&paths, opts)
    }

    /// Repairs the paths of the closure of `paths` that were changed.
    pub fn repair_closure(&self, paths: &[StorePath], opts: &BuildOptions) -> Result<()> {
        let closure: Vec<StorePath> = self.closure(paths.to_vec())?.into_iter().collect();
        for (p, verdict) in self.verify_paths(&closure, true)? {
            let shown = self.dir.print(&p);
            opts.message(&format!("checking path '{shown}'..."));
            if matches!(verdict, Verdict::Intact) {
                continue;
            }
            opts.message(&format!("path '{shown}' is corrupted or missing!"));
            if self.fetch_again(&p, opts)? {
                continue;
            }
            let deriver = self.query_info(&p)?.and_then(|i| i.deriver);
            match deriver.filter(|d| self.is_valid(d)) {
                Some(drv) => self.rebuild_damaged(&drv, opts)?,
                None => return Err(format!("cannot repair path '{shown}'")),
            }
            // The deriver is what a cache said, and may make other paths.
            let now = self.verify_paths(std::slice::from_ref(&p), true)?;
            if !matches!(now[..], [(_, Verdict::Intact)]) {
                return Err(format!("cannot repair path '{shown}'"));
            }
        }
        Ok(())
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
            left |= !self.repaired(p, repair, report);
        }
        if !contents {
            return Ok(left);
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
                    left |= !self.repaired(&p, repair, report);
                }
                Verdict::Misaddressed(e) => {
                    report(&e);
                    left |= !self.repaired(&p, repair, report);
                }
                Verdict::Missing => left = true,
                Verdict::Unreadable(e) => {
                    report(&format!("error: {e}"));
                    left = true;
                }
            }
        }
        Ok(left)
    }

    /// Whether `p` could be repaired, if it was to be.
    fn repaired(
        &self,
        p: &StorePath,
        repair: Option<&BuildOptions>,
        report: &mut dyn FnMut(&str),
    ) -> bool {
        let Some(opts) = repair else { return false };
        match self.repair_path(p, opts) {
            Ok(()) => true,
            Err(e) => {
                report(&format!("warning: {e}"));
                false
            }
        }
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
