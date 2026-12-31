//! Garbage collection as the daemon requests it: honouring temporary roots
//! held by clients and offering the `GCAction` modes of Nix.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use cranix_core::StorePath;

use crate::{Result, Store, fsutil};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcAction {
    ReturnLive,
    ReturnDead,
    DeleteDead,
    /// Deletes only the requested paths, which must be dead.
    DeleteSpecific,
    /// Like `DeleteSpecific`, whatever the roots say. A path that another
    /// one refers to stays.
    DeleteDespiteRoots,
    /// Deletes the dead paths among the requested ones, as
    /// `nix store delete --skip-alive` does with `--recursive`.
    DeleteDeadWithin,
    /// Like `DeleteDeadWithin`, once the dead referrers of the requested
    /// paths are added to them.
    DeleteDeadWithinWithReferrers,
}

impl Store {
    /// Every GC root symlink and the store path it keeps alive, then the
    /// runtime roots with where they were found.
    pub fn list_roots(&self) -> Result<Vec<(PathBuf, StorePath)>> {
        let mut out: Vec<_> = self.own_roots(false)?.into_iter().collect();
        out.extend(self.nix_roots()?);
        out.extend(
            self.runtime_roots()?
                .into_iter()
                .map(|(l, p)| (PathBuf::from(l), p)),
        );
        Ok(out)
    }

    /// Runs the collector with `extra_roots` (e.g. temporary roots of
    /// daemon clients) counted as live. Returns the affected paths and the
    /// bytes freed. Deletion stops once more than `max_freed` bytes are
    /// freed; a full collection that may free none deletes nothing.
    pub fn collect_garbage_with(
        &self,
        action: GcAction,
        specific: &BTreeSet<StorePath>,
        extra_roots: &BTreeSet<StorePath>,
        max_freed: u64,
    ) -> Result<(Vec<StorePath>, u64)> {
        loop {
            if let Some(r) = self.try_collect(action, specific, extra_roots, max_freed)? {
                return Ok(r);
            }
            self.await_gc()?;
        }
    }

    /// Waits until no other process collects or holds collections off.
    pub fn await_gc(&self) -> Result<()> {
        self.nix().await_gc()?;
        std::thread::sleep(std::time::Duration::from_millis(10));
        Ok(())
    }

    /// [`Store::collect_garbage_with`], or `None` at once while another
    /// process collects or holds collections off, so that nobody waits for
    /// it with locks that builds need.
    pub fn try_collect(
        &self,
        action: GcAction,
        specific: &BTreeSet<StorePath>,
        extra_roots: &BTreeSet<StorePath>,
        max_freed: u64,
    ) -> Result<Option<(Vec<StorePath>, u64)>> {
        let deleting = matches!(
            action,
            GcAction::DeleteDead
                | GcAction::DeleteSpecific
                | GcAction::DeleteDespiteRoots
                | GcAction::DeleteDeadWithin
                | GcAction::DeleteDeadWithinWithReferrers
        );
        // Held until this function returns: builds of this process take it
        // shared, so a collector cannot remove a path they are about to
        // register. What other processes use are temporary roots.
        let _excl = match deleting {
            true => Some(
                self.gc_excl
                    .write()
                    .map_err(|_| "the store's collector lock is poisoned".to_string())?,
            ),
            false => None,
        };
        let r = self.gc_locked(action, specific, &|| extra_roots.clone(), max_freed)?;
        // Nix's `ReturnDead` reports no bytes freed.
        Ok(r.map(|(paths, freed)| {
            (
                paths,
                if action == GcAction::ReturnDead {
                    0
                } else {
                    freed
                },
            )
        }))
    }

    /// The collection itself; for `ReturnDead` the bytes are those that
    /// deleting would free. On a store with Nix's database it holds Nix's
    /// GC lock, so Nix clients report new temporary roots, which keep their
    /// closures alive. `None` while another process has that lock.
    pub(crate) fn gc_locked(
        &self,
        action: GcAction,
        specific: &BTreeSet<StorePath>,
        extra_roots: &dyn Fn() -> BTreeSet<StorePath>,
        max_freed: u64,
    ) -> Result<Option<(Vec<StorePath>, u64)>> {
        // Before the lock and the socket, which need space themselves.
        if match action {
            GcAction::ReturnLive | GcAction::ReturnDead => false,
            GcAction::DeleteDead => max_freed > 0,
            _ => true,
        } {
            self.free_reserve();
        }
        let session = match self.unrestrained_gc {
            true => None,
            false => match self.nix().start_gc()? {
                None => return Ok(None),
                some => some,
            },
        };
        let (paths, mut freed) =
            self.gc_in(session.as_ref(), action, specific, extra_roots, max_freed)?;
        // As Nix does, after a collection that deletes: the files of
        // `.links` that nothing links to any more.
        if !matches!(action, GcAction::ReturnLive | GcAction::ReturnDead) {
            freed += self.remove_unused_links().unwrap_or(0);
        }
        Ok(Some((paths, freed)))
    }

    fn gc_in(
        &self,
        session: Option<&crate::nixdb::GcSession>,
        action: GcAction,
        specific: &BTreeSet<StorePath>,
        extra_roots: &dyn Fn() -> BTreeSet<StorePath>,
        max_freed: u64,
    ) -> Result<(Vec<StorePath>, u64)> {
        let deleting = match action {
            GcAction::ReturnLive | GcAction::ReturnDead => false,
            GcAction::DeleteDead => max_freed > 0,
            _ => true,
        };
        // The paths that running builds and clients use stay in any case.
        let mut roots = match action {
            GcAction::DeleteDespiteRoots => BTreeSet::new(),
            _ => self.roots(deleting)?,
        };
        roots.extend(extra_roots());
        roots.extend(session.iter().flat_map(|s| s.roots()));
        // The settings that keep derivations and outputs are for collections
        // of the whole store.
        let whole = specific.is_empty()
            && matches!(
                action,
                GcAction::ReturnLive | GcAction::ReturnDead | GcAction::DeleteDead
            );
        let closure = |roots| match whole {
            true => self.live_closure(roots),
            false => self.closure(roots),
        };
        let live = closure(roots)?;
        let valid = self.valid_paths()?;
        if action == GcAction::ReturnLive {
            return Ok((valid.into_iter().filter(|p| live.contains(p)).collect(), 0));
        }
        if action == GcAction::DeleteDead && max_freed == 0 {
            return Ok((Vec::new(), 0));
        }
        let candidates: Vec<StorePath> = match action {
            // The dead paths of the request, and with the referrers the
            // dead paths that refer to them: a collection within a
            // closure.
            GcAction::DeleteDeadWithin | GcAction::DeleteDeadWithinWithReferrers => {
                let mut requested = specific.clone();
                if action == GcAction::DeleteDeadWithinWithReferrers {
                    let mut todo: Vec<StorePath> = requested.iter().cloned().collect();
                    while let Some(p) = todo.pop() {
                        for r in self.referring_paths(&p)? {
                            if requested.insert(r.clone()) {
                                todo.push(r);
                            }
                        }
                    }
                }
                requested.retain(|p| !live.contains(p) && self.is_valid(p));
                // A path stays as long as one that stays refers to it.
                let mut kept: Vec<StorePath> = Vec::new();
                for p in &requested {
                    if !self.referring_paths(p)?.is_subset(&requested) {
                        kept.push(p.clone());
                    }
                }
                while let Some(p) = kept.pop() {
                    if requested.remove(&p) {
                        kept.extend(self.references(&p)?);
                    }
                }
                valid
                    .into_iter()
                    .filter(|p| requested.contains(p))
                    .collect()
            }
            GcAction::DeleteSpecific | GcAction::DeleteDespiteRoots => {
                for p in specific {
                    if live.contains(p) {
                        return Err(format!(
                            "Cannot delete path '{}' since it is still alive. To find out why, use: nix-store --query --roots and nix-store --query --referrers",
                            self.dir.print(p)
                        ));
                    }
                }
                // A path stays alive while a valid path outside the request
                // still refers to it.
                for p in specific {
                    let referrers = self.referring_paths(p)?;
                    if let Some(q) = referrers.iter().find(|q| !specific.contains(q)) {
                        return Err(format!(
                            "cannot delete path '{}' since it is still referenced by '{}'",
                            self.dir.print(p),
                            self.dir.print(q)
                        ));
                    }
                }
                valid.into_iter().filter(|p| specific.contains(p)).collect()
            }
            _ => valid.into_iter().filter(|p| !live.contains(p)).collect(),
        };
        let mut out = Vec::new();
        let mut freed = 0;
        // Roots that clients add meanwhile, and the paths they keep alive.
        let mut late = (0, BTreeSet::new());
        for p in self.deletion_order(candidates)? {
            if action != GcAction::ReturnDead && freed > max_freed {
                break;
            }
            if let Some(s) = session {
                let r = s.roots();
                if r.len() != late.0 {
                    late = (r.len(), closure(r)?);
                }
                if late.1.contains(&p) {
                    continue;
                }
            }
            let size = self.query_info(&p)?.map_or(0, |i| i.nar_size);
            if action != GcAction::ReturnDead {
                if !self.is_valid(&p) {
                    continue;
                }
                // The row goes before the files, as in Nix: a collector that
                // is killed in between leaves files that the next collection
                // removes. Who needs the path meanwhile roots it first, and
                // waits for the end of the removal.
                if let Some(s) = session
                    && !s.begin_removal(p.hash_part())
                {
                    continue;
                }
                let deleted = self
                    .unregister(&p)
                    .map(|()| fsutil::remove_all(&self.real_path(&p)));
                if let Some(s) = session {
                    s.end_removal();
                }
                if let Err(e) = deleted? {
                    if !self.ignore_delete_failure {
                        return Err(e);
                    }
                    crate::note!("warning: ignoring: {e}");
                    continue;
                }
            }
            freed += size;
            out.push(p);
        }
        // A full collection also removes what the store directory holds
        // that no row describes: leftovers of builds and imports that were
        // cut short, and downloads of closures that were never completed.
        // Other processes are respected as Nix does: roots count by their
        // hash part, whatever suffix the entry has, an entry with a lock
        // file beside it is being written, and the roots are read again
        // right before each removal.
        if matches!(action, GcAction::DeleteDead | GcAction::ReturnDead) {
            let valid: BTreeSet<StorePath> = self.valid_paths()?.into_iter().collect();
            let hash_parts = |set: &BTreeSet<StorePath>| -> BTreeSet<String> {
                set.iter().map(|p| p.hash_part().to_string()).collect()
            };
            let mut known = hash_parts(&valid);
            known.extend(hash_parts(&live));
            known.extend(hash_parts(&late.1));
            let rd = std::fs::read_dir(self.real_dir())
                .map_err(|e| format!("reading '{}': {e}", self.real_dir().display()))?;
            let mut stray = Vec::new();
            for e in rd.flatten() {
                let Ok(name) = e.file_name().into_string() else {
                    continue;
                };
                if let Some(t) = Temporary::of(&name) {
                    if action == GcAction::DeleteDead {
                        freed += self.remove_temporary(&e.path(), &t, &known, session);
                    }
                    continue;
                }
                if [".lock", ".chroot", ".check"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
                    || self.real_dir().join(format!("{name}.lock")).exists()
                {
                    continue;
                }
                if let Ok(p) = StorePath::from_base_name(&name)
                    && !known.contains(p.hash_part())
                {
                    stray.push(p);
                }
            }
            for p in stray {
                if action == GcAction::DeleteDead && freed > max_freed {
                    break;
                }
                let real = self.real_path(&p);
                let size = tree_size(&real);
                if action == GcAction::DeleteDead {
                    // Clients that root the path meanwhile wait for the
                    // removal, so none writes it as it goes.
                    if let Some(s) = session
                        && !s.begin_removal(p.hash_part())
                    {
                        continue;
                    }
                    let removed = fsutil::remove_all(&real);
                    if let Some(s) = session {
                        s.end_removal();
                    }
                    // A leftover that cannot be removed is no reason to
                    // give up the paths that were.
                    if removed.is_err() {
                        continue;
                    }
                }
                freed += size;
                out.push(p);
            }
        }
        out.sort();
        Ok((out, freed))
    }

    /// Removes what a process that was killed left at `path`, and returns
    /// the bytes that this frees. Roots, processes and age all have to
    /// agree that nobody uses it: another container or host that shares the
    /// store shows neither its processes nor, always, its roots.
    fn remove_temporary(
        &self,
        path: &std::path::Path,
        t: &Temporary,
        known: &BTreeSet<String>,
        session: Option<&crate::nixdb::GcSession>,
    ) -> u64 {
        if !t.is_abandoned() || !unchanged_for(path, self.temporary_age) {
            return 0;
        }
        // A repair is of a path that is valid, and roots nothing.
        if !t.repairs
            && (known.contains(t.hash) || session.is_some_and(|s| !s.begin_removal(t.hash)))
        {
            return 0;
        }
        let size = tree_size(path);
        // Another process may have started anew under this name.
        let removed = unchanged_for(path, self.temporary_age) && fsutil::remove_all(path).is_ok();
        if !t.repairs
            && let Some(s) = session
        {
            s.end_removal();
        }
        if removed { size } else { 0 }
    }

    /// The valid paths that refer to `p`.
    pub fn referring_paths(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        self.nix().referrers(p)
    }

    /// Orders `paths` so that each comes before the paths it references,
    /// as Nix's database requires for deletion.
    fn deletion_order(&self, paths: Vec<StorePath>) -> Result<Vec<StorePath>> {
        let set: BTreeSet<StorePath> = paths.iter().cloned().collect();
        let mut refs = std::collections::BTreeMap::new();
        let mut referrers: std::collections::BTreeMap<StorePath, usize> =
            paths.iter().map(|p| (p.clone(), 0)).collect();
        for p in &paths {
            let r = self.references(p)?.into_iter();
            let r: Vec<_> = r.filter(|r| r != p && set.contains(r)).collect();
            for q in &r {
                *referrers.get_mut(q).unwrap() += 1;
            }
            refs.insert(p.clone(), r);
        }
        let mut ready: BTreeSet<StorePath> = referrers
            .iter()
            .filter(|(_, n)| **n == 0)
            .map(|(p, _)| p.clone())
            .collect();
        let mut out = Vec::with_capacity(paths.len());
        while let Some(p) = ready.pop_first() {
            for q in &refs[&p] {
                let n = referrers.get_mut(q).unwrap();
                *n -= 1;
                if *n == 0 {
                    ready.insert(q.clone());
                }
            }
            out.push(p);
        }
        // Reference cycles cannot occur between store paths; keep any
        // leftovers anyway.
        out.extend(paths.into_iter().filter(|p| referrers[p] > 0));
        Ok(out)
    }
}

/// An entry of the store directory in which a process makes an object:
/// `.tmp-[WHAT-]PID-[N-]HASH`, `.old-PID-HASH` or the sandbox
/// `HASH-NAME.drv.chroot`.
struct Temporary<'a> {
    /// Of the object, or of the derivation that the sandbox is for.
    hash: &'a str,
    /// Its process, if the name tells it.
    pid: Option<libc::pid_t>,
    /// Whether it is for a path that is there already.
    repairs: bool,
}

impl Temporary<'_> {
    fn of(name: &str) -> Option<Temporary<'_>> {
        let (hash, pid, repairs) = if name.ends_with(".drv.chroot") {
            (name.split('-').next()?, None, false)
        } else {
            let rest = (name.strip_prefix(".tmp-")).or_else(|| name.strip_prefix(".old-"))?;
            let pid = rest.split('-').find_map(|x| x.parse().ok())?;
            let repairs = name.starts_with(".old-") || rest.starts_with("repair-");
            (rest.rsplit('-').next()?, Some(pid), repairs)
        };
        (hash.len() == 32).then_some(Temporary { hash, pid, repairs })
    }

    /// Whether its process, if known, is gone.
    fn is_abandoned(&self) -> bool {
        self.pid.is_none_or(|pid| {
            pid > 0
                // SAFETY: signal 0 only asks whether the process exists.
                && unsafe { libc::kill(pid, 0) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        })
    }
}

/// Whether `p` itself has not changed for `age`. This goes by the time that
/// the kernel keeps, as objects of a store have a fixed time of
/// modification.
fn unchanged_for(p: &std::path::Path, age: std::time::Duration) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = fs::symlink_metadata(p) else {
        return false;
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.is_ok_and(|now| now.as_secs() as i64 - m.ctime() >= age.as_secs() as i64)
}

/// The bytes the files below `p` take, as far as they can be read.
fn tree_size(p: &std::path::Path) -> u64 {
    let Ok(md) = fs::symlink_metadata(p) else {
        return 0;
    };
    if md.is_dir() {
        fs::read_dir(p)
            .map(|rd| rd.flatten().map(|e| tree_size(&e.path())).sum())
            .unwrap_or(0)
    } else {
        md.len()
    }
}
