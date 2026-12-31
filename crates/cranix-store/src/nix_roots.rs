//! Nix's own GC roots. A store that shares `/nix/store` with Nix (a system
//! switched to cranix) also keeps alive what `/nix/var/nix/gcroots` roots:
//! the system generations, user profiles and `result` links that Nix made.
//! The tree is read the way Nix reads it and never changed.

use std::path::{Path, PathBuf};
use std::{fs, io};

use cranix_core::StorePath;

use crate::fsutil::{read_link, steady};
use crate::{Result, Store};

/// Where Nix keeps its GC roots for `/nix/store`.
pub const NIX_GCROOTS: &str = "/nix/var/nix/gcroots";

impl Store {
    /// The directory of Nix's GC roots that this store honours: Nix's for
    /// the system store at `/nix/store` when it exists, else none.
    pub fn nix_gcroots(&self) -> Option<&Path> {
        self.nix_gcroots.as_deref()
    }

    /// Sets the directory of Nix's GC roots to honour, or none.
    pub fn set_nix_gcroots(&mut self, dir: Option<PathBuf>) {
        self.nix_gcroots = dir;
    }

    /// The roots under [`Store::nix_gcroots`] and in the `profiles` beside it
    /// that name valid paths of this
    /// store, each with the link that roots it. As in Nix, directories are
    /// read recursively, a symlink into the store is a root, a symlink
    /// elsewhere (`profiles`, `auto/…` to a `result` link) is followed once,
    /// and a file roots the path it is named after. Fails if a part of them
    /// cannot be read, since a collection would delete what it roots.
    pub(crate) fn nix_roots(&self) -> Result<Vec<(PathBuf, StorePath)>> {
        let mut out = Vec::new();
        if let Some(dir) = &self.nix_gcroots {
            self.find_nix_roots(dir, true, &mut out)?;
            // The generations count whether or not `gcroots/profiles` links
            // to them: some installations have no such link.
            if let Some(state) = dir.parent() {
                self.find_nix_roots(&state.join("profiles"), true, &mut out)?;
            }
        }
        Ok(out)
    }

    /// The directory of indirect roots, `auto` in Nix's GC roots.
    fn auto_roots(&self) -> Option<PathBuf> {
        self.nix_gcroots.as_ref().map(|d| d.join("auto"))
    }

    fn find_nix_roots(
        &self,
        path: &Path,
        follow: bool,
        out: &mut Vec<(PathBuf, StorePath)>,
    ) -> Result<()> {
        let Some(md) = readable(path, steady(|| fs::symlink_metadata(path)))? else {
            return Ok(());
        };
        let mut root = |p: StorePath| -> Result<()> {
            if self.nix().is_valid(&p)? {
                out.push((path.to_path_buf(), p));
            }
            Ok(())
        };
        if md.is_dir() {
            let Some(entries) = readable(path, steady(|| fs::read_dir(path)))? else {
                return Ok(());
            };
            for e in entries {
                let e = e.map_err(|e| cannot_read(path, &e))?;
                self.find_nix_roots(&e.path(), follow, out)?;
            }
        } else if md.file_type().is_symlink() {
            let Some(target) = readable(path, read_link(path))? else {
                return Ok(());
            };
            let target = target_of(path, target);
            if let Some((p, _)) = self.dir.to_store_path(&target.to_string_lossy()) {
                return root(p);
            }
            // An indirect root in `auto` is a link to a symlink, which
            // clients name (any of them, through the daemon); as in Nix, a
            // directory there is not read, or a root to `/` would make
            // every collection walk the file system.
            let is_link = || -> Result<bool> {
                let md = readable(&target, steady(|| fs::symlink_metadata(&target)))?;
                Ok(md.is_some_and(|m| m.file_type().is_symlink()))
            };
            if follow && (path.parent() != self.auto_roots().as_deref() || is_link()?) {
                self.find_nix_roots(&target, false, out)?;
            }
        } else if md.is_file()
            && let Some(name) = path.file_name().and_then(|n| n.to_str())
            && let Ok(p) = StorePath::from_base_name(name)
        {
            root(p)?;
        }
        Ok(())
    }
}

fn cannot_read(path: &Path, e: &io::Error) -> String {
    format!(
        "reading the garbage collector root '{}': {e}",
        path.display()
    )
}

/// The absolute path a link at `link` to `target` names, without `.` and
/// `..`, which Nix resolves by the text alone.
pub(crate) fn target_of(link: &Path, target: PathBuf) -> PathBuf {
    let target = match link.parent() {
        Some(parent) => parent.join(target),
        None => target,
    };
    let mut out = PathBuf::new();
    for c in target.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// What was read of a possible root, or none if there is nothing or, with a
/// message, if this user may not read it: Nix goes on after these too.
pub(crate) fn readable<T>(path: &Path, r: io::Result<T>) -> Result<Option<T>> {
    use io::ErrorKind::{NotADirectory, NotFound, PermissionDenied};
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if matches!(e.kind(), NotFound | NotADirectory) => Ok(None),
        Err(e) if e.kind() == PermissionDenied => {
            crate::note!("cannot read potential root '{}'", path.display());
            Ok(None)
        }
        Err(e) => Err(cannot_read(path, &e)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::gc_roots::GcAction;

    #[test]
    fn nix_gcroots_keep_their_paths_alive() {
        let tmp = std::env::temp_dir().join(format!("cranix-nix-roots-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut store = Store::open_at(&tmp.join("s")).unwrap();
        let none = BTreeSet::new();
        let system = store.add_text("system", b"system", &none).unwrap();
        let dep = store.add_text("dep", b"dep", &none).unwrap();
        let user = store
            .add_text("user-env", b"user", &[dep.clone()].into())
            .unwrap();
        let result = store.add_text("result", b"result", &none).unwrap();
        let garbage = store.add_text("garbage", b"garbage", &none).unwrap();
        let dir = store.dir.clone();
        let print = |p: &StorePath| dir.print(p);

        // Nix's layout: a profiles link into a directory of generations,
        // a relative profile link, a per-user profile and an auto root
        // pointing at a `result` symlink outside the store.
        let roots = tmp.join("gcroots");
        let profiles = tmp.join("profiles");
        fs::create_dir_all(roots.join("auto")).unwrap();
        fs::create_dir_all(profiles.join("per-user/alice")).unwrap();
        symlink(&profiles, roots.join("profiles")).unwrap();
        symlink(print(&system), profiles.join("system-7-link")).unwrap();
        symlink("system-7-link", profiles.join("system")).unwrap();
        symlink(print(&user), profiles.join("per-user/alice/profile-1-link")).unwrap();
        symlink(print(&result), tmp.join("result")).unwrap();
        symlink(tmp.join("result"), roots.join("auto/abc")).unwrap();
        symlink(tmp.join("missing"), roots.join("auto/stale")).unwrap();
        // A file named after a store path, deep in a directory.
        let deep = (0..50).fold(roots.join("deep"), |d, _| d.join("d"));
        fs::create_dir_all(&deep).unwrap();
        let named = store.add_text("named", b"named", &none).unwrap();
        fs::write(deep.join(named.base_name()), "").unwrap();
        store.set_nix_gcroots(Some(roots.clone()));

        let found: BTreeSet<StorePath> = store
            .nix_roots()
            .unwrap()
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert_eq!(
            found,
            [system.clone(), user.clone(), result.clone(), named.clone()].into()
        );

        // Some installations have no link to the profiles.
        fs::remove_file(roots.join("profiles")).unwrap();

        let (dead, _) = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert_eq!(dead, vec![garbage.clone()]);
        for p in [&system, &dep, &user, &result, &named] {
            assert!(store.is_valid(p), "{} was collected", print(p));
        }
        // Nix's tree is left as it was, stale link included.
        assert!(fs::symlink_metadata(roots.join("auto/stale")).is_ok());
        let _ = fs::remove_dir_all(&tmp);
    }

    /// An indirect root naming a directory roots nothing in it, so a
    /// client's root to `/` does not make collections walk the file system
    /// (fuzz target `daemon_server` timed out on that).
    #[test]
    fn indirect_roots_to_directories_are_not_read() {
        let tmp = std::env::temp_dir().join(format!("cranix-nix-roots-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let store = Store::open_at(&tmp.join("s")).unwrap();
        let none = BTreeSet::new();
        let p = store.add_text("in-dir", b"in-dir", &none).unwrap();
        let q = store.add_text("linked", b"linked", &none).unwrap();
        let dir = tmp.join("dir");
        fs::create_dir_all(&dir).unwrap();
        symlink(store.dir.print(&p), dir.join("link")).unwrap();
        symlink(store.dir.print(&q), tmp.join("result")).unwrap();
        store.add_indirect_root(&dir).unwrap();
        store.add_indirect_root(&tmp.join("result")).unwrap();
        let found: BTreeSet<StorePath> = store
            .nix_roots()
            .unwrap()
            .into_iter()
            .map(|(_, p)| p)
            .collect();
        assert_eq!(found, [q].into());
        store.add_indirect_root(Path::new("/")).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(store.nix_roots().unwrap().len(), 1);
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        let _ = fs::remove_dir_all(&tmp);
    }

    /// What cannot be read may root anything.
    #[test]
    fn an_unreadable_root_ends_the_collection() {
        let tmp = std::env::temp_dir().join(format!("cranix-nix-roots-err-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let mut store = Store::open_at(&tmp.join("s")).unwrap();
        let none = BTreeSet::new();
        let p = store.add_text("p", b"p", &none).unwrap();
        let roots = tmp.join("gcroots");
        fs::create_dir_all(&roots).unwrap();
        // The target of this link is too long a name.
        symlink(tmp.join("x".repeat(300)), roots.join("long")).unwrap();
        store.set_nix_gcroots(Some(roots.clone()));
        let e = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap_err();
        assert!(e.starts_with("reading the garbage collector root"), "{e}");
        assert!(store.is_valid(&p));
        fs::remove_file(roots.join("long")).unwrap();
        // One that does not exist is no root.
        symlink(tmp.join("missing/x"), roots.join("missing")).unwrap();
        let (dead, _) = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert_eq!(dead, vec![p]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_store_reads_the_gcroots_beside_its_database() {
        let tmp = std::env::temp_dir().join(format!("cranix-nix-roots-own-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let store = Store::open_at(&tmp).unwrap();
        assert_eq!(
            store.nix_gcroots(),
            Some(
                tmp.canonicalize()
                    .unwrap()
                    .join("var/nix/gcroots")
                    .as_path()
            )
        );
        let _ = fs::remove_dir_all(&tmp);
    }
}
