//! Nix's own GC roots. A store that shares `/nix/store` with Nix (a system
//! switched to cranix) also keeps alive what `/nix/var/nix/gcroots` roots:
//! the system generations, user profiles and `result` links that Nix made.
//! The tree is read the way Nix reads it and never changed.

use std::fs;
use std::path::{Path, PathBuf};

use cranix_core::StorePath;

use crate::Store;

/// Where Nix keeps its GC roots for `/nix/store`.
pub const NIX_GCROOTS: &str = "/nix/var/nix/gcroots";

/// Symlink chains and nested directories deeper than this are not followed.
const MAX_DEPTH: usize = 32;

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

    /// The roots under [`Store::nix_gcroots`] that name valid paths of this
    /// store, each with the link that roots it. As in Nix, directories are
    /// read recursively, a symlink into the store is a root, and a symlink
    /// elsewhere (`profiles`, `auto/…` to a `result` link) is followed once.
    pub(crate) fn nix_roots(&self) -> Vec<(PathBuf, StorePath)> {
        let mut out = Vec::new();
        if let Some(dir) = &self.nix_gcroots {
            self.find_nix_roots(dir, true, 0, &mut out);
        }
        out
    }

    fn find_nix_roots(
        &self,
        path: &Path,
        follow: bool,
        depth: usize,
        out: &mut Vec<(PathBuf, StorePath)>,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        let Ok(md) = fs::symlink_metadata(path) else {
            return;
        };
        if md.is_dir() {
            let Ok(entries) = fs::read_dir(path) else {
                return;
            };
            for e in entries.flatten() {
                self.find_nix_roots(&e.path(), follow, depth + 1, out);
            }
        } else if md.file_type().is_symlink() {
            let Ok(target) = fs::read_link(path) else {
                return;
            };
            let target = match path.parent() {
                Some(parent) if target.is_relative() => parent.join(target),
                _ => target,
            };
            match self.dir.to_store_path(&target.to_string_lossy()) {
                Some((p, _)) if self.is_valid(&p) => out.push((path.to_path_buf(), p)),
                Some(_) => {}
                None if follow => self.find_nix_roots(&target, false, depth + 1, out),
                None => {}
            }
        }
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
        store.set_nix_gcroots(Some(roots.clone()));

        let found: BTreeSet<StorePath> = store.nix_roots().into_iter().map(|(_, p)| p).collect();
        assert_eq!(found, [system.clone(), user.clone(), result.clone()].into());

        let (dead, _) = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert_eq!(dead, vec![garbage.clone()]);
        for p in [&system, &dep, &user, &result] {
            assert!(store.is_valid(p), "{} was collected", print(p));
        }
        // Nix's tree is left as it was, stale link included.
        assert!(fs::symlink_metadata(roots.join("auto/stale")).is_ok());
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
