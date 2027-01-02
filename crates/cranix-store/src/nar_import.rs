//! Adding store objects received as NAR streams (from a daemon client, a
//! remote builder or another store), with their metadata supplied by the
//! sender.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex};

use cranix_core::hash::{Hash, HashAlgo, Hasher};
use cranix_core::{Derivation, FileIngestion, StoreDir, StorePath, nar};

use crate::{PathInfo, Registered, Result, Store, fsutil};

/// Keys (paths being imported or built) held by some thread of this
/// process; a second holder of the same key waits for the first one.
static BUSY: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
static BUSY_CV: Condvar = Condvar::new();

pub(crate) struct PathLock(String);

impl PathLock {
    pub(crate) fn take(key: String) -> PathLock {
        let mut g = BUSY.lock().unwrap();
        while g.contains(&key) {
            g = BUSY_CV.wait(g).unwrap();
        }
        g.insert(key.clone());
        PathLock(key)
    }
}

impl Drop for PathLock {
    fn drop(&mut self) {
        BUSY.lock().unwrap().remove(&self.0);
        BUSY_CV.notify_all();
    }
}

struct Hashing<R> {
    inner: R,
    hasher: Hasher,
    size: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
}

/// Fails unless a regular file is at `at`, which stands for `p`.
fn regular(at: &Path, p: &StorePath) -> Result<()> {
    match std::fs::symlink_metadata(at) {
        Ok(m) if m.is_file() => Ok(()),
        Ok(_) => Err(format!("path '{p}' is not a regular file")),
        Err(e) => Err(format!("reading '{}': {e}", at.display())),
    }
}

pub(crate) fn read_file(at: &Path, p: &StorePath) -> Result<Vec<u8>> {
    regular(at, p)?;
    std::fs::read(at).map_err(|e| format!("reading '{}': {e}", at.display()))
}

/// What is wrong with the content address of a path, if it has one, whose
/// contents have the recorded NAR hash already. `files` gives the place of
/// the contents and is only asked for it when that hash does not tell.
pub fn wrong_address(
    dir: &StoreDir,
    info: &PathInfo,
    files: impl FnOnce() -> Result<PathBuf>,
) -> Result<Option<String>> {
    let Some(ca) = &info.ca else { return Ok(None) };
    // Without a reference to itself this is the hash of the NAR.
    if let Some(h) = ca.strip_prefix("fixed:r:")
        && !info.references.contains(&info.path)
        && let Ok(h) = Hash::parse(h, None)
        && h == info.nar_hash
    {
        let path = dir.make_fixed_output_path(
            FileIngestion::Recursive,
            &h,
            info.path.name(),
            &info.references,
            false,
        )?;
        if path == info.path {
            return Ok(None);
        }
    }
    let files = files()?;
    let wrong = address_mismatch(dir, info, &files)?;
    if wrong.is_none() || !ca.starts_with("fixed:") || info.references.is_empty() {
        return Ok(wrong);
    }
    // Old releases of Nix recorded references of fixed outputs, which do not
    // count in the names of these.
    let mut alone = info.clone();
    alone.references.clear();
    Ok(address_mismatch(dir, &alone, &files)?.and(wrong))
}

/// Why the contents at `real` are not those that the content address of `info`
/// names, or the name of its path does not follow from them. An error if they
/// cannot be read.
fn address_mismatch(dir: &StoreDir, info: &PathInfo, real: &Path) -> Result<Option<String>> {
    let shown = dir.print(&info.path);
    let Some(ca) = info.ca.as_deref() else {
        return Ok(Some(format!("path '{shown}' is not content-addressed")));
    };
    let other = || {
        Ok(Some(format!(
            "content of '{shown}' does not match its content address"
        )))
    };
    let unsupported = || {
        Ok(Some(format!(
            "unsupported content address '{ca}' of '{shown}'"
        )))
    };
    let (kind, hash) = if let Some(h) = ca.strip_prefix("text:") {
        (None, h)
    } else if let Some(h) = ca.strip_prefix("fixed:r:") {
        (Some(FileIngestion::Recursive), h)
    } else if let Some(h) = ca.strip_prefix("fixed:git:") {
        (Some(FileIngestion::Git), h)
    } else if let Some(h) = ca.strip_prefix("fixed:") {
        (Some(FileIngestion::Flat), h)
    } else {
        return unsupported();
    };
    let Ok(h) = Hash::parse(hash, None) else {
        return unsupported();
    };
    if matches!(kind, None | Some(FileIngestion::Flat)) {
        let m = std::fs::symlink_metadata(real)
            .map_err(|e| format!("reading '{}': {e}", real.display()))?;
        if !m.is_file() {
            return Ok(Some(format!("path '{shown}' is not a regular file")));
        }
    }
    let expected = match kind {
        None => {
            if Hash::digest(h.algo, &read_file(real, &info.path)?) != h {
                return other();
            }
            dir.make_text_path(info.path.name(), &h, &info.references)
        }
        Some(method) => {
            // References of the path to itself count as they did when its
            // name was not known yet.
            if crate::ca::hash_modulo(real, method, h.algo, info.path.hash_part())? != h {
                return other();
            }
            let mut refs = info.references.clone();
            let self_ref = refs.remove(&info.path);
            dir.make_fixed_output_path(method, &h, info.path.name(), &refs, self_ref)
        }
    };
    let expected = match expected {
        Ok(p) => p,
        Err(e) => {
            return Ok(Some(format!(
                "path '{shown}' has a bad content address: {e}"
            )));
        }
    };
    if expected != info.path {
        return Ok(Some(format!(
            "content-addressed path '{shown}' does not match its content address (expected '{}')",
            dir.print(&expected)
        )));
    }
    Ok(None)
}

/// What a sender tells of a path in the form Nix stores it. Signatures and
/// content addresses that Nix could not read back are refused.
pub(crate) fn canonical(info: &PathInfo, reg: &Registered) -> Result<(PathInfo, Registered)> {
    let mut info = info.clone();
    if let Some(ca) = &info.ca {
        let bad = || format!("path '{}' has the bad content address '{ca}'", info.path);
        let (method, hash) = ["text:", "fixed:r:", "fixed:git:", "fixed:"]
            .iter()
            .find_map(|m| Some((m, ca.strip_prefix(m)?)))
            .ok_or_else(bad)?;
        // `sha256:DIGEST`; the form `sha256-DIGEST` is not one of these.
        if !hash.contains(':') {
            return Err(bad());
        }
        let h = Hash::parse(hash, None).map_err(|_| bad())?;
        info.ca = Some(format!("{method}{}:{}", h.algo, h.to_nix32()));
    }
    let mut reg = reg.clone();
    for s in &reg.sigs {
        cranix_core::signing::check_form(s)?;
    }
    reg.sigs.sort();
    reg.sigs.dedup();
    if i64::try_from(reg.time).is_err() {
        return Err(format!(
            "path '{}' has the bad registration time {}",
            info.path, reg.time
        ));
    }
    Ok((info, reg))
}

impl Store {
    /// Unpacks `nar` as `info.path` and registers it with `info`, failing
    /// when the stream's hash or size differ from the declared ones. The
    /// stream is read to its end even when the path is already valid.
    pub fn import_nar(&self, info: &PathInfo, nar: impl Read) -> Result<()> {
        self.import(info, &Registered::default(), false, nar)
    }

    /// [`Store::import_nar`] for a path of another store, with what that
    /// store recorded of it. A content address has to match the contents.
    pub fn import_from(&self, info: &PathInfo, reg: &Registered, nar: impl Read) -> Result<()> {
        self.import(info, reg, true, nar)
    }

    fn import(
        &self,
        info: &PathInfo,
        reg: &Registered,
        check_ca: bool,
        nar: impl Read,
    ) -> Result<()> {
        let mut nar = nar;
        let r = self.import_checked(info, reg, check_ca, &mut nar);
        if r.is_err() {
            let _ = io::copy(&mut nar, &mut io::sink());
        }
        r
    }

    fn import_checked(
        &self,
        info: &PathInfo,
        reg: &Registered,
        check_ca: bool,
        nar: &mut dyn Read,
    ) -> Result<()> {
        let (info, reg) = &canonical(info, reg)?;
        let _lock = crate::lock_for_writing(&self.real_path(&info.path))?;
        let mut src = Hashing {
            inner: nar,
            hasher: Hasher::new(HashAlgo::Sha256),
            size: 0,
        };
        self.add_temp_root(&info.path)?;
        if self.is_valid(&info.path) {
            io::copy(&mut src, &mut io::sink())
                .map_err(|e| format!("receiving '{}': {e}", info.path))?;
            return Ok(());
        }
        self.auto_gc();
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let real = self.real_path(&info.path);
        let tmp = self.real.join(format!(
            ".tmp-import-{}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed),
            info.path.hash_part()
        ));
        fsutil::remove_all(&tmp)?;
        let unpacked = nar::restore_sealed(&mut src, &tmp);
        if let Err(e) = unpacked {
            let _ = fsutil::remove_all(&tmp);
            return Err(format!(
                "unpacking NAR of '{}': {e}",
                self.dir.print(&info.path)
            ));
        }
        let got = src.hasher.finish();
        if got != info.nar_hash || src.size != info.nar_size {
            fsutil::remove_all(&tmp)?;
            return Err(format!(
                "hash mismatch importing path '{}';\n  specified: {} ({} bytes)\n  got:       {} ({} bytes)",
                self.dir.print(&info.path),
                info.nar_hash.to_sri(),
                info.nar_size,
                got.to_sri(),
                src.size
            ));
        }
        // Nothing is moved into place before it is known to be right.
        let checked = match check_ca && info.ca.is_some() {
            true => self.check_content_address_at(info, &tmp),
            false => Ok(()),
        }
        .and_then(|()| match info.path.is_derivation() {
            true => self.check_output_paths(&info.path, &read_file(&tmp, &info.path)?),
            false => Ok(()),
        });
        if let Err(e) = checked {
            fsutil::remove_all(&tmp)?;
            return Err(e);
        }
        fsutil::remove_all(&real)?;
        std::fs::rename(&tmp, &real).map_err(|e| format!("moving into store: {e}"))?;
        fsutil::canonicalise_top(&real)?;
        self.register_checked(info, reg)
    }

    /// The valid paths `ps`, references first, as they are sent to another
    /// store: with their signatures and registration times.
    pub fn infos_to_send(&self, ps: &BTreeSet<StorePath>) -> Result<Vec<(PathInfo, Registered)>> {
        let of = |p: StorePath| {
            let info = self
                .query_info(&p)?
                .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(&p)))?;
            let reg = Registered {
                ultimate: false,
                ..self.query_registered(&p)?
            };
            Ok((info, reg))
        };
        self.topo_sort(ps)?.into_iter().map(of).collect()
    }

    /// Checks that a content-addressed path's name follows from its `CA`
    /// field and contents; paths without one are reported as unverifiable.
    pub fn check_content_address(&self, info: &PathInfo) -> Result<()> {
        self.check_content_address_at(info, &self.real_path(&info.path))
    }

    /// [`Store::check_content_address`] with the contents at `real`.
    pub(crate) fn check_content_address_at(&self, info: &PathInfo, real: &Path) -> Result<()> {
        match address_mismatch(&self.dir, info, real)? {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Fails unless the output paths that the derivation `text` names, in
    /// its outputs and its environment, are the ones that follow from it:
    /// Nix's `checkInvariants`. Whoever builds it could otherwise put
    /// anything in the place of any path.
    pub fn check_output_paths(&self, path: &StorePath, text: &[u8]) -> Result<()> {
        let what = |e: String| format!("while checking derivation '{}': {e}", self.dir.print(path));
        if text.is_empty() {
            return Err(format!(
                "error parsing derivation '{}': file is empty (possible filesystem corruption)",
                self.dir.print(path)
            ));
        }
        let name = path.name().strip_suffix(".drv").unwrap_or(path.name());
        let text = std::str::from_utf8(text).map_err(|e| what(e.to_string()))?;
        let d = Derivation::parse(&self.dir, name, text).map_err(&what)?;
        let expected = d
            .expected_output_paths(&self.dir, &mut |p| self.drv_hash(p))
            .map_err(&what)?;
        for (name, want) in expected {
            let got = d.outputs[&name].path.as_ref();
            let Some(want) = want else {
                match got {
                    Some(p) => {
                        return Err(what(format!(
                            "derivation has incorrect output '{}', should be deferred",
                            self.dir.print(p)
                        )));
                    }
                    None => continue,
                }
            };
            // Nix only warns of a path that is left out.
            let Some(got) = got else { continue };
            if *got != want {
                return Err(what(format!(
                    "derivation has incorrect output '{}', should be '{}'",
                    self.dir.print(got),
                    self.dir.print(&want)
                )));
            }
            let want = self.dir.print(&want);
            match d.env.get(&name) {
                Some(v) if *v == want => {}
                Some(v) => {
                    return Err(what(format!(
                        "derivation has incorrect environment variable '{name}', should be '{want}' but is actually '{v}'"
                    )));
                }
                None => {
                    return Err(what(format!(
                        "derivation has missing environment variable '{name}', should be '{want}' but is not present"
                    )));
                }
            }
        }
        Ok(())
    }

    /// The paths of `closure` in an order where every path comes after the
    /// paths it references.
    pub fn topo_sort(&self, closure: &BTreeSet<StorePath>) -> Result<Vec<StorePath>> {
        fn visit(
            s: &Store,
            p: &StorePath,
            set: &BTreeSet<StorePath>,
            done: &mut BTreeSet<StorePath>,
            out: &mut Vec<StorePath>,
        ) -> Result<()> {
            if !done.insert(p.clone()) {
                return Ok(());
            }
            for r in &s.references(p)? {
                if r != p && set.contains(r) {
                    visit(s, r, set, done, out)?;
                }
            }
            out.push(p.clone());
            Ok(())
        }
        let mut done = BTreeSet::new();
        let mut out = Vec::new();
        for p in closure {
            visit(self, p, closure, &mut done, &mut out)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An import waits for another process that holds `<path>.lock`, as the
    /// writers of Nix do, instead of replacing what that one is writing.
    #[test]
    fn import_waits_for_the_lock_of_its_path() {
        let root = std::env::temp_dir().join(format!("cranix-import-lock-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let store = Store::open_at(&root).unwrap();
        let mut nar_bytes = Vec::new();
        nar::dump_bytes(b"locked\n", false, &mut nar_bytes).unwrap();
        let h = Hash::sha256(b"locked\n");
        let path = store
            .dir
            .make_fixed_output_path(FileIngestion::Flat, &h, "locked", &BTreeSet::new(), false)
            .unwrap();
        let info = PathInfo {
            path: path.clone(),
            nar_hash: Hash::sha256(&nar_bytes),
            nar_size: nar_bytes.len() as u64,
            references: BTreeSet::new(),
            deriver: None,
            ca: Some(format!("fixed:sha256:{}", h.to_nix32())),
        };
        // Another thread takes the lock, as a process of its own would.
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let real = store.real_path(&path);
        let holder = std::thread::spawn(move || {
            let lock = crate::build::OutputLock::take(&real).unwrap();
            locked_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(lock);
        });
        locked_rx.recv().unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                store.import_nar(&info, &nar_bytes[..]).unwrap();
                done.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            assert!(
                !done.load(std::sync::atomic::Ordering::SeqCst),
                "the import did not wait for the lock"
            );
            release_tx.send(()).unwrap();
        });
        holder.join().unwrap();
        assert!(store.is_valid(&path));
        drop(store);
        fsutil::remove_all(&root).unwrap();
    }

    /// A build that holds the lock of an output and copies it back from a
    /// remote builder must not wait for an import of the same path that
    /// started first and waits for that lock.
    #[test]
    fn a_remote_copy_back_does_not_deadlock_with_another_import() {
        let root = std::env::temp_dir().join(format!("cranix-import-cycle-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let store = Store::open_at(&root).unwrap();
        let mut nar_bytes = Vec::new();
        nar::dump_bytes(b"cycle\n", false, &mut nar_bytes).unwrap();
        let h = Hash::sha256(b"cycle\n");
        let path = store
            .dir
            .make_fixed_output_path(FileIngestion::Flat, &h, "cycle", &BTreeSet::new(), false)
            .unwrap();
        let info = PathInfo {
            path: path.clone(),
            nar_hash: Hash::sha256(&nar_bytes),
            nar_size: nar_bytes.len() as u64,
            references: BTreeSet::new(),
            deriver: None,
            ca: Some(format!("fixed:sha256:{}", h.to_nix32())),
        };
        let real = store.real_path(&path);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            // The build: it holds the output lock, then copies back.
            let build = s.spawn(|| {
                let _lock = crate::build::OutputLock::take(&real).unwrap();
                // The other import starts, and waits for this lock.
                std::thread::sleep(std::time::Duration::from_millis(300));
                store.import_nar(&info, &nar_bytes[..]).unwrap();
                done_tx.send(()).unwrap();
            });
            std::thread::sleep(std::time::Duration::from_millis(100));
            s.spawn(|| store.import_nar(&info, &nar_bytes[..]).unwrap());
            if done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .is_err()
            {
                // The threads wait for each other for good: leave them, so
                // that the test fails instead of hanging.
                std::process::exit(99);
            }
            build.join().unwrap();
        });
        assert!(store.is_valid(&path));
        drop(store);
        fsutil::remove_all(&root).unwrap();
    }

    #[test]
    fn import_checks_hash() {
        let root = std::env::temp_dir().join(format!("cranix-import-test-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let store = Store::open_at(&root).unwrap();
        let mut nar_bytes = Vec::new();
        nar::dump_bytes(b"hi\n", false, &mut nar_bytes).unwrap();
        let h = Hash::sha256(b"hi\n");
        let path = store
            .dir
            .make_fixed_output_path(FileIngestion::Flat, &h, "hi", &BTreeSet::new(), false)
            .unwrap();
        let mut info = PathInfo {
            path,
            nar_hash: Hash::sha256(b"wrong"),
            nar_size: nar_bytes.len() as u64,
            references: BTreeSet::new(),
            deriver: None,
            ca: Some(format!("fixed:sha256:{}", h.to_nix32())),
        };
        assert!(store.import_nar(&info, &nar_bytes[..]).is_err());
        assert!(!store.is_valid(&info.path));
        info.nar_hash = Hash::sha256(&nar_bytes);
        store.import_nar(&info, &nar_bytes[..]).unwrap();
        assert!(store.verify(&info.path).unwrap());
        store.check_content_address(&info).unwrap();
        drop(store);
        fsutil::remove_all(&root).unwrap();
    }

    /// Old releases of Nix recorded references of fixed outputs, whose names
    /// do not count them.
    #[test]
    fn references_of_a_fixed_output_are_no_wrong_address() {
        let root = std::env::temp_dir().join(format!("cranix-refs-test-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let store = Store::open_at(&root.join("s")).unwrap();
        let input = store.add_text("i", b"i", &BTreeSet::new()).unwrap();
        for (name, how) in [
            ("flat", FileIngestion::Flat),
            ("recursive", FileIngestion::Recursive),
        ] {
            let (good, bad) = (root.join("good"), root.join("bad"));
            std::fs::write(&good, "good").unwrap();
            std::fs::write(&bad, "bad").unwrap();
            let p = store.add_path(&good, name, how, None).unwrap();
            let mut info = store.query_info(&p).unwrap().unwrap();
            info.references.insert(input.clone());
            let check =
                |info: &PathInfo, f: &Path| wrong_address(&store.dir, info, || Ok(f.into()));
            assert_eq!(check(&info, &good).unwrap(), None);
            info.nar_hash = Store::nar_hash(&bad).unwrap().0;
            assert!(
                check(&info, &bad)
                    .unwrap()
                    .unwrap()
                    .contains("does not match")
            );
            assert!(check(&info, &root.join("none")).is_err());
        }
        drop(store);
        fsutil::remove_all(&root).unwrap();
    }

    #[test]
    fn verify_all_names_modified_paths() {
        let root = std::env::temp_dir().join(format!("cranix-verify-test-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let store = Store::open_at(&root).unwrap();
        let mut paths = Vec::new();
        for i in 0..8 {
            let p = store
                .add_text(
                    &format!("f{i}"),
                    format!("{i}\n").as_bytes(),
                    &BTreeSet::new(),
                )
                .unwrap();
            paths.push(p);
        }
        assert!(store.verify_all().unwrap().is_empty());
        let real = store.real_path(&paths[3]);
        let mut perm = std::fs::metadata(&real).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        std::fs::set_permissions(&real, perm).unwrap();
        std::fs::write(&real, "changed\n").unwrap();
        assert_eq!(store.verify_all().unwrap(), vec![paths[3].clone()]);
        // A path whose file was deleted is reported as missing, not as
        // modified: a collector that emptied it and a build that rewrote it
        // are different faults.
        std::fs::remove_file(store.real_path(&paths[5])).unwrap();
        let (gone, bad) = store.verify_all_split().unwrap();
        assert_eq!(gone, vec![paths[5].clone()]);
        assert_eq!(bad, vec![paths[3].clone()]);
        drop(store);
        fsutil::remove_all(&root).unwrap();
    }
}
