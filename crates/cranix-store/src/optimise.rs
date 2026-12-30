//! `store optimise`: identical files of the store, and on Linux identical
//! symlinks, become one file with several hard links, kept under `.links` in
//! the store directory as Nix does.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use cranix_core::StorePath;
use cranix_core::hash::{HashAlgo, HashSink};
use cranix_core::nar;

use crate::{Result, Store};

/// What an optimisation saved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Optimised {
    /// The bytes of the files that are links now.
    pub freed: u64,
    /// The files replaced by a link.
    pub files: u64,
}

impl std::fmt::Display for Optimised {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let freed = show_bytes(self.freed);
        write!(f, "{freed} freed by hard-linking {} files", self.files)
    }
}

impl Store {
    /// Replaces every regular file of a valid path that has the content of
    /// another with a hard link to it.
    pub fn optimise_store(&self) -> Result<Optimised> {
        let links = self.real_dir().join(".links");
        fs::create_dir_all(&links).map_err(|e| format!("creating '{}': {e}", links.display()))?;
        // Files that are links of `.links` already are not read again.
        let known: HashSet<u64> = fs::read_dir(&links)
            .map_err(|e| format!("reading '{}': {e}", links.display()))?
            .filter_map(|e| e.ok()?.metadata().ok().map(|m| m.ino()))
            .collect();
        let held = self.holding();
        let optimise = |p: &StorePath| {
            let mut total = Optimised::default();
            let real = self.real_dir().join(p.to_string());
            // It may have been collected since it was listed.
            if !held.hold(p) || fs::symlink_metadata(&real).is_err() {
                return Ok(total);
            }
            // A path that is being written is left alone until it is done.
            let _lock = crate::lock_for_writing(&real)?;
            if optimise_tree(&real, &links, &known, &mut total)? {
                crate::canonicalise(&real)?;
            }
            Ok(total)
        };
        let done = Mutex::new(Ok(Optimised::default()));
        let jobs = std::thread::available_parallelism().map_or(1, |n| n.get());
        crate::substitute::parallel(&self.valid_paths()?, jobs, |p| {
            if done.lock().unwrap().is_err() {
                return;
            }
            let one = optimise(p);
            let mut done = done.lock().unwrap();
            match (&mut *done, one) {
                (Ok(all), Ok(one)) => {
                    all.freed += one.freed;
                    all.files += one.files;
                }
                (Ok(_), Err(e)) => *done = Err(e),
                (Err(_), _) => {}
            }
        });
        done.into_inner().unwrap()
    }

    /// [`Store::optimise_store`] for the files of `p`, which the caller has
    /// locked for writing.
    pub(crate) fn optimise_path(&self, p: &StorePath) -> Result<()> {
        let links = self.real_dir().join(".links");
        fs::create_dir_all(&links).map_err(|e| format!("creating '{}': {e}", links.display()))?;
        let real = self.real_path(p);
        let mut total = Optimised::default();
        if fs::symlink_metadata(&real).is_ok()
            && optimise_tree(&real, &links, &HashSet::new(), &mut total)?
        {
            crate::canonicalise(&real)?;
        }
        Ok(())
    }
}

static TEMP: AtomicU64 = AtomicU64::new(0);

/// Optimises the files below `path`; whether any was replaced.
fn optimise_tree(
    path: &Path,
    links: &Path,
    known: &HashSet<u64>,
    total: &mut Optimised,
) -> Result<bool> {
    let err = |e: io::Error| format!("optimising '{}': {e}", path.display());
    let md = fs::symlink_metadata(path).map_err(err)?;
    if md.file_type().is_dir() {
        let mut changed = false;
        for e in fs::read_dir(path).map_err(err)? {
            changed |= optimise_tree(&e.map_err(err)?.path(), links, known, total)?;
        }
        return Ok(changed);
    }
    let symlink = cfg!(target_os = "linux") && md.file_type().is_symlink();
    if !md.file_type().is_file() && !symlink {
        return Ok(false);
    }
    // Files below `.app/Contents` cannot be linked on macOS.
    if cfg!(target_os = "macos") && path.to_string_lossy().contains(".app/Contents/") {
        return Ok(false);
    }
    if md.nlink() > 1 && known.contains(&md.ino()) {
        return Ok(false);
    }
    if !symlink && md.mode() & 0o222 != 0 {
        crate::note!(
            "warning: skipping suspicious writable file '{}'",
            path.display()
        );
        return Ok(false);
    }
    // The name of a file is the hash of its NAR, which includes the
    // executable bit: such files are not mixed up.
    let mut sink = HashSink::new(HashAlgo::Sha256);
    nar::dump(path, &mut sink).map_err(err)?;
    let link = links.join(sink.finish().0.to_nix32());
    match fs::hard_link(path, &link) {
        // The first file with this content.
        Ok(()) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        // Another file system, too many links, or no room for one more.
        Err(e) if skippable(&e) => return Ok(false),
        Err(e) => return Err(err(e)),
    }
    let lmd = match fs::symlink_metadata(&link) {
        Ok(lmd) => lmd,
        // Another thread is replacing a corrupted link.
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(err(e)),
    };
    if lmd.ino() == md.ino() && lmd.dev() == md.dev() {
        return Ok(false);
    }
    // A link of another size is not what its name says: it is replaced.
    if lmd.len() != md.len() {
        crate::note!("warning: removing corrupted link '{}'", link.display());
        match fs::remove_file(&link) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(err(e)),
            _ => {}
        }
        return match fs::hard_link(path, &link) {
            Ok(()) => Ok(false),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) if skippable(&e) => Ok(false),
            Err(e) => Err(err(e)),
        };
    }
    // The directory is read-only: it is made writable for the rename.
    let parent = path.parent().ok_or("a store file without a directory")?;
    let pmd = fs::metadata(parent).map_err(err)?;
    let tmp = links.join(format!(
        "tmp-{}-{}",
        std::process::id(),
        TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    match fs::hard_link(&link, &tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) if skippable(&e) => return Ok(false),
        Err(e) => return Err(err(e)),
    }
    if let Err(e) = fs::set_permissions(parent, fs::Permissions::from_mode(pmd.mode() | 0o200)) {
        let _ = fs::remove_file(&tmp);
        return Err(err(e));
    }
    let renamed = fs::rename(&tmp, path);
    let _ = fs::set_permissions(parent, pmd.permissions());
    if let Err(e) = renamed {
        let _ = fs::remove_file(&tmp);
        return Err(err(e));
    }
    if md.nlink() == 1 {
        total.freed += md.len();
    }
    total.files += 1;
    Ok(true)
}

/// Errors that leave a file unlinked without failing the run: another file
/// system, a file with the most links there can be (empty files often are),
/// and a full disk.
fn skippable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(c) if c == libc::EXDEV || c == libc::EMLINK || c == libc::ENOSPC
    )
}

impl Store {
    /// Removes the files of `.links` that no store file is linked to, and
    /// returns the bytes this frees.
    pub fn remove_unused_links(&self) -> Result<u64> {
        let links = self.real_dir().join(".links");
        // Nix makes it with the store, and counts its size.
        let _ = fs::create_dir(&links);
        let Ok(dir) = fs::read_dir(&links) else {
            return Ok(0);
        };
        let mut freed = 0;
        for e in dir.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if !md.is_dir() && md.nlink() == 1 && fs::remove_file(e.path()).is_ok() {
                freed += md.blocks() * 512;
            }
        }
        Ok(freed)
    }

    /// The bytes that the hard links of `.links` save.
    pub fn hard_link_savings(&self) -> i64 {
        hard_link_savings(self.real_dir())
    }
}

/// The bytes that the hard links of `.links` in the store at `dir` save,
/// less those that `.links` takes, as in Nix.
pub fn hard_link_savings(dir: &Path) -> i64 {
    let links = dir.join(".links");
    let (Ok(files), Ok(own)) = (fs::read_dir(&links), fs::metadata(&links)) else {
        return 0;
    };
    let saved: u64 = files
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len() * m.nlink().saturating_sub(2))
        .sum();
    saved as i64 - (own.blocks() * 512) as i64
}

/// [`show_bytes`] of a number that may be negative.
pub fn show_signed_bytes(bytes: i64) -> String {
    let sign = if bytes < 0 { "-" } else { "" };
    format!("{sign}{}", show_bytes(bytes.unsigned_abs()))
}

/// A size as Nix 2.35 prints it for `store optimise`: in KiB, MiB or GiB.
pub fn show_bytes(bytes: u64) -> String {
    let b = bytes as f64;
    if bytes < 1 << 20 {
        format!("{:.1} KiB", b / 1024.0)
    } else if bytes < 1 << 30 {
        format!("{:.1} MiB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn savings_count_the_directory_of_links() {
        let d = std::env::temp_dir().join(format!("cranix-savings-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join(".links")).unwrap();
        fs::write(d.join(".links/x"), [0; 5000]).unwrap();
        for n in ["a", "b", "c"] {
            fs::hard_link(d.join(".links/x"), d.join(n)).unwrap();
        }
        let own = fs::metadata(d.join(".links")).unwrap().blocks() * 512;
        assert_eq!(hard_link_savings(&d), 10000 - own as i64);
        assert_eq!(hard_link_savings(&d.join("none")), 0);
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(show_signed_bytes(-4096), "-4.0 KiB");
        assert_eq!(show_signed_bytes(0), "0.0 KiB");
    }

    /// As in Nix, which links them where `ln` can.
    #[test]
    fn symlinks_are_linked_on_linux() {
        let d = std::env::temp_dir().join(format!("cranix-optimise-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let (tree, links) = (d.join("tree"), d.join(".links"));
        fs::create_dir_all(&tree).unwrap();
        fs::create_dir(&links).unwrap();
        let names = ["one", "two", "three"].map(|n| tree.join(n));
        for n in &names {
            std::os::unix::fs::symlink("nowhere", n).unwrap();
        }
        let mut total = Optimised::default();
        optimise_tree(&tree, &links, &HashSet::new(), &mut total).unwrap();
        let expected = if cfg!(target_os = "linux") { 2 } else { 0 };
        assert_eq!(total.files, expected);
        for n in &names {
            assert_eq!(fs::read_link(n).unwrap(), Path::new("nowhere"));
            let links = fs::symlink_metadata(n).unwrap().nlink();
            assert_eq!(links, if expected == 0 { 1 } else { 4 });
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn sizes_are_in_the_unit_nix_uses() {
        assert_eq!(show_bytes(5), "0.0 KiB");
        assert_eq!(show_bytes(3_000_000), "2.9 MiB");
        assert_eq!(show_bytes(3 << 30), "3.0 GiB");
    }
}
