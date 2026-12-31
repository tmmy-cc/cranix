use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use cranix_core::{nar, seal};

use crate::Result;

pub fn write_atomic(dest: &Path, data: &[u8]) -> Result<()> {
    let tmp = dest.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = fs::File::create(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    f.write_all(data)
        .map_err(|e| format!("writing '{}': {e}", tmp.display()))?;
    drop(f);
    fs::rename(&tmp, dest).map_err(|e| format!("renaming to '{}': {e}", dest.display()))
}

/// Removes a file or tree, making directories writable first since store
/// objects are read-only.
pub fn remove_all(p: &Path) -> Result<()> {
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("removing '{}': {e}", p.display())),
    };
    // SAFETY: geteuid cannot fail.
    if md.is_dir() && unsafe { libc::geteuid() } == 0 {
        return remove_tree(p).map_err(|e| format!("removing '{}': {e}", p.display()));
    }
    remove_node(p, md.is_dir())
}

/// Removes the directory `p` through descriptors, so that it follows no link
/// that a build user puts in the place of a directory meanwhile. The depth is
/// limited by the number of open files alone.
fn remove_tree(p: &Path) -> io::Result<()> {
    struct Level {
        dir: OwnedFd,
        name: CString,
        entries: Vec<CString>,
    }
    fn open(parent: &OwnedFd, name: CString) -> io::Result<Level> {
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the name is a C string, and the new descriptor is ours.
        let dir = unsafe {
            let fd = libc::openat(parent.as_raw_fd(), name.as_ptr(), flags);
            if fd == -1 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        // SAFETY: changes the mode of the directory just opened. Root needs
        // this where it lacks the capability to pass over modes.
        unsafe { libc::fchmod(dir.as_raw_fd(), 0o700) };
        let entries = names(&dir)?;
        Ok(Level { dir, name, entries })
    }
    let bytes = |p: &OsStr| CString::new(p.as_bytes()).map_err(io::Error::from);
    let (Some(parent), Some(name)) = (p.parent(), p.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let parent = match parent.as_os_str().is_empty() {
        true => Path::new("."),
        false => parent,
    };
    let top = OwnedFd::from(fs::File::open(parent)?);
    let mut levels = vec![open(&top, bytes(name)?)?];
    while let Some(level) = levels.last_mut() {
        if let Some(name) = level.entries.pop() {
            match unlink(&level.dir, &name, 0) {
                Ok(()) => {}
                // What it says about a directory differs between systems.
                Err(e) => match open(&level.dir, name) {
                    Ok(l) => levels.push(l),
                    Err(o) if o.kind() == io::ErrorKind::NotFound => {}
                    Err(o) if o.raw_os_error() == Some(libc::ENOTDIR) => return Err(e),
                    Err(o) if o.raw_os_error() == Some(libc::ELOOP) => return Err(e),
                    Err(o) => return Err(o),
                },
            }
        } else {
            let name = levels.pop().map(|l| l.name).unwrap_or_default();
            unlink(
                levels.last().map_or(&top, |l| &l.dir),
                &name,
                libc::AT_REMOVEDIR,
            )?;
        }
    }
    Ok(())
}

/// `unlinkat`, for which an entry that is gone is removed.
fn unlink(dir: &OwnedFd, name: &CStr, flags: i32) -> io::Result<()> {
    // SAFETY: both arguments outlive the call.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) } == 0 {
        return Ok(());
    }
    match io::Error::last_os_error() {
        e if e.kind() == io::ErrorKind::NotFound => Ok(()),
        e => Err(e),
    }
}

/// The entries of the open directory `dir`.
fn names(dir: &OwnedFd) -> io::Result<Vec<CString>> {
    let fd = dir.try_clone()?.into_raw_fd();
    // SAFETY: the stream takes the copy over, and closedir closes it.
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: the stream did not take the copy over.
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
        return Err(e);
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: the stream is open, and used by this thread alone. The name
        // is copied before the next call.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: readdir ends the name with a zero.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name != c"." && name != c".." {
            names.push(name.to_owned());
        }
    }
    // SAFETY: closes the stream, which nothing uses any more.
    unsafe { libc::closedir(stream) };
    Ok(names)
}

fn remove_node(p: &Path, dir: bool) -> Result<()> {
    let err = |what: &'static str| move |e: io::Error| format!("{what} '{}': {e}", p.display());
    if !dir {
        return fs::remove_file(p).map_err(err("removing"));
    }
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
    for e in fs::read_dir(p).map_err(err("reading"))? {
        let e = e.map_err(err("reading"))?;
        remove_node(&e.path(), e.file_type().map_err(err("reading"))?.is_dir())?;
    }
    fs::remove_dir(p).map_err(err("removing"))
}

/// Copies a file to a name that nothing has. File systems take more names
/// for the same than those that differ in the case of ASCII letters.
pub fn copy_new(src: &Path, dst: &Path) -> io::Result<()> {
    if dst.symlink_metadata().is_ok() {
        return Err(exists(dst));
    }
    fs::copy(src, dst)?;
    Ok(())
}

fn exists(dst: &Path) -> io::Error {
    let msg = format!("creating '{}': File exists", dst.display());
    io::Error::new(io::ErrorKind::AlreadyExists, msg)
}

/// Files up to this size are copied by reading and writing them.
const SMALL: u64 = 128 << 10;

/// How [`copy_tree`] copies.
#[derive(Clone, Copy)]
pub struct CopyAs {
    /// Names the files as if they came from a NAR of the tree.
    pub nar: bool,
    /// Gives them the form they have in a store, except for the directory
    /// at the top, which can only be moved while it is writable.
    pub sealed: bool,
}

pub fn copy_tree(
    src: &Path,
    dst: &Path,
    filter: &mut Option<nar::Filter<'_>>,
    how: CopyAs,
) -> Result<()> {
    copy_node(src, dst, filter, how, true)
}

fn copy_node(
    src: &Path,
    dst: &Path,
    filter: &mut Option<nar::Filter<'_>>,
    how: CopyAs,
    top: bool,
) -> Result<()> {
    let err = |e: io::Error| format!("copying '{}': {e}", src.display());
    let md = fs::symlink_metadata(src).map_err(err)?;
    let ft = md.file_type();
    if ft.is_symlink() {
        symlink(fs::read_link(src).map_err(err)?, dst).map_err(err)?;
        if how.sealed {
            seal::time(dst).map_err(err)?;
        }
    } else if ft.is_dir() {
        fs::create_dir(dst).map_err(err)?;
        let mut names = nar::FileNames::default();
        for e in nar::sorted_entries(src).map_err(err)? {
            let child = src.join(&e);
            if let Some(f) = filter.as_mut() {
                let cmd = fs::symlink_metadata(&child).map_err(err)?;
                if !f(&child, &cmd).map_err(err)? {
                    continue;
                }
            }
            let file = match how.nar {
                true => names.next(nar::archived_name(e.as_bytes())),
                false => e.into_vec(),
            };
            copy_node(
                &child,
                &dst.join(OsStr::from_bytes(&file)),
                filter,
                how,
                false,
            )?;
        }
        if how.sealed && !top {
            seal::dir(dst).map_err(err)?;
        }
    } else {
        let exec = md.permissions().mode() & 0o100 != 0;
        let mode = match (how.sealed, exec) {
            (true, _) => seal::mode(exec),
            (false, true) => 0o755,
            (false, false) => 0o644,
        };
        if ft.is_file() && md.len() <= SMALL {
            let data = fs::read(src).map_err(err)?;
            let mut f = fs::File::create_new(dst).map_err(|e| match e.kind() {
                io::ErrorKind::AlreadyExists => err(exists(dst)),
                _ => err(e),
            })?;
            f.write_all(&data).map_err(err)?;
            return match how.sealed {
                true => seal::file(&f, exec),
                false => f.set_permissions(fs::Permissions::from_mode(mode)),
            }
            .map_err(err);
        }
        copy_new(src, dst).map_err(err)?;
        if how.sealed {
            seal::time(dst).map_err(err)?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(mode)).map_err(err)?;
    }
    Ok(())
}

/// Gives everything below the directory `p` the form it has in a store.
/// Returns false when a copy would give a file another name.
pub(crate) fn seal_below(p: &Path) -> Result<bool> {
    let err = |e: io::Error| format!("canonicalising '{}': {e}", p.display());
    let mut names = nar::FileNames::default();
    for e in nar::sorted_entries(p).map_err(err)? {
        if names.next(nar::archived_name(e.as_bytes())) != e.as_bytes() {
            return Ok(false);
        }
        let child = p.join(&e);
        let md = fs::symlink_metadata(&child).map_err(err)?;
        if md.is_dir() && !seal_below(&child)? {
            return Ok(false);
        }
        canonicalise_one(&child, &md).map_err(err)?;
    }
    Ok(true)
}

/// Puts a freshly created store object into canonical form: read-only,
/// executable bit preserved for owner/group/other, mtime 1.
pub fn canonicalise(p: &Path) -> Result<()> {
    let err = |e: io::Error| format!("canonicalising '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    if md.is_dir() {
        for e in fs::read_dir(p).map_err(err)? {
            canonicalise(&e.map_err(err)?.path())?;
        }
    }
    canonicalise_one(p, &md).map_err(err)
}

/// [`canonicalise`] of `p` whose entries, if it has any, already are.
pub(crate) fn canonicalise_top(p: &Path) -> Result<()> {
    let err = |e: io::Error| format!("canonicalising '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    canonicalise_one(p, &md).map_err(err)
}

fn canonicalise_one(p: &Path, md: &fs::Metadata) -> io::Result<()> {
    if (md.mtime(), md.mtime_nsec()) != (seal::MTIME, 0) {
        seal::time(p)?;
    }
    let mode = seal::mode(md.is_dir() || md.permissions().mode() & 0o100 != 0);
    if !md.is_symlink() && md.permissions().mode() & 0o7777 != mode {
        fs::set_permissions(p, fs::Permissions::from_mode(mode))?;
    }
    Ok(())
}

/// A temporary directory that only its owner reads, removed when dropped.
pub(crate) struct TempDir(std::path::PathBuf);

impl TempDir {
    pub fn new(what: &str) -> Result<TempDir> {
        use std::os::unix::fs::DirBuilderExt;
        loop {
            let path = temp_path(what);
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(TempDir(path)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("creating '{}': {e}", path.display())),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A name for a temporary file, another one each time.
fn temp_path(what: &str) -> std::path::PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(".tmp-{what}-{}-{n}", std::process::id()))
}

/// A temporary file that only its owner reads, removed when dropped.
pub(crate) struct TempFile(std::path::PathBuf);

impl TempFile {
    pub fn new(what: &str, data: &[u8]) -> Result<TempFile> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let (mut file, temp) = loop {
            let path = temp_path(what);
            match options.open(&path) {
                Ok(file) => break (file, TempFile(path)),
                // An earlier process of this number was ended with it there.
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(format!("creating '{}': {e}", path.display())),
            }
        };
        file.write_all(data)
            .map_err(|e| format!("writing '{}': {e}", temp.0.display()))?;
        Ok(temp)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// The file to read from, which no longer has a name.
    pub fn into_reader(self) -> Result<fs::File> {
        fs::File::open(&self.0).map_err(|e| format!("reading '{}': {e}", self.0.display()))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

static SYNC_PATHS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SYNC_METADATA: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// `fsync-store-paths` and `fsync-metadata`.
pub fn configure_sync(paths: bool, metadata: bool) {
    SYNC_PATHS.store(paths, std::sync::atomic::Ordering::Relaxed);
    SYNC_METADATA.store(metadata, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn sync_metadata() -> bool {
    SYNC_METADATA.load(std::sync::atomic::Ordering::Relaxed)
}

/// Flushes the store object at `p` to disk, with `fsync-store-paths`.
pub(crate) fn sync_path(p: &Path) -> Result<()> {
    fn sync(p: &Path) -> io::Result<()> {
        let kind = p.symlink_metadata()?.file_type();
        if kind.is_dir() {
            for e in fs::read_dir(p)? {
                sync(&e?.path())?;
            }
        }
        match kind.is_dir() || kind.is_file() {
            true => fs::File::open(p)?.sync_all(),
            false => Ok(()),
        }
    }
    if !SYNC_PATHS.load(std::sync::atomic::Ordering::Relaxed) || p.symlink_metadata().is_err() {
        return Ok(());
    }
    sync(p)
        .and_then(|()| match p.parent() {
            Some(d) => fs::File::open(d)?.sync_all(),
            None => Ok(()),
        })
        .map_err(|e| format!("syncing '{}': {e}", p.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trees_are_removed_through_descriptors() {
        let top = std::env::temp_dir().join(format!("cranix-remove-{}", std::process::id()));
        let _ = remove_all(&top);
        let (tree, outside) = (top.join("tree"), top.join("outside"));
        fs::create_dir_all(tree.join("a/b/c")).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("kept"), "").unwrap();
        fs::write(tree.join("a/f"), "").unwrap();
        symlink(&outside, tree.join("a/link")).unwrap();
        symlink("nowhere", tree.join("a/b/dangling")).unwrap();
        fs::set_permissions(tree.join("a/b"), fs::Permissions::from_mode(0o555)).unwrap();
        // Too deep to go down by recursion. macOS takes minutes for as much.
        let depth = if cfg!(target_os = "linux") { 5000 } else { 500 };
        let mut dir = OwnedFd::from(fs::File::open(tree.join("a")).unwrap());
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: the calls get valid pointers and open descriptors.
        unsafe {
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit), 0);
            limit.rlim_cur = limit.rlim_max.min(8192);
            assert_eq!(libc::setrlimit(libc::RLIMIT_NOFILE, &limit), 0);
            for _ in 0..(limit.rlim_cur - 512).min(depth) {
                assert_eq!(libc::mkdirat(dir.as_raw_fd(), c"d".as_ptr(), 0o755), 0);
                let fd = libc::openat(dir.as_raw_fd(), c"d".as_ptr(), libc::O_DIRECTORY);
                assert_ne!(fd, -1);
                dir = OwnedFd::from_raw_fd(fd);
            }
        }
        drop(dir);
        remove_tree(&tree).unwrap();
        assert!(!tree.exists() && outside.join("kept").exists());
        // A link in the place of the tree is refused.
        symlink(&outside, &tree).unwrap();
        assert!(remove_tree(&tree).is_err());
        assert!(outside.join("kept").exists());
        remove_all(&top).unwrap();
    }
}
