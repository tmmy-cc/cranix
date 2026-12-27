use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use cranix_core::nar;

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
    if md.is_dir() {
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
        for e in fs::read_dir(p).map_err(|e| format!("reading '{}': {e}", p.display()))? {
            remove_all(&e.map_err(|e| e.to_string())?.path())?;
        }
        fs::remove_dir(p).map_err(|e| format!("removing '{}': {e}", p.display()))
    } else {
        fs::remove_file(p).map_err(|e| format!("removing '{}': {e}", p.display()))
    }
}

/// Copies a file to a name that nothing has. File systems take more names
/// for the same than those that differ in the case of ASCII letters.
pub fn copy_new(src: &Path, dst: &Path) -> io::Result<()> {
    if dst.symlink_metadata().is_ok() {
        let msg = format!("creating '{}': File exists", dst.display());
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, msg));
    }
    fs::copy(src, dst)?;
    Ok(())
}

/// Copies a tree. With `nar`, the files are named as if they came from a
/// NAR of it.
pub fn copy_tree(
    src: &Path,
    dst: &Path,
    filter: &mut Option<nar::Filter<'_>>,
    nar: bool,
) -> Result<()> {
    let err = |e: io::Error| format!("copying '{}': {e}", src.display());
    let md = fs::symlink_metadata(src).map_err(err)?;
    let ft = md.file_type();
    if ft.is_symlink() {
        symlink(fs::read_link(src).map_err(err)?, dst).map_err(err)?;
    } else if ft.is_dir() {
        fs::create_dir(dst).map_err(err)?;
        let entries = fs::read_dir(src).map_err(err)?;
        let mut entries: Vec<_> = entries.collect::<io::Result<_>>().map_err(err)?;
        let name = |e: &fs::DirEntry| nar::archived_name(e.file_name().as_bytes()).to_vec();
        entries.sort_by_key(name);
        let mut names = nar::FileNames::default();
        for e in entries {
            let child = e.path();
            if let Some(f) = filter.as_mut() {
                let cmd = fs::symlink_metadata(&child).map_err(err)?;
                if !f(&child, &cmd).map_err(err)? {
                    continue;
                }
            }
            let file = match nar {
                true => names.next(&name(&e)),
                false => e.file_name().into_vec(),
            };
            copy_tree(&child, &dst.join(OsStr::from_bytes(&file)), filter, nar)?;
        }
    } else {
        copy_new(src, dst).map_err(err)?;
        let exec = md.permissions().mode() & 0o100 != 0;
        fs::set_permissions(
            dst,
            fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
        )
        .map_err(err)?;
    }
    Ok(())
}

/// Puts a freshly created store object into canonical form: read-only,
/// executable bit preserved for owner/group/other, mtime 1.
pub fn canonicalise(p: &Path) -> Result<()> {
    let err = |e: io::Error| format!("canonicalising '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    let ft = md.file_type();
    if ft.is_symlink() {
        return Ok(());
    }
    if ft.is_dir() {
        for e in fs::read_dir(p).map_err(err)? {
            canonicalise(&e.map_err(err)?.path())?;
        }
    }
    let mtime = UNIX_EPOCH + Duration::from_secs(1);
    if ft.is_file() {
        let f = fs::OpenOptions::new().read(true).open(p).map_err(err)?;
        f.set_modified(mtime).map_err(err)?;
        let exec = md.permissions().mode() & 0o100 != 0;
        fs::set_permissions(
            p,
            fs::Permissions::from_mode(if exec { 0o555 } else { 0o444 }),
        )
        .map_err(err)?;
    } else {
        if let Ok(f) = fs::File::open(p) {
            let _ = f.set_modified(mtime);
        }
        fs::set_permissions(p, fs::Permissions::from_mode(0o555)).map_err(err)?;
    }
    Ok(())
}

/// A temporary file that only its owner reads, removed when dropped.
pub(crate) struct TempFile(std::path::PathBuf);

impl TempFile {
    pub fn new(what: &str, data: &[u8]) -> Result<TempFile> {
        use std::os::unix::fs::OpenOptionsExt;
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let (mut file, temp) = loop {
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let name = format!(".tmp-{what}-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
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
