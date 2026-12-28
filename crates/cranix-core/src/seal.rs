//! The form in which files are kept in a store: nobody may write them, the
//! executable bit is the same for all, and they were changed a second after
//! the epoch.

use std::fs::{File, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

pub const MTIME: i64 = 1;

/// The mode of a file in a store.
pub fn mode(executable: bool) -> u32 {
    if executable { 0o555 } else { 0o444 }
}

/// Seals a file that was just written.
pub fn file(f: &File, executable: bool) -> io::Result<()> {
    f.set_modified(UNIX_EPOCH + Duration::from_secs(MTIME as u64))?;
    f.set_permissions(Permissions::from_mode(mode(executable)))
}

/// Sets when the file, directory or link `path` was changed.
pub fn time(path: &Path) -> io::Result<()> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let keep = libc::timespec {
        tv_sec: 0,
        tv_nsec: libc::UTIME_OMIT,
    };
    let changed = libc::timespec {
        tv_sec: MTIME,
        tv_nsec: 0,
    };
    let times = [keep, changed];
    // SAFETY: the path ends in a zero, and there are the two times that the
    // function reads.
    let r = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    match r {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Seals a directory whose entries are all there.
pub fn dir(path: &Path) -> io::Result<()> {
    time(path)?;
    std::fs::set_permissions(path, Permissions::from_mode(mode(true)))
}
