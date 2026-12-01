//! Build users, as in Nix: a daemon running as root runs every build as one
//! member of `build-users-group`, held for the build by a lock file under
//! `<state>/userpool`, so builds cannot touch the store, the daemon or each
//! other. Without the group, or when not running as root, builds run as
//! the calling user.

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Result;

/// A build user locked for one build. The lock is released on drop.
#[derive(Debug)]
pub struct BuildUser {
    pub name: String,
    pub uid: u32,
    /// The gid of `build-users-group`, which builds run with.
    pub gid: u32,
    _lock: fs::File,
}

/// Looks up the members of `group`: its gid and each member's name and uid.
fn group_members(group: &str) -> Result<(u32, Vec<(String, u32)>)> {
    let g = CString::new(group).map_err(|_| format!("invalid group name '{group}'"))?;
    let mut buf = vec![0 as libc::c_char; 1 << 16];
    // SAFETY: all-zero is a valid `group`, filled in by getgrnam_r.
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut res = std::ptr::null_mut();
    // SAFETY: all pointers refer to live buffers of the stated sizes.
    let r = unsafe { libc::getgrnam_r(g.as_ptr(), &mut gr, buf.as_mut_ptr(), buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return Err(format!(
            "the group '{group}' specified in 'build-users-group' does not exist"
        ));
    }
    let mut names = Vec::new();
    let mut p = gr.gr_mem;
    // SAFETY: gr_mem is a NULL-terminated array of C strings inside buf.
    unsafe {
        while !p.is_null() && !(*p).is_null() {
            names.push(CStr::from_ptr(*p).to_string_lossy().into_owned());
            p = p.add(1);
        }
    }
    let mut members = Vec::new();
    for n in names {
        if let Some(uid) = user_uid(&n) {
            members.push((n, uid));
        }
    }
    Ok((gr.gr_gid, members))
}

fn user_uid(name: &str) -> Option<u32> {
    let n = CString::new(name).ok()?;
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: all-zero is a valid `passwd`, filled in by getpwnam_r.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res = std::ptr::null_mut();
    // SAFETY: all pointers refer to live buffers of the stated sizes.
    let r = unsafe { libc::getpwnam_r(n.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
    (r == 0 && !res.is_null()).then_some(pw.pw_uid)
}

/// Tries to lock one of `members` with a lock file in `pool`.
fn try_lock(pool: &Path, gid: u32, members: &[(String, u32)]) -> Result<Option<BuildUser>> {
    // SAFETY: geteuid cannot fail.
    let euid = unsafe { libc::geteuid() };
    for (name, uid) in members {
        if *uid == euid {
            return Err(format!(
                "the build user '{name}' of 'build-users-group' must not be the user the builds are started by"
            ));
        }
        let path = pool.join(uid.to_string());
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("opening '{}': {e}", path.display()))?;
        // SAFETY: flock on a descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(BuildUser {
                name: name.clone(),
                uid: *uid,
                gid,
                _lock: f,
            }));
        }
    }
    Ok(None)
}

/// The directory holding the lock files of the build users.
pub fn pool_dir(state: &Path) -> PathBuf {
    state.join("userpool")
}

/// Locks a free build user of `group`, waiting while all are busy.
/// Returns `None` when builds run as the calling user: no group is set,
/// or the process is not root.
pub fn acquire(group: &str, auto_allocate_uids: bool, state: &Path) -> Result<Option<BuildUser>> {
    if auto_allocate_uids {
        return Err(
            "'auto-allocate-uids' is not supported by cranix; set it to false and use 'build-users-group'"
                .into(),
        );
    }
    // SAFETY: geteuid cannot fail.
    if group.is_empty() || unsafe { libc::geteuid() } != 0 {
        return Ok(None);
    }
    let (gid, members) = group_members(group)?;
    if members.is_empty() {
        return Err(format!("the build users group '{group}' has no members"));
    }
    let pool = pool_dir(state);
    fs::create_dir_all(&pool).map_err(|e| format!("creating '{}': {e}", pool.display()))?;
    let _ = fs::set_permissions(&pool, fs::Permissions::from_mode(0o755));
    let mut warned = false;
    loop {
        if let Some(u) = try_lock(&pool, gid, &members)? {
            return Ok(Some(u));
        }
        if !warned {
            warned = true;
            eprintln!("waiting for a free build user in group '{group}'");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

impl BuildUser {
    /// Kills every process of this user, such as ones a previous build
    /// left behind. A forked child does it with the user's uid, so
    /// `kill(-1)` reaches exactly its processes.
    pub fn kill_processes(&self) {
        let uid = self.uid;
        // SAFETY: the child makes only async-signal-safe calls, then exits.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                // As in Nix: one kill(-1), repeated only when interrupted.
                // Looping while it succeeds spins forever on processes
                // that cannot die yet, such as unreaped zombies.
                let mut code = 1;
                if libc::setgid(self.gid) == 0 && libc::setuid(uid) == 0 {
                    loop {
                        if libc::kill(-1, libc::SIGKILL) == 0 {
                            code = 0;
                            break;
                        }
                        let e = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                        if e != libc::EINTR {
                            code = if e == libc::ESRCH || e == libc::EPERM {
                                0
                            } else {
                                1
                            };
                            break;
                        }
                    }
                }
                libc::_exit(code);
            }
            if pid > 0 {
                let mut st = 0;
                while libc::waitpid(pid, &mut st, 0) == -1
                    && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted
                {
                }
            }
        }
    }

    /// Hands `p` and everything below it to this user, for the build
    /// directory and the chroot.
    pub fn give(&self, p: &Path) -> Result<()> {
        chown_tree(p, self.uid, self.gid, None)
    }

    /// Takes an output back from this user, giving it to the daemon's
    /// user. Fails like Nix on files neither this user nor the daemon's
    /// user owns, which a builder can only have hard-linked in.
    pub fn take_back(&self, p: &Path) -> Result<()> {
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        chown_tree(p, uid, gid, Some(self.uid))
    }

    /// Gives a kept build directory to the daemon's user, so it stays
    /// readable once this user is released. Entries this user does not
    /// own, which a builder can only have hard-linked in, keep their owner.
    pub fn reclaim(&self, p: &Path) -> Result<()> {
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        chown_owned(p, uid, gid, self.uid)
    }
}

/// Changes the owner of every entry at or below `p` owned by `from`,
/// without following symlinks, and leaves the other entries as they are.
fn chown_owned(p: &Path, uid: u32, gid: u32, from: u32) -> Result<()> {
    let err = |e: io::Error| format!("changing the owner of '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    if md.uid() != from {
        return Ok(());
    }
    if md.is_dir() {
        for e in fs::read_dir(p).map_err(err)? {
            chown_owned(&e.map_err(err)?.path(), uid, gid, from)?;
        }
    }
    std::os::unix::fs::lchown(p, Some(uid), Some(gid)).map_err(err)
}

/// Changes the owner of `p` and everything below it without following
/// symlinks. With `from`, every entry must be owned by that uid or already
/// by `uid` with no write or setuid/setgid bits set.
fn chown_tree(p: &Path, uid: u32, gid: u32, from: Option<u32>) -> Result<()> {
    let err = |e: io::Error| format!("changing the owner of '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    if let Some(from) = from {
        let foreign = md.uid() != from
            && !(md.uid() == uid && (md.file_type().is_symlink() || md.mode() & 0o6222 == 0));
        if foreign {
            return Err(format!("invalid ownership on file '{}'", p.display()));
        }
    }
    if md.is_dir() {
        for e in fs::read_dir(p).map_err(err)? {
            chown_tree(&e.map_err(err)?.path(), uid, gid, from)?;
        }
    }
    if md.uid() != uid || md.gid() != gid {
        std::os::unix::fs::lchown(p, Some(uid), Some(gid)).map_err(err)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_defaults_to_the_nixbld_group() {
        // SAFETY: geteuid cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        let want = if root { "nixbld" } else { "" };
        assert_eq!(
            crate::build::BuildOptions::default().build_users_group,
            want
        );
    }

    #[test]
    fn auto_allocate_uids_is_refused() {
        let e = acquire("nixbld", true, Path::new("/nonexistent")).unwrap_err();
        assert!(e.contains("auto-allocate-uids"), "{e}");
    }

    #[test]
    fn no_group_builds_as_the_caller() {
        assert!(
            acquire("", false, Path::new("/nonexistent"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn missing_group_is_an_error_for_root() {
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let e = acquire("cranix-no-such-group", false, Path::new("/nonexistent")).unwrap_err();
        assert!(e.contains("does not exist"), "{e}");
    }

    #[test]
    fn take_back_refuses_foreign_files() {
        let d = std::env::temp_dir().join(format!("cranix-bu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("sub/f"), "x").unwrap();
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // Owned by the "build user": accepted.
        chown_tree(&d, uid, gid, Some(uid)).unwrap();
        // Owned by the daemon's user but writable: refused.
        let e = chown_tree(&d, uid, gid, Some(uid.wrapping_add(1))).unwrap_err();
        assert!(e.contains("invalid ownership"), "{e}");
        // Read-only files of the daemon's user are fine.
        for p in [d.join("sub/f"), d.join("sub"), d.clone()] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o555)).unwrap();
        }
        chown_tree(&d, uid, gid, Some(uid.wrapping_add(1))).unwrap();
        for p in [d.clone(), d.join("sub")] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn chown_owned_skips_foreign_entries() {
        let d = std::env::temp_dir().join(format!("cranix-bu-owned-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("sub/f"), "x").unwrap();
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // Entries of another uid are left alone without an error.
        chown_owned(&d, uid, gid, uid.wrapping_add(1)).unwrap();
        // Entries of `from` are given to `uid`.
        chown_owned(&d, uid, gid, uid).unwrap();
        let md = fs::symlink_metadata(d.join("sub/f")).unwrap();
        assert_eq!((md.uid(), md.gid()), (uid, gid));
        fs::remove_dir_all(&d).unwrap();
    }
}
