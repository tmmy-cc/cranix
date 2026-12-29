//! Build users, as in Nix: a daemon running as root runs every build as one
//! member of `build-users-group`, held for the build by a lock file under
//! `<state>/userpool`, so builds cannot touch the store, the daemon or each
//! other. Without the group, or when not running as root, builds run as
//! the calling user.
//!
//! With `auto-allocate-uids`, a build instead takes a slot of uids from
//! `start-id` and `id-count`, locked under `<state>/userpool2`: one uid, or
//! 65536 for derivations that need the `uid-range` system feature.

use std::ffi::{CStr, CString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Result;
use crate::build::BuildOptions;

/// The uids of one auto-allocated slot, as in Nix: room for a `uid-range`
/// build on Linux, one uid elsewhere.
pub const MAX_IDS_PER_BUILD: u32 = if cfg!(target_os = "linux") {
    1 << 16
} else {
    1
};

/// A build user locked for one build. The lock is released on drop.
#[derive(Debug)]
pub struct BuildUser {
    pub name: String,
    /// The first uid of the build; the only one unless `count` is larger.
    pub uid: u32,
    /// The gid of `build-users-group`, which builds run with, or the first
    /// gid of an auto-allocated range used in a user namespace.
    pub gid: u32,
    /// The number of uids and gids from `uid` and `gid` the build owns.
    pub count: u32,
    /// The other groups the user is a member of, such as `kvm`, which
    /// builds outside the Linux sandbox keep. As in Nix, on Linux only.
    pub groups: Vec<libc::gid_t>,
    _lock: fs::File,
}

/// An account of the user database.
struct Account {
    name: String,
    uid: libc::uid_t,
    /// The primary group.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    gid: libc::gid_t,
}

/// Looks up the gid of `group` and its members.
fn group_members(group: &str) -> Result<(u32, Vec<Account>)> {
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
    // SAFETY: gr_mem is a NULL-terminated array of C strings inside buf. macOS
    // puts it at any address, so its elements are read as unaligned.
    unsafe {
        while !p.is_null() && !p.read_unaligned().is_null() {
            names.push(
                CStr::from_ptr(p.read_unaligned())
                    .to_string_lossy()
                    .into_owned(),
            );
            p = p.add(1);
        }
    }
    let members = names.into_iter().filter_map(account).collect();
    Ok((gr.gr_gid, members))
}

fn account(name: String) -> Option<Account> {
    let n = CString::new(name.as_str()).ok()?;
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: all-zero is a valid `passwd`, filled in by getpwnam_r.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res = std::ptr::null_mut();
    // SAFETY: all pointers refer to live buffers of the stated sizes.
    let r = unsafe { libc::getpwnam_r(n.as_ptr(), &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
    (r == 0 && !res.is_null()).then_some(Account {
        name,
        uid: pw.pw_uid,
        gid: pw.pw_gid,
    })
}

/// The groups of `user`, with its primary group, besides `gid`.
#[cfg(target_os = "linux")]
fn supplementary_groups(user: &Account, gid: u32) -> Result<Vec<libc::gid_t>> {
    let name = &user.name;
    let n = CString::new(name.as_str()).map_err(|_| format!("invalid user name '{name}'"))?;
    let mut groups: Vec<libc::gid_t> = vec![0; 32];
    loop {
        let mut len = groups.len() as libc::c_int;
        // SAFETY: `groups` has room for `len` entries.
        let r = unsafe { libc::getgrouplist(n.as_ptr(), user.gid, groups.as_mut_ptr(), &mut len) };
        let len = len.max(0) as usize;
        if r >= 0 {
            groups.truncate(len);
            groups.retain(|g| *g != gid);
            return Ok(groups);
        }
        // `len` is now the number of groups there are.
        if len <= groups.len() {
            return Err(format!("listing the groups of the user '{name}'"));
        }
        groups.resize(len, 0);
    }
}

#[cfg(not(target_os = "linux"))]
fn supplementary_groups(_user: &Account, _gid: u32) -> Result<Vec<libc::gid_t>> {
    Ok(Vec::new())
}

/// Tries to lock one of `members` with a lock file in `pool`.
fn try_lock(pool: &Path, gid: u32, members: &[Account]) -> Result<Option<BuildUser>> {
    // SAFETY: geteuid cannot fail.
    let euid = unsafe { libc::geteuid() };
    for user in members {
        let Account { name, uid, .. } = user;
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
                count: 1,
                groups: supplementary_groups(user, gid)?,
                _lock: f,
            }));
        }
    }
    Ok(None)
}

/// Lets the group `gid` create paths in the store directory `store`, which
/// stays root's; the sticky bit keeps a build from removing other paths.
fn share_store(store: &Path, gid: u32) -> Result<()> {
    const MODE: u32 = 0o1775;
    let e = |e| format!("changing the group of '{}': {e}", store.display());
    let m = fs::metadata(store).map_err(e)?;
    if (m.uid(), m.gid(), m.mode() & 0o7777) != (0, gid, MODE) {
        std::os::unix::fs::chown(store, Some(0), Some(gid)).map_err(e)?;
        fs::set_permissions(store, fs::Permissions::from_mode(MODE)).map_err(e)?;
    }
    Ok(())
}

/// The directory holding the lock files of the build users.
pub fn pool_dir(state: &Path) -> PathBuf {
    state.join("userpool")
}

/// The account name of `uid`, if it has one.
fn uid_user(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 1 << 14];
    // SAFETY: all-zero is a valid `passwd`, filled in by getpwuid_r.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res = std::ptr::null_mut();
    // SAFETY: all pointers refer to live buffers of the stated sizes.
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
    // SAFETY: on success pw_name points to a C string inside buf.
    (r == 0 && !res.is_null()).then(|| {
        unsafe { CStr::from_ptr(pw.pw_name) }
            .to_string_lossy()
            .into_owned()
    })
}

/// The first uid of each slot of `id-count` uids from `start-id`.
fn slots(start: u32, id_count: u32) -> Result<impl Iterator<Item = u32>> {
    if start == 0 {
        return Err("'start-id' must be greater than 0".into());
    }
    if id_count == 0 || !id_count.is_multiple_of(MAX_IDS_PER_BUILD) {
        return Err(format!(
            "'id-count' must be a positive multiple of {MAX_IDS_PER_BUILD}"
        ));
    }
    if start.checked_add(id_count).is_none() {
        return Err("'start-id' plus 'id-count' must fit in a uid".into());
    }
    Ok((0..id_count / MAX_IDS_PER_BUILD).map(move |i| start + i * MAX_IDS_PER_BUILD))
}

/// Tries to lock one slot of uids with a lock file `slot-<n>` in `pool`.
/// The build gets `ids` of them, and as many gids from the same number in
/// a user namespace, or the gid of `build-users-group` without one.
fn try_lock_slot(
    pool: &Path,
    opts: &BuildOptions,
    ids: u32,
    user_namespace: bool,
) -> Result<Option<BuildUser>> {
    for (n, first) in slots(opts.start_id, opts.id_count)?.enumerate() {
        let path = pool.join(format!("slot-{n}"));
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| format!("opening '{}': {e}", path.display()))?;
        // SAFETY: flock on a descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            continue;
        }
        if let Some(name) = uid_user(first) {
            return Err(format!(
                "the auto-allocated uid {first} clashes with the existing user account '{name}'"
            ));
        }
        let gid = if user_namespace {
            first
        } else {
            group_members(&opts.build_users_group)?.0
        };
        return Ok(Some(BuildUser {
            name: format!("auto-allocated uid {first}"),
            uid: first,
            gid,
            count: ids,
            groups: Vec::new(),
            _lock: f,
        }));
    }
    Ok(None)
}

/// Locks a free build user of `build-users-group`, or with
/// `auto-allocate-uids` a slot of `ids` uids, waiting while all are busy.
/// `user_namespace` tells whether the build runs in a user namespace.
/// Builders without one write to the directory `store` as members of the
/// group, which gets it as in Nix. Returns `None` when builds run as the calling user: no group is set
/// and uids are not auto-allocated, or the process is not root.
pub fn acquire(
    opts: &BuildOptions,
    ids: u32,
    user_namespace: bool,
    store: &Path,
    state: &Path,
) -> Result<Option<BuildUser>> {
    let group = opts.build_users_group.as_str();
    // SAFETY: geteuid cannot fail.
    if unsafe { libc::geteuid() } != 0 || (group.is_empty() && !opts.auto_allocate_uids) {
        return Ok(None);
    }
    if opts.auto_allocate_uids {
        if !opts.auto_allocate_uids_feature {
            return Err("experimental Nix feature 'auto-allocate-uids' is disabled; add '--extra-experimental-features auto-allocate-uids' to enable it".into());
        }
        if ids > MAX_IDS_PER_BUILD {
            return Err(format!(
                "a build cannot have more than {MAX_IDS_PER_BUILD} uids here"
            ));
        }
        let pool = state.join("userpool2");
        fs::create_dir_all(&pool).map_err(|e| format!("creating '{}': {e}", pool.display()))?;
        let _ = fs::set_permissions(&pool, fs::Permissions::from_mode(0o755));
        let mut warned = false;
        loop {
            if let Some(u) = try_lock_slot(&pool, opts, ids, user_namespace)? {
                if !user_namespace {
                    share_store(store, u.gid)?;
                }
                return Ok(Some(u));
            }
            if !warned {
                warned = true;
                crate::note!("waiting for a free range of uids to build with");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
    if ids != 1 {
        return Err("only one uid is available to builds without 'auto-allocate-uids'".into());
    }
    let (gid, members) = group_members(group)?;
    if members.is_empty() {
        return Err(format!("the build users group '{group}' has no members"));
    }
    share_store(store, gid)?;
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
            crate::note!("waiting for a free build user in group '{group}'");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The groups, gid and uid a builder runs with.
#[derive(Clone, Debug)]
pub(crate) struct Identity {
    groups: Vec<libc::gid_t>,
    gid: libc::gid_t,
    uid: libc::uid_t,
}

impl Identity {
    /// Takes this identity, for good. For use between `fork` and `exec`: it
    /// makes system calls only.
    pub fn assume(&self) -> std::io::Result<()> {
        // SAFETY: `groups` is a live buffer of its length.
        let ok = unsafe {
            libc::setgroups(self.groups.len() as _, self.groups.as_ptr()) == 0
                && libc::setgid(self.gid) == 0
                && libc::setuid(self.uid) == 0
        };
        match ok {
            true => Ok(()),
            false => Err(std::io::Error::last_os_error()),
        }
    }
}

impl BuildUser {
    pub(crate) fn identity(&self) -> Identity {
        Identity {
            groups: self.groups.clone(),
            gid: self.gid,
            uid: self.uid,
        }
    }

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
    /// user. Fails like Nix on files neither one of this user's uids nor
    /// the daemon's user owns, which a builder can only have hard-linked in.
    pub fn take_back(&self, p: &Path) -> Result<()> {
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        chown_tree(p, uid, gid, Some(self.uid..self.uid + self.count))
    }

    /// Gives a kept build directory to the daemon's user, so it stays
    /// readable once this user is released. Entries owned by a uid outside
    /// this user's uids, which a builder can only have hard-linked in, keep
    /// their owner.
    pub fn reclaim(&self, p: &Path) -> Result<()> {
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        chown_owned(p, uid, gid, &(self.uid..self.uid + self.count))
    }
}

/// Changes the owner of every entry at or below `p` owned by a uid in
/// `from`, without following symlinks, and leaves the other entries as they
/// are.
fn chown_owned(p: &Path, uid: u32, gid: u32, from: &std::ops::Range<u32>) -> Result<()> {
    let err = |e: io::Error| format!("changing the owner of '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    if !from.contains(&md.uid()) {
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
/// symlinks. With `from`, every entry must be owned by a uid in that range
/// or already by `uid` with no write or setuid/setgid bits set.
fn chown_tree(p: &Path, uid: u32, gid: u32, from: Option<std::ops::Range<u32>>) -> Result<()> {
    let err = |e: io::Error| format!("changing the owner of '{}': {e}", p.display());
    let md = fs::symlink_metadata(p).map_err(err)?;
    if let Some(from) = &from {
        let foreign = !from.contains(&md.uid())
            && !(md.uid() == uid && (md.file_type().is_symlink() || md.mode() & 0o6222 == 0));
        if foreign {
            return Err(format!("invalid ownership on file '{}'", p.display()));
        }
    }
    if md.is_dir() {
        for e in fs::read_dir(p).map_err(err)? {
            chown_tree(&e.map_err(err)?.path(), uid, gid, from.clone())?;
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
        assert_eq!(BuildOptions::default().build_users_group, want);
    }

    fn opts(group: &str, auto: bool) -> BuildOptions {
        BuildOptions {
            build_users_group: group.into(),
            auto_allocate_uids: auto,
            ..BuildOptions::default()
        }
    }

    #[test]
    fn auto_allocate_uids_needs_the_feature_for_root() {
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let e = acquire(
            &opts("nixbld", true),
            1,
            true,
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
        )
        .unwrap_err();
        assert!(
            e.contains("experimental Nix feature 'auto-allocate-uids'"),
            "{e}"
        );
    }

    #[test]
    fn non_root_builds_as_the_caller() {
        // SAFETY: geteuid cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let o = BuildOptions {
            auto_allocate_uids_feature: true,
            ..opts("nixbld", true)
        };
        assert!(
            acquire(
                &o,
                1,
                true,
                Path::new("/nonexistent"),
                Path::new("/nonexistent")
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn no_group_builds_as_the_caller() {
        assert!(
            acquire(
                &opts("", false),
                1,
                true,
                Path::new("/nonexistent"),
                Path::new("/nonexistent")
            )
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
        let e = acquire(
            &opts("cranix-no-such-group", false),
            1,
            true,
            Path::new("/nonexistent"),
            Path::new("/nonexistent"),
        )
        .unwrap_err();
        assert!(e.contains("does not exist"), "{e}");
    }

    #[test]
    fn slots_follow_start_id_and_id_count() {
        let m = MAX_IDS_PER_BUILD;
        let firsts: Vec<u32> = slots(872415232, 3 * m).unwrap().collect();
        assert_eq!(firsts, [872415232, 872415232 + m, 872415232 + 2 * m]);
        assert!(slots(0, m).is_err());
        assert!(slots(1, 0).is_err());
        assert!(slots(u32::MAX, m).is_err());
        if m > 1 {
            assert!(slots(1, m + 1).is_err());
        }
    }

    #[test]
    fn default_id_range_fits() {
        let o = BuildOptions::default();
        assert!(slots(o.start_id, o.id_count).unwrap().count() > 0);
    }

    #[test]
    fn take_back_refuses_foreign_files() {
        let d = std::env::temp_dir().join(format!("cranix-bu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        fs::write(d.join("sub/f"), "x").unwrap();
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // Owned by the "build user", alone or in a range: accepted.
        chown_tree(&d, uid, gid, Some(uid..uid + 1)).unwrap();
        chown_tree(&d, uid, gid, Some(uid.saturating_sub(5)..uid + 1)).unwrap();
        // Owned by the daemon's user but writable: refused.
        let other = uid.wrapping_add(1)..uid.wrapping_add(2);
        let e = chown_tree(&d, uid, gid, Some(other.clone())).unwrap_err();
        assert!(e.contains("invalid ownership"), "{e}");
        // Read-only files of the daemon's user are fine.
        for p in [d.join("sub/f"), d.join("sub"), d.clone()] {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o555)).unwrap();
        }
        chown_tree(&d, uid, gid, Some(other)).unwrap();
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
        chown_owned(&d, uid, gid, &(uid.wrapping_add(1)..uid.wrapping_add(2))).unwrap();
        // Entries of `from` are given to `uid`.
        chown_owned(&d, uid, gid, &(uid..uid + 1)).unwrap();
        let md = fs::symlink_metadata(d.join("sub/f")).unwrap();
        assert_eq!((md.uid(), md.gid()), (uid, gid));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn chown_owned_takes_any_uid_of_the_range() {
        let d = std::env::temp_dir().join(format!("cranix-bu-range-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("sub")).unwrap();
        // SAFETY: geteuid and getegid cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        // An unreadable directory shows whether the walk descends into it:
        // it does for an owner anywhere in the range, and fails there.
        fs::set_permissions(d.join("sub"), fs::Permissions::from_mode(0o000)).unwrap();
        let first = uid.saturating_sub(1000);
        let inside = chown_owned(&d, uid, gid, &(first..uid + 1));
        let below = chown_owned(&d, uid, gid, &(first..uid));
        let above = chown_owned(&d, uid, gid, &(uid + 1..uid + 1001));
        fs::set_permissions(d.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(&d).unwrap();
        if uid != 0 {
            let e = inside.unwrap_err();
            assert!(e.contains("sub"), "{e}");
        }
        below.unwrap();
        above.unwrap();
    }

    /// The locks of users and slots, without the rights of root.
    #[test]
    fn users_and_slots_are_locked() {
        let pool = std::env::temp_dir().join(format!("cranix-pool-{}", std::process::id()));
        let _ = fs::remove_dir_all(&pool);
        fs::create_dir_all(&pool).unwrap();
        let named = |name: &str, uid| Account {
            name: name.into(),
            uid,
            gid: 1,
        };
        let e = group_members("no-such-group").err().unwrap();
        assert!(e.contains("does not exist"), "{e}");
        assert!(group_members("a\0b").is_err());
        // SAFETY: getgrgid returns null or a group that lives until the next
        // call, and getegid cannot fail.
        let group = unsafe {
            let g = libc::getgrgid(libc::getegid());
            match g.is_null() {
                true => return eprintln!("skipping: the own group has no name"),
                false => CStr::from_ptr((*g).gr_name).to_string_lossy().into_owned(),
            }
        };
        // SAFETY: getegid cannot fail.
        let gid = unsafe { libc::getegid() };
        assert_eq!(group_members(&group).unwrap().0, gid);
        assert_eq!(account("root".into()).unwrap().uid, 0);
        assert!(account("no-such-user".into()).is_none());

        let members = [named("one", 70001), named("two", 70002)];
        let one = try_lock(&pool, 5, &members).unwrap().unwrap();
        let two = try_lock(&pool, 5, &members).unwrap().unwrap();
        assert_eq!((one.uid, one.gid, two.uid), (70001, 5, 70002));
        assert!(try_lock(&pool, 5, &members).unwrap().is_none());
        // A process that another test starts has the lock until its exec.
        fn again<T>(lock: impl Fn() -> Result<Option<T>>) -> Result<T> {
            loop {
                match lock()? {
                    Some(t) => return Ok(t),
                    None => std::thread::sleep(std::time::Duration::from_millis(5)),
                }
            }
        }
        drop(one);
        let one = again(|| try_lock(&pool, 5, &members)).unwrap();
        assert_eq!(one.uid, 70001);
        // SAFETY: geteuid cannot fail.
        let own = [named("self", unsafe { libc::geteuid() })];
        let e = try_lock(&pool, 5, &own).unwrap_err();
        assert!(e.contains("must not be the user"), "{e}");

        let mut opts = BuildOptions {
            start_id: 800_000_000,
            id_count: MAX_IDS_PER_BUILD,
            build_users_group: group,
            ..Default::default()
        };
        let slot = try_lock_slot(&pool, &opts, 1, true).unwrap().unwrap();
        assert_eq!(
            (slot.uid, slot.gid, slot.count),
            (800_000_000, 800_000_000, 1)
        );
        assert!(try_lock_slot(&pool, &opts, 1, true).unwrap().is_none());
        drop(slot);
        let slot = again(|| try_lock_slot(&pool, &opts, 1, false)).unwrap();
        assert_eq!(slot.gid, gid);
        drop(slot);
        // The first uid belongs to the user of the test.
        // SAFETY: geteuid cannot fail.
        opts.start_id = unsafe { libc::geteuid() }.max(1);
        let e = again(|| try_lock_slot(&pool, &opts, 1, true))
            .err()
            .unwrap();
        assert!(e.contains("clashes with the existing user account"), "{e}");
        fs::remove_dir_all(&pool).unwrap();
    }
}
