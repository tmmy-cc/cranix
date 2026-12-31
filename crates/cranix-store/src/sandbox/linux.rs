//! Linux sandbox: the builder runs as PID 1 of fresh user, mount, PID,
//! IPC, UTS and (except for fixed-output derivations) network namespaces,
//! inside a chroot assembled from bind mounts of its input closure, like
//! Nix's. Inside, it is `nixbld` (uid 1000, gid 100), which the user
//! namespace maps to the build user, or to the invoking user without build
//! users. With a build user, root creates the namespaces and a helper left
//! in the host's user namespace maps them, as in Nix, so hosts that restrict
//! unprivileged user namespaces still sandbox builds. Without one, entering
//! the sandbox needs no privileges. A `uid-range` build is root inside,
//! mapped to its 65536 auto-allocated uids and gids, in a cgroup namespace
//! of its own with its cgroup mounted at `/sys/fs/cgroup`.
//!
//! The parent prepares the chroot's directory tree and every string the
//! child needs; the forked child then only makes system calls, since
//! allocating after `fork` in a multi-threaded process can deadlock.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use cranix_core::StorePath;

use super::Spec;
use crate::build::BuildOptions;
use crate::{Result, Store, fsutil};

/// User and group of the builder inside the sandbox.
const SANDBOX_UID: u32 = 1000;
const SANDBOX_GID: u32 = 100;

/// Device nodes bind-mounted from the host unless `/dev` itself is a
/// sandbox path.
const DEVICES: &[&str] = &[
    "/dev/full",
    "/dev/null",
    "/dev/random",
    "/dev/tty",
    "/dev/urandom",
    "/dev/zero",
];

struct Bind {
    source: CString,
    target: CString,
    /// Remount flags making the bind read-only while keeping the flags the
    /// kernel locks for mounts inherited from a more privileged namespace;
    /// `None` leaves the bind writable.
    read_only: Option<libc::c_ulong>,
}

/// Everything the child needs, prepared before forking.
struct Plan {
    unshare_flags: libc::c_int,
    uid_map: Vec<u8>,
    gid_map: Vec<u8>,
    /// Whether root enters the sandbox and takes the identity inside once
    /// a helper outside has written the maps.
    as_root: bool,
    /// The builder's uid and gid inside.
    uid: libc::uid_t,
    gid: libc::gid_t,
    /// Whether `setgroups` is denied inside, as for every build but those
    /// with a range of uids.
    deny_setgroups: bool,
    /// Where the build's cgroup is mounted, for `uid-range` builds.
    cgroup_dir: Option<CString>,
    root: CString,
    binds: Vec<Bind>,
    proc_dir: CString,
    shm_dir: Option<CString>,
    shm_options: CString,
    pts_dir: Option<CString>,
    private_network: bool,
    build_dir: CString,
}

pub(crate) struct Chroot {
    root: PathBuf,
    /// The build directory as seen inside, `sandbox-build-dir`.
    pub build_dir: String,
    plan: std::sync::Arc<Plan>,
}

fn cstr(p: impl AsRef<Path>) -> Result<CString> {
    CString::new(p.as_ref().as_os_str().as_bytes())
        .map_err(|_| format!("path '{}' contains a NUL byte", p.as_ref().display()))
}

fn io_err(what: &str, p: &Path) -> impl FnOnce(io::Error) -> String {
    let msg = format!("{what} '{}'", p.display());
    move |e| format!("{msg}: {e}")
}

/// Mount flags the kernel requires a read-only remount of a bind of `p`
/// to keep.
fn locked_flags(p: &Path) -> Result<libc::c_ulong> {
    let c = cstr(p)?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` is a valid out-pointer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(format!(
            "getting mount flags of '{}': {}",
            p.display(),
            io::Error::last_os_error()
        ));
    }
    let f = st.f_flag;
    let mut m = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY;
    for (st_flag, ms_flag) in [
        (libc::ST_NOSUID, libc::MS_NOSUID),
        (libc::ST_NODEV, libc::MS_NODEV),
        (libc::ST_NOEXEC, libc::MS_NOEXEC),
        (libc::ST_NOATIME, libc::MS_NOATIME),
        (libc::ST_NODIRATIME, libc::MS_NODIRATIME),
        (libc::ST_RELATIME, libc::MS_RELATIME),
    ] {
        if f & st_flag != 0 {
            m |= ms_flag;
        }
    }
    Ok(m)
}

/// Lets every user read the tree `p`, whatever the umask of the caller is.
fn let_read(p: &Path) -> Result<()> {
    let m = fs::symlink_metadata(p).map_err(io_err("reading", p))?;
    if m.is_symlink() {
        return Ok(());
    }
    let more = if m.is_dir() { 0o755 } else { 0o644 };
    fs::set_permissions(
        p,
        fs::Permissions::from_mode(m.permissions().mode() & 0o7777 | more),
    )
    .map_err(io_err("setting permissions of", p))?;
    if m.is_dir() {
        for e in fs::read_dir(p).map_err(io_err("reading", p))? {
            let_read(&e.map_err(io_err("reading", p))?.path())?;
        }
    }
    Ok(())
}

/// Creates the mount point for `source` at `target` inside the chroot, or
/// copies it when it is a symlink. Returns whether `source` must be
/// bind-mounted.
fn make_target(source: &Path, target: &Path, optional: bool) -> Result<bool> {
    let md = match fs::symlink_metadata(source) {
        Ok(m) => m,
        Err(e) if optional && e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!(
                "getting attributes of path '{}': {e}",
                source.display()
            ));
        }
    };
    if let Some(dir) = target.parent() {
        fs::create_dir_all(dir).map_err(io_err("creating", dir))?;
    }
    if target.symlink_metadata().is_ok() {
        return Ok(!md.file_type().is_symlink());
    }
    if md.file_type().is_symlink() {
        let to = fs::read_link(source).map_err(io_err("reading link", source))?;
        symlink(to, target).map_err(io_err("creating", target))?;
        Ok(false)
    } else if md.is_dir() {
        fs::create_dir(target).map_err(io_err("creating", target))?;
        Ok(true)
    } else {
        fs::File::create(target).map_err(io_err("creating", target))?;
        Ok(true)
    }
}

fn write(p: &Path, contents: &str) -> Result<()> {
    fs::write(p, contents).map_err(io_err("writing", p))
}

impl Chroot {
    /// Builds the chroot's directory tree at `root` (Nix places it next to
    /// the derivation, `<drv>.chroot`, so outputs can be renamed into the
    /// store) and plans the mounts.
    pub fn prepare(
        root: PathBuf,
        spec: &Spec,
        store_dir: &str,
        top: &Path,
        opts: &BuildOptions,
        user: Option<&crate::build_users::BuildUser>,
    ) -> Result<Chroot> {
        let build_dir = opts.sandbox_build_dir.clone();
        // The build directory is mounted over that part of the chroot.
        if store_dir == build_dir
            || store_dir
                .strip_prefix(&build_dir)
                .is_some_and(|r| r.starts_with('/'))
        {
            return Err(format!(
                "'sandbox-build-dir' ({build_dir}) must not contain the store directory '{store_dir}'"
            ));
        }
        fsutil::remove_all(&root)?;
        fs::create_dir(&root).map_err(io_err("creating", &root))?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o750))
            .map_err(io_err("setting permissions of", &root))?;
        let inside = |p: &str| root.join(p.trim_start_matches('/'));
        // A build with a range of uids is root inside, as in Nix.
        let ids = user.map_or(1, |u| u.count);
        let user_namespace = support() == Support::Full;
        let (sandbox_uid, sandbox_gid) = match user {
            // The identity inside is the one outside then.
            Some(u) if !user_namespace => (u.uid, u.gid),
            None if !user_namespace => {
                return Err("a sandbox without a user namespace needs a build user".into());
            }
            _ if ids > 1 => (0, 0),
            _ => (SANDBOX_UID, SANDBOX_GID),
        };

        // A world-writable /tmp, since many builders ignore $TMPDIR.
        let tmp = inside("/tmp");
        fs::create_dir(&tmp).map_err(io_err("creating", &tmp))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o1777))
            .map_err(io_err("setting permissions of", &tmp))?;

        let etc = inside("/etc");
        fs::create_dir(&etc).map_err(io_err("creating", &etc))?;
        write(
            &etc.join("passwd"),
            &format!(
                "root:x:0:0:Nix build user:{build_dir}:/noshell\nnixbld:x:{sandbox_uid}:{sandbox_gid}:Nix build user:{build_dir}:/noshell\nnobody:x:65534:65534:Nobody:/:/noshell\n"
            ),
        )?;
        write(
            &etc.join("group"),
            &format!("root:x:0:\nnixbld:!:{sandbox_gid}:\nnogroup:x:65534:\n"),
        )?;
        if !spec.network {
            write(&etc.join("hosts"), "127.0.0.1 localhost\n::1 localhost\n")?;
        }

        let store = inside(store_dir);
        fs::create_dir_all(&store).map_err(io_err("creating", &store))?;
        fs::set_permissions(&store, fs::Permissions::from_mode(0o1775))
            .map_err(io_err("setting permissions of", &store))?;

        let mut binds = Vec::new();
        let has = |p: &str| spec.paths.contains_key(p);

        let build_target = inside(&build_dir);
        fs::create_dir_all(&build_target).map_err(io_err("creating", &build_target))?;
        binds.push(Bind {
            source: cstr(top)?,
            target: cstr(&build_target)?,
            read_only: None,
        });

        let dev = inside("/dev");
        fs::create_dir_all(&dev).map_err(io_err("creating", &dev))?;
        let mut shm_dir = None;
        let mut pts_dir = None;
        if !has("/dev") {
            for d in DEVICES {
                let t = inside(d);
                if make_target(Path::new(d), &t, true)? {
                    binds.push(Bind {
                        source: cstr(d)?,
                        target: cstr(&t)?,
                        read_only: None,
                    });
                }
            }
            if opts.system_features.iter().any(|f| f == "kvm") {
                let t = inside("/dev/kvm");
                if make_target(Path::new("/dev/kvm"), &t, true)? {
                    binds.push(Bind {
                        source: cstr("/dev/kvm")?,
                        target: cstr(&t)?,
                        read_only: None,
                    });
                }
            }
            for (link, to) in [
                ("fd", "/proc/self/fd"),
                ("stdin", "/proc/self/fd/0"),
                ("stdout", "/proc/self/fd/1"),
                ("stderr", "/proc/self/fd/2"),
            ] {
                symlink(to, dev.join(link)).map_err(io_err("creating", &dev.join(link)))?;
            }
            if !has("/dev/shm") {
                let d = dev.join("shm");
                fs::create_dir(&d).map_err(io_err("creating", &d))?;
                shm_dir = Some(cstr(&d)?);
            }
            if !has("/dev/pts") && Path::new("/dev/pts/ptmx").exists() {
                let d = dev.join("pts");
                fs::create_dir(&d).map_err(io_err("creating", &d))?;
                symlink("/dev/pts/ptmx", dev.join("ptmx"))
                    .map_err(io_err("creating", &dev.join("ptmx")))?;
                pts_dir = Some(cstr(&d)?);
            }
        }
        let proc_dir = inside("/proc");
        fs::create_dir(&proc_dir).map_err(io_err("creating", &proc_dir))?;
        let cgroup_dir = if ids > 1 {
            let d = inside("/sys/fs/cgroup");
            fs::create_dir_all(&d).map_err(io_err("creating", &d))?;
            Some(cstr(&d)?)
        } else {
            None
        };

        // Sorted by target, so a directory is mounted before paths below it.
        for (target, p) in &spec.paths {
            let t = inside(target);
            let source = Path::new(&p.source);
            if make_target(source, &t, p.optional)? {
                let read_only = if target.starts_with("/dev") {
                    None
                } else {
                    Some(locked_flags(source)?)
                };
                binds.push(Bind {
                    source: cstr(source)?,
                    target: cstr(&t)?,
                    read_only,
                });
            }
        }

        // The chroot belongs to the build user, if any, which the builder
        // is inside its namespaces, so it can create mount points there and
        // write its outputs to the chroot's store.
        let (uid, gid) = match user {
            Some(u) if user_namespace => {
                u.give(&root)?;
                (u.uid, u.gid)
            }
            // A program with the setuid bit would run as the root of the
            // machine here, so what it trusts stays with root, as in Nix.
            Some(u) => {
                for d in fs::read_dir(&root).map_err(io_err("reading", &root))? {
                    let_read(&d.map_err(io_err("reading", &root))?.path())?;
                }
                for d in [&root, &store] {
                    std::os::unix::fs::chown(d, None, Some(u.gid))
                        .map_err(io_err("setting the group of", d))?;
                }
                // Changing the group can clear bits.
                fs::set_permissions(&store, fs::Permissions::from_mode(0o1775))
                    .map_err(io_err("setting permissions of", &store))?;
                (u.uid, u.gid)
            }
            // SAFETY: getuid and getgid cannot fail.
            None => unsafe { (libc::getuid(), libc::getgid()) },
        };
        let mut unshare_flags =
            libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
        if user_namespace {
            unshare_flags |= libc::CLONE_NEWUSER;
        }
        if !spec.network {
            unshare_flags |= libc::CLONE_NEWNET;
        }
        if cgroup_dir.is_some() {
            unshare_flags |= libc::CLONE_NEWCGROUP;
        }
        let plan = Plan {
            unshare_flags,
            uid_map: format!("{sandbox_uid} {uid} {ids}").into_bytes(),
            gid_map: format!("{sandbox_gid} {gid} {ids}").into_bytes(),
            as_root: user.is_some(),
            uid: sandbox_uid,
            gid: sandbox_gid,
            deny_setgroups: ids == 1,
            cgroup_dir,
            root: cstr(&root)?,
            binds,
            proc_dir: cstr(&proc_dir)?,
            shm_dir,
            shm_options: CString::new(format!("size={}", opts.sandbox_dev_shm_size))
                .map_err(|_| "bad sandbox-dev-shm-size")?,
            pts_dir,
            private_network: !spec.network,
            build_dir: cstr(&build_dir)?,
        };
        Ok(Chroot {
            root,
            build_dir,
            plan: std::sync::Arc::new(plan),
        })
    }

    /// Whether the builder enters the sandbox as root and takes the build
    /// user's identity inside, so its command keeps root until then.
    pub fn enters_as_root(&self) -> bool {
        self.plan.as_root
    }

    /// A command that enters the sandbox between `fork` and `exec`.
    /// `join` is passed to [`super::set_cgroup`], which runs first.
    pub fn command(
        &self,
        builder: &str,
        args: &[String],
        join: Option<std::os::fd::RawFd>,
    ) -> Command {
        let mut c = super::command_named(builder);
        c.args(args);
        super::set_cgroup(&mut c, join);
        let plan = self.plan.clone();
        // SAFETY: `enter` only makes system calls on memory prepared by the
        // parent, which is async-signal-safe.
        unsafe {
            c.pre_exec(move || enter(&plan));
        }
        c
    }

    /// Lets the command take the build user's identity last, since setting
    /// up a system call filter can need the privileges of root.
    pub fn become_builder(&self, c: &mut Command) {
        if !self.plan.as_root {
            return;
        }
        let plan = self.plan.clone();
        // SAFETY: only system calls are made, on memory prepared before.
        unsafe {
            c.pre_exec(move || become_builder(&plan));
        }
    }

    pub fn collect_outputs(
        &self,
        store: &Store,
        outputs: &[&StorePath],
        dests: &[PathBuf],
    ) -> Result<()> {
        for (p, real) in outputs.iter().zip(dests) {
            let inside = self.root.join(store.dir.print(p).trim_start_matches('/'));
            if inside.symlink_metadata().is_ok() {
                // An output that was valid before the build stays.
                if real.symlink_metadata().is_ok() {
                    continue;
                }
                fs::rename(&inside, real).map_err(io_err("moving output", &inside))?;
            }
        }
        Ok(())
    }

    /// The mounts live only in the build's mount namespace, which is gone
    /// once its processes are, so only empty mount points remain here.
    pub fn cleanup(&self) -> Result<()> {
        fsutil::remove_all(&self.root)
    }
}

/// Sets the process personality like Nix: 32-bit for `i686-linux` builds
/// on x86_64 and for 32-bit ARM builds, so `uname` reports the build's
/// machine, and without address space randomisation, for determinism.
/// Runs after the sandbox is entered, right before `exec`.
pub(crate) fn set_personality(c: &mut Command, platform: &str) {
    // From <sys/personality.h>.
    const PER_LINUX32: libc::c_ulong = 0x0008;
    const ADDR_NO_RANDOMIZE: libc::c_ulong = 0x0040000;
    let linux32 = (platform == "i686-linux" && std::env::consts::ARCH == "x86_64")
        || matches!(platform, "armv7l-linux" | "armv6l-linux" | "armv5tel-linux");
    // SAFETY: personality is a plain system call.
    unsafe {
        c.pre_exec(move || {
            if linux32 && libc::personality(PER_LINUX32) == -1 {
                return Err(fail(b"setting the 32-bit personality", None));
            }
            let cur = libc::personality(0xffff_ffff);
            if cur != -1 {
                libc::personality(cur as libc::c_ulong | ADDR_NO_RANDOMIZE);
            }
            Ok(())
        });
    }
}

/// Writes `msg`, `arg` and the current `errno` to stderr (the build log)
/// without allocating, and returns the error.
fn fail(msg: &[u8], arg: Option<&CString>) -> io::Error {
    let err = io::Error::last_os_error();
    let mut buf = [0u8; 12];
    let mut n = err.raw_os_error().unwrap_or(0).unsigned_abs();
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let put = |b: &[u8]| {
        // SAFETY: writes a valid buffer to fd 2; failure is ignored.
        unsafe { libc::write(2, b.as_ptr().cast(), b.len()) };
    };
    put(b"cranix: preparing the builder: ");
    put(msg);
    if let Some(a) = arg {
        put(b" '");
        put(a.as_bytes());
        put(b"'");
    }
    put(b": errno ");
    put(&buf[i..]);
    put(b"\n");
    err
}

pub(super) fn check(r: libc::c_int, msg: &[u8], arg: Option<&CString>) -> io::Result<()> {
    if r == -1 { Err(fail(msg, arg)) } else { Ok(()) }
}

/// Writes `data` to the NUL-terminated `path`, leaving `errno` set on
/// failure.
fn write_proc(path: &[u8], data: &[u8]) -> bool {
    // SAFETY: `path` is NUL-terminated and `data` a valid buffer; errno is
    // restored after close.
    unsafe {
        let fd = libc::open(path.as_ptr().cast(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd == -1 {
            return false;
        }
        let ok = libc::write(fd, data.as_ptr().cast(), data.len()) == data.len() as isize;
        let errno = *libc::__errno_location();
        libc::close(fd);
        *libc::__errno_location() = errno;
        ok
    }
}

fn write_map(path: &[u8], data: &[u8]) -> io::Result<()> {
    if write_proc(path, data) {
        Ok(())
    } else {
        Err(fail(&path[..path.len() - 1], None))
    }
}

/// Writes the NUL-terminated path `/proc/<pid>/<file>` into `buf` without
/// allocating and returns it.
fn proc_path<'a>(buf: &'a mut [u8; 64], pid: libc::pid_t, file: &[u8]) -> &'a [u8] {
    let mut digits = [0u8; 12];
    let mut n = pid.unsigned_abs();
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    let mut len = 0;
    for part in [b"/proc/".as_slice(), &digits[i..], b"/", file, b"\0"] {
        buf[len..len + part.len()].copy_from_slice(part);
        len += part.len();
    }
    &buf[..len]
}

/// Writes the ID maps of the user namespace of `pid` from the parent
/// namespace, once one byte arrives on `ready`. Runs in a helper forked as
/// root before `pid` unshares, and exits with 0 or the `errno` of the
/// failure.
unsafe fn map_from_outside(plan: &Plan, pid: libc::pid_t, ready: libc::c_int) -> ! {
    // SAFETY: called only in a forked child before exec, where these
    // async-signal-safe libc calls act on the child alone.
    unsafe {
        let mut byte = 0u8;
        let mut buf = [0u8; 64];
        let ok = libc::read(ready, (&raw mut byte).cast(), 1) == 1
            && (!plan.deny_setgroups
                || write_proc(proc_path(&mut buf, pid, b"setgroups"), b"deny"))
            && write_proc(proc_path(&mut buf, pid, b"uid_map"), &plan.uid_map)
            && write_proc(proc_path(&mut buf, pid, b"gid_map"), &plan.gid_map);
        let errno = *libc::__errno_location();
        libc::_exit(match (ok, errno) {
            (true, _) => 0,
            (false, 1..=255) => errno,
            (false, _) => libc::EPERM,
        })
    }
}

/// Creates the namespaces as root, where a helper in the parent namespace
/// maps the sandbox's identity to the build user, as Nix does: only a
/// process with `CAP_SETUID` there may map a uid other than its own.
unsafe fn unshare_as_root(plan: &Plan) -> io::Result<()> {
    // SAFETY: called only in the forked child before exec, where these
    // async-signal-safe libc calls act on the child alone.
    unsafe {
        // Setgroups may be denied inside, so root's groups go first.
        check(
            libc::setgroups(0, std::ptr::null()),
            b"dropping supplementary groups",
            None,
        )?;
        if plan.unshare_flags & libc::CLONE_NEWUSER == 0 {
            return check(
                libc::unshare(plan.unshare_flags),
                b"creating namespaces",
                None,
            );
        }
        let mut fds = [0; 2];
        check(
            libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC),
            b"creating a pipe",
            None,
        )?;
        let me = libc::getpid();
        let helper = libc::fork();
        if helper == 0 {
            libc::close(fds[1]);
            map_from_outside(plan, me, fds[0]);
        }
        let fork_errno = *libc::__errno_location();
        libc::close(fds[0]);
        if helper == -1 {
            libc::close(fds[1]);
            *libc::__errno_location() = fork_errno;
            return Err(fail(b"forking the ID map helper", None));
        }
        // When unsharing fails, closing the pipe without a byte makes the
        // helper exit without writing.
        let r = libc::unshare(plan.unshare_flags);
        let unshare_errno = *libc::__errno_location();
        if r == 0 {
            libc::write(fds[1], b"x".as_ptr().cast(), 1);
        }
        libc::close(fds[1]);
        let mut status = 0;
        while libc::waitpid(helper, &mut status, 0) == -1 {
            if *libc::__errno_location() != libc::EINTR {
                return Err(fail(b"waiting for the ID map helper", None));
            }
        }
        if r != 0 {
            *libc::__errno_location() = unshare_errno;
            return Err(fail(b"creating namespaces", None));
        }
        if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
            *libc::__errno_location() = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                libc::EINTR
            };
            return Err(fail(b"writing the ID maps", None));
        }
        Ok(())
    }
}

/// Enters the namespaces and the chroot. Runs in the forked child; the
/// builder is exec'd in a grandchild that is PID 1 of the new PID
/// namespace, while the child waits for it and passes on its status.
fn enter(plan: &Plan) -> io::Result<()> {
    // SAFETY: plain system calls on buffers owned by `plan`.
    unsafe {
        if plan.as_root {
            unshare_as_root(plan)?;
        } else {
            // A process that dropped root is non-dumpable, which leaves
            // its /proc/self files to root, so it could not write the maps
            // below.
            check(
                libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0),
                b"making the builder dumpable",
                None,
            )?;
            check(
                libc::unshare(plan.unshare_flags),
                b"creating namespaces",
                None,
            )?;
            write_map(b"/proc/self/setgroups\0", b"deny")?;
            write_map(b"/proc/self/uid_map\0", &plan.uid_map)?;
            write_map(b"/proc/self/gid_map\0", &plan.gid_map)?;
        }

        let pid = libc::fork();
        check(pid, b"forking", None)?;
        if pid > 0 {
            relay(pid);
        }

        // Dies with the relaying parent, which takes the whole PID
        // namespace down when the build is killed.
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
        setup_root(plan)?;
        if plan.as_root {
            become_builder(plan)?;
        }
        Ok(())
    }
}

/// Takes the sandbox's identity. This comes after the mounts, as in Nix: the
/// store may be below a directory that only root can enter.
unsafe fn become_builder(plan: &Plan) -> io::Result<()> {
    // SAFETY: called only in the forked child before exec, where these
    // async-signal-safe libc calls act on the child alone.
    unsafe {
        check(
            libc::setresgid(plan.gid, plan.gid, plan.gid),
            b"setting the group ID",
            None,
        )?;
        check(
            libc::setresuid(plan.uid, plan.uid, plan.uid),
            b"setting the user ID",
            None,
        )?;
        // Changing the uid made the process non-dumpable, which leaves its
        // /proc files to a user the namespace does not map.
        check(
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0),
            b"making the builder dumpable",
            None,
        )?;
        // It is lost with the user as well.
        check(
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL),
            b"tying the builder to its parent",
            None,
        )
    }
}

/// Takes the sandbox's identity. This comes after the mounts, as in Nix: the
/// store may be below a directory that only root can enter.
unsafe fn become_builder(plan: &Plan) -> io::Result<()> {
    // SAFETY: called only in the forked child before exec, where these
    // async-signal-safe libc calls act on the child alone.
    unsafe {
        check(
            libc::setresgid(plan.gid, plan.gid, plan.gid),
            b"setting the group ID",
            None,
        )?;
        check(
            libc::setresuid(plan.uid, plan.uid, plan.uid),
            b"setting the user ID",
            None,
        )?;
        // Changing the uid made the process non-dumpable, which leaves its
        // /proc files to a user the namespace does not map.
        check(
            libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0),
            b"making the builder dumpable",
            None,
        )?;
        // It is lost with the user as well.
        check(
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL),
            b"tying the builder to its parent",
            None,
        )
    }
}

/// Waits for the builder and exits like it. Closes every descriptor first
/// so `spawn` returns once the builder has been exec'd and the log pipes
/// close when the build's processes are gone.
unsafe fn relay(pid: libc::pid_t) -> ! {
    // SAFETY: called only in the forked child before exec, where these
    // async-signal-safe libc calls act on the child alone.
    unsafe {
        if libc::syscall(libc::SYS_close_range, 0u32, u32::MAX, 0u32) != 0 {
            for fd in 0..1024 {
                libc::close(fd);
            }
        }
        let mut status = 0;
        while libc::waitpid(pid, &mut status, 0) == -1 {
            if *libc::__errno_location() != libc::EINTR {
                libc::_exit(1);
            }
        }
        if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            libc::signal(sig, libc::SIG_DFL);
            libc::kill(libc::getpid(), sig);
            libc::_exit(128 + sig);
        }
        libc::_exit(libc::WEXITSTATUS(status))
    }
}

unsafe fn setup_root(plan: &Plan) -> io::Result<()> {
    // SAFETY: called only in the forked child before exec, where these
    // async-signal-safe libc calls act on the child alone.
    unsafe {
        let null = std::ptr::null::<libc::c_char>();
        // Keep the mounts below from propagating back to the host.
        check(
            libc::mount(
                null,
                c"/".as_ptr(),
                null,
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ),
            b"making / private",
            None,
        )?;
        // pivot_root needs the new root to be a mount point.
        check(
            libc::mount(
                plan.root.as_ptr(),
                plan.root.as_ptr(),
                null,
                libc::MS_BIND,
                std::ptr::null(),
            ),
            b"bind-mounting the chroot onto itself",
            Some(&plan.root),
        )?;
        for b in &plan.binds {
            check(
                libc::mount(
                    b.source.as_ptr(),
                    b.target.as_ptr(),
                    null,
                    libc::MS_BIND | libc::MS_REC,
                    std::ptr::null(),
                ),
                b"bind-mounting",
                Some(&b.source),
            )?;
            if let Some(flags) = b.read_only {
                check(
                    libc::mount(null, b.target.as_ptr(), null, flags, std::ptr::null()),
                    b"making read-only",
                    Some(&b.source),
                )?;
            }
        }
        check(
            libc::mount(
                c"none".as_ptr(),
                plan.proc_dir.as_ptr(),
                c"proc".as_ptr(),
                0,
                std::ptr::null(),
            ),
            b"mounting /proc",
            None,
        )?;
        if let Some(d) = &plan.cgroup_dir {
            check(
                libc::mount(
                    c"none".as_ptr(),
                    d.as_ptr(),
                    c"cgroup2".as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    std::ptr::null(),
                ),
                b"mounting /sys/fs/cgroup",
                None,
            )?;
        }
        if let Some(d) = &plan.shm_dir {
            check(
                libc::mount(
                    c"none".as_ptr(),
                    d.as_ptr(),
                    c"tmpfs".as_ptr(),
                    0,
                    plan.shm_options.as_ptr().cast(),
                ),
                b"mounting /dev/shm",
                None,
            )?;
        }
        if let Some(d) = &plan.pts_dir {
            check(
                libc::mount(
                    c"none".as_ptr(),
                    d.as_ptr(),
                    c"devpts".as_ptr(),
                    0,
                    c"newinstance,mode=0620,ptmxmode=0666".as_ptr().cast(),
                ),
                b"mounting /dev/pts",
                None,
            )?;
        }

        check(
            libc::sethostname(c"localhost".as_ptr(), 9),
            b"setting the host name",
            None,
        )?;
        check(
            libc::setdomainname(c"(none)".as_ptr(), 6),
            b"setting the domain name",
            None,
        )?;

        if plan.private_network {
            // The new network namespace has only a loopback device, down.
            let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            check(fd, b"creating a socket", None)?;
            let mut ifr: libc::ifreq = std::mem::zeroed();
            ifr.ifr_name[0] = b'l' as libc::c_char;
            ifr.ifr_name[1] = b'o' as libc::c_char;
            ifr.ifr_ifru.ifru_flags =
                (libc::IFF_UP | libc::IFF_LOOPBACK | libc::IFF_RUNNING) as libc::c_short;
            let r = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &ifr);
            libc::close(fd);
            check(r, b"bringing up the loopback interface", None)?;
        }

        check(
            libc::chdir(plan.root.as_ptr()),
            b"entering the chroot",
            Some(&plan.root),
        )?;
        check(
            libc::mkdir(c"real-root".as_ptr(), 0o500),
            b"creating real-root",
            None,
        )?;
        check(
            libc::syscall(libc::SYS_pivot_root, c".".as_ptr(), c"real-root".as_ptr())
                as libc::c_int,
            b"pivot_root",
            Some(&plan.root),
        )?;
        check(libc::chroot(c".".as_ptr()), b"chroot", None)?;
        check(
            libc::umount2(c"real-root".as_ptr(), libc::MNT_DETACH),
            b"unmounting the host root",
            None,
        )?;
        check(
            libc::rmdir(c"real-root".as_ptr()),
            b"removing real-root",
            None,
        )?;
        check(
            libc::chdir(plan.build_dir.as_ptr()),
            b"entering the build directory",
            Some(&plan.build_dir),
        )?;
        Ok(())
    }
}

/// The namespaces that builds can have here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Support {
    None,
    /// All but user namespaces, which the kernel refuses in a chroot, such
    /// as that of `nixos-enter`. Only root has them, and the builder is then
    /// the build user inside as well, as in Nix.
    WithoutUsers,
    Full,
}

/// What this machine supports, probed once per process.
pub(crate) fn support() -> Support {
    static SUPPORT: std::sync::OnceLock<Support> = std::sync::OnceLock::new();
    *SUPPORT.get_or_init(|| {
        // SAFETY: geteuid cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        match () {
            _ if probe(true) => Support::Full,
            _ if root && probe(false) => Support::WithoutUsers,
            _ => Support::None,
        }
    })
}

/// Whether `pivot_root` works in this mount namespace, which it does not in
/// a chroot below a shared mount. It is tried on a new file system over
/// `/dev`.
unsafe fn can_pivot() -> bool {
    // SAFETY: called only in the forked child of the probe, in a mount
    // namespace of its own.
    unsafe {
        libc::mount(
            c"none".as_ptr(),
            c"/dev".as_ptr(),
            c"tmpfs".as_ptr(),
            0,
            std::ptr::null(),
        ) == 0
            && libc::mkdir(c"/dev/old".as_ptr(), 0o700) == 0
            && libc::syscall(libc::SYS_pivot_root, c"/dev".as_ptr(), c"/dev/old".as_ptr()) == 0
    }
}

/// Whether the namespaces a build needs can be created and entered here,
/// with a user namespace around them if `users`. Some kernels allow creating
/// an unprivileged user namespace but deny writing its ID maps, as Ubuntu's
/// AppArmor policy does, so the probe goes as far as a mount.
fn probe(users: bool) -> bool {
    let flags = if users { libc::CLONE_NEWUSER } else { 0 }
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWNET;
    // SAFETY: getuid and getgid cannot fail.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let uid_map = format!("{SANDBOX_UID} {uid} 1");
    let gid_map = format!("{SANDBOX_GID} {gid} 1");
    // SAFETY: the child only makes system calls on memory prepared before
    // the fork, then exits.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let ok = libc::unshare(flags) == 0
                && (!users
                    || write_proc(b"/proc/self/setgroups\0", b"deny")
                        && write_proc(b"/proc/self/uid_map\0", uid_map.as_bytes())
                        && write_proc(b"/proc/self/gid_map\0", gid_map.as_bytes()))
                && libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) == 0
                && (users || can_pivot());
            libc::_exit(if ok { 0 } else { 1 });
        }
        if pid < 0 {
            return false;
        }
        let mut status = 0;
        while libc::waitpid(pid, &mut status, 0) == -1 {
            if *libc::__errno_location() != libc::EINTR {
                return false;
            }
        }
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
    }
}

/// A seccomp filter like Nix's (`filter-syscalls`): creating setuid or
/// setgid files fails with `EPERM`, and setting, reading or listing extended attributes, which
/// could carry ACLs or file capabilities, with `ENOTSUP`. Covers the native
/// system call ABI and the other ones the kernel also accepts (i386 and x32
/// on x86_64, ARM on aarch64, RV32 on riscv64, 32-bit PowerPC on powerpc64
/// and powerpc64le, s390 on s390x, n32 and o32 on mips64); other
/// architectures pass unfiltered.
pub(crate) struct SyscallFilter(Vec<libc::sock_filter>);

/// One system call ABI: its audit architecture, the `chmod`-like calls with
/// the index of their mode argument, and the `setxattr`-, `getxattr`- and
/// `listxattr`-like calls, which Nix 2.35 fails with `ENOTSUP`.
struct Abi {
    arch: u32,
    chmods: &'static [(u32, u32)],
    xattrs: &'static [u32],
}

pub(super) const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub(super) const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub(super) const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub(super) const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
// EM_RISCV, EM_PPC64 and EM_PPC with the 64-bit and little-endian flags of
// include/uapi/linux/audit.h. A 32-bit task on a powerpc64le kernel reports
// AUDIT_ARCH_PPC (arch/powerpc/include/asm/syscall.h).
pub(super) const AUDIT_ARCH_RISCV64: u32 = 0xC000_00F3;
const AUDIT_ARCH_RISCV32: u32 = 0x4000_00F3;
const AUDIT_ARCH_PPC64LE: u32 = 0xC000_0015;
const AUDIT_ARCH_PPC: u32 = 0x0000_0014;
// EM_PPC64, EM_S390, EM_MIPS and EM_LOONGARCH with the flags of
// include/uapi/linux/audit.h. syscall_get_arch in arch/*/include/asm/syscall.h
// reports AUDIT_ARCH_PPC for a 32-bit task on a powerpc64 kernel,
// AUDIT_ARCH_S390 for a 31-bit task on an s390x kernel (up to Linux 6.12),
// and on mips64 the 64-bit flag for n64 and n32 tasks, the n32 convention
// flag for n32 tasks and the little-endian flag on a little-endian kernel.
const AUDIT_ARCH_PPC64: u32 = 0x8000_0015;
const AUDIT_ARCH_S390X: u32 = 0x8000_0016;
const AUDIT_ARCH_S390: u32 = 0x0000_0016;
const AUDIT_ARCH_MIPS64: u32 = 0x8000_0008;
const AUDIT_ARCH_MIPS64N32: u32 = 0xA000_0008;
const AUDIT_ARCH_MIPS: u32 = 0x0000_0008;
const AUDIT_ARCH_MIPSEL64: u32 = 0xC000_0008;
const AUDIT_ARCH_MIPSEL64N32: u32 = 0xE000_0008;
const AUDIT_ARCH_MIPSEL: u32 = 0x4000_0008;
const AUDIT_ARCH_LOONGARCH64: u32 = 0xC000_0102;
/// Set in the numbers of x32 system calls, which share x86_64's arch.
pub(super) const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const X86_64: Abi = Abi {
    arch: AUDIT_ARCH_X86_64,
    chmods: &[(90, 1), (91, 1), (268, 2), (452, 2)],
    xattrs: &[188, 189, 190, 191, 192, 193, 194, 195, 196],
};
const I386_OR_ARM: [Abi; 2] = [
    Abi {
        arch: AUDIT_ARCH_I386,
        chmods: &[(15, 1), (94, 1), (306, 2), (452, 2)],
        xattrs: &[226, 227, 228, 229, 230, 231, 232, 233, 234],
    },
    Abi {
        arch: AUDIT_ARCH_ARM,
        chmods: &[(15, 1), (94, 1), (333, 2), (452, 2)],
        xattrs: &[226, 227, 228, 229, 230, 231, 232, 233, 234],
    },
];
const AARCH64: Abi = Abi {
    arch: AUDIT_ARCH_AARCH64,
    chmods: &[(52, 1), (53, 2), (452, 2)],
    xattrs: &[5, 6, 7, 8, 9, 10, 11, 12, 13],
};
/// RISC-V uses the numbers of include/uapi/asm-generic/unistd.h, as aarch64
/// does, for both of its ABIs.
const RISCV: [Abi; 2] = [
    Abi {
        arch: AUDIT_ARCH_RISCV64,
        chmods: &[(52, 1), (53, 2), (452, 2)],
        xattrs: &[5, 6, 7, 8, 9, 10, 11, 12, 13],
    },
    Abi {
        arch: AUDIT_ARCH_RISCV32,
        chmods: &[(52, 1), (53, 2), (452, 2)],
        xattrs: &[5, 6, 7, 8, 9, 10, 11, 12, 13],
    },
];
/// The numbers of arch/powerpc/kernel/syscalls/syscall.tbl, which the
/// 64-bit and 32-bit ABIs share.
const POWERPC: [Abi; 2] = [
    Abi {
        arch: AUDIT_ARCH_PPC64LE,
        chmods: &[(15, 1), (94, 1), (297, 2), (452, 2)],
        xattrs: &[209, 210, 211, 212, 213, 214, 215, 216, 217],
    },
    Abi {
        arch: AUDIT_ARCH_PPC,
        chmods: &[(15, 1), (94, 1), (297, 2), (452, 2)],
        xattrs: &[209, 210, 211, 212, 213, 214, 215, 216, 217],
    },
];
/// Big-endian powerpc64 shares the numbers of powerpc64le.
const POWERPC64: Abi = Abi {
    arch: AUDIT_ARCH_PPC64,
    ..POWERPC[0]
};
/// The numbers of the s390x and s390 columns of libseccomp's
/// src/syscalls.csv, which the two ABIs share.
const S390: [Abi; 2] = [
    Abi {
        arch: AUDIT_ARCH_S390X,
        chmods: &[(15, 1), (94, 1), (299, 2), (452, 2)],
        xattrs: &[224, 225, 226, 227, 228, 229, 230, 231, 232],
    },
    Abi {
        arch: AUDIT_ARCH_S390,
        chmods: &[(15, 1), (94, 1), (299, 2), (452, 2)],
        xattrs: &[224, 225, 226, 227, 228, 229, 230, 231, 232],
    },
];
/// The mips64, mips64n32 and mips columns of libseccomp's src/syscalls.csv
/// plus the base of each ABI (5000 for n64 in arch-mips64.c, 6000 for n32
/// in arch-mips64n32.c, 4000 for o32 in arch-mips.c), in the order n64,
/// n32, o32 for a big-endian kernel and then for a little-endian one.
const MIPS: [Abi; 6] = [
    Abi {
        arch: AUDIT_ARCH_MIPS64,
        chmods: MIPS_N64_CHMODS,
        xattrs: MIPS_N64_XATTRS,
    },
    Abi {
        arch: AUDIT_ARCH_MIPS64N32,
        chmods: MIPS_N32_CHMODS,
        xattrs: MIPS_N32_XATTRS,
    },
    Abi {
        arch: AUDIT_ARCH_MIPS,
        chmods: MIPS_O32_CHMODS,
        xattrs: MIPS_O32_XATTRS,
    },
    Abi {
        arch: AUDIT_ARCH_MIPSEL64,
        chmods: MIPS_N64_CHMODS,
        xattrs: MIPS_N64_XATTRS,
    },
    Abi {
        arch: AUDIT_ARCH_MIPSEL64N32,
        chmods: MIPS_N32_CHMODS,
        xattrs: MIPS_N32_XATTRS,
    },
    Abi {
        arch: AUDIT_ARCH_MIPSEL,
        chmods: MIPS_O32_CHMODS,
        xattrs: MIPS_O32_XATTRS,
    },
];
const MIPS_N64_CHMODS: &[(u32, u32)] = &[(5088, 1), (5089, 1), (5258, 2), (5452, 2)];
const MIPS_N64_XATTRS: &[u32] = &[5180, 5181, 5182, 5183, 5184, 5185, 5186, 5187, 5188];
const MIPS_N32_CHMODS: &[(u32, u32)] = &[(6088, 1), (6089, 1), (6262, 2), (6452, 2)];
const MIPS_N32_XATTRS: &[u32] = &[6180, 6181, 6182, 6183, 6184, 6185, 6186, 6187, 6188];
const MIPS_O32_CHMODS: &[(u32, u32)] = &[(4015, 1), (4094, 1), (4299, 2), (4452, 2)];
const MIPS_O32_XATTRS: &[u32] = &[4224, 4225, 4226, 4227, 4228, 4229, 4230, 4231, 4232];
/// LoongArch uses the numbers of scripts/syscall.tbl of the kernel, as
/// aarch64 does.
const LOONGARCH64: Abi = Abi {
    arch: AUDIT_ARCH_LOONGARCH64,
    ..AARCH64
};

pub(super) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub(super) const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

#[derive(Clone, Copy)]
pub(super) enum Target {
    Next,
    Label(usize),
}

pub(super) enum Ins {
    Load(u32),
    Jump(u16, u32, Target, Target),
    Ret(u32),
    Label(usize),
}

impl SyscallFilter {
    pub fn new() -> SyscallFilter {
        SyscallFilter::for_arch(host_arch())
    }

    /// The filter for the ABIs of `arch`, named as by `host_arch`.
    fn for_arch(arch: &str) -> SyscallFilter {
        let abis: Vec<&Abi> = match arch {
            "x86_64" => vec![&X86_64, &I386_OR_ARM[0]],
            "aarch64" => vec![&AARCH64, &I386_OR_ARM[1]],
            "x86" => vec![&I386_OR_ARM[0]],
            "arm" => vec![&I386_OR_ARM[1]],
            "riscv64" => vec![&RISCV[0], &RISCV[1]],
            "powerpc64le" => vec![&POWERPC[0], &POWERPC[1]],
            "powerpc64" => vec![&POWERPC64, &POWERPC[1]],
            "powerpc" => vec![&POWERPC[1]],
            "s390x" => vec![&S390[0], &S390[1]],
            "mips64" => vec![&MIPS[0], &MIPS[1], &MIPS[2]],
            "mips64el" => vec![&MIPS[3], &MIPS[4], &MIPS[5]],
            "mips" => vec![&MIPS[2]],
            "mipsel" => vec![&MIPS[5]],
            "loongarch64" => vec![&LOONGARCH64],
            _ => Vec::new(),
        };
        // struct seccomp_data holds the arguments as 64-bit values in the
        // byte order of the kernel, so on a big-endian one the low half of
        // an argument starts 4 bytes in.
        let low_half = match arch {
            "powerpc64" | "powerpc" | "s390x" | "mips64" | "mips" => 4,
            _ => 0,
        };
        const ALLOW: usize = 0;
        const EPERM: usize = 1;
        const ENOTSUP: usize = 2;
        const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
        const JSET: u16 = (libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K) as u16;
        const JGE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
        let mut label = 3;
        let mut fresh = || {
            label += 1;
            label
        };
        let mut p = vec![Ins::Load(4)];
        let sections: Vec<usize> = abis.iter().map(|_| fresh()).collect();
        for (abi, l) in abis.iter().zip(&sections) {
            p.push(Ins::Jump(JEQ, abi.arch, Target::Label(*l), Target::Next));
        }
        p.push(Ins::Ret(SECCOMP_RET_ALLOW));
        for (abi, l) in abis.iter().zip(&sections) {
            p.push(Ins::Label(*l));
            p.push(Ins::Load(0));
            if abi.arch == AUDIT_ARCH_X86_64 {
                // x32 has its own numbers, so it is refused outright.
                let x32 = fresh();
                let next = fresh();
                p.push(Ins::Jump(
                    JGE,
                    X32_SYSCALL_BIT,
                    Target::Label(x32),
                    Target::Label(next),
                ));
                p.push(Ins::Label(x32));
                p.push(Ins::Ret(SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
                p.push(Ins::Label(next));
            }
            for (nr, arg) in abi.chmods {
                let check = fresh();
                let next = fresh();
                p.push(Ins::Load(0));
                p.push(Ins::Jump(
                    JEQ,
                    *nr,
                    Target::Label(check),
                    Target::Label(next),
                ));
                p.push(Ins::Label(check));
                p.push(Ins::Load(16 + 8 * arg + low_half));
                let bits = libc::S_ISUID | libc::S_ISGID;
                p.push(Ins::Jump(
                    JSET,
                    bits,
                    Target::Label(EPERM),
                    Target::Label(ALLOW),
                ));
                p.push(Ins::Label(next));
            }
            p.push(Ins::Load(0));
            for nr in abi.xattrs {
                p.push(Ins::Jump(JEQ, *nr, Target::Label(ENOTSUP), Target::Next));
            }
            p.push(Ins::Ret(SECCOMP_RET_ALLOW));
        }
        p.push(Ins::Label(ALLOW));
        p.push(Ins::Ret(SECCOMP_RET_ALLOW));
        p.push(Ins::Label(EPERM));
        p.push(Ins::Ret(SECCOMP_RET_ERRNO | libc::EPERM as u32));
        p.push(Ins::Label(ENOTSUP));
        p.push(Ins::Ret(SECCOMP_RET_ERRNO | libc::ENOTSUP as u32));
        SyscallFilter(assemble(&p))
    }

    /// Sets `no_new_privs` if asked to and installs the filter. Runs in
    /// the forked child just before `exec`, on memory the parent prepared.
    /// Without `no_new_privs`, the kernel installs the filter only for a
    /// process with `CAP_SYS_ADMIN` in its user namespace.
    pub fn install(&self, no_new_privs: bool) -> io::Result<()> {
        let prog = libc::sock_fprog {
            len: self.0.len() as u16,
            filter: self.0.as_ptr() as *mut libc::sock_filter,
        };
        // SAFETY: prctl with a filter program that outlives the call.
        unsafe {
            if no_new_privs {
                check(
                    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
                    b"setting no_new_privs",
                    None,
                )?;
            }
            check(
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    &prog as *const libc::sock_fprog,
                ),
                b"installing the seccomp filter",
                None,
            )
        }
    }
}

/// The architecture of the host as in `std::env::consts::ARCH`, with
/// `powerpc64le`, `mips64el` and `mipsel` for the little-endian variants,
/// whose system call ABIs differ in byte order and audit architecture. The
/// MIPS release 6 architectures share the system call ABIs of the earlier
/// releases and take their names.
pub(super) fn host_arch() -> &'static str {
    let little = cfg!(target_endian = "little");
    match std::env::consts::ARCH {
        "powerpc64" if little => "powerpc64le",
        "mips64" | "mips64r6" if little => "mips64el",
        "mips64r6" => "mips64",
        "mips" | "mips32r6" if little => "mipsel",
        "mips32r6" => "mips",
        arch => arch,
    }
}

/// Resolves the labels of `p` into a BPF program.
pub(super) fn assemble(p: &[Ins]) -> Vec<libc::sock_filter> {
    let mut at = std::collections::HashMap::new();
    let mut n = 0;
    for i in p {
        match i {
            Ins::Label(l) => {
                at.insert(*l, n);
            }
            _ => n += 1,
        }
    }
    let mut out = Vec::new();
    for i in p {
        let pos = out.len();
        let rel = |t: Target| -> u8 {
            match t {
                Target::Next => 0,
                Target::Label(l) => {
                    let d = at[&l] - pos - 1;
                    u8::try_from(d).expect("seccomp filter jump too far")
                }
            }
        };
        out.push(match i {
            Ins::Label(_) => continue,
            Ins::Load(off) => libc::sock_filter {
                code: (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16,
                jt: 0,
                jf: 0,
                k: *off,
            },
            Ins::Jump(code, k, t, f) => libc::sock_filter {
                code: *code,
                jt: rel(*t),
                jf: rel(*f),
                k: *k,
            },
            Ins::Ret(k) => libc::sock_filter {
                code: (libc::BPF_RET | libc::BPF_K) as u16,
                jt: 0,
                jf: 0,
                k: *k,
            },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_paths() {
        let mut buf = [0u8; 64];
        assert_eq!(proc_path(&mut buf, 1, b"uid_map"), b"/proc/1/uid_map\0");
        assert_eq!(
            proc_path(&mut buf, 4194304, b"setgroups"),
            b"/proc/4194304/setgroups\0"
        );
    }

    /// Runs the filter on one system call, as a kernel of the given byte
    /// order would: `struct seccomp_data` is in the kernel's byte order.
    fn run(f: &SyscallFilter, big_endian: bool, arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let u32_bytes = |v: u32| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u64_bytes = |v: u64| {
            if big_endian {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let mut data = Vec::new();
        data.extend(u32_bytes(nr));
        data.extend(u32_bytes(arch));
        data.extend(u64_bytes(0));
        for a in args {
            data.extend(u64_bytes(a));
        }
        let (mut pc, mut acc) = (0usize, 0u32);
        loop {
            let i = &f.0[pc];
            let code = i.code as u32;
            pc += 1;
            if code == libc::BPF_LD | libc::BPF_W | libc::BPF_ABS {
                let o = i.k as usize;
                let word = data[o..o + 4].try_into().unwrap();
                acc = if big_endian {
                    u32::from_be_bytes(word)
                } else {
                    u32::from_le_bytes(word)
                };
            } else if code == libc::BPF_RET | libc::BPF_K {
                return i.k;
            } else {
                let taken = match code & 0xf0 {
                    c if c == libc::BPF_JEQ => acc == i.k,
                    c if c == libc::BPF_JGE => acc >= i.k,
                    c if c == libc::BPF_JSET => acc & i.k != 0,
                    _ => panic!("unexpected instruction {code:#x}"),
                };
                pc += if taken { i.jt } else { i.jf } as usize;
            }
        }
    }

    /// One ABI a filter covers: its audit architecture, its `fchmodat`
    /// system call, its `setxattr` and a system call that passes.
    struct Case {
        arch: u32,
        fchmodat: u32,
        setxattr: u32,
        other: u32,
    }

    const X86_64_CASE: Case = Case {
        arch: AUDIT_ARCH_X86_64,
        fchmodat: 268,
        setxattr: 188,
        other: 0,
    };
    const I386_CASE: Case = Case {
        arch: AUDIT_ARCH_I386,
        fchmodat: 306,
        setxattr: 226,
        other: 3,
    };
    const AARCH64_CASE: Case = Case {
        arch: AUDIT_ARCH_AARCH64,
        fchmodat: 53,
        setxattr: 5,
        other: 63,
    };
    const ARM_CASE: Case = Case {
        arch: AUDIT_ARCH_ARM,
        fchmodat: 333,
        setxattr: 226,
        other: 3,
    };

    const RISCV64_CASE: Case = Case {
        arch: AUDIT_ARCH_RISCV64,
        fchmodat: 53,
        setxattr: 5,
        other: 63,
    };
    const RISCV32_CASE: Case = Case {
        arch: AUDIT_ARCH_RISCV32,
        fchmodat: 53,
        setxattr: 5,
        other: 63,
    };
    const PPC64LE_CASE: Case = Case {
        arch: AUDIT_ARCH_PPC64LE,
        fchmodat: 297,
        setxattr: 209,
        other: 3,
    };
    const PPC_CASE: Case = Case {
        arch: AUDIT_ARCH_PPC,
        fchmodat: 297,
        setxattr: 209,
        other: 3,
    };
    const PPC64_CASE: Case = Case {
        arch: AUDIT_ARCH_PPC64,
        fchmodat: 297,
        setxattr: 209,
        other: 3,
    };
    const S390X_CASE: Case = Case {
        arch: AUDIT_ARCH_S390X,
        fchmodat: 299,
        setxattr: 224,
        other: 3,
    };
    const S390_CASE: Case = Case {
        arch: AUDIT_ARCH_S390,
        fchmodat: 299,
        setxattr: 224,
        other: 3,
    };
    const MIPS64_CASE: Case = Case {
        arch: AUDIT_ARCH_MIPS64,
        fchmodat: 5258,
        setxattr: 5180,
        other: 5000,
    };
    const MIPS64N32_CASE: Case = Case {
        arch: AUDIT_ARCH_MIPS64N32,
        fchmodat: 6262,
        setxattr: 6180,
        other: 6000,
    };
    const MIPS_CASE: Case = Case {
        arch: AUDIT_ARCH_MIPS,
        fchmodat: 4299,
        setxattr: 4224,
        other: 4003,
    };
    const MIPSEL64_CASE: Case = Case {
        arch: AUDIT_ARCH_MIPSEL64,
        ..MIPS64_CASE
    };
    const MIPSEL64N32_CASE: Case = Case {
        arch: AUDIT_ARCH_MIPSEL64N32,
        ..MIPS64N32_CASE
    };
    const MIPSEL_CASE: Case = Case {
        arch: AUDIT_ARCH_MIPSEL,
        ..MIPS_CASE
    };
    const LOONGARCH64_CASE: Case = Case {
        arch: AUDIT_ARCH_LOONGARCH64,
        fchmodat: 53,
        setxattr: 5,
        other: 63,
    };

    /// Every architecture the filter supports, whether its kernel is
    /// big-endian, and the ABIs it covers.
    const ARCHES: &[(&str, bool, &[Case])] = &[
        ("x86_64", false, &[X86_64_CASE, I386_CASE]),
        ("x86", false, &[I386_CASE]),
        ("aarch64", false, &[AARCH64_CASE, ARM_CASE]),
        ("arm", false, &[ARM_CASE]),
        ("riscv64", false, &[RISCV64_CASE, RISCV32_CASE]),
        ("powerpc64le", false, &[PPC64LE_CASE, PPC_CASE]),
        ("powerpc64", true, &[PPC64_CASE, PPC_CASE]),
        ("powerpc", true, &[PPC_CASE]),
        ("s390x", true, &[S390X_CASE, S390_CASE]),
        ("mips64", true, &[MIPS64_CASE, MIPS64N32_CASE, MIPS_CASE]),
        (
            "mips64el",
            false,
            &[MIPSEL64_CASE, MIPSEL64N32_CASE, MIPSEL_CASE],
        ),
        ("mips", true, &[MIPS_CASE]),
        ("mipsel", false, &[MIPSEL_CASE]),
        ("loongarch64", false, &[LOONGARCH64_CASE]),
    ];

    /// `fchmodat(AT_FDCWD, path, mode)`: the mode is the third argument.
    fn fchmodat(mode: u64) -> [u64; 6] {
        [0, 0, mode, 0, 0, 0]
    }

    #[test]
    fn filter_refuses_setuid_and_xattrs() {
        let eperm = SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let enotsup = SECCOMP_RET_ERRNO | libc::ENOTSUP as u32;
        for (name, be, cases) in ARCHES {
            let f = SyscallFilter::for_arch(name);
            let run = |arch, nr, args| run(&f, *be, arch, nr, args);
            for c in *cases {
                let what = format!("{name}, audit arch {:#x}", c.arch);
                for mode in [0o4755, 0o2755, 0o6755] {
                    assert_eq!(run(c.arch, c.fchmodat, fchmodat(mode)), eperm, "{what}");
                }
                let got = run(c.arch, c.fchmodat, fchmodat(0o755));
                assert_eq!(got, SECCOMP_RET_ALLOW, "{what}");
                // The mode is a 32-bit `mode_t`; only the low half counts.
                let got = run(c.arch, c.fchmodat, fchmodat(0o6755 << 32));
                assert_eq!(got, SECCOMP_RET_ALLOW, "{what}");
                // setxattr to flistxattr, in the same order on every ABI.
                for nr in c.setxattr..c.setxattr + 9 {
                    assert_eq!(run(c.arch, nr, [0; 6]), enotsup, "{what} {nr}");
                }
                assert_eq!(
                    run(c.arch, c.setxattr + 9, [0; 6]),
                    SECCOMP_RET_ALLOW,
                    "{what}"
                );
                assert_eq!(run(c.arch, c.other, [0; 6]), SECCOMP_RET_ALLOW, "{what}");
            }
            let got = run(0x1234, 15, [0, 0o6755, 0, 0, 0, 0]);
            assert_eq!(got, SECCOMP_RET_ALLOW, "{name}");
        }
    }

    #[test]
    fn filter_refuses_x32() {
        let f = SyscallFilter::for_arch("x86_64");
        assert_eq!(
            run(&f, false, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 90, [0; 6]),
            SECCOMP_RET_ERRNO | libc::ENOSYS as u32
        );
    }

    #[test]
    fn filter_of_the_host_covers_its_arch() {
        let Some((_, be, cases)) = ARCHES.iter().find(|(name, ..)| *name == host_arch()) else {
            return;
        };
        assert_eq!(*be, cfg!(target_endian = "big"));
        let f = SyscallFilter::new();
        let c = &cases[0];
        assert_eq!(
            run(&f, *be, c.arch, c.fchmodat, fchmodat(0o4755)),
            SECCOMP_RET_ERRNO | libc::EPERM as u32
        );
    }
}
