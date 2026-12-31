//! Reports the files that the programs of a build open to a
//! [`Recorder`], with seccomp's user notifications: a filter stops each
//! system call that opens a file until this process has looked at the
//! path and told the kernel to go on. Builders can use `ptrace` as usual.
//! `io_uring`, whose files the filter would miss, looks as if the kernel
//! had none of it, and a second filter that notifies is refused, since a
//! process has one at most.
//!
//! This is evidence of what a build does, and confines nothing: a program
//! that means to hide what it reads can, by changing the path in its
//! memory after this process has read it.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use super::linux::{self, Ins, Target};
use crate::Result;
use crate::sources::{Recorder, Role, is_multiplexer, only_names, role, unpacks};

const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

/// `io_uring_setup` has one number in all ABIs.
const IO_URING_SETUP: u32 = 425;

/// The system calls of an ABI that open files: `open`, `openat`, `openat2`
/// and `creat`.
struct Opens {
    arch: u32,
    open: Option<u32>,
    openat: u32,
    openat2: u32,
    creat: Option<u32>,
}

const X86_64: Opens = Opens {
    arch: linux::AUDIT_ARCH_X86_64,
    open: Some(2),
    openat: 257,
    openat2: 437,
    creat: Some(85),
};
const I386: Opens = Opens {
    arch: linux::AUDIT_ARCH_I386,
    open: Some(5),
    openat: 295,
    openat2: 437,
    creat: Some(8),
};
const AARCH64: Opens = Opens {
    arch: linux::AUDIT_ARCH_AARCH64,
    open: None,
    openat: 56,
    openat2: 437,
    creat: None,
};
const ARM: Opens = Opens {
    arch: linux::AUDIT_ARCH_ARM,
    open: Some(5),
    openat: 322,
    openat2: 437,
    creat: Some(8),
};
const RISCV64: Opens = Opens {
    arch: linux::AUDIT_ARCH_RISCV64,
    ..AARCH64
};

fn abis(arch: &str) -> &'static [Opens] {
    match arch {
        "x86_64" => &[X86_64, I386],
        "aarch64" => &[AARCH64, ARM],
        "riscv64" => &[RISCV64],
        _ => &[],
    }
}

fn program(abis: &[Opens]) -> Vec<libc::sock_filter> {
    const JEQ: u16 = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
    const ALLOW: usize = 0;
    const NOTIFY: usize = 1;
    const ABSENT: usize = 2;
    let mut p = vec![Ins::Load(4)];
    for (i, a) in abis.iter().enumerate() {
        p.push(Ins::Jump(JEQ, a.arch, Target::Label(3 + i), Target::Next));
    }
    p.push(Ins::Ret(linux::SECCOMP_RET_ALLOW));
    const JGE: u16 = (libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K) as u16;
    for (i, a) in abis.iter().enumerate() {
        p.push(Ins::Label(3 + i));
        p.push(Ins::Load(0));
        // The numbers of x32 start there.
        if a.arch == linux::AUDIT_ARCH_X86_64 {
            p.push(Ins::Jump(
                JGE,
                linux::X32_SYSCALL_BIT,
                Target::Label(ABSENT),
                Target::Next,
            ));
        }
        p.push(Ins::Jump(
            JEQ,
            IO_URING_SETUP,
            Target::Label(ABSENT),
            Target::Next,
        ));
        for nr in [a.open, Some(a.openat), Some(a.openat2), a.creat]
            .into_iter()
            .flatten()
        {
            p.push(Ins::Jump(JEQ, nr, Target::Label(NOTIFY), Target::Next));
        }
        p.push(Ins::Ret(linux::SECCOMP_RET_ALLOW));
    }
    p.push(Ins::Label(ALLOW));
    p.push(Ins::Ret(linux::SECCOMP_RET_ALLOW));
    p.push(Ins::Label(NOTIFY));
    p.push(Ins::Ret(SECCOMP_RET_USER_NOTIF));
    p.push(Ins::Label(ABSENT));
    p.push(Ins::Ret(linux::SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    linux::assemble(&p)
}

/// A system call that opens a file, from a notification.
struct Call {
    /// The directory that a relative path starts from; none for the
    /// working directory.
    dir: Option<i32>,
    path: u64,
    how: How,
}

enum How {
    Flags(i32),
    /// The address of a `struct open_how`, which starts with the flags.
    At(u64),
}

fn call(abis: &[Opens], data: &libc::seccomp_data) -> Option<Call> {
    let a = abis.iter().find(|a| a.arch == data.arch)?;
    let nr = data.nr as u32;
    let at = |fd: u64| Some(fd as i32).filter(|fd| *fd != libc::AT_FDCWD);
    let args = &data.args;
    let (dir, path, how) = if Some(nr) == a.open {
        (None, args[0], How::Flags(args[1] as i32))
    } else if Some(nr) == a.creat {
        (None, args[0], How::Flags(libc::O_CREAT | libc::O_WRONLY))
    } else if nr == a.openat {
        (at(args[0]), args[1], How::Flags(args[2] as i32))
    } else if nr == a.openat2 {
        (at(args[0]), args[1], How::At(args[2]))
    } else {
        return None;
    };
    Some(Call { dir, path, how })
}

/// The two ends over which the builder hands out the descriptor of its
/// notifications.
pub(crate) struct Watch {
    ours: OwnedFd,
    theirs: OwnedFd,
}

/// The descriptor on which the notifications of a build arrive.
pub(crate) struct Listener {
    fd: OwnedFd,
    abis: &'static [Opens],
    /// Held to wait for a notification, so that one thread does.
    turn: Mutex<()>,
    /// What programs are unpacking, by their process id.
    unpacking: Mutex<HashMap<u32, Unpacked>>,
    stopping: AtomicBool,
}

impl Watch {
    /// Makes `cmd` announce the files it opens. It must be the last thing
    /// that opens files between `fork` and `exec`.
    pub fn install(cmd: &mut Command, no_new_privs: bool) -> Result<Watch> {
        use std::os::unix::process::CommandExt;
        let abis = abis(linux::host_arch());
        if abis.is_empty() {
            return Err(format!(
                "record-sources does not work on {}",
                linux::host_arch()
            ));
        }
        let root = File::open("/").map_err(|e| e.to_string())?;
        resolve(&root, Path::new("/"))
            .map_err(|e| format!("record-sources needs Linux 5.6 or later: {e}"))?;
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors, which are owned
        // here from then on.
        let (ours, theirs) = unsafe {
            let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
            if libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) != 0 {
                let e = io::Error::last_os_error();
                return Err(format!("creating a socket: {e}"));
            }
            (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))
        };
        let program = program(abis);
        let to = theirs.as_raw_fd();
        // SAFETY: `announce` only makes system calls on memory prepared
        // here, before forking.
        unsafe {
            cmd.pre_exec(move || announce(&program, to, no_new_privs));
        }
        Ok(Watch { ours, theirs })
    }

    /// The listener of the builder, once it runs. The builder runs as usual
    /// after [`NoListener::Refused`], and can open no file after
    /// [`NoListener::Lost`].
    pub fn listener(self) -> std::result::Result<Listener, NoListener> {
        drop(self.theirs);
        let fd = receive_fd(self.ours.as_raw_fd())?;
        // Wakes the thread that answers on the processor of the builder,
        // since Linux 6.6.
        const SYNC_WAKE_UP: u64 = 1;
        // SAFETY: the request takes the flags by value.
        unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_SET_FLAGS,
                SYNC_WAKE_UP,
            );
        }
        Ok(Listener {
            fd,
            abis: abis(linux::host_arch()),
            turn: Mutex::new(()),
            unpacking: Mutex::default(),
            stopping: AtomicBool::new(false),
        })
    }
}

#[derive(Debug)]
pub(crate) enum NoListener {
    Refused(io::Error),
    Lost(io::Error),
}

impl std::fmt::Display for NoListener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (NoListener::Refused(e) | NoListener::Lost(e)) = self;
        write!(
            f,
            "asking the kernel for the files that the build opens: {e}"
        )
    }
}

/// The space for one descriptor in a control message, aligned for its
/// header.
#[repr(C, align(8))]
struct Control([u8; 64]);

/// Installs the filter in the calling process and sends its listener to
/// `to`. Runs in the forked child.
fn announce(program: &[libc::sock_filter], to: RawFd, no_new_privs: bool) -> io::Result<()> {
    let prog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr() as *mut libc::sock_filter,
    };
    // SAFETY: plain system calls on the stack and on memory of the parent.
    unsafe {
        if no_new_privs {
            linux::check(
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
                b"setting no_new_privs",
                None,
            )?;
        }
        let install = |flags: libc::c_ulong| {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                flags,
                &prog as *const libc::sock_fprog,
            ) as libc::c_int
        };
        // A signal does not restart a call that is being looked at, since
        // Linux 5.19. Go sends its threads many.
        let mut fd = install(
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER | libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
        );
        if fd < 0 {
            fd = install(libc::SECCOMP_FILTER_FLAG_NEW_LISTENER);
        }
        if fd < 0 {
            // The build goes on, and the parent says why nobody watches it.
            let why = *libc::__errno_location() as u8;
            libc::send(to, (&raw const why).cast(), 1, 0);
            return Ok(());
        }

        let mut byte = 0u8;
        let mut iov = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut control = Control([0; 64]);
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(size_of::<RawFd>() as u32) as _;
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(size_of::<RawFd>() as u32) as _;
        libc::CMSG_DATA(c).cast::<RawFd>().write_unaligned(fd);
        let sent = libc::sendmsg(to, &msg, 0) as libc::c_int;
        linux::check(sent, b"sending the listener of the build", None)?;
        libc::close(fd);
    }
    Ok(())
}

fn receive_fd(from: RawFd) -> std::result::Result<OwnedFd, NoListener> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    let mut control = Control([0; 64]);
    // SAFETY: the message points to buffers that outlive the call, and the
    // kernel wrote the control message that is read back.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        let n = loop {
            let n = libc::recvmsg(from, &mut msg, libc::MSG_CMSG_CLOEXEC);
            let e = io::Error::last_os_error();
            match n {
                n if n >= 0 => break n,
                _ if e.kind() == io::ErrorKind::Interrupted => {}
                _ => return Err(NoListener::Lost(e)),
            }
        };
        if n == 1 && byte != 0 {
            let why = io::Error::from_raw_os_error(byte.into());
            return Err(NoListener::Refused(why));
        }
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
            // As with too many open files.
            let why = io::Error::other("the descriptor got lost");
            return Err(NoListener::Lost(why));
        }
        let fd = libc::CMSG_DATA(c).cast::<RawFd>().read_unaligned();
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Opens `path` as a process whose root directory is `root` sees it,
/// without access to its contents.
fn resolve(root: &File, path: &Path) -> io::Result<File> {
    // The kernel gives up on a path with `..` when anything on the machine
    // is renamed or mounted meanwhile.
    for _ in 0..10_000 {
        match resolve_once(root, path) {
            Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => std::thread::yield_now(),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
    Err(io::Error::from_raw_os_error(libc::EAGAIN))
}

fn resolve_once(root: &File, path: &Path) -> io::Result<File> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `open_how` is a plain structure that zeroes are valid for,
    // and the path outlives the call.
    unsafe {
        let mut how: libc::open_how = std::mem::zeroed();
        how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_IN_ROOT;
        let fd = libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how as *const libc::open_how,
            size_of::<libc::open_how>(),
        );
        match fd {
            fd if fd < 0 => Err(io::Error::last_os_error()),
            fd => Ok(File::from_raw_fd(fd as RawFd)),
        }
    }
}

/// Whether the process `pid` has ended, also when its parent has not asked
/// for its status yet.
fn has_ended(pid: u32) -> bool {
    let stat = fs::read(format!("/proc/{pid}/stat")).unwrap_or_default();
    let name_ends = stat.iter().rposition(|c| *c == b')');
    let state = name_ends.and_then(|at| stat.get(at + 2));
    matches!(state, None | Some(b'Z' | b'X'))
}

/// The clock that dates files, which is behind the exact one.
fn file_clock() -> SystemTime {
    // SAFETY: the structure is a plain one, which the call fills in.
    let t = unsafe {
        let mut t: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut t);
        t
    };
    SystemTime::UNIX_EPOCH + Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// A source file that a program is unpacking.
struct Unpacked {
    /// The path as the builder sees it.
    path: String,
    /// The path here, through the descriptor of its directory.
    file: PathBuf,
    /// When nothing was there yet: the time in reads, and that of the clock.
    absent: Option<(u64, SystemTime)>,
    _dir: File,
}

impl Unpacked {
    fn note(&self, to: &Recorder) {
        // One that is gone again was not compiled under this name, and is
        // just not in the record.
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.file);
        if let Ok(f) = file {
            // A file that is older was moved here, and may have been read.
            let made = f.metadata().and_then(|m| m.created()).ok();
            let since = match (self.absent, made) {
                (Some((reads, at)), Some(made)) if made >= at => reads,
                _ => 0,
            };
            let _ = to.unpacked(&self.path, f, since);
        }
    }
}

fn path_of(f: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()))
}

/// The bytes at `at` in the memory `mem` up to the next zero.
fn string_at(mem: &File, mut at: u64) -> io::Result<PathBuf> {
    let mut out = Vec::new();
    let mut buf = [0; 256];
    while out.len() < libc::PATH_MAX as usize {
        // A read that ends at a page the process does not have is short.
        let n = mem.read_at(&mut buf, at)?;
        if n == 0 {
            break;
        }
        if let Some(end) = buf[..n].iter().position(|b| *b == 0) {
            out.extend_from_slice(&buf[..end]);
            return Ok(PathBuf::from(std::ffi::OsString::from_vec(out)));
        }
        out.extend_from_slice(&buf[..n]);
        at += n as u64;
    }
    Err(io::Error::from(io::ErrorKind::InvalidData))
}

impl Listener {
    /// Lets the threads in [`Self::serve`] return.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// The next notification, or none once the build has ended.
    fn next(&self) -> Option<libc::seccomp_notif> {
        let _turn = self.turn.lock().unwrap();
        let fd = self.fd.as_raw_fd();
        loop {
            if self.stopping.load(Ordering::Relaxed) {
                return None;
            }
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid entry.
            let n = unsafe { libc::poll(&mut p, 1, 100) };
            if n > 0 && p.revents & libc::POLLIN == 0 {
                return None;
            }
            if n <= 0 {
                continue;
            }
            // The kernel writes as many bytes as its structure has.
            let mut buf = [0u64; 64];
            // SAFETY: the buffer is zeroed, as the kernel asks for, aligned
            // and larger than any version of the structure.
            unsafe {
                if libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_RECV, buf.as_mut_ptr()) == 0 {
                    return Some(buf.as_ptr().cast::<libc::seccomp_notif>().read());
                }
            }
        }
    }

    /// Whether the process still waits in the call of the notification
    /// `id`. Its number may belong to another process otherwise.
    fn waits(&self, id: u64) -> bool {
        // SAFETY: the request reads the number.
        unsafe {
            let fd = self.fd.as_raw_fd();
            libc::ioctl(fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0
        }
    }

    /// Reports opened files to `to` until the build ends. More than one
    /// thread may do so.
    pub fn serve(&self, to: &Recorder) {
        while let Some(n) = self.next() {
            self.note_unpacked(to, |pid| {
                // The program goes on, or it has ended.
                pid == n.pid || has_ended(pid)
            });
            if let Some(u) = self.look(&n, to) {
                self.unpacking.lock().unwrap().insert(n.pid, u);
            }
            // SAFETY: the structure is a plain one, which the kernel reads.
            unsafe {
                let mut r: libc::seccomp_notif_resp = std::mem::zeroed();
                r.id = n.id;
                r.flags = libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32;
                libc::ioctl(self.fd.as_raw_fd(), libc::SECCOMP_IOCTL_NOTIF_SEND, &r);
            }
        }
        self.note_unpacked(to, |_| true);
    }

    /// Notes the files whose programs, by process id, are `done` with them.
    fn note_unpacked(&self, to: &Recorder, done: impl Fn(u32) -> bool) {
        let files: Vec<Unpacked> = {
            let mut all = self.unpacking.lock().unwrap();
            let pids: Vec<u32> = all.keys().copied().filter(|p| done(*p)).collect();
            pids.iter().filter_map(|p| all.remove(p)).collect()
        };
        files.iter().for_each(|u| u.note(to));
    }

    /// Notes what the program does; a source file that it unpacks is for the
    /// time when it has written it.
    fn look(&self, n: &libc::seccomp_notif, to: &Recorder) -> Option<Unpacked> {
        let mut unpacked = None;
        self.look_at(n, to, &mut unpacked);
        unpacked
    }

    fn look_at(&self, n: &libc::seccomp_notif, to: &Recorder, unpacked: &mut Option<Unpacked>) {
        let Some(call) = call(self.abis, &n.data) else {
            return;
        };
        let proc = PathBuf::from(format!("/proc/{}", n.pid));
        // Only a process that is gone may be out of reach.
        let gap = |what: &str, e: io::Error| {
            if self.waits(n.id) {
                to.gap(format!("reading the {what} of a program: {e}"));
            }
        };
        let exe = match fs::read_link(proc.join("exe")) {
            Ok(e) => e.to_string_lossy().into_owned(),
            Err(e) => return gap("name", e),
        };
        let comm = match is_multiplexer(&exe) {
            true => fs::read_to_string(proc.join("comm")).unwrap_or_default(),
            false => String::new(),
        };
        let mut role = role(&exe, comm.trim_end());
        if let Role::Other(name) = &role
            && let Ok(args) = fs::read(proc.join("cmdline"))
        {
            let args = String::from_utf8_lossy(&args);
            let args: Vec<&str> = args.split('\0').skip(1).collect();
            if only_names(name, &args) {
                role = Role::Tool;
            }
        }
        if role == Role::Tool {
            return;
        }
        let mem = match File::open(proc.join("mem")) {
            Ok(m) => m,
            Err(e) => return gap("memory", e),
        };
        // An address outside the memory fails the call itself.
        let flags = match call.how {
            How::Flags(f) => f,
            How::At(at) => {
                let mut b = [0; 8];
                match mem.read_exact_at(&mut b, at) {
                    Ok(()) => u64::from_ne_bytes(b) as i32,
                    Err(_) => return,
                }
            }
        };
        if flags & libc::O_DIRECTORY != 0 {
            return;
        }
        // `O_PATH` counts as reading: the file can be opened again by its
        // descriptor. A file that is opened for both and was there is read.
        let writes = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => false,
            libc::O_RDWR => flags & (libc::O_EXCL | libc::O_TRUNC) != 0,
            _ => true,
        };
        let Ok(mut path) = string_at(&mem, call.path) else {
            return;
        };
        let unpacks = writes && unpacks(&role, &path.to_string_lossy());
        if writes && !unpacks && !matches!(role, Role::Compiler(_) | Role::Driver(_)) {
            return;
        }
        if path.as_os_str().is_empty() {
            return;
        }
        // The links of a process have paths from the root of this one.
        let top = match fs::read_link(proc.join("root")) {
            Ok(t) => t,
            Err(e) => return gap("root directory", e),
        };
        if path.is_relative() {
            let dir = match call.dir {
                None => proc.join("cwd"),
                Some(fd) => proc.join("fd").join(fd.to_string()),
            };
            match fs::read_link(dir) {
                Ok(d) => {
                    path = Path::new("/")
                        .join(d.strip_prefix(&top).unwrap_or(&d))
                        .join(path)
                }
                Err(e) => return gap("directory", e),
            }
        }
        let root = match File::options()
            .read(true)
            .custom_flags(libc::O_PATH)
            .open(proc.join("root"))
        {
            Ok(r) => r,
            Err(e) => return gap("root directory", e),
        };
        let real = |p: &Path| -> io::Result<(File, PathBuf)> {
            let f = resolve(&root, p)?;
            let real = fs::read_link(path_of(&f))?;
            Ok((f, real))
        };
        if unpacks {
            if let (Some(dir), Some(name)) = (path.parent(), path.file_name())
                && let Ok((dir, shown)) = real(dir)
                && self.waits(n.id)
            {
                let file = path_of(&dir).join(name);
                // Before the look, so that no read in between is left out.
                let now = (to.now(), file_clock());
                let absent =
                    fs::symlink_metadata(&file).is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                *unpacked = Some(Unpacked {
                    absent: absent.then_some(now),
                    file,
                    path: shown.join(name).to_string_lossy().into_owned(),
                    _dir: dir,
                });
            }
            return;
        }
        match real(&path) {
            Ok((file, real)) => {
                let metadata = match file.metadata() {
                    Ok(m) => m,
                    Err(e) => return gap("files", e),
                };
                if !metadata.is_file() || !self.waits(n.id) {
                    return;
                }
                let real = real.to_string_lossy();
                if writes {
                    return to.wrote(&role, &real);
                }
                let r = to.read(&role, &real, &metadata, || File::open(path_of(&file)));
                if let Err(e) = r {
                    // The builder may not be allowed to read it either.
                    let denied = file
                        .metadata()
                        .is_ok_and(|m| m.permissions().mode() & 0o444 == 0);
                    if !denied {
                        to.gap(e);
                    }
                }
            }
            // The call creates the file.
            Err(e)
                if writes || flags & libc::O_CREAT != 0 && e.kind() == io::ErrorKind::NotFound =>
            {
                if let (Some(dir), Some(name)) = (path.parent(), path.file_name())
                    && let Ok((_, dir)) = real(dir)
                    && self.waits(n.id)
                {
                    to.wrote(&role, &dir.join(name).to_string_lossy());
                }
            }
            // The call fails for the same reason. A link in `/proc` to an
            // open file, as `/dev/stdin` is, leads to one that was noted
            // when it was opened.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(
                        libc::ENOENT
                            | libc::ENOTDIR
                            | libc::EACCES
                            | libc::ELOOP
                            | libc::EXDEV
                            | libc::ENAMETOOLONG
                    )
                ) => {}
            Err(e) => gap("files", e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data(arch: u32, nr: i32, args: [u64; 6]) -> libc::seccomp_data {
        libc::seccomp_data {
            nr,
            arch,
            instruction_pointer: 0,
            args,
        }
    }

    #[test]
    fn calls_are_told_apart() {
        let abis = abis("x86_64");
        let here = libc::AT_FDCWD as u32 as u64;
        let c = call(abis, &data(X86_64.arch, 257, [here, 7, 1, 0, 0, 0])).unwrap();
        assert!(c.dir.is_none() && c.path == 7 && matches!(c.how, How::Flags(1)));
        let c = call(abis, &data(X86_64.arch, 437, [3, 7, 9, 24, 0, 0])).unwrap();
        assert!(c.dir == Some(3) && matches!(c.how, How::At(9)));
        let c = call(abis, &data(I386.arch, 5, [7, 0, 0, 0, 0, 0])).unwrap();
        assert!(c.dir.is_none() && c.path == 7);
        assert!(call(abis, &data(X86_64.arch, 5, [0; 6])).is_none());
        assert!(call(abis, &data(ARM.arch, 5, [0; 6])).is_none());
    }

    /// Watches a shell that reads files by several paths.
    #[test]
    fn a_program_is_watched() {
        let top = std::env::temp_dir().canonicalize().unwrap();
        let top = top.join(format!("cranix-watch-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("sub")).unwrap();
        for f in ["a.c", "sub/b.c", "c.c", "unread.c"] {
            fs::write(top.join(f), f).unwrap();
        }
        std::os::unix::fs::symlink(top.join("sub/b.c"), top.join("link")).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.current_dir(&top).args([
            "-c",
            "read x < a.c; cd sub; read x < ../link; cat ../c.c; cat /dev/stdin < b.c; :",
        ]);
        let w = Watch::install(&mut cmd, true).unwrap();
        let mut child = cmd.spawn().unwrap();
        let to = Recorder::new(&top.to_string_lossy(), vec![]);
        let l = match w.listener() {
            Ok(l) => l,
            Err(e) => {
                eprintln!("skipping: {e}");
                child.wait().unwrap();
                return;
            }
        };
        std::thread::scope(|s| {
            s.spawn(|| l.serve(&to));
            s.spawn(|| l.serve(&to));
            assert!(child.wait().unwrap().success());
            l.stop();
        });
        let r = to.finish(&top).unwrap();
        let read: Vec<&str> = r.read.iter().filter_map(|v| v["path"].as_str()).collect();
        assert_eq!(read, ["a.c", "c.c", "sub/b.c"]);
        assert_eq!(r.unread, ["unread.c"]);
        fs::remove_dir_all(&top).unwrap();
    }
}
