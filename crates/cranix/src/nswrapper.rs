//! `libexec/nix-nswrapper FIRST_ID ID_COUNT COMMAND [ARGS...]`, which the
//! nixpkgs module runs `nix-daemon` under when `nix.daemonUser` is not
//! root. As Nix's `src/nswrapper`, it enters a new user and mount
//! namespace in which the calling user is root and the `ID_COUNT` uids and
//! gids from `FIRST_ID` (the user's subordinate ranges) map to themselves,
//! mounts a new `/dev/pts` and executes `COMMAND` as root there. The daemon
//! then owns the store and builds with `auto-allocate-uids` from that
//! range, without privileges outside.
//!
//! It runs before cranix starts any thread: `unshare(CLONE_NEWUSER)`
//! fails in a process with several.

/// The name the wrapper is called by.
pub const NAME: &str = "nix-nswrapper";

/// Runs the wrapper with `args` (without the program name); returns only
/// on an error.
pub fn run(argv0: &str, args: &[String]) -> String {
    match wrap(argv0, args) {
        Ok(never) => match never {},
        Err(e) => e,
    }
}

/// Checks the arguments as Nix does: the range is not empty, does not wrap
/// and does not include the calling user's uid or gid.
fn parse(argv0: &str, args: &[String], uid: u32, gid: u32) -> Result<(u32, u32), String> {
    if args.len() < 3 {
        return Err(format!(
            "Usage: {argv0} first_uid num_uids command [args...]"
        ));
    }
    let num = |s: &String| {
        s.parse::<u32>()
            .map_err(|_| "Not a valid integer".to_string())
    };
    let (first, count) = (num(&args[0])?, num(&args[1])?);
    if count == 0 {
        return Err("Must have at least 1 extra UID".into());
    }
    let end = first.checked_add(count).ok_or("Extra UIDs must not wrap")?;
    if (first..end).contains(&uid) {
        return Err("Extra UIDs must not include current UID".into());
    }
    if (first..end).contains(&gid) {
        return Err("Extra GIDs must not include current GID".into());
    }
    Ok((first, count))
}

#[cfg(target_os = "linux")]
fn wrap(argv0: &str, args: &[String]) -> Result<std::convert::Infallible, String> {
    use std::ffi::CString;
    use std::io::{BufRead, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;

    let sys = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    // SAFETY: these calls have no preconditions.
    let (uid, gid, pid) = unsafe { (libc::geteuid(), libc::getegid(), libc::getpid()) };
    let (first, count) = parse(argv0, args, uid, gid)?;

    // newuidmap refuses to map the ranges of a process from inside its
    // new namespace, and cannot be run before the namespace exists, so a
    // child maps them once this process has unshared.
    let mut fds = [0; 2];
    // SAFETY: `fds` is a valid out-pointer for two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(sys("creating a pipe"));
    }
    // SAFETY: pipe2 returned two open descriptors that nothing else owns.
    let (read, write) = unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    };
    // SAFETY: the process has a single thread, so the child may do
    // anything the parent could.
    let helper = unsafe { libc::fork() };
    if helper < 0 {
        return Err(sys("forking"));
    }
    if helper == 0 {
        drop(write);
        // Waits for the parent to unshare.
        let mut line = String::new();
        let _ = std::io::BufReader::new(read).read_line(&mut line);
        let map = |prog: &str, own: u32| {
            std::process::Command::new(prog)
                .args([
                    pid.to_string(),
                    // 0 inside is the caller's id outside; the range maps
                    // to itself.
                    "0".into(),
                    own.to_string(),
                    "1".into(),
                    first.to_string(),
                    first.to_string(),
                    count.to_string(),
                ])
                .status()
                .is_ok_and(|s| s.success())
        };
        let ok = map("newuidmap", uid) && map("newgidmap", gid);
        // SAFETY: _exit ends the child without running the parent's
        // destructors.
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    drop(read);

    // A user namespace to map the ids, and a mount namespace to mount a
    // new /dev/pts.
    // SAFETY: unshare takes no pointers.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
        return Err(sys("creating new namespace"));
    }
    let mut write = write;
    write
        .write_all(b"0\n")
        .map_err(|e| format!("signalling the id mapper: {e}"))?;
    drop(write);
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer and `helper` our child.
    if unsafe { libc::waitpid(helper, &mut status, 0) } != helper
        || !libc::WIFEXITED(status)
        || libc::WEXITSTATUS(status) != 0
    {
        return Err("adding uids/gids to namespace".into());
    }
    // SAFETY: these calls take no pointers but the null group list.
    unsafe {
        if libc::setresuid(0, 0, 0) != 0 {
            return Err(sys("setting uid"));
        }
        if libc::setresgid(0, 0, 0) != 0 {
            return Err(sys("setting gid"));
        }
        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(sys("dropping groups"));
        }
    }
    // Without a devpts of its own the daemon could not chown ptys to the
    // build users.
    let opts = CString::new("mode=0620").expect("no NUL");
    // SAFETY: all strings are NUL-terminated.
    if unsafe {
        libc::mount(
            c"none".as_ptr(),
            c"/dev/pts".as_ptr(),
            c"devpts".as_ptr(),
            0,
            opts.as_ptr().cast(),
        )
    } != 0
    {
        return Err(sys("mounting /dev/pts"));
    }
    let e = std::process::Command::new(&args[2]).args(&args[3..]).exec();
    Err(format!("executing wrapped program: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn wrap(argv0: &str, args: &[String]) -> Result<std::convert::Infallible, String> {
    // SAFETY: these calls have no preconditions.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    parse(argv0, args, uid, gid)?;
    Err(format!("{NAME} needs Linux user namespaces"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn arguments_are_checked_as_in_nix() {
        let p = |v: &[&str]| parse("w", &args(v), 1000, 100);
        assert_eq!(p(&["10000", "5", "true"]), Ok((10000, 5)));
        assert!(p(&["10000", "5"]).unwrap_err().starts_with("Usage: w "));
        assert_eq!(p(&["x", "5", "true"]).unwrap_err(), "Not a valid integer");
        assert_eq!(
            p(&["1", "0", "true"]).unwrap_err(),
            "Must have at least 1 extra UID"
        );
        assert_eq!(
            p(&["4294967295", "2", "true"]).unwrap_err(),
            "Extra UIDs must not wrap"
        );
        assert_eq!(
            p(&["999", "5", "true"]).unwrap_err(),
            "Extra UIDs must not include current UID"
        );
        assert_eq!(
            p(&["50", "100", "true"]).unwrap_err(),
            "Extra GIDs must not include current GID"
        );
    }
}
