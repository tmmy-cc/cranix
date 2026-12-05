//! A cgroup v2 per build (`use-cgroups` with the `cgroups` experimental
//! feature), as in Nix 2.35.6: the builder runs in a cgroup below the one
//! of the process that starts it, every process in it is killed when the
//! build ends, and its CPU time is read from `cpu.stat`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::build::BuildOptions;

/// Where the cgroup v2 hierarchy is mounted.
const CGROUP_FS: &str = "/sys/fs/cgroup";

/// CPU time a build used, in microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuTimes {
    pub user_usec: u64,
    pub system_usec: u64,
}

/// The `user_usec` and `system_usec` fields of a `cpu.stat` file.
pub fn parse_cpu_stat(s: &str) -> Option<CpuTimes> {
    let (mut user, mut system) = (None, None);
    for line in s.lines() {
        let mut w = line.split_whitespace();
        let (Some(k), Some(v)) = (w.next(), w.next()) else {
            continue;
        };
        match k {
            "user_usec" => user = v.parse().ok(),
            "system_usec" => system = v.parse().ok(),
            _ => {}
        }
    }
    Some(CpuTimes {
        user_usec: user?,
        system_usec: system?,
    })
}

/// The cgroup v2 path in a `/proc/<pid>/cgroup` file: its `0::PATH` line.
pub fn unified_path(proc_cgroup: &str) -> Option<&str> {
    proc_cgroup
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .filter(|p| p.starts_with('/'))
}

/// The cgroup of one build below `parent`, the cgroup of the process
/// starting it. With a build user it is named after the user's uid, as
/// in Nix; a build user runs one build at a time. Otherwise it is named
/// after this process and `seq`, which tells its concurrent builds apart.
pub fn build_path(fs_root: &Path, parent: &str, uid: Option<u32>, seq: usize) -> PathBuf {
    let name = match uid {
        Some(uid) => format!("nix-build-uid-{uid}"),
        None => format!("nix-build-pid-{}-{seq}", std::process::id()),
    };
    fs_root.join(parent.trim_start_matches('/')).join(name)
}

/// A build's cgroup. Dropping it kills its processes and removes it.
#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
    removed: bool,
}

impl Cgroup {
    /// Creates the cgroup at `path`. A cgroup left there by a build that
    /// was interrupted is emptied and removed first.
    pub fn create(path: PathBuf) -> io::Result<Cgroup> {
        if path.exists() {
            Cgroup {
                path: path.clone(),
                removed: false,
            }
            .destroy()?;
        }
        fs::create_dir(&path)?;
        Ok(Cgroup {
            path,
            removed: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `cgroup.procs`, opened for writing and closed on exec. Writing `0`
    /// to it moves the writer into the cgroup.
    pub fn procs_file(&self) -> io::Result<fs::File> {
        fs::OpenOptions::new()
            .write(true)
            .open(self.path.join("cgroup.procs"))
    }

    /// Gives the cgroup to `uid` and `gid` with the files a delegated
    /// cgroup's owner writes, as Nix does for `uid-range` builds, so the
    /// build can create cgroups below it and move its processes there.
    pub fn delegate(&self, uid: u32, gid: u32) -> io::Result<()> {
        std::os::unix::fs::chown(&self.path, Some(uid), Some(gid))?;
        for f in ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"] {
            std::os::unix::fs::chown(self.path.join(f), Some(uid), Some(gid))?;
        }
        Ok(())
    }

    /// The processes in the cgroup.
    fn procs(&self) -> io::Result<Vec<libc::pid_t>> {
        let s = fs::read_to_string(self.path.join("cgroup.procs"))?;
        Ok(s.lines().filter_map(|l| l.trim().parse().ok()).collect())
    }

    /// Kills every process in the cgroup through `cgroup.kill` (Linux
    /// 5.14), or by signalling the processes in `cgroup.procs` until none
    /// is left, which also catches those forked meanwhile.
    pub fn kill(&self) {
        if fs::write(self.path.join("cgroup.kill"), "1").is_ok() {
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while let Ok(pids) = self.procs() {
            if pids.is_empty() || Instant::now() > deadline {
                return;
            }
            for pid in pids {
                // SAFETY: kill has no memory-safety preconditions.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The CPU time the cgroup's processes used so far.
    pub fn cpu_times(&self) -> Option<CpuTimes> {
        parse_cpu_stat(&fs::read_to_string(self.path.join("cpu.stat")).ok()?)
    }

    /// Kills the processes, waits until they are gone and removes the
    /// cgroup. Returns the CPU time they used.
    pub fn destroy(mut self) -> io::Result<Option<CpuTimes>> {
        self.remove()
    }

    fn remove(&mut self) -> io::Result<Option<CpuTimes>> {
        if self.removed {
            return Ok(None);
        }
        self.kill();
        // The killed processes leave the cgroup once they have exited;
        // until then it cannot be removed.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let times = self.cpu_times();
            match remove_tree(&self.path) {
                Ok(()) => {
                    self.removed = true;
                    return Ok(times);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    self.removed = true;
                    return Ok(times);
                }
                Err(e) if e.raw_os_error() == Some(libc::EBUSY) && Instant::now() < deadline => {
                    self.kill();
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Removes the cgroup at `path` after the cgroups a build created below it,
/// deepest first. Only directories can be removed from a cgroup hierarchy;
/// the files in them go with them.
fn remove_tree(path: &Path) -> io::Result<()> {
    for e in fs::read_dir(path)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            remove_tree(&e.path())?;
        }
    }
    fs::remove_dir(path)
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

/// Whether a build should run in a cgroup: `use-cgroups` is set and the
/// `cgroups` experimental feature is enabled.
fn wanted(opts: &BuildOptions) -> bool {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if opts.use_cgroups && !opts.cgroups_feature {
        if !WARNED.swap(true, Ordering::Relaxed) {
            opts.message(
                "warning: 'use-cgroups' needs the experimental feature 'cgroups'; builds run without cgroups",
            );
        }
        return false;
    }
    opts.use_cgroups
}

/// The cgroup a build runs in, created when cgroups are enabled and
/// usable. Without cgroup v2, or without write access below this
/// process's cgroup, builds run as before and a warning is printed once.
pub fn for_build(opts: &BuildOptions, uid: Option<u32>) -> Option<Cgroup> {
    if !cfg!(target_os = "linux") || !wanted(opts) {
        return None;
    }
    static WARNED: AtomicBool = AtomicBool::new(false);
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let warn = |why: String| {
        if !WARNED.swap(true, Ordering::Relaxed) {
            opts.message(&format!(
                "warning: 'use-cgroups' is set, but {why}; builds run without cgroups"
            ));
        }
    };
    let root = Path::new(CGROUP_FS);
    if !root.join("cgroup.controllers").exists() {
        warn(format!("'{CGROUP_FS}' is not a cgroup v2 hierarchy"));
        return None;
    }
    let own = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let Some(parent) = unified_path(&own) else {
        warn("this process is in no cgroup v2".into());
        return None;
    };
    let path = build_path(root, parent, uid, SEQ.fetch_add(1, Ordering::Relaxed));
    match Cgroup::create(path.clone()) {
        Ok(c) => Some(c),
        Err(e) => {
            warn(format!("creating cgroup '{}' failed: {e}", path.display()));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_stat() {
        let s = "usage_usec 1500\nuser_usec 1000\nsystem_usec 500\nnr_periods 0\n";
        assert_eq!(
            parse_cpu_stat(s),
            Some(CpuTimes {
                user_usec: 1000,
                system_usec: 500
            })
        );
        assert_eq!(parse_cpu_stat("usage_usec 1\nuser_usec 1\n"), None);
        assert_eq!(parse_cpu_stat("user_usec x\nsystem_usec 1\n"), None);
        assert_eq!(parse_cpu_stat(""), None);
    }

    #[test]
    fn own_cgroup() {
        let v1 = "12:pids:/user.slice\n1:name=systemd:/user.slice\n";
        assert_eq!(unified_path(v1), None);
        let v2 = "0::/system.slice/nix-daemon.service\n";
        assert_eq!(unified_path(v2), Some("/system.slice/nix-daemon.service"));
        let hybrid = "1:name=systemd:/x\n0::/user.slice/a.scope\n";
        assert_eq!(unified_path(hybrid), Some("/user.slice/a.scope"));
        assert_eq!(unified_path("0::\n"), None);
    }

    #[test]
    fn paths() {
        let root = Path::new("/sys/fs/cgroup");
        let p = build_path(root, "/system.slice/nix-daemon.service", Some(30001), 4);
        assert_eq!(
            p,
            Path::new("/sys/fs/cgroup/system.slice/nix-daemon.service/nix-build-uid-30001")
        );
        let p = build_path(root, "/", None, 4);
        assert_eq!(
            p,
            root.join(format!("nix-build-pid-{}-4", std::process::id()))
        );
        assert_ne!(
            build_path(root, "/a", None, 1),
            build_path(root, "/a", None, 2)
        );
    }

    #[test]
    fn removes_nested_cgroups() {
        let d = std::env::temp_dir().join(format!("cranix-cg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("a/b")).unwrap();
        fs::create_dir_all(d.join("c")).unwrap();
        remove_tree(&d).unwrap();
        assert!(!d.exists());
    }

    #[test]
    fn needs_the_feature() {
        let opts = BuildOptions {
            use_cgroups: true,
            ..BuildOptions::default()
        };
        assert!(!wanted(&opts));
        assert!(for_build(&opts, None).is_none());
        let opts = BuildOptions {
            cgroups_feature: true,
            ..opts
        };
        assert!(wanted(&opts));
        assert!(!wanted(&BuildOptions::default()));
    }
}
