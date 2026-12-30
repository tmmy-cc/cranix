//! Where the installer acts: the real system at `/`, or a fake root.
//!
//! Every path the installer touches is a path of the target system, such as
//! `/etc/nix/nix.conf`, and [`System::path`] places it below the root. With
//! a root other than `/`, nothing outside it is changed: the commands that
//! would change the host (users, services, volumes, ownership) are written
//! to `ROOT/cranix-installer-commands.log` instead of being run, and build
//! users and groups go to `ROOT/etc/passwd` and `ROOT/etc/group`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Linux,
    MacOs,
}

impl Platform {
    pub fn host() -> Platform {
        if cfg!(target_os = "macos") {
            Platform::MacOs
        } else {
            Platform::Linux
        }
    }

    pub fn parse(s: &str) -> Result<Platform, String> {
        match s {
            "linux" => Ok(Platform::Linux),
            "macos" | "darwin" => Ok(Platform::MacOs),
            _ => Err(format!("unknown platform '{s}', expected linux or macos")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Platform::Linux => "linux",
            Platform::MacOs => "macos",
        }
    }
}

pub struct System {
    pub root: PathBuf,
    pub platform: Platform,
    /// The cranix binary that registers paths in the store's database.
    pub cranix: PathBuf,
}

/// The file that collects the commands of a fake root.
pub const COMMAND_LOG: &str = "cranix-installer-commands.log";

impl System {
    /// Whether this is a fake root, where host commands are only logged.
    pub fn is_fake(&self) -> bool {
        self.root != Path::new("/")
    }

    /// `p`, a path of the target system, below the root.
    pub fn path(&self, p: &str) -> PathBuf {
        self.root.join(p.trim_start_matches('/'))
    }

    /// Runs a command that changes the host. A first word `-` lets it fail.
    pub fn run(&self, argv: &[String]) -> Result<(), String> {
        let (may_fail, argv) = match argv.split_first() {
            Some((f, rest)) if f == "-" => (true, rest),
            _ => (false, argv),
        };
        let Some((prog, args)) = argv.split_first() else {
            return Ok(());
        };
        if self.is_fake() {
            let log = self.root.join(COMMAND_LOG);
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log)
                .map_err(|e| format!("{}: {e}", log.display()))?;
            writeln!(f, "{}", argv.join(" ")).map_err(|e| e.to_string())?;
            return Ok(());
        }
        let mut st = Command::new(prog)
            .args(args)
            .status()
            .map_err(|e| format!("running {prog}: {e}"))?;
        // `launchctl bootout` returns before launchd has removed the
        // service, and a `bootstrap` of it until then fails with EIO (5).
        let bootstrap = prog == "launchctl" && args.first().is_some_and(|a| a == "bootstrap");
        // Spotlight's `mds` indexes a freshly mounted volume and keeps it
        // open, so the unmount inside `deleteVolume` fails with -69888 until
        // it lets go. Retry for longer than its own 10 s unmount timeout.
        let delete_volume = is_delete_volume(argv);
        let attempts = if delete_volume { 30 } else { 20 };
        for _ in 0..attempts {
            // Stop when nothing about the failure is worth retrying: a
            // `bootstrap` that failed for another reason, or any command that
            // succeeded (or may fail).
            let retry = if delete_volume {
                !st.success()
            } else {
                bootstrap && st.code() == Some(5)
            };
            if !retry {
                break;
            }
            if delete_volume {
                // Unmount first: a volume Spotlight holds cannot be deleted,
                // and asking for the unmount separately makes that failure a
                // retry instead of an ambiguity about the deletion.
                let _ = Command::new("diskutil")
                    .args(["unmount", "force"])
                    .arg(&args[args.len() - 1])
                    .status();
            }
            std::thread::sleep(std::time::Duration::from_millis(1000));
            st = Command::new(prog)
                .args(args)
                .status()
                .map_err(|e| format!("running {prog}: {e}"))?;
        }
        if st.success() || may_fail {
            Ok(())
        } else {
            Err(format!("'{}' failed with {st}", argv.join(" ")))
        }
    }

    /// Runs a command that only reads the host and returns its output.
    pub fn query(&self, argv: &[&str]) -> Option<String> {
        if self.is_fake() {
            return None;
        }
        let out = Command::new(argv[0]).args(&argv[1..]).output().ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    /// Whether the group exists on the target.
    pub fn has_group(&self, name: &str) -> bool {
        if self.is_fake() {
            return db_has(&self.path("/etc/group"), name);
        }
        match self.platform {
            Platform::Linux => self.query(&["getent", "group", name]).is_some(),
            Platform::MacOs => self
                .query(&["dscl", ".", "-read", &format!("/Groups/{name}")])
                .is_some(),
        }
    }

    /// Whether the user exists on the target.
    pub fn has_user(&self, name: &str) -> bool {
        if self.is_fake() {
            return db_has(&self.path("/etc/passwd"), name);
        }
        match self.platform {
            Platform::Linux => self.query(&["getent", "passwd", name]).is_some(),
            Platform::MacOs => self
                .query(&["dscl", ".", "-read", &format!("/Users/{name}")])
                .is_some(),
        }
    }
}

fn db_has(file: &Path, name: &str) -> bool {
    std::fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .any(|l| l.split(':').next() == Some(name))
}

/// Appends a line to a passwd or group file of a fake root.
pub fn db_add(file: &Path, line: &str) -> Result<(), String> {
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .map_err(|e| format!("{}: {e}", file.display()))?;
    writeln!(f, "{line}").map_err(|e| e.to_string())
}

/// Removes the entry `name` from a passwd or group file of a fake root.
pub fn db_remove(file: &Path, name: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(file).unwrap_or_default();
    let kept: String = text
        .lines()
        .filter(|l| l.split(':').next() != Some(name))
        .fold(String::new(), |mut s, l| {
            s.push_str(l);
            s.push('\n');
            s
        });
    if kept.is_empty() {
        // The file existed only for these entries.
        let _ = std::fs::remove_file(file);
        Ok(())
    } else {
        std::fs::write(file, kept).map_err(|e| format!("{}: {e}", file.display()))
    }
}

/// Whether `argv` deletes an APFS volume, which Spotlight may hold open.
/// [`System::run`] strips a leading `-` before this is asked, but tolerating
/// it keeps the predicate meaningful on a receipt entry as it is written.
fn is_delete_volume(argv: &[String]) -> bool {
    let argv = match argv.split_first() {
        Some((f, rest)) if f == "-" => rest,
        _ => argv,
    };
    argv.first().is_some_and(|p| p == "diskutil")
        && argv.windows(2).any(|w| w == ["apfs", "deleteVolume"])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &[&str]) -> Vec<String> {
        s.iter().map(|a| (*a).to_string()).collect()
    }

    #[test]
    fn the_volume_deletion_is_recognised_among_diskutil_calls() {
        assert!(is_delete_volume(&argv(&[
            "diskutil",
            "apfs",
            "deleteVolume",
            "/nix"
        ])));
        // A first word used by `run` to let the command fail.
        assert!(is_delete_volume(&argv(&[
            "-",
            "diskutil",
            "apfs",
            "deleteVolume",
            "/nix"
        ])));
        assert!(!is_delete_volume(&argv(&[
            "diskutil",
            "apfs",
            "addVolume",
            "APFS",
            "Nix Store"
        ])));
        assert!(!is_delete_volume(&argv(&["diskutil", "unmount", "/nix"])));
        assert!(!is_delete_volume(&argv(&["mdutil", "-i", "off", "/nix"])));
    }

    /// Commands that change nothing, on the host itself.
    #[test]
    fn commands_of_the_host() {
        let sys = System {
            root: "/".into(),
            platform: Platform::host(),
            cranix: PathBuf::new(),
        };
        assert!(!sys.is_fake());
        sys.run(&[]).unwrap();
        sys.run(&argv(&["true"])).unwrap();
        sys.run(&argv(&["-", "false"])).unwrap();
        let e = sys.run(&argv(&["false", "x"])).unwrap_err();
        assert!(e.starts_with("'false x' failed with"), "{e}");
        assert!(sys.run(&argv(&["/no/such/program"])).is_err());
        assert_eq!(sys.query(&["echo", "hello"]).as_deref(), Some("hello\n"));
        assert_eq!(sys.query(&["false"]), None);
        assert!(!sys.has_group("no-such-group-here"));
        assert!(!sys.has_user("no-such-user-here"));
    }
}
