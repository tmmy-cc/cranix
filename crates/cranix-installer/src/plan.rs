//! The steps of an install or upgrade, worked out from the target system
//! before anything changes, so `--dry-run` prints exactly what would run.

use crate::Applied;
use crate::steps::Step;
use crate::system::{Platform, System};

pub struct Options {
    /// The cranix package the default profile points at, as a path in the
    /// target's store.
    pub package: String,
    /// A closure to load: `store/` with the paths and Nix's `registration`
    /// (from `closureInfo`) or `.reginfo` (from Nix's install tarball).
    pub closure: Option<String>,
    pub build_users: u32,
    pub unit_dir: String,
    /// The APFS container the store volume goes into.
    pub apfs_container: String,
}

pub const RECEIPT: &str = "/nix/var/cranix/receipt.json";
pub const DEFAULT_PROFILE: &str = "/nix/var/nix/profiles/default";
const GROUP: &str = "nixbld";
const VOLUME: &str = "Nix Store";
const PLIST: &str = "/Library/LaunchDaemons/org.nixos.nix-daemon.plist";
const LABEL: &str = "org.nixos.nix-daemon";

/// What is on the target before the installer runs.
#[derive(Debug, PartialEq)]
pub enum Existing {
    Nothing,
    /// A Nix or Lix install, named by what it has.
    Nix(String),
    Cranix,
}

pub fn existing(sys: &System) -> Existing {
    if sys.path(RECEIPT).exists() {
        return Existing::Cranix;
    }
    let db = sys.path("/nix/var/nix/db/db.sqlite");
    if db.exists() {
        let what = if sys.path("/nix/receipt.json").exists() {
            "a Nix install with a receipt of its own installer"
        } else {
            "a Nix install"
        };
        return Existing::Nix(what.into());
    }
    Existing::Nothing
}

fn v(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn dir(path: &str, mode: u32) -> Step {
    Step::Dir {
        path: path.into(),
        mode,
    }
}

/// Steps for `path` and each of its missing parents, outermost first.
fn dirs(sys: &System, path: &str, steps: &mut Vec<Step>) {
    let mut missing = Vec::new();
    let mut p = std::path::Path::new(path);
    while !sys.path(&p.to_string_lossy()).exists() {
        missing.push(p.to_string_lossy().into_owned());
        match p.parent() {
            Some(q) if q != std::path::Path::new("/") => p = q,
            _ => break,
        }
    }
    for m in missing.into_iter().rev() {
        steps.push(dir(&m, 0o755));
    }
}

/// The `nix.conf` of a fresh install.
pub fn nix_conf(platform: Platform) -> String {
    let mut s = String::from(
        "# Written by cranix-installer; settings as in Nix's nix.conf(5).\n\
         build-users-group = nixbld\n\
         experimental-features = nix-command flakes\n\
         max-jobs = auto\n",
    );
    if platform == Platform::MacOs {
        s.push_str("extra-sandbox-paths = /private/tmp /private/var/tmp /usr/bin/env\n");
    }
    s
}

/// The shell code that puts the profiles on `PATH`, as Nix's
/// `nix-daemon.sh` does.
pub fn shell_hook(platform: Platform) -> String {
    let cert = match platform {
        Platform::Linux => "/etc/ssl/certs/ca-certificates.crt",
        Platform::MacOs => "/etc/ssl/cert.pem",
    };
    format!(
        "# cranix: put the Nix profiles on PATH.\n\
         if [ -e {DEFAULT_PROFILE}/bin ] && [ -z \"${{__CRANIX_SHELL_HOOK:-}}\" ]; then\n\
         \x20 export __CRANIX_SHELL_HOOK=1\n\
         \x20 NIX_LINK=\"$HOME/.nix-profile\"\n\
         \x20 export NIX_PROFILES=\"{DEFAULT_PROFILE} $NIX_LINK\"\n\
         \x20 export PATH=\"$NIX_LINK/bin:{DEFAULT_PROFILE}/bin:$PATH\"\n\
         \x20 if [ -z \"${{NIX_SSL_CERT_FILE:-}}\" ] && [ -e {cert} ]; then export NIX_SSL_CERT_FILE={cert}; fi\n\
         fi\n"
    )
}

/// The launchd job of the daemon. launchd starts it without the shell
/// hook's `NIX_SSL_CERT_FILE`, which the daemon's curl needs for the
/// substituters and `builtin:fetchurl`, so the job sets it as Nix's does.
fn plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/sh</string>
    <string>-c</string>
    <string>/bin/wait4path {DEFAULT_PROFILE}/bin/nix-daemon &amp;&amp; exec {DEFAULT_PROFILE}/bin/nix-daemon</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>NIX_SSL_CERT_FILE</key>
    <string>/etc/ssl/cert.pem</string>
  </dict>
  <key>KeepAlive</key>
  <true/>
  <key>RunAtLoad</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/var/log/nix-daemon.log</string>
  <key>SoftResourceLimits</key>
  <dict>
    <key>NumberOfFiles</key>
    <integer>1048576</integer>
  </dict>
</dict>
</plist>
"#
    )
}

/// The `/nix` tree that a store needs, each directory that is missing.
fn store_dirs(sys: &System, steps: &mut Vec<Step>) {
    for (p, mode) in [
        ("/nix", 0o755),
        ("/nix/store", 0o1775),
        ("/nix/var", 0o755),
        ("/nix/var/log", 0o755),
        ("/nix/var/log/nix", 0o755),
        ("/nix/var/log/nix/drvs", 0o755),
        ("/nix/var/nix", 0o755),
        ("/nix/var/nix/db", 0o755),
        ("/nix/var/nix/gcroots", 0o755),
        ("/nix/var/nix/gcroots/per-user", 0o1777),
        ("/nix/var/nix/profiles", 0o755),
        ("/nix/var/nix/profiles/per-user", 0o1777),
        ("/nix/var/nix/temproots", 0o755),
        ("/nix/var/nix/userpool", 0o755),
        ("/nix/var/nix/daemon-socket", 0o755),
    ] {
        if !sys.path(p).exists() {
            steps.push(dir(p, mode));
        }
    }
}

fn users(sys: &System, n: u32, steps: &mut Vec<Step>) {
    let (gid, first_uid, prefix) = match sys.platform {
        Platform::Linux => (30000, 30001, "nixbld"),
        Platform::MacOs => (350, 351, "_nixbld"),
    };
    if !sys.has_group(GROUP) {
        steps.push(Step::Group {
            name: GROUP.into(),
            gid,
        });
    }
    for i in 0..n {
        let name = format!("{prefix}{}", i + 1);
        if !sys.has_user(&name) {
            steps.push(Step::User {
                name,
                uid: first_uid + i,
                group: GROUP.into(),
                gid,
            });
        }
    }
}

fn store_ownership(steps: &mut Vec<Step>) {
    steps.push(Step::Command {
        what: "give the store to the build group".into(),
        run: vec![v(&["chown", "root:nixbld", "/nix/store"])],
        undo: vec![],
    });
}

fn closure_and_profile(o: &Options, steps: &mut Vec<Step>) {
    if let Some(c) = &o.closure {
        steps.push(Step::Closure { dir: c.clone() });
    }
    steps.push(Step::Profile {
        profile: DEFAULT_PROFILE.into(),
        target: o.package.clone(),
    });
}

fn unit_links(o: &Options, steps: &mut Vec<Step>) {
    for u in ["nix-daemon.socket", "nix-daemon.service"] {
        steps.push(Step::Link {
            path: format!("{}/{u}", o.unit_dir),
            target: format!("{DEFAULT_PROFILE}/lib/systemd/system/{u}"),
        });
    }
}

/// The shell hooks of a fresh install, unless the system has Nix's.
fn hooks(sys: &System, steps: &mut Vec<Step>) {
    match sys.platform {
        Platform::Linux => {
            for f in ["/etc/profile.d/nix-daemon.sh", "/etc/profile.d/nix.sh"] {
                if sys.path(f).exists() {
                    return;
                }
            }
            dirs(sys, "/etc/profile.d", steps);
            steps.push(Step::File {
                path: "/etc/profile.d/cranix.sh".into(),
                contents: shell_hook(sys.platform),
                mode: 0o644,
            });
        }
        Platform::MacOs => {
            let line =
                "[ -e /etc/cranix-shell-hook.sh ] && . /etc/cranix-shell-hook.sh".to_string();
            let mut any = false;
            for rc in ["/etc/zshrc", "/etc/bashrc"] {
                let text = std::fs::read_to_string(sys.path(rc)).unwrap_or_default();
                if text.contains("nix-daemon.sh") || text.contains("cranix-shell-hook") {
                    continue;
                }
                any = true;
                steps.push(Step::Line {
                    path: rc.into(),
                    line: line.clone(),
                });
            }
            if any {
                steps.push(Step::File {
                    path: "/etc/cranix-shell-hook.sh".into(),
                    contents: shell_hook(sys.platform),
                    mode: 0o644,
                });
            }
        }
    }
}

/// A fresh install: nothing of Nix on the target.
pub fn install(sys: &System, o: &Options) -> Vec<Step> {
    let mut steps = Vec::new();
    if sys.platform == Platform::MacOs && !sys.path("/nix").exists() {
        steps.push(Step::Line {
            path: "/etc/synthetic.conf".into(),
            line: "nix".into(),
        });
        steps.push(Step::Command {
            what: "create the /nix mount point".into(),
            run: vec![v(&[
                "-",
                "/System/Library/Filesystems/apfs.fs/Contents/Resources/apfs.util",
                "-t",
            ])],
            undo: vec![],
        });
        steps.push(Step::Command {
            what: format!("create the APFS volume '{VOLUME}' at /nix"),
            run: vec![
                v(&[
                    "diskutil",
                    "apfs",
                    "addVolume",
                    &o.apfs_container,
                    "APFS",
                    VOLUME,
                    "-mountpoint",
                    "/nix",
                ]),
                v(&["diskutil", "enableOwnership", "/nix"]),
                // Spotlight indexes a freshly mounted volume at once and then
                // holds it open, which makes the unmount `deleteVolume` does
                // fail. Excluding the store from indexing stops that race; it
                // is best effort, since indexing may be off already or the
                // service absent, and the uninstall retries regardless.
                v(&["-", "mdutil", "-i", "off", "/nix"]),
            ],
            undo: vec![v(&["diskutil", "apfs", "deleteVolume", "/nix"])],
        });
        steps.push(Step::Line {
            path: "/etc/fstab".into(),
            line: "LABEL=Nix\\040Store /nix apfs rw,nobrowse".into(),
        });
    }
    users(sys, o.build_users, &mut steps);
    store_dirs(sys, &mut steps);
    if sys.platform == Platform::MacOs && !sys.is_fake() {
        // The volume, not a directory: its contents go with it. A fake
        // root has no volume, so there /nix is a directory.
        steps.retain(|s| !matches!(s, Step::Dir { path, .. } if path == "/nix"));
    }
    store_ownership(&mut steps);
    steps.push(dir("/nix/var/cranix", 0o755));
    closure_and_profile(o, &mut steps);
    dirs(sys, "/etc/nix", &mut steps);
    steps.push(Step::File {
        path: "/etc/nix/nix.conf".into(),
        contents: nix_conf(sys.platform),
        mode: 0o644,
    });
    daemon(sys, o, &mut steps, false);
    hooks(sys, &mut steps);
    steps
}

/// An upgrade of a Nix or Lix install in place: the store, its database,
/// the profiles, GC roots, users and `nix.conf` stay; the default profile
/// gets a generation with cranix and the daemon is restarted from it.
pub fn upgrade(sys: &System, o: &Options) -> Vec<Step> {
    let mut steps = Vec::new();
    users(sys, o.build_users, &mut steps);
    store_dirs(sys, &mut steps);
    steps.push(dir("/nix/var/cranix", 0o755));
    // Before the profile in the receipt, so undone after it: on uninstall
    // the daemon restarts once the default profile is Nix again.
    steps.push(restart_on_uninstall(sys.platform));
    closure_and_profile(o, &mut steps);
    if !sys.path("/etc/nix/nix.conf").exists() {
        dirs(sys, "/etc/nix", &mut steps);
        steps.push(Step::File {
            path: "/etc/nix/nix.conf".into(),
            contents: nix_conf(sys.platform),
            mode: 0o644,
        });
    }
    // The install's shell hooks stay: they put the default profile, now
    // cranix, on PATH.
    daemon(sys, o, &mut steps, true);
    steps
}

/// An installed cranix moved to another version of it: the default profile
/// gets a generation with the package, the files that the installer wrote
/// and nobody changed get their new contents, and the daemon is restarted.
/// The build users and `nix.conf` stay as they are.
pub fn update(sys: &System, o: &Options, earlier: &[Applied]) -> Vec<Step> {
    let mut steps = Vec::new();
    closure_and_profile(o, &mut steps);
    // Undone after the profile, and only when that was switched.
    let profile = steps.pop();
    steps.push(restart_on_uninstall(sys.platform));
    if !is_current(sys, &o.package) {
        steps.extend(profile);
    }
    let stop = match sys.platform {
        Platform::Linux => stop_units(),
        Platform::MacOs => v(&["-", "launchctl", "bootout", &format!("system/{LABEL}")]),
    };
    steps.push(Step::Command {
        what: "stop the running daemon".into(),
        run: vec![stop],
        undo: vec![],
    });
    let ours = [
        (PLIST, plist()),
        ("/etc/profile.d/cranix.sh", shell_hook(sys.platform)),
        ("/etc/cranix-shell-hook.sh", shell_hook(sys.platform)),
    ];
    for (ours, new) in ours {
        let written = earlier.iter().rev().find_map(|a| match &a.step {
            Step::File {
                path,
                contents,
                mode,
            } if path == ours => Some((contents, *mode)),
            _ => None,
        });
        if let Some((old, mode)) = written
            && *old != new
            && (match std::fs::read_to_string(sys.path(ours)) {
                Ok(now) => now == *old,
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            })
        {
            steps.push(Step::File {
                path: ours.into(),
                contents: new,
                mode,
            });
        }
    }
    let start = match sys.platform {
        Platform::Linux => vec![
            v(&["systemctl", "daemon-reload"]),
            v(&["systemctl", "restart", "nix-daemon.socket"]),
        ],
        Platform::MacOs => vec![v(&["launchctl", "bootstrap", "system", PLIST])],
    };
    steps.push(Step::Command {
        what: "start the daemon from the new version".into(),
        run: start,
        undo: vec![],
    });
    steps
}

/// Whether an install or upgrade got to its last steps, the start of the
/// daemon.
pub fn is_complete(applied: &[Applied]) -> bool {
    applied.iter().any(|a| {
        matches!(&a.step, Step::Command { what, .. }
            if what == "start the daemon" || what == "restart the daemon from the cranix profile")
    })
}

/// Whether the default profile is this package.
pub fn is_current(sys: &System, package: &str) -> bool {
    let profile = sys.path(DEFAULT_PROFILE);
    std::fs::read_link(&profile)
        .and_then(|g| std::fs::read_link(profile.with_file_name(g)))
        .is_ok_and(|p| p == std::path::Path::new(package))
}

/// The socket stops with the service: a client that connects in between
/// would start the old daemon again, and systemd refuses to start a socket
/// whose service runs.
fn stop_units() -> Vec<String> {
    v(&[
        "-",
        "systemctl",
        "stop",
        "nix-daemon.socket",
        "nix-daemon.service",
    ])
}

/// The generation of the Nix that cranix replaced, when it is gone: without
/// it an uninstall would leave a default profile that points nowhere.
pub fn missing_nix(sys: &System, applied: &[Applied]) -> Option<String> {
    let done = applied.iter().find_map(|a| match &a.step {
        Step::Profile { .. } => Some(&a.done),
        _ => None,
    })?;
    let previous = std::path::Path::new(DEFAULT_PROFILE)
        .with_file_name(done.get("previous")?.as_str()?)
        .to_string_lossy()
        .into_owned();
    let gone = std::fs::symlink_metadata(sys.path(&previous)).is_err();
    gone.then_some(previous)
}

/// Restarts the daemon when an upgrade is undone, from the units and the
/// default profile as they are by then.
fn restart_on_uninstall(platform: Platform) -> Step {
    let undo = match platform {
        // The socket starts the restored daemon on the next connection.
        Platform::Linux => vec![
            stop_units(),
            v(&["systemctl", "daemon-reload"]),
            v(&["-", "systemctl", "restart", "nix-daemon.socket"]),
        ],
        Platform::MacOs => vec![
            v(&["-", "launchctl", "bootout", &format!("system/{LABEL}")]),
            v(&["launchctl", "bootstrap", "system", PLIST]),
        ],
    };
    Step::Command {
        what: "restart the daemon".into(),
        run: vec![],
        undo,
    }
}

/// The daemon's service. On an upgrade the running daemon is restarted
/// from the new profile, and again from the old one on uninstall.
fn daemon(sys: &System, o: &Options, steps: &mut Vec<Step>, upgrade: bool) {
    match sys.platform {
        Platform::Linux => {
            let reload = v(&["systemctl", "daemon-reload"]);
            // Units in /run (where /etc is read-only, as on NixOS) are
            // enabled until the next boot.
            let runtime = o.unit_dir.starts_with("/run/");
            let tmpfiles = if runtime {
                "/run/tmpfiles.d"
            } else {
                "/etc/tmpfiles.d"
            };
            let enable: &[&str] = if runtime {
                &[
                    "systemctl",
                    "enable",
                    "--runtime",
                    "--now",
                    "nix-daemon.socket",
                ]
            } else {
                &["systemctl", "enable", "--now", "nix-daemon.socket"]
            };
            let disable: &[&str] = if runtime {
                &[
                    "-",
                    "systemctl",
                    "disable",
                    "--runtime",
                    "--now",
                    "nix-daemon.socket",
                    "nix-daemon.service",
                ]
            } else {
                &[
                    "-",
                    "systemctl",
                    "disable",
                    "--now",
                    "nix-daemon.socket",
                    "nix-daemon.service",
                ]
            };
            if !upgrade {
                steps.push(Step::Command {
                    what: "reload systemd".into(),
                    run: vec![],
                    undo: vec![reload.clone()],
                });
            }
            dirs(sys, &o.unit_dir, steps);
            unit_links(o, steps);
            dirs(sys, tmpfiles, steps);
            steps.push(Step::Link {
                path: format!("{tmpfiles}/nix-daemon.conf"),
                target: format!("{DEFAULT_PROFILE}/lib/tmpfiles.d/nix-daemon.conf"),
            });
            if upgrade {
                steps.push(Step::Command {
                    what: "restart the daemon from the cranix profile".into(),
                    // The socket starts cranix's on the next connection.
                    run: vec![
                        stop_units(),
                        reload,
                        v(&["systemctl", "restart", "nix-daemon.socket"]),
                    ],
                    undo: vec![],
                });
            } else {
                steps.push(Step::Command {
                    what: "start the daemon".into(),
                    run: vec![reload, v(enable)],
                    undo: vec![v(disable)],
                });
            }
        }
        Platform::MacOs => {
            let boot = v(&["launchctl", "bootstrap", "system", PLIST]);
            let out = v(&["-", "launchctl", "bootout", &format!("system/{LABEL}")]);
            if upgrade {
                steps.push(Step::Command {
                    what: "stop the running daemon".into(),
                    run: vec![out.clone()],
                    undo: vec![],
                });
            }
            dirs(sys, "/Library/LaunchDaemons", steps);
            steps.push(Step::File {
                path: PLIST.into(),
                contents: plist(),
                mode: 0o644,
            });
            steps.push(Step::Command {
                what: "start the daemon".into(),
                run: vec![boot],
                undo: vec![out],
            });
        }
    }
}
