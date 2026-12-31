//! `cranix-installer install | upgrade | uninstall`.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cranix_installer::plan::{self, Existing, Options};
use cranix_installer::steps::Step;
use cranix_installer::system::{Platform, System};
use cranix_installer::{Installed, apply, read_receipt, revert};

const USAGE: &str = "\
usage: cranix-installer install | upgrade | uninstall [options]

  install     set up cranix as the system's Nix: build users and group, /nix
              (on macOS an APFS volume), nix.conf, the daemon under systemd or
              launchd and the shell profile hook
  upgrade     switch an existing Nix, Lix or older cranix to this one in place; the
              store, its database, profiles, GC roots and nix.conf stay
  uninstall   revert every change recorded in the receipt
              (/nix/var/cranix/receipt.json)

options:
  --dry-run              print the plan and change nothing
  --yes                  do not ask before changing the system
  --root DIR             act on a fake root: every path is below DIR and the
                         commands that change the host are logged to
                         DIR/cranix-installer-commands.log instead of run
  --platform linux|macos the target's platform (default: this host's)
  --package PATH         the cranix package to install, a store path
                         (default: the package this installer belongs to)
  --closure DIR          load the closure in DIR: store/ with the paths and
                         Nix's registration or .reginfo file
  --cranix PATH          the cranix binary that registers the closure
                         (default: cranix next to this installer)
  --build-users N        how many build users to create (default 32)
  --systemd-unit-dir DIR where the daemon's units are linked
                         (default /etc/systemd/system)
  --apfs-container DISK  the APFS container of the store volume
                         (default: the one holding /)
  --version              print the version
";

struct Args {
    cmd: String,
    dry_run: bool,
    yes: bool,
    root: PathBuf,
    platform: Platform,
    package: Option<String>,
    closure: Option<String>,
    cranix: Option<PathBuf>,
    build_users: u32,
    unit_dir: String,
    apfs_container: Option<String>,
}

fn parse() -> Result<Args, String> {
    let mut a = Args {
        cmd: String::new(),
        dry_run: false,
        yes: false,
        root: PathBuf::from("/"),
        platform: Platform::host(),
        package: None,
        closure: None,
        cranix: None,
        build_users: 32,
        unit_dir: "/etc/systemd/system".into(),
        apfs_container: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(x) = it.next() {
        let mut val = || it.next().ok_or_else(|| format!("{x} requires an argument"));
        match x.as_str() {
            "--dry-run" | "--plan" => a.dry_run = true,
            "--yes" | "-y" | "--no-confirm" => a.yes = true,
            "--root" => a.root = PathBuf::from(val()?),
            "--platform" => a.platform = Platform::parse(&val()?)?,
            "--package" => a.package = Some(val()?),
            "--closure" => a.closure = Some(val()?),
            "--cranix" => a.cranix = Some(PathBuf::from(val()?)),
            "--build-users" => {
                a.build_users = val()?.parse().map_err(|_| "--build-users needs a number")?
            }
            "--systemd-unit-dir" => a.unit_dir = val()?,
            "--apfs-container" => a.apfs_container = Some(val()?),
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--version" => {
                println!("cranix-installer {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            c if !c.starts_with('-') && a.cmd.is_empty() => a.cmd = c.to_string(),
            c => return Err(format!("unknown argument '{c}'\n{USAGE}")),
        }
    }
    if a.cmd.is_empty() {
        return Err(USAGE.into());
    }
    if a.root != Path::new("/") {
        a.root = std::fs::canonicalize(&a.root)
            .map_err(|e| format!("--root {}: {e}", a.root.display()))?;
    }
    Ok(a)
}

/// The installer's own package: `PKG/bin/cranix-installer`.
fn own_package() -> Option<PathBuf> {
    let exe = std::fs::canonicalize(std::env::current_exe().ok()?).ok()?;
    let pkg = exe.parent()?.parent()?.to_path_buf();
    pkg.starts_with("/nix/store/").then_some(pkg)
}

fn apfs_container(sys: &System) -> String {
    sys.query(&["diskutil", "info", "/"])
        .and_then(|out| {
            out.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("APFS Container:")
                    .or_else(|| l.trim().strip_prefix("Part of Whole:"))
                    .map(|v| v.trim().to_string())
            })
        })
        .unwrap_or_else(|| "disk1".into())
}

fn confirm(a: &Args, sys: &System) -> Result<(), String> {
    if a.yes || sys.is_fake() {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err("not on a terminal: pass --yes to change the system".into());
    }
    eprint!("Proceed? [y/N] ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if matches!(line.trim(), "y" | "Y" | "yes") {
        Ok(())
    } else {
        Err("cancelled".into())
    }
}

fn run() -> Result<(), String> {
    let a = parse()?;
    if a.root == Path::new("/") {
        if a.platform != Platform::host() {
            return Err(format!(
                "--platform {} needs --root: this host is not {0}",
                a.platform.name()
            ));
        }
        // SAFETY: geteuid has no preconditions.
        if !a.dry_run && unsafe { libc::geteuid() } != 0 {
            return Err(format!(
                "'{}' changes the system and must run as root (or try --dry-run)",
                a.cmd
            ));
        }
    }
    let cranix = a
        .cranix
        .clone()
        .or_else(|| {
            std::env::current_exe()
                .ok()
                .map(|e| e.with_file_name("cranix"))
        })
        .unwrap_or_else(|| PathBuf::from("cranix"));
    let sys = System {
        root: a.root.clone(),
        platform: a.platform,
        cranix,
    };
    let mut log = |s: &str| eprintln!("{s}");
    match a.cmd.as_str() {
        "install" | "upgrade" => {
            let package = match &a.package {
                Some(p) => p.clone(),
                None => own_package()
                    .ok_or("pass --package: this installer is not in a store package")?
                    .to_string_lossy()
                    .into_owned(),
            };
            if !package.starts_with("/nix/store/") {
                return Err(format!("--package {package} is not in /nix/store"));
            }
            let o = Options {
                package,
                closure: a.closure.clone(),
                build_users: a.build_users,
                unit_dir: a.unit_dir.clone(),
                apfs_container: match (&a.apfs_container, sys.platform) {
                    (Some(c), _) => c.clone(),
                    (None, Platform::MacOs) => apfs_container(&sys),
                    (None, Platform::Linux) => String::new(),
                },
            };
            let existing = plan::existing(&sys);
            let mut kind = a.cmd.clone();
            let mut installed = Installed::default();
            let steps = match (a.cmd.as_str(), &existing) {
                ("install", Existing::Cranix) => {
                    return Err(format!(
                        "cranix is installed already (receipt {}); move it to this version with 'cranix-installer upgrade'",
                        plan::RECEIPT
                    ));
                }
                (_, Existing::Cranix) => {
                    let unfinished;
                    (kind, installed.applied, unfinished) = read_receipt(&sys)?;
                    if kind == "partial" {
                        return Err("an earlier change was undone only in part; 'cranix-installer uninstall' completes that, and deletes the store if the installer made it".into());
                    }
                    if !plan::is_complete(&installed.applied) {
                        return Err("the install was cut off before the daemon started; revert it with 'cranix-installer uninstall', then run it again".into());
                    }
                    if let Some(kept) = unfinished {
                        println!("completing an upgrade that was cut off");
                        installed.unfinished = true;
                        let mut i = 0;
                        installed.applied.retain(|a| {
                            i += 1;
                            i <= kept
                                || !matches!(a.step, Step::Command { .. } | Step::Closure { .. })
                        });
                    } else if plan::is_current(&sys, &o.package) {
                        println!("the default profile is {} already", o.package);
                        return Ok(());
                    }
                    plan::update(&sys, &o, &installed.applied)
                }
                ("install", Existing::Nothing) => plan::install(&sys, &o),
                ("install", Existing::Nix(what)) => {
                    return Err(format!(
                        "found {what} at /nix; switch it to cranix with 'cranix-installer upgrade'"
                    ));
                }
                ("upgrade", Existing::Nix(_)) => plan::upgrade(&sys, &o),
                _ => {
                    return Err(
                        "no Nix install found at /nix to upgrade; use 'cranix-installer install'"
                            .into(),
                    );
                }
            };
            println!(
                "cranix-installer {} on {} ({}):",
                a.cmd,
                sys.root.display(),
                sys.platform.name()
            );
            for (i, s) in steps.iter().enumerate() {
                println!("  {:>2}. {}", i + 1, s.describe());
            }
            if a.dry_run {
                println!("dry run: nothing was changed");
                return Ok(());
            }
            confirm(&a, &sys)?;
            apply(&kind, &sys, installed, steps, &mut log)?;
            eprintln!(
                "done; the receipt is {}. Open a new shell to use cranix as nix.",
                plan::RECEIPT
            );
            Ok(())
        }
        "uninstall" => {
            let (kind, applied, _) = read_receipt(&sys)?;
            if let Some(p) = plan::missing_nix(&sys, &applied) {
                return Err(format!(
                    "{p}, the generation of the Nix that cranix replaced, was deleted; link it to a Nix package in the store, then uninstall"
                ));
            }
            println!(
                "cranix-installer uninstall on {} reverts the {kind}:",
                sys.root.display()
            );
            for (i, e) in applied.iter().rev().enumerate() {
                println!(
                    "  {:>2}. undo: {}",
                    i + 1,
                    e.step.describe().lines().next().unwrap_or_default()
                );
            }
            if a.dry_run {
                println!("dry run: nothing was changed");
                return Ok(());
            }
            confirm(&a, &sys)?;
            revert(&sys, applied, &mut log)?;
            if sys.platform == Platform::MacOs && kind == "install" {
                eprintln!("done; /nix disappears at the next reboot.");
            } else {
                eprintln!("done.");
            }
            Ok(())
        }
        c => Err(format!("unknown command '{c}'\n{USAGE}")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
