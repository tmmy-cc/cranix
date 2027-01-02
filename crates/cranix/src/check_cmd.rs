//! `store repair` and `config check`.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use cranix_daemon::client::{Connection, UriKind};
use cranix_daemon::proto;

use crate::store_paths::Operands;
use crate::{Cli, progress, remote};

/// `store repair INSTALLABLE...`: fetches or builds again what was changed
/// of the paths.
pub fn cmd_repair(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut operands = Operands::new(&mut args, false)?;
    for a in args {
        operands.accept(&a)?;
    }
    repair_paths(cli, operands.paths(cli)?.1)
}

/// Repairs each of `paths`, also when another one fails, and tries those
/// that failed again when others were repaired, which they may be built from.
pub fn repair_paths(
    cli: &Cli,
    paths: impl IntoIterator<Item = cranix_core::StorePath>,
) -> Result<(), String> {
    let mut todo: Vec<_> = paths.into_iter().collect();
    let errors = loop {
        let (mut left, mut errors) = (Vec::new(), Vec::new());
        for p in &todo {
            if let Err(e) = repair_path(cli, p) {
                cranix_store::interrupt::check()?;
                left.push(p.clone());
                errors.push(e);
            }
        }
        if left.is_empty() || left.len() == todo.len() {
            break errors;
        }
        todo = left;
    };
    progress::close();
    match errors.is_empty() {
        true => Ok(()),
        false => Err(errors.join("\n")),
    }
}

/// Fetches or builds the store path `p` again.
fn repair_path(cli: &Cli, p: &cranix_core::StorePath) -> Result<(), String> {
    if let Some(u) = &cli.remote {
        return remote::Session::with_settings(u, cli)?.repair(std::slice::from_ref(p));
    }
    let mut opts = crate::build_options(cli);
    remote::configure_builders(&mut opts, &cli.settings.builders)?;
    let store = crate::open_store(cli)?;
    store.repair_path(p, &opts)
}

fn verdict(pass: bool, text: &str) -> bool {
    println!("[{}] {text}", if pass { "PASS" } else { "FAIL" });
    pass
}

/// The directories of `$PATH`.
fn path_dirs() -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).collect()
}

/// Whether one version of Nix is in `dirs`, and if not, what to say of it.
fn one_nix(dirs: &[PathBuf]) -> Result<(), String> {
    let found: BTreeSet<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::canonicalize(d.join("nix-env")).ok())
        .filter_map(|p| Some(p.parent()?.to_path_buf()))
        .collect();
    match found.len() {
        0 => Err("No nix-env found in PATH.".into()),
        1 => Ok(()),
        _ => Err(format!(
            "Multiple versions of nix found in PATH:\n{}",
            list(&found)
        )),
    }
}

fn list(dirs: &BTreeSet<PathBuf>) -> String {
    dirs.iter()
        .map(|d| format!("  \"{}\"\n", d.display()))
        .collect()
}

/// The directories among `dirs` that belong to a user environment of the
/// store at `store_dir` but are not reached through a `profiles` directory,
/// where the collector looks for roots.
fn unrooted_profiles(dirs: &[PathBuf], store_dir: &Path) -> BTreeSet<PathBuf> {
    let in_profiles = |p: &Path| {
        p.components()
            .any(|c| matches!(c, Component::Normal(n) if n == "profiles"))
    };
    let mut out = BTreeSet::new();
    for dir in dirs {
        let Some(mut profile) = dir.parent().map(Path::to_path_buf) else {
            continue;
        };
        let env = match std::fs::canonicalize(&profile) {
            Ok(e) if e.starts_with(store_dir) => e,
            _ => continue,
        };
        if !env.to_string_lossy().ends_with("user-environment") {
            continue;
        }
        while !in_profiles(&profile) {
            let Ok(target) = std::fs::read_link(&profile) else {
                break;
            };
            profile = profile.parent().unwrap_or(Path::new("/")).join(target);
        }
        if !in_profiles(&profile) {
            out.insert(dir.clone());
        }
    }
    out
}

fn protocol(v: u64) -> String {
    format!("{}.{}", v >> 8, v & 0xff)
}

/// `config check`: looks for problems of the installation.
pub fn cmd_config_check(cli: &Cli) -> Result<(), String> {
    let mut good = true;
    let as_nix = crate::multicall::program().is_some();
    let mut served = proto::PROTOCOL_VERSION;
    let (url, local, store_dir, trusted) = if let Some(u) = crate::store_url(cli) {
        let cache = crate::open_cache(&u, &cli.settings)?;
        let dir = cache.info()?.store_dir;
        let shown = cranix_store::binary_cache::redact_url(&u);
        if as_nix {
            // Nix compares the version of the daemon protocol with none.
            served = 0;
        }
        (shown, false, dir, u.starts_with("file://").then_some(true))
    } else if let Some(u) = &cli.remote {
        let mut trusted = None;
        let dir = remote::Session::open(u)?.store_dir()?;
        if !matches!(u.kind, UriKind::Ssh { .. }) {
            let c = Connection::open(u)?;
            served = c.daemon_protocol;
            trusted = c.trusted;
        }
        let local = matches!(u.kind, UriKind::Unix(_) | UriKind::Program(_));
        let shown = match &u.kind {
            UriKind::Unix(p) if *p == cranix_daemon::client::default_socket() => "daemon".into(),
            _ => u.to_string(),
        };
        (shown, local, dir.as_str().to_string(), trusted)
    } else {
        let dir = crate::open_local_store(cli)?.dir.as_str().to_string();
        ("local".to_string(), true, dir, Some(true))
    };
    progress::close();
    eprintln!("Running checks against store uri: {url}");
    if local {
        let dirs = path_dirs();
        good &= match one_nix(&dirs) {
            Ok(()) => verdict(true, "PATH contains only one nix version."),
            Err(e) => verdict(false, &e),
        };
        let unrooted = unrooted_profiles(&dirs, Path::new(&store_dir));
        good &= match unrooted.is_empty() {
            true => verdict(true, "All profiles are gcroots."),
            false => verdict(
                false,
                &format!(
                    "Found profiles that no 'profiles' directory leads to.\n\
                     Their generations may have no root, so that a garbage collection\n\
                     can delete what they link to.\n\n{}\n",
                    list(&unrooted)
                ),
            ),
        };
    }
    good &= match served == proto::PROTOCOL_VERSION {
        true => verdict(true, "Client protocol matches store protocol."),
        false if as_nix => verdict(
            false,
            &format!(
                "Warning: protocol version of this client does not match the store.\n\
                 While this is not necessarily a problem it's recommended to keep the client in\n\
                 sync with the daemon.\n\nClient protocol: {}\nStore protocol: {}\n\n",
                protocol(proto::PROTOCOL_VERSION),
                match served {
                    0 => "unknown".into(),
                    v => protocol(v),
                }
            ),
        ),
        false => verdict(
            false,
            &format!(
                "Warning: the protocol versions of this client and the store differ.\n\
                 This need not be a problem, but both are best kept at the same version.\n\n\
                 Client protocol: {}\nStore protocol: {}\n\n",
                protocol(proto::PROTOCOL_VERSION),
                protocol(served)
            ),
        ),
    };
    match trusted {
        Some(t) => {
            let not = if t { "" } else { "not " };
            println!("[INFO] You are {not}trusted by store uri: {url}");
        }
        None => println!("[INFO] Store uri: {url} doesn't have a notion of trusted user"),
    }
    match good {
        true => Ok(()),
        false => std::process::exit(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn the_path_is_checked() {
        let tmp = std::env::temp_dir().join(format!("cranix-config-check-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let tmp = fs::canonicalize(tmp).unwrap();
        let store = tmp.join("store");
        let (a, b) = (tmp.join("a/bin"), tmp.join("b/bin"));
        for d in [&a, &b, &store.join("x-user-environment/bin")] {
            fs::create_dir_all(d).unwrap();
        }
        assert_eq!(
            one_nix(&[a.clone(), b.clone()]).unwrap_err(),
            "No nix-env found in PATH."
        );
        fs::write(a.join("nix-env"), "").unwrap();
        // The same program by another name is the same version.
        symlink(a.join("nix-env"), b.join("nix-env")).unwrap();
        assert!(one_nix(&[a.clone(), b.clone()]).is_ok());
        fs::remove_file(b.join("nix-env")).unwrap();
        fs::write(b.join("nix-env"), "").unwrap();
        assert!(one_nix(&[a.clone(), b]).unwrap_err().contains("Multiple"));

        let env = store.join("x-user-environment");
        fs::create_dir_all(tmp.join("profiles")).unwrap();
        symlink(&env, tmp.join("profiles/p-1-link")).unwrap();
        symlink("profiles/p-1-link", tmp.join("good")).unwrap();
        symlink(&env, tmp.join("bad")).unwrap();
        let dirs = [tmp.join("good/bin"), tmp.join("bad/bin"), a];
        let found = unrooted_profiles(&dirs, &store);
        assert_eq!(found, BTreeSet::from([tmp.join("bad/bin")]));
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn protocols_are_shown_in_two_parts() {
        assert_eq!(protocol(1 << 8 | 38), "1.38");
    }
}
