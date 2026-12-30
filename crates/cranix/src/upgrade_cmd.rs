//! `upgrade-nix`: installs the latest release of Nix into the profile that
//! the running one is in, as Nix 2.35.6 does.

use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use cranix_core::StorePath;
use cranix_eval::error::Frame;

use crate::installable::{self, Source};
use crate::profiles::DrvName;
use crate::{Cli, explore_cmd, flake_cmd, nix_env_cmd, progress};

const URL_SETTING: &str = "upgrade-nix-store-path-url";

/// `upgrade-nix [--dry-run] [-p DIR] [--nix-store-paths-url URL]`.
pub fn cmd_upgrade_nix(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut dry_run = false;
    let mut profile = None;
    let mut url = cli.settings.get(URL_SETTING).unwrap_or_default();
    // The default names a release of Nix.
    let mut chosen = cli.settings.given.contains(URL_SETTING);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| installable::no_value(a));
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "-p" | "--profile" => profile = Some(PathBuf::from(val()?)),
            "--nix-store-paths-url" => {
                url = val()?;
                chosen = true;
            }
            _ if a.starts_with('-') => return Err(installable::unknown_flag(a)),
            _ => {
                return Err(crate::wrong_usage(format!("unexpected argument '{a}'")));
            }
        }
    }
    let profile = match profile {
        Some(p) => p,
        None => profile_of_nix(cli)?,
    };
    progress::info(&format!(
        "upgrading Nix in profile \"{}\"",
        profile.display()
    ));
    progress::info("querying latest Nix version...");
    let (path, shown) = latest(cli, &url)?;
    let version = DrvName::parse(path.name()).version;
    if !chosen {
        cranix_fetchers::warn(format!(
            "'{shown}' is a release of Nix, which takes the place of cranix in the profile; 'nix-env --rollback' brings cranix back"
        ));
    }
    if dry_run {
        cranix_fetchers::warn(format!("would upgrade to version {version}"));
        return Ok(());
    }
    // Nix adds dots to messages that end in some.
    let dots = match crate::multicall::program() {
        Some(_) => "......",
        None => "...",
    };
    progress::info(&format!("downloading '{shown}'{dots}"));
    explore_cmd::made(cli, &Source::default(), &shown, false)?;
    progress::info(&format!("verifying that '{shown}' works{dots}"));
    verify(cli, &path, &shown)?;
    progress::info(&format!(
        "installing '{shown}' into profile \"{}\"{dots}",
        profile.display()
    ));
    let profile = profile.to_string_lossy().into_owned();
    let install = ["--profile".to_string(), profile, "-i".into(), shown];
    nix_env_cmd::cmd_nix_env(cli, &install)?;
    progress::info(&format!("upgrade to version {version} done"));
    Ok(())
}

/// Runs `nix-env --version` of the release at `path`.
fn verify(cli: &Cli, path: &StorePath, shown: &str) -> Result<(), String> {
    let program = format!("{shown}/bin/nix-env");
    let file = match &cli.remote {
        Some(_) => PathBuf::from(&program),
        None => crate::open_store(cli)?
            .real_path(path)
            .join("bin")
            .join("nix-env"),
    };
    let out = Command::new(&file)
        .arg0(&program)
        .arg("--version")
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|e| format!("executing \"{program}\": {e}"))?;
    if !out.status.success() {
        let how = match out.status.code() {
            Some(c) => format!("failed with exit code {c}"),
            None => "failed due to a signal".to_string(),
        };
        return Err(format!("program \"{program}\" {how}"));
    }
    match String::from_utf8_lossy(&out.stdout).contains("Nix") {
        true => Ok(()),
        false => Err(format!("could not verify that '{program}' works")),
    }
}

/// `path` without `.` and `..`, whatever its links are.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// The profile that the `nix-env` of `$PATH` is in.
fn profile_of_nix(cli: &Cli) -> Result<PathBuf, String> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let is_program = |p: &PathBuf| {
        use std::os::unix::fs::PermissionsExt;
        p.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let dir = std::env::split_paths(&path)
        .find(|d| is_program(&d.join("nix-env")))
        .ok_or("couldn't figure out how Nix is installed, so I can't upgrade it")?;
    progress::info(&format!("found Nix in \"{}\"", dir.display()));
    if dir.to_string_lossy().starts_with("/run/current-system") {
        return Err("Nix on NixOS must be upgraded via 'nixos-rebuild'".into());
    }
    let profile = dir.parent().unwrap_or(Path::new("/")).to_path_buf();
    // Through the links up to one that is among the profiles.
    let mut resolved = profile.clone();
    while !lexical(&resolved).iter().any(|c| c == "profiles") {
        let Ok(target) = std::fs::read_link(&resolved) else {
            break;
        };
        resolved = resolved.parent().unwrap_or(Path::new("/")).join(target);
    }
    progress::info(&format!("found profile \"{}\"", resolved.display()));
    let shown = format!("directory \"{}\"", profile.display());
    if profile.join("manifest.json").exists() {
        return Err(format!(
            "{shown} is managed by 'nix profile' and currently cannot be upgraded by 'nix upgrade-nix'"
        ));
    }
    if !profile.join("manifest.nix").exists() {
        return Err(format!(
            "{shown} does not appear to be part of a Nix profile"
        ));
    }
    let mut view = installable::View::open(cli)?;
    let env = std::fs::canonicalize(&profile).unwrap_or_else(|_| profile.clone());
    let env = crate::parse_store_path(view.dir(), &env.to_string_lossy())?;
    if view.info(&env)?.is_none() {
        return Err(format!("{shown} is not in the Nix store"));
    }
    Ok(profile)
}

/// The store path of the release for this system in the file at `url`, and
/// how it is written.
fn latest(cli: &Cli, url: &str) -> Result<(StorePath, String), String> {
    let tmp = cranix_fetchers::TempDir(crate::private_temp_dir("cranix-upgrade")?);
    let file = tmp.0.join("paths.nix");
    cranix_fetchers::download::download(url, &Default::default(), None, &file)?;
    let text = std::fs::read_to_string(&file).map_err(|e| format!("reading '{url}': {e}"))?;
    let ev = flake_cmd::new_eval(cli, false)?;
    let path = ev
        .eval_string(&text, "/no-such-path")
        .and_then(|v| crate::select_attr_at(&ev, cli, v, cli.system()))
        .and_then(|(v, _)| {
            let r = ev.force_text(&v);
            // As Nix writes it.
            r.map_err(|mut e| {
                let frame = "while evaluating the path tho latest nix version";
                e.trace.push(Frame::new(frame.to_string(), None));
                e
            })
        })
        .map_err(|e| crate::render_error(&ev, cli, &e))?;
    if !path.starts_with(&format!("{}/", ev.store.dir.as_str())) {
        return Err(format!("path \"{path}\" is not in the Nix store"));
    }
    Ok((ev.store.dir.parse(&path)?, path))
}
