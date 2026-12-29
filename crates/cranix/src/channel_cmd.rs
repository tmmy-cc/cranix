//! `nix-channel`: the channels in `~/.nix-channels` and the profile that
//! holds their files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use crate::Cli;
use crate::profiles::{self, nix_string};

fn usage(message: impl std::fmt::Display) -> String {
    crate::usage_error("nix-channel", message)
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Op {
    Add,
    Remove,
    List,
    Update,
    ListGenerations,
    Rollback,
}

/// `nix-channel`, with `args` as Nix takes them.
pub fn cmd_nix_channel(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (op, args) = parse(args)?;
    let channels = Channels::of(cli)?;
    match (op, args.as_slice()) {
        (Op::Add, [url]) => channels.add(url, &name_of(url)),
        (Op::Add, [url, name]) => channels.add(url, name),
        (Op::Add, _) => Err(usage("'--add' requires one or two arguments")),
        (Op::Remove, [name]) => {
            let mut all = channels.read()?;
            all.remove(name);
            channels.write(&all)?;
            channels.nix_env(cli, &["--uninstall", name])
        }
        (Op::Remove, _) => Err(usage("'--remove' requires one argument")),
        (Op::List, []) => {
            for (name, url) in channels.read()? {
                println!("{name} {url}");
            }
            Ok(())
        }
        (Op::List, _) => Err(usage("'--list' expects no arguments")),
        (Op::Update, names) => channels.update(cli, &names.iter().cloned().collect()),
        (Op::ListGenerations, []) => channels.nix_env(cli, &["--list-generations"]),
        (Op::ListGenerations, _) => Err(usage("'--list-generations' expects no arguments")),
        (Op::Rollback, []) => channels.nix_env(cli, &["--rollback"]),
        (Op::Rollback, [to]) => channels.nix_env(cli, &["--switch-generation", to]),
        (Op::Rollback, _) => Err(usage("'--rollback' has at most one argument")),
    }
}

fn parse(args: &[String]) -> Result<(Op, Vec<String>), String> {
    let mut op = None;
    let mut rest = Vec::new();
    for a in args {
        op = Some(match a.as_str() {
            "--add" => Op::Add,
            "--remove" => Op::Remove,
            "--list" => Op::List,
            "--update" => Op::Update,
            "--list-generations" => Op::ListGenerations,
            "--rollback" => Op::Rollback,
            _ if crate::installable::is_verbosity(a) => continue,
            _ if a.starts_with('-') => return Err(usage(format!("unsupported argument '{a}'"))),
            _ => {
                rest.push(a.clone());
                continue;
            }
        });
    }
    Ok((op.ok_or_else(|| usage("no command specified"))?, rest))
}

/// The last component of `url`, whatever ends it.
fn base_name(url: &str) -> &str {
    let url = url.trim_end_matches('/');
    url.rsplit('/').next().unwrap_or(url)
}

/// The name `--add` gives the channel at `url`.
fn name_of(url: &str) -> String {
    let base = base_name(url);
    let base = base.strip_suffix("-unstable").unwrap_or(base);
    base.strip_suffix("-stable").unwrap_or(base).to_string()
}

/// `name` with the version that `url` ends with, such as `nixos-25.05`,
/// which `nix-env -q` then shows.
fn name_with_version(name: &str, url: &str) -> String {
    let base = base_name(url);
    let version = base
        .match_indices('-')
        .find(|(i, _)| base[i + 1..].starts_with(|c: char| c.is_ascii_digit()));
    format!("{name}{}", version.map_or("", |(i, _)| &base[i..]))
}

/// By name.
type Urls = BTreeMap<String, String>;

struct Channels {
    file: PathBuf,
    profile: PathBuf,
    defexpr: PathBuf,
}

impl Channels {
    fn of(cli: &Cli) -> Result<Channels, String> {
        let file = match profiles::use_xdg(&cli.settings) {
            true => profiles::nix_user_state_dir().join("channels"),
            false => profiles::home().join(".nix-channels"),
        };
        Ok(Channels {
            file,
            profile: profiles::profiles_dir()?.join("channels"),
            defexpr: profiles::default_defexpr(&cli.settings),
        })
    }

    fn read(&self) -> Result<Urls, String> {
        let text = match fs::read_to_string(&self.file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            r => r.map_err(|e| format!("reading '{}': {e}", self.file.display()))?,
        };
        let lines = text.lines().map(str::trim_start);
        Ok(lines
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| {
                let mut words = l.split_whitespace();
                let url = words.next()?.trim_end_matches('/');
                let name = words.next().unwrap_or(base_name(url));
                Some((name.to_string(), url.to_string()))
            })
            .collect())
    }

    fn write(&self, channels: &Urls) -> Result<(), String> {
        let lines = channels.iter().map(|(name, url)| format!("{url} {name}\n"));
        if let Some(dir) = self.file.parent() {
            let _ = fs::create_dir_all(dir);
        }
        fs::write(&self.file, lines.collect::<String>())
            .map_err(|e| format!("writing '{}': {e}", self.file.display()))
    }

    fn add(&self, url: &str, name: &str) -> Result<(), String> {
        if !["file://", "http://", "https://"]
            .iter()
            .any(|s| url.starts_with(s))
        {
            return Err(format!("invalid channel URL '{url}'"));
        }
        let ok = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if !name.starts_with(ok) || !name.chars().all(|c| ok(c) || c == '.' || c == '-') {
            return Err(format!("invalid channel identifier '{name}'"));
        }
        let mut channels = self.read()?;
        channels.insert(name.to_string(), url.to_string());
        self.write(&channels)
    }

    /// `nix-env` on the profile of the channels.
    fn nix_env(&self, cli: &Cli, args: &[&str]) -> Result<(), String> {
        let profile = self.profile.to_string_lossy();
        let args: Vec<String> = ["--profile", &profile]
            .iter()
            .chain(args)
            .map(|a| a.to_string())
            .collect();
        crate::nix_env_cmd::cmd_nix_env(cli, &args)
    }

    /// Fetches the channels `names`, or all, and makes a generation of the
    /// profile with every channel.
    fn update(&self, cli: &Cli, names: &BTreeSet<String>) -> Result<(), String> {
        let store = crate::open_local_store(cli)?;
        let mut packages = Vec::new();
        for (name, url) in self.read()? {
            let shown = nix_string(&name_with_version(&name, &url));
            if !names.is_empty() && !names.contains(&name) {
                // The files it has now stay.
                let link = self.profile.join(&name);
                let target = fs::read_link(&link)
                    .map_err(|e| format!("reading symbolic link '{}': {e}", link.display()))?;
                let kept = target.parent().unwrap_or(&target).to_string_lossy();
                packages.push(format!(
                    "_: rec {{ name = {shown}; type = \"derivation\"; outputs = [ \"out\" ]; \
                     system = \"builtin\"; outPath = builtins.storePath {}; \
                     out = {{ inherit outPath; }}; }}",
                    nix_string(&kept)
                ));
                continue;
            }
            let src = store.dir.print(&fetch(&store, &url)?);
            packages.push(format!(
                "f: f {{ name = {shown}; channelName = {}; src = builtins.storePath {}; }}",
                nix_string(&name),
                nix_string(&src)
            ));
        }
        eprintln!("unpacking {} channels...", packages.len());
        let tmp = crate::private_temp_dir("cranix-channels")?;
        let file = tmp.join("unpack-channel.nix");
        let done = fs::write(&file, UNPACK)
            .map_err(|e| format!("writing '{}': {e}", file.display()))
            .and_then(|()| {
                let file = file.to_string_lossy();
                let mut args = vec!["--file", &file, "--install", "--remove-all"];
                args.push("--from-expression");
                args.extend(packages.iter().map(String::as_str));
                args.push("--quiet");
                self.nix_env(cli, &args)
            });
        let _ = fs::remove_dir_all(&tmp);
        done?;
        // `<nixpkgs>` and `nix-env -i` look here.
        if self.defexpr.is_symlink() {
            let _ = fs::remove_file(&self.defexpr);
        }
        fs::create_dir_all(&self.defexpr)
            .map_err(|e| format!("creating '{}': {e}", self.defexpr.display()))?;
        profiles::force_link(&self.profile, &self.defexpr.join("channels"))
    }
}

const UNPACK: &str = r#"{ name, channelName, src }:

derivation {
  inherit name channelName src;
  system = "builtin";
  builder = "builtin:unpack-channel";
  preferLocalBuild = true;
}
"#;

/// The archive with the files of the channel at `url`, which is one itself
/// or the directory of one.
fn fetch(store: &cranix_store::Store, url: &str) -> Result<cranix_core::StorePath, String> {
    use cranix_fetchers::download::download_file;
    let headers = Default::default();
    let is_archive = |p: &str| {
        [".tar.gz", ".tar.bz2", ".tar.xz"]
            .iter()
            .any(|e| p.ends_with(e))
    };
    let found = download_file(store, url, base_name(url), &headers)?;
    if is_archive(found.store_path.name()) {
        return Ok(found.store_path);
    }
    // A redirect to a release is followed once, for all its files.
    let of = found.effective_url.trim_end_matches('/').to_string();
    let get = |name: &str| download_file(store, &format!("{of}/{name}"), name, &headers);
    get("nixexprs.tar.xz")
        .or_else(|_| get("nixexprs.tar.bz2"))
        .map(|r| r.store_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for (url, name, version) in [
            ("https://h/channels/nixpkgs-unstable", "nixpkgs", ""),
            ("https://h/channels/nixos-25.05/", "nixos-25.05", "-25.05"),
            ("https://h/x-stable", "x", ""),
            ("https://h/a-b-1-c", "a-b-1-c", "-1-c"),
        ] {
            assert_eq!(name_of(url), name);
            assert_eq!(name_with_version("n", url), format!("n{version}"));
        }
    }
}
