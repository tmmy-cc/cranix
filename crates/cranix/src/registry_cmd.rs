//! `cranix registry …`: Nix's flake registry commands, which the multicall
//! `nix registry` entries call directly and `cranix registry` spells out.

use std::path::Path;

use cranix_fetchers::registry::{Registry, registries};

use crate::flake_cmd;
use crate::profiles::absolute;

/// The registry file `--registry` names.
fn registry_file(flag: Option<&str>) -> Result<String, String> {
    match flag {
        None => Ok(cranix_fetchers::registry::user_registry_path()),
        Some(v) => absolute(Path::new(v)).map(|p| p.to_string_lossy().into_owned()),
    }
}

/// The registry argument `url`: a flake reference written as `flake:NAME=URL`
/// changes NAME for the rest of this command line, and names the user's
/// registry; any other value names a registry file.
fn registry_argument(url: &str) -> Result<(), String> {
    let Some(rest) = url.strip_prefix("flake:") else {
        return Ok(());
    };
    if let Some((from, to)) = rest.split_once('=') {
        let from = flake_cmd::parse_flake_reference(from, true)?;
        let to = flake_cmd::parse_flake_reference(to, true)?;
        let mut extra = cranix_fetchers::Attrs::new();
        if !to.subdir.is_empty() {
            extra.insert("dir".into(), cranix_fetchers::Attr::Str(to.subdir.clone()));
        }
        cranix_fetchers::registry::override_registry(from.input, to.input, extra);
    }
    Ok(())
}

/// Handles one subcommand with its arguments.
pub fn cmd_registry(cli: &crate::Cli, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let mut registry = None;
    let mut positional = Vec::new();
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--registry" => {
                registry = Some(
                    it.next()
                        .ok_or("--registry requires an argument")?
                        .to_string(),
                )
            }
            "--" => positional.extend(it.by_ref().cloned()),
            a if a.starts_with('-') => {}
            a => positional.push(a.to_string()),
        }
    }
    let file = |r: Option<&str>| -> Result<String, String> {
        let f = registry_file(r)?;
        // A registry file that does not exist yet is empty, as Nix's is.
        if !f.starts_with("flake:") && !Path::new(&f).exists() {
            Registry::default().write(&f)?;
        }
        Ok(f)
    };
    match sub {
        // Every registry, then the flag registry, in Nix's order.
        "list" => {
            if let Some(a) = positional.first() {
                return Err(format!("unexpected argument '{a}'{}", crate::try_help()));
            }
            let store = crate::open_store(cli)?;
            registry_argument(&registry_file(registry.as_deref())?)?;
            let regs = registries(&store);
            let mut lines = Vec::new();
            for (r, name) in [
                (&regs[1].1, "user"),
                (&regs[2].1, "system"),
                (&regs[3].1, "global"),
            ] {
                for e in &r.entries {
                    lines.push(format!("{name:<6} {} {}", e.from_ref(), e.to));
                }
            }
            // The command line overrides come last, as Nix's.
            for e in &regs[0].1.entries {
                lines.push(format!("flag   {} {}", e.from_ref(), e.to));
            }
            for l in lines {
                println!("{l}");
            }
            Ok(())
        }
        "add" => {
            let (Some(from), Some(to)) = (positional.first(), positional.get(1)) else {
                return Err(more_arguments());
            };
            if let Some(extra) = positional.get(2) {
                return Err(unexpected_argument(extra));
            }
            let f = flake_cmd::parse_flake_reference(from, true)?;
            let path = file(registry.as_deref())?;
            if path.starts_with("flake:") {
                // `--registry flake:NAME=URL` changes NAME, not a file.
                registry_argument(&path)?;
                registry_argument(to)?;
                return Ok(());
            }
            let t = flake_cmd::parse_flake_reference(to, false)?;
            let mut r = Registry::read(&path);
            let mut extra = cranix_fetchers::Attrs::new();
            if !t.subdir.is_empty() {
                extra.insert("dir".into(), cranix_fetchers::Attr::Str(t.subdir.clone()));
            }
            r.remove(&f.input);
            r.add(f.input, t.input, extra);
            r.write(&path).map_err(|e| e.to_string())
        }
        "remove" => {
            let Some(url) = positional.first() else {
                return Err(more_arguments());
            };
            if let Some(extra) = positional.get(1) {
                return Err(unexpected_argument(extra));
            }
            let path = file(registry.as_deref())?;
            if path.starts_with("flake:") || url.starts_with("flake:") {
                registry_argument(&path)?;
                registry_argument(url)?;
                return Ok(());
            }
            let mut r = Registry::read(&path);
            r.remove(&flake_cmd::parse_flake_reference(url, true)?.input);
            r.write(&path).map_err(|e| e.to_string())
        }
        "pin" => {
            let Some(url) = positional.first() else {
                return Err(more_arguments());
            };
            if let Some(extra) = positional.get(2) {
                return Err(unexpected_argument(extra));
            }
            let path = file(registry.as_deref())?;
            if path.starts_with("flake:") {
                return Err(format!("'{path}' is not a registry file"));
            }
            let store = crate::open_store(cli)?;
            let from = flake_cmd::parse_flake_reference(url, false)?;
            let to = flake_cmd::parse_flake_reference(positional.get(1).unwrap_or(url), false)?;
            let (_, locked) = to.resolve(&store, false)?.input.fetch_to_store(&store)?;
            if !locked.is_locked() {
                eprintln!("warning: flake '{locked}' is not locked");
            }
            let mut r = Registry::read(&path);
            let mut extra = cranix_fetchers::Attrs::new();
            if !from.subdir.is_empty() {
                extra.insert(
                    "dir".into(),
                    cranix_fetchers::Attr::Str(from.subdir.clone()),
                );
            }
            r.remove(&from.input);
            r.add(from.input, locked, extra);
            r.write(&path).map_err(|e| e.to_string())
        }
        "resolve" => {
            let store = crate::open_store(cli)?;
            for r in &positional {
                let f = flake_cmd::parse_flake_reference(r, true)?;
                let resolved = f.resolve(&store, false)?;
                println!("{resolved}");
            }
            Ok(())
        }
        "" => Err("usage: cranix registry list|add|remove|resolve".into()),
        s => Err(format!("unknown registry subcommand '{s}'")),
    }
}

fn nix_help() -> String {
    let exe = std::env::args().next().unwrap_or_else(|| "nix".into());
    format!("{exe} --help")
}

fn more_arguments() -> String {
    format!(
        "error: more arguments are required\nTry '{}' for more information.",
        nix_help()
    )
}

fn unexpected_argument(a: &str) -> String {
    format!(
        "error: unexpected argument '{a}'\nTry '{}' for more information.",
        nix_help()
    )
}
