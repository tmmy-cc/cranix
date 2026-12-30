//! `nix fmt`, `nix formatter build` and `nix formatter run`: the formatter
//! of the flake in the current directory, as Nix 2.35.6 runs it.

use std::path::Path;

use cranix_eval::eval::err;
use cranix_eval::flake::LockFlags;
use cranix_eval::flake::flakeref;
use cranix_eval::value::Sym;
use cranix_eval::{Eval, Value};

use crate::Cli;
use crate::flake_cmd::{self, FlakeFlags};
use crate::installable::{self, Source};
use crate::profiles::absolute;

/// `nix fmt` and `nix formatter …`: `build` builds and links the program,
/// `run` (the default) runs it. The arguments before `--` are the formatter
/// targets, those after it its flags.
pub fn cmd_formatter(cli: &Cli, args: &[String], fmt: bool) -> Result<(), String> {
    let (sub, rest): (&str, &[String]) = match args.first().map(String::as_str) {
        Some("build") if !fmt => ("build", &args[1..]),
        Some("run") if !fmt => ("run", &args[1..]),
        // `fmt` runs, as `formatter run` does.
        _ if fmt => ("run", args),
        _ => {
            let exe = std::env::args().next().unwrap_or_else(|| "nix".into());
            return Err(format!(
                "nix formatter requires a sub-command. Available sub-commands:\n\n  \u{b7} build\n  \u{b7} run\nTry '{exe}' --help for more information."
            ));
        }
    };
    let mut args = rest.to_vec();
    let source = take_formatter_flags(&mut args)?;
    let flags = &source.flags;
    let (mine, extra): (Vec<String>, Vec<String>) = match args.iter().position(|a| a == "--") {
        Some(i) => (args[..i].to_vec(), args[i + 1..].to_vec()),
        None => (args.clone(), Vec::new()),
    };
    let mut out_link: Option<String> = None;
    let mut no_link = false;
    let mut targets: Vec<String> = Vec::new();
    let mut it = mine.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--out-link" => {
                out_link = Some(it.next().ok_or("--out-link requires an argument")?.clone());
            }
            "--no-link" => no_link = true,
            // The formatter's output goes to standard output either way.
            "--json" => {}
            f if f.starts_with('-') => {
                return Err(format!("unrecognised flag '{f}'{}", crate::try_help()));
            }
            a => targets.push(a.to_string()),
        }
    }
    // The flake of the project: PRJ_ROOT, as Nix has it, or the current
    // directory or the nearest parent with a flake.nix.
    let flake = match std::env::var("PRJ_ROOT").ok().filter(|p| !p.is_empty()) {
        Some(p) => p,
        None => match crate::find_flake_root() {
            Some(p) => p,
            None => {
                let dir = crate::cwd();
                eprintln!("path \"{dir}\" does not contain a 'flake.nix', searching up");
                return Err("could not find a flake.nix file".into());
            }
        },
    };
    let ev = flake_cmd::new_eval(cli, flags.impure)?;
    (|| -> Result<(), String> {
        let formatter = if source.is_value() {
            let v = source.select(&ev, cli, &mut None, ".");
            let v = v.map_err(|e| crate::render_error(&ev, cli, &e))?;
            if sub == "run" {
                return Err("the formatter that runs is that of a flake".into());
            }
            v
        } else {
            select_formatter(&ev, cli, flags, &flake)?
        };
        let drvs = flake_cmd::drvs_of(&ev, cli, &formatter).map_err(|e| e.to_string())?;
        let outs = flake_cmd::realise(&ev, cli, &drvs)?;
        if let Some(o) = outs.first() {
            // Only a warning: the formatter may be a portable program.
            ev.store
                .ensure_path(&ev.store.dir.parse(o).map_err(|e| e.to_string())?)?;
        }
        let prog = program(&ev, &formatter, outs.first())?;
        // The program itself, wherever the store keeps its tree.
        let real = ev.store.resolve(&prog);
        let real = std::fs::canonicalize(&real).unwrap_or(real);
        let program = real.to_string_lossy().into_owned();
        if sub == "build" {
            println!("{program}");
            if !no_link {
                // As Nix's link, which points at the formatter's output.
                let target = outs.first().cloned().unwrap_or_else(|| program.clone());
                let link = absolute(Path::new(out_link.as_deref().unwrap_or("result")))?;
                let _ = std::fs::remove_file(&link);
                std::os::unix::fs::symlink(&target, &link)
                    .map_err(|e| format!("creating '{}': {e}", link.display()))?;
                ev.store.add_indirect_root(&link)?;
            }
            return Ok(());
        }
        let mut argv = vec![program];
        argv.extend(targets.iter().cloned());
        argv.extend(extra.iter().cloned());
        let status = std::process::Command::new(&argv[0])
            .args(&argv[1..])
            .status()
            .map_err(|_| format!("unable to execute '{}': Not a directory", argv[0]))?;
        if !status.success() {
            // The formatter's own message goes first, as Nix's does.
            let code = status.code().unwrap_or(1);
            return Err(format!(
                "'{}' failed with exit code {code}",
                argv.first().cloned().unwrap_or_default()
            ));
        }
        Ok(())
    })()
}

/// The flake options of the formatter commands; `--json`, the out-link
/// options and the arguments after `--` stay for the command.
fn take_formatter_flags(args: &mut Vec<String>) -> Result<Source, String> {
    let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let after = args.split_off(end);
    // The flake options only; everything else (targets, --json, the
    // out-link options) is the formatter's or the command's.
    let mut it = std::mem::take(args).into_iter();
    let mut flake = Vec::new();
    while let Some(a) = it.next() {
        let takes_value = matches!(
            a.as_str(),
            "-f" | "--file"
                | "--expr"
                | "--update-input"
                | "--override-input"
                | "--override-flake"
                | "--reference-lock-file"
                | "--output-lock-file"
        );
        let two = matches!(a.as_str(), "--override-input" | "--override-flake");
        if takes_value {
            flake.push(a);
            flake.extend(it.next());
            if two {
                flake.extend(it.next());
            }
        } else if matches!(
            a.as_str(),
            "--impure"
                | "--no-write-lock-file"
                | "--no-update-lock-file"
                | "--recreate-lock-file"
                | "--commit-lock-file"
                | "--no-registries"
                | "--refresh"
        ) {
            flake.push(a);
        } else {
            args.push(a);
        }
    }
    let flags = installable::take_source(&mut flake)?;
    args.extend(after);
    Ok(flags)
}

/// `formatter.<system>` of the flake at `flake`, on its own: another path
/// than an installable.
fn select_formatter(
    ev: &Eval,
    cli: &Cli,
    flags: &FlakeFlags,
    flake: &str,
) -> Result<Value, String> {
    let r = flakeref::parse(flake, Some(&crate::cwd()), false, true)?;
    let lock = LockFlags {
        use_registries: Some(false),
        allow_unlocked: true,
        ..flags.lock.clone()
    };
    let locked = cranix_eval::flake::lock_flake(ev, &r, &lock).map_err(|e| e.to_string())?;
    let outputs = cranix_eval::flake::call_flake(ev, &locked).map_err(|e| e.to_string())?;
    let a = ev.force_attrs(&outputs).map_err(|e| e.to_string())?;
    let resolved = &locked.flake.resolved_ref;
    let Some(formatter) = a.get(&Sym::new("formatter")) else {
        return Err(format!(
            "flake '{resolved}' does not provide attribute 'formatter.{}'",
            cli.system()
        ));
    };
    let formatter = ev.force_attrs(&formatter).map_err(|e| e.to_string())?;
    let Some(m) = formatter.get(&Sym::new(cli.system())) else {
        return Err(format!(
            "flake '{resolved}' does not provide attribute 'formatter.{}'",
            cli.system()
        ));
    };
    ev.force(&m).map_err(|e| e.to_string())
}

/// The path of the formatter's program: a string or a path as it is, or
/// `bin/PNAME` (`bin/NAME` without a pname) of the derivation's output.
fn program(ev: &Eval, v: &Value, out: Option<&String>) -> Result<String, String> {
    match ev.force(v).map_err(|e| e.to_string())? {
        Value::Str(s) => Ok(s.s.to_string()),
        Value::Path(_) => {
            let mut ctx = Default::default();
            ev.coerce_to_string(
                v,
                &cranix_eval::eval::CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut ctx,
            )
            .map_err(|e| e.to_string())
        }
        _ => {
            let a = ev.force_attrs(v).map_err(|e| e.to_string())?;
            let name = match a.get_str("pname") {
                Some(p) => ev.force_text(&p).map_err(|e| e.to_string())?,
                None => {
                    let name = a
                        .get_str("name")
                        .ok_or(())
                        .or_else(|_| err("formatter has no name"))
                        .map_err(|e| e.to_string())?;
                    let name = ev.force_text(&name).map_err(|e| e.to_string())?;
                    let parsed = ev
                        .call(&ev.global("__parseDrvName").unwrap(), Value::str(name))
                        .map_err(|e| e.to_string())?;
                    let parsed = ev.force_attrs(&parsed).map_err(|e| e.to_string())?;
                    let n = parsed
                        .get_str("name")
                        .ok_or(())
                        .or_else(|_| err("bad derivation name"))
                        .map_err(|e| e.to_string())?;
                    ev.force_text(&n).map_err(|e| e.to_string())?
                }
            };
            let out = out.ok_or("formatter has no output")?;
            Ok(format!("{out}/bin/{name}"))
        }
    }
}
