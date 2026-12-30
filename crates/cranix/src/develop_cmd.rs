//! `develop` and `print-dev-env`: the environment that a build of a
//! derivation starts with, in a shell or as code for one.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::Ordering;

use cranix_core::StorePath;
use cranix_eval::eval::Eval;
use cranix_fetchers::{git, hg};
use serde_json::Value;

use crate::flake_cmd::{self, Installable, RunArgs, exec, interactive_bash, shell_quote};
use crate::installable::{self, Item, Source};
use crate::{Cli, JsonPretty, dev_json, profiles};

/// Variables of the build that a shell has its own values of.
const IGNORED: [&str; 16] = [
    "BASHOPTS",
    "HOME",
    "NIX_BUILD_TOP",
    "NIX_ENFORCE_PURITY",
    "NIX_LOG_FD",
    "NIX_REMOTE",
    "PPID",
    "SHELLOPTS",
    "SSL_CERT_FILE",
    "TEMP",
    "TEMPDIR",
    "TERM",
    "TMP",
    "TMPDIR",
    "TZ",
    "UID",
];
/// Lists that the shell's own values are added to.
const KEPT: [&str; 2] = ["PATH", "XDG_DATA_DIRS"];

/// The environment of an installable.
struct Environment {
    /// The store path that holds it.
    path: String,
    vars: Value,
    /// The flake that it comes from.
    flake: Option<Installable>,
}

fn environment(ev: &Rc<Eval>, cli: &Cli, a: &RunArgs) -> Result<Environment, String> {
    let spec = &a.specs[0];
    let (path, vars, flake) = if !a.source.is_value()
        && installable::names_store_path(&ev.store.dir, spec)
    {
        let (mut view, items) = installable::resolve(cli, &a.source, vec![spec.clone()])?;
        match &items[..] {
            // What a profile of `--profile` points at.
            [Item::Path(p, _)] if p.name().ends_with("-env") => {
                let vars = dev_json::read_environment(ev, cli, p)?;
                (ev.store.dir.print(p), vars, None)
            }
            _ => {
                // Nix takes no path in place of the derivation that made it.
                let as_nix = cranix_store::failure::AS_NIX.load(Ordering::Relaxed);
                let made = |i: &Item| matches!(i, Item::Path(p, _) if !p.name().ends_with(".drv"));
                if as_nix && items.iter().any(made) {
                    return Err(format!(
                        "argument '{spec}' did not evaluate to a derivation"
                    ));
                }
                let drv = view.derivers(&items)?;
                let drv = drv.first().ok_or("the installable has no derivation")?;
                let (path, vars) = dev_json::environment(ev, cli, drv)?;
                (path, vars, None)
            }
        }
    } else {
        let (drv, flake) = flake_cmd::dev_drv(ev, cli, &a.source, spec)?;
        let (path, vars) = dev_json::environment(ev, cli, &drv)?;
        (path, vars, flake)
    };
    if let Some(p) = &a.profile {
        let p = profiles::absolute(Path::new(p))?;
        profiles::set_generation(cli, &ev.store, &p, &path)?;
    }
    Ok(Environment { path, vars, flake })
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

/// The paths of the outputs in `vars`, by their names.
fn outputs(vars: &Value) -> Result<BTreeMap<String, String>, String> {
    let of = &vars["variables"]["outputs"];
    if let Some(named) = of["value"].as_object() {
        return Ok(named
            .iter()
            .map(|(n, p)| (n.clone(), text(p).into()))
            .collect());
    }
    let names: Vec<&str> = match (&of["value"], of.is_null()) {
        (_, true) => return Err("derivation does not have an 'outputs' attribute".into()),
        (Value::Array(all), _) => all.iter().map(text).collect(),
        (one, _) => text(one).split_whitespace().collect(),
    };
    let path = |n: &str| text(&vars["variables"][n]["value"]).to_string();
    Ok(names.into_iter().map(|n| (n.into(), path(n))).collect())
}

/// Assigns the variables and defines the functions of `vars`.
fn definitions(vars: &Value) -> String {
    let mut out = String::new();
    let none = serde_json::Map::new();
    let all = vars["variables"].as_object().unwrap_or(&none);
    for (name, var) in all.iter().filter(|(n, _)| !IGNORED.contains(&n.as_str())) {
        let value = &var["value"];
        let quoted = |v: &Value| shell_quote(text(v));
        let _ = match (text(&var["type"]), value) {
            ("array", Value::Array(items)) => {
                let items: String = items.iter().map(|v| quoted(v) + " ").collect();
                writeln!(out, "declare -a {name}=({items})")
            }
            ("associative", Value::Object(items)) => {
                let items: String = items
                    .iter()
                    .map(|(k, v)| format!("[{}]={} ", shell_quote(k), quoted(v)))
                    .collect();
                writeln!(out, "declare -A {name}=({items})")
            }
            ("exported", v) => writeln!(out, "{name}={}\nexport {name}", quoted(v)),
            ("var", v) => writeln!(out, "{name}={}", quoted(v)),
            _ => Ok(()),
        };
    }
    for (name, body) in vars["bashFunctions"].as_object().unwrap_or(&none) {
        let _ = write!(out, "{name} ()\n{{\n{}}}\n", text(body));
    }
    out
}

/// The shell code that makes the environment, whose outputs are below the
/// working directory. The files of structured attributes go into `tmp`.
fn code(
    ev: &Rc<Eval>,
    cli: &Cli,
    a: &RunArgs,
    env: &Environment,
    tmp: &Path,
) -> Result<String, String> {
    let mut out = String::from("unset shellHook\n");
    for v in KEPT {
        let _ = writeln!(out, "{v}=${{{v}:-}}\nnix_saved_{v}=\"${v}\"");
    }
    out.push_str(&definitions(&env.vars));
    for v in KEPT {
        let _ = writeln!(out, "{v}=\"${v}${{nix_saved_{v}:+:$nix_saved_{v}}}\"");
    }
    // Made when the code runs: direnv keeps the code and sources it long
    // after this process.
    out.push_str("export NIX_BUILD_TOP=\"$(mktemp -d -t nix-shell.XXXXXX)\"\n");
    for v in ["TMP", "TMPDIR", "TEMP", "TEMPDIR"] {
        let _ = writeln!(out, "export {v}=\"$NIX_BUILD_TOP\"");
    }
    out.push_str("eval \"${shellHook:-}\"\n");

    let below = PathBuf::from(crate::cwd()).join("outputs");
    let mut rewrites: Vec<(String, String)> = Vec::new();
    for (name, path) in outputs(&env.vars)? {
        rewrites.push((path, below.join(name).to_string_lossy().into_owned()));
    }
    for (spec, dir) in &a.redirects {
        let dir = profiles::absolute(Path::new(dir))?;
        let dir = dir.to_string_lossy();
        for p in redirected(ev, cli, &a.source, spec)? {
            let from = ev.store.dir.print(&p);
            if !out.contains(&from) {
                let what = installable::what(cli, &a.source, spec);
                eprintln!(
                    "warning: '{what}' (path '{from}') is not used by this build environment"
                );
                continue;
            }
            eprintln!("redirecting '{from}' to '\"{dir}\"'");
            rewrites.push((from, dir.to_string()));
        }
    }
    if let Some(files) = env.vars["structuredAttrs"].as_object() {
        for (file, var) in [
            (".attrs.sh", "NIX_ATTRS_SH_FILE"),
            (".attrs.json", "NIX_ATTRS_JSON_FILE"),
        ] {
            let to = tmp.join(file);
            let contents = files.get(file).map(text).unwrap_or_default();
            fs::write(&to, contents).map_err(|e| format!("writing '{}': {e}", to.display()))?;
            let from = text(&env.vars["variables"][var]["value"]).to_string();
            rewrites.push((from, to.to_string_lossy().into_owned()));
        }
    }
    for (from, to) in rewrites.iter().filter(|(from, _)| !from.is_empty()) {
        out = out.replace(from, to);
    }
    Ok(out)
}

/// The paths that `spec` of `--redirect` stands for.
fn redirected(
    ev: &Rc<Eval>,
    cli: &Cli,
    source: &Source,
    spec: &str,
) -> Result<Vec<StorePath>, String> {
    let specs = [spec.to_string()];
    let items = installable::items_of(cli, source, &specs, &ev.store.dir, &mut Some(ev.clone()))?;
    let mut out = Vec::new();
    for i in items.into_iter().flatten() {
        let (d, names) = match i {
            Item::Path(p, _) => {
                out.push(p);
                continue;
            }
            Item::Built(d, names) => (d, names),
        };
        let drv = ev.store.read_derivation(&d)?;
        for o in names.unwrap_or_else(|| drv.outputs.keys().cloned().collect()) {
            out.extend(ev.store.output_path(&d, &drv, &o)?);
        }
    }
    Ok(out)
}

pub fn print_dev_env(
    ev: &Rc<Eval>,
    cli: &Cli,
    a: &RunArgs,
    pretty: &JsonPretty,
) -> Result<(), String> {
    let env = environment(ev, cli, a)?;
    if a.json {
        crate::print_json(pretty, &env.vars);
        return Ok(());
    }
    let tmp = crate::store_paths::Scratch(crate::private_temp_dir("nix-dev-env")?);
    println!("{}", code(ev, cli, a, &env, &tmp.0)?);
    Ok(())
}

/// The prompt that `bash-prompt` and its like set.
fn prompt(cli: &Cli, flake: Option<&Installable>) -> String {
    // The `nixConfig` of the flake overrides the configuration.
    let setting = |k: &str| match flake.and_then(|i| i.locked.flake.config.get(k)) {
        Some(cranix_eval::flake::ConfigValue::Str(v)) => v.clone(),
        _ => cli.settings.get(k).unwrap_or_default(),
    };
    let mut out = String::new();
    for (name, assign, rest) in [
        ("bash-prompt", "PS1=", ""),
        ("bash-prompt-prefix", "PS1=", "\"$PS1\""),
        ("bash-prompt-suffix", "PS1+=", ""),
    ] {
        let v = setting(name);
        if !v.is_empty() {
            let v = shell_quote(&v);
            let _ = writeln!(out, "[ -n \"$PS1\" ] && {assign}{v}{rest};");
        }
    }
    out
}

/// Starts bash in the environment, or runs a phase or a command there.
pub fn develop(ev: &Rc<Eval>, cli: &Cli, a: &RunArgs) -> Result<(), String> {
    let env = environment(ev, cli, a)?;
    let tmp = crate::private_temp_dir("nix-develop")?;
    let mut rc = code(ev, cli, a, &env, &tmp)?;
    let rcfile = tmp.join("rc");
    let shown = shell_quote(&rcfile.to_string_lossy());
    let _ = writeln!(rc, "command rm -f {shown}");
    // It stays for the files of structured attributes.
    if env.vars["structuredAttrs"].is_null() {
        let _ = writeln!(rc, "command rmdir {}", shell_quote(&tmp.to_string_lossy()));
    }
    let interactive = a.phase.is_none() && a.command.is_none();
    if let Some(p) = &a.phase {
        // `buildPhase` sets the variable, and `checkPhase` asks for it.
        let _ = write!(
            rc,
            "foundMakefile=1\nif declare -f runPhase >/dev/null; then\n  runPhase {p}Phase\nelse\n  runHook {p}Phase\nfi\n"
        );
    } else if let Some(c) = &a.command {
        let words: Vec<String> = c.iter().map(|x| shell_quote(x)).collect();
        let _ = writeln!(rc, "exec {}", words.join(" "));
    } else {
        rc = format!(
            "[ -n \"$PS1\" ] && [ -e ~/.bashrc ] && source ~/.bashrc;\nshopt -u expand_aliases\n{rc}\nshopt -s expand_aliases\n{}",
            prompt(cli, env.flake.as_ref())
        );
    }
    let found = interactive_bash(ev, cli, &a.source.flags, env.flake.as_ref());
    let bash = found.clone().unwrap_or_else(|| "bash".into());
    let _ = writeln!(rc, "SHELL={}", shell_quote(&bash));
    if let Some(dir) = found.as_deref().and_then(|b| Path::new(b).parent()) {
        let _ = writeln!(rc, "PATH=\"{}${{PATH:+:$PATH}}\"", dir.display());
    }
    fs::write(&rcfile, rc).map_err(|e| format!("writing '{}': {e}", rcfile.display()))?;
    // Phases expect the source.
    if a.phase.is_some()
        && let Some(dir) = env.flake.as_ref().and_then(|i| {
            let input = &i.locked.flake.resolved_ref.input;
            git::local_path(input).or_else(|| hg::local_path(input))
        })
    {
        std::env::set_current_dir(&dir).map_err(|e| format!("chdir to '{dir}' failed: {e}"))?;
    }
    let mut vars = BTreeMap::from([
        ("SHELL".to_string(), bash.clone()),
        ("NIX_GCROOT".to_string(), env.path),
    ]);
    let rcfile = rcfile.to_string_lossy().into_owned();
    if !interactive {
        return exec(&bash, &[rcfile], &vars);
    }
    if std::io::stdin().is_terminal() {
        return exec(&bash, &["--rcfile".into(), rcfile], &vars);
    }
    // For commands from a pipe bash reads `$BASH_ENV` in place of a file.
    vars.insert("BASH_ENV".into(), rcfile);
    exec(&bash, &[], &vars)
}
