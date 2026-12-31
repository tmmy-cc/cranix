//! `nix-shell`: a shell in the build environment of a derivation, or with
//! packages, and the interpreter of `#!` scripts.

use std::collections::BTreeMap;
use std::fs;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use cranix_core::{Derivation, StorePath};
use cranix_eval::R;
use cranix_eval::eval::Eval;
use cranix_eval::value::Value;

use crate::{ArgVal, Cli, flake_cmd};

/// Marks the script whose `#!` lines gave the arguments.
const SCRIPT: &str = "--script";
/// The arguments of the script, as a JSON list.
const SCRIPT_ARGS: &str = "--script-args";

fn usage(message: impl std::fmt::Display) -> String {
    crate::usage_error("nix-shell", message)
}

/// The words of a `#!` line, quoted as in a shell.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = None::<String>;
    let mut quote = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('\''), c) => word.get_or_insert_default().push(c),
            (_, '\\') => word.get_or_insert_default().extend(chars.next()),
            (None, '"' | '\'') => {
                word.get_or_insert_default();
                quote = Some(c);
            }
            (None, c) if c.is_whitespace() => out.extend(word.take()),
            (_, c) => word.get_or_insert_default().push(c),
        }
    }
    out.extend(word);
    out
}

/// The arguments `args` of `nix-shell`, which come from the script when the
/// first of them is one: a file that starts with `#!`.
pub fn from_script(args: Vec<String>) -> Vec<String> {
    let Some(script) = args.first() else {
        return args;
    };
    let text = fs::read(script).unwrap_or_default();
    if !text.starts_with(b"#!") {
        return args;
    }
    let text = String::from_utf8_lossy(&text);
    let given = serde_json::json!(args[1..]).to_string();
    let mut out = vec![SCRIPT.to_string(), script.clone()];
    out.extend([SCRIPT_ARGS.to_string(), given]);
    for line in text.lines().skip(1) {
        let line = line.strip_prefix("#!").map(str::trim_start);
        let given = line.and_then(|l| l.strip_prefix("nix-shell"));
        if let Some(given) = given.filter(|g| g.starts_with(char::is_whitespace)) {
            out.extend(words(given));
        }
    }
    out
}

/// Sets `IN_NIX_SHELL`, which expressions read, when `argv` calls
/// `nix-shell`.
///
/// # Safety
///
/// No other thread may run.
pub unsafe fn set_marker(argv: &[String]) {
    let name = argv.first().and_then(|a| a.rsplit('/').next());
    if name != Some("nix-shell") {
        return;
    }
    let args = from_script(argv[1..].to_vec());
    let last = args.iter().rfind(|a| *a == "--pure" || *a == "--impure");
    let pure = last.is_some_and(|a| a == "--pure");
    // SAFETY: the caller guarantees it.
    unsafe { std::env::set_var("IN_NIX_SHELL", if pure { "pure" } else { "impure" }) };
}

/// The variables that a pure shell keeps.
const KEPT: &[&str] = &[
    "HOME",
    "XDG_RUNTIME_DIR",
    "USER",
    "LOGNAME",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "WAYLAND_SOCKET",
    "PATH",
    "TERM",
    "IN_NIX_SHELL",
    "NIX_SHELL_PRESERVE_PROMPT",
    "TZ",
    "PAGER",
    "NIX_BUILD_SHELL",
    "SHLVL",
    "http_proxy",
    "https_proxy",
    "ftp_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "FTP_PROXY",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];

/// `<nixpkgs>`, or the `nixpkgs` of the registry where no channel or
/// `nix-path` has one.
const NIXPKGS: &str = "(let found = builtins.tryEval <nixpkgs>; in \
     if found.success then found.value else (builtins.getFlake \"nixpkgs\").outPath)";

#[derive(Default)]
struct Args {
    script: Option<PathBuf>,
    script_args: Vec<String>,
    attrs: Vec<String>,
    rest: Vec<String>,
    dry_run: bool,
    /// Whether the shell waits for commands after `command`.
    interactive: bool,
    command: String,
    exclude: Vec<String>,
    expr: bool,
    packages: bool,
    pure: bool,
    keep: Vec<String>,
    stdin: bool,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        interactive: std::io::stdin().is_terminal() && std::io::stderr().is_terminal(),
        ..Default::default()
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("'{arg}' requires an argument"))
        };
        match arg.as_str() {
            SCRIPT => a.script = Some(PathBuf::from(value()?)),
            SCRIPT_ARGS => {
                a.script_args = serde_json::from_str(&value()?).map_err(|e| e.to_string())?;
            }
            "-A" | "--attr" => a.attrs.push(value()?),
            "--drv-link" | "-o" | "--out-link" => {
                value()?;
            }
            "--add-drv-link" | "--indirect" | "--no-out-link" | "--no-link" | "--check"
            | "--run-env" | "--repair" => {}
            "--dry-run" => a.dry_run = true,
            "--command" => a.command = value()? + "\nexit",
            "--run" => {
                a.interactive = false;
                a.command = value()? + "\nexit";
            }
            "--exclude" => a.exclude.push(value()?),
            "-E" | "--expr" => a.expr = true,
            "--pure-shell" => a.pure = true,
            "--impure-shell" => a.pure = false,
            "-p" | "--packages" => a.packages = true,
            "--keep" => a.keep.push(value()?),
            "-" => a.stdin = true,
            "-i" if a.script.is_some() => {
                a.interactive = false;
                a.command = value()?;
            }
            _ if crate::installable::is_verbosity(arg) || crate::multicall::is_unused_here(arg) => {
            }
            _ if arg.starts_with('-') => {
                return Err(usage(format!("unrecognised flag '{arg}'")));
            }
            _ => a.rest.push(arg.clone()),
        }
    }
    if a.packages && a.expr {
        return Err(usage("'-p' and '-E' are mutually exclusive"));
    }
    if let (Some(script), false) = (&a.script, a.interactive)
        && let Some(interpreter) = args
            .iter()
            .position(|x| x == "-i")
            .and_then(|i| args.get(i + 1))
    {
        a.command = interpret(interpreter, &script.to_string_lossy(), &a.script_args);
    }
    Ok(a)
}

/// The shell code that runs `script` with `interpreter`.
fn interpret(interpreter: &str, script: &str, args: &[String]) -> String {
    let args: String = args.iter().map(|a| quote(a) + " ").collect();
    let script = quote(script);
    // Perl runs what the `#!` line names unless it is called by a name
    // without "perl" in it.
    let name = match interpreter.contains("perl") {
        true => "-a PERL",
        false => "",
    };
    match interpreter.contains("ruby") {
        // Ruby reads the `#!` line too, except of a file that it loads.
        true => format!("exec {name} {interpreter} -e 'load(ARGV.shift)' -- {script} {args}"),
        false => format!("exec {name} {interpreter} {script} {args}"),
    }
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Makes a directory relative to the file or directory `file` that Nix
/// expressions have: its `shell.nix` or `default.nix`.
fn shell_file(file: &Path, look: bool) -> Result<PathBuf, String> {
    if !file.is_dir() {
        return Ok(file.to_path_buf());
    }
    let (shell, default) = (file.join("shell.nix"), file.join("default.nix"));
    if !look && shell.exists() {
        let name = "nix-shell-always-looks-for-shell-nix";
        eprintln!(
            "warning: Skipping '{}', because the setting '{name}' is disabled. This is a deprecated behavior. Consider enabling '{name}'.",
            shell.display()
        );
        if default.exists() {
            return Ok(default);
        }
    }
    ["shell.nix", "default.nix"]
        .iter()
        .map(|f| file.join(f))
        .find(|f| f.exists())
        .ok_or_else(|| {
            format!(
                "neither 'shell.nix' nor 'default.nix' found in '{}'",
                file.display()
            )
        })
}

pub fn cmd_nix_shell(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut a = parse(args)?;
    let cwd = PathBuf::from(crate::cwd());
    let base = match a.script.as_ref().and_then(|s| s.parent()) {
        Some(d) => cwd.join(d),
        None => cwd.clone(),
    };
    let setting = |name: &str| cli.settings.get(name).as_deref() != Some("false");
    let at_script = setting("nix-shell-shebang-arguments-relative-to-script");
    let look = setting("nix-shell-always-looks-for-shell-nix");
    let expr_base = if at_script { &base } else { &cwd };
    // Paths in `--arg` are relative to the script too.
    let mut cli = cli.clone();
    for (_, v) in &mut cli.args {
        if let ArgVal::Expr(e) = v {
            *v = ArgVal::ExprAt(std::mem::take(e), expr_base.to_string_lossy().into_owned());
        }
    }
    let ev = crate::new_eval(&cli)?;
    if a.packages {
        let inputs: String = a.rest.iter().map(|p| format!("({p}) ")).collect();
        a.rest = vec![format!(
            "{{...}}@args: with import {NIXPKGS} args; \
             (pkgs.runCommandCC or pkgs.runCommand) \"shell\" {{ buildInputs = [ {inputs}]; }} \"\""
        )];
        a.expr = true;
    } else if !a.expr && a.rest.is_empty() && !a.stdin {
        if !["shell.nix", "default.nix"]
            .iter()
            .any(|f| cwd.join(f).exists())
        {
            return Err(
                "no argument specified and no 'shell.nix' or 'default.nix' file found in the working directory"
                    .into(),
            );
        }
        let shell = !look && cwd.join("shell.nix").exists();
        a.rest.push(if shell { "shell.nix" } else { "." }.into());
    }
    let mut drvs = Vec::new();
    if a.stdin {
        let text = std::io::read_to_string(std::io::stdin())
            .map_err(|e| format!("reading standard input: {e}"))?;
        a.rest = vec![text];
        a.expr = true;
    }
    for r in &a.rest {
        if a.expr {
            let v = ev.eval_string(r, &expr_base.to_string_lossy());
            add_derivations(&cli, &ev, &a.attrs, v, &mut drvs)?;
            continue;
        }
        if let Some(tree) = crate::named_tree(r) {
            let tree = format!(
                "let d = {tree}; in import (if builtins.pathExists (d + \"/shell.nix\") then d + \"/shell.nix\" else d)"
            );
            let v = ev.eval_string(&tree, &cwd.to_string_lossy());
            add_derivations(&cli, &ev, &a.attrs, v, &mut drvs)?;
            continue;
        }
        let file = base.join(r).components().collect::<PathBuf>();
        let shown = file.to_string_lossy();
        let in_store = ev.store.dir.to_store_path(&shown);
        if let Some((p, rest)) = in_store
            && p.name().ends_with(".drv")
            && rest.is_empty()
        {
            drvs.push(p);
            continue;
        }
        let v = ev.import_main(&shell_file(&file, look)?.to_string_lossy());
        add_derivations(&cli, &ev, &a.attrs, v, &mut drvs)?;
    }
    let [drv_path] = drvs.as_slice() else {
        return Err(usage("nix-shell requires a single derivation"));
    };
    enter(&cli, &ev, &a, drv_path)
}

/// Adds the derivations at `attrs` of `v`, which functions with an argument
/// `inNixShell` give for a shell.
fn add_derivations(
    cli: &Cli,
    ev: &Rc<Eval>,
    attrs: &[String],
    v: R<Value>,
    out: &mut Vec<StorePath>,
) -> Result<(), String> {
    let mut told = cli.clone();
    told.args
        .push(("inNixShell".into(), ArgVal::Expr("true".into())));
    let cli_for = |v: &Value| match v {
        Value::Lambda(def, _)
            if def.get().formals.as_ref().is_some_and(|f| {
                let mut names = f.entries.iter();
                names.any(|(name, _)| name.as_str() == "inNixShell")
            }) =>
        {
            &told
        }
        _ => cli,
    };
    let whole = [String::new()];
    let attrs = if attrs.is_empty() { &whole } else { attrs };
    let mut found = Vec::new();
    v.and_then(|v| {
        let v = ev.force(&v)?;
        for attr in attrs {
            let x = match attr.as_str() {
                "" => v.clone(),
                attr => crate::select_attr(ev, cli_for(&v), v.clone(), attr)?,
            };
            let x = ev.force(&x)?;
            let x = crate::auto_call(ev, cli_for(&x), x)?;
            crate::collect_drvs(ev, cli_for(&x), &x, &mut found)?;
        }
        Ok(())
    })
    .map_err(|e| crate::render_error(ev, cli, &e))?;
    out.extend(found.into_iter().map(|(p, _)| p));
    Ok(())
}

/// The bash that the shell runs: `$NIX_BUILD_SHELL`, or the interactive one
/// of nixpkgs.
fn bash(cli: &Cli, ev: &Rc<Eval>) -> Result<String, (String, Option<StorePath>)> {
    if let Some(shell) = std::env::var("NIX_BUILD_SHELL")
        .ok()
        .filter(|s| !s.is_empty())
    {
        return Ok(shell);
    }
    let expr = format!("(import {NIXPKGS} {{}}).bashInteractive");
    let mut found = Vec::new();
    let r = ev
        .eval_string(&expr, "/")
        .and_then(|v| crate::collect_drvs(ev, cli, &v, &mut found));
    match (r, found.pop()) {
        (Ok(()), Some((drv, _))) => Err((String::new(), Some(drv))),
        (Ok(()), None) => Err((
            "the 'bashInteractive' attribute in <nixpkgs> did not evaluate to a derivation".into(),
            None,
        )),
        (Err(e), _) => Err((crate::render_error(ev, cli, &e), None)),
    }
}

fn enter(cli: &Cli, ev: &Rc<Eval>, a: &Args, drv_path: &StorePath) -> Result<(), String> {
    let drv = ev.store.read_derivation(drv_path)?;
    let mut wanted = Vec::new();
    let (mut shell, mut shell_drv) = ("bash".to_string(), None);
    match bash(cli, ev) {
        Ok(s) => shell = s,
        Err((_, Some(d))) => {
            wanted.push((d.clone(), "out".to_string()));
            shell_drv = Some(d);
        }
        Err((e, None)) => {
            eprintln!(
                "error: {}",
                e.trim_start_matches("error:")
                    .trim_start_matches(char::is_whitespace)
            );
            notice!("uses bash from your environment");
        }
    }
    for (d, outputs) in &drv.input_drvs {
        let shown = ev.store.dir.print(d);
        if !excluded(ev, &a.exclude, &shown)? {
            wanted.extend(outputs.iter().map(|o| (d.clone(), o.clone())));
        }
    }
    if a.dry_run {
        let mut all = cranix_store::wanted::Wanted::default();
        for (d, o) in &wanted {
            all.add(d, Some(&[o.clone()].into()));
        }
        let srcs: Vec<StorePath> = drv.input_srcs.iter().cloned().collect();
        if let Some(u) = &cli.remote {
            let mut s = crate::remote::Session::with_settings(u, cli)?;
            return s.show_missing(&ev.store, &all, &srcs);
        }
        let m = ev
            .store
            .query_missing(&all, &srcs, cli.settings.build.substitution())?;
        crate::print_plan(&ev.store.dir, &m, &ev.store.build_order(&m));
        return Ok(());
    }
    let missing: Vec<StorePath> = drv
        .input_srcs
        .iter()
        .filter(|p| !ev.store.is_valid(p))
        .cloned()
        .collect();
    if !missing.is_empty() {
        crate::remote::fetch(&ev.store, cli, &missing, None)?;
    }
    let built = flake_cmd::realise_opt(ev, cli, &wanted, true, crate::build_options(cli))?;
    if shell_drv.is_some() {
        let out = ev.store.resolve(&built[0]);
        shell = format!("{}/bin/bash", out.display());
    }
    // References to outputs whose paths the builds told.
    let drv = match drv.outputs.values().any(|o| o.path.is_none()) {
        true => ev.store.resolved_derivation(drv_path)?.0,
        false => drv,
    };
    let tmp = crate::private_temp_dir("nix-shell")?;
    let env = environment(cli, ev, a, &drv, &tmp)?;
    let rc = shell_code(a, &tmp, &shell, &env.structured);
    let rcfile = tmp.join("rc");
    fs::write(&rcfile, rc).map_err(|e| format!("writing '{}': {e}", rcfile.display()))?;
    crate::progress::close();
    crate::note_coverage();
    use std::os::unix::process::CommandExt;
    let mut c = std::process::Command::new(&shell);
    c.arg0("bash").env_clear().envs(&env.vars);
    if a.interactive {
        c.arg("--rcfile");
    }
    let e = c.arg(&rcfile).exec();
    let _ = fs::remove_dir_all(&tmp);
    Err(format!("executing shell '{shell}': {e}"))
}

/// Whether one of the regular expressions `patterns` matches in `path`.
fn excluded(ev: &Rc<Eval>, patterns: &[String], path: &str) -> Result<bool, String> {
    for p in patterns {
        let text = format!(
            "builtins.match {} {} != null",
            crate::profiles::nix_string(&format!(".*({p}).*")),
            crate::profiles::nix_string(path)
        );
        match ev.eval_string(&text, "/").and_then(|v| ev.force(&v)) {
            Ok(Value::Bool(true)) => return Ok(true),
            Ok(_) => {}
            Err(_) => return Err(format!("invalid regular expression '{p}'")),
        }
    }
    Ok(false)
}

struct Environment {
    vars: BTreeMap<String, String>,
    /// The structured attributes as shell code.
    structured: String,
}

/// The variables of the shell: those of the caller, or a few of them in a
/// pure shell, and those of the derivation.
fn environment(
    cli: &Cli,
    ev: &Rc<Eval>,
    a: &Args,
    drv: &Derivation,
    tmp: &Path,
) -> Result<Environment, String> {
    let write = |name: &str, text: &str| -> Result<String, String> {
        let p = tmp.join(name);
        fs::write(&p, text).map_err(|e| format!("writing '{}': {e}", p.display()))?;
        Ok(p.to_string_lossy().into_owned())
    };
    let kept = |k: &String| KEPT.contains(&k.as_str()) || a.keep.contains(k);
    let mut vars: BTreeMap<String, String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter(|(k, _)| !a.pure || kept(k))
        .collect();
    if a.pure {
        // Keeps the /etc/bashrc of NixOS from reading /etc/profile.
        vars.insert("__ETC_PROFILE_SOURCED".into(), "1".into());
    }
    for k in ["NIX_BUILD_TOP", "TMPDIR", "TEMPDIR", "TMP", "TEMP"] {
        vars.insert(k.into(), tmp.to_string_lossy().into_owned());
    }
    vars.insert("NIX_STORE".into(), ev.store.dir.as_str().into());
    let cores = crate::build_options(cli).cores;
    vars.insert("NIX_BUILD_CORES".into(), cores.to_string());
    let mut structured = String::new();
    if let Some(json) = drv.env.get("__json") {
        let inputs = ev.store.input_closure_of(drv)?;
        let output = |n: &str| drv.env.get(n).cloned();
        let (json, sh) = ev.store.structured_attrs(json, drv, &output, &inputs)?;
        vars.insert("NIX_ATTRS_JSON_FILE".into(), write(".attrs.json", &json)?);
        vars.insert("NIX_ATTRS_SH_FILE".into(), write(".attrs.sh", &sh)?);
        structured = sh;
        return Ok(Environment { vars, structured });
    }
    let in_files = drv.env.get("passAsFile").map_or("", String::as_str);
    let mut files = 0;
    for (k, v) in &drv.env {
        if in_files.split_whitespace().any(|f| f == k) {
            vars.insert(format!("{k}Path"), write(&format!(".attr-{files}"), v)?);
            files += 1;
        } else {
            vars.insert(k.clone(), v.clone());
        }
    }
    Ok(Environment { vars, structured })
}

/// What the shell runs first: the setup of `stdenv`, with the `PATH` of the
/// caller after the one it makes, the `shellHook` and the command.
fn shell_code(a: &Args, tmp: &Path, shell: &str, structured: &str) -> String {
    let tmp = quote(&tmp.to_string_lossy());
    let bin = Path::new(shell).parent().unwrap_or(Path::new(""));
    let bin = quote(&bin.to_string_lossy());
    let (shell, command) = (quote(shell), &a.command);
    // SAFETY: geteuid has no preconditions.
    let colour = match unsafe { libc::geteuid() } {
        0 => 31,
        _ => 32,
    };
    let (before, keep, restore) = match a.pure {
        true => ("", "", ""),
        false => (
            "[ -n \"$PS1\" ] && [ -e ~/.bashrc ] && source ~/.bashrc\n",
            "p=$PATH\n",
            "PATH=$PATH:$p; unset p\n",
        ),
    };
    let tz = match std::env::var("TZ") {
        Ok(tz) => format!("export TZ={}\n", quote(&tz)),
        Err(_) => String::new(),
    };
    format!(
        "_nix_shell_clean_tmpdir() {{ command rm -rf {tmp}; }}\n\
         trap _nix_shell_clean_tmpdir EXIT\n\
         exitHooks+=(_nix_shell_clean_tmpdir)\n\
         failureHooks+=(_nix_shell_clean_tmpdir)\n\
         {before}{keep}unset PATH\n\
         dontAddDisableDepTrack=1\n\
         {structured}\n\
         [ -e $stdenv/setup ] && source $stdenv/setup\n\
         {restore}PATH={bin}:\"$PATH\"\n\
         SHELL={shell}\n\
         BASH={shell}\n\
         set +e\n\
         [ -n \"$PS1\" -a -z \"$NIX_SHELL_PRESERVE_PROMPT\" ] && \
         PS1='\\n\\[\\033[1;{colour}m\\][nix-shell:\\w]\\$\\[\\033[0m\\] '\n\
         if [ \"$(type -t runHook)\" = function ]; then runHook shellHook; fi\n\
         unset NIX_ENFORCE_PURITY\n\
         shopt -u nullglob\n\
         unset TZ\n{tz}\
         shopt -s execfail\n\
         {command}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_are_split_as_in_a_shell() {
        assert_eq!(
            words(r#" -i bash -p "a b" 'c"d' e\ f "g\"h" '' x"#),
            ["-i", "bash", "-p", "a b", "c\"d", "e f", "g\"h", "", "x"]
        );
    }

    #[test]
    fn interpreters() {
        let args = ["a'b".to_string()];
        assert_eq!(
            interpret("bash", "s.sh", &args),
            "exec  bash 's.sh' 'a'\\''b' "
        );
        assert!(interpret("perl", "s", &args).starts_with("exec -a PERL perl 's'"));
        assert!(interpret("ruby", "s", &[]).contains("ruby -e 'load(ARGV.shift)' -- 's'"));
    }
}
