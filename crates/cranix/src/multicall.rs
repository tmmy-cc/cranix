//! The Nix command names over cranix: `nix`, `nix-build`, `nix-env` and the
//! rest are links to the cranix binary, which looks at the name it was
//! called by and maps Nix's command line onto its own. A command that has no
//! cranix counterpart fails with a message naming the alternative.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::profiles;

/// The Nix release whose command line and protocol cranix follows.
pub const NIX_VERSION: &str = cranix_daemon::proto::NIX_VERSION;

/// The names cranix answers to besides its own.
pub const NAMES: &[&str] = &[
    "nix",
    "nix-build",
    "nix-channel",
    "nix-collect-garbage",
    "nix-copy-closure",
    "nix-daemon",
    "nix-env",
    "nix-hash",
    "nix-instantiate",
    "nix-prefetch-url",
    "nix-shell",
    "nix-store",
];

/// What a Nix command line becomes.
#[derive(Debug, PartialEq)]
pub enum Plan {
    /// Run cranix with these arguments.
    Cranix(Vec<String>),
    /// Print this and exit.
    Print(String),
    /// Done here, without a cranix command.
    Native(Native),
}

#[derive(Debug, PartialEq)]
pub enum Native {
    /// `nix-env -p PROFILE --set PATH`: a new generation pointing at PATH.
    SetProfile {
        store: Vec<String>,
        profile: PathBuf,
        target: String,
    },
    /// `nix-collect-garbage -d | --delete-older-than D`, then the GC.
    CollectGarbage {
        store: Vec<String>,
        older_than: Option<String>,
        gc: Vec<String>,
    },
    /// `nix-store --realise PATH... [--add-root LINK]` of valid outputs.
    Realise {
        store: Vec<String>,
        paths: Vec<String>,
        root: Option<String>,
        /// The ssh:// and ssh-ng:// stores among the substituters given
        /// on the command line, which paths are copied from.
        ssh: Vec<String>,
        /// `--dry-run`, `--check` and `--repair`.
        how: Vec<String>,
        /// Leaves out the paths that no store has, and prints nothing.
        ignore_unknown: bool,
        no_output: bool,
    },
    /// `nix-store --query --force-realise`: the arguments of the query,
    /// whose paths are realised before it.
    RealiseAndQuery {
        store: Vec<String>,
        query: Vec<String>,
    },
    /// `nix-daemon --stdio` of a user who cannot open the store: the
    /// connection is passed through to the daemon listening on `socket`.
    ProxyStdio { socket: PathBuf },
}

/// The process state the store default depends on.
pub struct Env {
    pub cranix_store: Option<String>,
    pub is_root: bool,
    pub daemon_socket: bool,
}

impl Env {
    pub fn current() -> Env {
        let socket = cranix_daemon::client::default_socket();
        Env {
            cranix_store: std::env::var("CRANIX_STORE")
                .ok()
                .filter(|s| !s.is_empty())
                .or_else(|| nix_remote_store(&std::env::var("NIX_REMOTE").ok()?)),
            // SAFETY: geteuid has no preconditions.
            is_root: unsafe { libc::geteuid() == 0 },
            daemon_socket: is_socket(&socket),
        }
    }
}

/// The store `$NIX_REMOTE` names, as Nix reads it: `daemon` or a store
/// URL as given, `local` for the system store, and nothing for `auto` or
/// an empty value, which pick the store as without it.
fn nix_remote_store(v: &str) -> Option<String> {
    match v {
        "" | "auto" => None,
        "local" => Some("/nix".into()),
        v => Some(v.into()),
    }
}

fn is_socket(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// The name cranix was called by, when it is one of [`NAMES`].
pub fn called_as(argv0: &str) -> Option<&'static str> {
    let base = argv0.rsplit('/').next().unwrap_or(argv0);
    NAMES.iter().copied().find(|n| *n == base)
}

static PROGRAM: OnceLock<&str> = OnceLock::new();

/// Set for the parts of a command of Nix that cranix runs on their own,
/// whose errors have Nix's words too.
pub const WORDS: &str = "CRANIX_WORDS";

/// Notes that cranix runs as `name`, one of [`NAMES`].
pub fn set_program(name: &'static str) {
    let _ = PROGRAM.set(name);
}

/// The name of [`NAMES`] that cranix runs as.
pub fn program() -> Option<&'static str> {
    PROGRAM.get().copied()
}

/// The `--version` line of every Nix name, in the form Lix uses: tools
/// take the first version in it (nix-direnv) or the last word as the Nix
/// version, so both are the Nix release cranix follows. `cranix --version`
/// prints cranix's own.
pub fn version_line(name: &str) -> String {
    let minor = cranix_core::version::nix_version_line();
    format!("{name} (cranix, compatible with Nix {minor}) {NIX_VERSION}")
}

/// `cranix --version`: cranix's own release first, then the Nix release
/// it is compatible with. The Nix names keep [`version_line`], so tools
/// that parse `nix --version` never see cranix's version.
pub fn cranix_version_line() -> String {
    format!(
        "cranix {} (compatible with Nix {NIX_VERSION})",
        env!("CARGO_PKG_VERSION")
    )
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// Whether `a` is an option of every command that a collection has no use
/// for.
pub fn is_unused_here(a: &str) -> bool {
    matches!(
        a,
        "--offline"
            | "--refresh"
            | "--print-build-logs"
            | "-L"
            | "-k"
            | "--keep-going"
            | "-K"
            | "--keep-failed"
            | "--show-trace"
            | "-Q"
            | "--no-build-output"
    )
}

/// Whether `a` only changes how much a command prints.
pub fn is_verbosity(a: &str) -> bool {
    matches!(
        a,
        "--verbose" | "--quiet" | "--debug" | "-Q" | "--no-build-output"
    ) || a
        .strip_prefix('-')
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c == b'v'))
}

fn no_arguments() -> String {
    crate::usage_error("nix-store", "no arguments expected")
}

fn unsupported(cmd: &str, hint: &str) -> String {
    if hint.is_empty() {
        format!("'{cmd}' is not implemented by cranix")
    } else {
        format!("'{cmd}' is not implemented by cranix; {hint}")
    }
}

/// The store options a command runs with: an explicit `--store` wins, then
/// `$CRANIX_STORE`, then `$NIX_REMOTE`, the system store for root, and the
/// daemon for other users when one listens. Returns them and the arguments without them.
fn store_args(name: &str, args: &[String], env: &Env) -> (Vec<String>, Vec<String>) {
    let mut store = Vec::new();
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        // What follows belongs to the program `run`, `shell` or `develop`
        // starts.
        if a == "--" || name == "nix" && (a == "-c" || a == "--command") {
            rest.push(a.clone());
            rest.extend(it.by_ref().cloned());
        } else if a == "--store" {
            store.push(a.clone());
            if let Some(v) = it.next() {
                // To Nix a path is a chroot store: its `/nix/store` paths
                // live below it.
                store.push(if v.starts_with('/') || v.starts_with('.') {
                    crate::local_url::of_root(Path::new(v))
                } else {
                    v.clone()
                });
            }
        } else {
            rest.push(a.clone());
        }
    }
    if store.is_empty() {
        if let Some(d) = &env.cranix_store {
            store = vec!["--store".into(), d.clone()];
        } else if env.is_root {
            store = s(&["--store", "/nix"]);
        } else if env.daemon_socket {
            store = s(&["--store", "daemon"]);
        }
    }
    (store, rest)
}

/// Maps a command line of the Nix command `name` onto cranix.
pub fn plan(name: &str, args: &[String], env: &Env) -> Result<Plan, String> {
    if args.iter().any(|a| a == "--version") && (name != "nix" || first_word(args).is_none()) {
        return Ok(Plan::Print(version_line(name)));
    }
    // The open file limit is raised to the hard limit (since Nix 2.34).
    crate::raise_open_file_limit();
    if name == "nix-daemon" {
        // Serves the store at /nix on Nix's socket; under systemd the socket
        // is passed by nix-daemon.socket instead.
        let socket = cranix_daemon::client::default_socket()
            .to_string_lossy()
            .into_owned();
        // `NIX_REMOTE` may name the local store with its settings, as the
        // nixpkgs module does for a daemon running as an unprivileged user.
        let local = std::env::var("NIX_REMOTE")
            .ok()
            .filter(|v| crate::local_url::is_local(v));
        // Like Nix, a user other than root (`nix.sshServe`'s nix-ssh) talks
        // to the running daemon instead of opening the store itself.
        // One that is named is opened, as any other command opens it.
        let (named, args) = match args.iter().any(|a| a == "--store") {
            true => store_args(name, args, env),
            false => (Vec::new(), args.to_vec()),
        };
        if local.is_none()
            && named.is_empty()
            && args.iter().any(|a| a == "--stdio")
            && !env.is_root
            && env.daemon_socket
        {
            return Ok(Plan::Native(Native::ProxyStdio {
                socket: PathBuf::from(socket),
            }));
        }
        let mut v = vec![
            "--store".to_string(),
            local.unwrap_or_else(|| "/nix".into()),
            "daemon".into(),
            "--socket".into(),
        ];
        if !named.is_empty() {
            v.splice(..2, named);
        }
        v.push(socket);
        v.extend(args);
        return Ok(Plan::Cranix(v));
    }
    let args = match name {
        "nix-build" | "nix-instantiate" => {
            let end = args.iter().position(|a| a == "--").unwrap_or(args.len());
            [split_short(args[..end].to_vec()), args[end..].to_vec()].concat()
        }
        _ => args.to_vec(),
    };
    let (store, args) = store_args(name, &args, env);
    let parses = args.iter().any(|a| a == "--parse" || a == "--parse-only");
    // `--eval` looks its files up itself, next to expressions and others.
    let evals = args.iter().any(|a| a == "--eval" || a == "--eval-only");
    let args = if matches!(name, "nix-build" | "nix-instantiate") && !parses && !evals {
        lookup_files(args)
    } else {
        args
    };
    let cranix = |v: Vec<String>| Plan::Cranix([store.clone(), v].concat());
    match name {
        "nix" => nix(&store, args),
        "nix-instantiate" => {
            if args.iter().any(|a| a == "--find-file") {
                return Ok(cranix([s(&["eval", "--instantiate"]), args].concat()));
            }
            if parses {
                let rest = (args.into_iter())
                    .filter(|a| a != "--eval" && a != "--parse" && a != "--parse-only");
                return Ok(cranix(
                    s(&["instantiate", "--parse"])
                        .into_iter()
                        .chain(rest)
                        .collect(),
                ));
            }
            if evals {
                let rest = args
                    .into_iter()
                    .filter(|a| a != "--eval" && a != "--eval-only")
                    .collect::<Vec<_>>();
                return Ok(cranix([s(&["eval", "--instantiate"]), rest].concat()));
            }
            // Options that only tell `--eval` something, or nothing.
            const IDLE: &[&str] = &[
                "--no-gc-warning",
                "--no-location",
                "--raw",
                "--json",
                "--xml",
            ];
            let args = args.into_iter().filter(|a| !IDLE.contains(&a.as_str()));
            Ok(cranix(
                std::iter::once("instantiate".to_string())
                    .chain(args)
                    .collect(),
            ))
        }
        "nix-build" => {
            // nix-build shows the build output unless -Q is given.
            let quiet = args.iter().any(|a| a == "-Q" || a == "--no-build-output");
            // Its paths are files to evaluate, also those in the store.
            let mut v = vec!["build".to_string(), "--legacy-file".to_string()];
            if !quiet {
                v.push("-L".into());
            }
            let mut args = args.into_iter();
            while let Some(a) = args.next() {
                v.push(match a.as_str() {
                    "--no-out-link" => "--no-link".into(),
                    "-Q" | "--no-build-output" => continue,
                    // Of `nix-shell`, or without effect in Nix too.
                    "--add-drv-link" | "--run-env" | "--no-gc-warning" | "--readonly-mode"
                    | "--pure" => continue,
                    "--drv-link" | "--exclude" => {
                        args.next()
                            .ok_or_else(|| format!("'{a}' requires an argument"))?;
                        continue;
                    }
                    _ => a,
                });
            }
            Ok(cranix(v))
        }
        "nix-store" => nix_store(&store, args),
        "nix-copy-closure" => {
            let (settings, _, args) = setting_args(split_short(args))?;
            let (mut from, mut gzip) = (false, false);
            let mut v = vec!["copy".to_string()];
            let mut words = Vec::new();
            for a in args {
                match a.as_str() {
                    "--to" => from = false,
                    "--from" => from = true,
                    "--gzip" | "--bzip2" | "--xz" => {
                        if a != "--gzip" {
                            eprintln!("warning: '{a}' is not implemented, falling back to gzip");
                        }
                        gzip = true;
                    }
                    "--show-progress" => {
                        eprintln!("Warning: '--show-progress' is not implemented")
                    }
                    "--include-outputs" => v.push(a),
                    "-s" | "--use-substitutes" => {
                        v.push("--substitute-on-destination".into());
                    }
                    "--dry-run" => {}
                    _ if is_verbosity(&a) || is_unused_here(&a) => {}
                    _ => words.push(a),
                }
            }
            if words.is_empty() {
                return Err(crate::usage_error(
                    "nix-copy-closure",
                    "no host name specified",
                ));
            }
            let host = words.remove(0);
            if host.starts_with('-') {
                return Err(format!(
                    "invalid SSH authority: '{host}': host name '{host}' must not start with '-'"
                ));
            }
            if words.is_empty() {
                return Ok(Plan::Print(String::new()));
            }
            v.push(if from { "--from" } else { "--to" }.into());
            v.push(match gzip {
                true => format!("ssh://{host}?compress=true"),
                false => format!("ssh://{host}"),
            });
            v.push("--no-check-sigs".into());
            v.extend(words);
            Ok(Plan::Cranix([store, settings, v].concat()))
        }
        "nix-collect-garbage" => {
            let (settings, _, args) = setting_args(args)?;
            let mut store = [store, settings].concat();
            let mut older_than = None;
            let mut gc = Vec::new();
            // `-dv` is `-d -v`.
            let mut it = args.into_iter().flat_map(|a| {
                let short = a.strip_prefix('-').filter(|s| {
                    s.len() > 1
                        && s.bytes()
                            .all(|c| matches!(c, b'd' | b'v' | b'k' | b'K' | b'Q'))
                });
                match short {
                    Some(s) => s.chars().map(|c| format!("-{c}")).collect(),
                    None => vec![a],
                }
            });
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-d" | "--delete-old" => older_than = Some(String::new()),
                    "--delete-older-than" => {
                        older_than = Some(
                            it.next()
                                .ok_or("'--delete-older-than' requires an argument")?,
                        )
                    }
                    "--max-freed" => {
                        let n = it.next().ok_or("--max-freed requires an argument")?;
                        crate::parse_amount(&n)?;
                        gc.extend(["--max".into(), n]);
                    }
                    "--dry-run" => gc.push(a),
                    "--log-format" => {
                        let format = it.next().ok_or("--log-format requires an argument")?;
                        store.extend([a, format]);
                    }
                    "-j" => {
                        it.next().ok_or("-j requires an argument")?;
                    }
                    _ if is_verbosity(&a) || is_unused_here(&a) => {}
                    // Before any generation is removed.
                    _ if a.starts_with('-') => {
                        return Err(format!(
                            "unrecognised flag '{a}'\nTry 'nix-collect-garbage --help' for more information."
                        ));
                    }
                    _ => {
                        return Err(format!(
                            "unexpected argument '{a}'\nTry 'nix-collect-garbage --help' for more information."
                        ));
                    }
                }
            }
            if gc.iter().any(|a| a == "--dry-run") && gc.iter().any(|a| a == "--max") {
                return Err("options --max-freed and --dry-run cannot be combined\nTry 'nix-collect-garbage --help' for more information.".into());
            }
            // `-d` and `--delete-older-than` prune profiles first, then
            // collect, in a process of this program.
            Ok(Plan::Native(Native::CollectGarbage {
                store,
                older_than,
                gc,
            }))
        }
        "nix-prefetch-url" => {
            let (settings, _, args) = setting_args(args)?;
            let v = [store, settings, s(&["__nix-prefetch-url"]), args].concat();
            Ok(Plan::Cranix(v))
        }
        "nix-hash" => {
            let mut mode = "path".to_string();
            let mut v = Vec::new();
            let mut typed = false;
            let mut it = args.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--flat" => mode = "file".into(),
                    "--type" => {
                        typed = true;
                        v.push(a);
                        v.push(it.next().ok_or("--type requires an argument")?);
                    }
                    "--to-base32" | "--to-base16" | "--to-base64" | "--to-sri" => {
                        mode = a[2..].into();
                    }
                    _ => v.push(a),
                }
            }
            // The defaults that `nix hash` does not have.
            let mut defaults = s(&["hash", &mode]);
            if !mode.starts_with("to-") {
                defaults.push("--base16".into());
                if !typed {
                    defaults.extend(s(&["--type", "md5"]));
                }
            }
            let v = [defaults, v].concat();
            Ok(cranix(v))
        }
        "nix-shell" => nix_shell(&store, args),
        "nix-env" => {
            if !args.iter().any(|a| a == "--set")
                || args
                    .iter()
                    .any(|a| a == "-A" || a == "--attr" || a == "-f" || a == "--file")
            {
                return Ok(cranix([vec!["nix-env".to_string()], args].concat()));
            }
            // nixos-rebuild and darwin-rebuild switch the system profile
            // with `nix-env -p PROFILE --set PATH`, and nixos-install does with
            // `--store ROOT --extra-substituters URL`.
            let (settings, ssh, args) = setting_args(args)?;
            if let Some(url) = ssh.first() {
                let cmd = format!("nix-env --set with the substituter {url}");
                return Err(unsupported(&cmd, ""));
            }
            let store = [store, settings].concat();
            let mut profile = None;
            let mut target = None;
            let mut it = args.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-p" | "--profile" => profile = it.next(),
                    "--set" => target = it.next(),
                    // home-manager passes its verbosity on.
                    // nixos-install passes these on from its own command line.
                    "-I" | "--include" | "-j" | "--log-format" => {
                        it.next()
                            .ok_or_else(|| format!("{a} requires an argument"))?;
                    }
                    j if j
                        .strip_prefix("-j")
                        .is_some_and(|n| n.parse::<u32>().is_ok()) => {}
                    v if is_verbosity(v) || is_unused_here(v) || v == "--impure" => {}
                    _ => return Err(unsupported(&format!("nix-env --set with {a}"), "")),
                }
            }
            match (profile, target) {
                (Some(p), Some(t)) if t.starts_with('/') => Ok(Plan::Native(Native::SetProfile {
                    store: store.clone(),
                    profile: PathBuf::from(p),
                    target: t,
                })),
                (p, Some(t)) => {
                    let mut v = vec!["nix-env".to_string()];
                    if let Some(p) = p {
                        v.extend(["-p".to_string(), p]);
                    }
                    v.extend(["--set".to_string(), t]);
                    Ok(Plan::Cranix([store, v].concat()))
                }
                _ => Err("--set requires exactly one derivation".into()),
            }
        }
        "nix-channel" => {
            let (settings, _, args) = setting_args(args)?;
            let v = [store, settings, s(&["__nix-channel"]), args].concat();
            Ok(Plan::Cranix(v))
        }
        _ => Err(unsupported(name, "")),
    }
}

/// `nix-build <nixpkgs/nixos>`: a file given as a lookup path becomes an
/// expression that imports it.
fn lookup_files(args: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut value_next = false;
    for a in args {
        if !value_next && a.starts_with('<') && a.ends_with('>') {
            out.push("--expr".into());
            out.push(format!("import {a}"));
            continue;
        }
        value_next = matches!(
            a.as_str(),
            "-A" | "--attr" | "-E" | "--expr" | "-o" | "--out-link" | "-I" | "--find-file"
        );
        out.push(a);
    }
    out
}

/// The first argument of `nix` that is no option or option value.
fn first_word(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while let Some(a) = args.get(i) {
        i += match a.as_str() {
            "--option" | "--arg" | "--argstr" => 3,
            "-I" | "--store" | "--system" => 2,
            _ if a.starts_with('-') => 1 + crate::options::global_arity(a).unwrap_or(0),
            _ => return Some(i),
        };
    }
    None
}

/// Whether `nix` evaluates `args` in pure mode where cranix does not: an
/// expression on the command line, unless `--impure` or the setting
/// `pure-eval` says otherwise.
fn is_pure_expression(args: &[String]) -> Result<bool, String> {
    let end = |a: &&String| !matches!(a.as_str(), "--" | "-c" | "--command");
    let options: Vec<&str> = args.iter().take_while(end).map(String::as_str).collect();
    let has = |names: &[&str]| options.iter().any(|o| names.contains(o));
    if has(&["--pure-eval"]) && has(&["-f", "--file"]) {
        return Err(crate::usage_error(
            "nix",
            "'--file' is not compatible with '--pure-eval'",
        ));
    }
    let given = options
        .windows(3)
        .any(|w| w[0] == "--option" && w[1] == "pure-eval");
    let given = given || has(&["--impure", "--no-pure-eval", "-f", "--file"]);
    let command = first_word(args).map(|i| args[i].as_str());
    Ok(command != Some("repl") && has(&["--expr"]) && !given)
}

fn nix(store: &[String], args: Vec<String>) -> Result<Plan, String> {
    let mut args = crate::options::tidy(args, true)?;
    if is_pure_expression(&args)? {
        args.insert(0, "--pure".into());
    }
    if let Some(i) = first_word(&args) {
        let rename = |args: &mut Vec<String>, to: &[&str], drop: usize| {
            args.splice(i..i + drop, to.iter().map(|x| x.to_string()));
        };
        match args[i].as_str() {
            // `env shell` is `shell`.
            "env" if args.get(i + 1).is_some_and(|a| a == "shell") => {
                rename(&mut args, &["shell"], 2)
            }
            // `derivation show` and `derivation add` are cranix's own.
            "derivation" if matches!(args.get(i + 1).map(String::as_str), Some("show" | "add")) => {
            }
            "derivation" => {
                return Err(match args.get(i + 1) {
                    Some(a) if !a.starts_with('-') => {
                        format!("'{a}' is not a recognised command")
                    }
                    _ => "nix derivation requires a sub-command. Available\nsub-commands:\n\n  \u{b7} add\n  \u{b7} show"
                        .into(),
                });
            }
            "path-info" => rename(&mut args, &["store", "path-info"], 1),
            // Its arguments are installables only.
            "build" => rename(&mut args, &["build", "--installables"], 1),
            _ => {}
        }
    }
    Ok(Plan::Cranix([store.to_vec(), args].concat()))
}

/// Whether the store URL `url` has the parameter `trusted`, with which Nix
/// substitutes paths without checking their signatures.
fn is_trusted_store(url: &str) -> bool {
    let query = url.split_once('?').map_or("", |(_, q)| q);
    query.split('&').any(|p| {
        p.split_once('=').is_some_and(|(name, value)| {
            name == "trusted" && cranix_store::settings::parse_bool(name, value).unwrap_or(false)
        })
    })
}

/// The settings, the ssh stores among the substituters and the other
/// arguments of a command line.
type SettingArgs = (Vec<String>, Vec<String>, Vec<String>);

/// Splits the settings given as `--option NAME VALUE` or as a setting's
/// own flag off `args`, as Nix accepts them anywhere on the command line.
/// The ssh:// and ssh-ng:// substituters among them are returned on
/// their own: they are stores cranix copies from, no binary caches.
fn setting_args(args: Vec<String>) -> Result<SettingArgs, String> {
    let mut settings = Vec::new();
    let mut ssh = Vec::new();
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let missing = || format!("{a} requires an argument");
        let (name, value) = if a == "--option" {
            let n = it.next().ok_or_else(missing)?;
            (n, Some(it.next().ok_or_else(missing)?))
        } else {
            match crate::setting_flag(&a) {
                Some((n, Some(()))) => (n, Some(it.next().ok_or_else(missing)?)),
                Some((_, None)) => {
                    settings.push(a);
                    continue;
                }
                None => {
                    rest.push(a);
                    continue;
                }
            }
        };
        let Some(value) = value else { continue };
        let value = if matches!(name.as_str(), "substituters" | "extra-substituters") {
            let (remote, caches): (Vec<&str>, Vec<&str>) = value
                .split_whitespace()
                .partition(|u| u.starts_with("ssh://") || u.starts_with("ssh-ng://"));
            ssh.extend(remote.into_iter().map(str::to_string));
            caches.join(" ")
        } else {
            value
        };
        settings.extend(["--option".to_string(), name, value]);
    }
    Ok((settings, ssh, rest))
}

/// `args` with `-qR` written as `-q -R` and `-j4` as `-j 4`, as every old
/// command of Nix reads them.
fn split_short(args: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for a in args {
        let letters = match a.strip_prefix('-') {
            Some(l) if l.len() > 1 && l.starts_with(|c: char| c.is_ascii_alphabetic()) => l,
            _ => {
                out.push(a);
                continue;
            }
        };
        for (i, c) in letters.char_indices() {
            if c.is_ascii_alphabetic() {
                out.push(format!("-{c}"));
            } else {
                out.push(letters[i..].to_string());
                break;
            }
        }
    }
    out
}

/// The operation that an option of `nix-store` names.
fn store_operation(a: &str) -> Option<&'static str> {
    const OPERATIONS: &[&str] = &[
        "realise",
        "add",
        "add-fixed",
        "print-fixed-path",
        "delete",
        "query",
        "print-env",
        "read-log",
        "dump-db",
        "load-db",
        "register-validity",
        "check-validity",
        "gc",
        "dump",
        "restore",
        "export",
        "import",
        "init",
        "verify",
        "verify-path",
        "repair-path",
        "optimise",
        "serve",
        "generate-binary-cache-key",
    ];
    let name = match a {
        "-r" | "--realize" => "realise",
        "-A" => "add",
        "-q" => "query",
        "-l" => "read-log",
        "--optimize" => "optimise",
        a => a.strip_prefix("--")?,
    };
    OPERATIONS.iter().find(|o| **o == name).copied()
}

fn unknown_store_flag(a: &str) -> String {
    crate::usage_error("nix-store", format!("unknown flag '{a}'"))
}

fn nix_store(store: &[String], args: Vec<String>) -> Result<Plan, String> {
    let (mut settings, ssh, args) = setting_args(split_short(args))?;
    let mut op = None;
    let (mut root, mut stdin, mut no_output) = (None, false, false);
    let (mut flags, mut rest) = (Vec::new(), Vec::new());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{a} requires an argument"));
        let mut set = |name: &str, value: String| {
            settings.extend(["--option".to_string(), name.to_string(), value])
        };
        if let Some(new) = store_operation(&a) {
            if op.is_some_and(|o| o != new) {
                return Err(crate::usage_error(
                    "nix-store",
                    "only one operation may be specified",
                ));
            }
            op = Some(new);
            continue;
        }
        match a.as_str() {
            "--add-root" => root = Some(value()?),
            "--indirect" => {}
            "--stdin" if !std::io::IsTerminal::is_terminal(&std::io::stdin()) => stdin = true,
            "--no-output" => no_output = true,
            "-j" => {
                let jobs = value()?;
                set("max-jobs", jobs)
            }
            "-k" => set("keep-going", "true".into()),
            "-K" => set("keep-failed", "true".into()),
            "-Q" | "--no-build-output" => {}
            "--log-format" => {
                let format = value()?;
                settings.extend([a, format]);
            }
            _ if is_verbosity(&a) => {}
            "--max-freed" | "--max-links" | "--max-atime" => {
                let of = value()?;
                flags.extend([a, of]);
            }
            // The write options of `--serve` and the letters of a query
            // are its own.
            _ if a.starts_with('-') => flags.push(a),
            _ => rest.push(a),
        }
    }
    let op = op.ok_or_else(|| crate::usage_error("nix-store", "no operation specified"))?;
    if stdin && !matches!(op, "import" | "restore" | "serve") {
        let text = std::io::read_to_string(std::io::stdin())
            .map_err(|e| format!("reading standard input: {e}"))?;
        rest.extend(text.split_whitespace().map(String::from));
    }
    let store = [store.to_vec(), settings].concat();
    let c = |v: &[&str], rest: Vec<String>| Ok(Plan::Cranix([store.clone(), s(v), rest].concat()));
    let no_flags = || match flags.first() {
        Some(f) => Err(unknown_store_flag(f)),
        None => Ok(()),
    };
    let none = || match rest.is_empty() {
        true => Ok(()),
        false => Err(no_arguments()),
    };
    match op {
        "load-db" => {
            no_flags()?;
            none()?;
            c(&["store", "load-db"], rest)
        }
        "dump-db" => {
            no_flags()?;
            c(&["store", "dump-db"], rest)
        }
        "add" => {
            no_flags()?;
            c(&["store", "add"], rest)
        }
        "add-fixed" => {
            if let Some(f) = flags.iter().find(|f| *f != "--recursive") {
                return Err(unknown_store_flag(f));
            }
            let mode = if flags.is_empty() { "flat" } else { "nar" };
            let (algo, paths) = rest.split_first().ok_or_else(|| {
                crate::usage_error("nix-store", "first argument must be hash algorithm")
            })?;
            c(
                &["store", "add", "--mode", mode, "--hash-algo", algo],
                paths.to_vec(),
            )
        }
        "optimise" => {
            no_flags()?;
            none()?;
            c(&["store", "optimise"], rest)
        }
        "gc" => {
            let mut gc = Vec::new();
            let mut it = flags.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--print-roots" | "--print-live" | "--print-dead" => gc.push(a),
                    "--max-freed" => {
                        gc.push("--max".into());
                        gc.extend(it.next());
                    }
                    _ if is_unused_here(&a) => {}
                    _ => {
                        return Err(format!(
                            "bad sub-operation '{a}' in GC\nTry 'nix-store --help' for more information."
                        ));
                    }
                }
            }
            none()?;
            c(&["store", "gc"], gc)
        }
        "delete" => {
            if let Some(f) = flags.iter().find(|f| *f != "--ignore-liveness") {
                return Err(unknown_store_flag(f));
            }
            if rest.is_empty() {
                let nothing = "0 store paths deleted, 0.0 KiB freed";
                return Ok(Plan::Print(nothing.into()));
            }
            c(&["store", "delete"], [flags, rest].concat())
        }
        "read-log" => {
            no_flags()?;
            c(&["store", "read-log"], rest)
        }
        "dump" | "restore" => {
            no_flags()?;
            if rest.len() != 1 {
                return Err(crate::usage_error("nix-store", "only one argument allowed"));
            }
            c(&["nar", op], rest)
        }
        "serve" => c(&["--serve"], [flags, rest].concat()),
        "realise" => {
            let mut how = Vec::new();
            let mut ignore_unknown = false;
            for f in flags {
                match f.as_str() {
                    "--dry-run" | "--check" | "--repair" => how.push(f),
                    "--ignore-unknown" => ignore_unknown = true,
                    _ => return Err(unknown_store_flag(&f)),
                }
            }
            Ok(Plan::Native(Native::Realise {
                store,
                paths: rest,
                root,
                ssh,
                how,
                ignore_unknown,
                no_output,
            }))
        }
        "query" => {
            let force =
                |f: &String| matches!(f.as_str(), "-f" | "--force-realise" | "--force-realize");
            let forced = flags.iter().any(force);
            flags.retain(|f| !force(f));
            let query = [flags, rest].concat();
            Ok(match forced {
                true => Plan::Native(Native::RealiseAndQuery { store, query }),
                false => Plan::Cranix([store, s(&["__query"]), query].concat()),
            })
        }
        op => c(&["__nix-store", op], [flags, rest].concat()),
    }
}

fn nix_shell(store: &[String], args: Vec<String>) -> Result<Plan, String> {
    let mut args = crate::nix_shell_cmd::from_script(args);
    // Evaluation has options of these names.
    for a in &mut args {
        match a.as_str() {
            "--pure" => *a = "--pure-shell".into(),
            "--impure" => *a = "--impure-shell".into(),
            _ => {}
        }
    }
    let (settings, _, args) = setting_args(split_short(args))?;
    let v = [store.to_vec(), settings, s(&["__nix-shell"]), args].concat();
    Ok(Plan::Cranix(v))
}

/// Runs cranix with `args` and returns its standard output.
fn capture(args: &[String]) -> Result<String, String> {
    let (status, out) =
        cranix_store::interrupt::output_of(self_cmd()?.args(args).env(WORDS, "nix"))?;
    if !status.success() {
        return Err(format!("'cranix {}' failed", args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

/// [`capture`] for work this command cannot do without: where cranix failed
/// and said why, this ends with the same exit status.
fn capture_or_end(args: &[String]) -> Result<String, String> {
    let (status, out) =
        cranix_store::interrupt::output_of(self_cmd()?.args(args).env(WORDS, "nix"))?;
    if status.success() {
        return Ok(String::from_utf8_lossy(&out).trim().to_string());
    }
    match status.code() {
        Some(code) if !cranix_store::interrupt::is_pending() => std::process::exit(code),
        _ => Err(format!("'cranix {}' failed", args.join(" "))),
    }
}

/// The paths of the outputs `spec` (`DRV^*`, `DRV^a,b` or `DRV!a,b`) names,
/// from what `build --json` printed.
fn built_outputs(built: &[serde_json::Value], spec: &str) -> Result<Vec<String>, String> {
    let (drv, names) = spec.split_once(['!', '^']).unwrap_or((spec, "*"));
    let outputs = built
        .iter()
        .find(|b| b["drvPath"] == drv)
        .and_then(|b| b["outputs"].as_object())
        .ok_or_else(|| format!("'{drv}' was not built"))?;
    let mut names: Vec<&str> = match names {
        "*" => outputs.keys().map(String::as_str).collect(),
        n => return n.split(',').map(|n| output_path(outputs, drv, n)).collect(),
    };
    names.sort_unstable();
    names
        .into_iter()
        .map(|n| output_path(outputs, drv, n))
        .collect()
}

fn output_path(
    outputs: &serde_json::Map<String, serde_json::Value>,
    drv: &str,
    name: &str,
) -> Result<String, String> {
    outputs
        .get(name)
        .and_then(|p| p.as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("derivation '{drv}' has no output '{name}'"))
}

/// The first argument of a cranix that a program of a Nix name starts; the
/// name follows.
pub const CALLED_AS: &str = "--called-as";

/// A command running this binary as `cranix`: the executable may be found
/// by the Nix name it was called by, which would dispatch again.
fn self_cmd() -> Result<std::process::Command, String> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| format!("locating cranix: {e}"))?;
    let mut c = std::process::Command::new(exe);
    c.arg0("cranix");
    if let Some(name) = program() {
        c.args([CALLED_AS, name]);
        c.args(crate::progress::verbosity_args());
    }
    Ok(c)
}

/// Runs cranix with `args` in this process. An `exec` could lose a signal
/// that comes at that moment.
pub fn run_cranix(args: &[String]) -> Result<(), String> {
    crate::run_command(args.to_vec())
}

/// The profiles `nix-collect-garbage -d` prunes: those in the user's
/// directory and in that of Nix that this user can change.
fn gc_profiles() -> Vec<PathBuf> {
    let state = crate::profiles::nix_state_dir();
    let mut dirs = vec![
        cranix_store::dirs::nix_state().join("profiles"),
        state.join("profiles"),
    ];
    dirs.dedup();
    let mut out = Vec::new();
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let writable = crate::is_writable(&d);
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                dirs.push(p);
            } else if writable
                && !name.ends_with("-link")
                && std::fs::read_link(&p).is_ok_and(|t| t.to_string_lossy().contains("link"))
            {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// Creates the next generation link of `profile`, pointing at `target`,
/// and the profile's directory if it is missing, as Nix does.
fn new_generation(profile: &Path, target: &str) -> Result<PathBuf, String> {
    let base = profile
        .file_name()
        .ok_or("invalid profile")?
        .to_string_lossy()
        .into_owned();
    // Nix creates the profile's directory, e.g. a fresh
    // /nix/var/nix/profiles on a machine that never had one.
    if let Some(dir) = profile.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    }
    let next = profiles::generations(profile)?
        .iter()
        .map(|g| g.number)
        .max()
        .unwrap_or(0)
        + 1;
    let link = profile.with_file_name(format!("{base}-{next}-link"));
    std::os::unix::fs::symlink(target, &link)
        .map_err(|e| format!("creating '{}': {e}", link.display()))?;
    Ok(link)
}

/// Points `profile` at its generation `link` atomically.
fn switch_profile(profile: &Path, link: &Path) -> Result<(), String> {
    let base = profile
        .file_name()
        .ok_or("invalid profile")?
        .to_string_lossy();
    let name = link.file_name().ok_or("invalid generation link")?;
    let tmp = profile.with_file_name(format!(".{base}.tmp-{}", std::process::id()));
    std::os::unix::fs::symlink(name, &tmp).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, profile).map_err(|e| format!("switching '{}': {e}", profile.display()))
}

/// Copies stdin to the daemon socket and the daemon's replies to stdout
/// until either side closes.
fn proxy_stdio(socket: &Path) -> Result<(), String> {
    use std::io::{Read, Write, copy};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    let conn = UnixStream::connect(socket)
        .map_err(|e| format!("connecting to '{}': {e}", socket.display()))?;
    let mut to_daemon = conn
        .try_clone()
        .map_err(|e| format!("connecting to '{}': {e}", socket.display()))?;
    std::thread::spawn(move || {
        let _ = copy(&mut std::io::stdin().lock(), &mut to_daemon);
        let _ = to_daemon.shutdown(Shutdown::Write);
    });
    // Each reply is flushed as it comes: stdout is line buffered, and the
    // protocol's binary messages would wait in the buffer for a newline
    // while the client waits for them.
    let err = |e: std::io::Error| format!("forwarding the daemon connection: {e}");
    let mut out = std::io::stdout().lock();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match (&conn).read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(err(e)),
        };
        out.write_all(&buf[..n]).map_err(err)?;
        out.flush().map_err(err)?;
    }
}

/// Says that nothing keeps the result, unless `--no-gc-warning` is given.
pub fn warn_without_root() {
    if std::env::args().any(|a| a == "--no-gc-warning") {
        return;
    }
    eprintln!(
        "warning: you did not specify '--add-root'; the result might be removed by the garbage collector"
    );
}

/// Carries out a [`Native`] plan.
pub fn run_native(n: Native) -> Result<(), String> {
    match n {
        Native::SetProfile {
            store,
            profile,
            target,
        } => {
            // `./result` and other links lead to it.
            let dir = cranix_core::StoreDir::default();
            let target = match std::fs::symlink_metadata(&target) {
                Ok(m) if m.is_symlink() && !dir.is_in_store(&target) => {
                    let p = crate::query_cmd::follow_links(&dir, &target);
                    p.map_or(target, |p| dir.print(&p))
                }
                _ => target,
            };
            // Copied from a substituter if the store does not have it.
            let ensure = s(&["store", "ensure", &target]);
            capture_or_end(&[store.clone(), ensure].concat())?;
            let link = new_generation(&profile, &target)?;
            // Like Nix, roots the generation in the store's GC roots: a
            // profile outside the store's profiles directory (home-manager's)
            // is found through them only.
            capture(
                &[
                    store,
                    s(&["store", "add-root"]),
                    vec![link.to_string_lossy().into_owned()],
                ]
                .concat(),
            )?;
            switch_profile(&profile, &link)
        }
        Native::CollectGarbage {
            store,
            older_than,
            gc,
        } => {
            let dry = gc.iter().any(|a| a == "--dry-run");
            if let Some(d) = &older_than {
                if d.is_empty() {
                    for p in gc_profiles() {
                        eprintln!("removing old generations of profile {}", p.display());
                        if let Err(e) = profiles::delete_old_generations(&p, dry) {
                            eprintln!("warning: {}: {e}", p.display());
                        }
                    }
                } else {
                    for p in gc_profiles() {
                        eprintln!("removing old generations of profile {}", p.display());
                        let age = profiles::parse_older_than(d)?;
                        if let Err(e) = profiles::delete_generations_older_than(&p, age, dry) {
                            eprintln!("warning: {}: {e}", p.display());
                        }
                    }
                }
            }
            run_cranix(&[store, s(&["store", "gc"]), gc].concat())
        }
        Native::ProxyStdio { socket } => proxy_stdio(&socket),
        Native::RealiseAndQuery { store, query } => {
            let paths = query.iter().filter(|a| a.contains('/'));
            let installables = paths.map(|p| match p.ends_with(".drv") {
                true => format!("{p}^*"),
                false => p.clone(),
            });
            let build = s(&["build", "--no-link"]);
            capture_or_end(&[store.clone(), build, installables.collect()].concat())?;
            run_cranix(&[store, s(&["__query"]), query].concat())
        }
        Native::Realise {
            store,
            paths,
            root,
            ssh,
            how,
            ignore_unknown,
            no_output,
        } => {
            // Derivations are built, other paths must be valid (or
            // substitutable); each resulting path is printed and, with
            // `--add-root`, linked from the root and its numbered siblings.
            let is_drv = |p: &str| p.split(['!', '^']).next().unwrap_or(p).ends_with(".drv");
            let spec = |p: &String| {
                if p.contains(['!', '^']) {
                    p.clone()
                } else {
                    format!("{p}^*")
                }
            };
            let mut paths = paths;
            if ignore_unknown {
                let ask = [
                    store.clone(),
                    s(&["__nix-store", "print-unknown"]),
                    paths.clone(),
                ];
                let unknown = capture_or_end(&ask.concat())?;
                let unknown: Vec<&str> = unknown.lines().collect();
                paths.retain(|p| !unknown.contains(&p.as_str()));
                if paths.is_empty() {
                    return Ok(());
                }
            }
            let build = s(&["build", "--realise"]);
            let logs = match cranix_store::activity::shows_plain_logs() {
                true => s(&["-L"]),
                false => Vec::new(),
            };
            if !how.is_empty() {
                // It says what it does and prints nothing else.
                // An installable names its outputs after a `^`.
                let specs = paths.iter().map(|p| match is_drv(p) {
                    true => spec(p).replacen('!', "^", 1),
                    false => p.clone(),
                });
                let more = s(&["--installables", "--no-link"]);
                let build = [
                    store.clone(),
                    build.clone(),
                    more,
                    logs.clone(),
                    how.clone(),
                    specs.collect(),
                ]
                .concat();
                run_cranix(&build)?;
                if how.iter().any(|h| h == "--dry-run") {
                    return Ok(());
                }
            }
            // The derivations are built together, so that they run in
            // parallel, and once: an impure one is never valid already.
            let drvs: Vec<String> = paths.iter().filter(|p| is_drv(p)).map(spec).collect();
            let built = if drvs.is_empty() {
                Vec::new()
            } else {
                let json = capture_or_end(
                    &[
                        store.clone(),
                        build,
                        s(&["--no-link", "--json"]),
                        logs,
                        drvs,
                    ]
                    .concat(),
                )?;
                serde_json::from_str::<Vec<serde_json::Value>>(&json)
                    .map_err(|e| format!("reading the built outputs: {e}"))?
            };
            let plain: Vec<String> = paths.iter().filter(|p| !is_drv(p)).cloned().collect();
            if ssh.is_empty() && !plain.is_empty() {
                capture_or_end(&[store.clone(), s(&["store", "ensure"]), plain].concat())?;
            }
            let mut out = Vec::new();
            for p in &paths {
                if is_drv(p) {
                    out.extend(built_outputs(&built, &spec(p))?);
                } else if ssh.is_empty() {
                    out.push(p.clone());
                } else {
                    let ensure = [store.clone(), s(&["store", "ensure"]), vec![p.clone()]].concat();
                    // Its failure is one only if no other store has the path.
                    let ensured = || {
                        let mut cmd = self_cmd()?;
                        cmd.args(&ensure).stderr(std::process::Stdio::null());
                        cranix_store::interrupt::output_of(&mut cmd).map(|(s, _)| s.success())
                    };
                    // As Nix, the ssh stores substitute after the caches.
                    let copied = || {
                        ssh.iter().any(|u| {
                            let unsigned = match is_trusted_store(u) {
                                true => s(&["--no-check-sigs"]),
                                false => Vec::new(),
                            };
                            capture(
                                &[
                                    store.clone(),
                                    s(&["copy", "--from"]),
                                    vec![u.clone(), p.clone()],
                                    unsigned,
                                ]
                                .concat(),
                            )
                            .is_ok()
                        })
                    };
                    if !(ensured()? || copied()) {
                        capture_or_end(&ensure)?;
                    }
                    out.push(p.clone());
                }
            }
            if root.is_none() && !ignore_unknown {
                warn_without_root();
            }
            let mut links = Vec::new();
            for (i, p) in out.iter().enumerate() {
                if let Some(r) = &root {
                    let link = if i == 0 {
                        r.clone()
                    } else {
                        format!("{r}-{}", i + 1)
                    };
                    // Like Nix, creates the missing directories of the
                    // root: home-manager roots its generations in a
                    // gcroots directory it does not create itself.
                    if let Some(dir) = std::path::Path::new(&link).parent() {
                        std::fs::create_dir_all(dir)
                            .map_err(|e| format!("creating '{}': {e}", dir.display()))?;
                    }
                    let _ = std::fs::remove_file(&link);
                    std::os::unix::fs::symlink(p, &link)
                        .map_err(|e| format!("creating '{link}': {e}"))?;
                    links.push(link);
                }
                if no_output || ignore_unknown {
                    continue;
                }
                // The root stands for the path, as in Nix.
                match links.last() {
                    Some(l) => {
                        let link = crate::profiles::absolute(Path::new(l))?;
                        println!("{}", link.display());
                    }
                    None => println!("{p}"),
                }
            }
            if !links.is_empty() {
                capture(&[store, s(&["store", "add-root"]), links].concat())?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nix_remote_names_the_store() {
        assert_eq!(nix_remote_store("daemon").as_deref(), Some("daemon"));
        assert_eq!(nix_remote_store("unix:///s").as_deref(), Some("unix:///s"));
        assert_eq!(nix_remote_store("local").as_deref(), Some("/nix"));
        assert_eq!(nix_remote_store("auto"), None);
        assert_eq!(nix_remote_store(""), None);
    }

    #[test]
    fn set_profile_creates_the_profile_directory() {
        let dir = std::env::temp_dir().join(format!("cranix-set-profile-{}", std::process::id()));
        let profile = dir.join("profiles/system");
        let link = new_generation(&profile, "/nix/store/x").unwrap();
        switch_profile(&profile, &link).unwrap();
        assert_eq!(
            std::fs::read_link(&profile).unwrap(),
            PathBuf::from("system-1-link")
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn env() -> Env {
        Env {
            cranix_store: None,
            is_root: false,
            daemon_socket: false,
        }
    }

    #[test]
    fn nix_daemon_stdio_of_a_user_goes_through_the_daemon() {
        let user = Env {
            daemon_socket: true,
            ..env()
        };
        let p = plan("nix-daemon", &s(&["--stdio"]), &user).unwrap();
        assert!(matches!(p, Plan::Native(Native::ProxyStdio { .. })));
        let root = Env {
            is_root: true,
            daemon_socket: true,
            ..env()
        };
        let p = plan("nix-daemon", &s(&["--stdio"]), &root).unwrap();
        assert!(matches!(p, Plan::Cranix(_)));
        assert!(matches!(
            plan("nix-daemon", &s(&["--stdio"]), &env()).unwrap(),
            Plan::Cranix(_)
        ));
    }

    fn plan_of(name: &str, args: &[&str]) -> Result<Plan, String> {
        plan(name, &s(args), &env())
    }

    fn cranix(args: &[&str]) -> Result<Plan, String> {
        Ok(Plan::Cranix(s(args)))
    }

    #[test]
    fn names() {
        assert_eq!(
            called_as("/run/current-system/sw/bin/nix-build"),
            Some("nix-build")
        );
        assert_eq!(called_as("nix"), Some("nix"));
        assert_eq!(called_as("cranix"), None);
        assert_eq!(called_as("nix-foo"), None);
    }

    #[test]
    fn version() {
        let Ok(Plan::Print(v)) = plan_of("nix", &["--version"]) else {
            panic!()
        };
        assert_eq!(v, version_line("nix"));
        assert_eq!(
            cranix_version_line(),
            format!(
                "cranix {} (compatible with Nix {NIX_VERSION})",
                env!("CARGO_PKG_VERSION")
            )
        );
        assert!(matches!(
            plan_of("nix-env", &["--version"]),
            Ok(Plan::Print(_))
        ));
        // After a subcommand, --version belongs to it.
        assert_eq!(
            plan_of("nix", &["run", "nixpkgs#hello", "--", "--version"]),
            cranix(&["run", "nixpkgs#hello", "--", "--version"])
        );
    }

    #[test]
    fn store_default() {
        let e = Env {
            cranix_store: None,
            is_root: true,
            daemon_socket: true,
        };
        assert_eq!(
            plan("nix-build", &s(&["x.nix"]), &e),
            cranix(&["--store", "/nix", "build", "--legacy-file", "-L", "x.nix"])
        );
        assert_eq!(
            plan("nix-build", &s(&["-Q", "x.nix"]), &e),
            cranix(&["--store", "/nix", "build", "--legacy-file", "x.nix"])
        );
        let e = Env {
            cranix_store: None,
            is_root: false,
            daemon_socket: true,
        };
        assert_eq!(
            plan("nix", &s(&["build", ".#a"]), &e),
            cranix(&["--store", "daemon", "build", "--installables", ".#a"])
        );
        let e = Env {
            cranix_store: Some("/s".into()),
            is_root: true,
            daemon_socket: true,
        };
        assert_eq!(
            plan("nix", &s(&["eval"]), &e),
            cranix(&["--store", "/s", "eval"])
        );
        assert_eq!(
            plan("nix", &s(&["eval", "--store", "/t"]), &e),
            cranix(&["--store", "local?root=/t&", "eval"])
        );
    }

    #[test]
    fn nix_command() {
        assert_eq!(
            plan_of("nix", &["derivation", "show", "-r", "/d.drv"]),
            cranix(&["derivation", "show", "-r", "/d.drv"])
        );
        assert_eq!(
            plan_of("nix", &["derivation", "add"]),
            cranix(&["derivation", "add"])
        );
        assert_eq!(
            plan_of(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command flakes",
                    "path-info",
                    "-r",
                    "/p"
                ]
            ),
            cranix(&[
                "--extra-experimental-features",
                "nix-command flakes",
                "store",
                "path-info",
                "-r",
                "/p"
            ])
        );
        // `nix registry` and `nix formatter` are cranix's own commands.
        assert_eq!(
            plan_of("nix", &["registry", "resolve", "nixpkgs"]),
            cranix(&["registry", "resolve", "nixpkgs"])
        );
        assert_eq!(
            plan_of("nix", &["env", "shell", "x"]),
            cranix(&["shell", "x"])
        );
        // `nix-instantiate --eval --raw` prints strings as they are.
        assert_eq!(
            plan_of("nix-instantiate", &["--eval", "--raw", "-E", "\"x\""]),
            cranix(&["eval", "--instantiate", "--raw", "-E", "\"x\""])
        );
        // direnv's `use flake`.
        assert_eq!(
            plan_of(
                "nix",
                &[
                    "--extra-experimental-features",
                    "nix-command flakes",
                    "print-dev-env",
                    "--profile",
                    "p"
                ]
            ),
            cranix(&[
                "--extra-experimental-features",
                "nix-command flakes",
                "print-dev-env",
                "--profile",
                "p"
            ])
        );
    }

    #[test]
    fn legacy_commands() {
        for flags in [&["--parse"][..], &["--parse-only"], &["--eval", "--parse"]] {
            assert_eq!(
                plan_of("nix-instantiate", &[flags, &["-E", "1"]].concat()),
                cranix(&["instantiate", "--parse", "-E", "1"])
            );
        }
        assert_eq!(
            plan_of("nix-instantiate", &["--eval", "--strict", "-E", "1"]),
            cranix(&["eval", "--instantiate", "--strict", "-E", "1"])
        );
        assert_eq!(
            plan_of("nix-instantiate", &["--find-file", "nixpkgs"]),
            cranix(&["eval", "--instantiate", "--find-file", "nixpkgs"])
        );
        assert_eq!(
            plan_of(
                "nix-build",
                &["<nixpkgs/nixos>", "-A", "system", "-k", "--no-out-link"]
            ),
            cranix(&[
                "build",
                "--legacy-file",
                "-L",
                "--expr",
                "import <nixpkgs/nixos>",
                "-A",
                "system",
                "-k",
                "--no-link"
            ])
        );
        assert_eq!(
            plan_of("nix-store", &["--optimise", "-v"]),
            cranix(&["store", "optimise"])
        );
        assert!(plan_of("nix-store", &["--optimise", "/p"]).is_err());
        assert_eq!(
            plan_of("nix-store", &["--load-db"]),
            cranix(&["store", "load-db"])
        );
        assert_eq!(
            plan_of("nix-store", &["-q", "-R", "/p"]),
            cranix(&["__query", "-R", "/p"])
        );
        assert_eq!(
            plan_of("nix-copy-closure", &["--to", "root@h", "--gzip", "/p"]),
            cranix(&[
                "copy",
                "--to",
                "ssh://root@h?compress=true",
                "--no-check-sigs",
                "/p"
            ])
        );
        assert_eq!(
            plan_of(
                "nix-copy-closure",
                &["h", "--from", "--include-outputs", "-s", "/p.drv"]
            ),
            cranix(&[
                "copy",
                "--include-outputs",
                "--substitute-on-destination",
                "--from",
                "ssh://h",
                "--no-check-sigs",
                "/p.drv"
            ])
        );
        assert!(plan_of("nix-copy-closure", &[]).is_err());
        assert_eq!(
            plan_of("nix-store", &["--check-validity", "/p"]),
            cranix(&["__nix-store", "check-validity", "/p"])
        );
        assert_eq!(
            plan_of("nix-store", &["-qR", "/p"]),
            cranix(&["__query", "-R", "/p"])
        );
        assert!(matches!(
            plan_of("nix-store", &["-r", "/a.drv"]).unwrap(),
            Plan::Native(Native::Realise { .. })
        ));
        assert_eq!(
            plan_of(
                "nix-store",
                &["-r", "/nix/store/a", "--add-root", "r", "--indirect"]
            ),
            Ok(Plan::Native(Native::Realise {
                store: vec![],
                paths: s(&["/nix/store/a"]),
                root: Some("r".into()),
                ssh: vec![],
                how: vec![],
                ignore_unknown: false,
                no_output: false,
            }))
        );
        // Settings may come before the operation; ssh stores among the
        // substituters are copied from.
        assert_eq!(
            plan_of(
                "nix-store",
                &[
                    "--substituters",
                    "ssh://root@h?trusted=1 https://c",
                    "-r",
                    "/nix/store/a"
                ]
            ),
            Ok(Plan::Native(Native::Realise {
                store: s(&["--option", "substituters", "https://c"]),
                paths: s(&["/nix/store/a"]),
                root: None,
                ssh: s(&["ssh://root@h?trusted=1"]),
                how: vec![],
                ignore_unknown: false,
                no_output: false,
            }))
        );
        assert_eq!(
            plan_of(
                "nix-store",
                &["--option", "max-jobs", "1", "--check-validity", "/p"]
            ),
            cranix(&[
                "--option",
                "max-jobs",
                "1",
                "__nix-store",
                "check-validity",
                "/p"
            ])
        );
        assert_eq!(
            plan_of("nix-hash", &["--type", "sha256", "--flat", "f"]),
            cranix(&["hash", "file", "--base16", "--type", "sha256", "f"])
        );
        assert_eq!(
            plan_of("nix-hash", &["d"]),
            cranix(&["hash", "path", "--base16", "--type", "md5", "d"])
        );
        assert_eq!(
            plan_of("nix-hash", &["--to-sri", "--type", "sha1", "h"]),
            cranix(&["hash", "to-sri", "--type", "sha1", "h"])
        );
        // Every collection goes through the process that prints Nix's
        // progress, with the profile pruning of `-d` and its date first.
        match plan_of("nix-collect-garbage", &["-d", "--dry-run"]).unwrap() {
            Plan::Native(Native::CollectGarbage { older_than, gc, .. }) => {
                assert_eq!(older_than.as_deref(), Some(""));
                assert_eq!(gc, s(&["--dry-run"]));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            plan_of("nix-collect-garbage", &["--dry-run"]),
            Ok(Plan::Native(Native::CollectGarbage { .. }))
        ));
        assert_eq!(
            plan_of(
                "nix-shell",
                &["-ps", "--pure", "--option", "cores", "1", "--run", "x"]
            ),
            cranix(&[
                "--option",
                "cores",
                "1",
                "__nix-shell",
                "-p",
                "-s",
                "--pure-shell",
                "--run",
                "x"
            ])
        );

        for (url, trusted) in [
            ("ssh://root@h?trusted=1", true),
            ("ssh-ng://h?compress=true&trusted=true", true),
            ("ssh://h?trusted=false", false),
            ("ssh://h?compress=1", false),
            ("ssh://trusted=1", false),
        ] {
            assert_eq!(is_trusted_store(url), trusted, "{url}");
        }
    }

    #[test]
    fn profiles_and_channels() {
        assert_eq!(
            plan_of(
                "nix-env",
                &[
                    "-p",
                    "/nix/var/nix/profiles/system",
                    "--set",
                    "/nix/store/x"
                ]
            ),
            Ok(Plan::Native(Native::SetProfile {
                store: vec![],
                profile: "/nix/var/nix/profiles/system".into(),
                target: "/nix/store/x".into()
            }))
        );
        // home-manager's activation, run with VERBOSE.
        assert_eq!(
            plan_of(
                "nix-env",
                &["--profile", "/p/hm", "--set", "/nix/store/x", "--verbose"]
            ),
            Ok(Plan::Native(Native::SetProfile {
                store: vec![],
                profile: "/p/hm".into(),
                target: "/nix/store/x".into()
            }))
        );
        // nixos-install.
        assert_eq!(
            plan_of(
                "nix-env",
                &[
                    "--store",
                    "/mnt",
                    "--show-trace",
                    "--extra-substituters",
                    "auto?trusted=1",
                    "-p",
                    "/mnt/p/system",
                    "--set",
                    "/nix/store/x",
                    "-vv",
                    "-I",
                    "nixpkgs=/p",
                    "-j4",
                    "-j",
                    "4",
                    "--log-format",
                    "raw"
                ]
            ),
            Ok(Plan::Native(Native::SetProfile {
                store: s(&[
                    "--store",
                    &crate::local_url::of_root(Path::new("/mnt")),
                    "--show-trace",
                    "--option",
                    "extra-substituters",
                    "auto?trusted=1"
                ]),
                profile: "/mnt/p/system".into(),
                target: "/nix/store/x".into()
            }))
        );
        assert_eq!(plan_of("nix-env", &["-q"]), cranix(&["nix-env", "-q"]));
        assert_eq!(
            plan_of("nix-env", &["-f", "x.nix", "--set", "-A", "a"]),
            cranix(&["nix-env", "-f", "x.nix", "--set", "-A", "a"])
        );
        assert_eq!(
            plan_of(
                "nix-channel",
                &["--add", "https://nixos.org/channels/nixpkgs-unstable"]
            ),
            cranix(&[
                "__nix-channel",
                "--add",
                "https://nixos.org/channels/nixpkgs-unstable"
            ])
        );
    }
}
