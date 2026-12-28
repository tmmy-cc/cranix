//! The Nix command names over cranix: `nix`, `nix-build`, `nix-env` and the
//! rest are links to the cranix binary, which looks at the name it was
//! called by and maps Nix's command line onto its own. A command that has no
//! cranix counterpart fails with a message naming the alternative.

use std::path::{Path, PathBuf};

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
    /// `nix-prefetch-url URL`.
    PrefetchUrl { store: Vec<String>, url: String },
    /// `nix-store --realise PATH... [--add-root LINK]` of valid outputs.
    Realise {
        store: Vec<String>,
        paths: Vec<String>,
        root: Option<String>,
        /// The ssh:// and ssh-ng:// stores among the substituters given
        /// on the command line, which paths are copied from.
        ssh: Vec<String>,
    },
    /// `nix-channel ...`.
    Channel { store: Vec<String>, op: ChannelOp },
    /// `nix-shell [FILE] [-A ATTR] [--arg …] [--run CMD]`: the derivation
    /// the file evaluates to, entered with `develop`.
    ShellFile {
        store: Vec<String>,
        instantiate: Vec<String>,
        run: Option<String>,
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

#[derive(Debug, PartialEq)]
pub enum ChannelOp {
    List,
    Add { url: String, name: String },
    Remove { name: String },
    Update { names: Vec<String> },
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
    "no arguments expected\nTry 'nix-store --help' for more information.".into()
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
        if local.is_none()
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
        v.push(socket);
        v.extend(args.iter().cloned());
        return Ok(Plan::Cranix(v));
    }
    let (store, args) = store_args(name, args, env);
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
            Ok(cranix([vec!["instantiate".to_string()], args].concat()))
        }
        "nix-build" => {
            // nix-build shows the build output unless -Q is given.
            let quiet = args.iter().any(|a| a == "-Q" || a == "--no-build-output");
            // Its paths are files to evaluate, also those in the store.
            let mut v = vec!["build".to_string(), "--legacy-file".to_string()];
            if !quiet {
                v.push("-L".into());
            }
            for a in args {
                v.push(match a.as_str() {
                    "--no-out-link" => "--no-link".into(),
                    "-Q" | "--no-build-output" => continue,
                    _ => a,
                });
            }
            Ok(cranix(v))
        }
        "nix-store" => nix_store(&store, args),
        "nix-copy-closure" => {
            // `--to HOST`/`--from HOST` copy over ssh://; compression and
            // substitution on the far side are Nix's own options.
            let mut v = vec!["copy".to_string()];
            let mut paths = Vec::new();
            let mut it = args.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--to" | "--from" => {
                        let host = it.next().ok_or_else(|| format!("{a} requires a host"))?;
                        v.push(a);
                        v.push(format!("ssh://{host}"));
                    }
                    "--gzip" | "--bzip2" | "--xz" | "--zstd" | "-s" | "--use-substitutes"
                    | "-v" | "--verbose" => {}
                    "--include-outputs" => v.push(a),
                    _ if a.starts_with('-') => {
                        return Err(unsupported(&format!("nix-copy-closure {a}"), ""));
                    }
                    _ => paths.push(a),
                }
            }
            if !v.iter().any(|a| a == "--to" || a == "--from") {
                return Err("nix-copy-closure: give --to HOST or --from HOST".into());
            }
            if paths.is_empty() {
                return Ok(Plan::Print(String::new()));
            }
            v.push("--no-check-sigs".into());
            v.extend(paths);
            Ok(Plan::Cranix([store, v].concat()))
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
                                .ok_or("--delete-older-than requires an argument")?,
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
            let mut url = None;
            for a in args {
                if a.starts_with('-') {
                    return Err(unsupported(&format!("nix-prefetch-url {a}"), ""));
                }
                url.get_or_insert(a);
            }
            let url = url.ok_or("usage: nix-prefetch-url URL")?;
            Ok(Plan::Native(Native::PrefetchUrl { store, url }))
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
            // with `nix-env -p PROFILE --set PATH`.
            let mut profile = None;
            let mut target = None;
            let mut it = args.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-p" | "--profile" => profile = it.next(),
                    "--set" => target = it.next(),
                    // home-manager passes its verbosity on.
                    "-v" | "--verbose" | "-Q" | "--no-build-output" | "--quiet" => {}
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
                    Ok(cranix(v))
                }
                _ => Err("nix-env --set requires a path".into()),
            }
        }
        "nix-channel" => {
            let op = match args.first().map(String::as_str) {
                Some("--list") => ChannelOp::List,
                Some("--add") => {
                    let url = args.get(1).ok_or("--add requires a URL")?.clone();
                    let name = match args.get(2) {
                        Some(n) => n.clone(),
                        None => channel_name(&url),
                    };
                    ChannelOp::Add { url, name }
                }
                Some("--remove") => ChannelOp::Remove { name: args.get(1).ok_or("--remove requires a name")?.clone() },
                Some("--update") => ChannelOp::Update { names: args[1..].to_vec() },
                Some(o) => return Err(unsupported(&format!("nix-channel {o}"), "")),
                None => return Err("usage: nix-channel --list | --add URL [NAME] | --remove NAME | --update [NAME...]".into()),
            };
            Ok(Plan::Native(Native::Channel { store, op }))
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
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--option" | "--arg" | "--argstr" => i += 3,
            "-I"
            | "--store"
            | "--log-format"
            | "--builders"
            | "--system"
            | "--extra-experimental-features"
            | "--experimental-features" => i += 2,
            _ if a.starts_with('-') => i += 1,
            _ => return Some(i),
        }
    }
    None
}

fn nix(store: &[String], mut args: Vec<String>) -> Result<Plan, String> {
    if let Some(i) = first_word(&args) {
        let rename = |args: &mut Vec<String>, to: &[&str], drop: usize| {
            args.splice(i..i + drop, to.iter().map(|x| x.to_string()));
        };
        match args[i].as_str() {
            "upgrade-nix" => {
                return Err(unsupported(
                    "nix upgrade-nix",
                    "use 'cranix-installer upgrade'",
                ));
            }
            c @ ("bundle" | "search" | "why-depends" | "edit" | "log" | "store-delete") => {
                return Err(unsupported(&format!("nix {c}"), ""));
            }
            // `derivation show` and `derivation add` are cranix's own.
            "derivation" if matches!(args.get(i + 1).map(String::as_str), Some("show" | "add")) => {
            }
            "derivation" => {
                return Err(unsupported(
                    "nix derivation",
                    "use 'nix derivation show DRV' or 'nix derivation add'",
                ));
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

fn nix_store(store: &[String], args: Vec<String>) -> Result<Plan, String> {
    let (settings, ssh, args) = setting_args(args)?;
    let store = &[store.to_vec(), settings].concat();
    let op = args.first().cloned().unwrap_or_default();
    let rest = args.get(1..).unwrap_or_default().to_vec();
    let c = |v: &[&str], rest: Vec<String>| Ok(Plan::Cranix([store.to_vec(), s(v), rest].concat()));
    match op.as_str() {
        "--load-db" => c(&["store", "load-db"], rest),
        "--dump-db" => c(&["store", "dump-db"], rest),
        "--add" => c(&["store", "add"], rest),
        "--verify" => {
            for a in &rest {
                match a.as_str() {
                    // It checks them anyway.
                    "--check-contents" => {}
                    "--repair" => return Err(unsupported("nix-store --verify --repair", "")),
                    _ if is_verbosity(a) => {}
                    _ if a.starts_with('-') => {
                        return Err(format!(
                            "unknown flag '{a}'\nTry 'nix-store --help' for more information."
                        ));
                    }
                    _ => return Err(no_arguments()),
                }
            }
            c(&["store", "verify"], Vec::new())
        }
        "--optimise" => {
            if let Some(a) = rest.iter().find(|a| !is_verbosity(a)) {
                return Err(match a.starts_with('-') {
                    true => {
                        format!("unknown flag '{a}'\nTry 'nix-store --help' for more information.")
                    }
                    false => no_arguments(),
                });
            }
            c(&["store", "optimise"], Vec::new())
        }
        "--gc" => {
            let mut gc = Vec::new();
            let mut global = store.to_vec();
            let mut it = rest.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--print-roots" | "--print-live" | "--print-dead" => gc.push(a),
                    "--max-freed" => gc.extend([
                        "--max".into(),
                        it.next().ok_or("--max-freed requires an argument")?,
                    ]),
                    "--log-format" => {
                        let format = it.next().ok_or("--log-format requires an argument")?;
                        global.extend([a, format]);
                    }
                    "-j" => {
                        it.next().ok_or("-j requires an argument")?;
                    }
                    _ if is_verbosity(&a) || is_unused_here(&a) => {}
                    _ if a.starts_with('-') => {
                        return Err(format!(
                            "bad sub-operation '{a}' in GC\nTry 'nix-store --help' for more information."
                        ));
                    }
                    _ => return Err(no_arguments()),
                }
            }
            Ok(Plan::Cranix([global, s(&["store", "gc"]), gc].concat()))
        }
        "-l" | "--read-log" => c(&["store", "read-log"], rest),
        // Fails for a path that is not valid, as path-info does.
        "--check-validity" => c(&["store", "path-info"], rest),
        "--dump" => c(&["nar", "dump"], rest),
        "--restore" => c(&["nar", "restore"], rest),
        "--serve" => c(&["--serve"], rest),
        "-r" | "--realise" => {
            let mut root = None;
            let mut keep_going = false;
            let mut paths = Vec::new();
            let mut it = rest.into_iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--add-root" => {
                        root = Some(it.next().ok_or("--add-root requires an argument")?)
                    }
                    "--indirect" => {}
                    "-k" | "--keep-going" => keep_going = true,
                    _ if a.starts_with('-') => {
                        return Err(unsupported(&format!("nix-store --realise {a}"), ""));
                    }
                    _ => paths.push(a),
                }
            }
            let mut store = store.to_vec();
            if keep_going {
                store.extend(s(&["--option", "keep-going", "true"]));
            }
            Ok(Plan::Native(Native::Realise {
                store,
                paths,
                root,
                ssh,
            }))
        }
        "-q" | "--query" => {
            let mut force = false;
            let mut query = Vec::new();
            for a in rest {
                match a.as_str() {
                    "-f" | "--force-realise" | "--force-realize" => force = true,
                    _ if is_verbosity(&a) => {}
                    _ => query.push(a),
                }
            }
            Ok(match force {
                true => Plan::Native(Native::RealiseAndQuery {
                    store: store.to_vec(),
                    query,
                }),
                false => Plan::Cranix([store.to_vec(), s(&["__query"]), query].concat()),
            })
        }
        // `-qR` is `-q -R`.
        _ if op.starts_with("-q") && !op.starts_with("--") => {
            let flags = op[2..].chars().map(|f| format!("-{f}"));
            let args = std::iter::once("-q".to_string()).chain(flags).chain(rest);
            nix_store(store, args.collect())
        }
        o => Err(unsupported(&format!("nix-store {o}"), "")),
    }
}

fn nix_shell(store: &[String], args: Vec<String>) -> Result<Plan, String> {
    let mut pkgs = Vec::new();
    let mut run = None;
    let mut it = args.into_iter();
    let mut packages = false;
    let mut file = None;
    let mut inst = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-p" | "--packages" => packages = true,
            "--run" | "--command" => run = Some(it.next().ok_or("--run requires an argument")?),
            "--pure" => {}
            "-i" => {
                it.next();
            }
            "-A" | "--attr" | "-I" | "--include" => {
                inst.push(a.clone());
                inst.push(
                    it.next()
                        .ok_or_else(|| format!("{a} requires an argument"))?,
                );
            }
            "--arg" | "--argstr" => {
                inst.push(a.clone());
                inst.push(
                    it.next()
                        .ok_or_else(|| format!("{a} requires two arguments"))?,
                );
                inst.push(
                    it.next()
                        .ok_or_else(|| format!("{a} requires two arguments"))?,
                );
            }
            "-E" | "--expr" => {
                inst.push("--expr".into());
                file = Some(it.next().ok_or("--expr requires an argument")?);
            }
            _ if a.starts_with('-') => return Err(unsupported(&format!("nix-shell {a}"), "")),
            _ if packages => pkgs.push(format!("nixpkgs#{a}")),
            _ if file.is_none() => file = Some(a),
            _ => return Err("nix-shell takes one file".into()),
        }
    }
    if !packages {
        // As Nix: `shell.nix` when it exists, `default.nix` otherwise.
        let file = file.unwrap_or_else(|| {
            if Path::new("shell.nix").exists() {
                "shell.nix".into()
            } else {
                "default.nix".into()
            }
        });
        inst.push(file);
        return Ok(Plan::Native(Native::ShellFile {
            store: store.to_vec(),
            instantiate: inst,
            run,
        }));
    }
    if pkgs.is_empty() {
        return Err("nix-shell -p needs a package".into());
    }
    let mut v = [store.to_vec(), vec!["shell".to_string()], pkgs].concat();
    if let Some(cmd) = run {
        v.extend(["-c".to_string(), "sh".to_string(), "-c".to_string(), cmd]);
    }
    Ok(Plan::Cranix(v))
}

/// The name `nix-channel --add` gives a URL: its last component, without
/// a `-unstable` or version suffix, as Nix does.
fn channel_name(url: &str) -> String {
    let base = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    let base = base.split(['-', '_']).next().unwrap_or(base);
    if base.is_empty() {
        "nixpkgs".into()
    } else {
        base.to_string()
    }
}

/// `~/.nix-channels`, as Nix keeps it: `URL NAME` per line.
fn channels_file() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into())).join(".nix-channels")
}

fn read_channels() -> Vec<(String, String)> {
    std::fs::read_to_string(channels_file())
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            let url = w.next()?.to_string();
            let name = w
                .next()
                .map(str::to_string)
                .unwrap_or_else(|| channel_name(&url));
            Some((url, name))
        })
        .collect()
}

fn write_channels(ch: &[(String, String)]) -> Result<(), String> {
    let text = ch.iter().fold(String::new(), |mut s, (u, n)| {
        s.push_str(&format!("{u} {n}\n"));
        s
    });
    std::fs::write(channels_file(), text)
        .map_err(|e| format!("writing '{}': {e}", channels_file().display()))
}

/// Runs cranix with `args` and returns its standard output.
fn capture(args: &[String]) -> Result<String, String> {
    let (status, out) = cranix_store::interrupt::output_of(self_cmd()?.args(args))?;
    if !status.success() {
        return Err(format!("'cranix {}' failed", args.join(" ")));
    }
    Ok(String::from_utf8_lossy(&out).trim().to_string())
}

/// [`capture`] for work this command cannot do without: where cranix failed
/// and said why, this ends with the same exit status.
fn capture_or_end(args: &[String]) -> Result<String, String> {
    let (status, out) = cranix_store::interrupt::output_of(self_cmd()?.args(args))?;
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

/// A command running this binary as `cranix`: the executable may be found
/// by the Nix name it was called by, which would dispatch again.
fn self_cmd() -> Result<std::process::Command, String> {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().map_err(|e| format!("locating cranix: {e}"))?;
    let mut c = std::process::Command::new(exe);
    c.arg0("cranix");
    Ok(c)
}

/// Runs cranix with `args` in this process. An `exec` could lose a signal
/// that comes at that moment.
pub fn run_cranix(args: &[String]) -> Result<(), String> {
    crate::run_command(args.to_vec())
}

/// The profiles `nix-collect-garbage -d` prunes: the user's and, for root,
/// every profile in Nix's state directory.
fn gc_profiles() -> Vec<PathBuf> {
    let state = crate::profiles::nix_state_dir();
    let mut dirs = vec![cranix_store::dirs::nix_state().join("profiles")];
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        dirs.push(state.join("profiles"));
    }
    let mut out = Vec::new();
    while let Some(d) = dirs.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                dirs.push(p);
            } else if md.file_type().is_symlink() && !name.ends_with("-link") {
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

/// Carries out a [`Native`] plan.
pub fn run_native(n: Native) -> Result<(), String> {
    match n {
        Native::SetProfile {
            store,
            profile,
            target,
        } => {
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
                    let age = profiles::parse_older_than(d)?;
                    for p in gc_profiles() {
                        if let Err(e) = profiles::delete_generations_older_than(&p, age, dry) {
                            eprintln!("warning: {}: {e}", p.display());
                        }
                    }
                }
            }
            run_cranix(&[store, s(&["store", "gc"]), gc].concat())
        }
        Native::PrefetchUrl { store, url } => {
            let expr = format!("builtins.fetchurl {}", profiles::nix_string(&url));
            let path =
                capture(&[store.clone(), s(&["eval", "--raw", "--expr"]), vec![expr]].concat())?;
            eprintln!("path is '{path}'");
            run_cranix(
                &[
                    store,
                    s(&["hash", "file", "--type", "sha256", "--base32"]),
                    vec![path],
                ]
                .concat(),
            )
        }
        Native::Channel { store, op } => channel(store, op),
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
        Native::ShellFile {
            store,
            instantiate,
            run,
        } => {
            let out = capture(&[store.clone(), s(&["instantiate"]), instantiate].concat())?;
            let drv = out
                .lines()
                .next()
                .ok_or("the expression is not a derivation")?
                .to_string();
            let mut v = [
                store,
                s(&["develop", "--legacy-shell", "--impure"]),
                vec![drv],
            ]
            .concat();
            if let Some(cmd) = run {
                v.extend(["--legacy-run".to_string(), cmd]);
            }
            run_cranix(&v)
        }
        Native::Realise {
            store,
            paths,
            root,
            ssh,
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
            // The derivations are built together, so that they run in
            // parallel, and once: an impure one is never valid already.
            let drvs: Vec<String> = paths.iter().filter(|p| is_drv(p)).map(spec).collect();
            let built = if drvs.is_empty() {
                Vec::new()
            } else {
                let json = capture_or_end(
                    &[store.clone(), s(&["build", "--no-link", "--json"]), drvs].concat(),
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
                println!("{p}");
            }
            if !links.is_empty() {
                capture(&[store, s(&["store", "add-root"]), links].concat())?;
            }
            Ok(())
        }
    }
}

fn channel(store: Vec<String>, op: ChannelOp) -> Result<(), String> {
    let mut ch = read_channels();
    match op {
        ChannelOp::List => {
            for (u, n) in ch {
                println!("{n} {u}");
            }
            Ok(())
        }
        ChannelOp::Add { url, name } => {
            ch.retain(|(_, n)| *n != name);
            ch.push((url, name));
            write_channels(&ch)
        }
        ChannelOp::Remove { name } => {
            ch.retain(|(_, n)| *n != name);
            write_channels(&ch)
        }
        ChannelOp::Update { names } => {
            // Each channel's tarball is fetched, and the channels profile
            // gets a generation of links NAME -> its unpacked tree.
            let tree = std::env::temp_dir().join(format!("cranix-channels-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tree);
            std::fs::create_dir_all(&tree).map_err(|e| e.to_string())?;
            for (url, name) in &ch {
                if !names.is_empty() && !names.contains(name) {
                    continue;
                }
                let tarball = if url.ends_with(".tar.xz") || url.ends_with(".tar.gz") {
                    url.clone()
                } else {
                    format!("{url}/nixexprs.tar.xz")
                };
                eprintln!("unpacking channel '{name}' from '{tarball}'");
                let expr = format!("builtins.fetchTarball {}", profiles::nix_string(&tarball));
                let path = capture(
                    &[store.clone(), s(&["eval", "--raw", "--expr"]), vec![expr]].concat(),
                )?;
                std::os::unix::fs::symlink(&path, tree.join(name)).map_err(|e| e.to_string())?;
            }
            let out = capture(
                &[
                    store.clone(),
                    s(&["store", "add"]),
                    vec![tree.to_string_lossy().into_owned()],
                ]
                .concat(),
            )?;
            let _ = std::fs::remove_dir_all(&tree);
            let profile = channels_profile();
            if let Some(d) = profile.parent() {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            run_cranix(
                &[
                    store,
                    s(&["nix-env", "-p"]),
                    vec![profile.to_string_lossy().into_owned()],
                    s(&["--set"]),
                    vec![out],
                ]
                .concat(),
            )
        }
    }
}

fn channels_profile() -> PathBuf {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        let state = crate::profiles::nix_state_dir();
        return state.join("profiles/per-user/root/channels");
    }
    cranix_store::dirs::nix_state().join("profiles/channels")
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
            cranix(&["--store", "local?root=/t", "eval"])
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
        assert!(
            plan_of("nix", &["upgrade-nix"])
                .unwrap_err()
                .contains("cranix-installer upgrade")
        );
        // `nix registry` and `nix formatter` are cranix's own commands.
        assert_eq!(
            plan_of("nix", &["registry", "resolve", "nixpkgs"]),
            cranix(&["registry", "resolve", "nixpkgs"])
        );
        assert!(plan_of("nix", &["bundle", "x"]).is_err());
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
            cranix(&["copy", "--to", "ssh://root@h", "--no-check-sigs", "/p"])
        );
        assert_eq!(
            plan_of(
                "nix-copy-closure",
                &["--to", "h", "--include-outputs", "/p.drv"]
            ),
            cranix(&[
                "copy",
                "--to",
                "ssh://h",
                "--include-outputs",
                "--no-check-sigs",
                "/p.drv"
            ])
        );
        assert_eq!(
            plan_of("nix-store", &["--check-validity", "/p"]),
            cranix(&["store", "path-info", "/p"])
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
            }))
        );
        assert_eq!(
            plan_of(
                "nix-store",
                &["--option", "max-jobs", "1", "--check-validity", "/p"]
            ),
            cranix(&["--option", "max-jobs", "1", "store", "path-info", "/p"])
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
            plan_of("nix-shell", &["-p", "hello", "--run", "hello"]),
            cranix(&["shell", "nixpkgs#hello", "-c", "sh", "-c", "hello"])
        );
        assert!(matches!(
            plan_of("nix-shell", &["shell.nix", "-A", "x"]).unwrap(),
            Plan::Native(Native::ShellFile { .. })
        ));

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
            Ok(Plan::Native(Native::Channel {
                store: vec![],
                op: ChannelOp::Add {
                    url: "https://nixos.org/channels/nixpkgs-unstable".into(),
                    name: "nixpkgs".into()
                }
            }))
        );
        assert_eq!(
            channel_name("https://github.com/nix-community/home-manager/archive/master.tar.gz"),
            "master.tar.gz"
        );
    }
}
