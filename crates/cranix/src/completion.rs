//! Shell completion.
//!
//! `cranix completion bash|zsh|fish` prints a script for the shell. The
//! scripts are thin: they run `cranix` again with the words of the command
//! line and `NIX_GET_COMPLETIONS` set to the index of the word being
//! completed, as `nix` does. cranix then prints one line naming the kind
//! of completion and one line per candidate:
//!
//! - `normal`: the candidates are complete words.
//! - `attrs`: the candidates are attribute paths that may go on, so the
//!   shell adds no space after them.
//! - `filenames`: the shell completes file names itself, besides any
//!   candidates.
//!
//! The commands, their subcommands, options and argument kinds come from
//! the table [`COMMANDS`]. A command line that cranix cannot make sense of
//! completes to nothing, and every error is swallowed.

use std::path::{Path, PathBuf};

use cranix_eval::Value;
use cranix_eval::flake::{self, LockFlags, flakeref};
use cranix_eval::value::Sym;
use cranix_store::settings::{Kind as SettingKind, Settings};

/// What an argument of a command or option is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arg {
    /// Anything; nothing is offered.
    Any,
    /// A file or directory.
    File,
    /// A path in the store.
    StorePath,
    /// A file, or a flake installable (`REF#ATTR`).
    Installable,
    /// One of a fixed set of words.
    OneOf(&'static [&'static str]),
    /// A setting name.
    Setting,
    /// The value of the setting named by the previous word.
    SettingValue,
}

#[derive(Clone, Copy)]
pub struct Opt {
    pub names: &'static [&'static str],
    pub args: &'static [Arg],
}

pub struct Cmd {
    pub name: &'static str,
    pub subs: &'static [Cmd],
    pub opts: &'static [Opt],
    /// The kind of every positional argument.
    pub args: Option<Arg>,
    /// Takes the flake options.
    pub flake: bool,
}

macro_rules! o {
    ($n:expr_2021, $a:expr_2021 $(,)?) => {
        Opt {
            names: $n,
            args: $a,
        }
    };
}

macro_rules! c {
    ($n:expr_2021, $o:expr_2021, $a:expr_2021 $(,)?) => {
        Cmd {
            name: $n,
            subs: &[],
            opts: $o,
            args: $a,
            flake: false,
        }
    };
}

macro_rules! fc {
    ($n:expr_2021, $o:expr_2021, $a:expr_2021 $(,)?) => {
        Cmd {
            name: $n,
            subs: &[],
            opts: $o,
            args: $a,
            flake: true,
        }
    };
}

macro_rules! group {
    ($n:expr_2021, $s:expr_2021 $(,)?) => {
        Cmd {
            name: $n,
            subs: $s,
            opts: &[],
            args: None,
            flake: false,
        }
    };
}

use Arg::*;

const LOG_FORMATS: &[&str] = &["raw", "tree", "internal-json"];
const SYSTEMS: &[&str] = &[
    "x86_64-linux",
    "aarch64-linux",
    "x86_64-darwin",
    "aarch64-darwin",
];

pub const GLOBAL_OPTS: &[Opt] = &[
    o!(&["--store"], &[File]),
    o!(&["--builders"], &[Any]),
    o!(&["-I"], &[File]),
    o!(&["--arg"], &[Any, Any]),
    o!(&["--argstr"], &[Any, Any]),
    o!(&["--system"], &[OneOf(SYSTEMS)]),
    o!(&["--pure"], &[]),
    o!(&["--show-trace"], &[]),
    o!(&["--log-format"], &[OneOf(LOG_FORMATS)]),
    o!(&["--option"], &[Setting, SettingValue]),
    o!(&["--relaxed-sandbox"], &[]),
    o!(&["--quiet"], &[]),
    o!(&["--verbose"], &[]),
    o!(&["-h", "--help"], &[]),
    o!(&["--version"], &[]),
];

pub const FLAKE_OPTS: &[Opt] = &[
    o!(&["--impure"], &[]),
    o!(&["--no-write-lock-file"], &[]),
    o!(&["--no-update-lock-file"], &[]),
    o!(&["--recreate-lock-file"], &[]),
    o!(&["--commit-lock-file"], &[]),
    o!(&["--no-registries"], &[]),
    o!(&["--refresh"], &[]),
    o!(&["--reference-lock-file"], &[File]),
    o!(&["--output-lock-file"], &[File]),
    o!(&["--update-input"], &[Any]),
    o!(&["--override-input"], &[Any, Installable]),
    o!(&["--override-flake"], &[Any, Installable]),
];

const EXPR: Opt = o!(&["-E", "--expr"], &[Any]);
const ATTR: Opt = o!(&["-A", "--attr"], &[Any]);
const PROFILE: Opt = o!(&["--profile"], &[File]);
const PRIORITY: Opt = o!(&["--priority"], &[Any]);
const EXPR_ONLY: Opt = o!(&["--expr"], &[Any]);
const EX_HOST: Opt = o!(&["--exclude-host"], &[Any]);
const EX_NAME: Opt = o!(&["--exclude-name"], &[Any]);
const EX_CLASS: Opt = o!(&["--exclude-class"], &[OneOf(&["system", "test"])]);
const EX_LOCAL: Opt = o!(&["--exclude-local"], &[]);

pub const COMMANDS: &[Cmd] = &[
    fc!(
        "eval",
        &[
            EXPR,
            ATTR,
            o!(&["--json"], &[]),
            o!(&["--raw"], &[]),
            o!(&["--lazy"], &[])
        ],
        Some(Installable)
    ),
    c!(
        "instantiate",
        &[EXPR, ATTR, o!(&["--parse"], &[])],
        Some(File)
    ),
    fc!(
        "build",
        &[
            EXPR,
            ATTR,
            o!(&["-o", "--out-link"], &[File]),
            o!(&["--no-link"], &[]),
            o!(&["-j", "--max-jobs"], &[Any]),
            o!(&["--cores"], &[Any]),
            o!(&["-L", "--print-build-logs"], &[]),
            o!(&["-K", "--keep-failed"], &[]),
            o!(&["--check"], &[]),
            o!(&["--rebuild"], &[]),
            o!(&["--upload-to"], &[Any]),
            o!(&["--upload-jobs"], &[Any]),
            o!(&["--upload-required"], &[]),
        ],
        Some(Installable),
    ),
    fc!("run", &[], Some(Installable)),
    fc!(
        "shell",
        &[o!(&["-c", "--command"], &[Any])],
        Some(Installable)
    ),
    fc!(
        "develop",
        &[o!(&["-c", "--command"], &[Any])],
        Some(Installable)
    ),
    fc!("print-dev-env", &[PROFILE], Some(Installable)),
    fc!(
        "repl",
        &[o!(&["-f", "--file"], &[Any]), o!(&["--expr"], &[Any])],
        Some(Installable)
    ),
    Cmd {
        name: "flake",
        subs: &[
            fc!("metadata", &[o!(&["--json"], &[])], Some(Installable)),
            fc!("archive", &[o!(&["--json"], &[])], Some(Installable)),
            fc!("info", &[o!(&["--json"], &[])], Some(Installable)),
            fc!(
                "show",
                &[
                    o!(&["--json"], &[]),
                    o!(&["--all-systems"], &[]),
                    o!(&["--legacy"], &[])
                ],
                Some(Installable)
            ),
            fc!("lock", &[], Some(Installable)),
            fc!("update", &[o!(&["--flake"], &[Installable])], Some(Any)),
            fc!(
                "check",
                &[o!(&["--no-build"], &[]), o!(&["--all-systems"], &[])],
                Some(Installable)
            ),
            c!("init", &[o!(&["-t", "--template"], &[Installable])], None),
            c!(
                "new",
                &[o!(&["-t", "--template"], &[Installable])],
                Some(File)
            ),
        ],
        opts: &[],
        args: None,
        flake: true,
    },
    c!("show-derivation", &[], Some(StorePath)),
    c!(
        "show-config",
        &[o!(&["--show-secrets"], &[]), o!(&["--no-net"], &[])],
        Some(Any)
    ),
    group!(
        "realisation",
        &[fc!(
            "info",
            &[EXPR, ATTR, o!(&["--json"], &[])],
            Some(Installable)
        )]
    ),
    group!(
        "hash",
        &[
            c!(
                "path",
                &[
                    o!(
                        &["--type", "--algo"],
                        &[OneOf(&["md5", "sha1", "sha256", "sha512"])]
                    ),
                    o!(&["--mode"], &[OneOf(&["nar", "flat", "git"])]),
                    o!(&["--base16"], &[]),
                    o!(&["--base32", "--nix32"], &[]),
                    o!(&["--base64"], &[]),
                    o!(&["--sri"], &[])
                ],
                Some(File),
            ),
            c!(
                "file",
                &[
                    o!(&["--type"], &[OneOf(&["md5", "sha1", "sha256", "sha512"])]),
                    o!(&["--base16"], &[]),
                    o!(&["--base32", "--nix32"], &[]),
                    o!(&["--base64"], &[]),
                    o!(&["--sri"], &[])
                ],
                Some(File),
            ),
            c!(
                "convert",
                &[o!(
                    &["--to"],
                    &[OneOf(&["base16", "nix32", "base64", "sri"])]
                )],
                Some(Any)
            ),
        ],
    ),
    group!(
        "nar",
        &[c!("dump", &[], Some(File)), c!("restore", &[], Some(File))]
    ),
    group!(
        "store",
        &[
            c!(
                "add",
                &[
                    o!(&["--mode"], &[OneOf(&["nar", "flat", "git"])]),
                    o!(
                        &["--hash-algo"],
                        &[OneOf(&["md5", "sha1", "sha256", "sha512"])]
                    ),
                    o!(&["-n", "--name"], &[Any]),
                ],
                Some(File)
            ),
            c!(
                "path-info",
                &[
                    o!(&["--json"], &[]),
                    o!(&["-r", "--recursive"], &[]),
                    o!(&["-S", "--closure-size"], &[])
                ],
                Some(StorePath)
            ),
            c!(
                "sign",
                &[
                    o!(&["-k", "--key-file", "--key"], &[File]),
                    o!(&["--signer"], &[Any]),
                    o!(&["-r", "--recursive"], &[])
                ],
                Some(StorePath)
            ),
            c!("closure", &[], Some(StorePath)),
            c!("ls", &[], None),
            c!("verify", &[], None),
            c!("gc", &[o!(&["--dry-run"], &[])], None),
            c!("serve", &[o!(&["--write"], &[])], None),
            c!("load-db", &[], None),
            c!("dump-db", &[], Some(StorePath)),
        ],
    ),
    c!(
        "copy",
        &[
            o!(&["--to"], &[Any]),
            o!(&["--from"], &[Any]),
            o!(&["--to-nars"], &[File]),
            o!(&["--dry-run"], &[]),
            o!(&["--type"], &[Any]),
            o!(&["--no-check-sigs"], &[]),
            EX_HOST,
            EX_NAME,
            EX_CLASS,
            EX_LOCAL,
        ],
        Some(StorePath),
    ),
    group!(
        "cache",
        &[c!(
            "serve",
            &[o!(&["--listen"], &[Any]), o!(&["--sign"], &[])],
            Some(Any)
        )]
    ),
    group!(
        "signer",
        &[c!(
            "serve",
            &[
                o!(&["--stdio"], &[]),
                o!(&["--socket"], &[File]),
                o!(&["-k", "--key"], &[File])
            ],
            None
        )]
    ),
    Cmd {
        name: "sbom",
        subs: &[c!("lock", &[o!(&["-o", "--output"], &[File])], Some(File))],
        opts: &[
            EXPR,
            ATTR,
            o!(&["--format"], &[OneOf(&["cyclonedx", "spdx"])]),
            o!(&["-o", "--output"], &[File]),
            o!(&["--build-time"], &[]),
            o!(&["--scan-binaries"], &[]),
            o!(&["--scan-sources"], &[]),
            o!(&["--no-fetch-deps"], &[]),
            o!(&["--merge"], &[File]),
        ],
        args: Some(Installable),
        flake: true,
    },
    Cmd {
        name: "provenance",
        subs: &[c!(
            "verify",
            &[o!(&["--from"], &[Any]), o!(&["--public-key"], &[File])],
            Some(File)
        )],
        opts: &[
            EXPR,
            ATTR,
            o!(&["-o", "--output"], &[File]),
            o!(&["--sign"], &[]),
            o!(&["--to"], &[Any]),
        ],
        args: Some(Installable),
        flake: true,
    },
    fc!(
        "source-archive",
        &[
            EXPR,
            ATTR,
            o!(&["-o", "--output"], &[File]),
            o!(&["--tarball"], &[File]),
            o!(&["--to"], &[Any]),
            o!(&["--drvs"], &[]),
            o!(&["--no-fetch"], &[]),
            EX_HOST,
            EX_NAME,
            EX_CLASS,
            EX_LOCAL,
        ],
        Some(Installable),
    ),
    group!(
        "vuln-db",
        &[
            c!(
                "update",
                &[
                    o!(&["-d", "--db"], &[File]),
                    o!(&["--no-nvd"], &[]),
                    o!(&["--nvd-years"], &[Any]),
                    o!(&["--ecosystems"], &[Any]),
                    o!(&["-q"], &[])
                ],
                None
            ),
            c!(
                "import",
                &[
                    o!(&["-d", "--db"], &[File]),
                    o!(&["--osv"], &[File]),
                    o!(&["--nvd"], &[File])
                ],
                None
            ),
        ],
    ),
    c!(
        "vuln-scan",
        &[
            o!(&["-d", "--db"], &[File]),
            o!(&["--vex"], &[File]),
            o!(
                &["--fail-on"],
                &[OneOf(&["any", "low", "medium", "high", "critical"])]
            ),
            o!(&["--max-db-age"], &[Any]),
            o!(&["--report", "-o"], &[File]),
        ],
        Some(File),
    ),
    group!(
        "key",
        &[
            c!(
                "generate-secret",
                &[o!(&["--key-name"], &[Any]), o!(&["--pkcs11"], &[Any])],
                None
            ),
            c!(
                "convert-secret-to-public",
                &[o!(&["--pkcs11"], &[Any])],
                None
            ),
            c!("convert-public-to-pem", &[], None),
        ],
    ),
    group!(
        "config",
        &[c!(
            "show",
            &[o!(&["--show-secrets"], &[]), o!(&["--no-net"], &[])],
            Some(Setting)
        )]
    ),
    c!(
        "daemon",
        &[
            o!(&["--daemon"], &[]),
            o!(&["--stdio"], &[]),
            o!(&["--socket"], &[File]),
            o!(&["--force-trusted"], &[]),
            o!(&["--force-untrusted"], &[])
        ],
        None
    ),
    c!(
        "nix-env",
        &[
            o!(&["-p", "--profile"], &[File]),
            o!(&["-f", "--file"], &[File]),
            o!(&["-A", "--attr"], &[]),
            o!(&["-a", "--available"], &[]),
            o!(&["--installed"], &[]),
            o!(&["-P", "--attr-path"], &[]),
            o!(&["--out-path"], &[]),
            o!(&["-r", "--remove-all"], &[]),
            o!(&["--preserve-installed"], &[]),
            o!(&["--dry-run"], &[]),
            o!(&["-i", "--install"], &[]),
            o!(&["-e", "--uninstall"], &[]),
            o!(&["-u", "--upgrade"], &[]),
            o!(&["-q", "--query"], &[]),
            o!(&["--set-flag"], &[]),
            o!(&["--set"], &[]),
            o!(&["--json"], &[]),
            o!(&["--meta"], &[]),
            o!(&["-s", "--status"], &[]),
            o!(&["--rollback"], &[]),
            o!(&["--list-generations"], &[]),
            o!(&["--delete-generations"], &[]),
            o!(&["-G", "--switch-generation"], &[Any]),
        ],
        Some(Any),
    ),
    Cmd {
        name: "profile",
        subs: &[
            fc!(
                "install",
                &[PROFILE, PRIORITY, o!(&["-f", "--file"], &[File]), EXPR_ONLY],
                Some(Installable)
            ),
            fc!(
                "add",
                &[PROFILE, PRIORITY, o!(&["-f", "--file"], &[File]), EXPR_ONLY],
                Some(Installable)
            ),
            c!(
                "remove",
                &[PROFILE, o!(&["--all"], &[]), o!(&["--regex"], &[Any])],
                Some(Any)
            ),
            fc!(
                "upgrade",
                &[PROFILE, o!(&["--all"], &[]), o!(&["--regex"], &[Any])],
                Some(Any)
            ),
            c!("list", &[PROFILE, o!(&["--json"], &[])], None),
            c!(
                "rollback",
                &[PROFILE, o!(&["--to"], &[Any]), o!(&["--dry-run"], &[])],
                None
            ),
            c!("history", &[PROFILE], None),
            c!("diff-closures", &[PROFILE], None),
            c!(
                "wipe-history",
                &[
                    PROFILE,
                    o!(&["--older-than"], &[Any]),
                    o!(&["--dry-run"], &[])
                ],
                None
            ),
        ],
        opts: &[],
        args: None,
        flake: false,
    },
    c!("completion", &[], Some(OneOf(&["bash", "zsh", "fish"]))),
    c!("man", &[o!(&["-o", "--out"], &[File])], None),
];

/// `cranix completion SHELL`.
pub fn cmd_completion(args: &[String]) -> Result<(), String> {
    let script = match args {
        [s] if s == "bash" => BASH,
        [s] if s == "zsh" => ZSH,
        [s] if s == "fish" => FISH,
        _ => return Err("usage: cranix completion bash|zsh|fish".into()),
    };
    print!("{script}");
    Ok(())
}

/// Answers a completion request when `NIX_GET_COMPLETIONS` is set; the
/// words are the program's arguments.
pub fn hook() -> Option<()> {
    let idx: usize = std::env::var("NIX_GET_COMPLETIONS").ok()?.parse().ok()?;
    let mut words: Vec<String> = std::env::args().skip(1).collect();
    // The index counts the program name, like `argv`.
    let Some(i) = idx.checked_sub(1) else {
        return Some(());
    };
    words.truncate(i + 1);
    while words.len() <= i {
        words.push(String::new());
    }
    let out = complete(&words);
    let mut s = String::from(out.kind);
    s.push('\n');
    for w in out.words {
        s.push_str(&w);
        s.push('\n');
    }
    use std::io::Write;
    let _ = std::io::stdout().write_all(s.as_bytes());
    Some(())
}

#[derive(Debug, Default, PartialEq)]
pub struct Completions {
    pub kind: &'static str,
    pub words: Vec<String>,
}

impl Completions {
    fn normal(words: Vec<String>) -> Completions {
        Completions {
            kind: "normal",
            words,
        }
    }
    fn files() -> Completions {
        Completions {
            kind: "filenames",
            words: Vec::new(),
        }
    }
}

fn matching<'a>(cands: impl IntoIterator<Item = &'a str>, prefix: &str) -> Vec<String> {
    cands
        .into_iter()
        .filter(|c| c.starts_with(prefix))
        .map(String::from)
        .collect()
}

/// The setting flags: `--NAME` (and `--no-NAME`) for Booleans, `--NAME`
/// and `--extra-NAME` (lists) for the others.
fn setting_flags() -> Vec<String> {
    let mut v = Vec::new();
    for n in Settings::all_names() {
        v.push(format!("--{n}"));
        match Settings::kind(n) {
            Some(SettingKind::Bool) => v.push(format!("--no-{n}")),
            Some(SettingKind::List) => v.push(format!("--extra-{n}")),
            _ => {}
        }
    }
    v
}

/// The number of values a setting flag takes, if `flag` is one.
fn setting_flag_arity(flag: &str) -> Option<usize> {
    let n = flag.strip_prefix("--")?;
    for n in [
        n,
        n.strip_prefix("extra-").unwrap_or(""),
        n.strip_prefix("no-").unwrap_or(""),
    ] {
        match Settings::kind(n) {
            Some(SettingKind::Bool) => return Some(0),
            Some(_) => return Some(1),
            None => {}
        }
    }
    None
}

fn setting_values(name: &str, prefix: &str) -> Vec<String> {
    let name = name.strip_prefix("extra-").unwrap_or(name);
    let vals: &[&str] = match (name, Settings::kind(name)) {
        ("sandbox", _) => &["true", "false", "relaxed"],
        (_, Some(SettingKind::Bool)) => &["true", "false"],
        ("system", _) => SYSTEMS,
        _ => &[],
    };
    matching(vals.iter().copied(), prefix)
}

/// Completes the last of `words` (the arguments after the program name).
pub fn complete(words: &[String]) -> Completions {
    let Some((cur, before)) = words.split_last() else {
        return Completions::default();
    };
    let mut chain: Vec<&Cmd> = Vec::new();
    let mut it = before.iter().enumerate();
    // The option argument the current word is, as (kind, previous word).
    let mut pending: Option<(Arg, &str)> = None;
    while let Some((i, w)) = it.next() {
        if w == "--" {
            return Completions::files();
        }
        if w.starts_with('-') && w.len() > 1 {
            let arity = match find_opt(&chain, w) {
                Some(opt) => {
                    let left = before.len() - i - 1;
                    if left < opt.args.len() {
                        pending = Some((
                            opt.args[left],
                            before.last().map(String::as_str).unwrap_or(""),
                        ));
                    }
                    opt.args.len()
                }
                None => match setting_flag_arity(w) {
                    Some(n) => {
                        if n > 0 && i + 1 == before.len() {
                            pending = Some((SettingValue, w.trim_start_matches('-')));
                        }
                        n
                    }
                    // An unknown option: assume it takes nothing.
                    None => 0,
                },
            };
            for _ in 0..arity {
                if it.next().is_none() {
                    break;
                }
            }
            continue;
        }
        let subs = match chain.last() {
            None => COMMANDS,
            Some(c) => c.subs,
        };
        if !subs.is_empty()
            && chain
                .last()
                .is_none_or(|c| c.args.is_none() || subs.iter().any(|s| s.name == w))
        {
            match subs.iter().find(|s| s.name == w) {
                Some(s) => chain.push(s),
                // An unknown command: the line has an error in it.
                None => return Completions::default(),
            }
        }
    }
    if let Some((kind, prev)) = pending {
        return complete_arg(kind, prev, cur, before, &chain);
    }
    if cur.starts_with('-') {
        let mut v: Vec<String> = Vec::new();
        for opts in opt_lists(&chain) {
            for opt in opts {
                v.extend(matching(opt.names.iter().copied(), cur));
            }
        }
        if cur.starts_with("--") {
            v.extend(
                setting_flags()
                    .into_iter()
                    .filter(|f| f.starts_with(cur.as_str())),
            );
        }
        v.sort();
        v.dedup();
        return Completions::normal(v);
    }
    match chain.last() {
        None => Completions::normal(matching(COMMANDS.iter().map(|c| c.name), cur)),
        Some(c) if !c.subs.is_empty() => {
            let mut out = Completions::normal(matching(c.subs.iter().map(|s| s.name), cur));
            if let Some(a) = c.args {
                let more = complete_arg(a, "", cur, before, &chain);
                out.words.extend(more.words);
                if more.kind != "normal" {
                    out.kind = more.kind;
                }
            }
            out
        }
        Some(c) => match c.args {
            Some(a) => complete_arg(a, "", cur, before, &chain),
            None => Completions::default(),
        },
    }
}

fn opt_lists<'a>(chain: &[&'a Cmd]) -> Vec<&'a [Opt]> {
    let mut v: Vec<&[Opt]> = vec![GLOBAL_OPTS];
    if chain.iter().any(|c| c.flake) {
        v.push(FLAKE_OPTS);
    }
    v.extend(chain.iter().map(|c| c.opts));
    v
}

fn find_opt<'a>(chain: &[&'a Cmd], w: &str) -> Option<&'a Opt> {
    opt_lists(chain)
        .into_iter()
        .flatten()
        .find(|o| o.names.contains(&w))
}

fn complete_arg(
    kind: Arg,
    prev: &str,
    cur: &str,
    before: &[String],
    chain: &[&Cmd],
) -> Completions {
    match kind {
        Any => Completions::default(),
        File => Completions::files(),
        OneOf(vals) => Completions::normal(matching(vals.iter().copied(), cur)),
        Setting => {
            let names: Vec<&str> = if chain.last().map(|c| c.name) == Some("show") {
                Settings::names().collect()
            } else {
                Settings::all_names().collect()
            };
            Completions::normal(matching(names, cur))
        }
        SettingValue => Completions::normal(setting_values(prev, cur)),
        StorePath => {
            let mut out = Completions::files();
            out.words = store_paths(before, cur);
            out
        }
        Installable => {
            if let Some((r, frag)) = cur.split_once('#') {
                let kind = chain.first().map(|c| c.name).unwrap_or("");
                return Completions {
                    kind: "attrs",
                    words: flake_attrs(before, kind, r, frag).unwrap_or_default(),
                };
            }
            let mut out = Completions::files();
            out.words = registry_names(cur);
            out
        }
    }
}

/// The value of the global `--store`, if any.
fn global_store(before: &[String]) -> Option<&str> {
    before
        .windows(2)
        .find(|w| w[0] == "--store")
        .map(|w| w[1].as_str())
}

/// Paths in the local store that start with `cur`.
fn store_paths(before: &[String], cur: &str) -> Vec<String> {
    let (logical, real) = match global_store(before) {
        Some(s) if s.contains("://") || s == "daemon" => return Vec::new(),
        Some(s) => {
            let real = Path::new(s).join("store");
            let real = real.canonicalize().unwrap_or(real);
            (real.to_string_lossy().into_owned(), real)
        }
        None => {
            let dir = cranix_core::StoreDir::default();
            let real =
                cranix_store::build::default_root().join(dir.as_str().trim_start_matches('/'));
            (dir.as_str().to_string(), real)
        }
    };
    let Some(rest) = cur.strip_prefix(&format!("{logical}/")) else {
        return Vec::new();
    };
    if rest.contains('/') {
        return Vec::new();
    }
    let Ok(rd) = std::fs::read_dir(&real) else {
        return Vec::new();
    };
    let mut v: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with(rest) && !n.starts_with('.') && !n.ends_with(".lock"))
        .map(|n| format!("{logical}/{n}"))
        .collect();
    v.sort();
    v
}

/// Flake references from the user and system registries that start with
/// `cur`. The global registry is left out: reading it may need the network.
fn registry_names(cur: &str) -> Vec<String> {
    if cur.is_empty() || cur.contains(['/', ':', '.']) {
        return Vec::new();
    }
    use cranix_fetchers::registry::{Registry, system_registry_path, user_registry_path};
    let mut v: Vec<String> = Vec::new();
    for p in [user_registry_path(), system_registry_path()] {
        for e in Registry::read(&p).entries {
            if e.from.ty() == "indirect" {
                let id = e.from.to_string();
                let id = id.strip_prefix("flake:").unwrap_or(&id).to_string();
                if id.starts_with(cur) && !id.contains(['/', '?']) {
                    v.push(id);
                }
            }
        }
    }
    v.sort();
    v.dedup();
    v
}

/// A command line state good enough to evaluate a flake: the settings and
/// the global options among `before`.
fn completion_cli(before: &[String]) -> Option<crate::Cli> {
    let mut settings = Settings::load().ok()?;
    let mut store = None;
    let mut remote = None;
    let mut it = before.iter();
    while let Some(w) = it.next() {
        match w.as_str() {
            "--store" => {
                let v = it.next()?;
                match cranix_daemon::client::StoreUri::parse(v) {
                    Some(u) => remote = Some(u),
                    None => store = Some(PathBuf::from(v)),
                }
            }
            "--option" => {
                let (n, v) = (it.next()?, it.next()?);
                settings.set(n, v).ok()?;
            }
            "--system" => settings.set("system", it.next()?).ok()?,
            _ => {}
        }
    }
    // Completion only reads: it must not wait for a lock or the network
    // more than a normal command would, and never writes lock files.
    Some(crate::Cli {
        store,
        remote,
        search: Vec::new(),
        flake_search: Vec::new(),
        args: Vec::new(),
        pure: true,
        show_trace: false,
        settings,
        rest: Vec::new(),
    })
}

/// The attribute paths of the flake `r` that start with `frag`, as
/// complete installables.
fn flake_attrs(before: &[String], cmd: &str, r: &str, frag: &str) -> Option<Vec<String>> {
    let cli = completion_cli(before)?;
    let ev = crate::flake_cmd::new_eval(&cli, false).ok()?;
    let fref = flakeref::parse(r, Some(&crate::cwd()), false, true).ok()?;
    let flags = LockFlags {
        write_lock_file: false,
        update_lock_file: true,
        allow_unlocked: true,
        ..Default::default()
    };
    let locked = flake::lock_flake(&ev, &fref, &flags).ok()?;
    let (parent, prefix) = match frag.rfind('.') {
        Some(i) => (&frag[..i + 1], &frag[i + 1..]),
        None => ("", frag),
    };
    let sys = cli.system().to_string();
    let roots: Vec<String> = if let Some(p) = parent.strip_prefix('.') {
        vec![p.to_string()]
    } else if frag.starts_with('.') {
        vec![String::new()]
    } else {
        let mut v = Vec::new();
        match cmd {
            "run" => v.push(format!("apps.{sys}.")),
            "develop" => v.push(format!("devShells.{sys}.")),
            _ => {}
        }
        v.extend([
            format!("packages.{sys}."),
            format!("legacyPackages.{sys}."),
            String::new(),
        ]);
        v.into_iter().map(|b| format!("{b}{parent}")).collect()
    };
    let mut outputs: Option<Value> = None;
    let mut out = Vec::new();
    for root in roots {
        let path = root.trim_end_matches('.');
        let cache =
            crate::eval_cache::EvalCache::open(&cli, &ev, false, &locked, "complete-attrs", path);
        let names = match cache.as_ref().and_then(|c| c.get()) {
            Some(serde_json::Value::Array(a)) => a
                .into_iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => {
                if outputs.is_none() {
                    outputs = Some(flake::call_flake(&ev, &locked).ok()?);
                }
                let names = attr_names(&ev, outputs.as_ref().unwrap(), path).unwrap_or_default();
                if let Some(c) = &cache {
                    c.put(serde_json::Value::Array(
                        names
                            .iter()
                            .cloned()
                            .map(serde_json::Value::String)
                            .collect(),
                    ));
                }
                names
            }
        };
        for n in names.iter().filter(|n| n.starts_with(prefix)) {
            let quoted = if n
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-'".contains(c))
            {
                n.clone()
            } else {
                format!("\"{n}\"")
            };
            out.push(format!("{r}#{parent}{quoted}"));
        }
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// The names of the attribute set at `path` (dot separated) in `v`.
fn attr_names(ev: &cranix_eval::Eval, v: &Value, path: &str) -> cranix_eval::R<Vec<String>> {
    let mut v = ev.force(v)?;
    for k in crate::flake_cmd::parse_attr_path(path) {
        let Value::Attrs(a) = &v else {
            return Ok(Vec::new());
        };
        let Some(x) = a.get(&Sym::new(&k)) else {
            return Ok(Vec::new());
        };
        v = ev.force(&x)?;
    }
    match &v {
        Value::Attrs(a) => Ok(a.iter().map(|(k, _)| k.as_str().to_string()).collect()),
        _ => Ok(Vec::new()),
    }
}

const BASH: &str = r#"# cranix completion for bash: eval "$(cranix completion bash)"
_cranix_complete() {
    local -a words out
    local line=${COMP_LINE:0:COMP_POINT} cur kind w IFS=$' \t\n'
    read -ra words <<< "$line"
    [[ $line =~ [[:space:]]$ ]] && words+=("")
    cur=${words[${#words[@]}-1]}
    IFS=$'\n'
    out=($(NIX_GET_COMPLETIONS=$((${#words[@]} - 1)) "${words[@]}" 2>/dev/null))
    kind=${out[0]}
    COMPREPLY=()
    # Bash replaces only the part of the word after the last break
    # character, such as ':' in 'github:owner/repo#x'.
    local brk=${cur%"${cur##*[$COMP_WORDBREAKS]}"}
    for w in "${out[@]:1}"; do
        COMPREPLY+=("${w#"$brk"}")
    done
    case $kind in
        attrs) compopt -o nospace 2>/dev/null ;;
        filenames)
            compopt -o filenames 2>/dev/null
            COMPREPLY+=($(compgen -f -- "${COMP_WORDS[COMP_CWORD]}"))
            ;;
    esac
}
complete -F _cranix_complete cranix nix
_cranix_installer_complete() {
    COMPREPLY=($(compgen -W "install upgrade uninstall --dry-run --yes --root --platform --package --closure --cranix --build-users --systemd-unit-dir --apfs-container --help --version" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -F _cranix_installer_complete cranix-installer
"#;

const ZSH: &str = r#"#compdef cranix nix cranix-installer
# cranix completion for zsh: source <(cranix completion zsh)
_cranix() {
    if [[ $words[1] == cranix-installer ]]; then
        compadd -- install upgrade uninstall --dry-run --yes --root --platform --package --closure --cranix --build-users --systemd-unit-dir --apfs-container --help --version
        return
    fi
    local -a out
    local IFS=$'\n'
    out=($(NIX_GET_COMPLETIONS=$((CURRENT - 1)) "${(@)words[1,CURRENT]}" 2>/dev/null))
    case $out[1] in
        attrs) compadd -Q -S '' -- "${(@)out[2,-1]}" ;;
        filenames) compadd -Q -- "${(@)out[2,-1]}"; _files ;;
        *) compadd -Q -- "${(@)out[2,-1]}" ;;
    esac
}
if (( $+functions[compdef] )); then
    compdef _cranix cranix nix cranix-installer
fi
"#;

const FISH: &str = r#"# cranix completion for fish: cranix completion fish | source
function __cranix_complete
    set -l tokens (commandline -opc) (commandline -ct)
    set -l out (env NIX_GET_COMPLETIONS=(math (count $tokens) - 1) $tokens 2>/dev/null)
    test (count $out) -gt 0; or return
    if test "$out[1]" = filenames
        __fish_complete_path (commandline -ct)
    end
    printf '%s\n' $out[2..-1]
end
complete -c cranix -f -a '(__cranix_complete)'
complete -c nix -f -a '(__cranix_complete)'
complete -c cranix-installer -f -a 'install upgrade uninstall --dry-run --yes --root --platform --package --closure --cranix --build-users --systemd-unit-dir --apfs-container --help --version'
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn words(s: &str) -> Vec<String> {
        let mut v: Vec<String> = s.split(' ').map(String::from).collect();
        if s.is_empty() {
            v = vec![String::new()];
        }
        v
    }

    fn cands(s: &str) -> Vec<String> {
        complete(&words(s)).words
    }

    #[test]
    fn commands_and_subcommands() {
        assert_eq!(cands("fl"), ["flake"]);
        assert!(cands("flake l").contains(&"lock".to_string()));
        assert_eq!(cands("store path"), ["path-info"]);
        assert_eq!(cands("key gen"), ["generate-secret"]);
        assert_eq!(cands("realisation "), ["info"]);
        assert_eq!(cands("--store /x st"), ["store"]);
    }

    #[test]
    fn options() {
        assert_eq!(cands("--show-t"), ["--show-trace"]);
        assert_eq!(cands("build --log-format t"), ["tree"]);
        assert!(cands("build --no-l").contains(&"--no-link".to_string()));
        assert!(cands("eval --imp").contains(&"--impure".to_string()));
        assert!(!cands("hash path --imp").contains(&"--impure".to_string()));
        assert!(cands("build --sand").contains(&"--sandbox".to_string()));
        assert!(cands("--no-sand").contains(&"--no-sandbox".to_string()));
    }

    #[test]
    fn settings() {
        assert_eq!(cands("--option sandbox-f"), ["sandbox-fallback"]);
        assert_eq!(cands("--option sandbox "), ["true", "false", "relaxed"]);
        assert_eq!(cands("build --option sandbox r"), ["relaxed"]);
        assert_eq!(cands("--option substituters "), Vec::<String>::new());
        assert_eq!(cands("hash convert --to n"), ["nix32"]);
        assert_eq!(cands("completion z"), ["zsh"]);
        assert_eq!(cands("vuln-scan --fail-on a"), ["any"]);
    }

    #[test]
    fn errors_are_silent() {
        assert_eq!(complete(&words("frobnicate ")), Completions::default());
        assert_eq!(complete(&words("--option")).kind, "normal");
        assert_eq!(cands("eval --expr "), Vec::<String>::new());
    }

    #[test]
    fn files() {
        assert_eq!(complete(&words("hash file ")).kind, "filenames");
        assert_eq!(complete(&words("build -o ")).kind, "filenames");
        assert_eq!(complete(&words("run nixpkgs#hello -- ")).kind, "filenames");
    }

    #[test]
    fn store_paths_from_store() {
        let root =
            std::env::temp_dir().join(format!("cranix-completion-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("store/aaaa-hello")).unwrap();
        std::fs::create_dir_all(root.join("store/bbbb-world")).unwrap();
        let real = root.join("store").canonicalize().unwrap();
        let w = vec![
            "--store".into(),
            root.to_string_lossy().into_owned(),
            "store".into(),
            "path-info".into(),
            format!("{}/a", real.display()),
        ];
        assert_eq!(
            complete(&w).words,
            [format!("{}/aaaa-hello", real.display())]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Every option and command in the table appears in the usage text, so
    /// the table does not invent what the parser lacks.
    #[test]
    fn table_matches_usage() {
        fn walk(c: &Cmd, out: &mut Vec<&'static str>) {
            out.push(c.name);
            for o in c.opts {
                out.extend(o.names.iter().filter(|n| n.starts_with("--")));
            }
            for s in c.subs {
                walk(s, out);
            }
        }
        let mut names = Vec::new();
        for c in COMMANDS {
            walk(c, &mut names);
        }
        // Options handled by the parser but not spelled out in the usage.
        let unlisted = [
            "completion",
            "info",
            "--older-than",
            "--regex",
            "--all",
            "--priority",
            "--set-flag",
            "--status",
            "--query",
            "--upgrade",
            "--uninstall",
            "--install",
            "--preserve-installed",
            "--remove-all",
            "--attr-path",
            "--installed",
            "--available",
            "--file",
            "--nix32",
            "--out",
            "man",
            "--base64",
            "--command",
            "--cores",
            "--raw",
            "--rebuild",
            "--print-build-logs",
            "--keep-failed",
            "--max-jobs",
            "--out-link",
            "--attr",
            "--recursive",
            "--key-file",
            "--no-check-sigs",
            "--output",
            "--no-fetch-deps",
            "--db",
            "--no-nvd",
            "--nvd-years",
            "--ecosystems",
            "--all-systems",
            "--legacy",
            "--no-build",
            "--flake",
            "--template",
            "--write",
        ];
        for n in names {
            assert!(
                crate::USAGE.contains(n) || unlisted.contains(&n),
                "{n} is in the completion table but not in the usage"
            );
        }
    }
}
