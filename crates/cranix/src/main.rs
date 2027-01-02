//! `cranix`: command line front end.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

use cranix_core::hash::{Encoding, Hash, HashAlgo, HashSink};
use cranix_core::{FileIngestion, OutputKind, StoreDir, StorePath, nar};
use cranix_eval::ast::Pos;
use cranix_eval::error::{ErrKind, EvalError, Frame, Within};
use cranix_eval::value::{Attrs, Sym};
use cranix_eval::{Eval, Options, RenderOptions, Value};
use cranix_store::Store;
use cranix_store::binary_cache::{read_signers, redact_url};
use cranix_store::build::{BuildOptions, default_root};
use cranix_store::gc_roots::GcAction;
use cranix_store::optimise;
use cranix_store::settings::{Kind, Settings};
use cranix_store::substitute::{Substituters, open_cache};
use cranix_store::wanted::Wanted;

/// Prints on stdout, where a live display on the terminal makes room.
macro_rules! print {
    ($($arg:tt)*) => {{
        $crate::progress::give_way();
        std::print!($($arg)*)
    }};
}

macro_rules! println {
    ($($arg:tt)*) => {{
        $crate::progress::give_way();
        std::println!($($arg)*)
    }};
}

/// Prints a message, at the level its first word tells.
macro_rules! eprintln {
    () => {
        $crate::progress::note("")
    };
    ($($arg:tt)*) => {
        $crate::progress::note(&format!($($arg)*))
    };
}

/// Prints a message that Nix prints in a terminal too.
macro_rules! notice {
    ($($arg:tt)*) => {
        $crate::progress::message(cranix_store::activity::lvl::NOTICE, &format!($($arg)*))
    };
}

/// Prints a problem that does not end the command. Nix prints it on a terminal
/// too.
macro_rules! problem {
    ($($arg:tt)*) => {
        $crate::progress::message(cranix_store::activity::lvl::ERROR, &format!($($arg)*))
    };
}

mod build_cmd;
mod bundle_cmd;
mod cache_serve;
mod channel_cmd;
mod check_cmd;
mod compiled_cmd;
mod completion;
mod config_cmd;
mod copy_cmd;
mod cra_cmd;
mod dev_json;
mod develop_cmd;
mod eval_cache;
mod eval_cmd;
mod explore_cmd;
mod flake_check;
mod flake_cmd;
mod flake_config;
mod formatter_cmd;
mod installable;
mod lineedit;
mod local_url;
mod logs_cmd;
mod man;
mod markdown;
mod multicall;
mod nix_env_cmd;
mod nix_shell_cmd;
mod nix_store_cmd;
mod nswrapper;
mod objects;
mod options;
mod parse_cmd;
mod path_info;
mod prefetch_cmd;
mod profile_cmd;
mod profiles;
mod progress;
mod provenance_cmd;
mod query_cmd;
mod registry_cmd;
mod remote;
mod repl;
mod sbom_cmd;
mod signer_cmd;
mod source_archive_cmd;
mod store_paths;
mod upgrade_cmd;
mod vuln_cmd;

#[cfg(not(feature = "dhat-heap"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "dhat-heap")]
#[global_allocator]
static GLOBAL: dhat::Alloc = dhat::Alloc;

const USAGE: &str = "\
usage: cranix [global options] <command> [args]

commands:
  eval [FILE | INSTALLABLE | (-f FILE | --expr E) [ATTR]] [-A ATTR] [--json | --raw | --write-to PATH]
       [--apply FUNCTION] [--lazy] [--read-only] evaluate and print a value
  instantiate [FILE | --expr E] [-A ATTR] [--add-root LINK]
                                                 write .drv files, print their paths
  instantiate --parse [FILE... | - | --expr E]  print the parsed expression
  build [FILE | INSTALLABLE... | (-f FILE | --expr E) [ATTR...]] [-A ATTR] [-o LINK | --no-link] [--profile PATH]
        [--dry-run] [--json] [--print-out-paths] [-j N] [-L] [--keep-failed] [--keep-going] [--check] [--repair]
        [--upload-to URL [--upload-jobs N] [--upload-required]]   upload outputs as they are built
  run [INSTALLABLE] [ARGS] [-- ARGS]             build and run a flake app or package
  shell INSTALLABLE... [-c CMD ARGS]             shell with the packages on PATH
  develop [INSTALLABLE] [-c CMD ARGS | --phase PHASE]   shell with a derivation's build environment
        [--unpack | --configure | --build | --check | --install | --installcheck]   run one phase
  run|shell|develop [-f FILE | --expr E] [-i | --ignore-env] [-k | --keep-env-var VAR]
        [-s | --set-env-var VAR VALUE] [-u | --unset-env-var VAR]   change the environment
  develop|print-dev-env [--redirect INSTALLABLE DIR]   have DIR stand for the paths of a dependency
  print-dev-env [--json] [INSTALLABLE]           print that environment as shell code (direnv's `use flake`) or as JSON
  fmt [ARGS...] [-- FLAGS...]                    run the flake's formatter (formatter run)
  formatter build|run [ARGS...]                  build the flake's formatter, or run it
  repl [--stdin] [FILE | FLAKE]                  read expressions and print their values
  flake metadata|show|lock|update|init|new [FLAKE] [--json]
  flake check [--no-build] [--all-systems] [--keep-going] [--print-out-paths] [-o LINK] [FLAKE]   check the outputs of a flake and build its checks
  flake archive [--json] [--to URL] [--dry-run] [--no-check-sigs] [FLAKE]   fetch a flake and its inputs, or copy them to a store
  flake prefetch [--json] [-o | --out-link LINK] FLAKEREF   download the tree of a flake reference into the store
  flake prefetch-inputs [FLAKE]   fetch the inputs of a flake into the store
  flake clone FLAKEREF (-f | --dest) DIR   clone the repository of a flake
  registry list|add|remove|resolve [ARGS...]     manage the flake registry
  show-derivation [-r] [INSTALLABLE...]          print derivations as JSON (-r: and those they need)
  derivation show [-r] [-f FILE | --expr E] [--stdin] [INSTALLABLE...] | add [--dry-run]   print derivations as JSON, or add one read as JSON
                                                 from standard input (format 4 only) and print its path
  realisation info [FILE | --expr E | DRV^OUT...] [-A ATTR] [--json]
  hash path|file PATH [--type|--algo ALGO] [--base16|--base32|--base64|--sri] [--truncate]
  hash path --mode nar|flat|git PATH   hash a tree as a NAR, a flat file or a Git object
  hash convert HASH [--hash-algo ALGO] [--from FORMAT] [--to base16|nix32|base64|sri]
  nar pack | dump PATH > out.nar | nar restore DEST < in.nar
  nar ls [-R | --recursive] [-l | --long] [-d | --directory] [--json] NAR PATH | nar cat NAR PATH   look into a NAR
  log INSTALLABLE...   print the build logs, from here or a cache
  why-depends [-a | --all] [--precise] [--derivation] PACKAGE DEPENDENCY   show how one package comes to need another
  search [--json] [-e | --exclude REGEX] INSTALLABLE REGEX...   find packages by name and description
  edit [INSTALLABLE]   open the file that defines a package in $EDITOR
  upgrade-nix [--dry-run] [-p | --profile PATH] [--nix-store-paths-url URL]   install the latest release of Nix into its profile
  bundle [-B | --bundler FLAKE] [-o | --out-link LINK] [INSTALLABLE]   make an app run outside of the store
  help [COMMAND...] | help-stores   show the manual page of a command, or the kinds of stores
  store add [--dry-run] [--mode nar|flat|git] [--hash-algo ALGO] [-n|--name NAME] PATH
  store closure PATH... | gc [--dry-run | --max N | --print-roots | --print-live | --print-dead] | ls
  store info [--json] [--paths]   the URL, version and trust of the store (`ping` is the old name)
  store cat PATH   print a file of the store
  store ls [-R | --recursive] [-l | --long] [-d | --directory] [--json] PATH   list the files of a store path
  store repair [-r] [--all | --stdin] [--derivation] [INSTALLABLE...]   fetch or build changed paths again
  store copy-log [--from URL] [--to URL] INSTALLABLE...   copy build logs between stores
  store make-content-addressed [--json] [--from URL] [--to URL] [-r] [--all | --stdin] [INSTALLABLE...]   rewrite the closure to content-addressed form
  store verify [-r] [--all] [--no-contents] [--check-contents] [--no-trust] [-n | --sigs-needed N] [-s | --substituter URL] [INSTALLABLE...]   check that paths are unchanged and signed by trusted keys; without paths, that the whole store is unchanged
  store optimise   hard-link identical files of the store
  store copy-sigs (-s | --substituter) URL [-r] [--all] [INSTALLABLE...]   add the signatures other stores have
  store diff-closures [--derivation] BEFORE AFTER   the packages and versions that differ between two closures
  store prefetch-file [--json] [--name NAME] [--executable | --unpack] [--expected-hash HASH] [--hash-type ALGO] URL   download a file into the store
  store dump-path INSTALLABLE   print the NAR of a store path
  store path-from-hash-part HASH   print the valid path with that hash part
  store add-path | add-file [--dry-run] [-n|--name NAME] PATH   old names of store add (add-file: --mode flat)
  store delete [-r] [--skip-alive | --skip-live] [--also-referrers] [--ignore-liveness] [--all | --stdin] [INSTALLABLE...]
  store path-info [-f FILE | --expr E] [--json [--json-format N]] [-r] [-s | --size] [-S | --closure-size] [-h | --human-readable] [--sigs] [--derivation] [--all | --stdin] [INSTALLABLE...]
  store sign (-k KEY | --signer URL) [-r] [--all | --stdin] [INSTALLABLE...]   add signatures to paths;
                                                 KEY is a key file or a pkcs11: URI
  copy --to URL PATH... | copy --from URL PATH...   copy closures to or from a binary cache,
                                                 a local store, a daemon or an ssh:// store
        [--no-check-sigs]   copy to and from stores without trusted signatures
        [--to-nars DIR] [--dry-run] [--type TYPES] [--exclude-host GLOB] [--exclude-name GLOB]
        [--exclude-class system|test] [--exclude-local]   choose what is copied
        [--include-outputs] [--profile PATH | -o | --out-link LINK]   also the outputs of
                                                 the derivations, and root the paths
        [--derivation] [--no-recursive] [--all | --stdin] [-s | --substitute-on-destination]
  cache serve [--listen ADDR:PORT] [--sign] URL  serve a binary cache (e.g. s3://, gitlab://) over HTTP
  signer serve (--stdio | --socket PATH) [-k KEY]   sign paths for build machines (signer = ssh://…)
  sbom [FILE | --expr E | INSTALLABLE] [-A ATTR] [--format cyclonedx|spdx|spdx3] [-o FILE]
        [--build-time] [--scan-binaries] [--scan-sources] [--merge DOC]   SBOM of a package or NixOS system
        [--part FILE|INSTALLABLE]                with a package that it does not refer to
        [--profile bsi --creator EMAIL|URL]      with the fields that BSI TR-03183-2 asks for
        [--write-vex FILE]                       the CVEs that patches fix, as OpenVEX
  sbom check FILE [--profile bsi] [--json]      what an SBOM lacks for BSI TR-03183-2
  sbom lock Cargo.lock|package-lock.json        SBOM of a lock file
  provenance [FILE | --expr E | INSTALLABLE] [-A ATTR] [-o FILE] [--sign] [--to URL]
                                                 SLSA provenance of the outputs, optionally signed
  provenance verify [FILE | --from URL PATH...] [--public-key KEY]   check signed provenance
  compiled-sources [-f FILE | --expr E] [INSTALLABLE...] [--rebuild] [-o FILE] [--sign] [--to URL]
                                                 the source files that builds compiled, optionally signed
  compiled-sources --debug-info PATH...          the source files that debug information names
  compiled-sources verify [FILE | --from URL PATH...] [--public-key KEY]   check signed lists
  source-archive [FILE | --expr E | INSTALLABLE] [-A ATTR] (-o DIR | --tarball FILE | --to URL)
        [--drvs] [--no-fetch] [--exclude-host GLOB] ...   bundle every source of a release with an index
  vuln-db update [--db DIR] [--cve-list] | vuln-db import [--osv FILE] [--nvd FEED]   vulnerability database
  vuln-scan SBOM [--vex FILE] [--fail-on LEVEL] [--max-db-age 7d] [--report FILE]
            [--sources FILE|DIR] [--fetch-fixes] [--write-vex FILE]
                                                 check an SBOM; exits 2 on findings, 3 on an old database
  cra release [FILE | INSTALLABLE] -o DIR [--product NAME] [--product-version V] [--support-until DATE]
              [--vex FILE] [--sources FILE|DIR] [--source-archive] [--sign]   keep the evidence of a release (EU CRA)
              [--artifact FILE|INSTALLABLE] [--part FILE|INSTALLABLE] [--merge DOC]   and of what is shipped
  cra watch DIR [--all] [--dry-run] [--report FILE]   scan the kept releases and tell what is new
  cra report CVE DIR [--aware TIME] [--fix-available TIME] [--json] [-o FILE]   draft the notifications
  cra diff OLD NEW [--json] [-o FILE] [--fail-on LEVEL]   what changed between two kept releases
  cra record CVE DIR aware|decided|submitted|fix-available [--at TIME]
             [--notify yes|no --by NAME --reason TEXT] [--notification KIND --reference TEXT [--file FILE]]
             [--note TEXT] [--release DIR]      sign what was known and decided, and when
  cra advisory CVE... DIR --publisher FILE [--revise FILE] [--final] [--id ID] [--summary TEXT]
             [-o FILE|DIR]                      a CSAF 2.0 advisory for users
  cra find FILE DIR                              name the kept releases that have a file
  cra verify RELEASE-DIR [--artifact FILE] [--public-key KEY]   check a kept release
  key generate-secret (--key-name NAME | --pkcs11 URI) | key convert-secret-to-public [--pkcs11 URI] < KEY
  key convert-public-to-pem < PUBKEY              a public key for cosign verify --key
  completion bash|zsh|fish                       print a shell completion script
  man [--out DIR]                                write the manual pages (default: ./man)
  config show [--json] [--show-secrets] [--no-net] [NAME]
                                                 print the settings in effect
  store serve [--write]                          serve the store to ssh:// clients (also: --serve)
  nix-env [-p PROFILE] [-f FILE] -i [-A | -E | --from-expression | --from-profile PATH] NAME... | -e NAME... | -u [--lt | --leq | --eq | --always] [NAME...] | --set [-A] NAME
        | -q [-a] [-s] [-P] [--compare-versions] [--prebuilt-only] [--no-name]
             [--system] [--drv-path] [--out-path] [--description] [--json | --xml]
             [--meta] [-A ATTR] [--system-filter SYSTEM]
        | --rollback | --list-generations | --switch-generation N | -S | --switch-profile PATH | --delete-generations old|Nd|+N|N...
                                                 manage a profile with manifest.nix, as nix-env does
  profile add [--stdin] INSTALLABLE... [--priority N] | remove|upgrade NAME... | --regex REGEX | --all
        | list|rollback|history|diff-closures|wipe-history [--profile PATH]
                                                 manage a profile with manifest.json, as nix profile does
  store load-db < REGINFO | store dump-db [PATH...]   read or write path registrations in
                                                 Nix's format (nix-store --load-db/--dump-db)
  show-config, --version                        as in Nix
  daemon [--daemon] [--stdio] [--socket|--socket-path PATH] [--force-trusted|--force-untrusted|--default-trust] [--process-ops]
                                                 serve the store to Nix clients

global options:
  --store DIR       use a store rooted at DIR whose store directory is DIR/store
                    (required for building on macOS); default: chroot store at ~/.local/share/cranix
  --store daemon | unix://SOCKET[?store=DIR] | ssh-ng://[USER@]HOST | ssh://[USER@]HOST
                    build through a Nix daemon (evaluation still writes to the default store)
  --eval-store DIR  evaluate in the local store DIR and build in the one of '--store'
  --builders SPEC   remote builders in Nix's machines format, or @FILE
                    (the `builders` setting; default @/etc/nix/machines)
  -I, --include [PREFIX=]PATH  add to the search path (also read from
                    $NIX_PATH)
  --arg NAME EXPR, --argstr NAME STRING   arguments for auto-called functions
  --arg-from-file NAME PATH, --arg-from-stdin NAME   the same, with the text of a file or of standard input
  --system SYSTEM   value of builtins.currentSystem
  --pure            restrict impure builtins
  --show-trace      show the full trace of evaluation errors
  --debugger        stop where the evaluation fails, in a REPL (:? lists its
                    commands); --ignore-try leaves out errors that tryEval catches
  --pretty, --no-pretty   print JSON indented on a terminal (the default there), or on one line
  --offline         use no substituters, and fetched flakes however old they are
  --log-format tree|raw|raw-with-logs|bar|bar-with-logs|internal-json
                    build output: a live tree (default on a terminal; plain
                    lines off it or with NO_COLOR), plain lines, the bar of
                    Nix (the default of the 'nix' name), or
                    Nix's `@nix` activity messages, e.g. for `nom --json`
  --option NAME VALUE   set a setting; every setting NAME also has the flags
                    --NAME VALUE, --extra-NAME VALUE (lists) or --NAME/--no-NAME
                    (Booleans), e.g. --sandbox, --timeout N, --substituters URLS,
                    --extra-experimental-features ca-derivations, --trusted-users U
                    settings are read, later ones winning, from $NIX_CONF_DIR/nix.conf
                    (/etc/nix), ~/.config/nix/nix.conf ($XDG_CONFIG_HOME,
                    $NIX_USER_CONF_FILES), ~/.config/cranix/cranix.conf,
                    $CRANIX_CONFIG, $NIX_CONFIG and then the command line
  --store URL       for 'store path-info' and 'store info', read a binary cache (file://, https://, s3://BUCKET,
                    gitlab://HOST/GROUP/PROJECT or github://OWNER/REPO)

flake options (eval, build, run, shell, develop, flake):
  --impure, --no-write-lock-file, --no-update-lock-file, --recreate-lock-file,
  --commit-lock-file, --update-input PATH, --override-input PATH REF,
  --override-flake FROM TO, --inputs-from FLAKE, --no-registries, --refresh

installables are flake references with an optional attribute path, e.g.
  .#hello, nixpkgs#hello, github:NixOS/nixpkgs/nixos-24.05#hello
or store paths, or attributes of the value of --file or --expr; --stdin reads more of them
";

#[derive(Clone)]
struct Cli {
    store: Option<PathBuf>,
    remote: Option<cranix_daemon::client::StoreUri>,
    search: Vec<(String, String)>,
    args: Vec<(String, ArgVal)>,
    pure: bool,
    show_trace: bool,
    /// Stops evaluations at errors and breakpoints.
    debugger: bool,
    /// Leaves out what is no warning or error.
    quiet: bool,
    /// Shows what builders print.
    print_logs: bool,
    /// The configuration files, the environment and the command line's
    /// settings, in that order of precedence.
    settings: Settings,
    rest: Vec<String>,
}

#[derive(Clone)]
enum ArgVal {
    Expr(String),
    Str(String),
    /// An expression, with the directory that its paths are relative to.
    ExprAt(String, String),
    /// The text of a file.
    File(String),
}

fn parse_search(s: &str) -> Option<(String, String)> {
    let (prefix, path) = match s.split_once('=') {
        Some((p, v)) => (p.to_string(), v.to_string()),
        None => (String::new(), s.to_string()),
    };
    // Relative entries resolve against the working directory when looked up.
    (!path.is_empty()).then_some((prefix, path))
}

/// Splits `NIX_PATH` at colons that do not belong to a `flake:` or URL
/// scheme.
fn split_nix_path(np: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for part in np.split(':') {
        match out.last_mut() {
            Some(last)
                if last.ends_with("flake")
                    || last.ends_with("https")
                    || last.ends_with("http")
                    || part.starts_with("//") =>
            {
                last.push(':');
                last.push_str(part);
            }
            _ => out.push(part.to_string()),
        }
    }
    out.into_iter().filter(|s| !s.is_empty()).collect()
}

impl Cli {
    /// The system that builds run on and `builtins.currentSystem`.
    fn system(&self) -> &str {
        &self.settings.build.system
    }

    fn add_search(&mut self, s: &str) {
        self.search.extend(parse_search(s));
    }
}

/// The store `$CRANIX_STORE` or `$NIX_REMOTE` names, as the Nix names read
/// them: a store URL, or a directory to use as a root. A command with
/// neither opens the local store.
fn store_from_env() -> (Option<PathBuf>, Option<cranix_daemon::client::StoreUri>) {
    let v = match std::env::var("CRANIX_STORE")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("NIX_REMOTE").ok())
    {
        Some(v) => v,
        None => return (None, None),
    };
    match v.as_str() {
        // As Nix: `auto` names nothing and `local` is the local store, so
        // both fall to the local store below, which `open_local_store`
        // picks from what this process may open.
        "" | "auto" | "local" => (None, None),
        v => match cranix_daemon::client::StoreUri::parse(v) {
            Some(u) => (None, Some(u)),
            None => (Some(PathBuf::from(v)), None),
        },
    }
}

/// Settings that need an experimental feature, and the feature.
const FEATURE_SETTINGS: [(&str, &str); 2] = [
    ("impure-env", "configurable-impure-env"),
    ("auto-allocate-uids", "auto-allocate-uids"),
];

fn parse_cli(argv: Vec<String>) -> Result<Cli, String> {
    let (env_store, env_remote) = store_from_env();
    let mut cli = Cli {
        store: env_store,
        remote: env_remote,
        search: Vec::new(),
        args: Vec::new(),
        pure: false,
        show_trace: false,
        debugger: false,
        quiet: false,
        print_logs: false,
        settings: Settings::load()?,
        rest: Vec::new(),
    };
    // As in Nix, the features of the configuration files count for the
    // settings in them, whatever features the command line leaves.
    let from_files: Vec<&str> = FEATURE_SETTINGS
        .into_iter()
        .filter(|(name, feature)| {
            let s = &cli.settings;
            s.given.contains(*name) && s.experimental_features.contains(*feature)
        })
        .map(|(name, _)| name)
        .collect();
    // It overrides the configuration, and is overridden by flags.
    if let Ok(np) = std::env::var("NIX_PATH") {
        cli.settings
            .set("nix-path", &split_nix_path(&np).join(" "))?;
    }
    let mut eval_store = None;
    let mut it = argv.into_iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().ok_or_else(|| installable::no_value(name));
        match a.as_str() {
            // The command of `nix-shell` is one argument.
            "--command" | "--run" if cli.rest.first().is_some_and(|c| c == "__nix-shell") => {
                let command = val(&a)?;
                cli.rest.extend([a, command]);
            }
            // What follows belongs to the program being run.
            "--" | "-c" | "--command" if !cli.rest.is_empty() => {
                cli.rest.push(a);
                cli.rest.extend(it.by_ref());
            }
            "--store" => {
                let v = val("--store")?;
                // The command line wins over the store the environment
                // names, so neither is left naming the other.
                cli.store = None;
                cli.remote = None;
                match cranix_daemon::client::StoreUri::parse(&v) {
                    Some(u) => cli.remote = Some(u),
                    // Nix's chroot store, `local?root=DIR`, and `local`,
                    // which `open_local_store` opens below the root.
                    None => cli.store = Some(PathBuf::from(v)),
                }
            }
            "--eval-store" => eval_store = Some(val(&a)?),
            "-I" | "--include" => {
                let v = val(&a)?;
                cli.add_search(&v);
            }
            "--arg" => {
                let n = val("--arg")?;
                let e = val("--arg")?;
                cli.args.push((n, ArgVal::Expr(e)));
            }
            "--argstr" => {
                let n = val("--argstr")?;
                let s = val("--argstr")?;
                cli.args.push((n, ArgVal::Str(s)));
            }
            "--arg-from-file" => {
                let n = val("--arg-from-file")?;
                let f = val("--arg-from-file")?;
                cli.args.push((n, ArgVal::File(f)));
            }
            "--arg-from-stdin" => {
                let n = val("--arg-from-stdin")?;
                let s = std::io::read_to_string(std::io::stdin())
                    .map_err(|e| format!("reading standard input: {e}"))?;
                cli.args.push((n, ArgVal::Str(s)));
            }
            "--pure" => cli.pure = true,
            // A column of `nix-env --query`.
            "--system" if matches!(cli.rest.first(), Some(c) if c == "nix-env" || c == "env") => {
                cli.rest.push(a)
            }
            "--show-trace" => cli.show_trace = true,
            "--debugger" => cli.debugger = true,
            "--log-format" => progress::init(progress::LogFormat::parse(&val("--log-format")?)?),
            "--option" => {
                let n = val("--option")?;
                let v = val("--option")?;
                cli.settings.set(&n, &v)?;
            }
            // For what a configuration leaves at its default.
            "--offline" if !cli.rest.first().is_some_and(|c| c.starts_with("nix-")) => {
                for (name, v) in [
                    ("substitute", "false"),
                    ("tarball-ttl", "4294967295"),
                    ("download-attempts", "1"),
                    ("connect-timeout", "1"),
                ] {
                    if !cli.settings.given.contains(name) {
                        cli.settings.set(name, v)?;
                    }
                }
            }
            "--refresh" => {
                for name in [
                    "tarball-ttl",
                    "narinfo-cache-negative-ttl",
                    "narinfo-cache-positive-ttl",
                ] {
                    cli.settings.set(name, "0")?;
                }
            }
            "-L" | "--print-build-logs" => cli.print_logs = true,
            "--relaxed-sandbox" => cli.settings.set("sandbox", "relaxed")?,
            "-j" => {
                let v = val("-j")?;
                cli.settings.set("max-jobs", &v)?;
            }
            // `-j4`, the short form of `--max-jobs 4`.
            f if f.starts_with("-j") && f[2..].starts_with(|c: char| c.is_ascii_digit()) => {
                cli.settings.set("max-jobs", &f[2..])?
            }
            // `progress::set_verbosity` heeds these.
            "--quiet" => cli.quiet = true,
            "--verbose" => {}
            f if f
                .strip_prefix('-')
                .is_some_and(|v| !v.is_empty() && v.bytes().all(|c| c == b'v')) => {}
            // `-h` is `--human-readable` of `store path-info`.
            "-h" if cli.rest.iter().any(|r| r == "path-info") => cli.rest.push(a),
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--version" if cli.rest.is_empty() => {
                println!("{}", multicall::cranix_version_line());
                std::process::exit(0);
            }
            f => match setting_flag(f) {
                Some((name, None)) => cli.settings.set(
                    &name,
                    if f.starts_with("--no-") {
                        "false"
                    } else {
                        "true"
                    },
                )?,
                Some((name, Some(()))) => {
                    let v = val(f)?;
                    cli.settings.set(&name, &v)?;
                }
                None => cli.rest.push(a),
            },
        }
    }
    flake_config::apply(&mut cli.settings)?;
    for (name, feature) in FEATURE_SETTINGS {
        let s = &cli.settings;
        let applies = s.experimental_features.contains(feature) || from_files.contains(&name);
        if s.given.contains(name) && !applies {
            eprintln!(
                "warning: Ignoring setting '{name}' because experimental feature '{feature}' is not enabled"
            );
        }
    }
    let plugins = cli.settings.build.text("plugin-files");
    if !plugins.is_empty() {
        eprintln!(
            "warning: the plugins of 'plugin-files' are made for Nix and are not loaded: {plugins}"
        );
    }
    cranix_core::nar::use_case_hack(cli.settings.build.on("use-case-hack"));
    // After what `-I` gives.
    for e in cli
        .settings
        .get("nix-path")
        .unwrap_or_default()
        .split_whitespace()
    {
        cli.add_search(e);
    }
    if cli.settings.get("restrict-eval").as_deref() != Some("true") {
        cli.search.extend(profiles::default_search(&cli.settings));
    }
    cranix_fetchers::set_settings(|f| *f = cli.settings.fetch.clone());
    if let Some(v) = &eval_store {
        remote::use_eval_store(&mut cli, v)?;
    }
    cli.settings.retry.configure();
    cranix_store::transfer::Transfer::from_settings(&cli.settings)?.configure();
    let get = |name: &str| cli.settings.get(name).unwrap_or_default();
    cranix_store::fsutil::configure_sync(
        get("fsync-store-paths") == "true",
        get("fsync-metadata") == "true",
    );
    // `nix build` and its like obey it, but not a run that builds nothing.
    let old = |c: &String| c.starts_with("__") || c == "--legacy-file" || c == "--realise";
    if get("print-missing") == "false" && !cli.rest.iter().any(|a| old(a) || a == "--dry-run") {
        HIDE_MISSING.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let log = get("json-log-path");
    if !log.is_empty() {
        progress::open_log(&log);
    }
    Ok(cli)
}

/// The setting a command line flag sets, as Nix derives flags from
/// settings: `--NAME`/`--no-NAME` for Booleans (no value follows),
/// `--NAME VALUE` for the others and `--extra-NAME VALUE` for lists.
fn setting_flag(flag: &str) -> Option<(String, Option<()>)> {
    let n = flag.strip_prefix("--")?;
    if let Some(base) = n.strip_prefix("extra-")
        && Settings::kind(base) == Some(Kind::List)
    {
        return Some((n.to_string(), Some(())));
    }
    match Settings::kind(n) {
        Some(Kind::Bool) => return Some((n.to_string(), None)),
        Some(_) => return Some((n.to_string(), Some(()))),
        None => {}
    }
    let base = n.strip_prefix("no-")?;
    (Settings::kind(base) == Some(Kind::Bool)).then(|| (base.to_string(), None))
}

fn store_url(cli: &Cli) -> Option<String> {
    let s = cli.store.as_ref()?.to_string_lossy().into_owned();
    (s.contains("://") && !local_url::is_local(&s) && !is_dummy(cli)).then_some(s)
}

/// Whether the store is Nix's `dummy://`, for evaluations that need none.
fn is_dummy(cli: &Cli) -> bool {
    let store = cli.store.as_ref().map(|s| s.to_string_lossy());
    store.is_some_and(|s| s.split('?').next() == Some("dummy://"))
}

/// Opens the local store without substituters.
fn open_local_store(cli: &Cli) -> Result<Store, String> {
    let store = find_local_store(cli)?;
    store.set_policy(cranix_store::policy::Policy::of(&cli.settings));
    Ok(store)
}

fn find_local_store(cli: &Cli) -> Result<Store, String> {
    if let Some(u) = &cli.remote {
        return remote::eval_store(u);
    }
    if let Some(u) = store_url(cli) {
        return Err(format!(
            "binary cache '{}' can only be used with 'store path-info'",
            redact_url(&u)
        ));
    }
    if is_dummy(cli) {
        return Err("the store 'dummy://' only evaluates".into());
    }
    match &cli.store {
        Some(d) => match d.to_str().map_or(Ok(None), local_url::parse)? {
            Some(params) => {
                // Nix's chroot store, `local?root=DIR`: `/nix/store` paths
                // kept below DIR, with Nix's database when DIR has one.
                let mut store = local_url::open(&params)?;
                if let Some(v) = params.get("use-roots-daemon") {
                    let on = parse_bool_param("use-roots-daemon", v)?;
                    let feature = cli
                        .settings
                        .experimental_features
                        .contains("local-overlay-store");
                    store.set_use_roots_daemon(on, feature);
                }
                if let Some(v) = params.get("ignore-gc-delete-failure") {
                    let on = parse_bool_param("ignore-gc-delete-failure", v)?;
                    store.set_ignore_delete_failure(on);
                }
                if store.can_build() {
                    store.stand_alone();
                }
                Ok(store)
            }
            None => Store::open_at(d),
        },
        // No store named: Nix's `auto`, which picks the store below.
        None => auto_store(),
    }
}

/// The daemon that Nix's `auto` store uses, if it does.
fn auto_daemon() -> Option<cranix_daemon::client::StoreUri> {
    match pick_auto() {
        Ok(Auto::Daemon(u)) => Some(u),
        _ => None,
    }
}

/// Nix's `auto` store.
enum Auto {
    /// The one in `/nix`.
    System,
    Daemon(cranix_daemon::client::StoreUri),
    /// The chroot store at a directory.
    Chroot(PathBuf),
}

/// Picks the local store when this process may write its state directory,
/// else the daemon when one listens, else — below a `/nix` that does not
/// exist, as an unprivileged user without `NIX_STATE_DIR` — a chroot store
/// of its own. Anything else would have a command read and verify a store
/// whose paths no daemon ever built.
fn pick_auto() -> Result<Auto, String> {
    let state = profiles::nix_state_dir();
    let name = std::ffi::CString::new(state.as_os_str().as_encoded_bytes())
        .map_err(|e| format!("'{}': {e}", state.display()))?;
    // `access(R_OK | W_OK)` on the state directory, as Nix asks.
    // SAFETY: `name` is a C string.
    if unsafe { libc::access(name.as_ptr(), libc::R_OK | libc::W_OK) } == 0 {
        return Ok(Auto::System);
    }
    if let Some(u) = cranix_daemon::client::default_socket()
        .exists()
        .then(|| cranix_daemon::client::StoreUri::parse("daemon"))
        .flatten()
    {
        return Ok(Auto::Daemon(u));
    }
    // SAFETY: geteuid has no preconditions.
    let own = cranix_store::nix_state_dir().is_none() && unsafe { libc::geteuid() } != 0;
    Ok(match own && !state.exists() {
        true => Auto::Chroot(default_root().join("nix/root")),
        // Nothing else to open: let the local store report why it cannot.
        false => Auto::System,
    })
}

fn auto_store() -> Result<Store, String> {
    match pick_auto()? {
        Auto::System => Store::open_system(),
        Auto::Daemon(u) => remote::eval_store(&u),
        Auto::Chroot(root) => {
            std::fs::create_dir_all(&root)
                .map_err(|e| format!("creating the chroot store '{}': {e}", root.display()))?;
            let mut store = Store::open_chroot(&root)?;
            if store.can_build() {
                store.stand_alone();
            }
            Ok(store)
        }
    }
}

fn parse_bool_param(name: &str, v: &str) -> Result<bool, String> {
    match v {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(format!("invalid Boolean '{v}' for store setting '{name}'")),
    }
}

fn open_store(cli: &Cli) -> Result<Store, String> {
    let mut store = open_local_store(cli)?;
    store.set_substituters(Substituters::from_settings(&cli.settings)?);
    store.set_signing_keys(read_signers(
        cli.settings.secret_key_files.iter().map(String::as_str),
        &cli.settings,
    )?);
    Ok(store)
}

/// Opens the store for an evaluation, which writes nothing for `dummy://`.
fn open_eval_store(cli: &Cli) -> Result<Store, String> {
    match is_dummy(cli) {
        true => Store::open_chroot(&default_root()),
        false => open_store(cli),
    }
}

/// Runs `run` on a thread with a large stack: deeply recursive Nix code
/// (nixpkgs fixpoints) needs one. Where the system cannot reserve 1 GiB
/// (a small VM, a low address-space limit), it takes the largest of
/// smaller sizes it can, and the main thread's stack as a last resort.
fn run_with_large_stack() -> std::thread::Result<Result<(), String>> {
    for size in [1 << 30, 256 << 20, 64 << 20] {
        let spawned = std::thread::Builder::new().stack_size(size).spawn(move || {
            cranix_eval::stack::set_size(size);
            run()
        });
        if let Ok(child) = spawned {
            return child.join();
        }
    }
    Ok(run())
}

/// The CA bundle curl verifies HTTPS with when `NIX_SSL_CERT_FILE` is not
/// set, as Nix's `ssl-cert-file` default: `SSL_CERT_FILE`, else the
/// system's bundle, else the default profile's. Without it the curl that
/// cranix runs fails with exit status 60 where no shell hook set the
/// variable, as under `sudo` or launchd.
fn default_ssl_cert_file() {
    if std::env::var_os("NIX_SSL_CERT_FILE").is_some() {
        return;
    }
    let from_env = std::env::var("SSL_CERT_FILE").ok();
    let found = from_env.into_iter().chain(
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/cert.pem",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/nix/var/nix/profiles/default/etc/ssl/certs/ca-bundle.crt",
        ]
        .map(String::from),
    );
    if let Some(f) = found.into_iter().find(|f| Path::new(f).exists()) {
        // SAFETY: main calls this before any thread starts.
        unsafe { std::env::set_var("NIX_SSL_CERT_FILE", f) };
    }
}

/// The activity a Ctrl-C stops in the `internal-json` format; 0 when no
/// build is running.
static WAITING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Where the signal handler writes the signals it gets.
static SIGNALS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// Set in a server, which a signal ends as if it had no handler: whoever
/// manages it takes that for a normal end.
static SERVES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Has SIGINT, SIGTERM and SIGHUP end the program with a message and exit
/// code 1, as Nix does. The builders that run are ended first.
pub fn install_interrupt_handler() {
    use std::io::Read;
    use std::os::fd::IntoRawFd;
    use std::sync::atomic::Ordering;

    use cranix_store::interrupt::MARK;

    extern "C" fn on_signal(sig: libc::c_int) {
        let byte = sig as u8 | cranix_store::interrupt::note();
        // SAFETY: write is safe in a signal handler and reads one byte.
        unsafe { libc::write(SIGNALS.load(Ordering::Relaxed), (&raw const byte).cast(), 1) };
    }
    let Ok((mut signals, writer)) = std::io::pipe() else {
        return;
    };
    SIGNALS.store(writer.into_raw_fd(), Ordering::Relaxed);
    let started = std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || {
            let mut sig = [0];
            while signals.read_exact(&mut sig).is_ok() {
                on_interrupt(libc::c_int::from(sig[0] & !MARK), sig[0] & MARK);
            }
        });
    if started.is_err() {
        return;
    }
    cranix_store::interrupt::handle();
    let handler = on_signal as *const () as libc::sighandler_t;
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only writes to a pipe.
        unsafe {
            // `nohup` has SIGHUP ignored.
            if libc::signal(sig, handler) == libc::SIG_IGN {
                libc::signal(sig, libc::SIG_IGN);
            }
        }
    }
}

fn on_interrupt(sig: libc::c_int, noted: u8) {
    use cranix_store::interrupt;
    use std::sync::atomic::Ordering;
    if interrupt::stop(noted) {
        return;
    }
    let end = move || {
        interrupt::wait_for_builds();
        if SERVES.load(Ordering::Relaxed) {
            note_coverage();
            // SAFETY: raising the signal with its default action ends the
            // process.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        }
    };
    interrupt::forward(sig);
    // The message may not get out: whoever reads it may have stopped.
    std::thread::spawn(move || {
        end();
        std::thread::sleep(std::time::Duration::from_secs(1));
        leave()
    });
    end();
    if !interrupt::is_reported() {
        let waiting = match WAITING.load(Ordering::Relaxed) {
            0 => cranix_store::activity::current(),
            id => id,
        };
        progress::interrupted(waiting);
    }
    leave()
}

/// Ends the program as it is, without waiting for its threads.
fn leave() -> ! {
    progress::restore_terminal();
    note_coverage();
    // SAFETY: _exit has no preconditions.
    unsafe { libc::_exit(1) }
}

/// Writes down the lines that ran, which an instrumented program does only
/// when it exits on its own.
pub fn note_coverage() {
    #[cfg(coverage)]
    {
        unsafe extern "C" {
            fn __llvm_profile_write_file() -> libc::c_int;
        }
        // Threads that end the program at the same time write once.
        static WRITTEN: std::sync::Once = std::sync::Once::new();
        WRITTEN.call_once(|| {
            // SAFETY: the runtime of an instrumented program has the function.
            unsafe { __llvm_profile_write_file() };
        });
    }
}

/// Raises the soft limit of open files to the hard one, as Nix 2.34 does:
/// macOS starts a shell with a low limit, which large stores exhaust.
pub fn raise_open_file_limit() {
    // SAFETY: getrlimit and setrlimit only read and write the given struct.
    unsafe {
        let mut l: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) != 0 {
            return;
        }
        if l.rlim_cur < l.rlim_max {
            l.rlim_cur = l.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &l);
        }
    }
}

fn main() -> ExitCode {
    // Before any thread starts, which would keep it from entering a user
    // namespace.
    let argv: Vec<String> = std::env::args().collect();
    if let Some(argv0) = argv.first()
        && argv0.rsplit('/').next() == Some(nswrapper::NAME)
    {
        eprintln!("error: {}", nswrapper::run(argv0, &argv[1..]));
        return ExitCode::FAILURE;
    }
    // SAFETY: no thread has started.
    unsafe { nix_shell_cmd::set_marker(&argv) };
    // SAFETY: no thread has started.
    unsafe { flake_config::take() };
    end_with_closed_output();
    progress::install();
    cranix_store::unpack_channel::unpack_with(|archive, dest| {
        cranix_fetchers::tar::unpack(archive, dest).map(|_| ())
    });
    default_ssl_cert_file();
    raise_open_file_limit();
    install_interrupt_handler();
    #[cfg(feature = "dhat-heap")]
    let _profiler = dhat::Profiler::new_heap();
    let result = run_with_large_stack();
    cranix_eval::astcache::flush();
    match result {
        Ok(Ok(())) => {
            progress::finish(None);
            ExitCode::SUCCESS
        }
        // The thread that got the signal ends the program.
        Ok(Err(_)) if cranix_store::interrupt::is_pending() => loop {
            std::thread::park();
        },
        Ok(Err(e)) => {
            let text = cranix_store::failure::shown(&e);
            let text = with_help(without_codes(&text));
            progress::finish(Some(&text));
            ExitCode::from(cranix_store::failure::status())
        }
        Err(_) => ExitCode::from(101),
    }
}

/// `text` with how to get help, if it is about how the command line is
/// written.
fn with_help(text: String) -> String {
    let message = text.strip_prefix("error: ").unwrap_or(&text);
    let first = message.lines().next().unwrap_or_default();
    let is_usage = USAGE_ERRORS.iter().any(|w| first.starts_with(w))
        || message
            .lines()
            .last()
            .is_some_and(|l| l.contains(BAD_METHOD))
        || first.starts_with("query type '") && first.ends_with("' conflicts with earlier flag")
        || first.starts_with('\'') && first.ends_with("' requires an argument")
        || first.starts_with("flag '") && first.contains(" argument(s), but only ")
        || first.ends_with("' is not a recognised command")
        || first.contains(" requires a sub-command.")
        || first == MORE_ARGUMENTS;
    if !is_usage || text.contains("\nTry '") || text.contains("\n       Try '") {
        return text;
    }
    wrong_usage(text)
}

/// How the errors about command lines begin.
const USAGE_ERRORS: [&str; 10] = [
    "unrecognised flag '",
    "unexpected argument '",
    "'--file' and '--expr' are exclusive",
    "'--profile' requires that the arguments produce",
    "--attr-path(-P) only works with --available",
    "option --max-freed cannot be combined with",
    "invalid unit specifier '",
    "unknown hash format '",
    "unknown hash algorithm '",
    "Cannot use output path of floating content-addressing derivation",
];

/// What an error says of a way to hash files that there is not.
const BAD_METHOD: &str = "Unknown file ingestion method '";

/// The error for a command line that ends too early.
const MORE_ARGUMENTS: &str = "more arguments are required";

/// `text` without the numbers of the errors of the system, which their names
/// follow already: `No such file or directory (os error 2)`.
fn without_codes(text: &str) -> String {
    let mut parts = text.split(" (os error ");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        match part.split_once(')') {
            Some((code, rest)) if code.parse::<i32>().is_ok() => out.push_str(rest),
            _ => {
                out.push_str(" (os error ");
                out.push_str(part);
            }
        }
    }
    out
}

/// Ends the program with an error, in place of a panic, when what reads its
/// output is gone.
fn end_with_closed_output() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let text = info.payload().downcast_ref::<String>();
        if let Some(t) = text.filter(|t| t.starts_with("failed printing to stdout")) {
            // Standard error may be gone too.
            let _ = writeln!(std::io::stderr(), "error: {t}");
            std::process::exit(1);
        }
        default(info);
    }));
}

fn run() -> Result<(), String> {
    if completion::hook().is_some() {
        return Ok(());
    }
    let mut argv: Vec<String> = std::env::args().collect();
    let argv0 = if argv.is_empty() {
        String::new()
    } else {
        argv.remove(0)
    };
    // A program of a Nix name starts itself as cranix.
    if argv.len() > 1 && argv[0] == multicall::CALLED_AS {
        if let Some(name) = multicall::called_as(&argv[1]) {
            multicall::set_program(name);
        }
        argv.drain(..2);
    }
    let name = multicall::called_as(&argv0);
    if let Some(name) = name {
        multicall::set_program(name);
    }
    progress::set_verbosity(&argv);
    if let Some(name) = name {
        let quiet = |a: &String| a == "-Q" || a == "--no-build-output";
        // The daemon leaves to its clients what they show.
        if !matches!(name, "nix" | "nix-daemon") && !argv.iter().any(quiet) {
            cranix_store::activity::show_plain_logs();
        }
        match multicall::plan(name, &argv, &multicall::Env::current())? {
            multicall::Plan::Cranix(a) => argv = a,
            multicall::Plan::Print(s) => {
                if !s.is_empty() {
                    println!("{s}");
                }
                return Ok(());
            }
            multicall::Plan::Native(n) => return multicall::run_native(n),
        }
    } else if multicall::program().is_none() && std::env::var_os(multicall::WORDS).is_none() {
        // What cranix starts itself has the words of its own commands.
        argv = options::tidy(argv, false)?;
    }
    run_command(argv)
}

/// Runs cranix's own command line `argv`, without the name of the program.
fn run_command(argv: Vec<String>) -> Result<(), String> {
    let program = multicall::program().map_or("cranix", |_| "nix");
    cranix_store::failure::AS_NIX.store(
        multicall::program().is_some() || std::env::var_os(multicall::WORDS).is_some(),
        std::sync::atomic::Ordering::Relaxed,
    );
    let _ = cranix_store::failure::LOG_COMMAND.set(format!("{program} log"));
    let cli = parse_cli(argv)?;
    let Some(cmd) = cli.rest.first().cloned() else {
        return Err(USAGE.to_string());
    };
    let mut args: Vec<String> = cli.rest[1..].to_vec();
    if !matches!(
        cmd.as_str(),
        "run" | "shell" | "develop" | "fmt" | "formatter"
    ) {
        drop_end_of_options(&mut args);
    }
    let json = JsonPretty(take_json_pretty(&mut args, cmd.as_str()));
    let json = &json;
    let serves = matches!(cmd.as_str(), "daemon" | "--serve" | "cache" | "signer")
        || cmd == "store" && args.first().is_some_and(|a| a == "serve");
    SERVES.store(serves, std::sync::atomic::Ordering::Relaxed);
    match cmd.as_str() {
        "eval" => eval_cmd::cmd_eval(&cli, &args, json),
        "instantiate" => cmd_instantiate(&cli, &args, false),
        "build" => build_cmd::cmd_build(&cli, &args),
        "show-derivation" => cmd_show_derivation(&cli, &args, json),
        "derivation" => cmd_derivation(&cli, &args, json),
        "realisation" => {
            // As Nix 2.35, whose alias the command is.
            eprintln!("warning: 'realisation' is a deprecated alias for 'store build-trace'");
            cmd_realisation(&cli, &args, json)
        }
        "hash" => cmd_hash(&cli, &args),
        "nar" => objects::cmd_nar(&args),
        "store" if args.first().map(String::as_str) == Some("serve") => serve(&cli, &args[1..]),
        "--serve" => serve(&cli, &args),
        "store" => cmd_store(&cli, &args, json),
        "copy" => copy_cmd::cmd_copy(&cli, &args),
        "log" => logs_cmd::cmd_log(&cli, &args),
        "why-depends" => explore_cmd::cmd_why_depends(&cli, &args),
        "search" => explore_cmd::cmd_search(&cli, &args, json),
        "edit" => explore_cmd::cmd_edit(&cli, &args),
        "upgrade-nix" => upgrade_cmd::cmd_upgrade_nix(&cli, &args),
        "bundle" => bundle_cmd::cmd_bundle(&cli, &args),
        "help" => man::cmd_help(&args),
        "help-stores" => {
            man::cmd_help_stores();
            Ok(())
        }
        "sbom" => sbom_cmd::cmd_sbom(&cli, &args),
        "provenance" => provenance_cmd::cmd_provenance(&cli, &args),
        "compiled-sources" => compiled_cmd::cmd_compiled_sources(&cli, &args),
        "source-archive" => source_archive_cmd::cmd_source_archive(&cli, &args),
        "vuln-db" => vuln_cmd::cmd_vuln_db(&cli, &args),
        "vuln-scan" => vuln_cmd::cmd_vuln_scan(&cli, &args),
        "cra" => cra_cmd::cmd_cra(&cli, &args),
        "cache" => cache_serve::cmd_cache(&cli.settings, &args),
        "signer" => signer_cmd::cmd_signer(
            &cli.settings,
            default_root().join("var/cranix/signer-audit.jsonl"),
            &args,
        ),
        "key" => cmd_key(&cli.settings, &args),
        "completion" => completion::cmd_completion(&args),
        "man" => man::cmd_man(&args),
        "config" => config_cmd::run(&cli, &args, json),
        // The pre-2.20 spelling, which tools that check nix.conf still use.
        "show-config" => config_cmd::run(&cli, &[vec!["show".to_string()], args].concat(), json),
        "daemon" => {
            if cli.remote.is_some() {
                return Err("cranix daemon serves a local store; pass --store DIR".into());
            }
            remote::cmd_daemon(open_store(&cli)?, &args, &cli.settings)
        }
        "flake" => flake_cmd::cmd_flake(&cli, &args, json),
        "registry" => registry_cmd::cmd_registry(&cli, &args),
        "fmt" | "formatter" => formatter_cmd::cmd_formatter(&cli, &args, cmd.as_str() == "fmt"),
        "nix-env" | "env" => nix_env_cmd::cmd_nix_env(&cli, &args),
        "profile" => profile_cmd::cmd_profile(&cli, &args, json),
        "run" | "shell" | "develop" | "print-dev-env" => {
            flake_cmd::cmd_run_like(&cli, &cmd, &args, json)
        }
        "repl" => repl::cmd_repl(&cli, &args),
        // What the name `nix-store` runs for `--query`.
        "__nix-channel" => channel_cmd::cmd_nix_channel(&cli, &args),
        "__nix-prefetch-url" => prefetch_cmd::cmd_nix_prefetch_url(&cli, &args),
        "__nix-shell" => nix_shell_cmd::cmd_nix_shell(&cli, &args),
        "__nix-store" => nix_store_cmd::run(&cli, &args),
        "__query" => query_cmd::cmd_query(&cli, &args),
        // Nix's hidden command: the documentation of the language, which
        // the manual is generated from.
        "__dump-language" => {
            print!("{}", include_str!("language.json"));
            Ok(())
        }
        c => Err(unknown_command(c)),
    }
}

/// Removes the `--` that ends the options, as `darwin-rebuild` passes it to
/// `nix build`. It stays where an argument after it looks like an option.
fn drop_end_of_options(args: &mut Vec<String>) {
    if let Some(i) = args.iter().position(|a| a == "--")
        && !args[i + 1..].iter().any(|a| a.starts_with('-'))
    {
        args.remove(i);
    }
}

/// JSON on a terminal, unless `--pretty` or `--no-pretty` says otherwise
/// (Nix 2.29 and later).
pub struct JsonPretty(pub bool);

impl JsonPretty {
    /// `value` as the command prints it: multi-line when JSON goes to a
    /// terminal (or `--pretty` was given), on one line otherwise.
    pub fn render(&self, value: &serde_json::Value) -> String {
        if self.0 {
            serde_json::to_string_pretty(value).unwrap_or_default()
        } else {
            value.to_string()
        }
    }
}

/// Prints `value` on standard output, with a newline.
pub fn print_json(pretty: &JsonPretty, value: &serde_json::Value) {
    progress::close();
    println!("{}", pretty.render(value));
}

/// Takes `--pretty` and `--no-pretty`, which Nix accepts for every
/// command that prints JSON, off `args`.
fn take_json_pretty(args: &mut Vec<String>, cmd: &str) -> bool {
    use std::io::IsTerminal;

    let prints_json = matches!(
        cmd,
        "eval"
            | "flake"
            | "build"
            | "realisation"
            | "store"
            | "search"
            | "profile"
            | "nix-env"
            | "config"
            | "show-config"
            | "man"
            | "copy"
            | "print-dev-env"
            | "derivation"
    );
    // Nix has the options for commands that print none too.
    let ignored = !cmd.starts_with("nix-") && !cmd.starts_with("--") && !cmd.starts_with("__");
    let mut pretty = std::io::stdout().is_terminal();
    let mut keep = Vec::new();
    let mut it = std::mem::take(args).into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            // What follows belongs to another program.
            "--" | "-c" | "--command" => {
                keep.push(a);
                keep.extend(it.by_ref());
            }
            "--pretty" if prints_json || ignored => pretty = true,
            "--no-pretty" if prints_json || ignored => pretty = false,
            _ => keep.push(a),
        }
    }
    *args = keep;
    pretty
}

fn serve(cli: &Cli, args: &[String]) -> Result<(), String> {
    if cli.remote.is_some() {
        return Err("serving needs a local store; pass --store DIR".into());
    }
    remote::cmd_serve(open_store(cli)?, args, &cli.settings)
}

struct Target {
    /// The last positional argument.
    file: Option<String>,
    /// Every positional argument.
    files: Vec<String>,
    expr: Option<String>,
    /// The `-A` attributes, in the order they were given.
    attrs: Vec<String>,
    flags: BTreeSet<String>,
    opts: Vec<(String, String)>,
}

fn parse_target(args: &[String], value_flags: &[&str]) -> Result<Target, String> {
    let mut t = Target {
        file: None,
        files: Vec::new(),
        expr: None,
        attrs: Vec::new(),
        flags: BTreeSet::new(),
        opts: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--expr" | "-E" => {
                t.expr = Some(
                    it.next()
                        .ok_or(wrong_usage("'--expr' requires an argument"))?
                        .clone(),
                )
            }
            "-A" | "--attr" => t.attrs.push(
                it.next()
                    .ok_or(wrong_usage("'-A' requires an argument"))?
                    .clone(),
            ),
            f if value_flags.contains(&f) => t.opts.push((
                f.to_string(),
                it.next()
                    .ok_or_else(|| format!("{f} requires an argument"))?
                    .clone(),
            )),
            f if f.starts_with('-') => {
                t.flags.insert(f.to_string());
            }
            f => {
                t.file = Some(f.to_string());
                t.files.push(f.to_string());
            }
        }
    }
    Ok(t)
}

/// `builtins.currentSystem`: `eval-system`, or else the system of the builds.
pub(crate) fn eval_system(cli: &Cli) -> String {
    match cli.settings.build.text("eval-system") {
        "" => cli.system().to_string(),
        s => s.to_string(),
    }
}

fn new_eval(cli: &Cli) -> Result<Rc<Eval>, String> {
    let mut search_path = cli.search.clone();
    let store = open_eval_store(cli)?;
    let pure = cli.pure || given_bool(cli, "pure-eval")?.unwrap_or(false);
    if pure {
        search_path.clear();
    }
    let opts = Options {
        search_path,
        system: eval_system(cli),
        pure,
        trace_verbose: cli.settings.build.on("trace-verbose"),
        experimental_features: cli.settings.experimental_features.clone(),
        resolve_search: Some(Box::new(flake_cmd::resolve_search_entry)),
        deprecations: deprecations(&cli.settings),
        literal_lints: literal_lints(&cli.settings),
        max_call_depth: max_call_depth(&cli.settings),
    };
    let ev = Eval::new(store, opts);
    repl::debug(&ev, cli)?;
    start_eval_profiler(&ev, cli)?;
    Ok(ev)
}

/// The value `name` was given in a configuration or on the command line,
/// for a setting that has no field of its own.
pub(crate) fn given_bool(cli: &Cli, name: &str) -> Result<Option<bool>, String> {
    match cli.settings.build.accepted.get(name) {
        Some(v) => cranix_store::settings::parse_bool(name, v).map(Some),
        None => Ok(None),
    }
}

/// Applies the settings for importing from derivations and for what may be
/// read to `ev`.
fn configure_eval(ev: &Eval, cli: &Cli) -> Result<(), String> {
    let _ = ev.realiser.set(Box::new(remote::Builds::new(cli.clone())));
    ev.read_only.set(is_dummy(cli));
    ev.allow_ifd
        .set(given_bool(cli, "allow-import-from-derivation")?.unwrap_or(true));
    ev.trace_ifd
        .set(given_bool(cli, "trace-import-from-derivation")?.unwrap_or(false));
    let abort = cli.settings.get("abort-on-warn").unwrap_or_default();
    ev.abort_on_warn
        .set(cranix_store::settings::parse_bool("abort-on-warn", &abort)?);
    if given_bool(cli, "restrict-eval")?.unwrap_or(false) {
        let uris = cli.settings.build.accepted.get("allowed-uris");
        let uris = uris.map_or("", String::as_str).split_whitespace();
        ev.restrict(uris.map(Into::into).collect())
            .map_err(|e| render_error(ev, cli, &e))?;
    }
    Ok(())
}

/// Turns the profiler on when `eval-profiler` asks for it.
pub(crate) fn start_eval_profiler(ev: &Eval, cli: &Cli) -> Result<(), String> {
    configure_eval(ev, cli)?;
    if cli.settings.eval_profiler == "flamegraph" {
        ev.start_profiler(
            cli.settings.eval_profiler_frequency,
            &cli.settings.eval_profile_file,
        )?;
    }
    Ok(())
}

fn unknown_command(name: &str) -> String {
    let known = completion::COMMANDS.iter().map(|c| c.name);
    let hint = cranix_eval::error::did_you_mean(name, known);
    let hint = hint.map_or(String::new(), |h| format!("\n{h}"));
    wrong_usage(format!("'{name}' is not a recognised command{hint}"))
}

/// Whether `NO_COLOR` is set to a non-empty value (<https://no-color.org>).
pub fn no_color() -> bool {
    std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
}

/// The deprecated constructs `deprecation-warnings` and
/// `deprecation-errors` name, `all` naming every one. Unknown names are
/// warned about and skipped; errors win over warnings.
fn deprecations(
    s: &cranix_store::settings::Settings,
) -> BTreeMap<cranix_eval::eval::Deprecation, cranix_eval::eval::Lint> {
    use cranix_eval::eval::{Deprecation, Lint};
    let mut out = BTreeMap::new();
    for (names, lint) in [
        (&s.deprecation_warnings, Lint::Warn),
        (&s.deprecation_errors, Lint::Error),
    ] {
        for n in names {
            if n == "all" {
                out.extend(Deprecation::ALL.map(|d| (d, lint)));
            } else if let Some(d) = Deprecation::from_name(n) {
                out.insert(d, lint);
            } else {
                eprintln!("warning: unknown deprecation '{n}'");
            }
        }
    }
    out
}

/// The `max-call-depth` setting, or Nix's default when it is unset.
pub(crate) fn max_call_depth(s: &cranix_store::settings::Settings) -> usize {
    s.get("max-call-depth")
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH)
}

/// The literal lints of Nix 2.35 that the `lint-*` settings turn on.
pub(crate) fn literal_lints(
    s: &cranix_store::settings::Settings,
) -> BTreeMap<cranix_eval::parser::LiteralLint, cranix_eval::eval::Lint> {
    use cranix_eval::eval::Lint;
    use cranix_eval::parser::LiteralLint as L;
    let mut out = BTreeMap::new();
    for l in [L::Url, L::ShortPath, L::AbsolutePath, L::HomePath] {
        match s.literal_lints.get(l.setting()).map(String::as_str) {
            Some("warn") => {
                out.insert(l, Lint::Warn);
            }
            Some("fatal") => {
                out.insert(l, Lint::Error);
            }
            _ => {}
        }
    }
    out
}

/// Renders an evaluation error for stderr, in colour when stderr is a
/// terminal and `NO_COLOR` is unset.
pub(crate) fn render_error(ev: &Eval, cli: &Cli, e: &cranix_eval::EvalError) -> String {
    let text = ev.render_error(
        e,
        &RenderOptions {
            show_trace: cli.show_trace,
            color: progress::is_terminal(),
            plain: multicall::program().is_some(),
        },
    );
    match e.kind {
        cranix_eval::error::ErrKind::Usage => wrong_usage(text),
        _ => text,
    }
}

fn build_options(cli: &Cli) -> BuildOptions {
    let mut opts = cli.settings.build_options();
    opts.logger = Some(progress::logger());
    opts.print_logs |= cli.print_logs;
    opts
}

/// Set where `print-missing` is false.
static HIDE_MISSING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Prints Nix's summary of what a build will do.
pub(crate) fn print_missing(sd: &StoreDir, m: &cranix_store::Missing, build_order: &[StorePath]) {
    // The tree shows what is built and fetched.
    let hidden = HIDE_MISSING.load(std::sync::atomic::Ordering::Relaxed);
    if hidden || progress::shows_graph() {
        return;
    }
    for line in m.summary(sd, build_order) {
        progress::info(&line);
    }
}

/// [`print_missing`] for `--dry-run`, which has no other result.
pub(crate) fn print_plan(sd: &StoreDir, m: &cranix_store::Missing, build_order: &[StorePath]) {
    for line in m.summary(sd, build_order) {
        progress::message(cranix_store::activity::lvl::ERROR, &line);
    }
}

/// Gives the progress display the derivation graph of `drvs`.
fn show_graph(store: &Store, drvs: &[StorePath]) {
    if !progress::shows_graph() {
        return;
    }
    let mut inputs = BTreeMap::new();
    let mut outputs = BTreeMap::new();
    let mut todo: Vec<StorePath> = drvs.to_vec();
    while let Some(d) = todo.pop() {
        let name = store.dir.print(&d);
        if inputs.contains_key(&name) {
            continue;
        }
        let Ok(drv) = store.read_derivation(&d) else {
            inputs.insert(name, Vec::new());
            continue;
        };
        let ins: Vec<StorePath> = drv.input_drvs.keys().cloned().collect();
        outputs.insert(
            name.clone(),
            drv.outputs
                .values()
                .filter_map(|o| o.path.as_ref())
                .map(|p| store.dir.print(p))
                .collect(),
        );
        inputs.insert(name, ins.iter().map(|i| store.dir.print(i)).collect());
        todo.extend(ins);
    }
    progress::set_graph(progress::Graph {
        roots: drvs.iter().map(|d| store.dir.print(d)).collect(),
        inputs,
        outputs,
    });
}

fn cwd() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".into())
}

/// The nearest directory at or above the current one with a `flake.nix`.
pub fn find_flake_root() -> Option<String> {
    let mut p = std::env::current_dir().ok()?;
    loop {
        if p.join("flake.nix").exists() {
            return Some(p.to_string_lossy().into_owned());
        }
        if !p.pop() {
            return None;
        }
    }
}

/// Evaluates the target, selects `-A` and calls what that gives, if it is
/// a function that can be called with `--arg`.
fn eval_target(ev: &Eval, cli: &Cli, t: &Target) -> cranix_eval::R<Value> {
    let v = eval_value(ev, cli, t)?;
    auto_call(ev, cli, v)
}

/// [`eval_target`] without the last call: `eval` shows functions as they
/// are.
fn eval_value(ev: &Eval, cli: &Cli, t: &Target) -> cranix_eval::R<Value> {
    let v = match (&t.expr, &t.file) {
        (Some(e), _) => ev.eval_string(e, &cwd())?,
        (None, Some(f)) => import_file(ev, f)?,
        (None, None) => ev.import_main(&format!("{}/default.nix", cwd()))?,
    };
    let Some(path) = t.attrs.first() else {
        return ev.force(&v);
    };
    select_attr(ev, cli, v, path)
}

/// [`usage_error`] for the name this runs as.
pub(crate) fn wrong_usage(message: impl std::fmt::Display) -> String {
    usage_error(multicall::program().unwrap_or("cranix"), message)
}

/// `message` about a wrong command line of `program`, with where to read how
/// it is right.
pub(crate) fn usage_error(program: &str, message: impl std::fmt::Display) -> String {
    format!("{message}\nTry '{program} --help' for more information.")
}

/// The expression for the source tree that a command line names in place of
/// a file: a lookup path such as `<nixpkgs>`, the URL of an archive, a
/// `channel:` or a `flake:`.
pub(crate) fn named_tree(file: &str) -> Option<String> {
    use profiles::nix_string;
    if file.starts_with('<') && file.ends_with('>') {
        return Some(file.to_string());
    }
    if let Some(name) = file.strip_prefix("channel:") {
        let url = format!("https://channels.nixos.org/{name}/nixexprs.tar.xz");
        return Some(format!("builtins.fetchTarball {}", nix_string(&url)));
    }
    if let Some(flake) = file.strip_prefix("flake:") {
        return Some(format!("(builtins.getFlake {}).outPath", nix_string(flake)));
    }
    let schemes = ["http://", "https://", "file://"];
    let is_url = schemes.iter().any(|s| file.starts_with(s));
    is_url.then(|| format!("builtins.fetchTarball {}", nix_string(file)))
}

/// The value of the file a command line names, or of the tree of
/// [`named_tree`].
fn import_file(ev: &Eval, file: &str) -> cranix_eval::R<Value> {
    if let Some(tree) = named_tree(file) {
        return ev.eval_string(&format!("import ({tree})"), &cwd());
    }
    match file.starts_with('/') {
        true => ev.import_main(file),
        false => ev.import_main(&format!("{}/{file}", cwd())),
    }
}

/// The attribute `path` of `v`, with numeric components indexing into
/// lists, as in `nix-instantiate`. Each value on the way is auto-called, the
/// last one is left to the caller.
fn select_attr(ev: &Eval, cli: &Cli, v: Value, path: &str) -> cranix_eval::R<Value> {
    select_attr_at(ev, cli, v, path).map(|(v, _)| v)
}

/// [`select_attr`] with where the attribute is defined.
fn select_attr_at(
    ev: &Eval,
    cli: &Cli,
    mut v: Value,
    path: &str,
) -> cranix_eval::R<(Value, Option<Pos>)> {
    use cranix_eval::eval::err;
    let mut at = None;
    if path.matches('"').count() % 2 == 1 {
        return err(format!("missing closing quote in selection path '{path}'"));
    }
    for k in flake_cmd::parse_attr_path(path) {
        // Nix reads an index as 32 bits, so a longer number is a name.
        v = match (auto_call(ev, cli, v)?, k.parse::<u32>()) {
            (Value::List(l), Ok(i)) => match l.get(i as usize) {
                Some(x) => ev.force(x)?,
                None => {
                    return err(format!(
                        "list index {i} in selection path '{path}' is out of range"
                    ));
                }
            },
            (v, n) => {
                let Some(a) = (match &v {
                    Value::Attrs(a) if n.is_err() => Some(a),
                    _ => None,
                }) else {
                    let want = if n.is_ok() { "list" } else { "set" };
                    return err(format!(
                        "the expression selected by the selection path '{path}' should be a {want} but is {}",
                        v.describe()
                    ));
                };
                if k.is_empty() {
                    return err(format!("empty attribute name in selection path '{path}'"));
                }
                let name = Sym::new(&k);
                at = a.position(&name);
                match a.get(&name) {
                    Some(x) => ev.force(&x)?,
                    None => {
                        let mut e = EvalError::new(
                            ErrKind::Other,
                            format!("attribute '{k}' in selection path '{path}' not found"),
                        );
                        let names = a.iter().map(|(n, _)| n.as_str());
                        e.hint = cranix_eval::error::did_you_mean(&k, names);
                        return Err(Box::new(e));
                    }
                }
            }
        };
    }
    Ok((v, at))
}

/// The values of several `-A` attributes of the target, in order.
fn eval_targets(ev: &Eval, cli: &Cli, t: &Target) -> cranix_eval::R<Vec<Value>> {
    // The progress bar of Nix has nothing for this.
    if multicall::program().is_none() {
        let attrs = t.attrs.iter().map(String::as_str);
        let what: Vec<&str> = t.file.as_deref().into_iter().chain(attrs).collect();
        progress::evaluation(&what.join(" "));
    }
    let v = match (&t.expr, &t.file) {
        (Some(e), _) => ev.eval_string(e, &cwd())?,
        (None, Some(f)) => import_file(ev, f)?,
        (None, None) => ev.import_main(&format!("{}/default.nix", cwd()))?,
    };
    // Without `-A`, the target itself is what is built.
    if t.attrs.is_empty() {
        return Ok(vec![auto_call(ev, cli, v)?]);
    }
    let mut out = Vec::new();
    for path in &t.attrs {
        let x = select_attr(ev, cli, v.clone(), path)?;
        out.push(auto_call(ev, cli, x)?);
    }
    Ok(out)
}

/// Calls `v` with the `--arg`s it takes if it is a function with named
/// arguments, or a set that stands for one.
fn auto_call(ev: &Eval, cli: &Cli, v: Value) -> cranix_eval::R<Value> {
    let v = ev.force(&v)?;
    if let Value::Attrs(a) = &v
        && let Some(f) = a.get_str("__functor")
    {
        let f = ev.call(&f, v.clone())?;
        return auto_call(ev, cli, f);
    }
    let Value::Lambda(def, _) = &v else {
        return Ok(v);
    };
    let Some(formals) = &def.get().formals else {
        return Ok(v);
    };
    let given = |n: &Sym| cli.args.iter().any(|(k, _)| k == n.as_str());
    let missing = formals.entries.iter().zip(&formals.positions);
    if !formals.ellipsis
        && let Some(((name, _), pos)) = missing
            .into_iter()
            .find(|((n, default), _)| default.is_none() && !given(n))
    {
        let mut e = EvalError::new(
            ErrKind::Other,
            format!(
                "cannot evaluate a function that has an argument without a value ('{name}')
Nix attempted to evaluate a function as a top level expression; in
this case it must have its arguments supplied either by default
values, or passed explicitly with '--arg' or '--argstr'. See
https://nix.dev/manual/nix/stable/language/syntax.html#functions."
            ),
        );
        e.pos = Some(*pos);
        return Err(Box::new(e));
    }
    let mut entries = Vec::new();
    for (name, a) in &cli.args {
        if !formals.ellipsis && !formals.entries.iter().any(|(s, _)| s.as_str() == name) {
            continue;
        }
        let val = match a {
            ArgVal::Expr(e) => ev.eval_string(e, &cwd())?,
            ArgVal::Str(s) => Value::str(s.as_str()),
            ArgVal::File(f) => Value::str(argument_file(f)?),
            ArgVal::ExprAt(e, base) => ev.eval_string(e, base)?,
        };
        entries.push((Sym::new(name), val));
    }
    let r = ev.call(&v, Value::attrs(Attrs::from_unsorted(entries)))?;
    ev.force(&r)
}

/// Fails if a file of `--arg-from-file` cannot be read.
fn check_argument_files(cli: &Cli) -> cranix_eval::R<()> {
    cli.args.iter().try_for_each(|(_, a)| match a {
        ArgVal::File(f) => argument_file(f).map(drop),
        _ => Ok(()),
    })
}

/// The text of the file that `--arg-from-file` names.
fn argument_file(f: &str) -> cranix_eval::R<String> {
    std::fs::read_to_string(f)
        .or_else(|e| cranix_eval::eval::err(format!("opening file \"{f}\": {e}")))
}

/// The derivations named by a value, with the output each one selects.
fn collect_drvs(
    ev: &Eval,
    cli: &Cli,
    v: &Value,
    out: &mut Vec<(StorePath, String)>,
) -> cranix_eval::R<()> {
    walk_drvs(ev, cli, v, "", &mut |x, _| {
        let Value::Attrs(a) = ev.force(x)? else {
            return Ok(false);
        };
        if !ev.is_derivation(&a)? {
            return Ok(false);
        }
        let drv = installable::drv_path(ev, &a)?;
        let name = match a.get_str("outputName") {
            Some(o) => ev.force_text(&o)?,
            None => "out".into(),
        };
        out.push((drv, name));
        Ok(true)
    })
}

/// Gives `take` the derivations in `v` with their attribute paths: `v`
/// itself, the elements of a list, or the attributes of a set and of its
/// sets with `recurseForDerivations`. `take` tells whether it got one, and
/// gets each set once.
fn walk_drvs(
    ev: &Eval,
    cli: &Cli,
    v: &Value,
    path: &str,
    take: &mut dyn FnMut(&Value, &str) -> cranix_eval::R<bool>,
) -> cranix_eval::R<()> {
    let mut taken: Vec<Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    walk_drvs_in(ev, cli, v, path, &mut |x, path| {
        // What fails is for `take` to report, or to pass over.
        let id = match ev.force(x) {
            Ok(Value::Attrs(a)) => Some(a.addr()),
            _ => None,
        };
        if id.is_some_and(|id| seen.contains(&id)) {
            return Ok(true);
        }
        let took = take(x, path)?;
        if let Some(id) = id.filter(|_| took) {
            seen.insert(id);
            // Its address stays its own while it is kept.
            taken.push(ev.force(x)?);
        }
        Ok(took)
    })
}

fn walk_drvs_in(
    ev: &Eval,
    cli: &Cli,
    v: &Value,
    path: &str,
    take: &mut dyn FnMut(&Value, &str) -> cranix_eval::R<bool>,
) -> cranix_eval::R<()> {
    ev.deeper(None, || walk_drvs_at(ev, cli, v, path, take))
}

fn walk_drvs_at(
    ev: &Eval,
    cli: &Cli,
    v: &Value,
    path: &str,
    take: &mut dyn FnMut(&Value, &str) -> cranix_eval::R<bool>,
) -> cranix_eval::R<()> {
    let v = auto_call(ev, cli, v.clone())?;
    if take(&v, path)? {
        return Ok(());
    }
    let join = |k: &str| match path {
        "" => k.to_string(),
        _ => format!("{path}.{k}"),
    };
    match &v {
        Value::Attrs(a) => {
            // Each expression of a `~/.nix-defexpr` directory is searched as
            // if it were the top-level one.
            let combined = a.get_str("_combineChannels").is_some();
            let mut entries: Vec<_> = a.iter().map(|(k, x)| (k.clone(), x.get())).collect();
            entries.sort_by(|x, y| x.0.as_str().cmp(y.0.as_str()));
            for (k, x) in entries {
                if !nix_env_cmd::is_attr_name(k.as_str()) {
                    continue;
                }
                let path = join(k.as_str());
                let mut one = || {
                    if !combined {
                        if take(&x, &path)? {
                            return Ok(());
                        }
                        let Value::Attrs(b) = ev.force(&x)? else {
                            return Ok(());
                        };
                        match b.get_str("recurseForDerivations") {
                            Some(r) if ev.force_bool(&r)? => {}
                            _ => return Ok(()),
                        }
                    }
                    walk_drvs_in(ev, cli, &x, &path, take)
                };
                one().within_with(|| {
                    let what = format!("while evaluating the attribute '{k}'");
                    Frame::new(what, a.position(&k))
                })?;
            }
            Ok(())
        }
        Value::List(l) => {
            for (i, x) in l.iter().enumerate() {
                let path = join(&i.to_string());
                if !take(&x.get(), &path)? {
                    walk_drvs_in(ev, cli, &x.get(), &path, take)?;
                }
            }
            Ok(())
        }
        _ => cranix_eval::eval::err(
            "expression does not evaluate to a derivation (or a set or list of those)",
        ),
    }
}

fn derived_path(f: &str) -> Option<(String, Option<String>)> {
    let (d, outs) = match f.split_once('^').or_else(|| f.split_once('!')) {
        Some((d, o)) => (d, Some(o.to_string())),
        None => (f, None),
    };
    (d.starts_with('/') && d.ends_with(".drv")).then(|| (d.to_string(), outs))
}

/// `instantiate`, and `build` of files as `nix-build` takes them.
fn cmd_instantiate(cli: &Cli, args: &[String], build: bool) -> Result<(), String> {
    let mut args = args.to_vec();
    let flags = flake_cmd::take_flake_flags(&mut args)?;
    if !build && args.iter().any(|a| a == "--parse") {
        return parse_cmd::cmd_parse(cli, &args);
    }
    let t = parse_target(
        &args,
        match build {
            true if args.iter().any(|a| a == "--legacy-file") => {
                &["-o", "--out-link", "-j", "--max-jobs", "--cores"]
            }
            true => &[
                "-o",
                "--out-link",
                "--profile",
                "-j",
                "--max-jobs",
                "--cores",
            ],
            false => &["--add-root", "-j", "--max-jobs", "--cores"],
        },
    )?;
    // Those of `nix-build` and `nix-instantiate` that change nothing here.
    let mut known = vec![
        "-v",
        "-Q",
        "-k",
        "--keep-going",
        "-K",
        "--keep-failed",
        "--no-build-output",
        "--indirect",
        "--debug",
        "--repair",
        "--fallback",
        "--dry-run",
    ];
    known.extend(match build {
        true => &[
            "-L",
            "--print-build-logs",
            "--no-link",
            "--json",
            "--print-out-paths",
            "--legacy-file",
            "--check",
            "--rebuild",
        ][..],
        false => &["--strict", "--read-write-mode", "--readonly-mode"],
    });
    if let Some(f) = t.flags.iter().find(|f| !known.contains(&f.as_str())) {
        return Err(installable::unknown_flag(f));
    }
    // Derivations given by store path, which are built together.
    let last_is_derived = t.file.as_deref().and_then(derived_path).is_some();
    let derived: Vec<(String, Option<String>)> =
        if last_is_derived && t.expr.is_none() && t.attrs.is_empty() {
            t.files.iter().filter_map(|f| derived_path(f)).collect()
        } else {
            Vec::new()
        };
    let installable = t
        .file
        .clone()
        .filter(|f| derived.is_empty() && t.expr.is_none() && flake_cmd::is_installable(f));
    let ev = match &installable {
        Some(_) => flake_cmd::new_eval(cli, flags.impure)?,
        None => new_eval(cli)?,
    };
    let mut drvs = Vec::new();
    if !derived.is_empty() {
        for (d, outs) in &derived {
            let p = ev.store.dir.parse(d)?;
            let names: Vec<String> = match outs {
                Some(o) if o != "*" => o.split(',').map(String::from).collect(),
                _ => ev
                    .store
                    .read_derivation(&p)?
                    .outputs
                    .keys()
                    .cloned()
                    .collect(),
            };
            drvs.extend(names.into_iter().map(|o| (p.clone(), o)));
        }
    } else {
        let r = match &installable {
            Some(spec) => {
                flake_cmd::eval_installable(&ev, cli, &flags, spec, flake_cmd::Kind::Build)
                    .and_then(|s| collect_drvs(&ev, cli, &s.value, &mut drvs))
            }
            None => eval_targets(&ev, cli, &t).and_then(|vs| {
                for v in vs {
                    collect_drvs(&ev, cli, &v, &mut drvs)?;
                }
                Ok(())
            }),
        };
        r.map_err(|e| render_error(&ev, cli, &e))?;
    }
    if !build {
        let paths = drvs.iter().map(|(d, _)| ev.store.dir.print(d) + "\n");
        let mut text: String = paths.collect();
        remote::send_derivations(cli, &text)?;
        let root = t.opts.iter().rev().find(|(k, _)| k == "--add-root");
        if let Some((_, root)) = root {
            let mut session = cli.remote.as_ref().map(remote::Session::open);
            text.clear();
            for (i, (d, _)) in drvs.iter().enumerate() {
                let link = match i {
                    0 => root.clone(),
                    _ => format!("{root}-{}", i + 1),
                };
                let link = profiles::absolute(Path::new(&link))?;
                flake_cmd::place_link(&link, &ev.store.dir.print(d))?;
                match &mut session {
                    Some(Ok(s)) => s.add_indirect_root(&link)?,
                    Some(Err(e)) => return Err(e.clone()),
                    None => ev.store.add_indirect_root(&link)?,
                }
                text += &format!("{}\n", link.display());
            }
        }
        // An output other than the usual one is named behind the path.
        let lines = text.lines().zip(&drvs).map(|(l, (_, o))| match o.as_str() {
            "out" => format!("{l}\n"),
            o => format!("{l}!{o}\n"),
        });
        let text: String = lines.collect();
        if root.is_none() && !drvs.is_empty() && multicall::program() == Some("nix-instantiate") {
            multicall::warn_without_root();
        }
        print!("{text}");
        return Ok(());
    }
    build_cmd::build_file(cli, &ev, &t, drvs, installable.is_some())
}

/// Rebuilds each of `drvs` and fails with the files that differ from the
/// existing outputs.
fn check_reproducible(
    store: &Store,
    drvs: &[StorePath],
    opts: &BuildOptions,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    let mut failures = Vec::new();
    for d in drvs.iter().filter(|d| seen.insert((*d).clone())) {
        for diff in store.check_derivation(d, opts)? {
            failures.push(match multicall::program() {
                Some(_) => diff.short_message(&store.dir, d),
                None => diff.message(&store.dir, d),
            });
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

fn cmd_show_derivation(cli: &Cli, args: &[String], json: &JsonPretty) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut recursive = false;
    args.retain(|a| {
        let is = matches!(a.as_str(), "-r" | "--recursive");
        recursive |= is;
        !is
    });
    let stdin = args.iter().any(|a| a == "--stdin");
    let specs = installable::only_specs(args)?;
    let (mut store, items) = match specs.is_empty() && stdin {
        true => (installable::View::open(cli)?, Vec::new()),
        false => installable::resolve(cli, &source, specs)?,
    };
    let roots = store.derivers(&items)?;
    // With `--recursive`, the derivations the given ones need too.
    let mut drvs = serde_json::Map::new();
    let mut todo: Vec<StorePath> = roots.into_iter().collect();
    while let Some(p) = todo.pop() {
        if drvs.contains_key(p.base_name()) {
            continue;
        }
        let d = store.read_derivation(&p)?;
        if recursive {
            todo.extend(d.input_drvs.keys().cloned());
        }
        drvs.insert(p.base_name().into(), derivation_json(&d));
    }
    let out = serde_json::json!({ "derivations": drvs, "version": 4 });
    print_json(json, &out);
    Ok(())
}

/// `derivation show` and `derivation add`, as Nix 2.35 has them.
fn cmd_derivation(cli: &Cli, args: &[String], json: &JsonPretty) -> Result<(), String> {
    let usage = "usage: cranix derivation show [-r] [-f FILE | --expr E] [INSTALLABLE...] | add [--dry-run]";
    match args.split_first() {
        Some((sub, rest)) if sub == "show" => cmd_show_derivation(cli, rest, json),
        Some((sub, rest)) if sub == "add" && rest.iter().all(|a| a == "--dry-run") => {
            let store = open_store(cli)?;
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .map_err(|e| format!("reading standard input: {e}"))?;
            let j: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| format!("[json.exception.parse_error] {e}"))?;
            let d = derivation_from_json(cli, &store, &j)?;
            let (name, text) = (format!("{}.drv", d.name), d.to_aterm(&store.dir));
            let p = match rest.is_empty() {
                true => store.add_text(&name, text.as_bytes(), &d.references())?,
                false => {
                    let hash = Hash::sha256(text.as_bytes());
                    store.dir.make_text_path(&name, &hash, &d.references())?
                }
            };
            println!("{}", store.dir.print(&p));
            Ok(())
        }
        Some((sub, _)) if sub != "add" => Err(format!("'{sub}' is not a recognised command")),
        _ => Err(usage.into()),
    }
}

/// The type of a JSON value as nlohmann names it, for Nix's messages.
fn json_type(v: &serde_json::Value) -> &'static str {
    use serde_json::Value as J;
    match v {
        J::Null => "null",
        J::Bool(_) => "boolean",
        J::Number(_) => "number",
        J::String(_) => "string",
        J::Array(_) => "array",
        J::Object(_) => "object",
    }
}

fn json_type_error(v: &serde_json::Value, want: &str) -> String {
    format!(
        "Expected JSON value to be of type '{want}' but it is of type '{}': {v}",
        json_type(v)
    )
}

/// Says that an error is about the part `key` of a derivation.
fn reading(key: &str) -> impl Fn(String) -> String {
    move |e| cranix_store::failure::while_doing(&format!("while reading key '{key}'"), &e)
}

/// The inverse of [`derivation_json`]: a derivation read from the JSON
/// format 4 of Nix 2.35, which is the only format accepted. What Nix checks
/// of it is checked here, in its order: the shape of the outputs, their
/// kinds, the experimental features they need, and the output paths and
/// environment variables that follow from the derivation.
fn derivation_from_json(
    cli: &Cli,
    store: &cranix_store::Store,
    j: &serde_json::Value,
) -> Result<cranix_core::Derivation, String> {
    use cranix_core::derivation::{Output, OutputKind};
    use serde_json::Value as J;
    let sd = &store.dir;
    let obj = j.as_object().ok_or_else(|| json_type_error(j, "object"))?;
    let key = |o: &serde_json::Map<String, J>, k: &str, whole: &J| -> Result<J, String> {
        o.get(k).cloned().ok_or_else(|| {
            format!("Expected JSON object to contain key '{k}' but it doesn't: {whole}")
        })
    };
    let string = |v: &J| -> Result<String, String> {
        v.as_str()
            .map(String::from)
            .ok_or_else(|| json_type_error(v, "string"))
    };
    let feature = |name: &str, what: &str| -> Result<(), String> {
        if cli.settings.experimental_features.contains(name) {
            Ok(())
        } else {
            Err(format!(
                "experimental Nix feature '{name}' is disabled{what}; add '--extra-experimental-features {name}' to enable it"
            ))
        }
    };
    let mut d = cranix_core::Derivation {
        name: string(&key(obj, "name", j)?)?,
        ..Default::default()
    };
    let version = key(obj, "version", j)?;
    if !version.is_u64() {
        return Err(format!(
            "Expected JSON value to be an unsigned integral number but it is of type '{}': {version}",
            json_type(&version)
        ));
    }
    if version.as_u64() != Some(4) {
        return Err(format!(
            "Unsupported derivation JSON format version {version}, only format version 4 is currently supported."
        ));
    }
    let base = |b: &str| cranix_core::StorePath::from_base_name(b);
    let mut kinds = BTreeSet::new();
    let mut read = || -> Result<(), String> {
        let outputs = key(obj, "outputs", j)?;
        let outputs = outputs
            .as_object()
            .ok_or_else(|| json_type_error(&outputs, "object"))?;
        // The outputs, by the keys each kind has.
        let check_algo = |algo: &str| -> Result<(), String> {
            cranix_core::hash::HashAlgo::parse(algo).map(|_| ())
        };
        for (name, o) in outputs {
            let oo = o.as_object().ok_or_else(|| json_type_error(o, "object"))?;
            let mut keys: Vec<&str> = oo.keys().map(String::as_str).collect();
            keys.sort();
            let method_prefix = |m: &J| -> Result<&'static str, String> {
                match string(m)?.as_str() {
                    "flat" => Ok(""),
                    "nar" => Ok("r:"),
                    "text" => {
                        feature(
                            "dynamic-derivations",
                            " (text-hashed derivation output in JSON)",
                        )?;
                        Ok("text:")
                    }
                    "git" => {
                        feature("git-hashing", "")?;
                        Ok("git:")
                    }
                    m => Err(format!(
                        "Unknown file ingestion method '{m}', expect `flat`, `nar`, or `git`"
                    )),
                }
            };
            let mut out = Output::default();
            match keys.as_slice() {
                [] => {}
                ["path"] => out.path = Some(base(&string(&oo["path"])?)?),
                ["hash", "method"] => {
                    let prefix = method_prefix(&oo["method"])?;
                    let text = string(&oo["hash"])?;
                    let Some((algo, _)) = text.split_once('-') else {
                        return Err(format!("hash '{text}' is not SRI"));
                    };
                    check_algo(algo)?;
                    let h = cranix_core::hash::Hash::parse(&text, None)?;
                    out.hash_algo = format!("{prefix}{}", h.algo.name());
                    out.hash = h.to_base16();
                }
                ["hashAlgo", "method"] | ["hashAlgo", "impure", "method"] => {
                    let impure = keys.contains(&"impure");
                    if impure {
                        feature("impure-derivations", "")?;
                    } else {
                        feature("ca-derivations", "")?;
                    }
                    let prefix = method_prefix(&oo["method"])?;
                    let algo = string(&oo["hashAlgo"])?;
                    check_algo(&algo)?;
                    out.hash_algo = format!("{prefix}{algo}");
                    if impure {
                        out.hash = "impure".into();
                    }
                }
                _ => return Err("invalid JSON for derivation output".into()),
            }
            kinds.insert(out.kind() as u8);
            d.outputs.insert(name.clone(), out);
        }
        Ok(())
    };
    read().map_err(reading("outputs"))?;
    if d.outputs.is_empty() {
        return Err("must have at least one output".into());
    }
    if kinds.len() > 1 {
        return Err("can't mix derivation output types".into());
    }
    if d.outputs.values().any(|o| o.kind() == OutputKind::Fixed)
        && (d.outputs.len() != 1 || !d.outputs.contains_key("out"))
    {
        return Err("single fixed output must be named \"out\"".into());
    }
    let mut algos = d
        .outputs
        .values()
        .filter(|o| o.kind() == OutputKind::Floating)
        .filter_map(|o| o.method_algo().map(|(_, a)| a));
    if let Some(first) = algos.next()
        && algos.any(|a| a != first)
    {
        return Err("all floating outputs must use the same hash algorithm".into());
    }
    d.platform = string(&key(obj, "system", j)?)?;
    d.builder = string(&key(obj, "builder", j)?)?;
    let args = key(obj, "args", j)?;
    for a in args
        .as_array()
        .ok_or_else(|| json_type_error(&args, "array"))?
    {
        d.args.push(string(a)?);
    }
    let env = key(obj, "env", j)?;
    let mut read = || -> Result<(), String> {
        for (k, v) in env
            .as_object()
            .ok_or_else(|| json_type_error(&env, "object"))?
        {
            if k == "__json" {
                return Err("Cannot have an environment variable named '__json'. This key is reserved for encoding structured attrs".into());
            }
            d.env.insert(k.clone(), string(v)?);
        }
        Ok(())
    };
    read().map_err(reading("env"))?;
    if let Some(sa) = obj.get("structuredAttrs") {
        if !sa.is_object() {
            return Err(format!(
                "[json.exception.type_error.302] type must be object, but is {}",
                json_type(sa)
            ));
        }
        d.env.insert("__json".into(), sa.to_string());
    }
    let mut read = || -> Result<(), String> {
        let inputs = key(obj, "inputs", j)?;
        let inputs_obj = inputs
            .as_object()
            .ok_or_else(|| json_type_error(&inputs, "object"))?;
        let mut read = || -> Result<(), String> {
            let srcs = key(inputs_obj, "srcs", &inputs)?;
            for src in srcs
                .as_array()
                .ok_or_else(|| json_type_error(&srcs, "array"))?
            {
                d.input_srcs.insert(base(&string(src)?)?);
            }
            Ok(())
        };
        read().map_err(reading("srcs"))?;
        let mut read = || -> Result<(), String> {
            let drvs = key(inputs_obj, "drvs", &inputs)?;
            for (drv, v) in drvs
                .as_object()
                .ok_or_else(|| json_type_error(&drvs, "object"))?
            {
                let vo = v.as_object().ok_or_else(|| json_type_error(v, "object"))?;
                let outs = key(vo, "outputs", v)?;
                let dynamic = key(vo, "dynamicOutputs", v)?;
                let dynamic = dynamic
                    .as_object()
                    .ok_or_else(|| json_type_error(&dynamic, "object"))?;
                if let Some(name) = dynamic.keys().next() {
                    feature(
                        "dynamic-derivations",
                        &format!(" (dynamic output '{name}' in JSON)"),
                    )?;
                    return Err("dynamic derivations are not supported".into());
                }
                let mut set = BTreeSet::new();
                for o in outs
                    .as_array()
                    .ok_or_else(|| json_type_error(&outs, "array"))?
                {
                    set.insert(string(o)?);
                }
                d.input_drvs.insert(base(drv)?, set);
            }
            Ok(())
        };
        read().map_err(reading("drvs"))?;
        Ok(())
    };
    read().map_err(reading("inputs"))?;
    // What follows from the derivation: the paths of its outputs and the
    // environment variables that name them. The hash of an input-addressed
    // derivation covers the environment as it is given.
    let mut expected = d.clone();
    let input_addressed = d
        .outputs
        .values()
        .all(|o| matches!(o.kind(), OutputKind::InputAddressed | OutputKind::Deferred));
    let mut drv_hash = |p: &cranix_core::StorePath| store.drv_hash(p).map_err(|e| e.to_string());
    if input_addressed {
        for o in expected.outputs.values_mut() {
            o.path = None;
        }
        let h = expected.hash_modulo(sd, true, &mut drv_hash)?;
        if !h.deferred {
            for name in d.outputs.keys() {
                let p = sd.make_output_path(name, &h.hash, &d.name)?;
                expected.env.insert(name.clone(), sd.print(&p));
                expected.outputs.get_mut(name).unwrap().path = Some(p);
            }
        }
    } else {
        expected.fill_output_paths(sd, &mut drv_hash)?;
    }
    for (name, o) in d.outputs.iter_mut() {
        let want = expected.outputs[name].path.as_ref();
        // The paths of fixed and deferred outputs are not in the JSON, but
        // are in the file.
        if o.path.is_none() && matches!(o.kind(), OutputKind::Fixed | OutputKind::Deferred) {
            o.path = want.cloned();
        }
        if let (Some(got), Some(want)) = (&o.path, want)
            && got != want
        {
            return Err(format!(
                "derivation has incorrect output '{}', should be '{}'",
                sd.print(got),
                sd.print(want)
            ));
        }
    }
    // Floating and impure outputs have no environment variables to check.
    let names: Vec<String> =
        if input_addressed || d.outputs.values().any(|o| o.kind() == OutputKind::Fixed) {
            d.outputs.keys().cloned().collect()
        } else {
            Vec::new()
        };
    for name in names {
        let want = expected.env.get(&name).cloned().unwrap_or_default();
        let got = d.env.get(&name).cloned().unwrap_or_default();
        if want.is_empty() {
            continue;
        }
        if got.is_empty() {
            // An empty value is what the hash masks: Nix writes the path.
            d.env.insert(name, want);
        } else if want != got {
            return Err(format!(
                "derivation has incorrect environment variable '{name}', should be '{want}' but is actually '{got}'"
            ));
        }
    }
    Ok(d)
}

/// A derivation in the JSON format 4 of Nix 2.35: store paths by base
/// name, inputs as `inputs.srcs` and `inputs.drvs`, fixed outputs with a
/// structured content address, and structured attributes apart from the
/// environment.
fn derivation_json(d: &cranix_core::Derivation) -> serde_json::Value {
    use serde_json::Value as J;
    let mut env = serde_json::Map::new();
    let mut structured = None;
    for (k, v) in &d.env {
        if k == "__json"
            && let Ok(j) = serde_json::from_str::<J>(v)
        {
            structured = Some(j);
            continue;
        }
        env.insert(k.clone(), J::String(v.clone()));
    }
    let mut drvs = serde_json::Map::new();
    for (k, outs) in &d.input_drvs {
        drvs.insert(
            k.base_name().into(),
            serde_json::json!({ "dynamicOutputs": {}, "outputs": outs }),
        );
    }
    let srcs: Vec<String> = d
        .input_srcs
        .iter()
        .map(|p| p.base_name().to_string())
        .collect();
    let mut outputs = serde_json::Map::new();
    for (k, o) in &d.outputs {
        let mut m = serde_json::Map::new();
        let kind = o.kind();
        if kind == OutputKind::Fixed {
            if let Some((method, algo)) = o.method_algo()
                && let Ok(h) = cranix_core::hash::Hash::parse_bare(&o.hash, algo)
            {
                m.insert("hash".into(), J::String(h.to_sri()));
                m.insert("method".into(), J::String(method.name().into()));
            }
        } else if let Some((method, algo)) = o.method_algo() {
            m.insert("hashAlgo".into(), J::String(algo.name().into()));
            if kind == OutputKind::Impure {
                m.insert("impure".into(), J::Bool(true));
            }
            m.insert("method".into(), J::String(method.name().into()));
        } else if let Some(p) = &o.path {
            m.insert("path".into(), J::String(p.base_name().into()));
        }
        outputs.insert(k.clone(), J::Object(m));
    }
    let mut j = serde_json::json!({
        "args": d.args,
        "builder": d.builder,
        "env": env,
        "inputs": { "drvs": drvs, "srcs": srcs },
        "name": d.name,
        "outputs": outputs,
        "system": d.platform,
        "version": 4,
    });
    if let Some(sa) = structured {
        j["structuredAttrs"] = sa;
    }
    j
}

/// `realisation info`: builds the given derivation outputs if needed and
/// prints their realisations (or, without `ca-derivations`, their paths).
fn cmd_realisation(cli: &Cli, args: &[String], json_pretty: &JsonPretty) -> Result<(), String> {
    let usage = "usage: cranix realisation info [FILE | --expr E | DRV^OUT...] [-A ATTR] [--json]";
    let Some((sub, rest)) = args.split_first() else {
        return Err(usage.into());
    };
    if sub != "info" {
        return Err(usage.into());
    }
    let ev = new_eval(cli)?;
    let mut wanted: Vec<(StorePath, String)> = Vec::new();
    let mut opaque = BTreeSet::new();
    let mut eval_args = Vec::new();
    let mut rest = rest.to_vec();
    let mut as_json = false;
    // Whether the paths are known without a look at the build trace.
    let mut chosen = false;
    // Whether the closures are meant.
    let mut recursive = false;
    // The installables of Nix, which `--file` of cranix's own form takes too.
    if multicall::program().is_some() || rest.iter().any(|a| a == "-f" || a == "--file") {
        let source = installable::take_source(&mut rest)?;
        rest.retain(|a| {
            as_json |= a == "--json";
            a != "--json"
        });
        let mut operands = store_paths::Operands::of(source);
        for a in std::mem::take(&mut rest) {
            operands.accept(&a)?;
        }
        operands.complete()?;
        let dir = ev.store.dir.clone();
        let mut same = Some(ev.clone());
        let (source, specs) = (&operands.source, &operands.specs);
        let items = installable::items_of(cli, source, specs, &dir, &mut same)?.concat();
        if operands.all {
            opaque = installable::View::open(cli)?.all()?;
        } else if operands.derivation {
            opaque = installable::View::open(cli)?.derivers(&items)?;
        }
        recursive = operands.recursive;
        chosen = operands.all || operands.derivation;
        for item in items.into_iter().filter(|_| !chosen) {
            match item {
                installable::Item::Path(p, _) => {
                    opaque.insert(p);
                }
                installable::Item::Built(d, Some(outs)) => {
                    wanted.extend(outs.into_iter().map(|o| (d.clone(), o)));
                }
                installable::Item::Built(d, None) => {
                    let outs = ev.store.read_derivation(&d)?.outputs.into_keys();
                    wanted.extend(outs.map(|o| (d.clone(), o)));
                }
            }
        }
    }
    if multicall::program().is_some() {
        cli.settings.require_feature("ca-derivations")?;
    }
    let by_nix = chosen || !wanted.is_empty() || !opaque.is_empty();
    for a in &rest {
        match a.split_once('^') {
            Some((d, outs)) => {
                let p = ev.store.dir.parse(d)?;
                let names: Vec<String> = if outs == "*" {
                    ev.store
                        .read_derivation(&p)?
                        .outputs
                        .keys()
                        .cloned()
                        .collect()
                } else {
                    outs.split(',').map(String::from).collect()
                };
                wanted.extend(names.into_iter().map(|o| (p.clone(), o)));
            }
            None => eval_args.push(a.clone()),
        }
    }
    let t = parse_target(&eval_args, &[])?;
    if !by_nix && (wanted.is_empty() || t.file.is_some() || t.expr.is_some()) {
        let r = eval_target(&ev, cli, &t).and_then(|v| collect_drvs(&ev, cli, &v, &mut wanted));
        r.map_err(|e| e.to_string())?;
    }
    let ca = cli
        .settings
        .experimental_features
        .contains("ca-derivations");
    // The outputs a build of the derivations produces, on a store that
    // builds; a store only reading the build trace works them out below.
    let mut trace = BuildTrace::default();
    let built = if !ca || ev.store.can_build() || cli.remote.is_some() {
        let outputs: Wanted = wanted.iter().collect();
        match &cli.remote {
            Some(u) => {
                let mut s = remote::Session::open(u)?;
                let r = s.realise(&ev.store, &outputs, &build_options(cli))?;
                // A daemon keeps the build trace in the store it serves,
                // which evaluation here does not hold.
                trace.trace = Store::trace_store(&s.store_dir()?)?;
                r
            }
            None => ev.store.realise_outputs(&outputs, &build_options(cli))?,
        }
    } else {
        BTreeMap::new()
    };
    // What the store holds of the build: its trace, or what it built.
    let built_paths = (!built.is_empty()).then_some(&built);
    if ca {
        for (d, o) in &wanted {
            // The trace is what the command reports, so it is asked for
            // every output: a build that just ran registers the entry the
            // opaque path alone would hide.
            let traced = trace.query(&ev.store, d, o)?;
            let path = match built.get(d).and_then(|m| m.get(o)) {
                Some(p) => p.clone(),
                None => {
                    let drv = ev.store.read_derivation(d)?;
                    ev.store
                        .output_path(d, &drv, o)?
                        .or(traced)
                        .ok_or_else(|| {
                            format!(
                                "cannot operate on output '{o}' of the unbuilt derivation '{}'",
                                ev.store.dir.print(d)
                            )
                        })?
                }
            };
            if trace.entries.is_empty()
                && built_paths.is_none()
                && trace
                    .trace_store(&ev.store)
                    .query_output_realisation(d, o)?
                    .is_none()
            {
                return Err(format!(
                    "cannot operate on output '{o}' of the unbuilt derivation '{}'",
                    ev.store.dir.print(d)
                ));
            }
            opaque.insert(path);
        }
    }
    if recursive {
        opaque = installable::View::open(cli)?.closure(opaque)?;
    }
    let mut out = std::io::stdout().lock();
    let json_out = as_json || t.flags.contains("--json");
    if !ca {
        let mut json = Vec::new();
        for (d, o) in &wanted {
            let path = output_of(&ev.store, &built, d, o)?;
            json.push(serde_json::json!({ "opaquePath": ev.store.dir.print(path) }));
            if !json_out {
                writeln!(out, "{}", ev.store.dir.print(path)).ok();
            }
        }
        if json_out {
            writeln!(
                out,
                "{}",
                json_pretty.render(&serde_json::Value::Array(json))
            )
            .ok();
        }
        return Ok(());
    }
    // As Nix 2.35: the build trace entries that resolving each output
    // takes, keyed by resolved derivation path, then the output paths.
    if json_out {
        let mut json: Vec<serde_json::Value> = trace
            .entries
            .iter()
            .map(|((d, o), r)| {
                serde_json::json!({
                    "key": { "drvPath": d.base_name(), "outputName": o },
                    "value": {
                        "outPath": r.out_path.base_name(),
                        "signatures": r.signatures.iter().map(|s| signature_json(s)).collect::<Vec<_>>(),
                    },
                })
            })
            .collect();
        json.extend(
            opaque
                .iter()
                .map(|p| serde_json::json!({ "opaquePath": ev.store.dir.print(p) })),
        );
        writeln!(out, "{}", serde_json::Value::Array(json)).ok();
    } else {
        for ((d, o), r) in &trace.entries {
            writeln!(
                out,
                "{}^{o} {}",
                d.base_name(),
                ev.store.dir.print(&r.out_path)
            )
            .ok();
        }
        for p in &opaque {
            writeln!(out, "{}", ev.store.dir.print(p)).ok();
        }
    }
    Ok(())
}

fn output_of<'a>(
    store: &Store,
    built: &'a BTreeMap<StorePath, BTreeMap<String, StorePath>>,
    d: &StorePath,
    o: &str,
) -> Result<&'a StorePath, String> {
    built[d]
        .get(o)
        .ok_or_else(|| format!("derivation '{}' has no output '{o}'", store.dir.print(d)))
}

/// A signature `name:base64` as Nix 2.35 writes it in JSON.
fn signature_json(s: &str) -> serde_json::Value {
    match s.split_once(':') {
        Some((k, sig)) => serde_json::json!({ "keyName": k, "sig": sig }),
        None => serde_json::Value::String(s.into()),
    }
}

/// The build trace entries of Nix 2.35 that a query of derivation outputs
/// visits: cells of the build trace, keyed by the derivation path after
/// resolving and the output name.
#[derive(Default)]
struct BuildTrace {
    entries: BTreeMap<(StorePath, String), cranix_store::realisation::Realisation>,
    /// Output paths of derivations, by derivation and output, with the
    /// cells on the way; `None` for an output that is not realised.
    resolved: BTreeMap<(StorePath, String), Option<StorePath>>,
    resolved_paths: BTreeMap<StorePath, StorePath>,
    /// The build trace when the store being queried is a remote one that
    /// keeps it locally.
    trace: Option<Store>,
}

impl BuildTrace {
    /// `store`'s build trace, or the one where the remote store keeps it.
    fn trace_store<'a>(&'a self, store: &'a Store) -> &'a Store {
        self.trace.as_ref().unwrap_or(store)
    }

    /// The path of output `o` of `d`, recording the cells on the way. As in
    /// Nix, the entry is looked up for the path the build trace names,
    /// which resolving `d` on the way records.
    fn query(
        &mut self,
        store: &Store,
        d: &StorePath,
        o: &str,
    ) -> Result<Option<StorePath>, String> {
        let drv = store.read_derivation(d)?;
        let out = drv.outputs.get(o).ok_or_else(|| {
            format!(
                "derivation '{}' does not have an output named '{o}'",
                store.dir.print(d)
            )
        })?;
        if let Some(p) = &out.path {
            return Ok(Some(p.clone()));
        }
        let resolved = self.resolved_path(store, d, &drv)?;
        if let Some(p) = self.resolved.get(&(resolved.clone(), o.to_string())) {
            return Ok(p.clone());
        }
        let direct = self
            .trace_store(store)
            .query_output_realisation(&resolved, o)?;
        let p = direct.as_ref().map(|r| r.out_path.clone());
        if let Some(r) = direct {
            self.entries.insert((resolved.clone(), o.to_string()), r);
        }
        self.resolved.insert((resolved, o.to_string()), p.clone());
        Ok(p)
    }

    /// The store path of `drv` resolved, which keys its build trace.
    fn resolved_path(
        &mut self,
        store: &Store,
        d: &StorePath,
        drv: &cranix_core::Derivation,
    ) -> Result<StorePath, String> {
        if let Some(p) = self.resolved_paths.get(d) {
            return Ok(p.clone());
        }
        let p = if drv.input_drvs.is_empty() {
            d.clone()
        } else {
            let mut inputs = BTreeMap::new();
            for (i, outs) in &drv.input_drvs {
                for o in outs {
                    // A derivation resolves to what its inputs realise; an
                    // input that is not built yet leaves it unresolved.
                    let p = self.query(store, i, o)?;
                    if let Some(p) = p {
                        inputs.insert((i.clone(), o.clone()), p);
                    }
                }
            }
            let r = match drv.resolve(&store.dir, &inputs) {
                Ok(r) => r,
                Err(_) => return Ok(d.clone()),
            };
            let text = r.to_aterm(&store.dir);
            store.dir.make_text_path(
                &format!("{}.drv", r.name),
                &cranix_core::hash::Hash::sha256(text.as_bytes()),
                &r.references(),
            )?
        };
        self.resolved_paths.insert(d.clone(), p.clone());
        Ok(p)
    }
}

/// Parses a `--mode` argument: `flat`, `nar` or `git` (which needs the
/// `git-hashing` experimental feature).
fn parse_ingestion(cli: &Cli, m: Option<&String>) -> Result<FileIngestion, String> {
    match m.map(String::as_str) {
        Some("flat") => Ok(FileIngestion::Flat),
        Some("nar") => Ok(FileIngestion::Recursive),
        Some("git") => {
            if !cli.settings.experimental_features.contains("git-hashing") {
                return Err("experimental Nix feature 'git-hashing' is disabled; add '--extra-experimental-features git-hashing' to enable it".into());
            }
            Ok(FileIngestion::Git)
        }
        Some(m) => Err(format!(
            "Unknown file ingestion method '{m}', expect `flat`, `nar`, or `git`"
        )),
        None => Err("--mode requires an argument".into()),
    }
}

fn cmd_hash(cli: &Cli, args: &[String]) -> Result<(), String> {
    let format = |f: Option<&String>| match f.map(String::as_str) {
        Some("base16") => Ok(Encoding::Base16),
        Some("nix32") => Ok(Encoding::Nix32),
        Some("base32") => {
            cranix_fetchers::warn("\"base32\" is a deprecated alias for hash format \"nix32\".");
            Ok(Encoding::Nix32)
        }
        Some("base64") => Ok(Encoding::Base64),
        Some("sri") => Ok(Encoding::Sri),
        Some(f) => Err(format!(
            "unknown hash format '{f}', expect 'base16', 'base32', 'base64', or 'sri'"
        )),
        None => Err("a hash format is base16, nix32, base64 or sri".to_string()),
    };
    let mut algo = None;
    let mut ingestion = FileIngestion::Recursive;
    let mut enc = Encoding::Sri;
    let mut from = None;
    let mut truncate = false;
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--" => pos.extend(it.by_ref().cloned()),
            "--type" | "--algo" | "--hash-algo" => {
                let name = it.next().ok_or(format!("{a} requires an argument"))?;
                algo = Some(HashAlgo::parse(name)?);
            }
            "--mode" => ingestion = parse_ingestion(cli, it.next())?,
            "--base16" => enc = Encoding::Base16,
            "--base32" | "--nix32" => enc = Encoding::Nix32,
            "--base64" => enc = Encoding::Base64,
            "--sri" => enc = Encoding::Sri,
            "--to" | "--format" => enc = format(it.next())?,
            "--from" => from = Some(format(it.next())?),
            "--truncate" => truncate = true,
            f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
            p => pos.push(p.to_string()),
        }
    }
    let (mode, items) = pos.split_first().ok_or("hash: missing mode")?;
    let mut mode = mode.as_str();
    // The conversions by the names before `convert`.
    if let Some(to @ ("base16" | "base32" | "base64" | "sri")) = mode.strip_prefix("to-") {
        // `nix-hash` has these conversions too.
        if matches!(multicall::program(), None | Some("nix")) {
            cranix_fetchers::warn(
                "The old format conversion subcommands of `nix hash` were deprecated in favor of `nix hash convert`.",
            );
        }
        let to = if to == "base32" { "nix32" } else { to };
        enc = format(Some(&to.to_string()))?;
        mode = "convert";
    }
    let of = algo.unwrap_or(HashAlgo::Sha256);
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("opening file \"{p}\": {e}"));
    for it in items {
        let h = match mode {
            "path" => match ingestion {
                FileIngestion::Recursive => {
                    let mut sink = HashSink::new(of);
                    nar::dump(Path::new(it), &mut sink).map_err(|e| format!("{it}: {e}"))?;
                    sink.finish().0
                }
                FileIngestion::Flat => Hash::digest(of, &read(it)?),
                FileIngestion::Git => {
                    if !matches!(of, HashAlgo::Sha1 | HashAlgo::Sha256) {
                        return Err(format!(
                            "Git file ingestion must use SHA-1 or SHA-256 hash, but instead using: {of}"
                        ));
                    }
                    cranix_core::git::dump_hash(Path::new(it), of)
                        .map_err(|e| format!("{it}: {e}"))?
                        .1
                }
            },
            "file" => Hash::digest(of, &read(it)?),
            "convert" => {
                let h = Hash::parse(it, algo)?;
                if let Some(from) = from {
                    let given = [
                        (Encoding::Base16, "base16"),
                        (Encoding::Nix32, "nix32"),
                        (Encoding::Base64, "base64"),
                        (Encoding::Sri, "sri"),
                    ];
                    let name = |of| given.iter().find(|(e, _)| *e == of).map_or("", |(_, n)| n);
                    let bare = it.rsplit(':').next().unwrap_or(it);
                    let given = given.iter().find(|(e, _)| h.encode(*e, false) == bare);
                    let given = given.map_or(Encoding::Sri, |(e, _)| *e);
                    if given != from {
                        return Err(format!(
                            "input hash '{it}' has format '{}', but '--from {}' was specified",
                            name(given),
                            name(from)
                        ));
                    }
                }
                h
            }
            m => return Err(format!("unknown hash mode '{m}'")),
        };
        if truncate && h.as_bytes().len() > 20 {
            let short = cranix_core::hash::compress(h.as_bytes(), 20);
            let base64 = || cranix_core::hash::base64_encode(&short);
            let text = match enc {
                Encoding::Base16 => cranix_core::hash::hex_encode(&short),
                Encoding::Nix32 => cranix_core::base32::encode(&short),
                Encoding::Base64 => base64(),
                Encoding::Sri => format!("{}-{}", h.algo, base64()),
            };
            println!("{text}");
        } else {
            println!("{}", h.encode(enc, false));
        }
    }
    Ok(())
}

/// The daemon that serves `store`, when this is the system store (root's
/// `nix-*` commands name it with `--store /nix`) and a daemon listens on
/// its socket.
fn daemon_of(cli: &Cli, store: &Store) -> Option<cranix_daemon::client::StoreUri> {
    if cli.remote.is_some()
        || store.dir.as_str() != "/nix/store"
        || store.real_dir() != Path::new("/nix/store")
    {
        return None;
    }
    let uri = cranix_daemon::client::StoreUri::parse("daemon")?;
    std::os::unix::net::UnixStream::connect(cranix_daemon::client::default_socket()).ok()?;
    Some(uri)
}

fn cmd_store(cli: &Cli, args: &[String], json_pretty: &JsonPretty) -> Result<(), String> {
    // The garbage is the daemon's, where the store opened below only holds
    // what was evaluated.
    if args.first().map(String::as_str) == Some("gc")
        && cli.store.is_none()
        && cli.remote.is_none()
        && let Auto::Daemon(u) = pick_auto()?
    {
        let cli = Cli {
            remote: Some(u),
            ..cli.clone()
        };
        return cmd_store(&cli, args, json_pretty);
    }
    if args.first().map(String::as_str) == Some("path-info") {
        return path_info::cmd_path_info(cli, &args[1..], json_pretty);
    }
    if matches!(args.first().map(String::as_str), Some("ping" | "info")) {
        if args[0] == "ping" {
            eprintln!("warning: 'ping' is a deprecated alias for 'info'");
        }
        return cmd_store_info(cli, &args[1..], json_pretty);
    }
    if args.first().map(String::as_str) == Some("roots-daemon") {
        return cmd_roots_daemon(cli);
    }
    // The old names of `store add`, without a deprecation warning, as in
    // Nix: `add-file` ingests the file itself, not as a NAR.
    match args.first().map(String::as_str) {
        Some("add-path") => {
            return cmd_store(
                cli,
                &[&["add".to_string()], &args[1..]].concat(),
                json_pretty,
            );
        }
        Some("add-file") => {
            let flat = ["add", "--mode", "flat"].map(String::from);
            return cmd_store(cli, &[&flat[..], &args[1..]].concat(), json_pretty);
        }
        _ => {}
    }
    // Nix 2.35's name for `nix realisation`.
    if args.first().map(String::as_str) == Some("build-trace") {
        return cmd_realisation(cli, &args[1..], json_pretty);
    }
    if args.first().map(String::as_str) == Some("add-root") {
        // Registers existing links as GC roots of the store, as Nix's
        // `--add-root` does for the links it creates.
        let links = args[1..].iter().map(Path::new);
        match &cli.remote {
            Some(u) => {
                let mut sess = remote::Session::open(u)?;
                for l in links {
                    sess.add_indirect_root(l)?;
                }
            }
            None => {
                let store = open_local_store(cli)?;
                for l in links {
                    store.add_indirect_root(l)?;
                }
            }
        }
        return Ok(());
    }
    if args.first().map(String::as_str) == Some("delete") {
        return cmd_store_delete(cli, &args[1..]);
    }
    // Without a path `ls` lists the valid ones, which is cranix's own.
    if args.first().map(String::as_str) == Some("ls") && args.len() > 1 {
        return objects::cmd_store_ls(cli, &args[1..]);
    }
    match args.first().map(String::as_str) {
        Some("repair") => return check_cmd::cmd_repair(cli, &args[1..]),
        Some("verify") => return store_paths::cmd_verify(cli, &args[1..]),
        Some("copy-sigs") => return store_paths::cmd_copy_sigs(cli, &args[1..]),
        Some("sign") => return store_paths::cmd_sign(cli, &args[1..]),
        Some("dump-path") => return store_paths::cmd_dump_path(cli, &args[1..]),
        Some("make-content-addressed") => {
            return store_paths::cmd_make_content_addressed(cli, &args[1..], json_pretty);
        }
        Some("copy-log") => return logs_cmd::cmd_copy_log(cli, &args[1..]),
        _ => {}
    }
    if matches!(
        args.first().map(String::as_str),
        Some("cat" | "path-from-hash-part")
    ) {
        return cmd_store_object(cli, args);
    }
    if args.first().map(String::as_str) == Some("optimise") {
        if let Some(a) = args.get(1) {
            return Err(if a.starts_with('-') {
                format!("unrecognised flag '{a}'")
            } else {
                format!("unexpected argument '{a}'")
            });
        }
        return match &cli.remote {
            Some(u) => remote::Session::open(u)?.optimise_store(),
            None => {
                eprintln!("{}", open_local_store(cli)?.optimise_store()?);
                Ok(())
            }
        };
    }
    if args.first().map(String::as_str) == Some("diff-closures") {
        return cmd_diff_closures(cli, &args[1..]);
    }
    if args.first().map(String::as_str) == Some("prefetch-file") {
        return prefetch_cmd::cmd_prefetch_file(cli, &args[1..], json_pretty);
    }
    let store = open_store(cli)?;
    let parse = |s: &String| parse_store_path(&store.dir, s);
    let mut out = std::io::stdout().lock();
    match args.first().map(String::as_str) {
        Some("ensure") => {
            // Substitutes the paths that are not valid yet, as
            // `nix-store --realise` does for paths that are no derivations.
            let paths = args[1..].iter().map(parse);
            let paths = paths.collect::<Result<Vec<_>, _>>()?;
            return remote::fetch(&store, cli, &paths, None).map(|_| ());
        }
        Some("read-log") => {
            // The log of the derivation, or of the path's deriver.
            for a in &args[1..] {
                let p = parse(a)?;
                let drv = if p.name().ends_with(".drv") {
                    p
                } else {
                    store.query_info(&p)?.and_then(|i| i.deriver).unwrap_or(p)
                };
                let text = logs_cmd::local_log(&store, &drv).ok_or_else(|| {
                    format!(
                        "build log of derivation '{}' is not available",
                        store.dir.print(&drv)
                    )
                })?;
                out.write_all(&text).map_err(|e| e.to_string())?;
            }
            return Ok(());
        }
        Some("add") => {
            let mut mode = FileIngestion::Recursive;
            let mut text = false;
            let mut algo = HashAlgo::Sha256;
            let mut name_opt = None;
            let mut dry_run = false;
            let mut paths = Vec::new();
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--mode" => {
                        let m = it.next();
                        text = m.is_some_and(|m| m == "text");
                        if !text {
                            mode = parse_ingestion(cli, m)?;
                        }
                    }
                    "--hash-algo" => {
                        algo =
                            HashAlgo::parse(it.next().ok_or("--hash-algo requires an argument")?)?
                    }
                    "-n" | "--name" => {
                        name_opt = Some(it.next().ok_or("--name requires an argument")?.clone())
                    }
                    "--dry-run" => dry_run = true,
                    p => paths.push(p.to_string()),
                }
            }
            if mode == FileIngestion::Git && !matches!(algo, HashAlgo::Sha1 | HashAlgo::Sha256) {
                return Err(format!(
                    "Git file ingestion must use SHA-1 or SHA-256 hash, but instead using: {algo}"
                ));
            }
            for p in &paths {
                let path = Path::new(p);
                let name = name_opt.clone().unwrap_or_else(|| {
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or("source".into())
                });
                let flat = text || mode == FileIngestion::Flat;
                if flat && !path.is_file() {
                    return Err(format!("'{p}' is not a regular file"));
                }
                let sp = match text {
                    true => {
                        if algo != HashAlgo::Sha256 {
                            return Err(format!(
                                "text-ingestion requires the hash algorithm sha256, not {algo}"
                            ));
                        }
                        let text =
                            std::fs::read(path).map_err(|e| format!("reading '{p}': {e}"))?;
                        if dry_run {
                            let hash = Hash::sha256(&text);
                            store.dir.make_text_path(&name, &hash, &BTreeSet::new())?
                        } else {
                            store.add_text(&name, &text, &BTreeSet::new())?
                        }
                    }
                    false if dry_run => store.path_of_fixed(path, &name, mode, algo)?,
                    false => store.add_fixed(path, &name, mode, algo)?,
                };
                // With a daemon store the path belongs in the daemon's.
                if let Some(u) = cli.remote.as_ref().filter(|_| !dry_run) {
                    remote::Session::open(u)?.copy_closure(&store, std::slice::from_ref(&sp))?;
                }
                writeln!(out, "{}", store.dir.print(&sp)).ok();
            }
        }
        Some("load-db") => return cmd_load_db(&store),
        Some("dump-db") => {
            return cmd_dump_db(
                &store,
                args[1..].iter().map(parse).collect::<Result<_, _>>()?,
            );
        }
        Some("closure") => {
            let roots: Vec<StorePath> = args[1..].iter().map(parse).collect::<Result<_, _>>()?;
            if let Some(p) = roots.iter().find(|p| !store.is_valid(p)) {
                return Err(format!("path '{}' is not valid", store.dir.print(p)));
            }
            for p in store.closure(roots)? {
                writeln!(out, "{}", store.dir.print(&p)).ok();
            }
        }
        Some("ls") => {
            for p in store.valid_paths()? {
                writeln!(out, "{}", store.dir.print(&p)).ok();
            }
        }
        Some("gc") => cmd_store_gc(cli, &store, &args[1..])?,
        _ => return Err("usage: cranix store add|path-info|sign|closure|ls|verify|gc".into()),
    }
    Ok(())
}

/// `store gc`: deletes the garbage, or prints what `nix-store --gc` prints
/// with the same options.
fn cmd_store_gc(cli: &Cli, store: &Store, args: &[String]) -> Result<(), String> {
    let mut max = None;
    let mut print = None;
    let mut dry = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--dry-run" => dry = true,
            _ if multicall::is_verbosity(a) || multicall::is_unused_here(a) => {}
            "--max" => {
                let n = it
                    .next()
                    .ok_or("flag '--max' requires 1 argument(s), but only 0 were given")?;
                max = Some(parse_amount(n)?);
            }
            "--print-roots" | "--print-live" | "--print-dead" => print = Some(a.as_str()),
            f if f.starts_with('-') => {
                return Err(format!("unrecognised flag '{f}'"));
            }
            f => {
                return Err(format!("unexpected argument '{f}'"));
            }
        }
    }
    if print.is_some() && max.is_some() {
        return Err(
            "option --max-freed cannot be combined with --print-live, --print-dead, or --print-roots"
                .into(),
        );
    }
    if dry && max.is_some() {
        return Err(wrong_usage(
            "options --max and --dry-run cannot be combined",
        ));
    }
    match print {
        Some("--print-roots") => {
            let roots: BTreeSet<(String, String)> = match &cli.remote {
                Some(uri) => cranix_daemon::client::Connection::open(uri)?
                    .find_roots()?
                    .into_iter()
                    .map(|(link, p)| (link, store.dir.print(&p)))
                    .collect(),
                None => store
                    .list_roots()?
                    .into_iter()
                    .map(|(link, p)| (link.to_string_lossy().into_owned(), store.dir.print(&p)))
                    .collect(),
            };
            for (link, p) in roots {
                let link = link.replace('\\', "\\\\").replace('"', "\\\"");
                println!("\"{link}\" -> {p}");
            }
        }
        Some(which) => {
            let action = match which {
                "--print-live" => GcAction::ReturnLive,
                _ => GcAction::ReturnDead,
            };
            for p in collect_garbage(cli, store, action, u64::MAX)?.0 {
                println!("{p}");
            }
        }
        None if dry => {
            let (dead, _) = collect_garbage(cli, store, GcAction::ReturnDead, u64::MAX)?;
            println!("{} store paths would be deleted", dead.len());
        }
        None => {
            let max = max.unwrap_or(u64::MAX);
            let (dead, freed) = collect_garbage(cli, store, GcAction::DeleteDead, max)?;
            // After the paths, as Nix prints it.
            print_savings(match &cli.remote {
                Some(uri) => optimise::hard_link_savings(Path::new(uri.store_dir().as_str())),
                None => store.hard_link_savings(),
            });
            println!(
                "{} store paths deleted, {} freed",
                dead.len(),
                human_size(freed)
            );
        }
    }
    Ok(())
}

/// A number of bytes with an optional unit prefix (`K`, `M`, `G` or `T`), as
/// Nix reads it: a negative one counts as none.
pub(crate) fn parse_amount(s: &str) -> Result<u64, String> {
    let (digits, shift) = match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => {
            let shift = match c.to_ascii_uppercase() {
                'K' => 10,
                'M' => 20,
                'G' => 30,
                'T' => 40,
                c => return Err(format!("invalid unit specifier '{c}'")),
            };
            (&s[..i], shift)
        }
        _ => (s, 0),
    };
    let n: i64 = digits
        .parse()
        .map_err(|_| format!("'{s}' is not an integer"))?;
    Ok((n.max(0) as u64).saturating_mul(1 << shift))
}

/// Runs the collector of the store, through its daemon when `--store`
/// names one, with the progress Nix prints: what it determines, what it
/// deletes, and how many paths that is.
fn collect_garbage(
    cli: &Cli,
    store: &Store,
    action: GcAction,
    max_freed: u64,
) -> Result<(Vec<String>, u64), String> {
    eprintln!("finding garbage collector roots...");
    let deleting = action == GcAction::DeleteDead;
    if !deleting {
        eprintln!("determining live/dead paths...");
    }
    // With a daemon's `--store`, `store` is only the local evaluation
    // store; the daemon's store is the one to collect.
    let collect = |uri: Option<&cranix_daemon::client::StoreUri>| match uri {
        // To a daemon of an older cranix 0 is no limit.
        Some(_) if deleting && max_freed == 0 => Ok((Vec::new(), 0)),
        Some(uri) => {
            let number = match action {
                GcAction::ReturnLive => 0,
                GcAction::ReturnDead => 1,
                _ => 2,
            };
            cranix_daemon::client::Connection::open(uri)?.collect_garbage(
                number,
                &BTreeSet::new(),
                max_freed,
            )
        }
        None => store.collect(action, max_freed).map(|(paths, freed)| {
            (
                paths.iter().map(|p| store.dir.print(p)).collect::<Vec<_>>(),
                freed,
            )
        }),
    };
    let r = match &cli.remote {
        Some(uri) => collect(Some(uri)),
        // A daemon serving this store keeps it open: it collects instead,
        // counting its clients' temporary roots as live.
        None => collect(None).or_else(|e| match daemon_of(cli, store) {
            Some(uri) => collect(Some(&uri)),
            None => Err(e),
        }),
    };
    let (paths, freed) = r?;
    if deleting {
        progress_deleted(&paths, freed, max_freed);
    }
    Ok((paths, freed))
}

/// Says what hard links save, which is less than nothing where the directory
/// of links takes more.
fn print_savings(bytes: i64) {
    let saved = optimise::show_signed_bytes(bytes);
    eprintln!("note: hard linking is currently saving {saved}");
}

/// The paths a collection deleted, as Nix prints them, and whether it
/// stopped at `max_freed` bytes.
fn progress_deleted<P: std::fmt::Display>(dead: &[P], freed: u64, max_freed: u64) {
    if max_freed > 0 {
        eprintln!("deleting garbage...");
    }
    for p in dead {
        eprintln!("deleting '{p}'");
    }
    if max_freed > 0 && freed > max_freed {
        eprintln!("deleted more than {max_freed} bytes; stopping");
    }
    eprintln!("deleting unused links...");
}

/// `nix store delete`: the paths given, or the dead ones among their
/// closures with `--recursive --skip-alive`, as Nix 2.35.
fn cmd_store_delete(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut skip_alive = false;
    let mut also_referrers = false;
    let mut ignore_liveness = false;
    let mut args = args.to_vec();
    let mut of = store_paths::Operands::new(&mut args, false)?;
    for a in &args {
        match a.as_str() {
            "--skip-alive" | "--skip-live" => skip_alive = true,
            "--also-referrers" => also_referrers = true,
            "--ignore-liveness" => ignore_liveness = true,
            _ => of.accept(a)?,
        }
    }
    of.complete()?;
    // The collector follows references itself.
    let recursive = std::mem::take(&mut of.recursive);
    let mut target = match cli.remote.clone().or_else(|| match cli.store {
        None => auto_daemon(),
        Some(_) => None,
    }) {
        Some(u) => Collected::Daemon(
            Box::new(cranix_daemon::client::Connection::open(&u)?),
            u.store_dir(),
        ),
        None => Collected::Local(Box::new(open_store(cli)?)),
    };
    if ignore_liveness && matches!(target, Collected::Daemon(..)) {
        return Err("you are not allowed to ignore liveness".into());
    }
    let dir = target.dir().clone();
    let roots: BTreeSet<StorePath> = match of.is_plain(&dir) && !of.all && !of.derivation {
        true => (of.specs.iter())
            .map(|p| parse_store_path(&dir, p))
            .collect::<Result<_, _>>()?,
        false => of.paths(cli)?.1.into_iter().collect(),
    };
    // What is asked for with its references has to be there.
    let mut view = installable::View::open(cli)?;
    if recursive && let Some(p) = view.missing(&roots)? {
        return Err(format!("path '{}' is not valid", dir.print(&p)));
    }
    drop(view);
    let requested = match recursive {
        true => target.closed_over(roots, false)?,
        false => roots,
    };
    // Without `--skip-alive`, a referrer that is alive fails the deletion.
    let requested = match also_referrers && !skip_alive {
        true => target.closed_over(requested, true)?,
        false => requested,
    };
    let (action, what) = match (skip_alive, also_referrers) {
        (false, _) if ignore_liveness => (GcAction::DeleteDespiteRoots, "deleting specified paths"),
        (false, _) => (GcAction::DeleteSpecific, "deleting specified paths"),
        (true, false) => (
            GcAction::DeleteDeadWithin,
            "deleting garbage within specified paths",
        ),
        (true, true) => (
            GcAction::DeleteDeadWithinWithReferrers,
            "deleting garbage within specified paths",
        ),
    };
    eprintln!("finding garbage collector roots...");
    eprintln!("{what}...");
    // Nix counts what is gone whether or not the deletion failed.
    let (dead, freed) = target.delete(action, &requested).inspect_err(|_| {
        println!("0 store paths deleted, {} freed", human_size(0));
    })?;
    for p in &dead {
        eprintln!("deleting '{p}'");
    }
    eprintln!("deleting unused links...");
    print_savings(match &target {
        Collected::Local(s) => s.hard_link_savings(),
        Collected::Daemon(_, dir) => optimise::hard_link_savings(Path::new(dir.as_str())),
    });
    println!(
        "{} store paths deleted, {} freed",
        dead.len(),
        human_size(freed)
    );
    Ok(())
}

/// The store that `store delete` deletes from.
enum Collected {
    Local(Box<Store>),
    Daemon(Box<cranix_daemon::client::Connection>, StoreDir),
}

impl Collected {
    fn dir(&self) -> &StoreDir {
        match self {
            Collected::Local(s) => &s.dir,
            Collected::Daemon(_, dir) => dir,
        }
    }

    /// `paths` with the valid paths they refer to, or with those that refer
    /// to them.
    fn closed_over(
        &mut self,
        paths: BTreeSet<StorePath>,
        referrers: bool,
    ) -> Result<BTreeSet<StorePath>, String> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<StorePath> = paths.into_iter().collect();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) {
                continue;
            }
            match (&mut *self, referrers) {
                (Collected::Local(s), true) => todo.extend(s.referring_paths(&p)?),
                (Collected::Daemon(c, _), true) => todo.extend(c.query_referrers(&p)?),
                (Collected::Local(s), false) => {
                    todo.extend(s.references(&p)?);
                }
                (Collected::Daemon(c, _), false) => {
                    todo.extend(
                        c.query_path_info(&p)?
                            .into_iter()
                            .flat_map(|i| i.references),
                    );
                }
            }
        }
        Ok(seen)
    }

    /// The paths that were deleted, and the bytes that freed.
    fn delete(
        &mut self,
        action: GcAction,
        paths: &BTreeSet<StorePath>,
    ) -> Result<(Vec<String>, u64), String> {
        match self {
            Collected::Local(s) => {
                let (dead, freed) =
                    s.collect_garbage_with(action, paths, &BTreeSet::new(), u64::MAX)?;
                Ok((dead.iter().map(|p| s.dir.print(p)).collect(), freed))
            }
            Collected::Daemon(c, _) => c.collect_garbage(
                match action {
                    GcAction::DeleteSpecific => 3,
                    GcAction::DeleteDeadWithin => 4,
                    _ => 5,
                },
                paths,
                u64::MAX,
            ),
        }
    }
}

/// Bytes as Nix prints them: `1024.0 KiB`, `4.8 MiB`.
pub fn human_size(n: u64) -> String {
    cranix_core::units::human_size(n)
}

/// Parses a store path given in full, as a base name, or as a symlink into
/// the store such as `result`.
fn parse_store_path(dir: &cranix_core::StoreDir, s: &str) -> Result<StorePath, String> {
    let target = match std::fs::read_link(s) {
        Ok(t) if !dir.is_in_store(s) => t.to_string_lossy().into_owned(),
        _ => s.to_string(),
    };
    // A store path may be given as one of Nix's chroot stores keeps it:
    // under the root that holds `nix/store`, whose logical directory is
    // `dir`.
    let target = match dir.to_store_path(&target) {
        None if !dir.is_in_store(&target) => match target.split_once("/nix/store/") {
            Some((root, base)) if !base.contains('/') && !root.is_empty() => {
                format!("{}/{}", dir.as_str(), base)
            }
            _ => target,
        },
        _ => target,
    };
    match dir.to_store_path(&target) {
        Some((p, _)) => Ok(p),
        // The commands of Nix that take store paths alone.
        None if multicall::program().is_some_and(|p| p.starts_with("nix-")) => {
            let path = Path::new(&cwd()).join(s);
            Err(format!("path {path:?} is not in the Nix store"))
        }
        None if s.starts_with('/') => Err(match multicall::program() {
            Some(_) => format!("path \"{s}\" is not in the Nix store"),
            None => format!("path '{s}' is not in the Nix store"),
        }),
        None => StorePath::from_base_name(&target),
    }
}

/// Whether this user may add and remove entries of `dir`.
fn is_writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(dir) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `dir` is a string that ends with a zero byte.
    unsafe { libc::access(dir.as_ptr(), libc::W_OK) == 0 }
}

/// `nix store roots-daemon`: serves the runtime roots of the local store
/// on `gc-roots-socket/socket` in Nix's state directory, or the socket
/// systemd passes, to a collector with `use-roots-daemon` that cannot read
/// `/proc` itself. Each client gets the store paths NUL-terminated.
fn cmd_roots_daemon(cli: &Cli) -> Result<(), String> {
    if !cli
        .settings
        .experimental_features
        .contains("local-overlay-store")
    {
        return Err("experimental Nix feature 'local-overlay-store' is disabled; add '--extra-experimental-features local-overlay-store' to enable it".into());
    }
    if let Some(u) = &cli.remote {
        return Err(format!(
            "Roots daemon only functions with a local store, not '{u}'"
        ));
    }
    if let Some(u) = store_url(cli) {
        return Err(format!(
            "Roots daemon only functions with a local store, not '{}'",
            redact_url(&u)
        ));
    }
    // As Nix's, it only needs the store's location: the store is not
    // opened, which as root would create state the daemon (perhaps an
    // unprivileged user) must own, and whose lock holds off the collector.
    let (dir, socket) = local_store_layout(cli)?;
    let listener = cranix_daemon::server::listen(&socket)?;
    for client in listener.incoming() {
        match client {
            Ok(c) => {
                let dir = dir.clone();
                std::thread::spawn(move || {
                    if let Err(e) = cranix_store::runtime_roots::answer(&dir, c) {
                        eprintln!("answering a roots daemon client: {e}");
                    }
                });
            }
            Err(e) => eprintln!("accepting connection: {e}"),
        }
    }
    Ok(())
}

/// The store directory of the local store the command line names and
/// the socket of its roots daemon in Nix's state directory, as
/// [`open_local_store`] would open them.
fn local_store_layout(cli: &Cli) -> Result<(StoreDir, PathBuf), String> {
    let socket = "gc-roots-socket/socket";
    Ok(match &cli.store {
        Some(d) => match d.to_str().map_or(Ok(None), local_url::parse)? {
            Some(params) => {
                let state = match (params.get("state"), params.get("root")) {
                    (Some(state), _) => PathBuf::from(state),
                    (_, Some(root)) => Path::new(root).join("nix/var/nix"),
                    _ => profiles::nix_state_dir(),
                };
                (StoreDir::default(), state.join(socket))
            }
            None => {
                let real = d.join("store");
                let real = real.canonicalize().unwrap_or(real);
                let state = d.join("var/nix").join(socket);
                (StoreDir::new(real.to_string_lossy().into_owned()), state)
            }
        },
        None => (
            StoreDir::default(),
            default_root().join("nix/var/nix").join(socket),
        ),
    })
}

/// What `store diff-closures` needs to know of a path: the paths it refers
/// to and its size.
type PathLookup<'a> = dyn FnMut(&StorePath) -> Result<Option<(Vec<StorePath>, u64)>, String> + 'a;

/// The packages of a closure: name, then version, then the paths and their
/// sizes, where the name is that of the store path without its output name
/// and version.
fn closure_packages(
    lookup: &mut PathLookup<'_>,
    dir: &cranix_core::StoreDir,
    root: &StorePath,
) -> Result<BTreeMap<String, BTreeMap<String, Vec<u64>>>, String> {
    // The output name is stripped, though it cannot be told from a
    // version suffix such as "unstable".
    static OUTPUT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let output = OUTPUT.get_or_init(|| regex::Regex::new(r"^(.*)-([a-z]+|lib32|lib64)$").unwrap());
    let mut groups: BTreeMap<String, BTreeMap<String, Vec<u64>>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut todo = vec![root.clone()];
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        let (refs, size) = lookup(&p)?.ok_or_else(|| {
            if p == *root {
                format!(
                    "path '{}' is required, but there is no substituter that can build it",
                    dir.print(&p)
                )
            } else {
                format!("path '{}' is not valid", dir.print(&p))
            }
        })?;
        todo.extend(refs);
        let full = p.name().to_string();
        let name = match output.captures(&full) {
            Some(c) => c[1].to_string(),
            None => full,
        };
        let b = name.as_bytes();
        let split = (0..b.len())
            .find(|&i| b[i] == b'-' && b.get(i + 1).is_some_and(|c| !c.is_ascii_alphabetic()));
        let (n, v) = match split {
            Some(i) => (&name[..i], &name[i + 1..]),
            None => (name.as_str(), ""),
        };
        groups
            .entry(n.to_string())
            .or_default()
            .entry(v.to_string())
            .or_default()
            .push(size);
    }
    Ok(groups)
}

/// A size change as Nix renders it: in KiB, or the next unit once it is
/// more than 1024 of them, whole units deciding.
fn render_size(value: i64) -> String {
    const PREFIXES: [char; 8] = ['K', 'M', 'G', 'T', 'P', 'E', 'Z', 'Y'];
    let mut whole = value.unsigned_abs() / 1024;
    let mut power = 0;
    while whole > 1024 && power + 1 < PREFIXES.len() {
        whole /= 1024;
        power += 1;
    }
    let shown = value as f64 / 1024f64.powi(power as i32 + 1);
    format!("{shown:.1} {}iB", PREFIXES[power])
}

/// `store diff-closures BEFORE AFTER`: the packages and versions that
/// differ between two closures, and size changes of 8 KiB or more.
fn cmd_diff_closures(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let given = args.len();
    args.retain(|a| a != "--derivation");
    let derivation = args.len() < given;
    let specs = installable::only_specs(args)?;
    let [before, after] = &specs[..] else {
        return Err(match specs.len() {
            0 | 1 => "more arguments are required".to_string(),
            _ => format!("unexpected argument '{}'", specs[2]),
        });
    };
    let packages = |spec: &String| -> Result<_, String> {
        let root = explore_cmd::made(cli, &source, spec, derivation)?;
        let mut view = installable::View::open(cli)?;
        let dir = view.dir().clone();
        let mut lookup = |p: &StorePath| {
            let found = view.info(p)?;
            Ok(found.map(|e| (e.info.references.iter().cloned().collect(), e.info.nar_size)))
        };
        closure_packages(&mut lookup, &dir, &root)
    };
    let before = packages(before)?;
    let after = packages(after)?;
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    let empty = BTreeMap::new();
    let total = |versions: &BTreeMap<String, Vec<u64>>| -> i64 {
        versions.values().flatten().map(|s| *s as i64).sum()
    };
    // An empty version is shown as ε, after which the versions are sorted.
    let show = |versions: &BTreeSet<&String>| -> String {
        if versions.is_empty() {
            "∅".to_string()
        } else {
            versions
                .iter()
                .map(|v| if v.is_empty() { "ε" } else { v.as_str() })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let mut out = std::io::stdout().lock();
    for name in names {
        let b = before.get(name).unwrap_or(&empty);
        let a = after.get(name).unwrap_or(&empty);
        let delta = total(a) - total(b);
        let show_delta = delta.abs() >= 8 * 1024;
        let removed: BTreeSet<&String> = b.keys().filter(|v| !a.contains_key(*v)).collect();
        let added: BTreeSet<&String> = a.keys().filter(|v| !b.contains_key(*v)).collect();
        if !show_delta && removed.is_empty() && added.is_empty() {
            continue;
        }
        let mut items = Vec::new();
        if !removed.is_empty() || !added.is_empty() {
            items.push(format!("{} → {}", show(&removed), show(&added)));
        }
        if show_delta {
            items.push(format!(
                "\x1b[{}m{}\x1b[0m",
                if delta > 0 { "31;1" } else { "32;1" },
                render_size(delta)
            ));
        }
        writeln!(out, "{name}: {}", items.join(", ")).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// `store cat PATH` and `store path-from-hash-part HASH`, on the local store or on a daemon.
fn cmd_store_object(cli: &Cli, args: &[String]) -> Result<(), String> {
    let sub = args[0].as_str();
    let arg = match &args[1..] {
        [a] => a,
        [] => return Err("more arguments are required".into()),
        [_, b, ..] => return Err(format!("unexpected argument '{b}'")),
    };
    let mut out = std::io::stdout().lock();
    if sub == "path-from-hash-part" {
        if arg.len() != 32 {
            return Err("invalid hash part".into());
        }
        let (dir, found) = match &cli.remote {
            Some(u) => {
                let mut sess = remote::Session::open(u)?;
                (sess.store_dir()?, sess.query_path_from_hash_part(arg)?)
            }
            None => {
                let store = open_local_store(cli)?;
                let found = store.path_from_hash_part(arg)?;
                (store.dir.clone(), found)
            }
        };
        return match found {
            Some(p) => writeln!(out, "{}", dir.print(&p)).map_err(|e| e.to_string()),
            None => Err(format!("there is no store path corresponding to '{arg}'")),
        };
    }
    let mut objects = objects::Objects::open(cli)?;
    let (sp, rest) = objects::split(objects.dir(), arg)?;
    let shown = objects.dir().print(&sp);
    let object = objects.object(&sp)?;
    out.write_all(&cat_in_object(&object.files, &shown, &rest)?)
        .map_err(|e| e.to_string())
}

/// A new directory only this user can use, which does not exist yet when
/// it is made.
fn private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for i in 0..100u32 {
        let dir =
            std::env::temp_dir().join(format!("{prefix}-{}-{nanos:x}-{i}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("creating '{}': {e}", dir.display())),
        }
    }
    Err("cannot make a temporary directory".into())
}

/// The contents of the regular file `rest` of the store object at `obj`.
/// `..` does not leave the object and a symlink is followed nowhere but
/// at the end, where it is no regular file, as in Nix.
fn cat_in_object(obj: &Path, shown: &str, rest: &str) -> Result<Vec<u8>, String> {
    let mut parts: Vec<&str> = Vec::new();
    for c in rest.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    // The object itself may be a symlink, which a file below it would
    // follow out of the store.
    if !parts.is_empty() && std::fs::symlink_metadata(obj).is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(format!("file '{shown}' is a symlink"));
    }
    let mut file = obj.to_path_buf();
    let mut rel = String::new();
    for (i, c) in parts.iter().enumerate() {
        file.push(c);
        rel.push('/');
        rel.push_str(c);
        let md = std::fs::symlink_metadata(&file)
            .map_err(|_| format!("path '{shown}{rel}' does not exist"))?;
        if md.file_type().is_symlink() && i + 1 < parts.len() {
            return Err(format!(
                "path '{shown}{rel}' (or its ancestor) is a symlink"
            ));
        }
    }
    let at = if rel.is_empty() { "/" } else { rel.as_str() };
    let md = std::fs::symlink_metadata(&file).map_err(|e| format!("reading '{at}': {e}"))?;
    if !md.is_file() || rest.ends_with('/') {
        return Err(format!("path '{at}' is not a regular file"));
    }
    std::fs::read(&file).map_err(|e| format!("reading '{at}': {e}"))
}

/// `store info`: the URL of the store, the version of the Nix behind it
/// and whether the user is trusted, as Nix prints them. `--paths` is
/// cranix's: it names the directories of a local store too, which are easy
/// to confuse: Nix's database holds the paths, cranix's holds its own
/// state, and a chroot store keeps Nix's below its root.
fn cmd_store_info(cli: &Cli, args: &[String], json_pretty: &JsonPretty) -> Result<(), String> {
    let mut json = false;
    let mut paths = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--paths" => paths = true,
            f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
            a => return Err(format!("unexpected argument '{a}'")),
        }
    }
    if paths && json {
        return Err("'--paths' cannot be combined with '--json'".into());
    }
    // What the store says of itself: its version, and whether the user is
    // trusted, where it can tell.
    let mut version: Option<String> = None;
    let mut trusted: Option<bool> = None;
    let url = if is_dummy(cli) {
        trusted = Some(true);
        "dummy://".to_string()
    } else if let Some(u) = store_url(cli) {
        open_cache(&u, &cli.settings)?.info()?;
        // Only a binary cache on this machine knows its user.
        if u.starts_with("file://") {
            trusted = Some(true);
        }
        redact_url(&u)
    } else if let Some(u) = &cli.remote {
        let default_socket = matches!(
            &u.kind,
            cranix_daemon::client::UriKind::Unix(p)
                if *p == cranix_daemon::client::default_socket()
        );
        if let cranix_daemon::client::UriKind::Ssh { .. } = u.kind {
            remote::Session::open(u)?;
        } else {
            let c = cranix_daemon::client::Connection::open(u)?;
            version = c.daemon_version.clone();
            trusted = c.trusted;
        }
        if default_socket {
            "daemon".to_string()
        } else {
            u.with_params()
        }
    } else {
        let store = open_local_store(cli)?;
        if paths {
            println!("Store directory: {}", store.dir.as_str());
            println!("Real directory: {}", store.real_dir().display());
            println!("State directory: {}", store.state_dir().display());
            match store.nix_state_dir() {
                Some(d) => println!("Nix database directory: {}", d.join("db").display()),
                None => println!("Nix database directory: (none)"),
            }
        }
        version = Some(multicall::NIX_VERSION.to_string());
        trusted = Some(true);
        match cli.store.as_ref().and_then(|s| s.to_str()) {
            Some(s) if local_url::name(s) != "local" => {
                local_url::parse(s)?.map_or("local".into(), |p| local_url::print(&p))
            }
            Some(_) => "local".to_string(),
            None => "local".to_string(),
        }
    };
    if json {
        let mut m = serde_json::Map::new();
        m.insert("url".into(), url.into());
        if let Some(v) = version {
            m.insert("version".into(), v.into());
        }
        if let Some(t) = trusted {
            m.insert("trusted".into(), t.into());
        }
        print_json(json_pretty, &serde_json::Value::Object(m));
    } else {
        println!("Store URL: {url}");
        if let Some(v) = version {
            println!("Version: {v}");
        }
        if let Some(t) = trusted {
            println!("Trusted: {}", u8::from(t));
        }
    }
    Ok(())
}

/// `store load-db`: registers paths that are already in the store from
/// Nix's registration format on stdin (as written by `closureInfo`): the
/// path, its NAR hash and size, the deriver, the number of references and
/// the references, one per line. As in Nix, the paths are registered
/// together: a reference may come later in the input, so references are
/// registered before the paths that refer to them.
fn cmd_load_db(store: &Store) -> Result<(), String> {
    register_validity(store, true, true, false)
}

/// Registers what standard input describes: only paths that are not valid
/// unless `reregister`, and without the hash and size unless `hashed`, which
/// are then computed. The files are made canonical with `canonicalise`.
fn register_validity(
    store: &Store,
    reregister: bool,
    hashed: bool,
    canonicalise: bool,
) -> Result<(), String> {
    use cranix_store::PathInfo;
    let mut infos: BTreeMap<StorePath, PathInfo> = BTreeMap::new();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
        .map_err(|e| format!("reading stdin: {e}"))?;
    let mut lines = text.lines().peekable();
    loop {
        while lines.peek() == Some(&"") {
            lines.next();
        }
        let Some(path) = lines.next() else {
            break;
        };
        let mut next = |what: &str| {
            lines
                .next()
                .ok_or_else(|| format!("registration of '{path}': missing {what}"))
        };
        let given = match hashed {
            true => {
                let hash = Hash::parse(next("NAR hash")?, Some(HashAlgo::Sha256))?;
                let size = next("NAR size")?.parse();
                Some((hash, size.map_err(|_| "registration: invalid NAR size")?))
            }
            false => None,
        };
        let deriver = match next("deriver")? {
            "" => None,
            d => Some(store.dir.parse(d)?),
        };
        let n: usize = next("reference count")?
            .parse()
            .map_err(|_| "registration: invalid reference count")?;
        let mut references = BTreeSet::new();
        for _ in 0..n {
            references.insert(store.dir.parse(next("reference")?)?);
        }
        let path = store.dir.parse(path)?;
        // From here on a collection leaves the files alone.
        if !store.hold(&path) || reregister {
            if canonicalise {
                cranix_store::canonicalise(&store.real_path(&path))?;
            }
            let (nar_hash, nar_size) = match given {
                Some(g) => g,
                None => Store::nar_hash(&store.real_path(&path))?,
            };
            infos.insert(
                path.clone(),
                PathInfo {
                    path,
                    nar_hash,
                    nar_size,
                    references,
                    deriver,
                    ca: None,
                },
            );
        }
    }
    // References first; store paths cannot refer to each other in a
    // cycle, other than a path to itself.
    let mut done = BTreeSet::new();
    let keys: Vec<StorePath> = infos.keys().cloned().collect();
    for root in keys {
        let mut stack = vec![(root, false)];
        while let Some((p, expanded)) = stack.pop() {
            if done.contains(&p) {
                continue;
            }
            let Some(info) = infos.get(&p) else {
                continue;
            };
            if expanded {
                store.register(info)?;
                done.insert(p);
                continue;
            }
            stack.push((p.clone(), true));
            for r in &info.references {
                if *r != p && infos.contains_key(r) && !done.contains(r) {
                    stack.push((r.clone(), false));
                }
            }
        }
    }
    store.give_var_to_its_owner()
}

/// `store dump-db [PATH...]`: writes the registration of the valid paths
/// (or of the given ones) in the format `store load-db` and Nix's
/// `nix-store --load-db` read, the NAR hash in base16 as Nix writes it.
fn cmd_dump_db(store: &Store, paths: Vec<cranix_core::StorePath>) -> Result<(), String> {
    let paths = if paths.is_empty() {
        store.valid_paths()?
    } else {
        paths
    };
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for p in paths {
        let info = store
            .query_info(&p)?
            .ok_or_else(|| format!("path '{}' is not valid", store.dir.print(&p)))?;
        let deriver = info
            .deriver
            .as_ref()
            .map(|d| store.dir.print(d))
            .unwrap_or_default();
        let mut s = format!(
            "{}\n{}\n{}\n{deriver}\n{}\n",
            store.dir.print(&p),
            info.nar_hash.encode(Encoding::Base16, false),
            info.nar_size,
            info.references.len()
        );
        for r in &info.references {
            s.push_str(&store.dir.print(r));
            s.push('\n');
        }
        out.write_all(s.as_bytes())
            .map_err(|e| format!("writing stdout: {e}"))?;
    }
    out.flush().map_err(|e| format!("writing stdout: {e}"))
}

fn cmd_key(settings: &Settings, args: &[String]) -> Result<(), String> {
    use cranix_core::signing::SecretKey;
    use cranix_store::signer::pkcs11;
    const USAGE: &str = "usage: cranix key generate-secret (--key-name NAME | --pkcs11 URI) \
                         | key convert-secret-to-public [--pkcs11 URI] < KEY | key convert-public-to-pem < PUBKEY";
    match args.first().map(String::as_str) {
        Some("generate-secret") => match &args[1..] {
            [] if multicall::program().is_some() => Err(usage_error(
                "nix",
                "required argument '--key-name' is missing",
            )),
            [f, n] if f == "--key-name" => {
                println!("{}", SecretKey::generate(n)?);
                Ok(())
            }
            // The secret stays on the token; what is printed is the
            // reference to it, which goes into secret-key-files as is.
            [f, uri] if f == "--pkcs11" => {
                let public = pkcs11::generate(uri, settings)?;
                eprintln!(
                    "generated {} on the token; its public key is {public}",
                    pkcs11::Pkcs11Uri::parse(uri)?.shown()
                );
                println!("{uri}");
                Ok(())
            }
            _ => Err(USAGE.into()),
        },
        Some("convert-secret-to-public") => {
            let s = match &args[1..] {
                [f, uri] if f == "--pkcs11" => uri.clone(),
                [] => {
                    let mut s = String::new();
                    std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                        .map_err(|e| format!("reading the secret key: {e}"))?;
                    s
                }
                _ => return Err(USAGE.into()),
            };
            let s = s.trim();
            if cranix_store::signer::is_pkcs11(s) {
                println!("{}", pkcs11::read_public(s, settings)?);
            } else {
                println!("{}", SecretKey::parse(s)?.to_public());
            }
            Ok(())
        }
        // cosign verify --key wants the key as a PEM SubjectPublicKeyInfo.
        Some("convert-public-to-pem") => {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                .map_err(|e| format!("reading the public key: {e}"))?;
            let k = cranix_core::signing::PublicKey::parse(s.trim())?;
            let raw = k.to_string();
            let raw = cranix_core::hash::base64_decode(raw.split_once(':').unwrap().1).unwrap();
            let mut der = vec![
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            der.extend_from_slice(&raw);
            println!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
                cranix_core::hash::base64_encode(&der)
            );
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_open_file_limit_is_raised_to_the_hard_one() {
        // SAFETY: getrlimit and setrlimit only read and write the struct.
        unsafe {
            let mut before: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut before) != 0 {
                return;
            }
            super::raise_open_file_limit();
            let mut after: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut after) != 0 {
                return;
            }
            assert_eq!(after.rlim_cur, before.rlim_max);
        }
    }

    use super::*;

    #[test]
    fn boolean_store_parameters() {
        assert!(parse_bool_param("use-roots-daemon", "yes").is_err());
    }

    /// A store object that is a symlink is not followed to read a file
    /// below it.
    #[test]
    fn cat_does_not_follow_the_object_symlink() {
        let dir = std::env::temp_dir().join(format!("cranix-cat-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/f"), "x").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("lk")).unwrap();
        assert_eq!(cat_in_object(&dir.join("real"), "obj", "/f").unwrap(), b"x");
        let e = cat_in_object(&dir.join("lk"), "obj", "/f").unwrap_err();
        assert_eq!(e, "file 'obj' is a symlink");
        assert!(cat_in_object(&dir.join("real"), "obj", "/../../x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The name of a download is the last non-empty segment of the path.
    /// Sizes change unit when more than 1024 whole units of the smaller one.
    #[test]
    fn diff_closures_sizes_are_rendered_as_nix_does() {
        assert_eq!(render_size(1_048_576), "1024.0 KiB");
        assert_eq!(render_size(-1_048_576), "-1024.0 KiB");
        assert_eq!(render_size(1_049_592), "1025.0 KiB");
        assert_eq!(render_size(1_049_600), "1.0 MiB");
        assert_eq!(render_size(-10_000), "-9.8 KiB");
        assert_eq!(render_size(3 << 30), "3.0 GiB");
    }

    /// The closure follows references; a name's versions and sizes group.
    #[test]
    fn diff_closures_groups_a_closure() {
        let dir = cranix_core::StoreDir::default();
        let p = |n: &str| StorePath::from_base_name(&format!("{}-{n}", "a".repeat(32))).unwrap();
        let q = |h: char, n: &str| {
            StorePath::from_base_name(&format!("{}-{n}", h.to_string().repeat(32))).unwrap()
        };
        let top = p("top-1");
        let dev = q('b', "foo-1.0-dev");
        let lib = q('c', "foo-2.0");
        let bare = q('d', "foo");
        let (t, d, l, b) = (top.clone(), dev.clone(), lib.clone(), bare.clone());
        let mut lookup = move |x: &StorePath| -> Result<Option<(Vec<StorePath>, u64)>, String> {
            Ok(if *x == t {
                Some((vec![d.clone(), l.clone(), b.clone()], 10))
            } else if *x == d {
                Some((vec![], 100))
            } else if *x == l {
                Some((vec![t.clone()], 1000))
            } else if *x == b {
                Some((vec![], 5))
            } else {
                None
            })
        };
        let g = closure_packages(&mut lookup, &dir, &top).unwrap();
        assert_eq!(g["top"]["1"], [10]);
        assert_eq!(g["foo"].keys().collect::<Vec<_>>(), ["", "1.0", "2.0"]);
        assert_eq!(g["foo"]["2.0"], [1000]);
        let missing = q('f', "nope");
        let e = closure_packages(&mut lookup, &dir, &missing).unwrap_err();
        assert!(
            e.contains("is required, but there is no substituter"),
            "{e}"
        );
    }
}
