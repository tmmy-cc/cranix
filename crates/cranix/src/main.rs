//! `cranix`: command line front end.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

use cranix_core::hash::{Encoding, Hash, HashAlgo, HashSink};
use cranix_core::{FileIngestion, OutputKind, StoreDir, StorePath, nar};
use cranix_eval::value::{Attrs, Sym};
use cranix_eval::{Eval, Options, RenderOptions, Value, print};
use cranix_store::Store;
use cranix_store::binary_cache::{BinaryCache, read_signers, redact_url};
use cranix_store::build::{BuildOptions, default_root};
use cranix_store::gc_roots::GcAction;
use cranix_store::settings::{Kind, Settings};
use cranix_store::substitute::{Substituters, open_cache};

mod cache_serve;
mod completion;
mod copy_cmd;
mod eval_cache;
mod flake_cmd;
mod formatter_cmd;
mod lineedit;
mod local_url;
mod man;
mod multicall;
mod nix_env_cmd;
mod nswrapper;
mod profile_cmd;
mod profiles;
mod progress;
mod provenance_cmd;
mod registry_cmd;
mod remote;
mod repl;
mod sbom_cmd;
mod signer_cmd;
mod source_archive_cmd;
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
  eval [FILE | --expr E | INSTALLABLE] [-A ATTR] [--json | --raw] [--lazy]
  instantiate [FILE | --expr E] [-A ATTR]       write .drv files, print their paths
  instantiate --parse [FILE | - | --expr E]     check the syntax
  build [FILE | --expr E | INSTALLABLE] [-A ATTR] [-o LINK | --no-link] [--dry-run] [--json] [-j N] [-L] [--keep-failed] [--keep-going] [--check]
        [--upload-to URL [--upload-jobs N] [--upload-required]]   upload outputs as they are built
  run INSTALLABLE [-- ARGS]                      build and run a flake app or package
  shell INSTALLABLE... [-c CMD ARGS]             shell with the packages on PATH
  develop [INSTALLABLE] [-c CMD ARGS]            shell with a derivation's build environment
  print-dev-env [INSTALLABLE]                    print that environment as shell code (direnv's `use flake`)
  fmt [ARGS...] [-- FLAGS...]                    run the flake's formatter (formatter run)
  formatter build|run [ARGS...]                  build the flake's formatter, or run it
  repl [FILE | FLAKE]                            read expressions and print their values
  flake metadata|show|lock|update|check|init|new|archive [FLAKE] [--json]
  flake prefetch [--json] [-o | --out-link LINK] FLAKEREF   download the tree of a flake reference into the store
  flake prefetch-inputs [FLAKE]   fetch the inputs of a flake into the store
  flake clone FLAKEREF (-f | --dest) DIR   clone the repository of a flake
  registry list|add|remove|resolve [ARGS...]     manage the flake registry
  show-derivation [-r] DRV...                    print derivations as JSON (-r: and those they need)
  derivation show [-r] DRV... | add              print derivations as JSON, or add one read as JSON
                                                 from standard input (format 4 only) and print its path
  realisation info [FILE | --expr E | DRV^OUT...] [-A ATTR] [--json]
  hash path|file PATH [--type|--algo ALGO] [--base16|--base32|--sri]
  hash path --mode nar|flat|git PATH   hash a tree as a NAR, a flat file or a Git object
  hash convert HASH [--to base16|nix32|base64|sri]
  nar dump PATH > out.nar | nar restore DEST < in.nar
  store add [--mode nar|flat|git] [--hash-algo ALGO] [-n|--name NAME] PATH
  store closure PATH... | gc [--dry-run | --max N | --print-roots | --print-live | --print-dead] | ls
  store info [--json] [--paths]   the URL, version and trust of the store (`ping` is the old name)
  store cat PATH   print a file of the store
  store make-content-addressed [--json] PATH...   rewrite the closure to content-addressed form
  store verify [-r] [--all] [--no-contents] [--check-contents] [--no-trust] [-n | --sigs-needed N] [-s | --substituter URL] [PATH...]   check that paths are there and unchanged
  store optimise   hard-link identical files of the store
  store copy-sigs (-s | --substituter) URL [-r] [--all] [PATH...]   add the signatures binary caches have
  store diff-closures BEFORE AFTER   the packages and versions that differ between two closures
  store prefetch-file [--json] [--name NAME] [--executable] [--expected-hash HASH] [--hash-type sha256] URL   download a file into the store
  store dump-path PATH   print the NAR of a store path
  store path-from-hash-part HASH   print the valid path with that hash part
  store add-path | add-file [-n|--name NAME] PATH   old names of store add (add-file: --mode flat)
  store delete [-r] [--skip-alive | --skip-live] [--also-referrers] [--ignore-liveness] [--stdin] PATH...
  store path-info [--json [--json-format N]] [-r] [-s | --size] [-S | --closure-size] [-h | --human-readable] [--sigs] [--all] [--stdin] [PATH...]
  store sign (-k KEY | --signer URL) [-r] PATH...   add signatures to local paths;
                                                 KEY is a key file or a pkcs11: URI
  copy --to URL PATH... | copy --from URL PATH...   copy closures to or from a binary cache
        [--to-nars DIR] [--dry-run] [--type TYPES] [--exclude-host GLOB] [--exclude-name GLOB]
        [--exclude-class system|test] [--exclude-local]   choose what is copied
        [--include-outputs] [--profile PATH | --out-link LINK]   also the outputs of
                                                 the derivations, and root the first path
  cache serve [--listen ADDR:PORT] [--sign] URL  serve a binary cache (e.g. s3://, gitlab://) over HTTP
  signer serve (--stdio | --socket PATH) [-k KEY]   sign paths for build machines (signer = ssh://…)
  sbom [FILE | --expr E | INSTALLABLE] [-A ATTR] [--format cyclonedx|spdx] [-o FILE]
        [--build-time] [--scan-binaries] [--scan-sources] [--merge DOC]   SBOM of a package or NixOS system
  sbom lock Cargo.lock|package-lock.json        SBOM of a lock file
  provenance [FILE | --expr E | INSTALLABLE] [-A ATTR] [-o FILE] [--sign] [--to URL]
                                                 SLSA provenance of the outputs, optionally signed
  provenance verify [FILE | --from URL PATH...] [--public-key KEY]   check signed provenance
  source-archive [FILE | --expr E | INSTALLABLE] [-A ATTR] (-o DIR | --tarball FILE | --to URL)
        [--drvs] [--no-fetch] [--exclude-host GLOB] ...   bundle every source of a release with an index
  vuln-db update [--db DIR] | vuln-db import [--osv FILE] [--nvd FEED]   vulnerability database
  vuln-scan SBOM [--vex FILE] [--fail-on LEVEL] [--max-db-age 7d] [--report FILE]
                                                 check an SBOM; exits 2 on findings, 3 on an old database
  key generate-secret (--key-name NAME | --pkcs11 URI) | key convert-secret-to-public [--pkcs11 URI] < KEY
  key convert-public-to-pem < PUBKEY              a public key for cosign verify --key
  completion bash|zsh|fish                       print a shell completion script
  man [--out DIR]                                write the manual pages (default: ./man)
  config show [--show-secrets] [--no-net] [NAME] print the settings in effect
  store serve [--write]                          serve the store to ssh:// clients (also: --serve)
  nix-env [-p PROFILE] [-f FILE] -i [-A] NAME... | -e NAME... | -u [NAME...] | --set [-A] NAME
        | -q [-a] [-s] [-P] [--out-path] [--json [--meta]]
        | --rollback | --list-generations | --switch-generation N | --delete-generations old|Nd|+N|N...
                                                 manage a profile with manifest.nix, as nix-env does
  profile install|remove|upgrade|list|rollback|history|diff-closures|wipe-history [--profile PATH] ...
                                                 manage a profile with manifest.json, as nix profile does
  store load-db < REGINFO | store dump-db [PATH...]   read or write path registrations in
                                                 Nix's format (nix-store --load-db/--dump-db)
  show-config, --version                        as in Nix
  daemon [--daemon] [--stdio] [--socket|--socket-path PATH] [--force-trusted|--force-untrusted]
                                                 serve the store to Nix clients

global options:
  --store DIR       use a store rooted at DIR whose store directory is DIR/store
                    (required for building); default: chroot store at ~/.local/share/cranix
  --store daemon | unix://SOCKET[?store=DIR] | ssh-ng://[USER@]HOST | ssh://[USER@]HOST
                    build through a Nix daemon (evaluation still writes to the default store)
  --builders SPEC   remote builders in Nix's machines format, or @FILE
                    (the `builders` setting; default @/etc/nix/machines)
  -I [PREFIX=]PATH  add to the search path (also read from $NIX_PATH)
  --arg NAME EXPR, --argstr NAME STRING   arguments for auto-called functions
  --system SYSTEM   value of builtins.currentSystem
  --pure            restrict impure builtins
  --show-trace      show the full trace of evaluation errors
  --pretty, --no-pretty   print JSON indented on a terminal (the default there), or on one line
  --log-format raw|tree|internal-json
                    build output: plain lines (default), a live progress tree
                    (falls back to raw off a terminal or with NO_COLOR), or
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
  --override-flake FROM TO, --no-registries, --refresh

installables are flake references with an optional attribute path, e.g.
  .#hello, nixpkgs#hello, github:NixOS/nixpkgs/nixos-24.05#hello
";

#[derive(Clone)]
struct Cli {
    store: Option<PathBuf>,
    remote: Option<cranix_daemon::client::StoreUri>,
    search: Vec<(String, String)>,
    /// `prefix=flake:ref` search path entries, resolved when evaluating.
    flake_search: Vec<(String, String)>,
    args: Vec<(String, ArgVal)>,
    pure: bool,
    show_trace: bool,
    /// The configuration files, the environment and the command line's
    /// settings, in that order of precedence.
    settings: Settings,
    rest: Vec<String>,
}

#[derive(Clone)]
enum ArgVal {
    Expr(String),
    Str(String),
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
        let (prefix, path) = s.split_once('=').unwrap_or(("", s));
        if path.starts_with("flake:") {
            self.flake_search
                .push((prefix.to_string(), path.to_string()));
        } else {
            self.search.extend(parse_search(s));
        }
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

fn parse_cli(argv: Vec<String>) -> Result<Cli, String> {
    let (env_store, env_remote) = store_from_env();
    let mut cli = Cli {
        store: env_store,
        remote: env_remote,
        search: Vec::new(),
        flake_search: Vec::new(),
        args: Vec::new(),
        pure: false,
        show_trace: false,
        settings: Settings::load()?,
        rest: Vec::new(),
    };
    let mut it = argv.into_iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| {
            it.next()
                .ok_or_else(|| format!("{name} requires an argument"))
        };
        match a.as_str() {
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
            "-I" => {
                let v = val("-I")?;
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
            "--pure" => cli.pure = true,
            "--show-trace" => cli.show_trace = true,
            "--log-format" => progress::init(progress::LogFormat::parse(&val("--log-format")?)?),
            "--option" => {
                let n = val("--option")?;
                let v = val("--option")?;
                cli.settings.set(&n, &v)?;
            }
            "--relaxed-sandbox" => cli.settings.set("sandbox", "relaxed")?,
            // `-j4`, the short form of `--max-jobs 4`.
            f if f.starts_with("-j") && f[2..].starts_with(|c: char| c.is_ascii_digit()) => {
                cli.settings.set("max-jobs", &f[2..])?
            }
            // Nix's verbosity flags; cranix has one log level.
            "--quiet" | "--verbose" => {}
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
    if let Ok(np) = std::env::var("NIX_PATH") {
        for e in split_nix_path(&np) {
            cli.add_search(&e);
        }
    }
    cranix_fetchers::set_settings(|f| *f = cli.settings.fetch.clone());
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
    (s.contains("://") && !local_url::is_local(&s)).then_some(s)
}

/// Opens the local store without substituters.
fn open_local_store(cli: &Cli) -> Result<Store, String> {
    if let Some(u) = &cli.remote {
        return remote::eval_store(u);
    }
    if let Some(u) = store_url(cli) {
        return Err(format!(
            "binary cache '{}' can only be used with 'store path-info'",
            redact_url(&u)
        ));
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
                Ok(store)
            }
            None => Store::open_at(d),
        },
        // No store named: Nix's `auto`, which picks the store below.
        None => auto_store(),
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
/// exist, as an unprivileged user without `NIX_STATE_DIR` — a chroot store of its own. Anything
/// else would have a command read and verify a store whose paths no daemon
/// ever built.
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
        Auto::System => Store::open_at(Path::new("/nix")),
        Auto::Daemon(u) => remote::eval_store(&u),
        Auto::Chroot(root) => {
            std::fs::create_dir_all(&root)
                .map_err(|e| format!("creating the chroot store '{}': {e}", root.display()))?;
            Store::open_chroot(&root)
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

/// Ctrl-C ends the process by the signal, as Nix 2.34: the build children
/// go with it, and in the `internal-json` format a message and a stop for
/// the activity it was in precede it, which nix-output-monitor reads.
pub fn install_interrupt_handler() {
    extern "C" fn on_interrupt(_sig: libc::c_int) {
        let waiting = if WAITING.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            WAITING.load(std::sync::atomic::Ordering::Relaxed)
        } else {
            cranix_store::activity::current()
        };
        progress::interrupt(waiting);
    }
    // SAFETY: the handler is a C function that writes a line and raises the
    // signal again with its default action; no unwinding happens.
    unsafe {
        let handler: libc::sighandler_t = on_interrupt as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
    }
}

/// Records the activity a Ctrl-C stops.
pub fn set_waiting_activity(id: u64) {
    WAITING.store(id, std::sync::atomic::Ordering::Relaxed);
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
        Ok(Err(e)) => {
            progress::finish(Some(&e));
            ExitCode::FAILURE
        }
        Err(_) => ExitCode::from(101),
    }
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
    if let Some(name) = multicall::called_as(&argv0) {
        match multicall::plan(name, &argv, &multicall::Env::current())? {
            multicall::Plan::Cranix(a) => argv = a,
            multicall::Plan::Print(s) => {
                println!("{s}");
                return Ok(());
            }
            multicall::Plan::Native(n) => return multicall::run_native(n),
        }
    }
    let cli = parse_cli(argv)?;
    let Some(cmd) = cli.rest.first().cloned() else {
        return Err(USAGE.to_string());
    };
    let mut args: Vec<String> = cli.rest[1..].to_vec();
    let json = JsonPretty(take_json_pretty(&mut args, cmd.as_str()));
    let json = &json;
    match cmd.as_str() {
        "eval" => cmd_eval(&cli, &args, json),
        "instantiate" => cmd_instantiate(&cli, &args, false),
        "build" => cmd_instantiate(&cli, &args, true),
        "show-derivation" => cmd_show_derivation(&cli, &args, json),
        "derivation" => cmd_derivation(&cli, &args, json),
        "realisation" => {
            // As Nix 2.35, whose alias the command is.
            eprintln!("warning: 'realisation' is a deprecated alias for 'store build-trace'");
            cmd_realisation(&cli, &args, json)
        }
        "hash" => cmd_hash(&cli, &args),
        "nar" => cmd_nar(&args),
        "store" if args.first().map(String::as_str) == Some("serve") => serve(&cli, &args[1..]),
        "--serve" => serve(&cli, &args),
        "store" => cmd_store(&cli, &args, json),
        "copy" => copy_cmd::cmd_copy(&cli, &args),
        "sbom" => sbom_cmd::cmd_sbom(&cli, &args),
        "provenance" => provenance_cmd::cmd_provenance(&cli, &args),
        "source-archive" => source_archive_cmd::cmd_source_archive(&cli, &args),
        "vuln-db" => vuln_cmd::cmd_vuln_db(&cli, &args),
        "vuln-scan" => vuln_cmd::cmd_vuln_scan(&args),
        "cache" => cache_serve::cmd_cache(&cli.settings, &args),
        "signer" => signer_cmd::cmd_signer(
            &cli.settings,
            default_root().join("var/cranix/signer-audit.jsonl"),
            &args,
        ),
        "key" => cmd_key(&cli.settings, &args),
        "completion" => completion::cmd_completion(&args),
        "man" => man::cmd_man(&args),
        "config" => cmd_config(&cli, &args),
        // The pre-2.20 spelling, which tools that check nix.conf still use.
        "show-config" => cmd_config(&cli, &[vec!["show".to_string()], args].concat()),
        "daemon" => {
            if cli.remote.is_some() {
                return Err("cranix daemon serves a local store; pass --store DIR".into());
            }
            remote::cmd_daemon(open_store(&cli)?, &args, &cli.settings)
        }
        "flake" => flake_cmd::cmd_flake(&cli, &args, json),
        "registry" => registry_cmd::cmd_registry(&cli, &args),
        "fmt" | "formatter" => formatter_cmd::cmd_formatter(&cli, &args, cmd.as_str() == "fmt"),
        "nix-env" | "env" => nix_env_cmd::cmd_nix_env(&cli, &args, json),
        "profile" => profile_cmd::cmd_profile(&cli, &args, json),
        "run" | "shell" | "develop" | "print-dev-env" => flake_cmd::cmd_run_like(&cli, &cmd, &args),
        "repl" => repl::cmd_repl(&cli, &args),
        // Nix's hidden command: the documentation of the language, which
        // the manual is generated from.
        "__dump-language" => {
            print!("{}", include_str!("language.json"));
            Ok(())
        }
        c => Err(format!("unknown command '{c}'\n{USAGE}")),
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
            | "profile"
            | "nix-env"
            | "config"
            | "show-config"
            | "man"
            | "copy"
    );
    let mut pretty = std::io::stdout().is_terminal();
    let mut keep = Vec::new();
    for a in std::mem::take(args) {
        match a.as_str() {
            "--pretty" if prints_json => pretty = true,
            "--no-pretty" if prints_json => pretty = false,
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
                t.expr = Some(it.next().ok_or("--expr requires an argument")?.clone())
            }
            "-A" | "--attr" => t
                .attrs
                .push(it.next().ok_or("-A requires an argument")?.clone()),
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

fn new_eval(cli: &Cli) -> Result<Rc<Eval>, String> {
    let mut search_path = cli.search.clone();
    search_path.extend(cli.flake_search.iter().cloned());
    let store = open_store(cli)?;
    let opts = Options {
        search_path,
        system: cli.system().to_string(),
        pure: cli.pure,
        trace_verbose: false,
        experimental_features: cli.settings.experimental_features.clone(),
        resolve_search: Some(Box::new(flake_cmd::resolve_search_entry)),
        deprecations: deprecations(&cli.settings),
        literal_lints: literal_lints(&cli.settings),
        max_call_depth: max_call_depth(&cli.settings),
    };
    let ev = Eval::new(store, opts);
    start_eval_profiler(&ev, cli)?;
    Ok(ev)
}

/// Turns the profiler on when `eval-profiler` asks for it.
pub(crate) fn start_eval_profiler(ev: &Eval, cli: &Cli) -> Result<(), String> {
    if cli.settings.eval_profiler == "flamegraph" {
        ev.start_profiler(
            cli.settings.eval_profiler_frequency,
            &cli.settings.eval_profile_file,
        )?;
    }
    Ok(())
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
    use std::io::IsTerminal;
    let color = std::io::stderr().is_terminal() && !no_color();
    ev.render_error(
        e,
        &RenderOptions {
            show_trace: cli.show_trace,
            color,
        },
    )
}

fn build_options(cli: &Cli) -> BuildOptions {
    let mut opts = cli.settings.build_options();
    opts.logger = progress::logger();
    opts
}

/// Prints Nix's summary of what a build will do.
pub(crate) fn print_missing(sd: &StoreDir, m: &cranix_store::Missing, build_order: &[StorePath]) {
    for line in m.summary(sd, build_order) {
        progress::info(&line);
    }
}

/// Gives the progress display the derivation graph of `drvs`.
fn show_graph(store: &Store, drvs: &[StorePath]) {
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
    progress::set_graph(
        drvs.iter().map(|d| store.dir.print(d)).collect(),
        inputs,
        outputs,
    );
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

/// Evaluates the target, auto-calls functions and selects `-A`.
fn eval_target(ev: &Eval, cli: &Cli, t: &Target) -> cranix_eval::R<Value> {
    let mut v = match (&t.expr, &t.file) {
        (Some(e), _) => ev.eval_string(e, &cwd())?,
        (None, Some(f)) => {
            let p = if f.starts_with('/') {
                f.clone()
            } else {
                format!("{}/{f}", cwd())
            };
            ev.import(&p)?
        }
        (None, None) => ev.import(&format!("{}/default.nix", cwd()))?,
    };
    v = auto_call(ev, cli, v)?;
    let Some(path) = t.attrs.first() else {
        return Ok(v);
    };
    select_attr(ev, cli, v, path)
}

/// The attribute `path` of `v`, with numeric components indexing into
/// lists, as in `nix-instantiate`; each step is auto-called.
fn select_attr(ev: &Eval, cli: &Cli, mut v: Value, path: &str) -> cranix_eval::R<Value> {
    for k in path.split('.').filter(|k| !k.is_empty()) {
        v = match (ev.force(&v)?, k.parse::<usize>()) {
            (Value::List(l), Ok(i)) => match l.get(i) {
                Some(x) => ev.force(x)?,
                None => {
                    return cranix_eval::eval::err(format!(
                        "list index {i} in selection path '{path}' is out of bounds"
                    ));
                }
            },
            (v, _) => match ev.force_attrs(&v)?.get(&Sym::new(k)) {
                Some(x) => ev.force(&x)?,
                None => {
                    return cranix_eval::eval::err(format!(
                        "attribute '{k}' in selection path '{path}' not found"
                    ));
                }
            },
        };
        v = auto_call(ev, cli, v)?;
    }
    Ok(v)
}

/// The values of several `-A` attributes of the target, in order.
fn eval_targets(ev: &Eval, cli: &Cli, t: &Target) -> cranix_eval::R<Vec<Value>> {
    let mut v = match (&t.expr, &t.file) {
        (Some(e), _) => ev.eval_string(e, &cwd())?,
        (None, Some(f)) => {
            let p = if f.starts_with('/') {
                f.clone()
            } else {
                format!("{}/{f}", cwd())
            };
            ev.import(&p)?
        }
        (None, None) => ev.import(&format!("{}/default.nix", cwd()))?,
    };
    v = auto_call(ev, cli, v)?;
    // Without `-A`, the target itself is what is built.
    if t.attrs.is_empty() {
        return Ok(vec![v]);
    }
    let mut out = Vec::new();
    for path in &t.attrs {
        out.push(select_attr(ev, cli, v.clone(), path)?);
    }
    Ok(out)
}

fn auto_call(ev: &Eval, cli: &Cli, v: Value) -> cranix_eval::R<Value> {
    let v = ev.force(&v)?;
    let Value::Lambda(c) = &v else { return Ok(v) };
    let Some(formals) = &c.def.formals else {
        return Ok(v);
    };
    let mut entries = Vec::new();
    for (name, a) in &cli.args {
        if !formals.ellipsis && !formals.entries.iter().any(|(s, _)| s.as_str() == name) {
            continue;
        }
        let val = match a {
            ArgVal::Expr(e) => ev.eval_string(e, &cwd())?,
            ArgVal::Str(s) => Value::str(s.as_str()),
        };
        entries.push((Sym::new(name), val));
    }
    let r = ev.call(&v, Value::attrs(Attrs::from_unsorted(entries)))?;
    ev.force(&r)
}

/// The files a command line names, leaving out the values of options.
fn target_files(args: &[String], with_value: &[&str]) -> Vec<String> {
    let mut files = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if with_value.contains(&a.as_str()) {
            it.next();
        } else if !a.starts_with('-') {
            files.push(a.clone());
        }
    }
    files
}

fn cmd_eval(cli: &Cli, args: &[String], json: &JsonPretty) -> Result<(), String> {
    let mut out = String::new();
    cmd_eval_to(cli, args, json, &mut out)?;
    print!("{out}");
    Ok(())
}

/// `cmd_eval`, with the value it prints added to `out`.
fn cmd_eval_to(
    cli: &Cli,
    args: &[String],
    json: &JsonPretty,
    out: &mut String,
) -> Result<(), String> {
    let mut args = args.to_vec();
    // nix-instantiate --eval --raw prints the value of every file it is
    // given, one after another; for the other modes the first file is the
    // one that counts.
    let files = target_files(&args, &["-A", "--attr", "-E", "--expr"]);
    let raw = args.iter().any(|a| a == "--raw");
    if files.len() > 1 && raw {
        let common: Vec<String> = args
            .iter()
            .filter(|a| !files.contains(a))
            .cloned()
            .collect();
        for f in files {
            let mut one = common.clone();
            one.push(f);
            cmd_eval_to(cli, &one, json, out)?;
        }
        return Ok(());
    }
    let flags = flake_cmd::take_flake_flags(&mut args)?;
    let t = parse_target(&args, &[])?;
    if let Some(spec) = t
        .file
        .as_deref()
        .filter(|f| t.expr.is_none() && flake_cmd::is_installable(f))
    {
        let s = flake_cmd::eval_installable_text(
            cli,
            spec,
            &flags,
            t.flags.contains("--json"),
            t.flags.contains("--raw"),
            json.0,
        )?;
        if t.flags.contains("--raw") || t.flags.contains("--no-trailing-newline") {
            out.push_str(&s);
        } else {
            out.push_str(&s);
            out.push('\n');
        }
        return Ok(());
    }
    let ev = new_eval(cli)?;
    let r = (|| {
        let v = eval_target(&ev, cli, &t)?;
        if t.flags.contains("--json") {
            let mut s = String::new();
            print::to_json(&ev, &v, &mut s, &mut Default::default())?;
            // JSON on a terminal is pretty printed (Nix 2.29).
            if json.0
                && let Ok(value) = serde_json::from_str::<serde_json::Value>(&s)
            {
                s = json.render(&value);
            }
            Ok(s)
        } else if t.flags.contains("--raw") {
            // `--no-trailing-newline` is nix-instantiate --eval --raw,
            // whose message says what it was doing.
            let report = t.flags.contains("--no-trailing-newline");
            raw_string(&ev, &v, report)
        } else {
            let strict = !t.flags.contains("--lazy");
            if strict {
                ev.deep_force(&v)?;
            }
            print::print_value(&ev, &v, strict)
        }
    })();
    match r {
        Ok(s) => {
            // `--no-trailing-newline` and `--join`: nix-instantiate
            // --eval --raw prints the string as it is.
            if t.flags.contains("--no-trailing-newline") {
                out.push_str(&s);
            } else {
                out.push_str(&s);
                out.push('\n');
            }
            Ok(())
        }
        Err(e) => Err(render_error(&ev, cli, &e)),
    }
}

/// The string `v` is, as `--raw` prints it; Nix says
/// "cannot coerce" for a value that is not a string.
pub(crate) fn raw_string(ev: &Eval, v: &Value, coerce_message: bool) -> cranix_eval::R<String> {
    if coerce_message {
        let mut ctx = Default::default();
        return ev
            .coerce_to_string(
                v,
                &cranix_eval::eval::CoerceOpts {
                    more: false,
                    copy: false,
                },
                &mut ctx,
            )
            .map_err(|mut e| {
                // Nix adds this frame before any of the evaluation's, so
                // it is the outermost one; its list is innermost first.
                // One empty frame follows it in Nix's output.
                let before = std::mem::take(&mut e.trace);
                let frames: Vec<cranix_eval::error::Frame> = before
                    .iter()
                    .cloned()
                    .chain(std::iter::once(cranix_eval::error::Frame::new("", None)))
                    .chain(std::iter::once(cranix_eval::error::Frame::new(
                        "while generating the nix-instantiate output",
                        None,
                    )))
                    .collect();
                // `Trace` keeps the innermost frames it is given first.
                for f in frames.into_iter().rev() {
                    e.trace.push(f);
                }
                e
            });
    }
    Ok(ev.force_str(v)?.s.clone())
}

/// Derivations named by a value: one derivation, a list of them, or the
/// derivations among a set's attributes.
fn collect_drvs(ev: &Eval, v: &Value, out: &mut Vec<(StorePath, String)>) -> cranix_eval::R<()> {
    let v = ev.force(v)?;
    match &v {
        Value::Attrs(a) if ev.is_derivation(a)? => {
            let drv = ev.force_str(
                &(a.get_str("drvPath")
                    .ok_or(())
                    .or_else(|_| cranix_eval::eval::err("derivation without drvPath"))?),
            )?;
            let out_name = match a.get_str("outputName") {
                Some(o) => ev.force_plain_str(&o)?,
                None => "out".into(),
            };
            out.push((
                ev.store.dir.parse(&drv.s).or_else(cranix_eval::eval::err)?,
                out_name,
            ));
        }
        Value::Attrs(a) => {
            for (_, x) in a.iter() {
                let x = ev.force(x)?;
                if let Value::Attrs(b) = &x
                    && ev.is_derivation(b)?
                {
                    collect_drvs(ev, &x, out)?;
                }
            }
        }
        Value::List(l) => {
            for x in l.iter() {
                collect_drvs(ev, &x.get(), out)?;
            }
        }
        v => {
            return cranix_eval::eval::err(format!(
                "expected a derivation but found {}",
                v.describe()
            ));
        }
    }
    Ok(())
}

/// The derivations of a flake installable, from the evaluation cache when
/// it holds them and every one is valid in the store.
fn cached_installable_drvs(
    ev: &Eval,
    cli: &Cli,
    flags: &flake_cmd::FlakeFlags,
    spec: &str,
    drvs: &mut Vec<(StorePath, String)>,
) -> cranix_eval::R<()> {
    let inst = flake_cmd::lock_installable(ev, flags, spec)?;
    let cache =
        eval_cache::EvalCache::open(cli, ev, flags.impure, &inst.locked, "drvs", &inst.frag);
    if let Some(serde_json::Value::Array(items)) = cache.as_ref().and_then(|c| c.get()) {
        let hit: Option<Vec<(StorePath, String)>> = items
            .iter()
            .map(|i| {
                let d = ev
                    .store
                    .dir
                    .parse(i.get(0)?.as_str()?)
                    .ok()
                    .filter(|d| ev.store.is_valid(d))?;
                Some((d, i.get(1)?.as_str()?.to_string()))
            })
            .collect();
        if let Some(hit) = hit.filter(|h| !h.is_empty()) {
            *drvs = hit;
            return Ok(());
        }
    }
    let sel = flake_cmd::eval_locked(ev, cli, &inst, flake_cmd::Kind::Build)?;
    collect_drvs(ev, &sel.value, drvs)?;
    if let Some(c) = &cache {
        c.put(
            drvs.iter()
                .map(|(d, o)| serde_json::json!([ev.store.dir.print(d), o]))
                .collect(),
        );
    }
    Ok(())
}

/// `build PATH` of a store path, or of a link to one, as Nix treats a
/// store path installable: it is valid already, so only the out link is
/// made. Returns whether `f` was one.
fn build_store_path(cli: &Cli, t: &Target, f: &str) -> Result<bool, String> {
    let store = open_local_store(cli)?;
    let mut p = PathBuf::from(f);
    for _ in 0..40 {
        if store.dir.is_in_store(&p.to_string_lossy()) {
            break;
        }
        match std::fs::read_link(&p) {
            Ok(t) => {
                p = if t.is_absolute() {
                    t
                } else {
                    p.parent().unwrap_or(Path::new("/")).join(t)
                }
            }
            Err(_) => return Ok(false),
        }
    }
    let Ok(sp) = store.dir.parse(&p.to_string_lossy()) else {
        return Ok(false);
    };
    if !store.is_valid(&sp) {
        return Ok(false);
    }
    let s = store.dir.print(&sp);
    if t.flags.contains("--dry-run") {
        if t.flags.contains("--json") {
            println!("{}", serde_json::json!([s]));
        }
        return Ok(true);
    }
    if !t.flags.contains("--no-link") {
        let link = t
            .opts
            .iter()
            .find(|(k, _)| k == "-o" || k == "--out-link")
            .map(|(_, v)| v.clone())
            .unwrap_or("result".into());
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&s, &link).map_err(|e| format!("creating '{link}': {e}"))?;
        store.add_indirect_root(Path::new(&link))?;
    }
    println!("{s}");
    Ok(true)
}

/// A derivation given by its store path, as `DRV`, `DRV^OUT,…`, `DRV^*`
/// or Nix's older `DRV!OUT`: the `.drv` path and the outputs, all of them
/// when none are named. Building one builds the outputs, not the file.
fn derived_path(f: &str) -> Option<(String, Option<String>)> {
    let (d, outs) = match f.split_once('^').or_else(|| f.split_once('!')) {
        Some((d, o)) => (d, Some(o.to_string())),
        None => (f, None),
    };
    (d.starts_with('/') && d.ends_with(".drv")).then(|| (d.to_string(), outs))
}

fn cmd_instantiate(cli: &Cli, args: &[String], build: bool) -> Result<(), String> {
    let mut args = args.to_vec();
    let flags = flake_cmd::take_flake_flags(&mut args)?;
    let t = parse_target(&args, &["-o", "--out-link", "-j", "--max-jobs", "--cores"])?;
    if !build && t.flags.contains("--parse") {
        return cmd_parse(cli, &t);
    }
    // Derivations given by store path, which are built together.
    let last_is_derived = t.file.as_deref().and_then(derived_path).is_some();
    let derived: Vec<(String, Option<String>)> =
        if last_is_derived && t.expr.is_none() && t.attrs.is_empty() {
            t.files.iter().filter_map(|f| derived_path(f)).collect()
        } else {
            Vec::new()
        };
    // `nix-build FILE` evaluates a file in the store too; only `nix build`
    // takes a valid store path as already built.
    if build
        && !t.flags.contains("--legacy-file")
        && derived.is_empty()
        && t.expr.is_none()
        && t.attrs.is_empty()
        && let Some(f) = &t.file
        && build_store_path(cli, &t, f)?
    {
        return Ok(());
    }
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
            Some(spec) => cached_installable_drvs(&ev, cli, &flags, spec, &mut drvs),
            None => eval_targets(&ev, cli, &t).and_then(|vs| {
                for v in vs {
                    collect_drvs(&ev, &v, &mut drvs)?;
                }
                Ok(())
            }),
        };
        r.map_err(|e| render_error(&ev, cli, &e))?;
    }
    if !build {
        for (d, _) in &drvs {
            println!("{}", ev.store.dir.print(d));
        }
        return Ok(());
    }
    let mut opts = build_options(cli);
    for (k, v) in &t.opts {
        match k.as_str() {
            "-j" | "--max-jobs" => opts.jobs = v.parse().map_err(|_| "invalid -j value")?,
            "--cores" => opts.cores = v.parse().map_err(|_| "invalid --cores value")?,
            _ => {}
        }
    }
    opts.print_logs = t.flags.contains("-L") || t.flags.contains("--print-build-logs");
    opts.keep_failed |= t.flags.contains("-K") || t.flags.contains("--keep-failed");
    opts.keep_going |= t.flags.contains("-k") || t.flags.contains("--keep-going");
    let paths: Vec<StorePath> = drvs.iter().map(|(d, _)| d.clone()).collect();
    show_graph(&ev.store, &paths);
    if t.flags.contains("--dry-run") {
        return dry_run(cli, &ev.store, &drvs, &opts, t.flags.contains("--json"));
    }
    let check = t.flags.contains("--check") || t.flags.contains("--rebuild");
    if check && cli.remote.is_some() {
        return Err("build --check rebuilds in a local store; pass --store DIR".into());
    }
    let (res, mut session) = match installable
        .as_ref()
        .and_then(|_| flake_cmd::present_outputs(&ev, &paths))
    {
        Some(r) => (r, None),
        None => match &cli.remote {
            Some(u) => {
                let mut s = remote::Session::open(u)?;
                (s.realise(&ev.store, &paths, &opts)?, Some(s))
            }
            None => {
                remote::configure_builders(&mut opts, &cli.settings.builders)?;
                let m = ev.store.query_missing(&paths, &[], opts.substitute);
                print_missing(&ev.store.dir, &m, &ev.store.build_order(&m.build));
                (ev.store.realise(&paths, &opts)?, None)
            }
        },
    };
    if check {
        check_reproducible(&ev.store, &paths, &opts)?;
    }
    progress::close();
    // Nix's build registers the resolved form of each derivation it builds
    // along with its realisations; this is what `nix store build-trace`
    // reads, so keep those of the derivations the build used.
    let mut used = BTreeSet::new();
    for d in &paths {
        let mut todo = vec![d.clone()];
        while let Some(d) = todo.pop() {
            if !used.insert(d.clone()) {
                continue;
            }
            if let Ok(drv) = ev.store.read_derivation(&d) {
                todo.extend(drv.input_drvs.keys().cloned());
            }
        }
    }
    for d in &used {
        let _ = ev.store.register_resolved(d);
    }
    let link_base = t
        .opts
        .iter()
        .find(|(k, _)| k == "-o" || k == "--out-link")
        .map(|(_, v)| v.clone())
        .unwrap_or("result".into());
    let no_link = t.flags.contains("--no-link");
    let json = t.flags.contains("--json");
    // As Nix's `--json`: each derivation with the outputs built of it.
    let mut built: Built = Vec::new();
    // As nix-build, the links are numbered by derivation: `result`,
    // `result-dev`, `result-2`.
    let mut linked: Vec<&StorePath> = Vec::new();
    for (d, out) in &drvs {
        let i = linked.iter().position(|l| *l == d).unwrap_or_else(|| {
            linked.push(d);
            linked.len() - 1
        });
        let p = res[d]
            .get(out)
            .ok_or_else(|| match ev.store.read_derivation(d) {
                Ok(drv) if cli.remote.is_some() && drv.outputs.contains_key(out) => format!(
                    "'{}' was built, but the store did not report the path of its output '{out}'; \
                     ssh:// stores do not report paths that depend on the build, use ssh-ng://",
                    ev.store.dir.print(d)
                ),
                _ => format!("derivation has no output '{out}'"),
            })?;
        let s = ev.store.dir.print(p);
        if json {
            match built.iter_mut().find(|(b, _)| *b == d) {
                Some((_, outs)) => outs.push((out, Some(s.clone()))),
                None => built.push((d, vec![(out, Some(s.clone()))])),
            }
        } else {
            println!("{s}");
        }
        if !no_link {
            let mut link = if i == 0 {
                link_base.clone()
            } else {
                format!("{link_base}-{}", i + 1)
            };
            if out != "out" {
                link = format!("{link}-{out}");
            }
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&s, &link).map_err(|e| format!("creating '{link}': {e}"))?;
            match &mut session {
                Some(sess) => sess.add_indirect_root(Path::new(&link))?,
                None => ev.store.add_indirect_root(Path::new(&link))?,
            }
        }
    }
    if json {
        print_built(&ev.store.dir, &built);
    }
    Ok(())
}

/// Derivations with the outputs asked for and their paths, which are not
/// known before the build for content-addressed derivations.
type Built<'a> = Vec<(&'a StorePath, Vec<(&'a String, Option<String>)>)>;

/// Prints `built` as the `--json` of Nix's `build`.
fn print_built(sd: &StoreDir, built: &Built) {
    let mut s = String::from("[");
    for (n, (d, outs)) in built.iter().enumerate() {
        if n > 0 {
            s.push(',');
        }
        s.push_str("{\"drvPath\":");
        print::json_string(&sd.print(d), &mut s);
        s.push_str(",\"outputs\":{");
        for (m, (name, path)) in outs.iter().enumerate() {
            if m > 0 {
                s.push(',');
            }
            print::json_string(name, &mut s);
            s.push(':');
            match path {
                Some(p) => print::json_string(p, &mut s),
                None => s.push_str("null"),
            }
        }
        s.push_str("}}");
    }
    s.push(']');
    println!("{s}");
}

/// `build --dry-run`: tells what building `drvs` would build and fetch.
fn dry_run(
    cli: &Cli,
    store: &Store,
    drvs: &[(StorePath, String)],
    opts: &BuildOptions,
    json: bool,
) -> Result<(), String> {
    let paths: Vec<StorePath> = drvs.iter().map(|(d, _)| d.clone()).collect();
    let mut session = match &cli.remote {
        Some(u) => {
            let mut s = remote::Session::open(u)?;
            s.show_missing(store, &paths)?;
            Some(s)
        }
        None => {
            let m = store.query_missing(&paths, &[], opts.substitute);
            print_missing(&store.dir, &m, &store.build_order(&m.build));
            None
        }
    };
    progress::close();
    if json {
        let mut built: Built = Vec::new();
        for (d, out) in drvs {
            let drv = store.read_derivation(d)?;
            let path = match &mut session {
                Some(s) => s.output_path(d, &drv, out)?,
                None => store.output_path(d, &drv, out)?,
            };
            let path = path.map(|p| store.dir.print(&p));
            match built.iter_mut().find(|(b, _)| *b == d) {
                Some((_, outs)) => outs.push((out, path)),
                None => built.push((d, vec![(out, path)])),
            }
        }
        print_built(&store.dir, &built);
    }
    Ok(())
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
            let mut msg = format!(
                "output '{}' of '{}' differs from its rebuild:",
                store.dir.print(&diff.path),
                store.dir.print(d)
            );
            for line in &diff.differences {
                msg.push_str("\n  ");
                msg.push_str(line);
            }
            if let Some(k) = &diff.kept {
                msg.push_str(&format!("\nthe rebuild is kept at '{}'", k.display()));
            }
            failures.push(msg);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

fn cmd_show_derivation(cli: &Cli, args: &[String], json: &JsonPretty) -> Result<(), String> {
    let store = open_store(cli)?;
    let mut recursive = false;
    let mut roots = Vec::new();
    for a in args {
        match a.as_str() {
            "-r" | "--recursive" => recursive = true,
            _ => roots.push(store.dir.parse(a)?),
        }
    }
    // With `--recursive`, the derivations the given ones need too.
    let mut drvs = serde_json::Map::new();
    let mut todo = roots;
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
    let usage = "usage: cranix derivation show [-r] DRV... | add";
    match args.split_first() {
        Some((sub, rest)) if sub == "show" => cmd_show_derivation(cli, rest, json),
        Some((sub, rest)) if sub == "add" && rest.is_empty() => {
            let store = open_store(cli)?;
            let mut text = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                .map_err(|e| format!("reading standard input: {e}"))?;
            let j: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| format!("[json.exception.parse_error] {e}"))?;
            let d = derivation_from_json(cli, &store, &j)?;
            let p = store
                .add_text(
                    &format!("{}.drv", d.name),
                    d.to_aterm(&store.dir).as_bytes(),
                    &d.references(),
                )
                .map_err(|e| e.to_string())?;
            println!("{}", store.dir.print(&p));
            Ok(())
        }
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
    let outputs = key(obj, "outputs", j)?;
    let outputs = outputs
        .as_object()
        .ok_or_else(|| json_type_error(&outputs, "object"))?;
    let base = |b: &str| cranix_core::StorePath::from_base_name(b);
    // The outputs, by the keys each kind has.
    let check_algo = |algo: &str| -> Result<(), String> {
        if cranix_core::hash::HashAlgo::parse(algo).is_none() {
            return Err(format!(
                "unknown hash algorithm '{algo}', expect 'blake3', 'md5', 'sha1', 'sha256', or 'sha512'"
            ));
        }
        Ok(())
    };
    let mut kinds = BTreeSet::new();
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
    for (k, v) in env
        .as_object()
        .ok_or_else(|| json_type_error(&env, "object"))?
    {
        if k == "__json" {
            return Err("Cannot have an environment variable named '__json'. This key is reserved for encoding structured attrs".into());
        }
        d.env.insert(k.clone(), string(v)?);
    }
    if let Some(sa) = obj.get("structuredAttrs") {
        if !sa.is_object() {
            return Err(format!(
                "[json.exception.type_error.302] type must be object, but is {}",
                json_type(sa)
            ));
        }
        d.env.insert("__json".into(), sa.to_string());
    }
    let inputs = key(obj, "inputs", j)?;
    let inputs_obj = inputs
        .as_object()
        .ok_or_else(|| json_type_error(&inputs, "object"))?;
    let srcs = key(inputs_obj, "srcs", &inputs)?;
    for src in srcs
        .as_array()
        .ok_or_else(|| json_type_error(&srcs, "array"))?
    {
        d.input_srcs.insert(base(&string(src)?)?);
    }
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
    let mut eval_args = Vec::new();
    for a in rest {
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
    if wanted.is_empty() || t.file.is_some() || t.expr.is_some() {
        let r = eval_target(&ev, cli, &t).and_then(|v| collect_drvs(&ev, &v, &mut wanted));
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
        let paths: Vec<StorePath> = wanted.iter().map(|(d, _)| d.clone()).collect();
        match &cli.remote {
            Some(u) => {
                let mut s = remote::Session::open(u)?;
                let r = s.realise(&ev.store, &paths, &build_options(cli))?;
                // A daemon keeps the build trace in the store it serves,
                // which evaluation here does not hold.
                trace.trace = Store::trace_store(&Store::open_at_dir(&s.store_dir()?)?)?;
                r
            }
            None => ev.store.realise(&paths, &build_options(cli))?,
        }
    } else {
        BTreeMap::new()
    };
    // What the store holds of the build: its trace, or what it built.
    let built_paths = (!built.is_empty()).then_some(&built);
    let mut opaque = BTreeSet::new();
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
    let mut out = std::io::stdout().lock();
    let json_out = t.flags.contains("--json");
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
    let mut algo = HashAlgo::Sha256;
    let mut ingestion = FileIngestion::Recursive;
    let mut enc = Encoding::Sri;
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--type" | "--algo" => {
                algo = HashAlgo::parse(it.next().ok_or("--type requires an argument")?)
                    .ok_or("unknown hash type")?
            }
            "--mode" => ingestion = parse_ingestion(cli, it.next())?,
            "--base16" => enc = Encoding::Base16,
            "--base32" | "--nix32" => enc = Encoding::Nix32,
            "--base64" => enc = Encoding::Base64,
            "--sri" => enc = Encoding::Sri,
            "--to" => {
                enc = match it.next().map(String::as_str) {
                    Some("base16") => Encoding::Base16,
                    Some("nix32") | Some("base32") => Encoding::Nix32,
                    Some("base64") => Encoding::Base64,
                    Some("sri") => Encoding::Sri,
                    _ => return Err("--to expects base16, nix32, base64 or sri".into()),
                }
            }
            p => pos.push(p.to_string()),
        }
    }
    let (mode, items) = pos.split_first().ok_or("hash: missing mode")?;
    for it in items {
        let h = match mode.as_str() {
            "path" => match ingestion {
                FileIngestion::Recursive => {
                    let mut sink = HashSink::new(algo);
                    nar::dump(Path::new(it), &mut sink).map_err(|e| format!("{it}: {e}"))?;
                    sink.finish().0
                }
                FileIngestion::Flat => {
                    Hash::digest(algo, &std::fs::read(it).map_err(|e| format!("{it}: {e}"))?)
                }
                FileIngestion::Git => {
                    if !matches!(algo, HashAlgo::Sha1 | HashAlgo::Sha256) {
                        return Err(format!(
                            "Git file ingestion must use SHA-1 or SHA-256 hash, but instead using: {algo}"
                        ));
                    }
                    cranix_core::git::dump_hash(Path::new(it), algo)
                        .map_err(|e| format!("{it}: {e}"))?
                        .1
                }
            },
            "file" => Hash::digest(algo, &std::fs::read(it).map_err(|e| format!("{it}: {e}"))?),
            "convert" => Hash::parse(it, None)?,
            m => return Err(format!("unknown hash mode '{m}'")),
        };
        println!("{}", h.encode(enc, false));
    }
    Ok(())
}

fn cmd_nar(args: &[String]) -> Result<(), String> {
    match args {
        [m, p] if m == "dump" => {
            let stdout = std::io::stdout().lock();
            nar::dump(Path::new(p), stdout).map_err(|e| format!("{p}: {e}"))
        }
        [m, p] if m == "restore" => {
            nar::restore(std::io::stdin().lock(), Path::new(p)).map_err(|e| format!("{p}: {e}"))
        }
        _ => Err("usage: cranix nar dump PATH | nar restore DEST".into()),
    }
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
    if args.first().map(String::as_str) == Some("path-info")
        && let Some(u) = store_url(cli)
    {
        return cmd_cache_path_info(cli, &u, &args[1..], json_pretty);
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
    if args.first().map(String::as_str) == Some("ensure")
        && let Some(u) = &cli.remote
    {
        // On the daemon's store: the local one is only for evaluation.
        let mut sess = remote::Session::open(u)?;
        for a in &args[1..] {
            sess.ensure(&parse_store_path(&u.store_dir(), a)?)?;
        }
        return Ok(());
    }
    // The deletion takes the store's lock, which a store opened here would
    // hold: it works with the store's own path names only.
    if args.first().map(String::as_str) == Some("delete") {
        return cmd_store_delete(cli, &args[1..]);
    }
    if matches!(
        args.first().map(String::as_str),
        Some("cat" | "dump-path" | "path-from-hash-part")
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
                let o = open_local_store(cli)?.optimise_store()?;
                eprintln!(
                    "{} freed by hard-linking {} files",
                    cranix_store::optimise::show_bytes(o.freed),
                    o.files
                );
                Ok(())
            }
        };
    }
    if args.first().map(String::as_str) == Some("make-content-addressed") {
        return cmd_make_content_addressed(cli, &args[1..], json_pretty);
    }
    if args.first().map(String::as_str) == Some("copy-sigs") {
        return cmd_copy_sigs(cli, &args[1..]);
    }
    if args.first().map(String::as_str) == Some("diff-closures") {
        return cmd_diff_closures(cli, &args[1..]);
    }
    if args.first().map(String::as_str) == Some("prefetch-file") {
        return cmd_prefetch_file(cli, &args[1..], json_pretty);
    }
    let store = open_store(cli)?;
    let parse = |s: &String| parse_store_path(&store.dir, s);
    let mut out = std::io::stdout().lock();
    match args.first().map(String::as_str) {
        Some("ensure") => {
            // Substitutes the paths that are not valid yet, as
            // `nix-store --realise` does for paths that are no derivations.
            for a in &args[1..] {
                store.ensure_path(&parse(a)?)?;
            }
            return Ok(());
        }
        Some("read-log") => {
            // The log of the derivation, or of the path's deriver.
            for a in &args[1..] {
                let p = parse(a)?;
                let drv = if p.name().ends_with(".drv") {
                    p
                } else {
                    store
                        .query_info(&p)?
                        .and_then(|i| i.deriver)
                        .ok_or_else(|| format!("path '{a}' has no deriver"))?
                };
                let log = store.log_path(&drv);
                let text = std::fs::read(&log).map_err(|_| {
                    format!("build log of '{}' is not available", store.dir.print(&drv))
                })?;
                out.write_all(&text).map_err(|e| e.to_string())?;
            }
            return Ok(());
        }
        Some("add") => {
            let mut mode = FileIngestion::Recursive;
            let mut algo = HashAlgo::Sha256;
            let mut name_opt = None;
            let mut paths = Vec::new();
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "--mode" => mode = parse_ingestion(cli, it.next())?,
                    "--hash-algo" => {
                        algo = HashAlgo::parse(it.next().ok_or("--hash-algo requires an argument")?)
                            .ok_or("unknown hash algorithm")?
                    }
                    "-n" | "--name" => {
                        name_opt = Some(it.next().ok_or("--name requires an argument")?.clone())
                    }
                    p => paths.push(p.to_string()),
                }
            }
            if mode == FileIngestion::Git && !matches!(algo, HashAlgo::Sha1 | HashAlgo::Sha256) {
                return Err(format!(
                    "Git file ingestion must use SHA-1 or SHA-256 hash, but instead using: {algo}"
                ));
            }
            if mode != FileIngestion::Git && algo != HashAlgo::Sha256 {
                return Err("store add: --hash-algo other than sha256 needs --mode git".into());
            }
            for p in &paths {
                let path = Path::new(p);
                let name = name_opt.clone().unwrap_or_else(|| {
                    path.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or("source".into())
                });
                let sp = if mode == FileIngestion::Git {
                    store.add_git(path, &name, algo)?
                } else {
                    store.add_path(path, &name, mode, None)?
                };
                // With a daemon store the path belongs in the daemon's.
                if let Some(u) = &cli.remote {
                    remote::Session::open(u)?.copy_closure(&store, std::slice::from_ref(&sp))?;
                }
                writeln!(out, "{}", store.dir.print(&sp)).ok();
            }
        }
        Some("path-info") => return cmd_path_info(cli, &store, &args[1..], json_pretty),
        Some("load-db") => return cmd_load_db(&store),
        Some("dump-db") => {
            return cmd_dump_db(
                &store,
                args[1..].iter().map(parse).collect::<Result<_, _>>()?,
            );
        }
        Some("sign") => {
            let mut keys = Vec::new();
            let mut remote_signer = None;
            let mut recursive = false;
            let mut paths = Vec::new();
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-k" | "--key-file" | "--key" => {
                        keys.push(it.next().ok_or("--key-file requires an argument")?.clone())
                    }
                    "--signer" => {
                        remote_signer =
                            Some(it.next().ok_or("--signer requires an argument")?.clone())
                    }
                    "-r" | "--recursive" => recursive = true,
                    _ => paths.push(parse(a)?),
                }
            }
            // --signer is the global setting; read_signers adds it.
            let mut settings = cli.settings.clone();
            if let Some(u) = remote_signer {
                settings.signer = u;
            }
            let keys = read_signers(keys.iter().map(String::as_str), &settings)?;
            if keys.is_empty() {
                return Err("store sign: pass a key file or PKCS#11 URI with --key-file, or a remote signer with --signer".into());
            }
            let paths: Vec<StorePath> = if recursive {
                store.closure(paths)?.into_iter().collect()
            } else {
                paths
            };
            let n = store.sign_paths(&paths, &keys)?;
            eprintln!("added {n} signatures");
        }
        Some("closure") => {
            let roots: Vec<StorePath> = args[1..].iter().map(parse).collect::<Result<_, _>>()?;
            for p in store.closure(roots)? {
                writeln!(out, "{}", store.dir.print(&p)).ok();
            }
        }
        Some("ls") => {
            for p in store.valid_paths()? {
                writeln!(out, "{}", store.dir.print(&p)).ok();
            }
        }
        // `store verify [-r] [--all] [--no-contents] [--no-trust] PATH...`:
        // as Nix prints it, on standard error. Trust is not checked, so
        // `--no-trust` changes nothing.
        Some("verify") => {
            if cli.remote.is_some() {
                return Err("'store verify' does not support a daemon store".into());
            }
            let mut recursive = false;
            let mut all = false;
            let mut contents = true;
            let mut paths = Vec::new();
            let mut it = args[1..].iter();
            while let Some(a) = it.next() {
                match a.as_str() {
                    "-r" | "--recursive" => recursive = true,
                    "--all" => all = true,
                    "--no-contents" => contents = false,
                    // The contents are checked by default; trust is not
                    // checked, so these two flags and the signature count
                    // and the stores they name change nothing.
                    "--check-contents" | "--no-trust" => {}
                    "-n" | "--sigs-needed" | "-s" | "--substituter" => {
                        it.next()
                            .ok_or_else(|| format!("flag '{a}' requires an argument"))?;
                    }
                    f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
                    p => {
                        let sp = parse(&p.to_string())?;
                        if !store.is_valid(&sp) {
                            return Err(format!("path '{}' is not valid", store.dir.print(&sp)));
                        }
                        paths.push(sp)
                    }
                }
            }
            if all && !paths.is_empty() {
                return Err("'--all' does not expect arguments".into());
            }
            let targets: Vec<StorePath> = if all || paths.is_empty() {
                store.valid_paths()?
            } else if recursive {
                store.closure(paths)?.into_iter().collect()
            } else {
                let set: BTreeSet<StorePath> = paths.into_iter().collect();
                set.into_iter().collect()
            };
            // As Nix's exit status: 1 for a modified path, 4 for one that
            // could not be checked.
            let mut status = 0;
            // Nix announces the paths while its threads hash them, so the
            // announcements come before what they find.
            for p in &targets {
                eprintln!("checking '{}'...", store.dir.print(p));
            }
            for (p, verdict) in store.verify_paths(&targets, contents)? {
                let shown = store.dir.print(&p);
                let hash = |h: &Hash| format!("{}:{}", h.algo, h.to_nix32());
                match verdict {
                    cranix_store::Verdict::Intact => {}
                    cranix_store::Verdict::Missing => {
                        eprintln!("path '{shown}' is missing from the store");
                        status |= 4;
                    }
                    cranix_store::Verdict::Modified { expected, got } => {
                        eprintln!(
                            "path '{shown}' was modified! expected hash '{}', got '{}'",
                            hash(&expected),
                            hash(&got)
                        );
                        status |= 1;
                    }
                    cranix_store::Verdict::Unreadable(e) => {
                        eprintln!("error: {e}");
                        status |= 4;
                    }
                }
            }
            if status != 0 {
                std::process::exit(status);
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
                return Err(format!(
                    "unrecognised flag '{f}'\nTry 'cranix --help' for more information."
                ));
            }
            f => {
                return Err(format!(
                    "unexpected argument '{f}'\nTry 'cranix --help' for more information."
                ));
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
        return Err(
            "options --max and --dry-run cannot be combined\nTry 'cranix --help' for more information."
                .into(),
        );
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
            eprintln!(
                "note: hard linking is currently saving {}",
                cranix_store::optimise::show_bytes(store.hard_link_savings())
            );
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
    let mut recursive = false;
    let mut skip_alive = false;
    let mut also_referrers = false;
    let mut ignore_liveness = false;
    let mut stdin = false;
    let mut names: Vec<String> = Vec::new();
    for a in args {
        match a.as_str() {
            "--recursive" | "-r" => recursive = true,
            "--skip-alive" | "--skip-live" => skip_alive = true,
            "--also-referrers" => also_referrers = true,
            "--ignore-liveness" => ignore_liveness = true,
            "--stdin" => stdin = true,
            f if f.starts_with('-') => {
                return Err(format!(
                    "unrecognised flag '{f}'\nTry 'cranix --help' for more information."
                ));
            }
            p => names.push(p.to_string()),
        }
    }
    if stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
            .map_err(|e| format!("reading the standard input: {e}"))?;
        names.extend(text.split_whitespace().map(String::from));
    }
    if also_referrers && !skip_alive {
        return Err("'--also-referrers' requires '--skip-alive'".into());
    }
    if ignore_liveness {
        return Err(
            "you are not allowed to ignore liveness: specify '--skip-alive' instead".into(),
        );
    }
    // The deletion takes the store's lock, which a store opened here would
    // hold: a daemon of the store does it, in a process of this program.
    let mut uri = cli.remote.clone();
    // The store of the daemon to run, `None` for the one in `/nix`.
    let to_delete: Option<Option<PathBuf>> = match &cli.store {
        _ if uri.is_some() => None,
        Some(d) if d == Path::new("/nix") => Some(None),
        Some(d) => {
            let d = d.to_string_lossy();
            match local_url::parse(&d)? {
                Some(p) if p.keys().any(|k| k != "root") => {
                    return Err(format!(
                        "deleting paths of a store with other parameters than 'root' is not implemented: '{d}'"
                    ));
                }
                Some(mut p) => Some(p.remove("root").map(PathBuf::from)),
                None => None,
            }
        }
        None => match pick_auto()? {
            Auto::System => Some(None),
            Auto::Daemon(u) => {
                uri = Some(u);
                None
            }
            Auto::Chroot(root) => Some(Some(root)),
        },
    };
    if let Some(root) = &to_delete {
        // The paths are the daemon's, by the store directory below the root.
        let store_dir = cranix_core::StoreDir::default();
        let paths: Vec<String> = names
            .iter()
            .map(|p| parse_store_path(&store_dir, p).map(|p| store_dir.print(&p)))
            .collect::<Result<_, _>>()?;
        return delete_through_daemon(
            &paths,
            root.as_deref(),
            recursive,
            skip_alive,
            also_referrers,
        );
    }
    // Another store is the daemon's: a daemon of it collects as well, with
    // the paths it named.
    let store_dir = match (&uri, &cli.store) {
        (Some(u), _) => u.store_dir(),
        (None, Some(d)) => cranix_core::StoreDir::new(d.to_string_lossy().into_owned()),
        (None, None) => cranix_core::StoreDir::default(),
    };
    let roots: Vec<StorePath> = names
        .iter()
        .map(|p| parse_store_path(&store_dir, p))
        .collect::<Result<_, _>>()?;
    let uri = uri.ok_or("nix store delete needs a store of its own")?;
    let mut c = cranix_daemon::client::Connection::open(&uri)?;
    let paths: BTreeSet<StorePath> = roots.into_iter().collect();
    delete_with(&mut c, &paths, recursive, skip_alive, also_referrers)
}

/// `nix store delete` of the store below `root`, or of that in `/nix`, through a daemon of it that
/// a process of this program runs.
fn delete_through_daemon(
    paths: &[String],
    root: Option<&Path>,
    recursive: bool,
    skip_alive: bool,
    also_referrers: bool,
) -> Result<(), String> {
    let store = match root {
        Some(root) => {
            cranix_store::Store::prepare_chroot(root)?;
            local_url::of_root(root)
        }
        None => "local".to_string(),
    };
    // Unix sockets need short paths: the daemon is given a name below
    // `$TMPDIR`.
    let tag = cranix_core::hash::Hash::sha256(store.as_bytes()).to_nix32();
    let sock_dir = std::env::temp_dir().join(format!("cx-{tag}"));
    std::fs::create_dir_all(&sock_dir).map_err(|e| format!("{}: {e}", sock_dir.display()))?;
    let socket = sock_dir.join("s");
    let _ = std::fs::remove_file(&socket);
    let log = std::env::temp_dir().join(format!("cx-{tag}.log"));
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("exec \"$0\" daemon \"$@\" 2>> \"$LOG\"")
        .arg(std::env::current_exe().map_err(|e| format!("locating cranix: {e}"))?)
        .arg("--store")
        .arg(store)
        .arg("--socket")
        .arg(&socket)
        .env("LOG", &log)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut daemon = cmd
        .spawn()
        .map_err(|e| format!("starting the daemon: {e}"))?;
    let mut c = None;
    for _ in 0..200 {
        if let Some(uri) =
            cranix_daemon::client::StoreUri::parse(&format!("unix://{}", socket.display()))
            && let Ok(conn) = cranix_daemon::client::Connection::open(&uri)
        {
            c = Some(conn);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let r = match &mut c {
        Some(conn) => {
            let roots: BTreeSet<StorePath> = paths
                .iter()
                .map(|p| StorePath::from_base_name(p.trim_start_matches("/nix/store/")))
                .collect::<Result<_, _>>()?;
            delete_with(conn, &roots, recursive, skip_alive, also_referrers)
        }
        None => Err(format!(
            "the daemon of the store did not start: {}",
            std::fs::read_to_string(&log).unwrap_or_default()
        )),
    };
    let _ = daemon.kill();
    let _ = daemon.wait();
    r
}

/// The deletion itself, through the daemon `c`.
fn delete_with(
    c: &mut cranix_daemon::client::Connection,
    roots: &BTreeSet<StorePath>,
    recursive: bool,
    skip_alive: bool,
    also_referrers: bool,
) -> Result<(), String> {
    let requested: BTreeSet<StorePath> = if recursive {
        let mut closure = BTreeSet::new();
        let mut todo: Vec<StorePath> = roots.iter().cloned().collect();
        while let Some(p) = todo.pop() {
            if !closure.insert(p.clone()) {
                continue;
            }
            if let Some(info) = c.query_path_info(&p)? {
                todo.extend(info.references);
            }
        }
        closure
    } else {
        roots.clone()
    };
    eprintln!("finding garbage collector roots...");
    eprintln!(
        "{}...",
        if skip_alive {
            "deleting garbage within specified paths"
        } else {
            "deleting specified paths"
        }
    );
    let (dead, freed) = if skip_alive {
        c.collect_garbage(if also_referrers { 5 } else { 4 }, &requested, u64::MAX)?
    } else {
        c.collect_garbage(3, &requested, u64::MAX)?
    };
    for p in &dead {
        eprintln!("deleting '{p}'");
    }
    eprintln!("deleting unused links...");
    eprintln!("note: hard linking is currently saving 0.0 KiB");
    println!(
        "{} store paths deleted, {} freed",
        dead.len(),
        human_size(freed)
    );
    Ok(())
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
        None => StorePath::from_base_name(&target),
    }
}

struct PathInfoArgs {
    json: bool,
    /// `--json-format`: 1, 2 or 3; without it Nix 2.35 warns and prints 1.
    json_format: Option<u8>,
    recursive: bool,
    closure_size: bool,
    /// `-s`: print the NAR size of each path.
    size: bool,
    /// `-h`: print sizes in KiB, MiB, ...
    human: bool,
    /// `--sigs`: print the signatures.
    sigs: bool,
    /// `--all`: every valid path of the store.
    all: bool,
    /// `--stdin`: read the paths from standard input.
    stdin: bool,
    /// Width of the longest path printed, which pads the path before the
    /// columns.
    width: usize,
    paths: Vec<String>,
}

fn parse_path_info_args(args: &[String]) -> Result<PathInfoArgs, String> {
    let mut a = PathInfoArgs {
        json: false,
        json_format: None,
        recursive: false,
        closure_size: false,
        size: false,
        human: false,
        sigs: false,
        all: false,
        stdin: false,
        width: 0,
        paths: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--json" => a.json = true,
            "--json-format" => {
                let v = it.next().ok_or("'--json-format' requires an argument")?;
                a.json_format = Some(match v.as_str() {
                    "1" => 1,
                    "2" => 2,
                    "3" => 3,
                    _ => {
                        return Err(format!(
                            "unsupported path info JSON format version {v}; supported versions are 1, 2 and 3"
                        ));
                    }
                });
            }
            "-r" | "--recursive" => a.recursive = true,
            "-S" | "--closure-size" => a.closure_size = true,
            "-s" | "--size" => a.size = true,
            "-h" | "--human-readable" => a.human = true,
            "--sigs" => a.sigs = true,
            "--all" => a.all = true,
            "--stdin" => a.stdin = true,
            // Short flags may be combined, as `-sSh`.
            f if f.len() > 2
                && f.starts_with('-')
                && !f.starts_with("--")
                && f[1..].chars().all(|c| "rsSh".contains(c)) =>
            {
                for c in f[1..].chars() {
                    match c {
                        'r' => a.recursive = true,
                        's' => a.size = true,
                        'S' => a.closure_size = true,
                        _ => a.human = true,
                    }
                }
            }
            f if f.starts_with('-') => return Err(format!("path-info: unknown flag '{f}'")),
            p => a.paths.push(p.to_string()),
        }
    }
    if a.stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
            .map_err(|e| format!("reading standard input: {e}"))?;
        a.paths.extend(text.split_whitespace().map(String::from));
    }
    if a.all && !a.paths.is_empty() {
        return Err("'--all' does not expect arguments".into());
    }
    Ok(a)
}

/// The JSON of `nix path-info --json` in `format` (Nix 2.35's
/// `--json-format`), from the entries of `json` in format 1 without its
/// `version` and `storeDir` fields, keyed by printed store path.
fn path_info_json_format(
    dir: &cranix_core::StoreDir,
    json: serde_json::Map<String, serde_json::Value>,
    format: Option<u8>,
) -> serde_json::Value {
    use serde_json::Value as J;
    let format = format.unwrap_or_else(|| {
        eprintln!(
            "warning: '--json' without '--json-format' is deprecated; please specify '--json-format 1' or '--json-format 2'. This will become an error in a future release."
        );
        1
    });
    let base = |v: &J| match v {
        J::String(s) => J::String(
            dir.to_store_path(s)
                .map_or_else(|| s.clone(), |(p, _)| p.base_name().to_string()),
        ),
        v => v.clone(),
    };
    let mut info = serde_json::Map::new();
    for (k, v) in json {
        let J::Object(mut m) = v else {
            info.insert(k, v);
            continue;
        };
        m.insert("storeDir".into(), J::String(dir.as_str().into()));
        m.insert("version".into(), format.into());
        if format == 1 {
            info.insert(k, J::Object(m));
            continue;
        }
        if let Some(J::Array(refs)) = m.get_mut("references") {
            for r in refs.iter_mut() {
                *r = base(r);
            }
        }
        if let Some(d) = m.get_mut("deriver") {
            *d = base(d);
        }
        if let Some(J::String(ca)) = m.get("ca") {
            let ca = ca_json(ca);
            m.insert("ca".into(), ca);
        }
        if format == 3
            && let Some(J::Array(sigs)) = m.get_mut("signatures")
        {
            for sig in sigs.iter_mut() {
                if let J::String(x) = sig {
                    *sig = signature_json(x);
                }
            }
        }
        info.insert(
            base(&J::String(k.clone()))
                .as_str()
                .unwrap_or(&k)
                .to_string(),
            J::Object(m),
        );
    }
    if format == 1 {
        return J::Object(info);
    }
    serde_json::json!({ "info": info, "storeDir": dir.as_str(), "version": format })
}

/// A content address (`fixed:r:sha256:...`) as the JSON object of Nix 2.35:
/// its method and its hash in SRI form.
fn ca_json(ca: &str) -> serde_json::Value {
    let (method, rest) = if let Some(r) = ca.strip_prefix("text:") {
        ("text", r)
    } else if let Some(r) = ca.strip_prefix("fixed:r:") {
        ("nar", r)
    } else if let Some(r) = ca.strip_prefix("fixed:git:") {
        ("git", r)
    } else if let Some(r) = ca.strip_prefix("fixed:") {
        ("flat", r)
    } else {
        return serde_json::Value::String(ca.into());
    };
    match cranix_core::hash::Hash::parse(rest, None) {
        Ok(h) => serde_json::json!({ "hash": h.to_sri(), "method": method }),
        Err(_) => serde_json::Value::String(ca.into()),
    }
}

/// The fields `nix path-info --json` prints for every store.
fn path_info_json(
    dir: &cranix_core::StoreDir,
    info: &cranix_store::PathInfo,
    sigs: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value as J;
    let mut m = serde_json::Map::new();
    m.insert("ca".into(), info.ca.clone().map_or(J::Null, J::String));
    m.insert(
        "deriver".into(),
        info.deriver
            .as_ref()
            .map_or(J::Null, |d| J::String(dir.print(d))),
    );
    m.insert("narHash".into(), J::String(info.nar_hash.to_sri()));
    m.insert("narSize".into(), J::from(info.nar_size));
    m.insert(
        "references".into(),
        J::Array(
            info.references
                .iter()
                .map(|r| J::String(dir.print(r)))
                .collect(),
        ),
    );
    m.insert(
        "signatures".into(),
        J::Array(sigs.iter().cloned().map(J::String).collect()),
    );
    m
}

/// A size as Nix prints it with `-h`: in KiB or a larger unit.
fn padded_human_size(bytes: u64) -> String {
    let mut v = bytes as f64 / 1024.0;
    let mut unit = 0;
    while v >= 1024.0 && unit < 7 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:6.1} {}iB", "KMGTPEZY".as_bytes()[unit] as char)
}

/// `nix path-info` without `--json`: the path, then the columns the flags
/// ask for, separated by tabs.
fn print_path_info_text(
    out: &mut impl Write,
    a: &PathInfoArgs,
    dir: &cranix_core::StoreDir,
    info: &cranix_store::PathInfo,
    sigs: &[String],
    ultimate: bool,
    closure_size: Option<u64>,
) {
    let size = |n: u64| {
        if a.human {
            padded_human_size(n)
        } else {
            format!("{n:11}")
        }
    };
    let printed = dir.print(&info.path);
    write!(out, "{printed}").ok();
    if a.size || a.closure_size || a.sigs {
        write!(out, "{:1$}", "", a.width.saturating_sub(printed.len())).ok();
    }
    if a.size {
        write!(out, "\t{}", size(info.nar_size)).ok();
    }
    if let Some(n) = closure_size {
        write!(out, "\t{}", size(n)).ok();
    }
    if a.sigs {
        let mut parts = Vec::new();
        if ultimate {
            parts.push("ultimate".to_string());
        }
        if let Some(ca) = &info.ca {
            parts.push(format!("ca:{ca}"));
        }
        parts.extend(sigs.iter().cloned());
        write!(out, "\t{}", parts.join(" ")).ok();
    }
    writeln!(out).ok();
}

fn cmd_path_info(
    _cli: &Cli,
    store: &Store,
    args: &[String],
    json_pretty: &JsonPretty,
) -> Result<(), String> {
    let mut a = parse_path_info_args(args)?;
    // Nix collects the paths in a set: sorted, without duplicates.
    let mut roots = BTreeSet::new();
    if a.all {
        roots.extend(store.valid_paths()?);
    }
    for p in &a.paths {
        let sp = parse_store_path(&store.dir, p)?;
        if !store.is_valid(&sp) {
            return Err(format!("path '{}' is not valid", store.dir.print(&sp)));
        }
        roots.insert(sp);
    }
    let paths: Vec<StorePath> = if a.recursive {
        store.closure(roots)?.into_iter().collect()
    } else {
        roots.into_iter().collect()
    };
    a.width = paths
        .iter()
        .map(|p| store.dir.print(p).len())
        .max()
        .unwrap_or(0);
    let mut json = serde_json::Map::new();
    let mut out = std::io::stdout().lock();
    for p in &paths {
        let info = store
            .query_info(p)?
            .ok_or_else(|| format!("path '{}' is not valid", store.dir.print(p)))?;
        let sigs = store.query_sigs(p)?;
        let closure_size = if a.closure_size {
            let mut n = 0;
            for q in store.closure([p.clone()])? {
                n += store.query_info(&q)?.map_or(0, |i| i.nar_size);
            }
            Some(n)
        } else {
            None
        };
        if a.json {
            let mut m = path_info_json(&store.dir, &info, &sigs);
            if let Some(n) = closure_size {
                m.insert("closureSize".into(), n.into());
            }
            m.insert(
                "registrationTime".into(),
                store
                    .registration_time(p)
                    .map_or(serde_json::Value::Null, Into::into),
            );
            m.insert("ultimate".into(), store.is_ultimate(p)?.into());
            json.insert(store.dir.print(p), m.into());
        } else {
            print_path_info_text(
                &mut out,
                &a,
                &store.dir,
                &info,
                &sigs,
                store.is_ultimate(p)?,
                closure_size,
            );
        }
    }
    if a.json {
        writeln!(
            out,
            "{}",
            json_pretty.render(&path_info_json_format(&store.dir, json, a.json_format))
        )
        .ok();
    }
    Ok(())
}

type NarInfos = std::collections::BTreeMap<StorePath, cranix_core::NarInfo>;

fn cache_info(
    cache: &BinaryCache,
    dir: &cranix_core::StoreDir,
    p: &StorePath,
    infos: &mut NarInfos,
) -> Result<(), String> {
    if !infos.contains_key(p) {
        let ni = cache
            .query_narinfo(dir, p.hash_part())?
            .filter(|ni| ni.path == *p)
            .ok_or_else(|| format!("path '{}' is not valid", dir.print(p)))?;
        infos.insert(p.clone(), ni);
    }
    Ok(())
}

fn cache_closure(
    cache: &BinaryCache,
    dir: &cranix_core::StoreDir,
    root: &StorePath,
    infos: &mut NarInfos,
) -> Result<BTreeSet<StorePath>, String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![root.clone()];
    while let Some(p) = todo.pop() {
        if seen.insert(p.clone()) {
            cache_info(cache, dir, &p, infos)?;
            todo.extend(
                infos[&p]
                    .references
                    .iter()
                    .filter(|r| !seen.contains(*r))
                    .cloned(),
            );
        }
    }
    Ok(seen)
}

/// `store path-info --store URL`: reads narinfos from a binary cache.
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

/// `store copy-sigs -s URL [-r] [--all] PATH...`: adds the signatures that
/// binary caches have for paths of the store.
fn cmd_copy_sigs(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut urls = Vec::new();
    let mut recursive = false;
    let mut all = false;
    let mut paths = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-s" | "--substituter" => urls.push(
                it.next()
                    .ok_or_else(|| format!("flag '{a}' requires an argument"))?
                    .clone(),
            ),
            "-r" | "--recursive" => recursive = true,
            "--all" => all = true,
            f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
            p => paths.push(p.to_string()),
        }
    }
    if urls.is_empty() {
        return Err("you must specify at least one substituter using '-s'".into());
    }
    if cli.remote.is_some() {
        return Err("'store copy-sigs' does not support a daemon store".into());
    }
    if all && !paths.is_empty() {
        return Err("'--all' does not expect arguments".into());
    }
    if !all && paths.is_empty() {
        return Err("more arguments are required".into());
    }
    let store = open_local_store(cli)?;
    let mut roots = BTreeSet::new();
    if all {
        roots.extend(store.valid_paths()?);
    }
    for p in &paths {
        let sp = parse_store_path(&store.dir, p)?;
        if !store.is_valid(&sp) {
            return Err(format!("path '{}' is not valid", store.dir.print(&sp)));
        }
        roots.insert(sp);
    }
    let targets: BTreeSet<StorePath> = if recursive {
        store.closure(roots)?
    } else {
        roots
    };
    let caches = urls
        .iter()
        .map(|u| {
            let c = open_cache(u, &cli.settings)?;
            let prefix = c.info()?.store_dir;
            if prefix != store.dir.as_str() {
                return Err(format!(
                    "binary cache '{u}' is for Nix stores with prefix '{prefix}', not '{}'",
                    store.dir.as_str()
                ));
            }
            Ok((c, store.dir.clone()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    let mut imported = 0;
    for p in &targets {
        let Some(info) = store.query_info(p)? else {
            continue;
        };
        let mut have: BTreeSet<String> = store.query_sigs(p)?.into_iter().collect();
        let mut added = Vec::new();
        for (cache, dir) in &caches {
            // A path the cache lacks is skipped; a cache that fails is not.
            let ni = match cache.query_narinfo(dir, p.hash_part())? {
                Some(ni) => ni,
                None => continue,
            };
            // A signature covers the hash, the size and the references:
            // it is of this very object or of none.
            if ni.path != *p
                || ni.nar_hash != info.nar_hash
                || ni.nar_size != info.nar_size
                || ni.references.iter().collect::<BTreeSet<_>>()
                    != info.references.iter().collect::<BTreeSet<_>>()
            {
                continue;
            }
            for s in ni.sigs {
                if have.insert(s.clone()) {
                    added.push(s);
                }
            }
        }
        if !added.is_empty() {
            store.add_signatures(p, &added)?;
            imported += added.len();
        }
    }
    eprintln!("imported {imported} signatures");
    Ok(())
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
    let [before, after] = args else {
        return Err(match args.len() {
            0 | 1 => "more arguments are required".to_string(),
            _ => format!("unexpected argument '{}'", args[2]),
        });
    };
    let packages = |arg: &String| -> Result<_, String> {
        match &cli.remote {
            Some(u) => {
                let mut sess = remote::Session::open(u)?;
                let dir = sess.store_dir()?;
                let root = parse_store_path(&dir, arg)?;
                let mut lookup = |p: &StorePath| {
                    Ok(sess
                        .query_path_info(p)?
                        .map(|i| (i.references.iter().cloned().collect(), i.nar_size)))
                };
                closure_packages(&mut lookup, &dir, &root)
            }
            None => {
                let store = open_local_store(cli)?;
                let root = parse_store_path(&store.dir, arg)?;
                let mut lookup = |p: &StorePath| {
                    Ok(store
                        .query_info(p)?
                        .map(|i| (i.references.iter().cloned().collect(), i.nar_size)))
                };
                closure_packages(&mut lookup, &store.dir, &root)
            }
        }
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

/// `store make-content-addressed PATH...`: the closure of the paths, stored
/// again under content-addressed paths.
fn cmd_make_content_addressed(
    cli: &Cli,
    args: &[String],
    json_pretty: &JsonPretty,
) -> Result<(), String> {
    let mut json = false;
    let mut paths = Vec::new();
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
            p => paths.push(p.to_string()),
        }
    }
    if paths.is_empty() {
        return Err("more arguments are required".into());
    }
    if cli.remote.is_some() {
        return Err("'store make-content-addressed' does not support a daemon store".into());
    }
    let store = open_local_store(cli)?;
    let mut roots = BTreeSet::new();
    for p in &paths {
        let sp = parse_store_path(&store.dir, p)?;
        if !store.is_valid(&sp) {
            return Err(format!("path '{}' is not valid", store.dir.print(&sp)));
        }
        roots.insert(sp);
    }
    let done = store.make_content_addressed(&roots, |old, new| {
        if let Some(new) = new {
            eprintln!(
                "rewriting '{}' to '{}'",
                store.dir.print(old),
                store.dir.print(new)
            );
        }
    })?;
    if json {
        let m: serde_json::Map<String, serde_json::Value> = done
            .iter()
            .filter(|(o, _)| roots.contains(*o))
            .map(|(o, n)| (store.dir.print(o), store.dir.print(n).into()))
            .collect();
        print_json(json_pretty, &serde_json::json!({ "rewrites": m }));
    } else {
        for (o, n) in &done {
            if roots.contains(o) {
                eprintln!(
                    "rewrote '{}' to '{}'",
                    store.dir.print(o),
                    store.dir.print(n)
                );
            }
        }
    }
    Ok(())
}

/// The name of the store path for a download: the last non-empty segment of
/// the URL's path, percent-decoded, as Nix takes it.
fn prefetch_file_name(url: &str) -> Result<String, String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let path = path.split_once('/').map_or("", |(_, p)| p);
    match path.rsplit('/').find(|c| !c.is_empty()) {
        Some(c) => cranix_fetchers::url::percent_decode(c),
        None => Err(format!("cannot figure out file name for '{url}'")),
    }
}

/// `store prefetch-file URL`: downloads a file into the store as a fixed
/// output and prints where it is and what it hashes to.
fn cmd_prefetch_file(cli: &Cli, args: &[String], json_pretty: &JsonPretty) -> Result<(), String> {
    let mut json = false;
    let mut executable = false;
    let mut name = None;
    let mut expected = None;
    let mut url = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |f: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("flag '{f}' requires an argument"))
        };
        match a.as_str() {
            "--json" => json = true,
            "--executable" => executable = true,
            "--name" => name = Some(value("--name")?),
            "--expected-hash" => expected = Some(value("--expected-hash")?),
            "--hash-type" => {
                let t = value("--hash-type")?;
                if t != "sha256" {
                    return Err(format!(
                        "'--hash-type {t}' is not supported: cranix stores fixed outputs with sha256"
                    ));
                }
            }
            "--unpack" => return Err("'--unpack' is not supported by 'store prefetch-file'".into()),
            f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
            u if url.is_none() => url = Some(u.to_string()),
            u => return Err(format!("unexpected argument '{u}'")),
        }
    }
    let url = url.ok_or("more arguments are required")?;
    let name = match name {
        Some(n) => n,
        None => prefetch_file_name(&url)?,
    };
    let method = if executable {
        FileIngestion::Recursive
    } else {
        FileIngestion::Flat
    };
    let store = open_store(cli)?;
    let want = expected
        .as_deref()
        .map(|e| Hash::parse(e, Some(HashAlgo::Sha256)))
        .transpose()?;
    // A name that cannot be a store path name is refused before anything
    // is downloaded.
    store
        .dir
        .make_fixed_output_path(method, &Hash::sha256(b""), &name, &BTreeSet::new(), false)?;
    // With the hash known, the path is known, and a valid one is not
    // downloaded again. On a daemon store it is the daemon that is asked.
    let known = match &want {
        Some(h) => {
            let sp = store
                .dir
                .make_fixed_output_path(method, h, &name, &BTreeSet::new(), false)?;
            let valid = match &cli.remote {
                Some(u) => remote::Session::open(u)?.query_path_info(&sp)?.is_some(),
                None => store.is_valid(&sp),
            };
            valid.then_some((sp, h.clone()))
        }
        None => None,
    };
    let (sp, hash) = match known {
        Some(k) => k,
        None => {
            let tmp = private_temp_dir("cranix-prefetch")?;
            let r = (|| {
                let file = tmp.join("file");
                cranix_fetchers::download::download(&url, &Default::default(), None, &file)?;
                // With --executable the file is a NAR, whose hash is the
                // one shown.
                let mut sink = HashSink::new(HashAlgo::Sha256);
                if executable {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755))
                        .map_err(|e| e.to_string())?;
                    nar::dump(&file, &mut sink).map_err(|e| e.to_string())?;
                } else {
                    let mut f = std::fs::File::open(&file)
                        .map_err(|e| format!("reading the download: {e}"))?;
                    std::io::copy(&mut f, &mut sink).map_err(|e| e.to_string())?;
                }
                let hash = sink.finish().0;
                if let Some(w) = &want
                    && *w != hash
                {
                    return Err(format!(
                        "hash mismatch for '{url}'\n         specified: {}\n            got:    {}",
                        w.to_sri(),
                        hash.to_sri()
                    ));
                }
                let sp = store.add_path(&file, &name, method, None)?;
                // With a daemon store the path belongs in the daemon's.
                if let Some(u) = &cli.remote {
                    remote::Session::open(u)?.copy_closure(&store, std::slice::from_ref(&sp))?;
                }
                Ok((sp, hash))
            })();
            let _ = std::fs::remove_dir_all(&tmp);
            r?
        }
    };
    let shown = store.dir.print(&sp);
    if json {
        print_json(
            json_pretty,
            &serde_json::json!({ "hash": hash.to_sri(), "storePath": shown }),
        );
    } else {
        eprintln!(
            "Downloaded '{url}' to '{shown}' (hash '{}').",
            hash.to_sri()
        );
    }
    Ok(())
}

/// `store cat PATH`, `store dump-path PATH` and `store path-from-hash-part
/// HASH`, on the local store or on a daemon.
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
                let found = store
                    .valid_paths()?
                    .into_iter()
                    .find(|p| p.hash_part() == arg.as_str());
                (store.dir.clone(), found)
            }
        };
        return match found {
            Some(p) => writeln!(out, "{}", dir.print(&p)).map_err(|e| e.to_string()),
            None => Err(format!("there is no store path corresponding to '{arg}'")),
        };
    }
    // `cat` and `dump-path`: a valid path of the store, which a daemon
    // serves as a NAR.
    let remote = cli.remote.as_ref().map(remote::Session::open).transpose()?;
    let (dir, mut remote) = match remote {
        Some(mut s) => (s.store_dir()?, Some(s)),
        None => (open_local_store(cli)?.dir.clone(), None),
    };
    let (sp, rest) = dir
        .to_store_path(arg)
        .ok_or_else(|| format!("path '{arg}' is not in the Nix store"))?;
    let shown = dir.print(&sp);
    let not_valid = || format!("path '{shown}' is not a valid store path");
    match (&mut remote, sub) {
        (Some(sess), _) => {
            if sess.query_path_info(&sp)?.is_none() {
                return Err(not_valid());
            }
            if sub == "dump-path" {
                return sess.nar_from_path(&sp, &mut out);
            }
            // The file is read from the NAR, unpacked on the side.
            let mut nar = Vec::new();
            sess.nar_from_path(&sp, &mut nar)?;
            let tmp = private_temp_dir("cranix-cat")?;
            let obj = tmp.join("obj");
            let r = nar::restore(std::io::Cursor::new(nar), &obj)
                .map_err(|e| format!("unpacking '{shown}': {e}"))
                .and_then(|_| cat_in_object(&obj, &shown, rest));
            let _ = std::fs::remove_dir_all(&tmp);
            out.write_all(&r?).map_err(|e| e.to_string())
        }
        (None, _) => {
            let store = open_local_store(cli)?;
            if !store.is_valid(&sp) {
                return Err(not_valid());
            }
            // Only this store's own directory: a path it lacks is not
            // looked for elsewhere.
            let obj = store.real_dir().join(sp.to_string());
            if sub == "dump-path" {
                nar::dump(&obj, &mut out).map_err(|e| format!("{arg}: {e}"))
            } else {
                out.write_all(&cat_in_object(&obj, &shown, rest)?)
                    .map_err(|e| e.to_string())
            }
        }
    }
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
    let url = if let Some(u) = store_url(cli) {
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
            u.to_string()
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
        "local".to_string()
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

fn cmd_cache_path_info(
    cli: &Cli,
    url: &str,
    args: &[String],
    json_pretty: &JsonPretty,
) -> Result<(), String> {
    let mut a = parse_path_info_args(args)?;
    if a.all {
        return Err("'--all' is not supported by a binary cache".into());
    }
    let cache = open_cache(url, &cli.settings)?;
    let dir = cranix_core::StoreDir::new(cache.info()?.store_dir);
    let mut infos = NarInfos::new();
    let mut roots = BTreeSet::new();
    for p in &a.paths {
        let sp = match dir.to_store_path(p) {
            Some((sp, _)) => sp,
            None => StorePath::from_base_name(p)?,
        };
        cache_info(&cache, &dir, &sp, &mut infos)?;
        roots.insert(sp);
    }
    let paths: Vec<StorePath> = if a.recursive {
        let mut all = BTreeSet::new();
        for r in &roots {
            all.extend(cache_closure(&cache, &dir, r, &mut infos)?);
        }
        all.into_iter().collect()
    } else {
        roots.into_iter().collect()
    };
    a.width = paths.iter().map(|p| dir.print(p).len()).max().unwrap_or(0);
    let mut json = serde_json::Map::new();
    let mut out = std::io::stdout().lock();
    for p in &paths {
        let sizes = if a.closure_size {
            let c = cache_closure(&cache, &dir, p, &mut infos)?;
            Some((
                c.iter().map(|q| infos[q].nar_size).sum::<u64>(),
                c.iter()
                    .map(|q| infos[q].file_size.unwrap_or(0))
                    .sum::<u64>(),
            ))
        } else {
            None
        };
        let ni = &infos[p];
        let info = cranix_store::PathInfo {
            path: ni.path.clone(),
            nar_hash: ni.nar_hash.clone(),
            nar_size: ni.nar_size,
            references: ni.references.clone(),
            deriver: ni.deriver.clone(),
            ca: ni.ca.clone(),
        };
        if a.json {
            use serde_json::Value as J;
            let mut m = path_info_json(&dir, &info, &ni.sigs);
            if let Some((n, d)) = sizes {
                m.insert("closureSize".into(), n.into());
                m.insert("closureDownloadSize".into(), d.into());
            }
            m.insert("compression".into(), J::String(ni.compression.clone()));
            m.insert(
                "downloadHash".into(),
                ni.file_hash
                    .as_ref()
                    .map_or(J::Null, |h| J::String(h.to_sri())),
            );
            m.insert(
                "downloadSize".into(),
                ni.file_size.map_or(J::Null, Into::into),
            );
            m.insert("registrationTime".into(), J::Null);
            m.insert("ultimate".into(), false.into());
            m.insert("url".into(), J::String(ni.url.clone()));
            json.insert(dir.print(p), m.into());
        } else {
            print_path_info_text(
                &mut out,
                &a,
                &dir,
                &info,
                &ni.sigs,
                false,
                sizes.map(|s| s.0),
            );
        }
    }
    if a.json {
        print_json(
            json_pretty,
            &path_info_json_format(&dir, json, a.json_format),
        );
    }
    Ok(())
}

/// `config show [--show-secrets] [NAME]`: the settings in effect, as
/// `name = value` lines. Secrets in substituter URLs and access tokens are
/// hidden unless `--show-secrets` is given.
fn cmd_config(cli: &Cli, args: &[String]) -> Result<(), String> {
    let secrets = args.iter().any(|a| a == "--show-secrets");
    // `--no-net` is accepted for Nix compatibility: showing settings never uses the network.
    let rest: Vec<&String> = args
        .iter()
        .filter(|a| *a != "--show-secrets" && *a != "--no-net")
        .collect();
    let value = |n: &str| {
        if secrets {
            cli.settings.get(n)
        } else {
            cli.settings.get_shown(n)
        }
    };
    match rest.as_slice() {
        [c] if *c == "show" => {
            for n in Settings::names() {
                println!("{n} = {}", value(n).unwrap_or_default());
            }
            Ok(())
        }
        [c, name] if *c == "show" => {
            let v = value(name).ok_or_else(|| format!("could not find setting '{name}'"))?;
            println!("{v}");
            Ok(())
        }
        _ => Err("usage: cranix config show [--show-secrets] [NAME]".into()),
    }
}

/// `instantiate --parse`: checks the syntax of a file or expression. Unlike
/// Nix it prints nothing on success; the exit status is the answer.
fn cmd_parse(cli: &Cli, t: &Target) -> Result<(), String> {
    let (src, name, dir) = match (&t.expr, &t.file) {
        (Some(e), _) => (e.clone(), "«string»".to_string(), cwd()),
        (None, Some(f)) if f == "-" => {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                .map_err(|e| format!("reading stdin: {e}"))?;
            (s, "«stdin»".to_string(), cwd())
        }
        (None, f) => {
            let f = f.clone().unwrap_or_else(|| "default.nix".into());
            let p = if f.starts_with('/') {
                PathBuf::from(&f)
            } else {
                Path::new(&cwd()).join(&f)
            };
            let src = std::fs::read_to_string(&p)
                .map_err(|e| format!("reading '{}': {e}", p.display()))?;
            let dir = p
                .parent()
                .map(|d| d.to_string_lossy().into_owned())
                .unwrap_or_else(cwd);
            (src, p.to_string_lossy().into_owned(), dir)
        }
    };
    let ev = new_eval(cli)?;
    ev.parse(&src, &name, &dir)
        .map_err(|e| render_error(&ev, cli, &e))?;
    Ok(())
}

/// `store load-db`: registers paths that are already in the store from
/// Nix's registration format on stdin (as written by `closureInfo`): the
/// path, its NAR hash and size, the deriver, the number of references and
/// the references, one per line. As in Nix, the paths are registered
/// together: a reference may come later in the input, so references are
/// registered before the paths that refer to them.
fn cmd_load_db(store: &Store) -> Result<(), String> {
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
        let nar_hash = Hash::parse(next("NAR hash")?, Some(HashAlgo::Sha256))?;
        let nar_size = next("NAR size")?
            .parse()
            .map_err(|_| "registration: invalid NAR size")?;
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
        if !store.is_valid(&path) {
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
    #[test]
    fn prefetch_file_names() {
        let n = |u: &str| prefetch_file_name(u);
        assert_eq!(n("file:///tmp/pfile.txt").unwrap(), "pfile.txt");
        assert_eq!(n("http://h/a/b.tar.gz?x=1#f").unwrap(), "b.tar.gz");
        assert_eq!(n("http://h/sub/").unwrap(), "sub");
        assert_eq!(n("http://h/a%2Etxt").unwrap(), "a.txt");
        assert!(
            n("http://h/")
                .unwrap_err()
                .contains("cannot figure out file name")
        );
        assert!(n("http://127.0.0.1:8765").is_err());
    }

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
