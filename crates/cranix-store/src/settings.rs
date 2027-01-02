//! The configuration: Nix's settings in `nix.conf` syntax (`name = value`
//! lines, `#` comments, `include`/`!include` of further files, and
//! `extra-<name>` to append to a list setting), read from the same places
//! as Nix and in the same order, followed by cranix's own files:
//!
//! 1. `$NIX_CONF_DIR/nix.conf` (default `/etc/nix/nix.conf`)
//! 2. the user files: `$NIX_USER_CONF_FILES`, or else `nix/nix.conf` in
//!    `$XDG_CONFIG_DIRS` and `$XDG_CONFIG_HOME` (default `~/.config`)
//! 3. `$XDG_CONFIG_HOME/cranix/cranix.conf`
//! 4. the text of `$CRANIX_CONFIG`
//! 5. the text of `$NIX_CONFIG`
//!
//! The command line (`--option`, `--NAME VALUE`, `--[no-]NAME`,
//! `--extra-NAME VALUE`) applies on top through [`Settings::set`]. Builds,
//! substitution, fetchers, experimental features and the daemon all take
//! their configuration from one [`Settings`] value.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::Result;
use crate::binary_cache::redact_url;
use crate::build::BuildOptions;
use crate::retry::Retry;

pub const DEFAULT_CACHE: &str = "https://cache.nixos.org/";
pub const DEFAULT_CACHE_KEY: &str =
    "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=";

/// The shape of a setting's value, which decides the command line flags
/// it gets: `--NAME`/`--no-NAME` for Booleans, `--NAME VALUE` for the
/// others and `--extra-NAME VALUE` for lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Bool,
    List,
    Value,
}

/// `NIX_SSL_CERT_FILE`, which `cranix` sets when it starts where the user
/// did not.
fn ca_file_of_env() -> Option<&'static str> {
    static FILE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    let file = FILE.get_or_init(|| std::env::var("NIX_SSL_CERT_FILE").ok());
    file.as_deref().filter(|f| !f.is_empty())
}

/// The default of `ssl-cert-file`, if the file is there.
pub(crate) fn default_ca_file() -> Option<String> {
    let there = |f: &&str| std::path::Path::new(f).exists();
    ca_file_of_env().filter(there).map(str::to_string)
}

/// Settings cranix parses but has no behaviour for: the value they hold by
/// default, so `config show` reports them as Nix does. They are kept in
/// [`BuildOptions::accepted`](crate::build::BuildOptions).
pub fn accepted_default(name: &str) -> Option<&'static str> {
    Some(match name {
        "fsync-store-paths" => "false",
        "json-log-path" => "",
        "narinfo-cache-meta-ttl" => "604800",
        "http3" => "false",
        "trace-import-from-derivation" => "false",
        "abort-on-warn" => match std::env::var("NIX_ABORT_ON_WARN").as_deref() {
            Ok("1" | "true" | "yes") => "true",
            _ => "false",
        },
        "accept-flake-config" => "false",
        "allow-import-from-derivation" => "true",
        "allow-symlinked-store" => "false",
        "allow-unsafe-native-code-during-evaluation" => "false",
        "allowed-uris" => "",
        "always-allow-substitutes" => "false",
        "auto-optimise-store" => "false",
        "build-dir" => "",
        "build-hook" => "nix __build-remote",
        "build-poll-interval" => "5",
        "builders-use-substitutes" => "false",
        "commit-lock-file-summary" => "",
        "compress-build-log" => "true",
        "connect-timeout" => "15",
        "debugger-on-trace" => "false",
        "debugger-on-warn" => "false",
        "diff-hook" => "",
        "download-buffer-size" => "1048576",
        "download-speed" => "0",
        "eval-attrset-update-layer-rhs-threshold" => "16",
        "eval-system" => "",
        "extra-platforms" => "",
        "fallback" => "false",
        "fsync-metadata" => "true",
        "gc-reserved-space" => "8388608",
        "hashed-mirrors" => "",
        "http-connections" => "25",
        "http2" => "true",
        "ignore-try" => "false",
        "impersonate-linux-26" => "false",
        "impure-env" => "",
        "keep-build-log" => "true",
        "keep-derivations" => "true",
        "keep-outputs" => "false",
        "max-build-log-size" => "0",
        "max-free" => "9223372036854775807",
        "min-free" => "0",
        "min-free-check-interval" => "5",
        "nar-buffer-size" => "33554432",
        "nix-path" => "",
        "nix-shell-always-looks-for-shell-nix" => "true",
        "nix-shell-shebang-arguments-relative-to-script" => "true",
        "plugin-files" => "",
        "post-build-hook" => "",
        "pre-build-hook" => "",
        "preallocate-contents" => "false",
        "print-missing" => "true",
        "pure-eval" => "false",
        "record-sources" => "false",
        "require-drop-supplementary-groups" => "false",
        "restrict-eval" => "false",
        "run-diff-hook" => "false",
        "sbom-creator" => "",
        "show-trace" => "false",
        "ssl-cert-file" => ca_file_of_env().unwrap_or("/etc/ssl/certs/ca-certificates.crt"),
        "stalled-download-timeout" => "300",
        "store" => "auto",
        "sync-before-registering" => "false",
        "trace-function-calls" => "false",
        "trace-verbose" => "false",
        "trust-tarballs-from-git-forges" => "true",
        "upgrade-nix-store-path-url" => {
            "https://github.com/NixOS/nixpkgs/raw/master/nixos/modules/installer/tools/nix-fallback-paths.nix"
        }
        "use-case-hack" => match cfg!(target_os = "macos") {
            true => "true",
            false => "false",
        },
        "use-sqlite-wal" => "true",
        "user-agent-suffix" => "",
        "warn-large-path-threshold" => "0",
        "warn-short-path-literals" => "false",
        _ => return None,
    })
}

/// `value` for the setting `name` of [`accepted_default`] as it is shown,
/// checked as far as its kind goes.
pub fn normalize(name: &str, value: &str) -> Result<String> {
    let is_int = || accepted_default(name).is_some_and(|d| d.parse::<u64>().is_ok());
    Ok(match Settings::kind(name) {
        Some(Kind::Bool) => parse_bool(name, value)?.to_string(),
        Some(Kind::Value) if is_int() => parse_int::<u64>(name, value)?.to_string(),
        _ => value.to_string(),
    })
}

/// Every setting of Nix 2.35.6, with its deprecated aliases. Settings in
/// this table that cranix does not use are accepted silently, so that the
/// system's `nix.conf` loads without warnings.
const NIX_SETTINGS: &[(&str, Kind)] = {
    use Kind::*;
    &[
        ("abort-on-warn", Bool),
        ("accept-flake-config", Bool),
        ("access-tokens", List),
        ("allow-dirty", Bool),
        ("allow-dirty-locks", Bool),
        ("allow-import-from-derivation", Bool),
        ("allow-new-privileges", Bool),
        ("allow-symlinked-store", Bool),
        ("allow-unsafe-native-code-during-evaluation", Bool),
        ("allowed-impure-host-deps", List),
        ("allowed-uris", List),
        ("allowed-users", List),
        ("always-allow-substitutes", Bool),
        ("auto-allocate-uids", Bool),
        ("auto-optimise-store", Bool),
        ("bash-prompt", Value),
        ("bash-prompt-prefix", Value),
        ("bash-prompt-suffix", Value),
        ("binary-cache-public-keys", List),
        ("binary-caches", List),
        ("binary-caches-parallel-connections", Value),
        ("build-chroot-dirs", List),
        ("build-compress-log", Bool),
        ("build-cores", Value),
        ("build-dir", Value),
        ("build-extra-platforms", List),
        ("build-fallback", Bool),
        ("build-hook", List),
        ("build-impersonate-linux-26", Bool),
        ("build-keep-log", Bool),
        ("build-max-jobs", Value),
        ("build-max-log-size", Value),
        ("build-max-silent-time", Value),
        ("build-poll-interval", Value),
        ("build-sandbox-paths", List),
        ("build-timeout", Value),
        ("build-use-chroot", Bool),
        ("build-use-sandbox", Bool),
        ("build-use-substitutes", Bool),
        ("build-users-group", Value),
        ("builders", Value),
        ("builders-use-substitutes", Bool),
        ("commit-lock-file-summary", Value),
        ("commit-lockfile-summary", Value),
        ("compress-build-log", Bool),
        ("connect-timeout", Value),
        ("cores", Value),
        ("darwin-log-sandbox-violations", Bool),
        ("debugger-on-trace", Bool),
        ("debugger-on-warn", Bool),
        ("diff-hook", Value),
        ("download-attempts", Value),
        ("eval-attrset-update-layer-rhs-threshold", Value),
        ("external-builders", Value),
        ("filetransfer-retry-attempts", Value),
        ("filetransfer-retry-delay", Value),
        ("filetransfer-retry-delay-rate-limited", Value),
        ("filetransfer-retry-jitter", Bool),
        ("filetransfer-retry-max-delay", Value),
        ("fsync-store-paths", Bool),
        ("http3", Bool),
        ("json-log-path", Value),
        ("narinfo-cache-meta-ttl", Value),
        ("substitution-max-jobs", Value),
        ("trace-import-from-derivation", Bool),
        ("download-buffer-size", Value),
        ("download-speed", Value),
        ("env-keep-derivations", Bool),
        ("eval-cache", Bool),
        ("eval-profile-file", Value),
        ("eval-profiler", Value),
        ("eval-profiler-frequency", Value),
        ("eval-system", Value),
        ("deprecation-errors", List),
        ("deprecation-warnings", List),
        ("experimental-features", List),
        ("lint-absolute-path-literals", Value),
        ("lint-short-path-literals", Value),
        ("lint-url-literals", Value),
        ("extra-platforms", List),
        ("fallback", Bool),
        ("filter-syscalls", Bool),
        ("flake-registry", Value),
        ("fsync-metadata", Bool),
        ("gc-keep-derivations", Bool),
        ("gc-keep-outputs", Bool),
        ("gc-reserved-space", Value),
        ("hashed-mirrors", List),
        ("http-connections", Value),
        ("http2", Bool),
        ("id-count", Value),
        ("ignore-try", Bool),
        ("ignored-acls", List),
        ("impersonate-linux-26", Bool),
        ("impure-env", List),
        ("keep-build-log", Bool),
        ("keep-derivations", Bool),
        ("keep-env-derivations", Bool),
        ("keep-failed", Bool),
        ("keep-going", Bool),
        ("keep-outputs", Bool),
        ("log-lines", Value),
        ("max-build-log-size", Value),
        ("max-call-depth", Value),
        ("max-free", Value),
        ("max-jobs", Value),
        ("max-silent-time", Value),
        ("max-substitution-jobs", Value),
        ("min-free", Value),
        ("min-free-check-interval", Value),
        ("nar-buffer-size", Value),
        ("narinfo-cache-negative-ttl", Value),
        ("narinfo-cache-positive-ttl", Value),
        ("netrc-file", Value),
        ("nix-path", List),
        ("nix-shell-always-looks-for-shell-nix", Bool),
        ("nix-shell-shebang-arguments-relative-to-script", Bool),
        ("pkcs11-module", Value),
        ("pkcs11-pin-file", Value),
        ("plugin-files", List),
        ("post-build-hook", Value),
        ("pre-build-hook", Value),
        ("preallocate-contents", Bool),
        ("print-missing", Bool),
        ("pure-eval", Bool),
        ("record-sources", Bool),
        ("require-drop-supplementary-groups", Bool),
        ("require-sigs", Bool),
        ("restrict-eval", Bool),
        ("run-diff-hook", Bool),
        ("sandbox", Bool),
        ("sandbox-build-dir", Value),
        ("sandbox-dev-shm-size", Value),
        ("sandbox-fallback", Bool),
        ("sandbox-paths", List),
        ("sbom-creator", Value),
        ("secret-key-files", List),
        ("signer", Value),
        ("signer-allow", List),
        ("signer-audit-log", Value),
        ("signer-rate-limit", Value),
        ("signer-trusted-builders", List),
        ("signer-verify-from", List),
        ("show-trace", Bool),
        ("ssl-cert-file", Value),
        ("stalled-download-timeout", Value),
        ("start-id", Value),
        ("store", Value),
        ("store-dir", Value),
        ("state-dir", Value),
        ("substitute", Bool),
        ("substituters", List),
        ("sync-before-registering", Bool),
        ("system", Value),
        ("system-features", List),
        ("tarball-ttl", Value),
        ("timeout", Value),
        ("trace-function-calls", Bool),
        ("trace-verbose", Bool),
        ("trust-tarballs-from-git-forges", Bool),
        ("trusted-binary-caches", List),
        ("trusted-public-keys", List),
        ("trusted-substituters", List),
        ("trusted-users", List),
        ("upgrade-nix-store-path-url", Value),
        ("upload-jobs", Value),
        ("upload-exclude-classes", List),
        ("upload-exclude-hosts", List),
        ("upload-exclude-local", Bool),
        ("upload-exclude-names", List),
        ("upload-required", Bool),
        ("upload-to", Value),
        ("upload-types", List),
        ("use-case-hack", Bool),
        ("use-cgroups", Bool),
        ("use-registries", Bool),
        ("use-sqlite-wal", Bool),
        ("use-xdg-base-directories", Bool),
        ("user-agent-suffix", Value),
        ("warn-dirty", Bool),
        ("warn-large-path-threshold", Value),
        ("warn-short-path-literals", Bool),
    ]
};

/// Settings of the fetchers and the flake registry.
#[derive(Clone, Debug)]
pub struct FetchSettings {
    /// Seconds a cached download or ref lookup stays fresh.
    pub tarball_ttl: u64,
    /// URL or path of the global flake registry; empty disables it.
    pub flake_registry: String,
    /// Host to token, sent to GitHub, GitLab and SourceHut.
    pub access_tokens: BTreeMap<String, String>,
    pub allow_dirty: bool,
    pub warn_dirty: bool,
    /// Whether a lock file may hold inputs known by their NAR hash alone.
    pub allow_dirty_locks: bool,
    pub use_registries: bool,
    /// The directory of the system `nix.conf` and `registry.json`.
    pub nix_conf_dir: String,
}

impl Default for FetchSettings {
    fn default() -> Self {
        FetchSettings {
            tarball_ttl: 3600,
            flake_registry: "https://channels.nixos.org/flake-registry.json".into(),
            access_tokens: BTreeMap::new(),
            allow_dirty: true,
            warn_dirty: true,
            allow_dirty_locks: false,
            use_registries: true,
            nix_conf_dir: nix_conf_dir().to_string_lossy().into_owned(),
        }
    }
}

/// The settings a client sends to a daemon when the user sets them. The
/// ones the protocol has fields for, such as `cores`, are left out.
const DAEMON_SETTINGS: &[&str] = &[
    "allow-new-privileges",
    "allowed-impure-host-deps",
    "auto-allocate-uids",
    "build-dir",
    "build-users-group",
    "builders",
    "darwin-log-sandbox-violations",
    "external-builders",
    "extra-platforms",
    "filter-syscalls",
    "id-count",
    "max-substitution-jobs",
    "narinfo-cache-negative-ttl",
    "narinfo-cache-positive-ttl",
    "netrc-file",
    "record-sources",
    "require-sigs",
    "sandbox",
    "sandbox-build-dir",
    "sandbox-dev-shm-size",
    "sandbox-fallback",
    "sandbox-paths",
    "start-id",
    "substituters",
    "system-features",
    "timeout",
    "trusted-public-keys",
    "use-cgroups",
];

#[derive(Clone, Debug)]
pub struct Settings {
    /// The names among [`DAEMON_SETTINGS`] set outside the system's
    /// `nix.conf`, which a daemon reads itself.
    pub overridden: BTreeSet<&'static str>,
    /// The names of all settings that were given somewhere.
    pub given: BTreeSet<String>,
    /// Whether the command line has `pure-eval`.
    pub pure_eval_given: bool,
    pub substituters: Vec<String>,
    /// `trusted-substituters`: caches daemon clients may choose with
    /// `substituters` in addition to the daemon's own.
    pub trusted_substituters: Vec<String>,
    pub trusted_public_keys: Vec<String>,
    pub require_sigs: bool,
    /// Whether `realise` and `storePath` may use substituters at all.
    pub substitute: bool,
    pub secret_key_files: Vec<String>,
    /// `pkcs11-module`: the PKCS#11 library that key URIs are opened with.
    pub pkcs11_module: String,
    /// `pkcs11-pin-file`: the file holding the token's user PIN.
    pub pkcs11_pin_file: String,
    /// `signer`: a remote signer (`ssh://host?key=name` or
    /// `unix:///path?key=name`) that signs in addition to the keys.
    pub signer: String,
    /// `signer-verify-from`: the caches in which `signer serve` looks for
    /// the NAR of a path before it signs the path.
    pub signer_verify_from: Vec<String>,
    /// `signer-trusted-builders`: public keys whose signed provenance lets
    /// `signer serve` sign a path it has not hashed itself.
    pub signer_trusted_builders: Vec<String>,
    /// `signer-allow`: what `signer serve` signs besides store paths
    /// (`realisation`, `dsse`, `cosign`).
    pub signer_allow: Vec<String>,
    /// `signer-rate-limit`: signatures per minute `signer serve` makes at
    /// most; 0 for no limit.
    pub signer_rate_limit: u64,
    /// `signer-audit-log`: the append-only log of `signer serve`.
    pub signer_audit_log: String,
    pub max_substitution_jobs: usize,
    /// Seconds for which a cache's answer that it has a path, or that it
    /// does not, is remembered.
    pub narinfo_cache_positive_ttl: u64,
    pub narinfo_cache_negative_ttl: u64,
    /// Credentials for HTTP caches, used when the file exists.
    pub netrc_file: String,
    /// The `filetransfer-retry-*` settings.
    pub retry: Retry,
    pub experimental_features: BTreeSet<String>,
    /// cranix only: deprecated language constructs to warn about and to
    /// reject, by their Lix names (`url-literals`, `cur-pos`, …).
    pub deprecation_warnings: Vec<String>,
    pub deprecation_errors: Vec<String>,
    /// `lint-url-literals`, `lint-short-path-literals` and
    /// `lint-absolute-path-literals` of Nix 2.35: `ignore`, `warn` or
    /// `fatal`, by setting name.
    pub literal_lints: BTreeMap<String, String>,
    /// `max-call-depth`: how deep function calls may nest.
    pub max_call_depth: usize,
    /// `eval-profiler`: `disabled` or `flamegraph`.
    pub eval_profiler: String,
    /// `eval-profile-file`: where the profile is written.
    pub eval_profile_file: String,
    /// `eval-profiler-frequency`: samples per second; 0 samples after
    /// every function call.
    pub eval_profiler_frequency: u64,
    /// `use-xdg-base-directories`: keep the profile link and `nix-env`'s
    /// default expression in `$XDG_STATE_HOME/nix`.
    pub use_xdg_base_directories: bool,
    /// `env-keep-derivations`: record and keep the derivations of the
    /// packages in `nix-env` user environments.
    pub env_keep_derivations: bool,
    /// Remote builders in the machines format, or `@FILE`.
    pub builders: String,
    /// Users (or `@group`s, or `*`) the daemon trusts.
    pub trusted_users: Vec<String>,
    /// Users allowed to connect to the daemon.
    pub allowed_users: Vec<String>,
    /// The build settings; `system` is also `builtins.currentSystem`.
    pub build: BuildOptions,
    pub fetch: FetchSettings,
    /// The cache builds upload each output to; empty for none.
    pub upload_to: String,
    /// The prompt of `develop`'s interactive bash, and text around it.
    pub bash_prompt: String,
    pub bash_prompt_prefix: String,
    pub bash_prompt_suffix: String,
    /// How many uploads run at once.
    pub upload_jobs: usize,
    /// Whether a failed upload fails the build.
    pub upload_required: bool,
    /// `upload-types`, `upload-exclude-classes`: names, checked when used.
    pub upload_types: Vec<String>,
    pub upload_exclude_classes: Vec<String>,
    pub upload_exclude_hosts: Vec<String>,
    pub upload_exclude_names: Vec<String>,
    pub upload_exclude_local: bool,
    /// Whether flake installables use the evaluation cache.
    pub eval_cache: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            overridden: BTreeSet::new(),
            given: BTreeSet::new(),
            pure_eval_given: false,
            substituters: vec![DEFAULT_CACHE.into()],
            trusted_substituters: Vec::new(),
            trusted_public_keys: vec![DEFAULT_CACHE_KEY.into()],
            require_sigs: true,
            substitute: true,
            secret_key_files: Vec::new(),
            pkcs11_module: String::new(),
            pkcs11_pin_file: String::new(),
            signer: String::new(),
            signer_verify_from: Vec::new(),
            signer_trusted_builders: Vec::new(),
            signer_allow: Vec::new(),
            signer_rate_limit: 600,
            signer_audit_log: String::new(),
            max_substitution_jobs: 16,
            narinfo_cache_positive_ttl: crate::narinfo_cache::DEFAULT_POSITIVE_TTL,
            narinfo_cache_negative_ttl: crate::narinfo_cache::DEFAULT_NEGATIVE_TTL,
            netrc_file: default_netrc().to_string_lossy().into_owned(),
            retry: Retry::default(),
            experimental_features: BTreeSet::new(),
            deprecation_warnings: Vec::new(),
            deprecation_errors: Vec::new(),
            literal_lints: BTreeMap::new(),
            max_call_depth: 10_000,
            eval_profiler: "disabled".into(),
            eval_profile_file: "nix.profile".into(),
            eval_profiler_frequency: 99,
            use_xdg_base_directories: false,
            env_keep_derivations: false,
            builders: format!("@{}", nix_conf_dir().join("machines").display()),
            trusted_users: vec!["root".into()],
            allowed_users: vec!["*".into()],
            build: BuildOptions::default(),
            fetch: FetchSettings::default(),
            upload_to: String::new(),
            bash_prompt: String::new(),
            bash_prompt_prefix: String::new(),
            bash_prompt_suffix: String::new(),
            upload_jobs: 4,
            upload_required: false,
            upload_types: Vec::new(),
            upload_exclude_classes: Vec::new(),
            upload_exclude_hosts: Vec::new(),
            upload_exclude_names: Vec::new(),
            upload_exclude_local: false,
            eval_cache: true,
        }
    }
}

/// Parses a Boolean the way Nix does.
pub fn parse_bool(name: &str, v: &str) -> Result<bool> {
    match v {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(format!("Boolean setting '{name}' has invalid value '{v}'")),
    }
}

/// The setting an old name of Nix stands for. None of the aliases is a
/// list, so `extra-` forms are left as they are, and warned about under
/// the name that was written.
fn canonical_alias(name: &str) -> &str {
    match name {
        "commit-lockfile-summary" => "commit-lock-file-summary",
        "build-compress-log" => "compress-build-log",
        "binary-caches-parallel-connections" => "http-connections",
        "build-impersonate-linux-26" => "impersonate-linux-26",
        "build-keep-log" => "keep-build-log",
        "build-fallback" => "fallback",
        "build-max-log-size" => "max-build-log-size",
        "download-attempts" => "filetransfer-retry-attempts",
        "env-keep-derivations" => "keep-env-derivations",
        "gc-keep-derivations" => "keep-derivations",
        "gc-keep-outputs" => "keep-outputs",
        "substitution-max-jobs" => "max-substitution-jobs",
        n => n,
    }
}

/// Parses an integer, which may end with a unit as in Nix: `K`, `M`, `G` or
/// `T`, each 1024 times the one before.
pub(crate) fn parse_int<T: TryFrom<u64>>(name: &str, v: &str) -> Result<T> {
    let shift = match v.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => 10,
        Some('M') => 20,
        Some('G') => 30,
        Some('T') => 40,
        _ => 0,
    };
    let digits = if shift == 0 { v } else { &v[..v.len() - 1] };
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(1 << shift))
        .and_then(|n| T::try_from(n).ok())
        .ok_or_else(|| format!("setting '{name}' has invalid value '{v}'"))
}

fn words(v: &str) -> Vec<String> {
    v.split_whitespace().map(str::to_string).collect()
}

fn set_list(list: &mut Vec<String>, extra: bool, value: &str) {
    if !extra {
        list.clear();
    }
    list.extend(words(value));
}

/// Keeps the first of URLs that differ only in a trailing slash.
fn dedup_urls(urls: &mut Vec<String>) {
    let key = |u: &str| {
        let (base, query) = u.split_once('?').map_or((u, None), |(b, q)| (b, Some(q)));
        (
            base.trim_end_matches('/').to_string(),
            query.map(str::to_string),
        )
    };
    let mut seen = BTreeSet::new();
    urls.retain(|u| seen.insert(key(u)));
}

/// Prints `warning: unknown setting 'NAME'` once per name and process.
fn warn_unknown(name: &str) {
    static WARNED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    if WARNED.lock().unwrap().insert(name.to_string()) {
        crate::note!("warning: unknown setting '{name}'");
    }
}

impl Settings {
    /// Fails unless the experimental feature `name` is enabled.
    pub fn require_feature(&self, name: &str) -> Result<()> {
        match self.experimental_features.contains(name) {
            true => Ok(()),
            false => Err(crate::build::disabled_feature(name)),
        }
    }

    /// The kind of the setting `name` (without an `extra-` prefix), if Nix
    /// or cranix knows it.
    pub fn kind(name: &str) -> Option<Kind> {
        NIX_SETTINGS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, k)| *k)
    }

    /// Applies one setting. Unknown names produce a warning, like Nix.
    pub fn set(&mut self, name: &str, value: &str) -> Result<()> {
        let name = canonical_alias(name);
        if !self.apply(name, value)? {
            // A name of its own first: `extra-platforms` is a setting, not
            // an addition to `platforms`.
            let base = name.strip_prefix("extra-").unwrap_or(name);
            let known = Settings::kind(name).is_some() || Settings::kind(base) == Some(Kind::List);
            if !known {
                warn_unknown(name);
            }
        }
        // `extra-platforms` has a name of its own.
        let find = |n: &str| {
            let n = match n {
                "binary-cache-public-keys" => "trusted-public-keys",
                "binary-caches" => "substituters",
                "build-chroot-dirs" | "build-sandbox-paths" => "sandbox-paths",
                "build-extra-platforms" => "extra-platforms",
                "build-timeout" => "timeout",
                "build-use-chroot" | "build-use-sandbox" => "sandbox",
                n => n,
            };
            DAEMON_SETTINGS.iter().find(|s| **s == n)
        };
        self.pure_eval_given |= name == "pure-eval";
        self.given.insert(name.to_string());
        if let Some(n) = find(name).or_else(|| find(name.strip_prefix("extra-")?)) {
            self.overridden.insert(n);
        }
        Ok(())
    }

    /// Applies a setting cranix uses; `Ok(false)` for any other name.
    fn apply(&mut self, name: &str, value: &str) -> Result<bool> {
        let (base, extra) = match name.strip_prefix("extra-") {
            Some(b) => (b, true),
            None => (name, false),
        };
        match base {
            "substituters" | "binary-caches" => {
                set_list(&mut self.substituters, extra, value);
                dedup_urls(&mut self.substituters);
            }
            "trusted-substituters" | "trusted-binary-caches" => {
                set_list(&mut self.trusted_substituters, extra, value)
            }
            "trusted-public-keys" | "binary-cache-public-keys" => {
                set_list(&mut self.trusted_public_keys, extra, value)
            }
            "secret-key-files" => set_list(&mut self.secret_key_files, extra, value),
            "trusted-users" => set_list(&mut self.trusted_users, extra, value),
            "upload-types" => set_list(&mut self.upload_types, extra, value),
            "upload-exclude-classes" => set_list(&mut self.upload_exclude_classes, extra, value),
            "upload-exclude-hosts" => set_list(&mut self.upload_exclude_hosts, extra, value),
            "upload-exclude-names" => set_list(&mut self.upload_exclude_names, extra, value),
            "allowed-users" => set_list(&mut self.allowed_users, extra, value),
            "deprecation-warnings" => set_list(&mut self.deprecation_warnings, extra, value),
            "deprecation-errors" => set_list(&mut self.deprecation_errors, extra, value),
            // The old name of one of the lints.
            "warn-short-path-literals" => {
                crate::note!(
                    "warning: 'warn-short-path-literals' is deprecated, use 'lint-short-path-literals = warn' instead"
                );
                let v = if parse_bool(name, value)? {
                    "warn"
                } else {
                    "ignore"
                };
                self.literal_lints
                    .insert("lint-short-path-literals".to_string(), v.to_string());
                return self.build.set(name, value);
            }
            "lint-url-literals" | "lint-short-path-literals" | "lint-absolute-path-literals" => {
                let v = value.trim();
                if !matches!(v, "ignore" | "warn" | "fatal") {
                    return Err(format!(
                        "option '{base}' has invalid value '{v}' (expected 'ignore', 'warn', or 'fatal')"
                    ));
                }
                self.literal_lints.insert(base.to_string(), v.to_string());
            }
            "max-call-depth" => self.max_call_depth = parse_int(name, value)?,
            "eval-profiler" => {
                let v = value.trim();
                if !matches!(v, "disabled" | "flamegraph") {
                    return Err(format!("option 'eval-profiler' has invalid value '{v}'"));
                }
                self.eval_profiler = v.to_string();
            }
            "eval-profile-file" => self.eval_profile_file = value.to_string(),
            "eval-profiler-frequency" => self.eval_profiler_frequency = parse_int(name, value)?,
            "experimental-features" => {
                if !extra {
                    self.experimental_features.clear();
                }
                self.experimental_features.extend(words(value));
                if self.experimental_features.remove("no-url-literals") {
                    crate::note!(
                        "warning: experimental feature 'no-url-literals' has been stabilized and renamed; use 'lint-url-literals = fatal' setting instead"
                    );
                }
                if self.experimental_features.contains("flakes") {
                    self.experimental_features.insert("fetch-tree".into());
                }
                self.sync_features();
            }
            "access-tokens" => {
                if !extra {
                    self.fetch.access_tokens.clear();
                }
                for tok in value.split_whitespace() {
                    if let Some((h, t)) = tok.split_once('=') {
                        self.fetch
                            .access_tokens
                            .insert(h.to_string(), t.to_string());
                    }
                }
            }
            _ if extra => return self.build.set(name, value),
            "require-sigs" => self.require_sigs = parse_bool(name, value)?,
            "substitute" | "build-use-substitutes" => {
                self.substitute = parse_bool(name, value)?;
                self.build.substitute = self.substitute;
            }
            "max-substitution-jobs" => self.max_substitution_jobs = parse_int(name, value)?,
            "narinfo-cache-positive-ttl" => {
                self.narinfo_cache_positive_ttl = parse_int(name, value)?
            }
            "narinfo-cache-negative-ttl" => {
                self.narinfo_cache_negative_ttl = parse_int(name, value)?
            }
            "netrc-file" => self.netrc_file = value.to_string(),
            "upload-to" => self.upload_to = value.to_string(),
            "bash-prompt" => self.bash_prompt = value.to_string(),
            "bash-prompt-prefix" => self.bash_prompt_prefix = value.to_string(),
            "bash-prompt-suffix" => self.bash_prompt_suffix = value.to_string(),
            "pkcs11-module" => self.pkcs11_module = value.to_string(),
            "pkcs11-pin-file" => self.pkcs11_pin_file = value.to_string(),
            "signer" => self.signer = value.to_string(),
            "signer-verify-from" => set_list(&mut self.signer_verify_from, extra, value),
            "signer-trusted-builders" => set_list(&mut self.signer_trusted_builders, extra, value),
            "signer-allow" => set_list(&mut self.signer_allow, extra, value),
            "signer-rate-limit" => self.signer_rate_limit = parse_int(name, value)?,
            "signer-audit-log" => self.signer_audit_log = value.to_string(),
            "upload-jobs" => self.upload_jobs = parse_int(name, value)?,
            "upload-required" => self.upload_required = parse_bool(name, value)?,
            "upload-exclude-local" => self.upload_exclude_local = parse_bool(name, value)?,
            "eval-cache" => self.eval_cache = parse_bool(name, value)?,
            "filetransfer-retry-attempts" => self.retry.attempts = parse_int(name, value)?,
            "filetransfer-retry-delay" => self.retry.delay = parse_int(name, value)?,
            "filetransfer-retry-delay-rate-limited" => {
                self.retry.delay_rate_limited = parse_int(name, value)?
            }
            "filetransfer-retry-max-delay" => self.retry.max_delay = parse_int(name, value)?,
            "filetransfer-retry-jitter" => self.retry.jitter = parse_bool(name, value)?,
            "builders" => self.builders = value.to_string(),
            "use-xdg-base-directories" => self.use_xdg_base_directories = parse_bool(name, value)?,
            "keep-env-derivations" => self.env_keep_derivations = parse_bool(name, value)?,
            "system" => self.build.system = value.to_string(),
            "tarball-ttl" => self.fetch.tarball_ttl = parse_int(name, value)?,
            "flake-registry" => self.fetch.flake_registry = value.to_string(),
            "allow-dirty" => self.fetch.allow_dirty = parse_bool(name, value)?,
            "warn-dirty" => self.fetch.warn_dirty = parse_bool(name, value)?,
            "allow-dirty-locks" => self.fetch.allow_dirty_locks = parse_bool(name, value)?,
            "use-registries" => self.fetch.use_registries = parse_bool(name, value)?,
            _ => return self.build.set(name, value),
        }
        Ok(true)
    }

    /// Copies the experimental features the builder acts on into it.
    fn sync_features(&mut self) {
        cranix_core::hash::enable_blake3(self.experimental_features.contains("blake3-hashes"));
        self.build.ca_derivations = self.experimental_features.contains("ca-derivations");
        self.build.impure_derivations = self.experimental_features.contains("impure-derivations");
        self.build.external_builders_enabled =
            self.experimental_features.contains("external-builders");
        self.build.cgroups_feature = self.experimental_features.contains("cgroups");
        self.build.impure_env_feature = self
            .experimental_features
            .contains("configurable-impure-env");
        self.build.auto_allocate_uids_feature =
            self.experimental_features.contains("auto-allocate-uids");
    }

    /// How many requests to make at a time, `http-connections`. As many as
    /// make sense for 0, which stands for no limit.
    pub fn http_connections(&self) -> Result<usize> {
        let name = "http-connections";
        Ok(
            match parse_int(name, &self.get(name).unwrap_or_default())? {
                0 => 100,
                n => n,
            },
        )
    }

    /// The value of a setting cranix uses, as `nix.conf` would spell it.
    pub fn get(&self, name: &str) -> Option<String> {
        let list = |l: &[String]| l.join(" ");
        let b = &self.build;
        Some(match name {
            "substituters" => list(&self.substituters),
            "trusted-substituters" => list(&self.trusted_substituters),
            "trusted-public-keys" => list(&self.trusted_public_keys),
            "secret-key-files" => list(&self.secret_key_files),
            "trusted-users" => list(&self.trusted_users),
            "allowed-users" => list(&self.allowed_users),
            "deprecation-warnings" => list(&self.deprecation_warnings),
            "deprecation-errors" => list(&self.deprecation_errors),
            "lint-url-literals" | "lint-short-path-literals" | "lint-absolute-path-literals" => {
                self.literal_lints
                    .get(name)
                    .cloned()
                    .unwrap_or_else(|| "ignore".into())
            }
            "experimental-features" => self
                .experimental_features
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(" "),
            "require-sigs" => self.require_sigs.to_string(),
            "use-xdg-base-directories" => self.use_xdg_base_directories.to_string(),
            "keep-env-derivations" => self.env_keep_derivations.to_string(),
            "substitute" => self.substitute.to_string(),
            "max-substitution-jobs" => self.max_substitution_jobs.to_string(),
            "max-call-depth" => self.max_call_depth.to_string(),
            "eval-profiler" => self.eval_profiler.clone(),
            "eval-profile-file" => self.eval_profile_file.clone(),
            "eval-profiler-frequency" => self.eval_profiler_frequency.to_string(),
            "narinfo-cache-positive-ttl" => self.narinfo_cache_positive_ttl.to_string(),
            "narinfo-cache-negative-ttl" => self.narinfo_cache_negative_ttl.to_string(),
            "netrc-file" => self.netrc_file.clone(),
            "upload-to" => self.upload_to.clone(),
            "bash-prompt" => self.bash_prompt.clone(),
            "bash-prompt-prefix" => self.bash_prompt_prefix.clone(),
            "bash-prompt-suffix" => self.bash_prompt_suffix.clone(),
            "pkcs11-module" => self.pkcs11_module.clone(),
            "pkcs11-pin-file" => self.pkcs11_pin_file.clone(),
            "signer" => self.signer.clone(),
            "signer-verify-from" => list(&self.signer_verify_from),
            "signer-trusted-builders" => list(&self.signer_trusted_builders),
            "signer-allow" => list(&self.signer_allow),
            "signer-rate-limit" => self.signer_rate_limit.to_string(),
            "signer-audit-log" => self.signer_audit_log.clone(),
            "upload-jobs" => self.upload_jobs.to_string(),
            "upload-required" => self.upload_required.to_string(),
            "upload-types" => list(&self.upload_types),
            "upload-exclude-classes" => list(&self.upload_exclude_classes),
            "upload-exclude-hosts" => list(&self.upload_exclude_hosts),
            "upload-exclude-names" => list(&self.upload_exclude_names),
            "upload-exclude-local" => self.upload_exclude_local.to_string(),
            "eval-cache" => self.eval_cache.to_string(),
            "filetransfer-retry-attempts" => self.retry.attempts.to_string(),
            "filetransfer-retry-delay" => self.retry.delay.to_string(),
            "filetransfer-retry-delay-rate-limited" => self.retry.delay_rate_limited.to_string(),
            "filetransfer-retry-max-delay" => self.retry.max_delay.to_string(),
            "filetransfer-retry-jitter" => self.retry.jitter.to_string(),
            "builders" => self.builders.clone(),
            "system" => b.system.clone(),
            "tarball-ttl" => self.fetch.tarball_ttl.to_string(),
            "flake-registry" => self.fetch.flake_registry.clone(),
            "allow-dirty" => self.fetch.allow_dirty.to_string(),
            "allow-dirty-locks" => self.fetch.allow_dirty_locks.to_string(),
            "warn-dirty" => self.fetch.warn_dirty.to_string(),
            "use-registries" => self.fetch.use_registries.to_string(),
            "access-tokens" => self
                .fetch
                .access_tokens
                .iter()
                .map(|(h, t)| format!("{h}={t}"))
                .collect::<Vec<_>>()
                .join(" "),
            "sandbox" => b.sandbox.name().to_string(),
            "sandbox-paths" => list(&b.sandbox_paths),
            "sandbox-fallback" => b.sandbox_fallback.to_string(),
            "sandbox-build-dir" => b.sandbox_build_dir.clone(),
            "build-dir" => b.build_dir.clone(),
            "external-builders" => crate::external_builder::show(&b.external_builders),
            "sandbox-dev-shm-size" => b.sandbox_dev_shm_size.clone(),
            "post-build-hook" => b.post_build_hook.clone(),
            "allowed-impure-host-deps" => list(&b.allowed_impure_host_deps),
            "darwin-log-sandbox-violations" => b.darwin_log_sandbox_violations.to_string(),
            "system-features" => list(&b.system_features),
            "timeout" => b.timeout.to_string(),
            "max-silent-time" => b.max_silent_time.to_string(),
            "keep-failed" => b.keep_failed.to_string(),
            "keep-going" => b.keep_going.to_string(),
            "log-lines" => b.log_lines.to_string(),
            "build-users-group" => b.build_users_group.clone(),
            "auto-allocate-uids" => b.auto_allocate_uids.to_string(),
            "start-id" => b.start_id.to_string(),
            "id-count" => b.id_count.to_string(),
            "filter-syscalls" => b.filter_syscalls.to_string(),
            "allow-new-privileges" => b.allow_new_privileges.to_string(),
            "use-cgroups" => b.use_cgroups.to_string(),
            "max-jobs" => b.jobs.to_string(),
            "extra-platforms" => list(&b.extra_platforms),
            "cores" => b.cores.to_string(),
            _ => {
                if let Some(v) = b.accepted.get(name) {
                    return Some(v.clone());
                }
                return accepted_default(name).map(String::from);
            }
        })
    }

    /// [`Settings::get`] with secrets hidden: substituter URLs through
    /// [`redact_url`] and the tokens of `access-tokens`.
    pub fn get_shown(&self, name: &str) -> Option<String> {
        match name {
            "substituters" => Some(
                self.substituters
                    .iter()
                    .map(|u| redact_url(u))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            "trusted-substituters" => Some(
                self.trusted_substituters
                    .iter()
                    .map(|u| redact_url(u))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            "upload-to" => Some(redact_url(&self.upload_to)),
            "access-tokens" => Some(
                self.fetch
                    .access_tokens
                    .keys()
                    .map(|h| format!("{h}=<redacted>"))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            _ => self.get(name),
        }
    }

    /// Every setting name of Nix and cranix, sorted, including those
    /// cranix accepts without using them.
    pub fn all_names() -> impl Iterator<Item = &'static str> {
        NIX_SETTINGS.iter().map(|(n, _)| *n)
    }

    /// The names of the settings that this system has, sorted.
    pub fn names() -> impl Iterator<Item = &'static str> {
        let s = Settings::default();
        let mut names: Vec<&str> = NIX_SETTINGS.iter().map(|(n, _)| *n).collect();
        names.retain(|n| s.get(n).is_some());
        #[cfg(not(target_os = "linux"))]
        names.retain(|n| {
            !matches!(
                *n,
                "allow-new-privileges"
                    | "filter-syscalls"
                    | "sandbox-build-dir"
                    | "sandbox-dev-shm-size"
                    | "use-cgroups"
            )
        });
        names.sort_unstable();
        names.dedup();
        names.into_iter()
    }

    /// Applies the settings in `text`; `base` resolves relative includes.
    pub fn apply_text(&mut self, text: &str, base: &Path) -> Result<()> {
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut toks = line.split_whitespace();
            if let Some(kw @ ("include" | "!include")) = toks.next() {
                let f = toks
                    .next()
                    .ok_or_else(|| format!("syntax error in configuration line '{raw}'"))?;
                let p = base.join(f);
                match fs::read_to_string(&p) {
                    Ok(t) => self.apply_text(&t, p.parent().unwrap_or(base))?,
                    Err(_) if kw == "!include" => {}
                    Err(e) => return Err(format!("reading '{}': {e}", p.display())),
                }
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("illegal configuration line '{raw}'"))?;
            self.set(k.trim(), v.trim())?;
        }
        Ok(())
    }

    /// Applies the file at `path` if it exists.
    pub fn apply_file(&mut self, path: &Path) -> Result<()> {
        match fs::read_to_string(path) {
            Ok(t) => self.apply_text(&t, path.parent().unwrap_or(Path::new("/"))),
            Err(_) => Ok(()),
        }
    }

    /// The defaults, overridden by `files` in order and then by `texts`.
    pub fn load_from(files: &[PathBuf], texts: &[String]) -> Result<Settings> {
        let mut s = Settings::default();
        for f in files {
            s.apply_file(f)?;
            if *f == nix_conf_dir().join("nix.conf") {
                s.overridden.clear();
            }
        }
        for t in texts {
            s.apply_text(t, Path::new("/"))?;
        }
        s.pure_eval_given = false;
        Ok(s)
    }

    /// The settings from the configuration files and the environment, in
    /// the order the module documentation lists.
    pub fn load() -> Result<Settings> {
        let texts: Vec<String> = ["CRANIX_CONFIG", "NIX_CONFIG"]
            .iter()
            .filter_map(|v| std::env::var(v).ok())
            .collect();
        let files = config_files();
        let s = Settings::load_from(&files, &texts)?;
        if s.secret_key_files
            .iter()
            .any(|k| crate::signer::is_pkcs11(k))
        {
            let nix_files: Vec<PathBuf> =
                files.into_iter().filter(|f| *f != config_file()).collect();
            for place in
                pkcs11_in_nix_config(&nix_files, std::env::var("NIX_CONFIG").ok().as_deref())
            {
                crate::note!(
                    "warning: {place} sets a PKCS#11 URI in secret-key-files, which Nix reads as a file name; \
                     move it to {} or CRANIX_CONFIG",
                    config_file().display()
                );
            }
        }
        Ok(s)
    }

    /// The filter of `upload-types` and the `upload-exclude-*` settings.
    pub fn upload_filter(&self) -> Result<crate::select::Filter> {
        let mut f = crate::select::Filter::default();
        f.add_types(&self.upload_types.join(" "))?;
        f.add_classes(&self.upload_exclude_classes.join(" "))?;
        f.hosts = self.upload_exclude_hosts.clone();
        f.names = self.upload_exclude_names.clone();
        f.local = self.upload_exclude_local;
        Ok(f)
    }

    /// The build options these settings describe.
    pub fn build_options(&self) -> BuildOptions {
        let mut b = self.build.clone();
        b.upload = crate::upload::UploadTarget::from_settings(self);
        b.overrides = self
            .overridden
            .iter()
            .filter_map(|n| Some((n.to_string(), self.get(n)?)))
            .collect();
        b
    }
}

/// The Nix configuration sources among `files` and `nix_config` (the text
/// of `NIX_CONFIG`) that put a PKCS#11 URI into `secret-key-files`. Nix
/// reads them too and would fail to open the URI as a key file.
pub fn pkcs11_in_nix_config(files: &[PathBuf], nix_config: Option<&str>) -> Vec<String> {
    let has = |s: &Settings| {
        s.secret_key_files
            .iter()
            .any(|k| crate::signer::is_pkcs11(k))
    };
    let mut out = Vec::new();
    for f in files {
        let mut s = Settings::default();
        if s.apply_file(f).is_ok() && has(&s) {
            out.push(format!("'{}'", f.display()));
        }
    }
    if let Some(t) = nix_config {
        let mut s = Settings::default();
        if s.apply_text(t, Path::new("/")).is_ok() && has(&s) {
            out.push("NIX_CONFIG".into());
        }
    }
    out
}

/// The default of `netrc-file`: the user's own file, or Nix's when there is
/// none.
fn default_netrc() -> PathBuf {
    let own = config_dir().join("netrc");
    match own.exists() {
        true => own,
        false => nix_conf_dir().join("netrc"),
    }
}

/// `$NIX_CONF_DIR`, by default `/etc/nix`.
pub fn nix_conf_dir() -> PathBuf {
    PathBuf::from(std::env::var("NIX_CONF_DIR").unwrap_or_else(|_| "/etc/nix".into()))
}

fn config_home() -> PathBuf {
    match std::env::var("XDG_CONFIG_HOME") {
        Ok(d) if !d.is_empty() => PathBuf::from(d),
        _ => PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into())).join(".config"),
    }
}

/// The configuration files, lowest precedence first.
pub fn config_files() -> Vec<PathBuf> {
    let mut files = vec![nix_conf_dir().join("nix.conf")];
    // Nix applies the user files in reverse, so the first one wins.
    let user: Vec<PathBuf> = match std::env::var("NIX_USER_CONF_FILES") {
        Ok(v) => v
            .split(':')
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect(),
        Err(_) => {
            let dirs = std::env::var("XDG_CONFIG_DIRS").unwrap_or_else(|_| "/etc/xdg".into());
            let dirs = dirs.split(':').filter(|s| !s.is_empty());
            std::iter::once(crate::dirs::nix_config())
                .chain(dirs.map(|d| Path::new(d).join("nix")))
                .map(|d| d.join("nix.conf"))
                .collect()
        }
    };
    files.extend(user.into_iter().rev());
    files.push(config_file());
    files
}

/// `$XDG_CONFIG_HOME/cranix`, by default `~/.config/cranix`.
pub fn config_dir() -> PathBuf {
    config_home().join("cranix")
}

pub fn config_file() -> PathBuf {
    config_dir().join("cranix.conf")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::SandboxMode;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cranix-conf-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_daemon_gets_the_settings_of_the_user() {
        let mut s = Settings::default();
        assert!(s.build_options().overrides.is_empty());
        for (k, v) in [
            ("build-use-sandbox", "relaxed"),
            ("extra-platforms", "x-y"),
            ("extra-system-features", "kvm2"),
            ("access-tokens", "github.com=secret"),
            ("cores", "3"),
        ] {
            s.set(k, v).unwrap();
        }
        let o = s.build_options().overrides;
        let names: Vec<&str> = o.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["extra-platforms", "sandbox", "system-features"]);
        assert_eq!(o[1].1, "relaxed");
        assert!(o[2].1.ends_with(" kvm2"), "{o:?}");
    }

    #[test]
    fn finds_pkcs11_uris_in_files_nix_reads() {
        let dir = scratch("pkcs11");
        fs::write(
            dir.join("nix.conf"),
            "secret-key-files = /k pkcs11:token=t;object=k\n",
        )
        .unwrap();
        fs::write(dir.join("plain.conf"), "secret-key-files = /k\n").unwrap();
        let found = pkcs11_in_nix_config(
            &[
                dir.join("nix.conf"),
                dir.join("plain.conf"),
                dir.join("missing.conf"),
            ],
            None,
        );
        assert_eq!(found, [format!("'{}'", dir.join("nix.conf").display())]);
        assert_eq!(
            pkcs11_in_nix_config(&[], Some("extra-secret-key-files = pkcs11:object=k")),
            ["NIX_CONFIG"]
        );
        assert!(pkcs11_in_nix_config(&[], Some("secret-key-files = /k")).is_empty());
    }

    #[test]
    fn parses_nix_conf_syntax() {
        let dir = scratch("syntax");
        fs::write(
            dir.join("more.conf"),
            "extra-trusted-public-keys = k:AAAA\n",
        )
        .unwrap();
        let mut s = Settings::default();
        s.apply_text(
            "# comment\nsubstituters = file:///a  https://b # trailing\nrequire-sigs = false\n\
             include more.conf\n!include missing.conf\nextra-substituters = file:///c\n",
            &dir,
        )
        .unwrap();
        assert_eq!(s.substituters, ["file:///a", "https://b", "file:///c"]);
        assert_eq!(s.trusted_public_keys, [DEFAULT_CACHE_KEY, "k:AAAA"]);
        assert!(!s.require_sigs);
        s.apply_text(
            "narinfo-cache-negative-ttl = 0\ndownload-attempts = 2\nnetrc-file = /n\n",
            &dir,
        )
        .unwrap();
        assert_eq!(
            (
                s.narinfo_cache_negative_ttl,
                s.retry.attempts,
                s.netrc_file.as_str()
            ),
            (0, 2, "/n")
        );
        assert!(
            s.apply_text("narinfo-cache-positive-ttl = soon", &dir)
                .is_err()
        );
        assert!(s.apply_text("require-sigs = maybe", &dir).is_err());
        assert!(s.apply_text("include missing.conf", &dir).is_err());
        assert!(s.apply_text("no equals sign", &dir).is_err());
        // Nix 2.35's name of download-attempts.
        s.apply_text("filetransfer-retry-attempts = 7\n", &dir)
            .unwrap();
        assert_eq!(s.retry.attempts, 7);
        s.apply_text("filetransfer-retry-max-delay = 60k\n", &dir)
            .unwrap();
        assert_eq!(s.retry.max_delay, 60 << 10);
        assert!(s.set("tarball-ttl", "1X").is_err());
        assert!(s.set("filetransfer-retry-delay", "9T").is_err());
        assert_eq!(s.get("filetransfer-retry-attempts").as_deref(), Some("7"));
        s.set("download-attempts", "8").unwrap();
        s.set("gc-keep-outputs", "yes").unwrap();
        s.set("connect-timeout", "1K").unwrap();
        s.set("timeout", "1K").unwrap();
        s.set("allowed-uris", "a").unwrap();
        s.set("extra-allowed-uris", "b c").unwrap();
        for (name, value) in [
            ("filetransfer-retry-attempts", "8"),
            ("keep-outputs", "true"),
            ("connect-timeout", "1024"),
            ("timeout", "1024"),
            ("allowed-uris", "a b c"),
        ] {
            assert_eq!(s.get(name).as_deref(), Some(value), "{name}");
        }
        assert!(s.set("log-lines", "many").is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn knows_the_settings_of_nix_2_35() {
        for n in [
            "fsync-store-paths",
            "json-log-path",
            "narinfo-cache-meta-ttl",
            "http3",
            "trace-import-from-derivation",
            "filetransfer-retry-delay",
            "filetransfer-retry-delay-rate-limited",
            "filetransfer-retry-max-delay",
            "filetransfer-retry-jitter",
            "external-builders",
        ] {
            assert!(Settings::kind(n).is_some(), "{n}");
        }
    }

    #[test]
    fn accepted_string_settings_take_the_empty_value() {
        // `json-log-path =` in an nix.conf is valid and means no log file.
        let mut s = Settings::default();
        s.set("json-log-path", "").expect("an empty value is valid");
        assert_eq!(s.get("json-log-path").as_deref(), Some(""));
        let mut s = Settings::default();
        assert!(
            s.set("http3", "maybe").is_err(),
            "a bool rejects a non-bool"
        );
        assert!(s.set("http3", "true").is_ok());
        assert_eq!(s.get("http3").as_deref(), Some("true"));
    }

    #[test]
    fn one_value_feeds_every_subsystem() {
        let mut s = Settings::default();
        s.apply_text(
            "sandbox = relaxed\nextra-sandbox-paths = /x\ntimeout = 7\ntarball-ttl = 9\n\
             experimental-features = nix-command\nextra-experimental-features = ca-derivations\n\
             trusted-users = alice\nextra-trusted-users = @wheel\nbuilders = @/m\nsystem = x86_64-linux\n\
             auto-optimise-store = true\nbuild-users-group = nixbld\n\
             extra-platforms = aarch64-linux\nextra-extra-platforms = i686-linux\n",
            Path::new("/"),
        )
        .unwrap();
        let b = s.build_options();
        assert_eq!(b.sandbox, SandboxMode::Relaxed);
        assert!(b.sandbox_paths.ends_with(&["/x".to_string()]));
        assert_eq!((b.timeout, b.system.as_str()), (7, "x86_64-linux"));
        assert!(b.ca_derivations && !b.impure_derivations);
        assert_eq!(b.build_users_group, "nixbld");
        assert_eq!(b.extra_platforms, ["aarch64-linux", "i686-linux"]);
        assert!(b.can_build_platform("aarch64-linux") && !b.can_build_platform("riscv64-linux"));
        assert_eq!(s.fetch.tarball_ttl, 9);
        assert_eq!(s.trusted_users, ["alice", "@wheel"]);
        assert_eq!(s.builders, "@/m");
        assert_eq!(
            s.get("experimental-features").unwrap(),
            "ca-derivations nix-command"
        );
        assert_eq!(Settings::kind("sandbox"), Some(Kind::Bool));
        assert_eq!(Settings::kind("substituters"), Some(Kind::List));
        assert_eq!(Settings::kind("no-such-setting"), None);
    }

    #[test]
    fn substituters_are_listed_once() {
        let mut s = Settings::default();
        s.apply_text(
            "substituters = https://a.example/?priority=10 https://cache.nixos.org/ https://cache.nixos.org/
             extra-substituters = https://cache.nixos.org https://b.example https://b.example/
",
            Path::new("/"),
        )
        .unwrap();
        assert_eq!(
            s.substituters,
            [
                "https://a.example/?priority=10",
                "https://cache.nixos.org/",
                "https://b.example"
            ]
        );
    }

    #[test]
    fn later_sources_win() {
        let dir = scratch("order");
        fs::write(
            dir.join("system.conf"),
            "timeout = 1\nmax-silent-time = 1\ntarball-ttl = 1\nsubstituters = file:///sys\n",
        )
        .unwrap();
        fs::write(
            dir.join("user.conf"),
            "max-silent-time = 2\ntarball-ttl = 2\nextra-substituters = file:///user\n",
        )
        .unwrap();
        fs::write(dir.join("cranix.conf"), "tarball-ttl = 3\ncores = 3\n").unwrap();
        let files = [
            dir.join("system.conf"),
            dir.join("user.conf"),
            dir.join("missing.conf"),
            dir.join("cranix.conf"),
        ];
        let texts = [
            "cores = 4\nkeep-failed = true".to_string(),
            "keep-failed = false".to_string(),
        ];
        let s = Settings::load_from(&files, &texts).unwrap();
        assert_eq!(
            (
                s.build.timeout,
                s.build.max_silent_time,
                s.fetch.tarball_ttl,
                s.build.cores
            ),
            (1, 2, 3, 4)
        );
        assert!(!s.build.keep_failed);
        assert_eq!(s.substituters, ["file:///sys", "file:///user"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn trusted_substituters_have_an_alias() {
        let mut s = Settings::default();
        s.apply_text(
            "trusted-binary-caches = https://a.example\nextra-trusted-substituters = https://b.example\n",
            Path::new("/"),
        )
        .unwrap();
        assert_eq!(
            s.trusted_substituters,
            ["https://a.example", "https://b.example"]
        );
        assert_eq!(
            s.get("trusted-substituters").unwrap(),
            "https://a.example https://b.example"
        );
    }

    #[test]
    fn old_names_of_nix_settings_set_the_current_setting() {
        let mut s = Settings::default();
        s.apply_text("substitution-max-jobs = 3\n", Path::new("/"))
            .unwrap();
        assert_eq!(s.get("max-substitution-jobs").unwrap(), "3");
        // Each of them is a setting of its own too, for `--NAME`.
        for n in [
            "commit-lockfile-summary",
            "build-compress-log",
            "binary-caches-parallel-connections",
            "build-impersonate-linux-26",
            "build-keep-log",
        ] {
            assert!(Settings::kind(n).is_some(), "{n}");
        }
    }
}
