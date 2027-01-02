//! Realisation: builds the derivations whose outputs are missing, in
//! dependency order, running independent builds in parallel.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cranix_core::derivation::{OutputKind, hash_placeholder, rewrite_strings};
use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::{Derivation, FileIngestion, StorePath, nar};

use crate::build_users::{self, BuildUser};
use crate::cancel::{CANCELLED, Cancel, Failures};
use crate::cgroup::{self, Cgroup, CpuTimes};
use crate::external_builder::{self, ExternalBuilder};
use crate::failure;
use crate::nar_import::PathLock;
use crate::output_checks::{OutputChecks, PLAIN_LIMITS, exported_paths, wrong_type};
use crate::sandbox::{self, Sandbox, SandboxMode};
#[cfg(target_os = "linux")]
use crate::sources::Recorder;
use crate::sources::{Origin, Recording};
use crate::upload::Uploads;
use crate::wanted::Wanted;
use crate::{PathInfo, Result, Store, canonicalise, fsutil, refs};

#[derive(Clone, Debug)]
pub struct BuildOptions {
    /// `max-jobs`: the number of builds run on this machine at once; with 0
    /// none is.
    pub jobs: usize,
    /// The builds of the running realisation that use one of `jobs`, counted
    /// by `hook`.
    pub local_running: Arc<AtomicUsize>,
    /// Value of `NIX_BUILD_CORES` passed to each builder.
    pub cores: usize,
    /// Stream build logs to stderr.
    pub print_logs: bool,
    pub keep_failed: bool,
    /// Whether a failed build leaves the others running and those that do
    /// not need it still start.
    pub keep_going: bool,
    /// Set while a build runs.
    pub cancel: Option<Arc<Cancel>>,
    /// Whom the builds run for. They end once it is gone.
    pub client: Option<crate::cancel::Client>,
    /// Where a realisation notes the builds that fail, if the caller wants
    /// to tell them apart.
    pub failures: Option<Arc<Mutex<Failures>>>,
    /// Set for a repair: what a build reads has to be intact. Holds the
    /// paths that were found so.
    pub intact: Option<Arc<Mutex<BTreeSet<StorePath>>>>,
    pub system: String,
    /// `extra-platforms`: systems this machine builds besides `system`,
    /// such as those `boot.binfmt.emulatedSystems` adds.
    pub extra_platforms: Vec<String>,
    pub system_features: Vec<String>,
    pub sandbox: SandboxMode,
    /// `sandbox-paths` entries: `PATH`, `TARGET=SOURCE`, optionally with a
    /// trailing `?`.
    pub sandbox_paths: Vec<String>,
    /// Build unsandboxed when the platform cannot sandbox.
    pub sandbox_fallback: bool,
    /// How many lines of the log the message of a failed build has.
    pub log_lines: usize,
    /// Whether each wanted derivation has a result of its own, as for
    /// `nix build`. For `nix-build`, those that another failure kept from
    /// being built failed too.
    pub own_results: bool,
    /// Where the build directory appears inside the Linux sandbox.
    pub sandbox_build_dir: String,
    /// `build-dir`: where builds get their directory; empty for the
    /// `builds` directory below the state directory, as Nix 2.30 has it.
    pub build_dir: String,
    /// `post-build-hook`: a program run after each successful build.
    pub post_build_hook: String,
    /// `external-builders`: programs that build for other systems.
    pub external_builders: Vec<ExternalBuilder>,
    /// Whether the experimental feature `external-builders` is enabled.
    pub external_builders_enabled: bool,
    pub sandbox_dev_shm_size: String,
    /// Prefixes a derivation's `__impureHostDeps` must lie under.
    pub allowed_impure_host_deps: Vec<String>,
    pub darwin_log_sandbox_violations: bool,
    /// `build-users-group`: when running as root, each build runs as one
    /// member of this group. Empty to build as the calling user.
    pub build_users_group: String,
    /// `auto-allocate-uids`: when running as root, each build runs with
    /// uids allocated from `start_id` and `id_count`. Needs
    /// `auto_allocate_uids_feature`.
    pub auto_allocate_uids: bool,
    /// The `auto-allocate-uids` experimental feature.
    pub auto_allocate_uids_feature: bool,
    /// `start-id`: the first uid and gid auto-allocated to builds.
    pub start_id: u32,
    /// `id-count`: the number of uids and gids auto-allocated to builds.
    pub id_count: u32,
    /// `filter-syscalls`: Linux builders run under a seccomp filter that
    /// refuses setuid/setgid files and extended attributes.
    pub filter_syscalls: bool,
    /// `allow-new-privileges`: a filtered Linux builder may gain
    /// privileges through setuid binaries, as without `no_new_privs`.
    pub allow_new_privileges: bool,
    /// `use-cgroups`: Linux builds run in a cgroup of their own, which is
    /// killed and removed when they end. Needs `cgroups_feature`.
    pub use_cgroups: bool,
    /// The `cgroups` experimental feature.
    pub cgroups_feature: bool,
    /// CPU time of the builds run with these options, by derivation, when
    /// they ran in a cgroup.
    pub cpu_times: Arc<Mutex<HashMap<StorePath, CpuTimes>>>,
    /// What the builds run with these options did with source files, by
    /// derivation, until it is written; only with `record-sources`.
    pub recordings: Arc<Mutex<HashMap<StorePath, Recording>>>,
    /// Seconds a build may run; 0 for no limit.
    pub timeout: u64,
    /// Seconds a build may go without output; 0 for no limit.
    pub max_silent_time: u64,
    /// Consulted before every local build, e.g. to use remote builders.
    pub hook: Option<Arc<dyn BuildHook>>,
    /// Receives build progress and output in place of stderr.
    pub logger: Option<Arc<dyn BuildLogger>>,
    /// The `configurable-impure-env` experimental feature.
    pub impure_env_feature: bool,
    /// The `ca-derivations` experimental feature: build content-addressed
    /// derivations and record realisations of every output.
    pub ca_derivations: bool,
    /// The `impure-derivations` experimental feature.
    pub impure_derivations: bool,
    /// Whether realising may fetch outputs from the store's substituters.
    pub substitute: bool,
    /// The cache each output is uploaded to as soon as it is built.
    pub upload: Option<Arc<crate::upload::UploadTarget>>,
    /// The settings without a field here, by name, that were given a value.
    pub accepted: std::collections::BTreeMap<String, String>,
    /// The settings of the user for a daemon that builds in place of this
    /// process, by name.
    pub overrides: Vec<(String, String)>,
}

/// Which derivations may have their outputs fetched from caches instead of
/// being built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Substitution {
    Never,
    /// Those that allow it: `allowSubstitutes` is not false.
    Allowed,
    /// All of them, for `always-allow-substitutes`.
    Always,
}

impl Substitution {
    pub fn of(self, drv: &Derivation) -> bool {
        match self {
            Substitution::Never => false,
            Substitution::Allowed => crate::select::allows_substitutes(drv),
            Substitution::Always => true,
        }
    }
}

/// Receives the activity of builds: one `start`, the builder's output
/// lines, and one `stop` per build, and the messages of realisation
/// outside any one build (substitutions, resolved derivations).
pub trait BuildLogger: Send + Sync + std::fmt::Debug {
    fn start(&self, id: u64, drv_path: &str, text: &str);
    fn line(&self, id: u64, line: &str);
    /// Ends any activity: a build or one begun with `start_activity`.
    fn stop(&self, id: u64);
    fn message(&self, text: &str);
    /// Starts an activity other than a build (see [`crate::activity`]).
    /// Loggers that only show text print the text.
    fn start_activity(
        &self,
        id: u64,
        level: u64,
        ty: u64,
        text: &str,
        fields: &[crate::activity::Field],
        parent: u64,
    ) {
        let _ = (id, ty, fields, parent);
        if !text.is_empty() && level <= crate::activity::lvl::INFO {
            self.message(&format!("{text}..."));
        }
    }
    /// A message of a level, as [`crate::activity::lvl`] numbers them.
    fn message_at(&self, level: u64, text: &str) {
        let _ = level;
        self.message(text);
    }
    /// A result of a running activity, such as its progress.
    fn result(&self, id: u64, ty: u64, fields: &[crate::activity::Field]) {
        let _ = (id, ty, fields);
    }
    /// A progress message about the activity `id`.
    fn info(&self, id: u64, text: &str) {
        self.line(id, text);
    }
    /// The build `id` of the derivation at `drv_path` runs on `machine`.
    fn on_machine(&self, id: u64, drv_path: &str, machine: &str) {
        self.info(id, &format!("building '{drv_path}' on '{machine}'..."));
    }
    /// Whether a logger that writes plain text shows the output of builds.
    fn show_output(&self, _on: bool) {}
    /// The build `id` failed with `error`, just before it stops.
    fn build_failed(&self, id: u64, error: &str) {
        let _ = (id, error);
    }
    /// Another program uses the terminal from here on, or no more.
    fn pause(&self, _on: bool) {}
    /// The build `id` was cancelled, just before it stops.
    fn build_cancelled(&self, _id: u64) {}
}

/// Sends `text` to `logger`, or to stderr without one.
pub fn log_message(logger: Option<&Arc<dyn BuildLogger>>, text: &str) {
    match logger {
        Some(l) => l.message_at(crate::activity::level_of_text(text), text),
        None => crate::note!("{text}"),
    }
}

/// The phase that `line`, a structured message of a builder (`@nix {...}`),
/// begins, as stdenv's `setPhase` does.
fn phase_of(line: &str) -> Option<String> {
    let message = line.strip_prefix("@nix ")?;
    let v: serde_json::Value = serde_json::from_str(message).ok()?;
    if v.get("action")?.as_str()? != "setPhase" {
        return None;
    }
    Some(v.get("phase")?.as_str()?.to_string())
}

/// Where the output of one build goes: the configured logger, or stderr
/// prefixed with the derivation name when logs are printed.
#[derive(Clone, Debug)]
pub struct BuildLog {
    logger: Option<Arc<dyn BuildLogger>>,
    id: u64,
    name: String,
    print: bool,
}

impl BuildLog {
    pub(crate) fn start(opts: &BuildOptions, drv_path: &str, name: &str, text: &str) -> BuildLog {
        let id = crate::activity::next_id();
        crate::activity::set_current(id);
        match &opts.logger {
            Some(l) => {
                l.show_output(opts.print_logs);
                l.start(id, drv_path, text)
            }
            None => crate::note!("{text}..."),
        }
        BuildLog {
            logger: opts.logger.clone(),
            id,
            name: name.to_string(),
            print: opts.print_logs,
        }
    }

    /// One line of build output.
    pub fn line(&self, line: &str) {
        match &self.logger {
            // Structured messages of the builder are logged, but Nix does
            // not show them as output.
            Some(l) if line.starts_with("@nix ") => {
                if let Some(phase) = phase_of(line) {
                    let field = phase.as_str().into();
                    l.result(self.id, crate::activity::res::SET_PHASE, &[field]);
                }
            }
            Some(l) => l.line(self.id, line),
            None if line.starts_with("@nix ") => {}
            None if self.print => crate::note!("{}", crate::activity::log_line(&self.name, line)),
            None => {}
        }
    }

    /// Reports that the build failed with `error`.
    pub fn failed(&self, error: &str) {
        if let Some(l) = &self.logger {
            match error {
                CANCELLED => l.build_cancelled(self.id),
                _ => l.build_failed(self.id, error),
            }
        }
    }

    /// Says that the build of `drv_path` runs on `machine`.
    pub fn on_machine(&self, drv_path: &str, machine: &str) {
        match &self.logger {
            Some(l) => l.on_machine(self.id, drv_path, machine),
            None => crate::note!("building '{drv_path}' on '{machine}'..."),
        }
    }

    /// A progress message about the build.
    pub fn info(&self, msg: &str) {
        match &self.logger {
            Some(l) => l.info(self.id, msg),
            None => crate::note!("{msg}"),
        }
    }
}

pub(crate) struct Activity<'a>(pub(crate) &'a BuildLog);

impl Drop for Activity<'_> {
    fn drop(&mut self) {
        if let Some(l) = &self.0.logger {
            l.stop(self.0.id);
        }
        crate::activity::set_current(0);
    }
}

/// Lets something else build a derivation in place of the local builder.
pub trait BuildHook: Send + Sync + std::fmt::Debug {
    /// Either builds `drv` and registers its outputs in `store`, or asks for
    /// a local build, which runs while the returned slot is held.
    fn build(
        &self,
        store: &Store,
        drv_path: &StorePath,
        drv: &Derivation,
        opts: &BuildOptions,
        log: &BuildLog,
    ) -> Result<HookOutcome>;

    /// The number of builds the hook runs elsewhere at once.
    fn slots(&self) -> usize;
}

pub enum HookOutcome {
    /// Built elsewhere, with the path of each output, now in this store.
    Built(BTreeMap<String, StorePath>),
    Local(Option<Box<dyn std::any::Any + Send>>),
}

impl Default for BuildOptions {
    fn default() -> Self {
        let n = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        BuildOptions {
            jobs: n,
            local_running: Default::default(),
            cores: n,
            print_logs: crate::activity::shows_plain_logs(),
            keep_failed: false,
            keep_going: false,
            cancel: None,
            client: None,
            failures: None,
            intact: None,
            system: host_system(),
            extra_platforms: Vec::new(),
            system_features: default_system_features(),
            sandbox: SandboxMode::host_default(),
            sandbox_paths: option_env!("CRANIX_SANDBOX_SHELL")
                .map(|sh| vec![format!("/bin/sh={sh}")])
                .unwrap_or_default(),
            sandbox_fallback: true,
            log_lines: 25,
            own_results: false,
            sandbox_build_dir: "/build".into(),
            build_dir: String::new(),
            post_build_hook: String::new(),
            external_builders: Vec::new(),
            external_builders_enabled: false,
            sandbox_dev_shm_size: "50%".into(),
            allowed_impure_host_deps: if cfg!(target_os = "macos") {
                ["/System/Library", "/bin/sh", "/dev", "/usr/lib"]
                    .map(String::from)
                    .to_vec()
            } else {
                Vec::new()
            },
            darwin_log_sandbox_violations: false,
            // Nix's default: `nixbld` when running as root, so systems
            // such as NixOS that leave the setting out still use it.
            // SAFETY: geteuid cannot fail.
            build_users_group: if unsafe { libc::geteuid() } == 0 {
                "nixbld".into()
            } else {
                String::new()
            },
            auto_allocate_uids: false,
            auto_allocate_uids_feature: false,
            start_id: if cfg!(target_os = "linux") {
                0x3400_0000
            } else {
                56930
            },
            id_count: 128 * build_users::MAX_IDS_PER_BUILD,
            filter_syscalls: true,
            allow_new_privileges: false,
            use_cgroups: false,
            cgroups_feature: false,
            impure_env_feature: false,
            cpu_times: Arc::default(),
            recordings: Arc::default(),
            timeout: 0,
            max_silent_time: 0,
            hook: None,
            logger: None,
            ca_derivations: false,
            impure_derivations: false,
            substitute: true,
            upload: None,
            accepted: Default::default(),
            overrides: Vec::new(),
        }
    }
}

use crate::compression::Compression;
use crate::settings::{Kind, Settings, parse_bool, parse_int};

impl BuildOptions {
    /// A message about realisation, sent where build output goes.
    /// The value of a setting that has no field of its own.
    pub fn text(&self, name: &str) -> &str {
        match self.accepted.get(name) {
            Some(v) => v,
            None => crate::settings::accepted_default(name).unwrap_or(""),
        }
    }

    /// `impure-env`: the values of `impureEnvVars` that are not those of the
    /// environment.
    fn impure_env(&self) -> Vec<(&str, &str)> {
        match self.impure_env_feature {
            true => self.text("impure-env").split_whitespace(),
            false => "".split_whitespace(),
        }
        .filter_map(|v| v.split_once('='))
        .collect()
    }

    pub fn on(&self, name: &str) -> bool {
        self.text(name) == "true"
    }

    pub fn number(&self, name: &str) -> u64 {
        self.text(name).parse().unwrap_or(0)
    }

    /// Which derivations may have their outputs fetched from caches.
    pub fn substitution(&self) -> Substitution {
        match self.substitute {
            true if self.on("always-allow-substitutes") => Substitution::Always,
            true => Substitution::Allowed,
            false => Substitution::Never,
        }
    }

    pub fn message(&self, text: &str) {
        log_message(self.logger.as_ref(), text)
    }

    /// Reports an error that does not end the program.
    fn error(&self, text: &str) {
        self.message(&failure::shown(text));
    }

    /// Applies the Nix setting `name` (`--option NAME VALUE`, `NIX_CONFIG`).
    /// List settings also accept an `extra-` prefix, which appends. Returns
    /// `Ok(false)` for settings the builder does not use.
    pub fn set(&mut self, name: &str, value: &str) -> Result<bool> {
        // `extra-platforms` is a setting of its own; `extra-extra-platforms`
        // appends to it.
        let (base, append) = match name.strip_prefix("extra-") {
            Some(n) if n != "platforms" => (n, true),
            _ => (name, false),
        };
        let words = || value.split_whitespace().map(String::from);
        let set_list = |l: &mut Vec<String>| {
            if !append {
                l.clear();
            }
            l.extend(words());
        };
        match base {
            "sandbox-paths" | "build-chroot-dirs" | "build-sandbox-paths" => {
                set_list(&mut self.sandbox_paths)
            }
            "allowed-impure-host-deps" => set_list(&mut self.allowed_impure_host_deps),
            "system-features" => set_list(&mut self.system_features),
            "extra-platforms" | "build-extra-platforms" => set_list(&mut self.extra_platforms),
            _ if append => {
                let is_list = Settings::kind(base) == Some(Kind::List);
                let Some(default) = crate::settings::accepted_default(base).filter(|_| is_list)
                else {
                    return Ok(false);
                };
                let list = self.accepted.entry(base.to_string());
                let list = list.or_insert_with(|| default.to_string());
                *list = format!("{list} {value}").trim().to_string();
            }
            "sandbox" | "build-use-sandbox" | "build-use-chroot" => {
                self.sandbox = SandboxMode::parse(value)?
            }
            "sandbox-fallback" => self.sandbox_fallback = parse_bool(name, value)?,
            "sandbox-build-dir" => {
                if !value.starts_with('/') || value == "/" {
                    return Err(format!(
                        "option 'sandbox-build-dir' must be an absolute path below '/', not '{value}'"
                    ));
                }
                self.sandbox_build_dir = value.trim_end_matches('/').to_string();
            }
            "build-dir" => {
                if !value.is_empty() && !value.starts_with('/') {
                    return Err(format!(
                        "option 'build-dir' must be an absolute path, not '{value}'"
                    ));
                }
                self.build_dir = value.to_string();
            }
            "post-build-hook" => self.post_build_hook = value.to_string(),
            // As Nix, which goes on without the setting.
            "external-builders" => match external_builder::parse(value) {
                Ok(b) => self.external_builders = b,
                Err(e) => crate::note!("warning: {e}"),
            },
            "sandbox-dev-shm-size" => self.sandbox_dev_shm_size = value.to_string(),
            "darwin-log-sandbox-violations" => {
                self.darwin_log_sandbox_violations = parse_bool(name, value)?
            }
            "timeout" | "build-timeout" => self.timeout = parse_int(name, value)?,
            "max-silent-time" | "build-max-silent-time" => {
                self.max_silent_time = parse_int(name, value)?
            }
            "keep-failed" => self.keep_failed = parse_bool(name, value)?,
            "keep-going" => self.keep_going = parse_bool(name, value)?,
            "log-lines" => {
                let bad = |_| format!("setting '{name}' has invalid value '{value}'");
                self.log_lines = value.trim().parse().map_err(bad)?;
            }
            "build-users-group" => self.build_users_group = value.trim().to_string(),
            "auto-allocate-uids" => self.auto_allocate_uids = parse_bool(name, value)?,
            "start-id" => self.start_id = parse_int(name, value)?,
            "id-count" => self.id_count = parse_int(name, value)?,
            "filter-syscalls" => self.filter_syscalls = parse_bool(name, value)?,
            "allow-new-privileges" => self.allow_new_privileges = parse_bool(name, value)?,
            "use-cgroups" => self.use_cgroups = parse_bool(name, value)?,
            "max-jobs" | "build-max-jobs" => {
                self.jobs = if value == "auto" {
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(1)
                } else {
                    parse_int(name, value)?
                }
            }
            "cores" | "build-cores" => {
                let n: usize = parse_int(name, value)?;
                self.cores = if n == 0 {
                    std::thread::available_parallelism()
                        .map(|n| n.get())
                        .unwrap_or(1)
                } else {
                    n
                };
            }
            _ => {
                if crate::settings::accepted_default(name).is_none() {
                    return Ok(false);
                }
                let value = crate::settings::normalize(name, value)?;
                self.accepted.insert(name.to_string(), value);
                return Ok(true);
            }
        }
        Ok(true)
    }
}

fn not_recorded(why: &str) -> String {
    format!("warning: the compiled source files are not recorded: {why}")
}

/// The integer that the kernel has under `name`.
#[cfg(target_os = "macos")]
fn sysctl(name: &std::ffi::CStr) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated and `size` is the size of `value`.
    let r = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&raw mut value).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    (r == 0).then_some(value)
}

/// Nix's default `system-features`.
fn default_system_features() -> Vec<String> {
    let mut v: Vec<String> = ["benchmark", "big-parallel", "nixos-test"]
        .map(String::from)
        .to_vec();
    if cfg!(target_os = "linux") {
        v.push("uid-range".into());
        // SAFETY: access only reads the NUL-terminated path.
        if unsafe { libc::access(c"/dev/kvm".as_ptr(), libc::R_OK | libc::W_OK) } == 0 {
            v.push("kvm".into());
        }
    }
    #[cfg(target_os = "macos")]
    if sysctl(c"kern.hv_vmm_present").unwrap_or(0) == 0 && sysctl(c"kern.hv_support") == Some(1) {
        v.push("apple-virt".into());
    }
    v.sort();
    v
}

pub fn host_system() -> String {
    let arch = std::env::consts::ARCH;
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    };
    format!("{arch}-{os}")
}

impl Store {
    pub fn read_derivation(&self, drv: &StorePath) -> Result<Derivation> {
        // A builder can leave a derivation here that was never checked.
        if !self.is_valid(drv) && self.real_path(drv).symlink_metadata().is_ok() {
            return Err(format!("path '{}' is not valid", self.dir.print(drv)));
        }
        let real = self.resolve(&self.dir.print(drv));
        let text =
            fs::read_to_string(&real).map_err(|e| format!("reading derivation '{drv}': {e}"))?;
        let name = drv
            .name()
            .strip_suffix(".drv")
            .ok_or_else(|| format!("'{drv}' is not a derivation"))?;
        Derivation::parse(&self.dir, name, &text)
    }

    /// Whether some output of `d` has to be built. Outputs without a static
    /// path are present when a realisation records them.
    pub(crate) fn missing_outputs(&self, drv_path: &StorePath, d: &Derivation) -> Result<bool> {
        self.missing_wanted(drv_path, d, &Wanted::all(std::slice::from_ref(drv_path)))
    }

    /// Whether some output `wanted` of `d` has to be built.
    pub(crate) fn missing_wanted(
        &self,
        drv_path: &StorePath,
        d: &Derivation,
        wanted: &Wanted,
    ) -> Result<bool> {
        if d.is_impure() {
            return Ok(true);
        }
        for name in wanted.of(drv_path, d) {
            let present = match &d.outputs[name].path {
                Some(p) => self.is_valid(p),
                None => match self.query_output_realisation(drv_path, name)? {
                    Some(r) => self.hold(&r.out_path),
                    None => false,
                },
            };
            if !present {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The invalid paths of the outputs `wanted` of `d`; `None` if an
    /// output's path is only known after building it.
    fn missing_output_paths(
        &self,
        drv_path: &StorePath,
        d: &Derivation,
        wanted: &Wanted,
    ) -> Option<Vec<StorePath>> {
        let mut v = Vec::new();
        for n in wanted.of(drv_path, d) {
            let p = d.outputs[n].path.as_ref()?;
            if !self.is_valid(p) {
                v.push(p.clone());
            }
        }
        Some(v)
    }

    /// Builds `drvs` and everything they need. Returns each derivation's
    /// output paths.
    /// With `opts.upload`, each built output is uploaded with its closure
    /// while later builds run, and the closures of all outputs of `drvs`
    /// are in the cache when this returns.
    pub fn realise(
        &self,
        drvs: &[StorePath],
        opts: &BuildOptions,
    ) -> Result<BTreeMap<StorePath, BTreeMap<String, StorePath>>> {
        self.realise_outputs(&Wanted::all(drvs), opts)
    }

    /// [`Store::realise`] of the outputs `wanted`. A derivation is built if
    /// one of the outputs wanted of it is neither valid nor in a cache.
    /// Returns the paths of the wanted outputs, and of all outputs of a
    /// derivation that was built.
    pub fn realise_outputs(
        &self,
        wanted: &Wanted,
        opts: &BuildOptions,
    ) -> Result<BTreeMap<StorePath, BTreeMap<String, StorePath>>> {
        use crate::activity::{Act, act};
        self.auto_gc();
        // Shared with the collector: a path registered here is not removed by
        // a garbage collection of this process while the build runs.
        let _no_gc = self.gc_shared();
        let _realise = Act::start(opts.logger.as_ref(), act::REALISE, "", &[], 0);
        let builds = Act::start(opts.logger.as_ref(), act::BUILDS, "", &[], 0);
        let _copies = Act::start(opts.logger.as_ref(), act::COPY_PATHS, "", &[], 0);
        crate::upload::with_uploads(self, opts, |up| {
            let out = self.realise_with(wanted, opts, up, &builds)?;
            if let Some(up) = up {
                let outputs: Vec<StorePath> =
                    out.values().flat_map(|m| m.values()).cloned().collect();
                let drvs: Vec<StorePath> = wanted.drvs().cloned().collect();
                up.submit_final(&drvs, &outputs);
            }
            Ok(out)
        })
    }

    fn realise_with(
        &self,
        roots: &Wanted,
        opts: &BuildOptions,
        up: Option<&Uploads>,
        builds: &crate::activity::Act,
    ) -> Result<BTreeMap<StorePath, BTreeMap<String, StorePath>>> {
        // Discover the subgraph of derivations that lack a wanted output.
        // Those whose wanted outputs can all be substituted are fetched
        // instead, together with their closures, and their inputs are not
        // needed; those whose substitution fails are built after all. Of a
        // derivation that has to be built, the wanted outputs a cache has
        // are fetched too, so that what needs only those does not depend on
        // the build.
        let mut loaded: HashMap<StorePath, Derivation> = HashMap::new();
        let built = Mutex::new(HashMap::new());
        let mut no_subst: BTreeSet<StorePath> = BTreeSet::new();
        let substitution = opts.substitution();
        let needed = loop {
            let mut needed: BTreeSet<StorePath> = BTreeSet::new();
            let mut fetch: BTreeMap<StorePath, Vec<StorePath>> = BTreeMap::new();
            let mut wanted = roots.clone();
            let mut frontier: Vec<StorePath> = roots.drvs().cloned().collect();
            while !frontier.is_empty() {
                crate::interrupt::check()?;
                let mut missing = Vec::new();
                for p in &frontier {
                    if !loaded.contains_key(p) {
                        loaded.insert(p.clone(), self.read_derivation(p)?);
                    }
                }
                // What is valid from here on stays until the build is done.
                let _ = self.add_temp_roots(frontier.iter().flat_map(|p| {
                    let d = &loaded[p];
                    let outputs = d.outputs.values().filter_map(|o| o.path.as_ref());
                    outputs.chain(&d.input_srcs).chain([p])
                }));
                for p in &frontier {
                    self.check_wanted(&wanted, p, &loaded[p])?;
                    if !no_subst.contains(p) && substitution.of(&loaded[p]) {
                        missing.extend(
                            self.missing_output_paths(p, &loaded[p], &wanted)
                                .into_iter()
                                .flatten(),
                        );
                    }
                }
                if opts.substitute {
                    self.query_substitutable(&missing);
                }
                // The caches were not asked about every path then.
                crate::interrupt::check()?;
                let mut next = Vec::new();
                for p in frontier {
                    let d = &loaded[&p];
                    let substitute = substitution.of(d);
                    // The wanted outputs a cache has.
                    let cached = |p: &StorePath| -> Vec<StorePath> {
                        let mut v = self
                            .missing_output_paths(p, d, &wanted)
                            .filter(|_| substitute && !no_subst.contains(p))
                            .unwrap_or_default();
                        v.retain(|o| self.substitutable(std::slice::from_ref(o)));
                        v
                    };
                    // A build makes all outputs.
                    if needed.contains(&p) {
                        let cached = cached(&p);
                        fetch.insert(p, cached);
                        continue;
                    }
                    if !self.missing_wanted(&p, d, &wanted)? {
                        continue;
                    }
                    let floating = opts.ca_derivations && d.has_unknown_outputs() && !d.is_impure();
                    if floating
                        && substitute
                        && !no_subst.contains(&p)
                        && self.substitute_realisations(&p, d, &wanted, opts.logger.as_ref())?
                    {
                        continue;
                    }
                    match self.missing_output_paths(&p, d, &wanted) {
                        Some(outs)
                            if substitute
                                && !no_subst.contains(&p)
                                && self.substitutable(&outs) =>
                        {
                            fetch.insert(p, outs);
                        }
                        _ => {
                            let cached = cached(&p);
                            // More may be wanted of a derivation that was
                            // looked at before.
                            for (i, outs) in &d.input_drvs {
                                if wanted.add(i, Some(outs)) {
                                    next.push(i.clone());
                                }
                            }
                            fetch.insert(p.clone(), cached);
                            needed.insert(p);
                        }
                    }
                }
                frontier = next;
            }
            let all: Vec<StorePath> = fetch.values().flatten().cloned().collect();
            if all.is_empty() {
                break needed;
            }
            let failed = self.substitute_paths_logged(&all, opts.logger.as_ref())?;
            if failed.is_empty() {
                break needed;
            }
            for (drv, outs) in fetch {
                if outs.iter().any(|o| failed.contains(o)) {
                    no_subst.insert(drv);
                }
            }
        };

        for p in &needed {
            let d = &loaded[p];
            if d.is_impure() || d.is_fixed_output() {
                continue;
            }
            for i in d.input_drvs.keys() {
                if loaded.get(i).is_some_and(|i| i.is_impure()) {
                    return Err(self.depends_on_impure(p, i));
                }
            }
        }
        if !needed.is_empty() {
            // Sources the builds need may be in a cache too.
            let srcs: Vec<StorePath> = needed
                .iter()
                .flat_map(|p| loaded[p].input_srcs.iter())
                .filter(|s| !self.is_valid(s))
                .cloned()
                .collect();
            if !srcs.is_empty() && opts.substitute {
                self.substitute_paths_logged(&srcs, opts.logger.as_ref())?;
            }
        }

        if !needed.is_empty() {
            // What cranix does itself needs no process that sees the paths.
            let own = |p: &StorePath| loaded[p].builder.starts_with("builtin:");
            if !self.can_build() && opts.hook.is_none() && !needed.iter().all(own) {
                return Err(self.cannot_build());
            }
            self.run_scheduler(roots, &loaded, &needed, opts, &built, up, builds)?;
        }

        let built = built.into_inner().unwrap();
        let mut out = BTreeMap::new();
        for p in roots.drvs() {
            let m = match built.get(p) {
                Some(m) => m.clone(),
                None => self.wanted_paths(p, &loaded[p], roots)?,
            };
            out.insert(p.clone(), m);
        }
        Ok(out)
    }

    pub(crate) fn depends_on_impure(&self, drv: &StorePath, input: &StorePath) -> String {
        format!(
            "pure derivation '{}' depends on impure derivation '{}'",
            self.dir.print(drv),
            self.dir.print(input)
        )
    }

    fn cannot_build(&self) -> String {
        format!(
            "cannot build in this store: its objects live in '{}' but paths name '{}'; pass --store DIR to use a store that can build",
            self.real.display(),
            self.dir.as_str()
        )
    }

    /// Builds a derivation that is held in memory and may have no `.drv`
    /// file in this store (the daemon's `BuildDerivation`). Its inputs must
    /// all be listed in `input_srcs` and be valid.
    /// Returns the output paths.
    pub fn build_basic(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        opts: &BuildOptions,
    ) -> Result<BTreeMap<String, StorePath>> {
        self.check_sent_outputs(drv_path, drv)?;
        crate::upload::with_uploads(self, opts, |up| {
            let out = if !self.missing_outputs(drv_path, drv)? {
                self.output_paths(drv_path, drv)?
            } else {
                if !self.can_build() && opts.hook.is_none() {
                    return Err(self.cannot_build());
                }
                let built = Mutex::new(HashMap::new());
                crate::cancel::until_stopped(opts, &|| (), |opts| {
                    self.build_one(drv_path, drv, &HashMap::new(), opts, &built, up)
                })?;
                built
                    .into_inner()
                    .unwrap()
                    .remove(drv_path)
                    .unwrap_or_default()
            };
            if let Some(up) = up {
                up.submit_built(out.values());
            }
            Ok(out)
        })
    }

    /// Fails for outputs no derivation has, and unless the path of a fixed
    /// output is the one that follows from its hash. The derivation comes
    /// from a client, and nobody has looked at it.
    fn check_sent_outputs(&self, drv_path: &StorePath, drv: &Derivation) -> Result<()> {
        for o in drv.outputs.values() {
            o.check()
                .map_err(|e| format!("derivation '{}': {e}", self.dir.print(drv_path)))?;
        }
        if !drv.outputs.values().any(|o| o.kind() == OutputKind::Fixed) {
            return Ok(());
        }
        let expected = drv.expected_output_paths(&self.dir, &mut |p| self.drv_hash(p))?;
        for (name, want) in expected {
            if drv.outputs[&name].path != want {
                return Err(format!(
                    "derivation '{}' has an incorrect path for its fixed output '{name}'",
                    self.dir.print(drv_path)
                ));
            }
        }
        Ok(())
    }

    /// The known paths of the outputs of `drv`, for an error message.
    fn known_outputs(&self, drv: &Derivation) -> String {
        let paths = drv.outputs.values().filter_map(|o| o.path.as_ref());
        let paths: BTreeSet<&StorePath> = paths.collect();
        let mut out = String::new();
        if !paths.is_empty() {
            out.push_str("\nOutput paths:");
        }
        for p in paths {
            out.push_str("\n  ");
            out.push_str(&self.dir.print(p));
        }
        out
    }

    /// The error for a builder that ended with `why`.
    fn builder_failed(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        opts: &BuildOptions,
        why: &str,
    ) -> String {
        // Another try may work where the builder has the network.
        if !drv.is_fixed_output() && !drv.is_impure() {
            failure::note(failure::Failure::Build);
        }
        let shown = self.dir.print(drv_path);
        let mut msg = format!("Cannot build '{shown}'.\nReason: builder {why}.");
        msg.push_str(&self.known_outputs(drv));
        let tail = match opts.print_logs {
            true => Vec::new(),
            false => tail_lines(&self.log_path(drv_path), opts.log_lines),
        };
        if !tail.is_empty() {
            msg.push_str(&format!("\nLast {} log lines:\n", tail.len()));
            for l in &tail {
                msg.push_str(&format!("> {l}\n"));
            }
            let log = failure::log_command();
            msg.push_str(&format!("For full logs, run:\n  {log} {shown}"));
        }
        msg
    }

    /// The error for a builder of cranix itself that failed with `e`, which
    /// is what its log says.
    pub(crate) fn own_builder_failed(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        opts: &BuildOptions,
        log: &BuildLog,
        e: String,
    ) -> String {
        if e == CANCELLED || e == crate::interrupt::MESSAGE {
            return e;
        }
        let text = failure::shown(&e);
        text.lines().for_each(|l| log.line(l));
        let _ = fs::write(self.log_path(drv_path), text + "\n");
        self.builder_failed(drv_path, drv, opts, "failed with exit code 1")
    }

    fn run_scheduler(
        &self,
        roots: &Wanted,
        drvs: &HashMap<StorePath, Derivation>,
        needed: &BTreeSet<StorePath>,
        opts: &BuildOptions,
        built: &Built,
        up: Option<&Uploads>,
        builds: &crate::activity::Act,
    ) -> Result<()> {
        struct Sched {
            waiting: HashMap<StorePath, usize>,
            dependents: HashMap<StorePath, Vec<StorePath>>,
            ready: VecDeque<StorePath>,
            running: usize,
            failures: Vec<String>,
            /// Those of `failures` that builds had.
            failed: BTreeMap<StorePath, String>,
        }
        let mut s = Sched {
            waiting: HashMap::new(),
            dependents: HashMap::new(),
            ready: VecDeque::new(),
            running: 0,
            failures: Vec::new(),
            failed: BTreeMap::new(),
        };
        for p in needed {
            // An input whose outputs `p` needs are all there is built for
            // something else.
            let there = |d: &StorePath, outs: &BTreeSet<String>| {
                !drvs[d].is_impure()
                    && outs.iter().all(|n| {
                        let path = drvs[d].outputs.get(n).and_then(|o| o.path.as_ref());
                        path.is_some_and(|p| self.is_valid(p))
                    })
            };
            let deps: Vec<_> = drvs[p]
                .input_drvs
                .iter()
                .filter(|(d, outs)| needed.contains(*d) && !there(d, outs))
                .map(|(d, _)| d.clone())
                .collect();
            for d in &deps {
                s.dependents.entry(d.clone()).or_default().push(p.clone());
            }
            if deps.is_empty() {
                s.ready.push_back(p.clone());
            } else {
                s.waiting.insert(p.clone(), deps.len());
            }
        }
        let total = needed.len();
        let finished = Mutex::new((0u64, 0u64, 0u64));
        let report = |d: i64, r: i64, f: u64| {
            let mut c = finished.lock().unwrap();
            c.0 = (c.0 as i64 + d) as u64;
            c.1 = (c.1 as i64 + r) as u64;
            c.2 += f;
            builds.progress(c.0, total as u64, c.1, c.2);
        };
        report(0, 0, 0);
        let state = Mutex::new(s);
        let cv = Condvar::new();
        let on_stop = || {
            let mut g = state.lock().unwrap();
            g.failures.push(crate::interrupt::MESSAGE.into());
            cv.notify_all();
        };
        crate::cancel::until_stopped(opts, &on_stop, |opts| {
            let opts = &BuildOptions {
                local_running: Default::default(),
                ..opts.clone()
            };
            let cancel = opts.cancel.as_ref().unwrap();
            let remote = opts.hook.as_ref().map_or(0, |h| h.slots());
            let slots = opts.jobs.saturating_add(remote);
            std::thread::scope(|scope| {
                for _ in 0..slots.max(1).min(total) {
                    scope.spawn(|| {
                        loop {
                            let next = {
                                let mut g = state.lock().unwrap();
                                loop {
                                    if !g.failures.is_empty()
                                        && (!opts.keep_going || cancel.is_cancelled())
                                    {
                                        break None;
                                    }
                                    if let Some(p) = g.ready.pop_front() {
                                        g.running += 1;
                                        break Some(p);
                                    }
                                    if g.running == 0 {
                                        break None;
                                    }
                                    g = cv.wait(g).unwrap();
                                }
                            };
                            let Some(p) = next else {
                                cv.notify_all();
                                return;
                            };
                            report(0, 1, 0);
                            let r = self.build_one(&p, &drvs[&p], drvs, opts, built, up);
                            match &r {
                                Ok(()) => report(1, -1, 0),
                                Err(e) if e == CANCELLED => report(0, -1, 0),
                                Err(_) => report(0, -1, 1),
                            }
                            let mut g = state.lock().unwrap();
                            g.running -= 1;
                            match r {
                                Ok(()) => {
                                    for dep in g.dependents.remove(&p).unwrap_or_default() {
                                        let c = g.waiting.get_mut(&dep).unwrap();
                                        *c -= 1;
                                        if *c == 0 {
                                            g.waiting.remove(&dep);
                                            g.ready.push_back(dep);
                                        }
                                    }
                                }
                                Err(e) if e == CANCELLED => {}
                                Err(e) => {
                                    // The error for what needs it does not
                                    // tell why.
                                    if g.dependents.contains_key(&p) {
                                        opts.error(&e);
                                    }
                                    g.failed.insert(p, e.clone());
                                    g.failures.push(e);
                                    // As in Nix, a failure ends the builds that
                                    // run, unless `keep-going` is set.
                                    if !opts.keep_going {
                                        cancel.cancel();
                                    }
                                }
                            }
                            cv.notify_all();
                        }
                    });
                }
            });
            Ok(())
        })?;
        let s = state.into_inner().unwrap();
        if s.failures.is_empty() {
            return Ok(());
        }
        let mut found = Failures {
            failed: s.failed,
            ..Failures::default()
        };
        let blocked = found.block(&s.dependents, &|p, n| {
            // The first failure ends the wait for the other inputs.
            let what = match opts.keep_going {
                true if n > 1 => format!("{n} dependencies"),
                _ => "1 dependency".into(),
            };
            format!(
                "Cannot build '{}'.\nReason: {what} failed.{}",
                self.dir.print(p),
                self.known_outputs(&drvs[p])
            )
        });
        for p in blocked.iter().filter(|p| s.dependents.contains_key(*p)) {
            opts.error(&found.blocked[p]);
        }
        if s.failures.iter().any(|e| e == crate::interrupt::MESSAGE) {
            return Err(crate::interrupt::MESSAGE.into());
        }
        if let Some(f) = &opts.failures {
            *f.lock().unwrap() = found;
            return Err(s.failures.join("\n"));
        }
        let made = built.lock().unwrap();
        let mut failed = Vec::new();
        for p in roots.drvs().filter(|p| needed.contains(*p)) {
            let why = found.failed.get(p).or(found.blocked.get(p));
            if why.is_some() || (!opts.own_results && !made.contains_key(p)) {
                let name = match opts.own_results {
                    true => roots.show(&self.dir, p),
                    false => self.dir.print(p),
                };
                failed.push((name, why.cloned()));
            }
        }
        match failed.is_empty() {
            true => Err(s.failures.join("\n")),
            false => Err(failure::report(failed, &|t| opts.message(t))),
        }
    }

    fn build_one(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        all: &HashMap<StorePath, Derivation>,
        opts: &BuildOptions,
        built: &Built,
        up: Option<&Uploads>,
    ) -> Result<()> {
        self.auto_gc();
        let outputs = if needs_resolution(drv) {
            // The resolved form no longer names these.
            self.check_build_inputs(drv_path, drv, &BTreeSet::new(), opts)?;
            self.build_resolved(drv_path, drv, all, opts, built)
        } else {
            self.build_derivation(drv_path, drv, all, opts)
        };
        let outputs = outputs?;
        if let Some(up) = up {
            up.submit_built(outputs.values());
        }
        built.lock().unwrap().insert(drv_path.clone(), outputs);
        Ok(())
    }

    /// Runs `post-build-hook` for a derivation that was just built, as Nix
    /// does: with `DRV_PATH` and `OUT_PATHS` in the environment, its output
    /// logged, and a failure failing the build.
    pub(crate) fn run_post_build_hook(
        &self,
        drv_path: &StorePath,
        outputs: &BTreeMap<String, StorePath>,
        opts: &BuildOptions,
    ) -> Result<()> {
        if opts.post_build_hook.is_empty() {
            return Ok(());
        }
        use std::io::{BufRead, BufReader};
        use std::os::unix::process::ExitStatusExt;
        use std::process::{Command, Stdio};
        use std::sync::mpsc::{RecvTimeoutError, channel};
        opts.check_cancelled()?;
        let hook = &opts.post_build_hook;
        let out_paths = outputs
            .values()
            .map(|p| self.dir.print(p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(" ");
        let fail = |e: std::io::Error| format!("running post-build-hook '{hook}': {e}");
        let (log, writer) = log_pipe().map_err(fail)?;
        let (stop, stop_w) = log_pipe().map_err(fail)?;
        let mut cmd = Command::new(hook);
        close_inherited(&mut cmd);
        let child = cmd
            .env("DRV_PATH", self.dir.print(drv_path))
            .env("OUT_PATHS", out_paths)
            .stdin(Stdio::null())
            .stdout(writer.try_clone().map_err(fail)?)
            .stderr(writer)
            .spawn();
        // The command holds the write ends of the log pipe.
        drop(cmd);
        let mut child = match child {
            Ok(c) => c,
            // Nix's child process fails to exec and exits with 1.
            Err(e) => {
                log_message(opts.logger.as_ref(), &format!("executing \"{hook}\": {e}"));
                return Err(format!("program \"{hook}\" failed with exit code 1"));
            }
        };
        // It stays in the process group of this process, so that an interrupt
        // from the terminal reaches it.
        let pid = child.id() as libc::pid_t;
        if let Some(c) = &opts.cancel {
            c.add(pid);
        }
        let reader = LogReader {
            log,
            stop,
            rest: 1 << 16,
            got: |_| true,
        };
        let (log_open, log_ended) = channel::<()>();
        let (status, cancelled) = std::thread::scope(|s| {
            s.spawn(move || {
                let _log_open = log_open;
                for line in BufReader::new(reader).split(b'\n').map_while(|l| l.ok()) {
                    let line = line.strip_suffix(b"\r").unwrap_or(&line);
                    log_message(opts.logger.as_ref(), &String::from_utf8_lossy(line));
                }
            });
            let exited = wait_exited(pid);
            // The hook lasts until every process that has its log open is
            // gone, unless it was ended.
            while log_ended.recv_timeout(Duration::from_millis(100))
                == Err(RecvTimeoutError::Timeout)
                && opts.check_cancelled().is_ok()
            {}
            drop(stop_w);
            let cancelled = opts.cancel.as_ref().is_some_and(|c| c.remove(pid));
            (exited.and_then(|()| child.wait()), cancelled)
        });
        let status = status.map_err(fail)?;
        if status.success() {
            return Ok(());
        }
        if cancelled {
            return Err(CANCELLED.into());
        }
        let why = match (status.code(), status.signal()) {
            (Some(c), _) => format!("failed with exit code {c}"),
            (_, Some(s)) => format!("failed due to signal {s}"),
            _ => "failed".into(),
        };
        Err(format!("program \"{hook}\" {why}"))
    }

    /// Runs the builder of `drv` and registers its outputs. Returns the
    /// output paths.
    pub(crate) fn build_derivation(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        all: &HashMap<StorePath, Derivation>,
        opts: &BuildOptions,
    ) -> Result<BTreeMap<String, StorePath>> {
        check_features(drv, opts)?;
        // Keeps a collection from the sandbox, which has the derivation's
        // name. A client can send one that the store does not have.
        self.add_temp_root(drv_path)?;
        // Outputs whose final path is unknown are built at a scratch path
        // and moved once their content hash is known.
        let mut outputs: Vec<(&String, StorePath)> = Vec::new();
        for (n, o) in &drv.outputs {
            let p = match &o.path {
                Some(p) => p.clone(),
                None => self.scratch_path(drv_path, drv, n)?,
            };
            outputs.push((n, p));
        }
        // Concurrent requests for the same derivation build it once: the
        // later ones wait here and then find the outputs present.
        let mut keys: Vec<String> = outputs
            .iter()
            .map(|(_, p)| format!("build:{}", self.real_path(p).display()))
            .collect();
        keys.sort();
        let _locks: Vec<PathLock> = keys.into_iter().map(PathLock::take).collect();
        // Other processes, and builders a killed process left behind,
        // hold `<out>.lock` as Nix does.
        let mut _out_locks = Vec::new();
        for (_, p) in &outputs {
            _out_locks.push(OutputLock::take_unless(&self.real_path(p), &|| {
                opts.check_cancelled()
            })?);
        }
        if !self.missing_outputs(drv_path, drv)? {
            return self.output_paths(drv_path, drv);
        }
        // These stay as they are: others may use them.
        let valid: BTreeSet<&String> = drv
            .outputs
            .iter()
            .filter(|(_, o)| o.path.as_ref().is_some_and(|p| self.is_valid(p)))
            .map(|(n, _)| n)
            .collect();
        opts.check_cancelled()?;
        let drv_s = self.dir.print(drv_path);
        // No machine is asked to build it then.
        if let Some(e) = malformed_attribute(&self.dir, &drv_s, drv) {
            return Err(e);
        }
        if opts.hook.is_none()
            && self.can_build()
            && let Some(e) = opts.refusal(&drv_s, drv)
        {
            failure::note(failure::Failure::Build);
            return Err(e);
        }
        let log = BuildLog::start(opts, &drv_s, &drv.name, &format!("building '{drv_s}'"));
        let _activity = Activity(&log);
        for w in ignored_attributes(drv) {
            opts.message(&format!("warning: {w}"));
        }
        let realised = |result: &BTreeMap<String, StorePath>| -> Result<()> {
            if opts.ca_derivations && !drv.is_impure() {
                // Nix builds the resolved form of a fixed-output derivation.
                let key = match drv.is_fixed_output() {
                    true => self.register_resolved(drv_path, true),
                    false => Ok(drv_path.clone()),
                };
                let key = key.unwrap_or_else(|_| drv_path.clone());
                for (name, p) in result {
                    let id = crate::realisation::DrvOutput::new(key.clone(), name.clone());
                    self.register_realisation(&crate::realisation::Realisation::new(
                        id,
                        p.clone(),
                    ))?;
                }
            }
            Ok(())
        };
        let r = (|| -> Result<BTreeMap<String, StorePath>> {
            for (n, p) in &outputs {
                self.add_temp_root(p)?;
                if !valid.contains(n) {
                    fsutil::remove_all(&self.real_path(p))?;
                }
            }

            if opts.intact.is_some() {
                let inputs = self.input_closure(drv, all)?;
                self.check_build_inputs(drv_path, drv, &inputs, opts)?;
            }
            let _slot = match &opts.hook {
                Some(h) => match h.build(self, drv_path, drv, opts, &log)? {
                    HookOutcome::Built(result) => {
                        realised(&result)?;
                        self.run_post_build_hook(drv_path, &result, opts)?;
                        return Ok(result);
                    }
                    HookOutcome::Local(slot) => slot,
                },
                None => None,
            };
            // It may have waited for a slot.
            opts.check_cancelled()?;
            if !self.can_build() && !drv.builder.starts_with("builtin:") {
                return Err(self.cannot_build());
            }
            if let Some(e) = opts.refusal(&drv_s, drv) {
                failure::note(failure::Failure::Build);
                return Err(e);
            }

            let inputs = self.input_closure(drv, all)?;
            // The builder makes valid outputs again. A Linux sandbox has a
            // store of its own for that; elsewhere they go to other paths,
            // as in Nix.
            let mut places = outputs.clone();
            let mut unused = Unused(Vec::new());
            let mut redirected: BTreeMap<String, String> = BTreeMap::new();
            let own_store = cfg!(target_os = "linux")
                && opts.external_builder(&drv.platform).is_none()
                && !valid.is_empty()
                && sandbox::plan(self, drv_path, drv, &inputs, opts)?.is_some();
            if !valid.is_empty() && !own_store {
                for (_, p) in places.iter_mut().filter(|(n, _)| valid.contains(n)) {
                    let other = self.fallback_path(drv_path, p)?;
                    let real = self.real_path(&other);
                    fsutil::remove_all(&real)?;
                    self.add_temp_root(&other)?;
                    unused.0.push(real);
                    redirected.insert(other.hash_part().into(), p.hash_part().into());
                    *p = other;
                }
            }
            let mut rewrites: BTreeMap<String, String> = places
                .iter()
                .map(|(n, p)| (hash_placeholder(n), self.dir.print(p)))
                .collect();
            rewrites.extend(
                redirected
                    .iter()
                    .map(|(new, old)| (old.clone(), new.clone())),
            );

            if let Some(b) = drv.builder.strip_prefix("builtin:") {
                let made = match b {
                    "fetchurl" => self.builtin_fetchurl(drv, &outputs[0].1, opts, &log),
                    "buildenv" => {
                        let out = self.real_path(&outputs[0].1);
                        crate::buildenv::run(drv, self, &out, &|w| {
                            log.line(&format!("warning: {w}"))
                        })
                    }
                    "unpack-channel" => self.unpack_channel(drv, &self.real_path(&outputs[0].1)),
                    b => Err(format!("unsupported builtin builder '{b}'")),
                };
                made.map_err(|e| self.own_builder_failed(drv_path, drv, opts, &log, e))?;
            } else {
                let outs: Vec<&StorePath> = places.iter().map(|(_, p)| p).collect();
                let dests: Vec<PathBuf> = outs.iter().map(|p| self.real_path(p)).collect();
                self.run_builder(drv_path, drv, &inputs, &outs, &dests, opts, &log, &rewrites)?;
            }

            let mut candidates = inputs;
            candidates.extend(outputs.iter().map(|(_, p)| p.clone()));

            let result = if drv.has_unknown_outputs() {
                self.register_floating(drv_path, drv, &outputs, &candidates)?
            } else {
                let new: Vec<_> = outputs
                    .iter()
                    .filter(|(n, _)| !valid.contains(n))
                    .cloned()
                    .collect();
                self.register_input_addressed(drv_path, drv, &new, &candidates, &redirected)?;
                outputs
                    .iter()
                    .map(|(n, p)| ((*n).clone(), p.clone()))
                    .collect()
            };
            realised(&result)?;
            self.write_recording(drv_path, drv, &result, Origin::Build, opts);
            self.run_post_build_hook(drv_path, &result, opts)?;
            Ok(result)
        })();
        if let Err(e) = &r {
            log.failed(e);
        }
        r
    }

    /// Nix's `exportReferences`: the closure of `paths`, which must be in the
    /// input closure, together with the closures of the outputs of the
    /// derivations in it.
    fn export_references<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a str>,
        inputs: &BTreeSet<StorePath>,
    ) -> Result<BTreeSet<StorePath>> {
        let mut roots = BTreeSet::new();
        for s in paths {
            let p = self
                .dir
                .to_store_path(s)
                .map(|(p, _)| p)
                .ok_or_else(|| format!("path '{s}' is not in the Nix store"))?;
            if !inputs.contains(&p) {
                return Err(format!(
                    "cannot export references of path '{s}' because it is not in the input closure of the derivation"
                ));
            }
            roots.insert(p);
        }
        let closure = self.closure(roots)?;
        let mut outs = BTreeSet::new();
        for d in closure.iter().filter(|p| p.is_derivation()) {
            for o in self.read_derivation(d)?.outputs.into_values() {
                outs.extend(o.path.filter(|p| self.is_valid(p)));
            }
        }
        Ok(closure.into_iter().chain(self.closure(outs)?).collect())
    }

    fn path_info_of(&self, p: &StorePath) -> Result<PathInfo> {
        self.query_info(p)?
            .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(p)))
    }

    /// The contents of `.attrs.json` and `.attrs.sh` for the structured
    /// attributes `json` of `drv`, whose outputs are at `output`.
    pub fn structured_attrs(
        &self,
        json: &str,
        drv: &Derivation,
        output: &dyn Fn(&str) -> Option<String>,
        inputs: &BTreeSet<StorePath>,
    ) -> Result<(String, String)> {
        let mut v: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("parsing __json: {e}"))?;
        // As Nix does, `outputs` maps each output to its path.
        if let Some(o) = v.as_object_mut() {
            let outs: serde_json::Map<String, serde_json::Value> = drv
                .outputs
                .keys()
                .filter_map(|n| Some((n.clone(), output(n)?.into())))
                .collect();
            o.insert("outputs".into(), outs.into());
            // Each graph lists the path infos of the closure of its paths.
            let graphs = match o.get("exportReferencesGraph") {
                Some(serde_json::Value::Object(g)) => g.clone(),
                _ => Default::default(),
            };
            for (name, paths) in graphs {
                let roots = exported_paths(&paths)?;
                let closure = self.export_references(roots, inputs)?;
                o.insert(name, self.path_infos_json(&closure)?);
            }
        }
        let sh = attrs_sh(&v);
        Ok((v.to_string(), sh))
    }

    /// The path infos of `paths` as Nix writes them into `.attrs.json`.
    fn path_infos_json(&self, paths: &BTreeSet<StorePath>) -> Result<serde_json::Value> {
        let mut list = Vec::new();
        for p in paths {
            let info = self.path_info_of(p)?;
            let mut closure_size = 0;
            for q in self.closure([p.clone()])? {
                closure_size += self.path_info_of(&q)?.nar_size;
            }
            let mut o = serde_json::Map::new();
            o.insert(
                "narHash".into(),
                info.nar_hash
                    .encode(cranix_core::hash::Encoding::Nix32, true)
                    .into(),
            );
            o.insert("narSize".into(), info.nar_size.into());
            o.insert(
                "references".into(),
                info.references
                    .iter()
                    .map(|r| serde_json::Value::from(self.dir.print(r)))
                    .collect(),
            );
            if let Some(ca) = info.ca {
                o.insert("ca".into(), ca.into());
            }
            o.insert("path".into(), self.dir.print(p).into());
            o.insert("valid".into(), true.into());
            o.insert("closureSize".into(), closure_size.into());
            list.push(serde_json::Value::Object(o));
        }
        Ok(list.into())
    }

    /// `paths` in the format of `nix-store --register-validity`, without
    /// hashes or derivers, as Nix writes it for `exportReferencesGraph`.
    fn validity_registration(&self, paths: &BTreeSet<StorePath>) -> Result<String> {
        let mut s = String::new();
        for p in paths {
            let info = self.path_info_of(p)?;
            s += &format!("{}\n\n{}\n", self.dir.print(p), info.references.len());
            for r in &info.references {
                s += &self.dir.print(r);
                s.push('\n');
            }
        }
        Ok(s)
    }

    /// The closure of the inputs of `drv`, which are valid.
    pub fn input_closure_of(&self, drv: &Derivation) -> Result<BTreeSet<StorePath>> {
        self.input_closure(drv, &HashMap::new())
    }

    /// The closure of a derivation's inputs: what a sandboxed builder can
    /// see, and what outputs may refer to besides each other.
    pub(crate) fn input_closure(
        &self,
        drv: &Derivation,
        all: &HashMap<StorePath, Derivation>,
    ) -> Result<BTreeSet<StorePath>> {
        let mut inputs: BTreeSet<StorePath> = drv.input_srcs.clone();
        for (d, outs) in &drv.input_drvs {
            let dd = match all.get(d) {
                Some(dd) => dd.clone(),
                None => self.read_derivation(d)?,
            };
            for o in outs {
                if let Some(p) = dd.outputs.get(o).and_then(|x| x.path.clone()) {
                    inputs.insert(p);
                }
            }
        }
        self.closure(inputs)
    }

    /// Fails if the output `name`, which was written to `real`, is a fixed
    /// one with other contents than the derivation says. Returns its content
    /// address.
    pub(crate) fn check_fixed(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        name: &str,
        real: &Path,
        nar_hash: &Hash,
        references: &BTreeSet<StorePath>,
    ) -> Result<Option<String>> {
        let Some((method, want)) = drv.outputs[name].fixed() else {
            return Ok(None);
        };
        let p = method.make_path(&self.dir, &want, &drv.name, references, false)?;
        let got = match method.ingestion() {
            FileIngestion::Flat => {
                crate::ca::check_flat_output(real, &self.dir.print(&p))?;
                let contents = fs::read(real).map_err(|e| format!("reading output: {e}"))?;
                Hash::digest(want.algo, &contents)
            }
            FileIngestion::Recursive if want.algo == HashAlgo::Sha256 => nar_hash.clone(),
            FileIngestion::Recursive => {
                let mut sink = HashSink::new(want.algo);
                nar::dump(real, &mut sink).map_err(|e| e.to_string())?;
                sink.finish().0
            }
            FileIngestion::Git => {
                cranix_core::git::dump_hash(real, want.algo)
                    .map_err(|e| format!("hashing output: {e}"))?
                    .1
            }
        };
        if got != want {
            failure::note(failure::Failure::HashMismatch);
            return Err(format!(
                "hash mismatch in fixed-output derivation '{}':\n  specified: {}\n     got:    {}",
                self.dir.print(drv_path),
                want.to_sri(),
                got.to_sri()
            ));
        }
        Ok(Some(method.content_address(&want)))
    }

    /// Fails if the output `name` is a fixed one with references: its path
    /// cannot tell them.
    pub(crate) fn check_fixed_references(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        name: &str,
        references: &BTreeSet<StorePath>,
    ) -> Result<()> {
        let Some((method, hash)) = drv.outputs[name].fixed() else {
            return Ok(());
        };
        method.make_path(&self.dir, &hash, &drv.name, references, false)?;
        match references.first() {
            None => Ok(()),
            Some(first) => Err(format!(
                "fixed-output derivations must not reference store paths: '{}' references {} distinct paths, e.g. '{}'",
                self.dir.print(drv_path),
                references.len(),
                self.dir.print(first)
            )),
        }
    }

    /// Registers `outputs`. `redirected` maps the hash parts of the paths
    /// that stood in for outputs of the build to those of the outputs.
    fn register_input_addressed(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        outputs: &[(&String, StorePath)],
        candidates: &BTreeSet<StorePath>,
        redirected: &BTreeMap<String, String>,
    ) -> Result<()> {
        let checks = OutputChecks::of(&self.dir.print(drv_path), drv)?;
        let mut infos = Vec::with_capacity(outputs.len());
        for (name, p) in outputs {
            let real = self.real_path(p);
            if real.symlink_metadata().is_err() {
                return Err(format!(
                    "builder for '{}' failed to produce output path for output '{name}' at \"{}\"",
                    self.dir.print(drv_path),
                    self.dir.print(p)
                ));
            }
            canonicalise(&real)?;
            if !redirected.is_empty() {
                self.rewrite_path(&real, redirected)?;
            }
            let (nar_hash, nar_size) = Store::nar_hash(&real)?;
            let references = match checks.discards(name) {
                true => BTreeSet::new(),
                false => refs::scan_path(&real, candidates)
                    .map_err(|e| format!("scanning references: {e}"))?,
            };
            let ca = self
                .check_fixed(drv_path, drv, name, &real, &nar_hash, &references)
                .or_else(|e| fsutil::remove_all(&real).and(Err(e)))?;
            if let Err(e) = self.check_fixed_references(drv_path, drv, name, &references) {
                fsutil::remove_all(&real)?;
                return Err(e);
            }
            infos.push(PathInfo {
                path: p.clone(),
                nar_hash,
                nar_size,
                references,
                deriver: Some(drv_path.clone()),
                ca,
            });
        }
        let by_name: BTreeMap<&str, &PathInfo> = outputs
            .iter()
            .zip(&infos)
            .map(|((name, _), info)| (name.as_str(), info))
            .collect();
        let paths = drv
            .outputs
            .iter()
            .filter_map(|(n, o)| Some((n.as_str(), o.path.as_ref()?)))
            .collect();
        for name in by_name.keys() {
            self.check_output(drv_path, drv, &checks, name, &by_name, &paths)?;
        }
        self.register_all(infos)
    }

    /// Registers `infos`. One output can refer to another (`foo` to `out`),
    /// and a path is only registered once its references are valid.
    pub(crate) fn register_all(&self, mut infos: Vec<PathInfo>) -> Result<()> {
        while !infos.is_empty() {
            let ready = infos
                .iter()
                .position(|i| {
                    !infos
                        .iter()
                        .any(|o| o.path != i.path && i.references.contains(&o.path))
                })
                // Outputs cannot refer to each other in a cycle.
                .unwrap_or(0);
            self.register_built(&infos.remove(ready))?;
        }
        Ok(())
    }

    /// Runs the builder of `drv`, which writes `outputs`. A sandbox with a
    /// store of its own has them there; they are moved to `dests` then.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_builder(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        inputs: &BTreeSet<StorePath>,
        outputs: &[&StorePath],
        dests: &[PathBuf],
        opts: &BuildOptions,
        build_log: &BuildLog,
        rewrites: &BTreeMap<String, String>,
    ) -> Result<()> {
        let external = opts.external_builder(&drv.platform);
        if external.is_some() {
            if !opts.external_builders_enabled {
                return Err(disabled_feature("external-builders"));
            }
            if required_features(drv).contains("recursive-nix") {
                return Err(
                    "'recursive-nix' is not supported yet by external derivation builders".into(),
                );
            }
        }
        // An external builder isolates the build itself.
        let spec = match external {
            Some(_) => None,
            None => sandbox::plan(self, drv_path, drv, inputs, opts)?,
        };
        let spec = match spec {
            Some(mut spec) => {
                self.run_pre_build_hook(drv_path, &mut spec, opts)?;
                Some(spec)
            }
            None => None,
        };
        if spec.is_none() && external.is_none() {
            check_home_dir(Path::new(HOME_DIR))?;
        }
        let state = self
            .nix_state_dir()
            .unwrap_or_else(|| self.state_dir().to_path_buf());
        // As in Nix, a `uid-range` build gets 65536 auto-allocated uids,
        // which only a user namespace can map.
        let uid_range = required_features(drv).contains("uid-range");
        let user_namespace = spec.is_some() && sandbox::user_namespaces();
        if uid_range && !user_namespace {
            return Err(format!(
                "'{}' requires the system feature 'uid-range', which is only supported in sandboxed builds on Linux",
                drv.name
            ));
        }
        let ids = if uid_range {
            build_users::MAX_IDS_PER_BUILD
        } else {
            1
        };
        let uid_range_error =
            "feature 'uid-range' requires the setting 'auto-allocate-uids' to be enabled";
        if uid_range && !opts.auto_allocate_uids {
            return Err(uid_range_error.into());
        }
        let user = build_users::acquire(opts, ids, user_namespace, &self.real, &state)?;
        if uid_range && user.as_ref().is_none_or(|u| u.count < ids) {
            return Err(uid_range_error.into());
        }
        if let Some(u) = &user {
            u.kill_processes();
        }

        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        // As in Nix 2.30 and later: `build-dir`, or `builds` below the
        // state directory, and a name without the derivation's.
        let tmp = if opts.build_dir.is_empty() {
            state.join("builds")
        } else {
            PathBuf::from(&opts.build_dir)
        };
        fs::create_dir_all(&tmp)
            .map_err(|e| format!("creating build directory '{}': {e}", tmp.display()))?;
        if user.is_some() {
            check_not_world_writable(&tmp)?;
        }
        // A name nobody uses yet, as `createTempDir` finds one: nothing is
        // removed, and the directory is private to the builder's owner.
        let top = {
            use std::os::unix::fs::DirBuilderExt;
            let mut n = COUNTER.fetch_add(1, Ordering::Relaxed);
            loop {
                let top = tmp.join(format!("nix-{}-{n}", std::process::id()));
                match fs::DirBuilder::new().mode(0o700).create(&top) {
                    Ok(()) => break top,
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        n = COUNTER.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => return Err(format!("creating build directory: {e}")),
                }
            }
        };
        // The macOS sandbox matches paths after resolving symlinks.
        let top = top
            .canonicalize()
            .map_err(|e| format!("resolving build directory: {e}"))?;
        let top_s = top.to_string_lossy().into_owned();

        let sb = match Sandbox::prepare(self, drv_path, spec, outputs, &top, opts, user.as_ref()) {
            Ok(sb) => sb,
            Err(e) => {
                let _ = fsutil::remove_all(&top);
                return Err(e);
            }
        };
        let cg = cgroup::for_build(opts, user.as_ref().map(|u| u.uid));
        // A `uid-range` build manages its own cgroup, as in Nix.
        let delegated = match (&cg, &user) {
            _ if !uid_range => Ok(()),
            (Some(cg), Some(u)) => cg
                .delegate(u.uid, u.gid)
                .map_err(|e| format!("handing cgroup '{}' to the build: {e}", cg.path().display())),
            _ => Err("feature 'uid-range' requires the setting 'use-cgroups' to be enabled".into()),
        };
        let mut r = delegated.and_then(|()| {
            self.run_in(
                drv_path,
                drv,
                &sb,
                &top,
                &top_s,
                inputs,
                outputs,
                dests,
                opts,
                build_log,
                rewrites,
                user.as_ref(),
                cg.as_ref(),
            )
        });
        // No process of the build survives it, whatever the outcome.
        if let Some(cg) = cg {
            let path = cg.path().display().to_string();
            match cg.destroy() {
                Ok(Some(t)) => {
                    opts.cpu_times.lock().unwrap().insert(drv_path.clone(), t);
                }
                Ok(None) => {}
                Err(e) => r = r.and(Err(format!("removing cgroup '{path}': {e}"))),
            }
        }
        if let (Ok(()), Some(u)) = (&r, &user) {
            // The outputs go back to root before they are canonicalised.
            r = dests
                .iter()
                .filter(|p| p.symlink_metadata().is_ok())
                .try_for_each(|p| u.take_back(p));
        }
        let failed = r.is_err();
        let cleaned = sb.cleanup();
        let mut kept = Ok(());
        if !failed || !opts.keep_failed {
            fsutil::remove_all(&top)?;
        } else if let Some(u) = &user {
            // The kept directory stays readable once the build user is
            // released, and no leftover process of it writes there again.
            u.kill_processes();
            kept = u.reclaim(&top);
        }
        r.and(cleaned).and(kept)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_in(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        sb: &Sandbox,
        top: &Path,
        top_s: &str,
        inputs: &BTreeSet<StorePath>,
        outputs: &[&StorePath],
        dests: &[PathBuf],
        opts: &BuildOptions,
        build_log: &BuildLog,
        rewrites: &BTreeMap<String, String>,
        user: Option<&BuildUser>,
        cg: Option<&Cgroup>,
    ) -> Result<()> {
        let external = opts.external_builder(&drv.platform);
        // An external builder gets the files of the build in a directory
        // below the one that holds its description, and shows it to the
        // builder as `/build`.
        let (work, tmp) = match external {
            Some(_) => {
                use std::os::unix::fs::DirBuilderExt;
                let work = top.join("build");
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&work)
                    .map_err(|e| format!("creating build directory: {e}"))?;
                (work, "/build".to_string())
            }
            // The build directory as the builder sees it.
            None => (top.to_path_buf(), sb.build_dir(top_s)),
        };

        let mut env: BTreeMap<String, String> = BTreeMap::new();
        env.insert("PATH".into(), "/path-not-set".into());
        env.insert("HOME".into(), HOME_DIR.into());
        env.insert("NIX_STORE".into(), self.dir.as_str().into());
        env.insert("NIX_BUILD_CORES".into(), opts.cores.to_string());

        // The builder of a derivation with structured attributes finds them
        // in files alone.
        let structured = drv.env.contains_key("__json");
        let pass_as_file: BTreeSet<&str> = drv
            .env
            .get("passAsFile")
            .map(|s| s.split_whitespace().collect())
            .unwrap_or_default();
        for (k, v) in drv.env.iter().filter(|_| !structured) {
            let v = &rewrite_strings(v, rewrites);
            if pass_as_file.contains(k.as_str()) {
                let f = format!(".attr-{}", Hash::sha256(k.as_bytes()).to_nix32());
                fs::write(work.join(&f), v).map_err(|e| format!("writing {f}: {e}"))?;
                env.insert(format!("{k}Path"), format!("{tmp}/{f}"));
            } else {
                env.insert(k.clone(), v.clone());
            }
        }
        if let Some(json) = drv.env.get("__json") {
            let json = rewrite_strings(json, rewrites);
            let output = |n: &str| Some(rewrite_strings(drv.env.get(n)?, rewrites));
            let (json, sh) = self.structured_attrs(&json, drv, &output, inputs)?;
            fs::write(work.join(".attrs.json"), json)
                .map_err(|e| format!("writing .attrs.json: {e}"))?;
            fs::write(work.join(".attrs.sh"), sh).map_err(|e| format!("writing .attrs.sh: {e}"))?;
            env.insert("NIX_ATTRS_JSON_FILE".into(), format!("{tmp}/.attrs.json"));
            env.insert("NIX_ATTRS_SH_FILE".into(), format!("{tmp}/.attrs.sh"));
        }
        if !drv.env.contains_key("__json")
            && let Some(s) = drv.env.get("exportReferencesGraph")
        {
            // Pairs of a file name and a path whose closure goes into it, in
            // the format of `nix-store --register-validity`.
            let s = rewrite_strings(s, rewrites);
            for (name, path) in reference_graphs(&self.dir, &s)? {
                let closure = self.export_references([path], inputs)?;
                fs::write(work.join(name), self.validity_registration(&closure)?)
                    .map_err(|e| format!("writing {name}: {e}"))?;
            }
        }
        for k in ["NIX_BUILD_TOP", "TMPDIR", "TEMPDIR", "TMP", "TEMP", "PWD"] {
            env.insert(k.into(), tmp.clone());
        }
        // Tells `fetchurl` that the output is checked after the build.
        if drv.is_fixed_output() {
            env.insert("NIX_OUTPUT_CHECKED".into(), "1".into());
        }
        if drv.is_fixed_output() || drv.is_impure() {
            let given = opts.impure_env();
            for v in list_attr(drv, "impureEnvVars") {
                let val = match given.iter().rev().find(|(n, _)| *n == v) {
                    Some((_, val)) => val.to_string(),
                    None => std::env::var(&v).unwrap_or_default(),
                };
                env.insert(v, val);
            }
        }
        env.insert("NIX_LOG_FD".into(), "2".into());
        env.insert("TERM".into(), "xterm-256color".into());

        let args: Vec<String> = drv
            .args
            .iter()
            .map(|a| rewrite_strings(a, rewrites))
            .collect();
        let log_path = self.log_path(drv_path);
        let log =
            Mutex::new(fs::File::create(&log_path).map_err(|e| format!("creating log: {e}"))?);
        let keeps = || {
            if opts.keep_failed {
                opts.message(&format!("note: keeping build directory \"{top_s}\""));
            }
        };
        // One pipe carries stdout and stderr, so their lines interleave in
        // order, and messages from setting up the sandbox reach the log
        // even when the builder never starts.
        let (stop_r, stop_w) = log_pipe().map_err(|e| format!("creating a pipe: {e}"))?;
        let mut stop_w = Some(stop_w);
        let (out_r, out_w) = log_pipe().map_err(|e| format!("creating log pipe: {e}"))?;
        let out_w2 = out_w
            .try_clone()
            .map_err(|e| format!("creating log pipe: {e}"))?;
        // The builder moves itself into the cgroup before it enters the
        // sandbox, so everything it starts is there.
        let join = match cg {
            Some(cg) => Some(
                cg.procs_file()
                    .map_err(|e| format!("opening cgroup '{}': {e}", cg.path().display()))?,
            ),
            None => None,
        };
        let join_fd = join.as_ref().map(|f| f.as_raw_fd());
        let mut cmd = match external {
            None => {
                let mut cmd = sb.command(
                    &drv.builder,
                    &args,
                    top,
                    &drv.platform,
                    opts.filter_syscalls,
                    opts.allow_new_privileges,
                    join_fd,
                );
                cmd.env_clear().envs(&env);
                cmd
            }
            Some(b) => {
                let file = top.join("build.json");
                let build = external_builder::Build {
                    builder: &drv.builder,
                    args: &args,
                    env: &env,
                    top_tmp_dir: top_s,
                    tmp_dir: &work.to_string_lossy(),
                    tmp_dir_in_sandbox: &tmp,
                    store_dir: self.dir.as_str(),
                    real_store_dir: &self.real_dir().to_string_lossy(),
                    system: &drv.platform,
                    input_paths: inputs.iter().map(|p| self.dir.print(p)).collect(),
                    // `outputs` follows the order of the derivation's.
                    outputs: drv
                        .outputs
                        .keys()
                        .zip(outputs)
                        .map(|(n, p)| (n.clone(), self.dir.print(p).into()))
                        .collect(),
                };
                fs::write(&file, build.to_json())
                    .map_err(|e| format!("writing {}: {e}", file.display()))?;
                // It runs on this machine, with the environment of the
                // process that starts it.
                sb.external_command(&b.program, &b.args, &file, &work, join_fd)
            }
        };
        let inherited = INHERITED.with(|v| v.borrow().clone());
        // The Linux sandbox takes the identity itself, inside the namespaces
        // root creates.
        let identity = user
            .filter(|_| !sb.enters_as_root())
            .map(BuildUser::identity);
        // SAFETY: the closure makes only async-signal-safe calls.
        unsafe {
            cmd.pre_exec(move || {
                #[cfg(target_os = "macos")]
                close_on_exec();
                for &fd in &inherited {
                    libc::fcntl(fd, libc::F_SETFD, 0);
                }
                if let Some(i) = &identity {
                    i.assume()?;
                }
                // A builder outside the Linux sandbox (which arranges this
                // itself) dies with the thread that started it. Changing the
                // uid clears this, so it comes last.
                #[cfg(target_os = "linux")]
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                Ok(())
            });
        }
        // Installed last: the kernel stops the builder at the first file it
        // opens from here on.
        let watch = self.watch(&mut cmd, opts, external.is_some());
        if let Some(u) = user {
            // The build directory, with the files written above, belongs
            // to the build user.
            u.give(top)?;
            fs::set_permissions(top, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("setting permissions of build directory: {e}"))?;
        }
        let spawned = cmd
            .stdin(Stdio::null())
            .stdout(out_w)
            .stderr(out_w2)
            .spawn();
        // The command holds the write ends of the log pipe.
        drop(cmd);
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                let mut msg = Vec::new();
                let _ = (&out_r).read_to_end(&mut msg);
                let _ = log.lock().unwrap().write_all(&msg);
                let program = external.map_or(&drv.builder, |b| &b.program);
                let why = e.to_string();
                let why = why.split(" (os error").next().unwrap_or_default();
                let line = format!("error: executing '{program}': {why}");
                build_log.line(&line);
                let _ = writeln!(log.lock().unwrap(), "{line}");
                keeps();
                return Err(self.builder_failed(drv_path, drv, opts, "failed with exit code 1"));
            }
        };
        let pgid = child.id() as libc::pid_t;
        if let Some(c) = &opts.cancel {
            c.add(-pgid);
        }
        let mut cancelled = false;
        let log_ended = Mutex::new(false);
        let log_cv = Condvar::new();

        let start = Instant::now();
        // Milliseconds since `start` at the last line of output.
        let last_output = AtomicU64::new(0);
        let finished = Mutex::new(false);
        let finished_cv = Condvar::new();
        // Why the builder was killed.
        let stopped: Mutex<Option<Stopped>> = Mutex::new(None);
        let log_limit: u64 = opts.text("max-build-log-size").parse().unwrap_or(0);

        let pump = |r: fs::File| {
            let (log_ended, log_cv, stopped) = (&log_ended, &log_cv, &stopped);
            let log = &log;
            let last_output = &last_output;
            move || {
                // An external builder tells Nix with a line of its own that
                // it is ready to build.
                let mut waits_for_ready = external.is_some();
                let mut size = 0;
                let r = LogReader {
                    log: r,
                    stop: stop_r,
                    rest: 1 << 16,
                    got: |n| {
                        last_output.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
                        size += n as u64;
                        let goes_on = log_limit == 0 || size <= log_limit;
                        if !goes_on {
                            *stopped.lock().unwrap() = Some(Stopped::LogTooLong(log_limit));
                            kill_group(pgid);
                            if let Some(cg) = cg {
                                cg.kill();
                            }
                        }
                        goes_on
                    },
                };
                for line in BufReader::new(r).split(b'\n') {
                    let Ok(line) = line else { break };
                    if waits_for_ready && line.starts_with(b"\x02") {
                        waits_for_ready = false;
                        continue;
                    }
                    let mut l = log.lock().unwrap();
                    let _ = l.write_all(&line);
                    let _ = l.write_all(b"\n");
                    drop(l);
                    build_log.line(&String::from_utf8_lossy(&line));
                }
                *log_ended.lock().unwrap() = true;
                log_cv.notify_all();
            }
        };
        let watchdog = || {
            let mut done = finished.lock().unwrap();
            loop {
                if *done {
                    return;
                }
                let now = start.elapsed();
                let mut deadline: Option<Duration> = None;
                let mut fire = None;
                if opts.timeout > 0 {
                    let d = Duration::from_secs(opts.timeout);
                    if now >= d {
                        fire = Some(Stopped::TimedOut(opts.timeout));
                    }
                    deadline = Some(d);
                }
                if opts.max_silent_time > 0 {
                    let d = Duration::from_millis(last_output.load(Ordering::Relaxed))
                        + Duration::from_secs(opts.max_silent_time);
                    if now >= d {
                        fire = Some(Stopped::Silent(opts.max_silent_time));
                    }
                    deadline = Some(deadline.map_or(d, |x| x.min(d)));
                }
                if let Some(why) = fire {
                    *stopped.lock().unwrap() = Some(why);
                    kill_group(pgid);
                    if let Some(cg) = cg {
                        cg.kill();
                    }
                    return;
                }
                done = match deadline {
                    Some(d) => finished_cv.wait_timeout(done, d - now).unwrap().0,
                    None => finished_cv.wait(done).unwrap(),
                };
            }
        };
        #[cfg(target_os = "linux")]
        let watch = watch.and_then(|w| match w.listener() {
            Ok(l) => {
                // Opened files have their real path.
                let real = match tmp == top_s {
                    true => fs::canonicalize(top).ok(),
                    false => None,
                };
                let dir = real.map_or(tmp.clone(), |p| p.to_string_lossy().into_owned());
                let shown = outputs.iter().map(|p| self.dir.print(p)).collect();
                Some((l, Recorder::new(&dir, shown)))
            }
            Err(e) => {
                opts.message(&not_recorded(&e.to_string()));
                if let sandbox::watch::NoListener::Lost(_) = e {
                    kill_group(pgid);
                }
                None
            }
        });
        let status = std::thread::scope(|s| {
            s.spawn(pump(out_r));
            s.spawn(watchdog);
            #[cfg(target_os = "linux")]
            if let Some((l, to)) = &watch {
                for _ in 0..opts.cores.clamp(1, 8) {
                    s.spawn(|| l.serve(to));
                }
            }
            // As in Nix, the build lasts until every process that has its log
            // open is gone, also those the builder leaves behind. The builder
            // is reaped last, so that its process group exists until then.
            let exited = wait_exited(pgid);
            let mut done = log_ended.lock().unwrap();
            while exited.is_ok() && !*done {
                let is_cancelled = opts.cancel.as_ref().is_some_and(|c| c.is_cancelled());
                if is_cancelled || stopped.lock().unwrap().is_some() {
                    // Processes that left the group are not waited for.
                    if let Some(u) = user {
                        u.kill_processes();
                    }
                    break;
                }
                done = log_cv
                    .wait_timeout(done, Duration::from_millis(100))
                    .unwrap()
                    .0;
            }
            drop(done);
            stop_w.take();
            if let Some(c) = &opts.cancel {
                cancelled = c.remove(-pgid);
            }
            let r = exited.and_then(|()| {
                kill_group(pgid);
                if let Some(cg) = cg {
                    cg.kill();
                }
                // The number of the group is free once the builder is reaped.
                *finished.lock().unwrap() = true;
                child.wait()
            });
            *finished.lock().unwrap() = true;
            finished_cv.notify_all();
            #[cfg(target_os = "linux")]
            if let Some((l, _)) = &watch {
                l.stop();
            }
            r
        })
        .map_err(|e| format!("waiting for builder: {e}"))?;

        drop(stop_w);
        // Those that closed the log die now.
        if let Some(u) = user {
            u.kill_processes();
        }
        if let Some(why) = stopped.into_inner().unwrap() {
            keeps();
            return Err(why.error(&self.dir.print(drv_path)));
        }
        // Even a builder that succeeded may have left a process that was
        // killed while it wrote the outputs.
        if cancelled {
            if opts.keep_failed {
                build_log.info(&format!(
                    "note: keeping build directory '{top_s}' of the cancelled build of '{}'",
                    self.dir.print(drv_path)
                ));
            }
            return Err(CANCELLED.into());
        }
        if !status.success() {
            keeps();
            return Err(self.builder_failed(drv_path, drv, opts, &how_it_ended(status)));
        }
        #[cfg(target_os = "linux")]
        if let Some((_, to)) = watch {
            match to.finish(top) {
                Ok(r) => {
                    opts.recordings.lock().unwrap().insert(drv_path.clone(), r);
                }
                Err(e) => opts.message(&not_recorded(&e)),
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _: Option<std::convert::Infallible> = watch;
        sb.collect_outputs(self, outputs, dests)
    }

    /// Lets this process see the files that `cmd` opens, with
    /// `record-sources`. A build that cannot be watched runs as usual.
    #[cfg(target_os = "linux")]
    fn watch(
        &self,
        cmd: &mut std::process::Command,
        opts: &BuildOptions,
        external: bool,
    ) -> Option<sandbox::watch::Watch> {
        if !opts.on("record-sources") {
            return None;
        }
        if external {
            opts.message(&not_recorded("an external builder runs the build"));
            return None;
        }
        let no_new_privs = !opts.allow_new_privileges;
        let w = sandbox::watch::Watch::install(cmd, no_new_privs);
        w.map_err(|e| opts.message(&not_recorded(&e))).ok()
    }

    #[cfg(not(target_os = "linux"))]
    fn watch(
        &self,
        _: &mut std::process::Command,
        opts: &BuildOptions,
        _: bool,
    ) -> Option<std::convert::Infallible> {
        if opts.on("record-sources") {
            opts.message(&not_recorded("this needs a build on Linux"));
        }
        None
    }

    /// Writes what the build of `drv_path` did with source files, if it was
    /// recorded. The outputs are good without it.
    pub(crate) fn write_recording(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        outputs: &BTreeMap<String, StorePath>,
        origin: Origin,
        opts: &BuildOptions,
    ) {
        let r = opts.recordings.lock().unwrap().remove(drv_path);
        if let Some(r) = r
            && let Err(e) = self.keep_recording(drv_path, drv, outputs, origin, r)
        {
            opts.message(&not_recorded(&e));
        }
    }

    pub(crate) fn builtin_fetchurl(
        &self,
        drv: &Derivation,
        out: &StorePath,
        opts: &BuildOptions,
        log: &BuildLog,
    ) -> Result<()> {
        let url = drv
            .env
            .get("url")
            .ok_or("builtin:fetchurl requires 'url'")?;
        let real = self.real_path(out);
        // With `unpack`, the download is a (possibly compressed) NAR that is
        // restored as the output.
        let unpack = drv.env.get("unpack").is_some_and(|v| v == "1");
        let dest = if unpack {
            real.with_extension("download")
        } else {
            real.clone()
        };
        let mut mirrors = Vec::new();
        for o in drv.outputs.values() {
            if let Some((cranix_core::derivation::CaMethod::Flat, hash)) = o.fixed() {
                mirrors.extend(opts.text("hashed-mirrors").split_whitespace().map(|m| {
                    let m = m.trim_end_matches('/');
                    format!("{m}/{}/{}", hash.algo.name(), hash.to_base16())
                }));
            }
        }
        for m in mirrors {
            if self.download(&m, &dest, opts).is_ok() {
                return self.place_download(drv, &m, unpack.then_some(&dest), &real);
            }
            opts.check_cancelled()?;
        }
        log.info(&format!("downloading '{url}'"));
        self.download(url, &dest, opts)?;
        self.place_download(drv, url, unpack.then_some(&dest), &real)
    }

    fn download(&self, url: &str, dest: &Path, opts: &BuildOptions) -> Result<()> {
        let cancelled = || opts.check_cancelled();
        crate::retry::Retry::configured().run_unless(cancelled, "download", url, || {
            let mut cmd = Command::new("curl");
            cmd.args(["--fail", "--location", "--silent", "--show-error"])
                .args(crate::transfer::args())
                .args(crate::http::REPORT)
                .arg("--output")
                .arg(dest);
            crate::http::download_with(&mut cmd, url, [])?;
            let out = match &opts.cancel {
                Some(c) => c.output(&mut cmd),
                None => {
                    close_inherited(&mut cmd);
                    cmd.output()
                }
            }
            .map_err(|e| format!("running curl: {e}"))?;
            opts.check_cancelled()?;
            Ok(match out.status.success() {
                true => Ok(()),
                false => Err(crate::http::failure(out.status, &out.stderr)),
            })
        })
    }

    /// Makes what was downloaded from `url` the output `real`: the archive
    /// `packed` is unpacked there.
    fn place_download(
        &self,
        drv: &Derivation,
        url: &str,
        packed: Option<&PathBuf>,
        real: &Path,
    ) -> Result<()> {
        if let Some(packed) = packed {
            let r = unpack_nar(url, packed, real);
            let _ = fs::remove_file(packed);
            return r;
        }
        if drv.env.get("executable").is_some_and(|v| v == "1") {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(real, fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// Restores the NAR in `file` to `dest`, decompressing by the URL's
/// extension like Nix's builtin fetcher.
fn unpack_nar(url: &str, file: &Path, dest: &Path) -> Result<()> {
    let methods = [
        (".xz", Compression::Xz),
        (".bz2", Compression::Bzip2),
        (".zst", Compression::Zstd),
        (".gz", Compression::Gzip),
        (".br", Compression::Brotli),
    ];
    let method = methods.iter().find(|(ext, _)| url.ends_with(ext));
    let method = method.map_or(Compression::None, |m| m.1);
    let unpack = || nar::restore(method.decoder(fs::File::open(file)?)?, dest);
    unpack().map_err(|e| format!("unpacking '{url}': {e}"))
}

/// The log pipe of a builder. It ends when every process that has it open
/// is gone or, for a builder that was ended, when `stop` is closed.
struct LogReader<F> {
    log: fs::File,
    stop: fs::File,
    /// Called with the size of each piece as it arrives. The log ends when
    /// it returns `false`.
    got: F,
    /// How much is still read after `stop` is closed.
    rest: usize,
}

impl<F: FnMut(usize) -> bool> Read for LogReader<F> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let poll = |f: &fs::File| libc::pollfd {
                fd: f.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let mut fds = [poll(&self.log), poll(&self.stop)];
            // SAFETY: `fds` holds two descriptors that `self` keeps open.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) } < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            let stopped = fds[1].revents != 0;
            if fds[0].revents == 0 || (stopped && self.rest == 0) {
                return Ok(0);
            }
            let n = self.log.read(buf)?;
            if stopped {
                self.rest = self.rest.saturating_sub(n);
            }
            return Ok(if (self.got)(n) { n } else { 0 });
        }
    }
}

/// A pipe whose ends are closed on exec. Another thread may fork while it
/// is made: Linux sets the flag in the same call, and elsewhere builders
/// run [`close_on_exec`].
fn log_pipe() -> std::io::Result<(fs::File, fs::File)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for both descriptors, which are owned by the
    // returned files.
    unsafe {
        #[cfg(target_os = "linux")]
        let r = libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC);
        #[cfg(not(target_os = "linux"))]
        let r = libc::pipe(fds.as_mut_ptr());
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let files = (fs::File::from_raw_fd(fds[0]), fs::File::from_raw_fd(fds[1]));
        #[cfg(not(target_os = "linux"))]
        for fd in fds {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        Ok(files)
    }
}

/// Has the process of `cmd` close the descriptors it inherits, such as the
/// log pipe of a build that starts meanwhile. On Linux they are closed on
/// exec from the start.
pub fn close_inherited(cmd: &mut std::process::Command) {
    #[cfg(target_os = "macos")]
    // SAFETY: close_on_exec makes system calls only.
    unsafe {
        cmd.pre_exec(|| {
            close_on_exec();
            Ok(())
        });
    }
    #[cfg(not(target_os = "macos"))]
    let _ = cmd;
}

/// Has `exec` close every descriptor but the standard ones. A builder that
/// keeps the log pipe of another build would hold up the end of that build.
/// For use between `fork` and `exec`: it makes system calls only.
#[cfg(target_os = "macos")]
pub(crate) fn close_on_exec() {
    const MAX: usize = 4096;
    const NONE: libc::proc_fdinfo = libc::proc_fdinfo {
        proc_fd: 0,
        proc_fdtype: 0,
    };
    let mut fds = [NONE; MAX];
    let size = std::mem::size_of_val(&fds) as libc::c_int;
    let set = |fd| {
        if fd > 2 {
            // SAFETY: fcntl on a number that is no descriptor only fails.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
    };
    // SAFETY: the buffer has room for `size` bytes.
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            size,
        )
    };
    if n > 0 && n < size {
        let n = n as usize / std::mem::size_of::<libc::proc_fdinfo>();
        fds[..n].iter().for_each(|f| set(f.proc_fd));
    } else {
        // SAFETY: getdtablesize has no preconditions.
        (3..unsafe { libc::getdtablesize() }).for_each(set);
    }
}

/// Waits until `pid` has exited, leaving it unreaped.
pub(crate) fn wait_exited(pid: libc::pid_t) -> std::io::Result<()> {
    loop {
        // SAFETY: `info` is a valid out-pointer for waitid.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        } == 0
        {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Nix's lock on an output path, `<out>.lock`, held while the output is
/// built or written. The builder inherits it where it can, so that a builder
/// whose parent was killed keeps the output locked until it exits; the next
/// build of the output waits for it instead of building into the same
/// directory.
///
/// A thread that holds the lock of a path may take it again, as a remote
/// build does when it copies an output back into the path its build holds
/// the lock of: the second take holds nothing of its own.
pub(crate) struct OutputLock {
    held: Option<Held>,
    /// The bookkeeping of a held lock is this thread's, so the lock stays
    /// on it.
    _thread: std::marker::PhantomData<*const ()>,
}

/// Whether this thread holds the lock of `out`.
pub(crate) fn holds_output_lock(out: &Path) -> bool {
    HELD.with(|h| h.borrow().iter().any(|p| p == out))
}

/// What a lock that was really taken holds.
struct Held {
    file: fs::File,
    /// `<out>.lock`.
    lock_path: PathBuf,
    out: PathBuf,
}

thread_local! {
    /// Descriptors of the output locks this thread holds, which its builder
    /// inherits.
    static INHERITED: std::cell::RefCell<Vec<i32>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The paths whose lock this thread holds.
    static HELD: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

impl OutputLock {
    pub(crate) fn take(out: &Path) -> Result<OutputLock> {
        OutputLock::take_unless(out, &crate::interrupt::check)
    }

    /// Takes the lock; while another process holds it, `stopped` can fail
    /// and end the wait.
    pub(crate) fn take_unless(out: &Path, stopped: &dyn Fn() -> Result<()>) -> Result<OutputLock> {
        use std::os::unix::fs::MetadataExt;
        if holds_output_lock(out) {
            return Ok(OutputLock {
                held: None,
                _thread: std::marker::PhantomData,
            });
        }
        let mut path = out.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        loop {
            let file = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)
                .map_err(|e| format!("opening '{}': {e}", path.display()))?;
            loop {
                match crate::flock(&file, libc::LOCK_EX | libc::LOCK_NB) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        stopped()?;
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => return Err(format!("locking '{}': {e}", path.display())),
                }
            }
            // The holder removes the file before it unlocks; a lock on a
            // removed file guards nothing.
            let same = match (file.metadata(), fs::metadata(&path)) {
                (Ok(a), Ok(b)) => a.ino() == b.ino() && a.dev() == b.dev(),
                _ => false,
            };
            if !same {
                continue;
            }
            // Nix marks a lock file it removed by writing `d` into it, and
            // takes a file that holds anything to be stale: so does this,
            // and removes one that is left, which only a failed removal
            // can do. A collector may have removed it already.
            if file.metadata().is_ok_and(|m| m.len() != 0) {
                match fs::remove_file(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!("removing the stale '{}': {e}", path.display()));
                    }
                }
                continue;
            }
            INHERITED.with(|v| v.borrow_mut().push(file.as_raw_fd()));
            HELD.with(|h| h.borrow_mut().push(out.to_path_buf()));
            return Ok(OutputLock {
                held: Some(Held {
                    file,
                    lock_path: path,
                    out: out.to_path_buf(),
                }),
                _thread: std::marker::PhantomData,
            });
        }
    }
}

impl Drop for OutputLock {
    fn drop(&mut self) {
        let Some(mut h) = self.held.take() else {
            return;
        };
        let fd = h.file.as_raw_fd();
        INHERITED.with(|v| v.borrow_mut().retain(|&f| f != fd));
        HELD.with(|held| {
            let mut held = held.borrow_mut();
            if let Some(i) = held.iter().rposition(|p| *p == h.out) {
                held.remove(i);
            }
        });
        // As Nix does: remove the file, then mark the one a waiter may
        // already have open, which it takes to be stale.
        use std::io::Write;
        let _ = fs::remove_file(&h.lock_path);
        let _ = h.file.write_all(b"d");
    }
}

pub(crate) fn kill_group(pgid: libc::pid_t) {
    // SAFETY: kill has no memory-safety preconditions.
    unsafe { libc::kill(-pgid, libc::SIGKILL) };
}

/// Outputs built so far in one `realise` call, by derivation.
pub(crate) type Built = Mutex<HashMap<StorePath, BTreeMap<String, StorePath>>>;

/// Files that are removed when this is dropped.
pub(crate) struct Unused(pub(crate) Vec<PathBuf>);

impl Drop for Unused {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fsutil::remove_all(p);
        }
    }
}

/// Derivations whose inputs have to be substituted by their realised paths
/// before building: content-addressed floating, impure and deferred ones.
fn needs_resolution(drv: &Derivation) -> bool {
    !drv.input_drvs.is_empty() && drv.has_unknown_outputs()
}

/// The attribute `name` of `drv` as a list of words, from its environment or
/// its structured attributes.
fn list_attr(drv: &Derivation, name: &str) -> BTreeSet<String> {
    if let Some(json) = drv.env.get("__json") {
        return serde_json::from_str::<serde_json::Value>(json)
            .ok()
            .and_then(|v| {
                let words = v.get(name)?.as_array()?.iter();
                Some(words.filter_map(|x| x.as_str().map(String::from)).collect())
            })
            .unwrap_or_default();
    }
    drv.env
        .get(name)
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// Why cranix killed a builder, with the limit it exceeded.
enum Stopped {
    TimedOut(u64),
    Silent(u64),
    LogTooLong(u64),
}

impl Stopped {
    /// The error for the derivation `drv`.
    fn error(self, drv: &str) -> String {
        let as_nix = failure::AS_NIX.load(Ordering::Relaxed);
        match self {
            Stopped::LogTooLong(limit) => {
                format!(
                    "building derivation '{drv}' killed after writing more than {limit} bytes of log output"
                )
            }
            Stopped::TimedOut(s) | Stopped::Silent(s) if as_nix => {
                failure::note(failure::Failure::TimedOut);
                format!("timed out after {s} seconds")
            }
            Stopped::TimedOut(s) => {
                failure::note(failure::Failure::TimedOut);
                format!("building of '{drv}' timed out after {s} seconds")
            }
            Stopped::Silent(s) => {
                failure::note(failure::Failure::TimedOut);
                format!("building of '{drv}' timed out after {s} seconds of silence")
            }
        }
    }
}

/// The structured attributes that tell how to build, with the type that Nix
/// expects of each and, for an array, of its items.
const TYPED_ATTRS: [(&str, &str); 8] = [
    ("__sandboxProfile", "string"),
    ("__noChroot", "boolean"),
    ("__impureHostDeps", "array"),
    ("impureEnvVars", "array"),
    ("__darwinAllowLocalNetworking", "boolean"),
    ("requiredSystemFeatures", "array"),
    ("preferLocalBuild", "boolean"),
    ("allowSubstitutes", "boolean"),
];

/// The files that the value of `exportReferencesGraph` asks for, each with
/// the path whose closure goes into it.
fn reference_graphs<'a>(
    dir: &cranix_core::StoreDir,
    value: &'a str,
) -> Result<Vec<(&'a str, &'a str)>> {
    let words: Vec<&str> = value.split_whitespace().collect();
    if !words.len().is_multiple_of(2) {
        return Err(format!(
            "odd number of tokens in 'exportReferencesGraph': '{value}'"
        ));
    }
    let mut graphs = Vec::new();
    for pair in words.chunks(2) {
        let (name, path) = (pair[0], pair[1]);
        let first = |c: char| c.is_ascii_alphabetic() || c == '_';
        let other = |c: char| c.is_ascii_alphanumeric() || "_.-".contains(c);
        if !name.starts_with(first) || !name.chars().all(other) {
            return Err(format!(
                "invalid file name '{name}' in 'exportReferencesGraph'"
            ));
        }
        // The path of an output may be known only once its build is done.
        let placeholder = path.len() == 53 && path.rfind('/') == Some(0);
        if !placeholder && !dir.is_in_store(path) {
            return Err(format!("path '{path}' is not in the Nix store"));
        }
        graphs.push((name, path));
    }
    Ok(graphs)
}

/// The error of Nix about the first structured attribute of `drv` that has
/// the wrong type.
pub(crate) fn malformed_attribute(
    dir: &cranix_core::StoreDir,
    drv_path: &str,
    drv: &Derivation,
) -> Option<String> {
    if let Err(e) = OutputChecks::of(drv_path, drv) {
        return Some(e);
    }
    if !drv.env.contains_key("__json")
        && let Some(e) = drv
            .env
            .get("exportReferencesGraph")
            .and_then(|g| reference_graphs(dir, g).err())
    {
        let what = format!("while parsing derivation '{drv_path}'");
        return Some(failure::while_doing(&what, &e));
    }
    let attrs: serde_json::Value = serde_json::from_str(drv.env.get("__json")?).ok()?;
    TYPED_ATTRS.iter().find_map(|(name, want)| {
        let value = attrs.get(name)?;
        let items = value.as_array().into_iter().flatten();
        let error = wrong_type(value, want)
            .or_else(|| items.into_iter().find_map(|i| wrong_type(i, "string")))?;
        let error = failure::while_doing(&format!("while parsing attribute \"{name}\""), &error);
        let what = format!("while parsing derivation '{drv_path}'");
        Some(failure::while_doing(&what, &error))
    })
}

/// What Nix says about the structured attributes of `drv` that have no effect.
pub(crate) fn ignored_attributes(drv: &Derivation) -> Vec<String> {
    let attrs = drv.env.get("__json");
    let Some(attrs) = attrs.and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok()) else {
        return Vec::new();
    };
    let mut ignored: Vec<String> = PLAIN_LIMITS
        .iter()
        .filter(|name| attrs.get(name).is_some())
        .map(|name| format!("'structuredAttrs' disables the effect of the top-level attribute '{name}'; use 'outputChecks' instead"))
        .collect();
    if attrs
        .get("exportReferencesGraph")
        .is_some_and(|v| !v.is_object())
    {
        ignored.push(
            "'exportReferencesGraph' in structured attrs is not a JSON object, ignoring".into(),
        );
    }
    ignored
}

/// `preferLocalBuild` of a derivation, from its environment or its structured
/// attributes.
pub fn prefers_local_build(drv: &Derivation) -> bool {
    match drv.env.get("__json") {
        Some(json) => serde_json::from_str::<serde_json::Value>(json)
            .is_ok_and(|v| v["preferLocalBuild"] == true),
        None => drv.env.get("preferLocalBuild").is_some_and(|v| v == "1"),
    }
}

/// The system features a machine needs to build `drv`: its
/// `requiredSystemFeatures`, and `ca-derivations` when the paths of its
/// outputs are not known before the build.
pub fn required_features(drv: &Derivation) -> BTreeSet<String> {
    let mut features = list_attr(drv, "requiredSystemFeatures");
    if drv.has_unknown_outputs() {
        features.insert("ca-derivations".into());
    }
    features
}

fn check_features(drv: &Derivation, opts: &BuildOptions) -> Result<()> {
    let missing = if drv.is_impure() && !opts.impure_derivations {
        Some("impure-derivations")
    } else if drv.has_unknown_outputs() && !drv.is_impure() && !opts.ca_derivations {
        Some("ca-derivations")
    } else {
        None
    };
    match missing {
        Some(f) => Err(disabled_feature(f)),
        None => Ok(()),
    }
}

pub fn disabled_feature(f: &str) -> String {
    format!(
        "experimental Nix feature '{f}' is disabled; add '--extra-experimental-features {f}' to enable it"
    )
}

impl BuildOptions {
    /// Whether this machine builds derivations for `want`: its own system,
    /// one of `extra-platforms` or one with an external builder.
    pub fn can_build_platform(&self, want: &str) -> bool {
        self.runs_platform(want) || self.external_builder(want).is_some()
    }

    /// Why this machine does not build `drv`, in the words of Nix; `None`
    /// when it does.
    pub fn refusal(&self, drv_path: &str, drv: &Derivation) -> Option<String> {
        let mut reasons = String::new();
        if self.jobs == 0 {
            reasons += "\nReason: local builds are disabled (max-jobs = 0)\
                \nHint: set 'max-jobs' to a non-zero value to enable local builds, \
                or configure remote builders via 'builders'";
        }
        // An external builder takes every derivation for its systems.
        if self.external_builder(&drv.platform).is_none() {
            if !drv.builder.starts_with("builtin:") && !self.runs_platform(&drv.platform) {
                reasons += &format!(
                    "\nReason: platform mismatch\nRequired system: '{}'\nCurrent system: '{}'",
                    drv.platform, self.system
                );
            }
            let required = required_features(drv);
            let mut available: BTreeSet<String> = self.system_features.iter().cloned().collect();
            if self.ca_derivations || self.impure_derivations {
                available.insert("ca-derivations".into());
            }
            if !required.is_subset(&available) {
                let list = |s: BTreeSet<String>| s.into_iter().collect::<Vec<_>>().join(", ");
                reasons += &format!(
                    "\nReason: missing system features\nRequired features: {{{}}}\nAvailable features: {{{}}}",
                    list(required),
                    list(available)
                );
            }
        }
        (!reasons.is_empty()).then(|| format!("Cannot build '{drv_path}'.{reasons}"))
    }

    /// Fails once the realisation this belongs to ends its builds.
    pub fn check_cancelled(&self) -> Result<()> {
        match &self.cancel {
            Some(c) if c.is_cancelled() => Err(CANCELLED.into()),
            _ => Ok(()),
        }
    }

    /// Whether programs for `want` run on this machine: its own system or
    /// one of `extra-platforms`.
    pub fn runs_platform(&self, want: &str) -> bool {
        platform_compatible(want, &self.system) || self.extra_platforms.iter().any(|p| p == want)
    }

    /// The first of `external-builders` for `system`. As in Nix it is
    /// preferred to building on this machine directly.
    pub fn external_builder(&self, system: &str) -> Option<&ExternalBuilder> {
        self.external_builders
            .iter()
            .find(|b| b.systems.contains(system))
    }
}

pub fn platform_compatible(want: &str, have: &str) -> bool {
    want == have
        || (have == "aarch64-darwin" && want == "x86_64-darwin")
        || (have == "x86_64-linux" && want == "i686-linux")
}

/// Nix's `.attrs.sh`: the structured attributes that bash can hold, as
/// `declare` statements. Strings, numbers, Booleans and null become
/// variables, lists of them indexed arrays and objects of them associative
/// arrays; anything else is left out. The text is that of Nix, which a
/// build can see: numbers are whole and have 32 bits, and `false` is an
/// empty word, so that a list loses it.
fn attrs_sh(v: &serde_json::Value) -> String {
    use serde_json::Value;
    fn quote(s: &str) -> String {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
    fn simple(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => Some(quote(s)),
            Value::Number(n) => {
                let whole = n.as_f64().is_none_or(|f| (f as f32).ceil() == f as f32);
                let bits = n.as_i64().unwrap_or(n.as_f64()? as i64) as i32;
                whole.then(|| bits.to_string())
            }
            Value::Bool(true) => Some("1".into()),
            Value::Bool(false) => Some(String::new()),
            Value::Null => Some("''".into()),
            _ => None,
        }
    }
    let valid = |k: &str| {
        !k.is_empty()
            && !k.starts_with(|c: char| c.is_ascii_digit())
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let mut out = String::new();
    let Some(o) = v.as_object() else { return out };
    for (k, v) in o {
        if !valid(k) {
            continue;
        }
        let line = match v {
            Value::Array(a) => a
                .iter()
                .map(|x| Some(simple(x)? + " "))
                .collect::<Option<String>>()
                .map(|xs| format!("declare -a {k}=({xs})")),
            Value::Object(m) => m
                .iter()
                .map(|(mk, mv)| Some(format!("[{}]={} ", quote(mk), simple(mv)?)))
                .collect::<Option<String>>()
                .map(|xs| format!("declare -A {k}=({xs})")),
            _ => simple(v).map(|x| format!("declare {k}={x}")),
        };
        if let Some(l) = line {
            out.push_str(&l);
            out.push('\n');
        }
    }
    out
}

/// The last `n` lines of the log at `p`.
fn tail_lines(p: &Path, n: usize) -> Vec<String> {
    let text = fs::read(p).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("@nix ")).collect();
    lines[lines.len().saturating_sub(n)..]
        .iter()
        .map(|l| l.to_string())
        .collect()
}

/// What Nix says of a program that failed.
pub(crate) fn how_it_ended(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(c), _) => format!("failed with exit code {c}"),
        (_, Some(s)) => {
            // SAFETY: strsignal returns null or a string that stays valid
            // until this thread calls it again.
            let name = unsafe {
                let p = libc::strsignal(s);
                (!p.is_null()).then(|| std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned())
            };
            format!("failed due to signal {s} ({})", name.unwrap_or_default())
        }
        _ => "died abnormally".into(),
    }
}

/// Location for a default per-user store root.
pub fn default_root() -> PathBuf {
    if let Ok(d) = std::env::var("XDG_DATA_HOME") {
        return PathBuf::from(d).join("cranix");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join(".local/share/cranix")
}

/// The `HOME` of every builder, which must not exist.
const HOME_DIR: &str = "/homeless-shelter";

/// Refuses an unsandboxed build while `home` exists: the builder would
/// see what an earlier build left in its home directory, as in Nix.
fn check_home_dir(home: &Path) -> Result<()> {
    if home.symlink_metadata().is_ok() {
        return Err(format!(
            "home directory '{}' exists; please remove it to assure purity of builds without sandboxing",
            home.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod home_dir_tests {
    #[test]
    fn refuses_an_existing_home_directory() {
        let home = std::env::temp_dir().join(format!("homeless-shelter-{}", std::process::id()));
        let _ = std::fs::remove_dir(&home);
        assert!(super::check_home_dir(&home).is_ok());
        std::fs::create_dir(&home).unwrap();
        let err = super::check_home_dir(&home).unwrap_err();
        std::fs::remove_dir(&home).unwrap();
        assert!(err.contains("please remove it to assure purity"), "{err}");
    }
}

#[cfg(test)]
mod attrs_sh_tests {
    #[test]
    fn declares_what_bash_can_hold() {
        let v = serde_json::json!({
            "stdenv": "/nix/store/x-stdenv",
            "n": 3,
            "yes": true,
            "no": false,
            "q": "it's",
            "none": null,
            "whole": 2.0,
            "wide": 9999999999u64,
            "part": 1.5,
            "single": 123456789.5,
            "list": ["a", 1, false, null],
            "parts": [1.5],
            "outputs": { "out": "/nix/store/y-out" },
            "nested": [["no"]],
            "bad-name": "x",
        });
        assert_eq!(
            super::attrs_sh(&v),
            // As Nix 2.35.6 writes it.
            "declare -a list=('a' 1  '' )\n".to_string()
                + "declare n=3\n"
                + "declare no=\n"
                + "declare none=''\n"
                + "declare -A outputs=(['out']='/nix/store/y-out' )\n"
                + "declare q='it'\\''s'\n"
                + "declare single=123456789\n"
                + "declare stdenv='/nix/store/x-stdenv'\n"
                + "declare whole=2\n"
                + "declare wide=1410065407\n"
                + "declare yes=1\n"
        );
    }
}

#[cfg(test)]
mod output_lock_tests {
    use super::{LogReader, OutputLock, log_pipe};
    use std::io::{Read, Write};

    /// Descriptors another thread opened without the flag stay out of a
    /// child that runs `close_on_exec`.
    #[cfg(target_os = "macos")]
    #[test]
    fn builders_inherit_only_the_standard_descriptors() {
        use std::os::unix::process::CommandExt;
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for both descriptors.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // The shell keeps its own descriptors from 10 on.
        // SAFETY: duplicates a descriptor that the test owns.
        let high = unsafe { libc::fcntl(fds[1], libc::F_DUPFD, 100) };
        assert!(high >= 100);
        let run = |sweep: bool| {
            let mut c = std::process::Command::new("/bin/sh");
            c.args(["-c", &format!("true 2>/dev/null >&{high}")]);
            if sweep {
                // SAFETY: close_on_exec makes system calls only.
                unsafe {
                    c.pre_exec(|| {
                        super::close_on_exec();
                        Ok(())
                    })
                };
            }
            c.status().unwrap().success()
        };
        assert!(run(false));
        assert!(!run(true));
        // SAFETY: the test owns the descriptors.
        unsafe {
            libc::close(high);
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("cranix-out-lock-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d.join("out")
    }

    /// A thread that holds the lock of a path can take it again, as a
    /// remote build does when it copies an output back into the path its
    /// build holds the lock of.
    #[test]
    fn a_thread_holding_a_lock_can_take_it_again() {
        let out = scratch("again");
        let outer = OutputLock::take(&out).unwrap();
        let inner = OutputLock::take(&out).unwrap();
        drop(inner);
        // The outer lock is still held: another thread cannot take it.
        let o = out.clone();
        let other = std::thread::spawn(move || {
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(format!("{}.lock", o.display()))
                .unwrap();
            crate::flock(&f, libc::LOCK_EX | libc::LOCK_NB).is_err()
        });
        assert!(other.join().unwrap(), "the inner drop released the lock");
        drop(outer);
        assert!(!std::path::Path::new(&format!("{}.lock", out.display())).exists());
    }

    /// Nix marks a lock file it is about to remove by writing `d` into it,
    /// and takes a file that holds anything to be stale.
    #[test]
    fn a_released_lock_file_is_marked_stale_as_nix_does() {
        let out = scratch("stale");
        let lock = OutputLock::take(&out).unwrap();
        let mut seen = std::fs::File::open(format!("{}.lock", out.display())).unwrap();
        drop(lock);
        let mut text = String::new();
        seen.read_to_string(&mut text).unwrap();
        assert_eq!(text, "d");
    }

    /// A process that left the build's process group may hold the log open.
    #[test]
    fn the_log_of_an_ended_builder_is_not_waited_for() {
        let (log, mut held) = log_pipe().unwrap();
        let (stop, end) = log_pipe().unwrap();
        held.write_all(b"last words").unwrap();
        drop(end);
        let mut r = LogReader {
            log,
            stop,
            rest: 1 << 16,
            got: |_| true,
        };
        let mut s = String::new();
        r.read_to_string(&mut s).unwrap();
        assert_eq!(s, "last words");
    }

    /// A file that is marked stale and was not removed, because its removal
    /// failed, does not make a taker wait forever.
    #[test]
    fn a_stale_lock_file_is_replaced() {
        let out = scratch("left");
        std::fs::write(format!("{}.lock", out.display()), "d").unwrap();
        let lock = OutputLock::take(&out).unwrap();
        let mut text = String::new();
        std::fs::File::open(format!("{}.lock", out.display()))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "", "the lock file the taker holds is a fresh one");
        drop(lock);
    }
}

/// Nix's `checkNotWorldWritable`: the directory and every ancestor must be
/// neither world-writable nor a symlink, or another user could replace what
/// a build user works in.
fn check_not_world_writable(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut p = dir.to_path_buf();
    loop {
        let md = fs::symlink_metadata(&p)
            .map_err(|e| format!("getting status of '{}': {e}", p.display()))?;
        if md.file_type().is_symlink() || md.permissions().mode() & 0o002 != 0 {
            return Err(format!(
                "path '{}' is world-writable or a symlink, which is not allowed for security",
                p.display()
            ));
        }
        match p.parent() {
            Some(parent) if parent != p => p = parent.to_path_buf(),
            _ => return Ok(()),
        }
    }
}
