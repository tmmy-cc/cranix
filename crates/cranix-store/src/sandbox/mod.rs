//! Build sandboxing with Nix's semantics: which derivations get a sandbox,
//! which host paths they can see, and the platform mechanism that confines
//! them (namespaces and a chroot on Linux, `sandbox-exec` on macOS).

use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::RawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use cranix_core::{Derivation, StorePath};

use crate::build::BuildOptions;
use crate::{Result, Store};

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) mod watch;

/// The `sandbox` setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxMode {
    Disabled,
    Enabled,
    /// Sandboxes derivations unless they set `__noChroot` or are
    /// fixed-output, and permits `__sandboxProfile` on macOS.
    Relaxed,
}

impl SandboxMode {
    pub fn parse(s: &str) -> Result<SandboxMode> {
        match s {
            "true" | "yes" | "1" => Ok(SandboxMode::Enabled),
            "false" | "no" | "0" => Ok(SandboxMode::Disabled),
            "relaxed" => Ok(SandboxMode::Relaxed),
            _ => Err(format!(
                "option 'sandbox' has invalid value '{s}'; expected 'true', 'false' or 'relaxed'"
            )),
        }
    }

    /// The setting's value as `nix.conf` spells it.
    pub fn name(self) -> &'static str {
        match self {
            SandboxMode::Disabled => "false",
            SandboxMode::Enabled => "true",
            SandboxMode::Relaxed => "relaxed",
        }
    }

    /// Nix enables the sandbox by default on Linux only.
    pub fn host_default() -> SandboxMode {
        if cfg!(target_os = "linux") {
            SandboxMode::Enabled
        } else {
            SandboxMode::Disabled
        }
    }
}

/// A host path made visible inside the sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChrootPath {
    pub source: String,
    /// Missing optional paths are skipped; missing required ones fail the
    /// build.
    pub optional: bool,
}

/// Parses `sandbox-paths` entries: `PATH`, `TARGET=SOURCE`, either with a
/// trailing `?` to mark it optional.
pub(crate) fn parse_sandbox_paths(entries: &[String]) -> BTreeMap<String, ChrootPath> {
    let mut m = BTreeMap::new();
    for e in entries {
        let (e, optional) = match e.strip_suffix('?') {
            Some(s) => (s, true),
            None => (e.as_str(), false),
        };
        if e.is_empty() {
            continue;
        }
        let (target, source) = e.split_once('=').unwrap_or((e, e));
        m.insert(
            target.to_string(),
            ChrootPath {
                source: source.to_string(),
                optional,
            },
        );
    }
    m
}

/// Derivation attributes as Nix's `ParsedDerivation` reads them: from
/// `__json` with structured attributes, otherwise from the environment.
pub(crate) struct DrvAttrs<'a> {
    drv: &'a Derivation,
    json: Option<serde_json::Map<String, serde_json::Value>>,
}

impl<'a> DrvAttrs<'a> {
    pub fn new(drv: &'a Derivation) -> Result<DrvAttrs<'a>> {
        let json = match drv.env.get("__json") {
            Some(s) => match serde_json::from_str(s) {
                Ok(serde_json::Value::Object(m)) => Some(m),
                _ => {
                    return Err(format!(
                        "derivation '{}' has malformed structured attributes",
                        drv.name
                    ));
                }
            },
            None => None,
        };
        Ok(DrvAttrs { drv, json })
    }

    pub fn get_bool(&self, name: &str) -> bool {
        match &self.json {
            Some(m) => m.get(name).and_then(|v| v.as_bool()).unwrap_or(false),
            None => self.drv.env.get(name).is_some_and(|v| v == "1"),
        }
    }

    pub fn get_string(&self, name: &str) -> Option<String> {
        match &self.json {
            Some(m) => m.get(name).and_then(|v| v.as_str()).map(String::from),
            None => self.drv.env.get(name).cloned(),
        }
    }

    pub fn get_strings(&self, name: &str) -> Vec<String> {
        match &self.json {
            Some(m) => m
                .get(name)
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            None => self
                .drv
                .env
                .get(name)
                .map(|v| v.split_whitespace().map(String::from).collect())
                .unwrap_or_default(),
        }
    }
}

/// What a build's sandbox allows.
#[derive(Debug)]
pub(crate) struct Spec {
    /// Confines the builder to its inputs and `paths`. In relaxed mode a
    /// derivation without it still runs under the minimal macOS profile.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub chroot: bool,
    /// Fixed-output derivations keep network access.
    pub network: bool,
    /// Host paths visible in the sandbox, keyed by their path inside it.
    pub paths: BTreeMap<String, ChrootPath>,
    /// `__sandboxProfile`, appended to the macOS profile.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub extra_profile: String,
    /// `__darwinAllowLocalNetworking`.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub local_networking: bool,
}

/// Decides how `drv` is sandboxed. Returns `None` when it runs unconfined.
pub(crate) fn plan(
    store: &Store,
    drv_path: &StorePath,
    drv: &Derivation,
    inputs: &BTreeSet<StorePath>,
    opts: &BuildOptions,
) -> Result<Option<Spec>> {
    // Only a sandbox shows a builder the objects of a relocated store at
    // their paths, so such a store has one whatever the setting, as in Nix.
    let relocated = cfg!(target_os = "linux") && store.is_relocated();
    if opts.sandbox == SandboxMode::Disabled && !relocated {
        return Ok(None);
    }
    let attrs = DrvAttrs::new(drv)?;
    let printed = store.dir.print(drv_path);
    let no_chroot = attrs.get_bool("__noChroot");
    let extra_profile = attrs.get_string("__sandboxProfile").unwrap_or_default();
    // Fixed-output and impure derivations keep the network, as in Nix.
    let sandboxed = !drv.is_fixed_output() && !drv.is_impure();
    let chroot = match opts.sandbox {
        SandboxMode::Enabled => {
            if no_chroot {
                return Err(format!(
                    "derivation '{printed}' has '__noChroot' set, but that's not allowed when 'sandbox' is 'true'"
                ));
            }
            if cfg!(target_os = "macos") && !extra_profile.is_empty() {
                return Err(format!(
                    "derivation '{printed}' specifies a sandbox profile, but this is only allowed when 'sandbox' is 'relaxed'"
                ));
            }
            true
        }
        SandboxMode::Relaxed => relocated || (sandboxed && !no_chroot),
        SandboxMode::Disabled => relocated,
    };
    if !chroot && cfg!(target_os = "linux") {
        return Ok(None);
    }
    if !available(opts) {
        if relocated {
            return Err(
                "this system does not support the kernel namespaces that are required for sandboxing, which is required for building in a diverted store"
                    .into(),
            );
        }
        if opts.sandbox_fallback {
            warn_unavailable(opts.logger.as_ref());
            return Ok(None);
        }
        return Err(format!(
            "this system does not support the kernel features required for sandboxing (needed to build '{printed}'); use '--no-sandbox' to disable sandboxing"
        ));
    }

    // SAFETY: geteuid has no preconditions.
    if cfg!(target_os = "linux")
        && opts.on("require-drop-supplementary-groups")
        && unsafe { libc::geteuid() } != 0
    {
        return Err("setgroups failed. Set the require-drop-supplementary-groups option to false to skip this step.".into());
    }

    let mut paths = parse_sandbox_paths(&opts.sandbox_paths);

    // Store paths among the sandbox paths bring their closure along.
    let mut extra_store_paths = BTreeSet::new();
    for p in paths.values() {
        // The host's store may have it where a relocated one does not.
        if let Some((sp, _)) = store.dir.to_store_path(&p.source)
            && (!relocated || store.is_valid(&sp))
        {
            extra_store_paths.insert(sp);
        }
    }
    let at_its_path = |p: &StorePath| {
        let source = match relocated {
            true => store.real_path(p).to_string_lossy().into_owned(),
            false => store.dir.print(p),
        };
        let path = ChrootPath {
            source,
            optional: false,
        };
        (store.dir.print(p), path)
    };
    paths.extend(store.closure(extra_store_paths)?.iter().map(at_its_path));

    for dep in attrs.get_strings("__impureHostDeps") {
        let canon = canon_path(&dep);
        let allowed = opts
            .allowed_impure_host_deps
            .iter()
            .any(|a| is_in_dir_or_eq(&canon, &canon_path(a)));
        if !allowed {
            return Err(format!(
                "derivation '{printed}' requested impure path '{dep}', but it was not in allowed-impure-host-deps"
            ));
        }
        // macOS 11+ has no /usr/lib/libSystem*.dylib on disk, so impure
        // host dependencies may be missing.
        paths.insert(
            dep.clone(),
            ChrootPath {
                source: dep,
                optional: true,
            },
        );
    }

    if !sandboxed && cfg!(target_os = "linux") {
        // Fixed-output derivations resolve names like the host does. Nix
        // follows symlinks here: with systemd-resolved /etc/resolv.conf
        // links to /run, which the chroot does not have.
        for f in ["/etc/resolv.conf", "/etc/services", "/etc/hosts"] {
            if let Ok(source) = std::fs::canonicalize(f) {
                paths.insert(
                    f.into(),
                    ChrootPath {
                        source: source.to_string_lossy().into_owned(),
                        optional: true,
                    },
                );
            }
        }
    }

    paths.extend(inputs.iter().map(at_its_path));

    Ok(Some(Spec {
        chroot,
        network: !sandboxed,
        paths,
        extra_profile,
        local_networking: attrs.get_bool("__darwinAllowLocalNetworking"),
    }))
}

/// Whether this machine can sandbox a build with `opts`.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn available(opts: &BuildOptions) -> bool {
    #[cfg(target_os = "linux")]
    return match linux::support() {
        linux::Support::Full => true,
        // The builder has to become someone else than root.
        linux::Support::WithoutUsers => {
            opts.auto_allocate_uids || !opts.build_users_group.is_empty()
        }
        linux::Support::None => false,
    };
    #[cfg(target_os = "macos")]
    return Path::new(darwin::SANDBOX_EXEC).exists();
    #[allow(unreachable_code)]
    false
}

/// Whether sandboxed builds here run in a user namespace.
pub(crate) fn user_namespaces() -> bool {
    #[cfg(target_os = "linux")]
    return linux::support() == linux::Support::Full;
    #[allow(unreachable_code)]
    false
}

/// Warns once, through the build's logger so that `--log-format` applies.
fn warn_unavailable(logger: Option<&std::sync::Arc<dyn crate::build::BuildLogger>>) {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        crate::build::log_message(
            logger,
            "warning: sandboxing is not supported on this system; building without a sandbox",
        )
    });
}

/// Lexically normalises an absolute path (`.`, `..`, repeated slashes)
/// without resolving symlinks, so it reveals nothing about the host.
fn canon_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

fn is_in_dir_or_eq(p: &str, dir: &str) -> bool {
    p == dir || dir == "/" || p.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// A sandbox prepared for one build.
pub(crate) enum Sandbox {
    None,
    #[cfg(target_os = "macos")]
    Darwin(darwin::Profile),
    #[cfg(target_os = "linux")]
    Linux(linux::Chroot),
}

/// A command that runs `builder`, which gets its file name as `$0`.
fn command_named(builder: &str) -> Command {
    use std::os::unix::process::CommandExt;
    let mut c = Command::new(builder);
    c.arg0(builder.rsplit('/').next().unwrap_or(builder));
    own_session(&mut c);
    c
}

/// Gives the builder a session of its own, as Nix does: without the terminal
/// of the caller, and with a process group by which the whole build can be
/// killed.
fn own_session(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure only makes a system call.
    unsafe {
        c.pre_exec(|| match libc::setsid() {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

impl Sandbox {
    /// Sets up the sandbox for a build whose temporary directory is `top`.
    pub fn prepare(
        store: &Store,
        drv_path: &StorePath,
        spec: Option<Spec>,
        outputs: &[&StorePath],
        top: &Path,
        opts: &BuildOptions,
        user: Option<&crate::build_users::BuildUser>,
    ) -> Result<Sandbox> {
        let Some(spec) = spec else {
            return Ok(Sandbox::None);
        };
        #[cfg(target_os = "macos")]
        {
            let _ = (drv_path, user);
            let outs: Vec<String> = outputs.iter().map(|p| store.dir.print(p)).collect();
            Ok(Sandbox::Darwin(darwin::Profile::write(
                &spec,
                store.dir.as_str(),
                &outs,
                top,
                opts,
            )?))
        }
        #[cfg(target_os = "linux")]
        {
            let _ = outputs;
            let root =
                std::path::PathBuf::from(format!("{}.chroot", store.real_path(drv_path).display()));
            Ok(Sandbox::Linux(linux::Chroot::prepare(
                root,
                &spec,
                store.dir.as_str(),
                top,
                opts,
                user,
            )?))
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = (store, drv_path, spec, outputs, top, opts, user);
            Ok(Sandbox::None)
        }
    }

    /// Whether the builder enters the sandbox as root and switches to the
    /// build user itself.
    pub fn enters_as_root(&self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            Sandbox::Linux(c) => c.enters_as_root(),
            _ => false,
        }
    }

    /// The build directory as the builder sees it.
    pub fn build_dir(&self, top: &str) -> String {
        match self {
            #[cfg(target_os = "linux")]
            Sandbox::Linux(c) => c.build_dir.clone(),
            _ => top.to_string(),
        }
    }

    /// A command running `builder`, built for `platform`, inside the
    /// sandbox. With `filter_syscalls`, the Linux builder runs under a
    /// seccomp filter, sandboxed or not, as in Nix, and with `no_new_privs`
    /// unless `allow_new_privileges`.
    pub fn command(
        &self,
        builder: &str,
        args: &[String],
        top: &Path,
        platform: &str,
        filter_syscalls: bool,
        allow_new_privileges: bool,
        join: Option<RawFd>,
    ) -> Command {
        #[cfg(target_os = "linux")]
        {
            let mut c = self.command_for(builder, args, top, join);
            linux::set_personality(&mut c, platform);
            if filter_syscalls {
                use std::os::unix::process::CommandExt;
                let f = linux::SyscallFilter::new();
                // SAFETY: `install` only makes system calls on memory
                // prepared here, before forking. It runs after the sandbox
                // is set up, in the process that becomes the builder.
                unsafe {
                    c.pre_exec(move || f.install(!allow_new_privileges));
                }
            }
            if let Sandbox::Linux(s) = self {
                s.become_builder(&mut c);
            }
            c
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (platform, filter_syscalls, allow_new_privileges);
            let _ = join;
            self.command_for(builder, args, top)
        }
    }

    /// A command running a program of `external-builders` in `dir`, with
    /// the description of the build, `file`, as its last argument.
    pub fn external_command(
        &self,
        program: &str,
        args: &[String],
        file: &Path,
        dir: &Path,
        join: Option<RawFd>,
    ) -> Command {
        // `PATH` is not searched, as in Nix.
        let mut c = match program.contains('/') {
            true => Command::new(program),
            false => Command::new(dir.join(program)),
        };
        own_session(&mut c);
        #[cfg(target_os = "linux")]
        set_cgroup(&mut c, join);
        #[cfg(not(target_os = "linux"))]
        let _ = join;
        c.args(args).arg(file).current_dir(dir);
        c
    }

    #[cfg(target_os = "linux")]
    fn command_for(
        &self,
        builder: &str,
        args: &[String],
        top: &Path,
        join: Option<RawFd>,
    ) -> Command {
        match self {
            Sandbox::None => {
                let mut c = command_named(builder);
                set_cgroup(&mut c, join);
                c.args(args).current_dir(top);
                c
            }
            Sandbox::Linux(c) => c.command(builder, args, join),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn command_for(&self, builder: &str, args: &[String], top: &Path) -> Command {
        match self {
            Sandbox::None => {
                let mut c = command_named(builder);
                c.args(args).current_dir(top);
                c
            }
            #[cfg(target_os = "macos")]
            Sandbox::Darwin(p) => p.command(builder, args, top),
        }
    }

    /// Moves the outputs a build left inside the sandbox to `dests`.
    pub fn collect_outputs(
        &self,
        store: &Store,
        outputs: &[&StorePath],
        dests: &[PathBuf],
    ) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Sandbox::Linux(c) => c.collect_outputs(store, outputs, dests),
            _ => {
                let _ = (store, outputs, dests);
                Ok(())
            }
        }
    }

    /// Removes what `prepare` created outside the build directory.
    pub fn cleanup(&self) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Sandbox::Linux(c) => c.cleanup(),
            _ => Ok(()),
        }
    }
}

/// Makes the child move itself into a cgroup, before anything else
/// between `fork` and `exec`, by writing to `join`, its `cgroup.procs`.
/// The kernel checks the permissions of whoever opened the file, so this
/// works after the child has dropped root.
#[cfg(target_os = "linux")]
pub(crate) fn set_cgroup(c: &mut Command, join: Option<RawFd>) {
    use std::os::unix::process::CommandExt;
    let Some(fd) = join else { return };
    // SAFETY: the closure only makes system calls on static memory.
    unsafe {
        c.pre_exec(move || {
            if libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_paths_syntax() {
        let m = parse_sandbox_paths(&[
            "/bin/sh=/nix/store/x-busybox/bin/sh".into(),
            "/usr?".into(),
            "/dev".into(),
        ]);
        assert_eq!(
            m["/bin/sh"],
            ChrootPath {
                source: "/nix/store/x-busybox/bin/sh".into(),
                optional: false
            }
        );
        assert_eq!(
            m["/usr"],
            ChrootPath {
                source: "/usr".into(),
                optional: true
            }
        );
        assert_eq!(
            m["/dev"],
            ChrootPath {
                source: "/dev".into(),
                optional: false
            }
        );
    }

    #[test]
    fn impure_host_dep_prefixes() {
        assert_eq!(
            canon_path("/usr/lib/../lib//libSystem.dylib"),
            "/usr/lib/libSystem.dylib"
        );
        assert!(is_in_dir_or_eq("/usr/lib/libSystem.dylib", "/usr/lib"));
        assert!(is_in_dir_or_eq("/bin/sh", "/bin/sh"));
        assert!(!is_in_dir_or_eq("/usr/libexec", "/usr/lib"));
    }
}
