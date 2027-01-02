//! Daemon-related commands: `cranix daemon`, building through a daemon store
//! (`--store daemon|unix://…|ssh-ng://…`) and the `builders` setting.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use cranix_core::hash::Hash;
use cranix_core::{Derivation, StoreDir, StorePath};
use cranix_daemon::client::{ClientOptions, LogOptions, StoreUri, UriKind};
use cranix_daemon::proto::DerivedPath;
use cranix_daemon::remote_build::RemoteBuilders;
use cranix_daemon::remote_store::RemoteStore;
use cranix_daemon::server::{Daemon, DaemonConfig};
use cranix_eval::eval::{Outputs, Realiser};
use cranix_store::Store;
use cranix_store::build::{BuildOptions, default_root};
use cranix_store::settings::Settings;
use cranix_store::wanted::Wanted;

/// Installs remote builders from `spec` into `opts`.
pub fn configure_builders(opts: &mut BuildOptions, spec: &str) -> Result<(), String> {
    match opts.accepted.get("build-hook").map(String::as_str) {
        // Without a hook Nix builds everything here.
        Some("") => return Ok(()),
        Some(hook) if !hook.contains("__build-remote") => cranix_fetchers::warn(
            "Ignoring setting 'build-hook': cranix itself builds on the machines of 'builders'",
        ),
        _ => {}
    }
    let machines = cranix_daemon::machines::parse(spec, &opts.system)?;
    if machines.is_empty() {
        return Ok(());
    }
    opts.hook = Some(Arc::new(RemoteBuilders::new(machines)));
    Ok(())
}

/// This program under its own name, whatever link it was started through.
pub fn own_program() -> Result<String, String> {
    let program = std::env::current_exe().and_then(|p| p.canonicalize());
    let program = program.map_err(|e| format!("finding cranix: {e}"))?;
    Ok(program.to_string_lossy().into_owned())
}

/// The parameter of a [`StoreUri`] that names the store of `--eval-store`.
const EVAL_STORE: &str = "eval-store";

/// Has `cli` evaluate in the local store `named` and build in its own store.
/// A store that is local as well is served by a process of its own, which
/// the derivations are copied to as to any daemon.
pub fn use_eval_store(cli: &mut crate::Cli, named: &str) -> Result<(), String> {
    // Evaluation has a store of its own next to these.
    if named.is_empty()
        || named == "auto"
        || named == "dummy://"
        || StoreUri::parse(named).is_some()
    {
        return Ok(());
    }
    if cli.remote.is_none() && cli.store.is_none() {
        cli.remote = crate::auto_daemon();
    }
    if cli.remote.is_none() {
        let sd = crate::open_local_store(cli)?.dir;
        let mut args = vec![own_program()?];
        if let Some(s) = cli.store.take() {
            args.extend(["--store".to_string(), s.to_string_lossy().into_owned()]);
        }
        args.extend(["daemon", "--stdio", "--force-trusted"].map(String::from));
        cli.remote = Some(StoreUri {
            kind: UriKind::Program(args),
            params: [("store".to_string(), sd.as_str().to_string())].into(),
        });
    }
    if let Some(u) = &mut cli.remote {
        u.params.insert(EVAL_STORE.into(), named.into());
    }
    Ok(())
}

/// The local store that evaluation writes `.drv` files and sources into
/// before they are copied to the daemon; it uses the daemon's store
/// directory.
pub fn eval_store(uri: &StoreUri) -> Result<Store, String> {
    let sd = uri.store_dir();
    if sd == StoreDir::default() && matches!(uri.kind, UriKind::Unix(_)) {
        // What is read from the daemon's store it has to keep.
        let (uri, conn) = (uri.clone(), std::sync::Mutex::new(None));
        cranix_store::set_host_roots(move |p| {
            let mut conn = conn.lock().unwrap();
            // Without a daemon there is nobody to ask, now or later.
            let open = conn.get_or_insert_with(|| cranix_daemon::remote_store::open(&uri).ok());
            if open.as_mut().is_some_and(|c| c.add_temp_root(p).is_err()) {
                *open = None;
            }
        });
    }
    if let Some(named) = uri.params.get(EVAL_STORE) {
        let store = match crate::local_url::parse(named)? {
            Some(params) => crate::local_url::open(&params)?,
            // A directory that the store is below.
            None => crate::local_url::open(&BTreeMap::from([
                ("root".to_string(), named.clone()),
                ("store".to_string(), sd.as_str().to_string()),
            ]))?,
        };
        if store.dir != sd {
            return Err(format!(
                "the evaluation store '{named}' is for paths in '{}' and the store for paths in '{}'",
                store.dir.as_str(),
                sd.as_str()
            ));
        }
        return Ok(store);
    }
    if sd == StoreDir::default() {
        return Store::open_chroot(&default_root());
    }
    let key = Hash::sha256(sd.as_str().as_bytes()).to_nix32();
    let root = default_root().join("eval-stores").join(&key[..16]);
    Store::open(sd, root.join("store"), root.join("var"))
}

/// Copies the derivations whose paths `text`, the output of an evaluation,
/// has from the store of the evaluation to the daemon that `cli` names.
pub fn send_derivations(cli: &crate::Cli, text: &str) -> Result<(), String> {
    let Some(uri) = &cli.remote else {
        return Ok(());
    };
    let prefix = format!("{}/", uri.store_dir().as_str());
    let mut found: Vec<StorePath> = text
        .split(&prefix)
        .skip(1)
        .filter_map(|rest| {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || "+-._?=".contains(c)))
                .unwrap_or(rest.len());
            StorePath::from_base_name(&rest[..end]).ok()
        })
        .filter(|p| p.name().ends_with(".drv"))
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    let eval = eval_store(uri)?;
    found.retain(|p| eval.is_valid(p));
    Session::open(uri)?.copy_closure(&eval, &found)
}

fn drvs(wanted: &Wanted) -> Vec<StorePath> {
    wanted.drvs().cloned().collect()
}

fn targets(wanted: &Wanted) -> Vec<DerivedPath> {
    wanted
        .iter()
        .map(|(d, outputs)| DerivedPath::Built {
            drv: d.clone(),
            outputs: outputs.cloned(),
        })
        .collect()
}

/// A connection to the store named by `--store`.
pub struct Session {
    conn: Box<dyn RemoteStore>,
    /// Whether the store is a daemon of this machine.
    local: bool,
    /// Whether every build has the settings that the daemon got already.
    configured: bool,
}

impl Session {
    pub fn open(uri: &StoreUri) -> Result<Session, String> {
        // SSH may ask for a password.
        let ssh = matches!(uri.kind, UriKind::SshNg { .. });
        let _pause = ssh.then(cranix_store::activity::pause);
        let mut conn = cranix_daemon::remote_store::open(uri)?;
        conn.set_log(LogOptions {
            activities: cranix_store::activity::logger(),
            ..Default::default()
        });
        Ok(Session {
            conn,
            local: matches!(uri.kind, UriKind::Unix(_) | UriKind::Program(_)),
            configured: false,
        })
    }

    /// Copies the closures of the derivations from `eval` and prints what
    /// building the outputs `wanted` and making the paths `opaque` valid on
    /// the daemon would do.
    pub fn show_missing(
        &mut self,
        eval: &Store,
        wanted: &Wanted,
        opaque: &[StorePath],
    ) -> Result<(), String> {
        // A build reads what `eval` has from there.
        let lacks = |p: &&StorePath| !eval.is_valid(p);
        let opaque: Vec<StorePath> = opaque.iter().filter(lacks).cloned().collect();
        let m = self.missing(Some(eval), wanted, &opaque)?;
        crate::print_plan(self.conn.store_dir(), &m, &eval.build_order(&m));
        Ok(())
    }

    /// The path of output `out` of `drv`: the one the derivation fixes, or
    /// the one the store knows from an earlier build.
    pub fn output_path(
        &mut self,
        drv_path: &StorePath,
        drv: &Derivation,
        out: &str,
    ) -> Result<Option<StorePath>, String> {
        if let Some(p) = drv.outputs.get(out).and_then(|o| o.path.clone()) {
            return Ok(Some(p));
        }
        let found = self.conn.query_realisations(drv_path, &[out.to_string()])?;
        Ok(found.into_iter().next().map(|(_, r)| r.out_path))
    }

    /// Copies the closures of the derivations that `eval` has and asks what
    /// building the outputs `wanted` and making the paths `opaque` valid
    /// would do.
    pub fn missing(
        &mut self,
        eval: Option<&Store>,
        wanted: &Wanted,
        opaque: &[StorePath],
    ) -> Result<cranix_store::Missing, String> {
        if let Some(eval) = eval {
            let made: Vec<StorePath> = wanted
                .drvs()
                .filter(|d| eval.is_valid(d))
                .cloned()
                .collect();
            self.copy_closure(eval, &made)?;
        }
        let mut targets = targets(wanted);
        targets.extend(opaque.iter().cloned().map(DerivedPath::Opaque));
        self.conn.query_missing(&targets)
    }

    /// Copies the closures of the derivations from `eval` and builds the
    /// outputs `wanted` on the daemon. Returns their paths.
    pub fn realise(
        &mut self,
        eval: &Store,
        wanted: &Wanted,
        opts: &BuildOptions,
    ) -> Result<Outputs, String> {
        self.realise_with(eval, wanted, opts, true)
    }

    /// A connection on which the settings of a command apply, for what may
    /// substitute or build, or tells what that would take. Another machine
    /// keeps its own.
    pub fn with_settings(uri: &StoreUri, cli: &crate::Cli) -> Result<Session, String> {
        let mut s = Session::open(uri)?;
        if s.local {
            s.set_options(&crate::build_options(cli))?;
        }
        Ok(s)
    }

    fn set_options(&mut self, opts: &BuildOptions) -> Result<(), String> {
        let c = &mut self.conn;
        if let Some(l) = &opts.logger {
            l.show_output(opts.print_logs);
        }
        c.set_log(LogOptions {
            build_logs: opts.print_logs,
            activities: opts.logger.clone(),
            ..Default::default()
        });
        let mut copts = ClientOptions {
            keep_failed: opts.keep_failed,
            keep_going: opts.keep_going,
            // `max-jobs = 0` keeps builds off this machine alone.
            max_jobs: match self.local {
                true => opts.jobs as u64,
                false => opts.jobs.max(1) as u64,
            },
            cores: opts.cores as u64,
            verbose_build: opts.print_logs,
            ..Default::default()
        };
        // As in Nix, another machine does not get the settings, which may
        // hold passwords in the URLs of substituters.
        if self.local {
            copts.max_silent_time = opts.max_silent_time;
            copts.use_substitutes = opts.substitute;
            copts.overrides = opts.overrides.clone();
        }
        c.set_options(&copts)
    }

    fn realise_with(
        &mut self,
        eval: &Store,
        wanted: &Wanted,
        opts: &BuildOptions,
        show_missing: bool,
    ) -> Result<Outputs, String> {
        if !self.configured {
            self.set_options(opts)?;
        }
        self.copy_closure(eval, &drvs(wanted))?;
        let c = &mut self.conn;

        let targets = targets(wanted);
        if show_missing {
            let m = c.query_missing(&targets)?;
            let order = eval.build_order(&m);
            crate::print_missing(c.store_dir(), &m, &order);
        }
        let store_dir = c.store_dir().clone();
        let results = match opts.intact {
            Some(_) => c.repair_paths(&targets)?,
            None => c.build_paths(&targets)?,
        };
        let mut out = BTreeMap::new();
        let mut errors = Vec::new();
        let name_of = |d: &StorePath| match opts.own_results {
            true => wanted.show(&store_dir, d),
            false => store_dir.print(d),
        };
        for (t, res) in results {
            let DerivedPath::Built { drv, .. } = t else {
                continue;
            };
            if !res.status.success() {
                errors.push((name_of(&drv), Some(res.error_msg.clone())));
                if let Some(f) = &opts.failures {
                    f.lock().unwrap().failed.insert(drv, res.error_msg);
                }
                continue;
            }
            let mut outs: BTreeMap<String, StorePath> = res
                .built_outputs
                .into_iter()
                .map(|(n, r)| (n, r.out_path))
                .collect();
            // `BuildPaths` of the serve protocol reports no outputs, so the
            // realisations the build registered or the derivation name them.
            if outs.is_empty() {
                let drv_text = eval.read_derivation(&drv)?;
                let names: Vec<String> = drv_text
                    .outputs
                    .keys()
                    .filter(|n| wanted.wants(&drv, n))
                    .cloned()
                    .collect();
                for (n, r) in self.conn.query_realisations(&drv, &names)? {
                    outs.insert(n, r.out_path);
                }
                // Last resort: the output paths the derivation fixes.
                for n in &names {
                    if let Some(p) = &drv_text.outputs[n].path {
                        outs.entry(n.clone()).or_insert_with(|| p.clone());
                    }
                }
            }
            out.insert(drv, outs);
        }
        if !errors.is_empty() {
            // The failure kept these from being built.
            if !opts.own_results {
                let made = |d: &&StorePath| out.contains_key(*d);
                for d in wanted.drvs().filter(|d| !made(d)) {
                    let name = name_of(d);
                    if errors.iter().all(|(n, _)| *n != name) {
                        errors.push((name, None));
                    }
                }
            }
            return Err(cranix_store::failure::report(errors, &|t| opts.message(t)));
        }
        Ok(out)
    }

    /// Rebuilds the derivations of `wanted` on the daemon, with the options
    /// of the last build, and fails with the outputs that differ.
    pub fn check(&mut self, wanted: &Wanted) -> Result<(), String> {
        let results = self.conn.check_paths(&targets(wanted))?;
        let failed: Vec<String> = results
            .into_iter()
            .filter(|(_, r)| !r.status.success())
            .map(|(_, r)| r.error_msg)
            .collect();
        match failed.is_empty() {
            true => Ok(()),
            false => Err(failed.join("\n")),
        }
    }

    /// The connection itself.
    pub fn into_conn(self) -> Box<dyn RemoteStore> {
        self.conn
    }

    /// Whether the store is a daemon of this machine.
    pub fn is_local(&self) -> bool {
        self.local
    }

    /// The store directory the daemon serves.
    pub fn store_dir(&mut self) -> Result<StoreDir, String> {
        self.conn.remote_store_dir()
    }

    /// Copies the closures of `paths` from `eval` to the daemon, as far
    /// as the daemon lacks them.
    pub fn copy_closure(&mut self, eval: &Store, paths: &[StorePath]) -> Result<(), String> {
        let c = &mut self.conn;
        let closure: BTreeSet<StorePath> = eval
            .closure(paths.iter().cloned())?
            .into_iter()
            .filter(|p| eval.is_valid(p))
            .collect();
        // Rooted on the daemon first, as Nix's clients do: a collection
        // running there must not delete a path between the query below
        // and its use.
        for p in &closure {
            c.add_temp_root(p)?;
        }
        let present = c.query_valid_paths(&closure)?;
        let missing: BTreeSet<StorePath> = closure.difference(&present).cloned().collect();
        if !missing.is_empty() {
            let infos = eval.infos_to_send(&missing)?;
            let nar_of = |info: &cranix_store::PathInfo, w: &mut dyn Write| {
                cranix_core::nar::dump(&eval.readable_path(&info.path), w)
            };
            c.add_paths(&infos, &nar_of, false)?;
        }
        Ok(())
    }

    pub fn query_valid_paths(
        &mut self,
        ps: &BTreeSet<StorePath>,
    ) -> Result<BTreeSet<StorePath>, String> {
        self.conn.query_valid_paths(ps)
    }

    pub fn query_substitutable_paths(
        &mut self,
        ps: &BTreeSet<StorePath>,
    ) -> Result<BTreeSet<StorePath>, String> {
        self.conn.query_substitutable_paths(ps)
    }

    pub fn query_path_info(
        &mut self,
        p: &StorePath,
    ) -> Result<Option<cranix_store::PathInfo>, String> {
        self.conn.query_path_info(p)
    }

    /// [`Session::query_path_info`] with what the store recorded of the path.
    pub fn query_registered(
        &mut self,
        p: &StorePath,
    ) -> Result<Option<(cranix_store::PathInfo, cranix_store::Registered)>, String> {
        self.conn.query_registered(p)
    }

    pub fn query_referrers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
        self.conn.query_referrers(p)
    }

    pub fn find_roots(&mut self) -> Result<Vec<(String, StorePath)>, String> {
        self.conn.find_roots()
    }

    /// The valid derivations that have `p` as an output.
    pub fn query_valid_derivers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
        self.conn.query_valid_derivers(p)
    }

    /// The path the store records for output `output` of `drv`.
    pub fn query_realisation(
        &mut self,
        drv: &StorePath,
        output: &str,
    ) -> Result<Option<StorePath>, String> {
        let found = self.conn.query_realisations(drv, &[output.to_string()])?;
        Ok(found.into_iter().next().map(|(_, r)| r.out_path))
    }

    pub fn query_all_valid_paths(&mut self) -> Result<BTreeSet<StorePath>, String> {
        self.conn.query_all_valid_paths()
    }

    /// Has the daemon repair what was changed of the closures of `paths`.
    pub fn repair(&mut self, paths: &[StorePath]) -> Result<(), String> {
        let targets: Vec<DerivedPath> = paths.iter().cloned().map(DerivedPath::Opaque).collect();
        for (_, res) in self.conn.repair_paths(&targets)? {
            if !res.status.success() {
                return Err(res.error_msg);
            }
        }
        Ok(())
    }

    pub fn add_signatures(&mut self, p: &StorePath, sigs: &[String]) -> Result<(), String> {
        self.conn.add_signatures(p, sigs)
    }

    /// Has the daemon check its store; whether errors are left.
    pub fn verify_store(&mut self, contents: bool, repair: bool) -> Result<bool, String> {
        let (logs, logger) = (
            cranix_store::activity::shows_plain_logs(),
            cranix_store::activity::logger(),
        );
        if let Some(l) = &logger {
            l.show_output(logs);
        }
        self.conn.set_log(LogOptions {
            build_logs: logs,
            activities: logger,
            ..Default::default()
        });
        self.conn.verify_store(contents, repair)
    }

    /// Stores `log` as the build log of `drv`.
    pub fn add_build_log(&mut self, drv: &StorePath, log: &[u8]) -> Result<(), String> {
        self.conn.add_build_log(drv, log)
    }

    /// Has the daemon hard-link the identical files of its store.
    pub fn optimise_store(&mut self) -> Result<(), String> {
        self.conn.optimise_store()
    }

    /// The valid path with the hash part `hash` on the daemon.
    pub fn query_path_from_hash_part(&mut self, hash: &str) -> Result<Option<StorePath>, String> {
        self.conn.query_path_from_hash_part(hash)
    }

    /// Writes the NAR of `p` on the daemon to `out`.
    pub fn nar_from_path(&mut self, p: &StorePath, out: &mut dyn Write) -> Result<(), String> {
        self.conn.nar_from_path(p, out)
    }

    /// Adds `info.path` with the contents `nar` to the daemon's store.
    pub fn add_nar(&mut self, info: &cranix_store::PathInfo, nar: &[u8]) -> Result<(), String> {
        let nar_of = |_: &cranix_store::PathInfo, w: &mut dyn Write| w.write_all(nar);
        let infos = [(info.clone(), cranix_store::Registered::default())];
        self.conn.add_paths(&infos, &nar_of, false)
    }

    /// [`Session::add_nar`] for contents in a file.
    pub fn add_nar_file(
        &mut self,
        info: &cranix_store::PathInfo,
        nar: std::fs::File,
    ) -> Result<(), String> {
        if self.query_path_info(&info.path)?.is_some() {
            return Ok(());
        }
        let nar_of =
            |_: &cranix_store::PathInfo, w: &mut dyn Write| std::io::copy(&mut &nar, w).map(|_| ());
        let infos = [(info.clone(), cranix_store::Registered::default())];
        self.conn.add_paths(&infos, &nar_of, false)
    }

    /// Makes `p` valid on the daemon, substituting it where it is not
    /// valid yet, as Nix's `ensurePath`.
    pub fn ensure(&mut self, paths: &[StorePath]) -> Result<(), String> {
        let valid = self
            .conn
            .query_valid_paths(&paths.iter().cloned().collect())?;
        let missing = paths.iter().filter(|p| !valid.contains(p));
        let targets: Vec<DerivedPath> = missing.cloned().map(DerivedPath::Opaque).collect();
        if targets.is_empty() {
            return Ok(());
        }
        let mut failed = Vec::new();
        let mut results = self.conn.build_paths(&targets)?;
        // The order of Nix, which goes by the names.
        results.sort_by_key(|(t, _)| match t {
            DerivedPath::Opaque(p) => p.name().to_string(),
            DerivedPath::Built { drv, .. } => drv.name().to_string(),
        });
        for (p, res) in results {
            if let DerivedPath::Opaque(p) = p
                && !res.status.success()
            {
                let shown = self.conn.store_dir().print(&p);
                failed.push((shown, Some(required(res.error_msg))));
            }
        }
        match failed.is_empty() {
            true => Ok(()),
            false => Err(cranix_store::failure::report(failed, &|t| eprintln!("{t}"))),
        }
    }

    pub fn add_indirect_root(&mut self, link: &std::path::Path) -> Result<(), String> {
        let abs = std::path::absolute(link)
            .map_err(|e| format!("resolving '{}': {e}", link.display()))?;
        self.conn.add_indirect_root(&abs.to_string_lossy())
    }
}

/// Makes `paths`, which nothing builds, valid and says what that takes, in
/// `store` or that of the daemon. `session` is a connection to the daemon
/// if there is one already, and so is what this returns.
pub fn fetch(
    store: &Store,
    cli: &crate::Cli,
    paths: &[StorePath],
    session: Option<Session>,
) -> Result<Option<Session>, String> {
    let none = Wanted::default();
    let show = |m: cranix_store::Missing| crate::print_missing(&store.dir, &m, &[]);
    let Some(uri) = &cli.remote else {
        let substitution = crate::build_options(cli).substitution();
        show(store.query_missing(&none, paths, substitution)?);
        store.ensure_paths(paths)?;
        return Ok(None);
    };
    let mut s = match session {
        Some(s) => s,
        None => Session::with_settings(uri, cli)?,
    };
    show(s.missing(None, &none, paths)?);
    s.ensure(paths)?;
    Ok(Some(s))
}

/// The error `e` for a path that has to be there, as Nix words it.
fn required(e: String) -> String {
    match e.strip_suffix(" does not exist and cannot be created") {
        Some(path) => {
            let nix = format!("{path} is required, but there is no substituter that can build it");
            cranix_store::failure::either(&e, &nix)
        }
        None => e,
    }
}

/// Makes what evaluation reads with the settings and on the store of a
/// command.
pub struct Builds {
    cli: crate::Cli,
    /// The connection to the daemon, which keeps what was made from being
    /// collected while the evaluation reads it.
    session: RefCell<Option<Session>>,
}

impl Builds {
    pub fn new(cli: crate::Cli) -> Builds {
        Builds {
            cli,
            session: RefCell::default(),
        }
    }

    /// Calls `f` with the connection to the daemon at `uri`.
    fn with<T>(
        &self,
        uri: &StoreUri,
        f: impl FnOnce(&mut Session) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut kept = self.session.borrow_mut();
        let session = match &mut *kept {
            Some(s) => s,
            None => {
                let mut s = Session::with_settings(uri, &self.cli)?;
                s.configured = s.local;
                kept.insert(s)
            }
        };
        let r = f(session);
        // A build that failed leaves a connection that works.
        if r.is_err() && session.query_valid_paths(&BTreeSet::new()).is_err() {
            *kept = None;
        }
        r
    }

    /// Copies those of `paths` that `store` cannot read from the daemon.
    fn fetch<'a>(
        &self,
        store: &Store,
        uri: &StoreUri,
        paths: impl Iterator<Item = &'a StorePath>,
    ) -> Result<(), String> {
        let missing: Vec<StorePath> = paths.filter(|p| !store.is_readable(p)).cloned().collect();
        match missing.is_empty() {
            true => Ok(()),
            false => crate::copy_cmd::copy_from_ssh(store, &missing, uri, None),
        }
    }
}

impl Realiser for Builds {
    fn realise(&self, store: &Store, wanted: &Wanted) -> Result<Outputs, String> {
        let mut opts = crate::build_options(&self.cli);
        let Some(uri) = &self.cli.remote else {
            configure_builders(&mut opts, &self.cli.settings.builders)?;
            return store.realise_outputs(wanted, &opts);
        };
        let built = self.with(uri, |s| s.realise_with(store, wanted, &opts, false))?;
        self.fetch(store, uri, built.values().flat_map(|o| o.values()))?;
        Ok(built)
    }

    fn closure(&self, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
        let mut found = BTreeSet::from([p.clone()]);
        let Some(uri) = &self.cli.remote else {
            return Ok(found);
        };
        self.with(uri, |s| {
            let mut todo = vec![p.clone()];
            while let Some(p) = todo.pop() {
                let info = s.query_path_info(&p)?;
                for r in info.into_iter().flat_map(|i| i.references) {
                    if found.insert(r.clone()) {
                        todo.push(r);
                    }
                }
            }
            Ok(())
        })?;
        Ok(found)
    }

    fn ensure(&self, store: &Store, p: &StorePath) -> Result<(), String> {
        let Some(uri) = &self.cli.remote else {
            return store.ensure_path(p);
        };
        self.with(uri, |s| s.ensure(std::slice::from_ref(p)))?;
        self.fetch(store, uri, std::iter::once(p))
    }
}

/// `cranix store serve [--write]`, also reachable as `cranix --serve [--write]`
/// so that `ssh://` clients can run it in place of `nix-store`.
pub fn cmd_serve(store: Store, args: &[String], settings: &Settings) -> Result<(), String> {
    let mut write = false;
    for a in args {
        match a.as_str() {
            "--write" => write = true,
            a => return Err(format!("unknown serve option '{a}'")),
        }
    }
    let mut opts = settings.build_options();
    configure_builders(&mut opts, &settings.builders)?;
    opts.client = Some(cranix_daemon::server::client_of(&std::io::stdin())?);
    cranix_daemon::serve::serve(
        &store,
        std::io::stdin().lock(),
        std::io::stdout().lock(),
        write,
        &opts,
    )
}

/// `cranix daemon [--stdio] [--socket PATH] [--force-trusted|--force-untrusted]`;
/// `trusted-users`, `allowed-users`, the substituters clients may choose
/// and the build settings come from `settings`.
pub fn cmd_daemon(store: Store, args: &[String], settings: &Settings) -> Result<(), String> {
    let mut config = DaemonConfig {
        trusted_users: settings.trusted_users.clone(),
        allowed_users: settings.allowed_users.clone(),
        build: settings.build_options(),
        settings: settings.clone(),
        ..Default::default()
    };
    let mut stdio = false;
    let mut socket = store.state_dir().join("daemon-socket/socket");
    let mut force: Option<bool> = None;
    let mut it = args.iter();
    let feature = |name: &str| match crate::multicall::program() {
        Some(_) => settings.require_feature(name),
        None => Ok(()),
    };
    let mut named = false;
    while let Some(a) = it.next() {
        if matches!(
            a.as_str(),
            "--force-trusted" | "--force-untrusted" | "--default-trust"
        ) {
            feature("daemon-trust-override")?;
        }
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} requires an argument"))
        };
        match a.as_str() {
            "--stdio" => stdio = true,
            // nix-daemon's flag for serving the socket, which is the default here.
            "--daemon" => {}
            // `--socket-path` is Nix 2.35's name for it.
            "--socket" | "--socket-path" => {
                socket = PathBuf::from(val()?);
                named = a == "--socket-path";
            }
            "--default-trust" => force = None,
            // Every operation is carried out here.
            "--process-ops" => feature("mounted-ssh-store")?,
            "--force-trusted" => force = Some(true),
            "--force-untrusted" => force = Some(false),
            "-j" => config.build.jobs = val()?.parse().map_err(|_| "invalid -j value")?,
            a => return Err(format!("unknown daemon option '{a}'")),
        }
    }
    if stdio && named {
        return Err(crate::usage_error(
            crate::multicall::program().unwrap_or("cranix"),
            "'--stdio' and '--socket-path' are incompatible",
        ));
    }
    match force {
        Some(true) => config.trusted_users = vec!["*".into()],
        Some(false) => {
            config.trusted_users.clear();
            config.trust_own_user = false;
        }
        None => {}
    }
    configure_builders(&mut config.build, &settings.builders)?;
    let daemon = Arc::new(Daemon::new(store, config));
    if stdio {
        daemon.serve_stdio(force != Some(false))
    } else {
        daemon.serve_socket(&socket)
    }
}
