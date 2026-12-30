//! Client side of the worker protocol: talks to `nix-daemon` (or `cranix
//! daemon`) over a Unix socket or over `ssh … nix-daemon --stdio`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use cranix_core::{Derivation, StoreDir, StorePath};
use cranix_store::activity::{act, build_name, res};
use cranix_store::cancel::Cancel;
use cranix_store::realisation::Realisation as StoreRealisation;
use cranix_store::{Missing, PathInfo, Registered};

use crate::proto::{self, BuildResult, DerivedPath, Field, Op, minor};
use crate::remote_store::{CutBy, Link};
use crate::wire::{FramedWriter, ReadExt, WriteExt};

/// The protocol features the client asks for.
const CLIENT_FEATURES: u64 = proto::FEATURE_REALISATION_WITH_PATH
    | proto::FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS
    | proto::FEATURE_DISABLE_SET_OPTIONS;

pub type Result<T> = std::result::Result<T, String>;

pub const DEFAULT_SOCKET: &str = "/nix/var/nix/daemon-socket/socket";

/// A parsed store URI: `daemon`, `unix:///path`, `ssh-ng://[user@]host` or
/// `ssh://[user@]host` (the `nix-store --serve` protocol),
/// each with optional `?key=value&…` parameters (e.g. `store=/nix/store`,
/// `remote-program=…`, `remote-store=…`, `ssh-key=…`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreUri {
    pub kind: UriKind,
    pub params: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UriKind {
    Unix(PathBuf),
    SshNg {
        host: String,
        port: Option<u16>,
    },
    /// The legacy `ssh://` store, spoken with `nix-store --serve`.
    Ssh {
        host: String,
        port: Option<u16>,
    },
    /// A daemon that this program and its arguments start, on their
    /// standard input and output.
    Program(Vec<String>),
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The socket of the daemon that `NIX_DAEMON_SOCKET_PATH` names, or else the
/// one in the state directory.
pub fn default_socket() -> PathBuf {
    match std::env::var_os("NIX_DAEMON_SOCKET_PATH").filter(|p| !p.is_empty()) {
        Some(p) => p.into(),
        None => match cranix_store::nix_state_dir() {
            Some(d) => d.join("daemon-socket/socket"),
            None => DEFAULT_SOCKET.into(),
        },
    }
}

impl StoreUri {
    /// Recognises the URIs served by this module; `None` for anything else
    /// (such as a local store directory).
    pub fn parse(s: &str) -> Option<StoreUri> {
        let (base, query) = s.split_once('?').unwrap_or((s, ""));
        let mut params = BTreeMap::new();
        for kv in query.split('&').filter(|x| !x.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            params.insert(percent_decode(k), percent_decode(v));
        }
        let kind = if base == "daemon" || base == "unix://" {
            UriKind::Unix(default_socket())
        } else if let Some(p) = base.strip_prefix("unix://") {
            UriKind::Unix(PathBuf::from(percent_decode(p)))
        } else if let Some((legacy, h)) = base
            .strip_prefix("ssh-ng://")
            .map(|h| (false, h))
            .or(base.strip_prefix("ssh://").map(|h| (true, h)))
        {
            let h = h.trim_end_matches('/');
            let (host, port) = match h.rsplit_once(':').map(|(host, p)| (host, p.parse::<u16>())) {
                Some((host, Ok(port))) => (host.to_string(), Some(port)),
                _ => (h.to_string(), None),
            };
            if host.is_empty() {
                return None;
            }
            if legacy {
                UriKind::Ssh { host, port }
            } else {
                UriKind::SshNg { host, port }
            }
        } else {
            return None;
        };
        Some(StoreUri { kind, params })
    }

    /// The URL with its parameters.
    pub fn with_params(&self) -> String {
        let params = self.params.iter().map(|(k, v)| format!("{k}={v}"));
        let params: Vec<String> = params.collect();
        match params.is_empty() {
            true => self.to_string(),
            false => format!("{self}?{}", params.join("&")),
        }
    }

    /// The directory of the `store` parameter, or else of this machine.
    pub fn store_dir(&self) -> StoreDir {
        match self.params.get("store") {
            Some(dir) => StoreDir::new(dir.clone()),
            None => cranix_store::named_store_dir(),
        }
    }
}

impl std::fmt::Display for StoreUri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            UriKind::Unix(p) => write!(f, "unix://{}", p.display()),
            UriKind::SshNg { host, port: None } => write!(f, "ssh-ng://{host}"),
            UriKind::SshNg {
                host,
                port: Some(p),
            } => write!(f, "ssh-ng://{host}:{p}"),
            UriKind::Ssh { host, port: None } => write!(f, "ssh://{host}"),
            UriKind::Ssh {
                host,
                port: Some(p),
            } => write!(f, "ssh://{host}:{p}"),
            UriKind::Program(_) => write!(f, "local"),
        }
    }
}

/// Receives log output from the remote side.
pub type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

/// How log output from the daemon is shown.
#[derive(Clone, Default)]
pub struct LogOptions {
    /// Print build output lines (`-L`).
    pub build_logs: bool,
    /// Prefix for every printed line, e.g. the remote machine's name.
    pub prefix: String,
    /// Takes build output and messages in place of stderr, e.g. to pass a
    /// remote build's log on to the local build's log.
    pub sink: Option<LogSink>,
    /// Takes the daemon's activities, results and messages as they come,
    /// in place of everything above.
    pub activities: Option<std::sync::Arc<dyn cranix_store::build::BuildLogger>>,
}

pub struct Connection {
    r: BufReader<Box<dyn Read + Send>>,
    w: BufWriter<Box<dyn Write + Send>>,
    pub version: u64,
    /// The protocol version the daemon offers.
    pub daemon_protocol: u64,
    pub daemon_version: Option<String>,
    /// Whether the daemon trusts this client, when it says.
    pub trusted: Option<bool>,
    pub sd: StoreDir,
    pub log: LogOptions,
    child: Option<Child>,
    /// The socket of the connection.
    socket: Option<Arc<OwnedFd>>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.w.flush();
        if let Some(mut c) = self.child.take() {
            // Closing stdin makes the remote daemon exit.
            drop(std::mem::replace(
                &mut self.w,
                BufWriter::new(Box::new(io::sink())),
            ));
            let _ = c.wait();
        }
    }
}

fn ioe(ctx: &str) -> impl Fn(io::Error) -> String + '_ {
    move |e| format!("{ctx}: {e}")
}

/// `ssh … HOST -- PROGRAM ARGS…`, with the key, port and host key from the
/// URI. `program` is the default for the `remote-program` parameter.
pub(crate) fn ssh_command(
    host: &str,
    port: Option<u16>,
    params: &BTreeMap<String, String>,
    program: &str,
    args: &[&str],
) -> Result<Command> {
    let program = params
        .get("remote-program")
        .map(String::as_str)
        .unwrap_or(program);
    // Like Nix, `localhost` runs the command directly through the shell,
    // unless a port names an SSH server there (such as a builder VM).
    if host == "localhost" && port.is_none() {
        let mut line: Vec<String> = program.split_whitespace().map(String::from).collect();
        line.extend(args.iter().map(|a| shell_quote(a)));
        if let Some(s) = params.get("remote-store") {
            line.push("--store".into());
            line.push(shell_quote(s));
        }
        let mut c = Command::new("sh");
        cranix_store::build::close_inherited(&mut c);
        c.arg("-c").arg(line.join(" "));
        return Ok(c);
    }
    let mut c = Command::new("ssh");
    cranix_store::build::close_inherited(&mut c);
    c.arg("-x").arg("-a");
    c.args(cranix_store::ssh::options()?);
    if let Some(k) = params.get("ssh-key").filter(|k| !k.is_empty() && *k != "-") {
        c.arg("-i").arg(k);
    }
    if let Some(p) = port {
        c.arg("-p").arg(p.to_string());
    }
    if let Some(key) = params
        .get("base64-ssh-public-host-key")
        .filter(|k| !k.is_empty() && *k != "-")
    {
        let decoded = cranix_core::hash::base64_decode(key).ok_or("invalid base64 SSH host key")?;
        let bare = host.rsplit('@').next().unwrap_or(host);
        let f =
            std::env::temp_dir().join(format!("cranix-known-hosts-{}-{bare}", std::process::id()));
        let mut line = format!("{bare} ").into_bytes();
        line.extend_from_slice(decoded.trim_ascii());
        line.push(b'\n');
        std::fs::write(&f, line).map_err(ioe("writing known hosts file"))?;
        c.arg("-o")
            .arg(format!("UserKnownHostsFile={}", f.display()));
    }
    // ssh runs the command through the remote shell, so it is passed as
    // one quoted line.
    let mut line: Vec<String> = program.split_whitespace().map(String::from).collect();
    line.extend(args.iter().map(|a| shell_quote(a)));
    if let Some(s) = params.get("remote-store") {
        line.push("--store".into());
        line.push(shell_quote(s));
    }
    c.arg(host).arg("--").arg(line.join(" "));
    Ok(c)
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@%+,".contains(&b))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

impl Connection {
    pub fn open(uri: &StoreUri) -> Result<Connection> {
        Connection::open_until(uri, None)
    }

    pub(crate) fn open_until(uri: &StoreUri, cancel: Option<&Cancel>) -> Result<Connection> {
        let ctx = format!("connecting to '{uri}'");
        let mut socket = None;
        let (r, w, child): (Box<dyn Read + Send>, Box<dyn Write + Send>, _) = match &uri.kind {
            UriKind::Unix(p) => {
                let s = UnixStream::connect(p)
                    .map_err(|e| format!("cannot connect to socket at '{}': {e}", p.display()))?;
                let s2 = s.try_clone().map_err(ioe(&ctx))?;
                socket = Some(Arc::new(s.try_clone().map_err(ioe(&ctx))?.into()));
                (Box::new(s), Box::new(s2), None)
            }
            UriKind::SshNg { host, port } => {
                let mut c = ssh_command(host, *port, &uri.params, "nix-daemon", &["--stdio"])?;
                let mut child = c
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("{ctx}: running ssh: {e}"))?;
                let out = child.stdout.take().unwrap();
                let inp = child.stdin.take().unwrap();
                (Box::new(out), Box::new(inp), Some(child))
            }
            UriKind::Program(args) => {
                let mut child = Command::new(&args[0])
                    .args(&args[1..])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("{ctx}: running '{}': {e}", args[0]))?;
                let out = child.stdout.take().unwrap();
                let inp = child.stdin.take().unwrap();
                (Box::new(out), Box::new(inp), Some(child))
            }
            UriKind::Ssh { .. } => {
                return Err(format!(
                    "{ctx}: ssh:// stores speak the serve protocol; use serve::ServeConnection"
                ));
            }
        };
        let mut c = Connection {
            r: BufReader::with_capacity(1 << 16, r),
            w: BufWriter::with_capacity(1 << 16, w),
            version: 0,
            daemon_protocol: 0,
            daemon_version: None,
            trusted: None,
            sd: uri.store_dir(),
            log: LogOptions::default(),
            child,
            socket,
        };
        let _cut = cancel.map(|cancel| CutBy::new(cancel, c.link()));
        c.handshake().map_err(|e| format!("{ctx}: {e}"))?;
        Ok(c)
    }

    pub(crate) fn link(&self) -> Link {
        match (&self.child, &self.socket) {
            (Some(c), _) => Link::Program(c.id() as libc::pid_t),
            (_, Some(s)) => Link::Socket(Arc::clone(s)),
            _ => Link::Other,
        }
    }

    /// Wraps an existing duplex stream (used by tests and in-process peers).
    pub fn from_streams(
        r: Box<dyn Read + Send>,
        w: Box<dyn Write + Send>,
        sd: StoreDir,
    ) -> Result<Connection> {
        let mut c = Connection {
            r: BufReader::new(r),
            w: BufWriter::new(w),
            version: 0,
            daemon_protocol: 0,
            daemon_version: None,
            trusted: None,
            sd,
            log: LogOptions::default(),
            child: None,
            socket: None,
        };
        c.handshake()?;
        Ok(c)
    }

    fn handshake(&mut self) -> Result<()> {
        let e = ioe("protocol handshake");
        self.w.write_u64(proto::WORKER_MAGIC_1).map_err(&e)?;
        self.w.flush().map_err(&e)?;
        let magic = self.r.read_u64().map_err(|err| {
            if err.kind() == io::ErrorKind::UnexpectedEof {
                "the daemon closed the connection during the handshake (is it running?)".to_string()
            } else {
                e(err)
            }
        })?;
        if magic != proto::WORKER_MAGIC_2 {
            return Err("protocol mismatch: the peer is not a Nix daemon".into());
        }
        let daemon = self.r.read_u64().map_err(&e)?;
        if daemon >> 8 != 1 || minor(daemon) < 21 {
            return Err(format!(
                "daemon protocol version {}.{} is not supported",
                daemon >> 8,
                minor(daemon)
            ));
        }
        self.daemon_protocol = daemon;
        self.version = daemon.min(proto::PROTOCOL_VERSION);
        self.w.write_u64(proto::PROTOCOL_VERSION).map_err(&e)?;
        if minor(self.version) >= 38 {
            self.w
                .write_strings(proto::feature_names(CLIENT_FEATURES))
                .map_err(&e)?;
            self.w.flush().map_err(&e)?;
            let theirs = self.r.read_strings().map_err(&e)?;
            self.version |= proto::feature_bits(&theirs) & CLIENT_FEATURES;
        }
        if minor(self.version) >= 14 {
            self.w.write_u64(0).map_err(&e)?; // obsolete CPU affinity
        }
        if minor(self.version) >= 11 {
            self.w.write_u64(0).map_err(&e)?; // obsolete reserveSpace
        }
        self.w.flush().map_err(&e)?;
        if minor(self.version) >= 33 {
            self.daemon_version = Some(self.r.read_string().map_err(&e)?);
        }
        if minor(self.version) >= 35 {
            self.trusted = match self.r.read_u64().map_err(&e)? {
                1 => Some(true),
                2 => Some(false),
                _ => None,
            };
        }
        self.stderr()
    }

    /// Consumes log messages until the daemon signals the end of work.
    fn stderr(&mut self) -> Result<()> {
        process_stderr(&mut self.r, self.version, &self.log)
    }

    fn start(&mut self, op: Op) -> Result<&mut BufWriter<Box<dyn Write + Send>>> {
        self.w
            .write_u64(op as u64)
            .map_err(ioe("sending request"))?;
        Ok(&mut self.w)
    }

    /// Flushes the request and waits for the daemon to finish working.
    fn finish(&mut self) -> Result<&mut BufReader<Box<dyn Read + Send>>> {
        self.w.flush().map_err(ioe("sending request"))?;
        self.stderr()?;
        Ok(&mut self.r)
    }

    fn simple(
        &mut self,
        op: Op,
        args: impl FnOnce(&mut dyn Write, &StoreDir) -> io::Result<()>,
    ) -> Result<&mut BufReader<Box<dyn Read + Send>>> {
        let sd = self.sd.clone();
        let w = self.start(op)?;
        args(w, &sd).map_err(ioe("sending request"))?;
        self.finish()
    }

    pub fn set_options(&mut self, opts: &ClientOptions) -> Result<()> {
        if proto::has(self.version, proto::FEATURE_DISABLE_SET_OPTIONS) {
            return Ok(());
        }
        let ov: Vec<(String, String)> = opts.overrides.clone();
        self.simple(Op::SetOptions, |w, _| {
            w.write_bool(opts.keep_failed)?;
            w.write_bool(opts.keep_going)?;
            w.write_bool(false)?; // tryFallback
            w.write_u64(opts.verbosity)?;
            w.write_u64(opts.max_jobs)?;
            w.write_u64(opts.max_silent_time)?;
            w.write_bool(true)?; // obsolete useBuildHook
            w.write_u64(if opts.verbose_build { 0 } else { 7 })?;
            w.write_u64(0)?; // obsolete logType
            w.write_u64(0)?; // obsolete printBuildTrace
            w.write_u64(opts.cores)?;
            w.write_bool(opts.use_substitutes)?;
            w.write_u64(ov.len() as u64)?;
            for (k, v) in &ov {
                w.write_str(k)?;
                w.write_str(v)?;
            }
            Ok(())
        })?;
        Ok(())
    }

    pub fn is_valid_path(&mut self, p: &StorePath) -> Result<bool> {
        let r = self.simple(Op::IsValidPath, |w, sd| proto::write_path(w, sd, p))?;
        r.read_bool().map_err(ioe("reading reply"))
    }

    pub fn query_valid_paths(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        self.valid_or_substituted(ps, false)
    }

    /// The valid paths among `ps`, once the daemon has substituted what it
    /// can of them if `substitute` is set.
    pub fn valid_or_substituted(
        &mut self,
        ps: &BTreeSet<StorePath>,
        substitute: bool,
    ) -> Result<BTreeSet<StorePath>> {
        let v = self.version;
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryValidPaths, |w, sd| {
            proto::write_paths(w, sd, ps)?;
            if minor(v) >= 27 {
                w.write_bool(substitute)?;
            }
            Ok(())
        })?;
        proto::read_paths(r, &sd).map_err(ioe("reading reply"))
    }

    /// The paths among `ps` that the substituters of the daemon have.
    pub fn query_substitutable_paths(
        &mut self,
        ps: &BTreeSet<StorePath>,
    ) -> Result<BTreeSet<StorePath>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QuerySubstitutablePaths, |w, sd| {
            proto::write_paths(w, sd, ps)
        })?;
        proto::read_paths(r, &sd).map_err(ioe("reading reply"))
    }

    /// Has the daemon check its store, and repair it with `repair`. Returns
    /// whether errors are left.
    pub fn verify_store(&mut self, contents: bool, repair: bool) -> Result<bool> {
        let r = self.simple(Op::VerifyStore, |w, _| {
            w.write_bool(contents)?;
            w.write_bool(repair)
        })?;
        r.read_u64().map(|n| n != 0).map_err(ioe("reading reply"))
    }

    /// Stores `log` as the build log of `drv`.
    pub fn add_build_log(&mut self, drv: &StorePath, log: &[u8]) -> Result<()> {
        let w = self.start(Op::AddBuildLog)?;
        // This operation has the path without the store directory.
        w.write_str(drv.base_name())
            .map_err(ioe("sending request"))?;
        self.framed(|f| f.write_all(log))?;
        self.r.read_u64().map(|_| ()).map_err(ioe("reading reply"))
    }

    /// Asks the daemon to hard-link identical files of its store.
    pub fn optimise_store(&mut self) -> Result<()> {
        let r = self.simple(Op::OptimiseStore, |_, _| Ok(()))?;
        r.read_u64().map(|_| ()).map_err(ioe("reading reply"))
    }

    /// The valid path with the hash part `hash`, if there is one.
    pub fn query_path_from_hash_part(&mut self, hash: &str) -> Result<Option<StorePath>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryPathFromHashPart, |w, _| w.write_str(hash))?;
        proto::read_opt_path(r, &sd).map_err(ioe("reading reply"))
    }

    pub fn query_path_info(&mut self, p: &StorePath) -> Result<Option<PathInfo>> {
        Ok(self.query_registered(p)?.map(|(info, _)| info))
    }

    pub fn query_all_valid_paths(&mut self) -> Result<BTreeSet<StorePath>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryAllValidPaths, |_, _| Ok(()))?;
        proto::read_paths(r, &sd).map_err(ioe("reading reply"))
    }

    /// The valid derivations that have `p` as an output.
    pub fn query_valid_derivers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryValidDerivers, |w, sd| proto::write_path(w, sd, p))?;
        proto::read_paths(r, &sd).map_err(ioe("reading reply"))
    }

    /// [`Connection::query_path_info`] with what the store recorded of the
    /// path.
    pub fn query_registered(&mut self, p: &StorePath) -> Result<Option<(PathInfo, Registered)>> {
        let v = self.version;
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryPathInfo, |w, sd| proto::write_path(w, sd, p))?;
        if !r.read_bool().map_err(ioe("reading reply"))? {
            return Ok(None);
        }
        proto::read_registered(r, &sd, p.clone(), v)
            .map(Some)
            .map_err(ioe("reading reply"))
    }

    pub fn query_referrers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryReferrers, |w, sd| proto::write_path(w, sd, p))?;
        proto::read_paths(r, &sd).map_err(ioe("reading reply"))
    }

    pub fn query_derivation_output_map(
        &mut self,
        drv: &StorePath,
    ) -> Result<BTreeMap<String, Option<StorePath>>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryDerivationOutputMap, |w, sd| {
            proto::write_path(w, sd, drv)
        })?;
        let n = r.read_u64().map_err(ioe("reading reply"))?;
        let mut m = BTreeMap::new();
        for _ in 0..n {
            let name = r.read_string().map_err(ioe("reading reply"))?;
            m.insert(
                name,
                proto::read_opt_path(r, &sd).map_err(ioe("reading reply"))?,
            );
        }
        Ok(m)
    }

    /// What realising `targets` would build, substitute and not obtain.
    pub fn query_missing(&mut self, targets: &[DerivedPath]) -> Result<Missing> {
        let sd = self.sd.clone();
        let r = self.simple(Op::QueryMissing, |w, sd| {
            proto::write_derived_paths(w, sd, targets)
        })?;
        let e = ioe("reading reply");
        Ok(Missing {
            build: proto::read_paths(r, &sd).map_err(&e)?,
            substitute: proto::read_paths(r, &sd).map_err(&e)?,
            unknown: proto::read_paths(r, &sd).map_err(&e)?,
            download_size: r.read_u64().map_err(&e)?,
            nar_size: r.read_u64().map_err(&e)?,
            ..Missing::default()
        })
    }

    pub fn add_temp_root(&mut self, p: &StorePath) -> Result<()> {
        let r = self.simple(Op::AddTempRoot, |w, sd| proto::write_path(w, sd, p))?;
        r.read_u64().map_err(ioe("reading reply"))?;
        Ok(())
    }

    pub fn add_indirect_root(&mut self, link: &str) -> Result<()> {
        let r = self.simple(Op::AddIndirectRoot, |w, _| w.write_str(link))?;
        r.read_u64().map_err(ioe("reading reply"))?;
        Ok(())
    }

    /// Makes `link` a GC root pointing at `p`; returns the link.
    pub fn add_perm_root(&mut self, p: &StorePath, link: &str) -> Result<String> {
        let r = self.simple(Op::AddPermRoot, |w, sd| {
            proto::write_path(w, sd, p)?;
            w.write_str(link)
        })?;
        r.read_string().map_err(ioe("reading reply"))
    }

    pub fn ensure_path(&mut self, p: &StorePath) -> Result<()> {
        let r = self.simple(Op::EnsurePath, |w, sd| proto::write_path(w, sd, p))?;
        r.read_u64().map_err(ioe("reading reply"))?;
        Ok(())
    }

    /// Link (or `{temp:…}` placeholder) to store path for every GC root.
    pub fn find_roots(&mut self) -> Result<Vec<(String, StorePath)>> {
        let sd = self.sd.clone();
        let r = self.simple(Op::FindRoots, |_, _| Ok(()))?;
        let n = r.read_u64().map_err(ioe("reading reply"))?;
        let mut v = Vec::new();
        for _ in 0..n {
            let link = r.read_string().map_err(ioe("reading reply"))?;
            v.push((
                link,
                proto::read_path(r, &sd).map_err(ioe("reading reply"))?,
            ));
        }
        Ok(v)
    }

    /// Runs the collector with Nix's `GCAction` numbering: 0 returns live
    /// paths, 1 dead ones, 2 deletes the dead, 3 deletes `paths`, 4 and 5
    /// delete the dead ones among `paths`, with their referrers for 5.
    pub fn collect_garbage(
        &mut self,
        action: u64,
        paths: &BTreeSet<StorePath>,
        max_freed: u64,
    ) -> Result<(Vec<String>, u64)> {
        let gc_paths = proto::has(self.version, proto::FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS);
        let r = self.simple(Op::CollectGarbage, |w, sd| {
            w.write_u64(action)?;
            let within = matches!(action, 4 | 5);
            if gc_paths && !within && action != 3 && paths.is_empty() {
                w.write_u64(1)?; // the whole store
            } else if gc_paths {
                w.write_u64(0)?;
                proto::write_paths(w, sd, paths)?;
                w.write_bool(false)?; // deleteReferrers
            } else {
                proto::write_paths(w, sd, paths)?;
            }
            w.write_bool(false)?;
            w.write_u64(max_freed)?;
            for _ in 0..3 {
                w.write_u64(0)?;
            }
            Ok(())
        })?;
        let e = ioe("reading reply");
        let paths = r.read_strings().map_err(&e)?;
        let freed = r.read_u64().map_err(&e)?;
        r.read_u64().map_err(&e)?;
        Ok((paths, freed))
    }

    pub fn build_paths(&mut self, targets: &[DerivedPath], mode: u64) -> Result<()> {
        let r = self.simple(Op::BuildPaths, |w, sd| {
            proto::write_derived_paths(w, sd, targets)?;
            w.write_u64(mode)
        })?;
        r.read_u64().map_err(ioe("reading reply"))?;
        Ok(())
    }

    pub fn build_paths_with_results(
        &mut self,
        targets: &[DerivedPath],
    ) -> Result<Vec<(DerivedPath, BuildResult)>> {
        self.build_paths_in_mode(targets, 0)
    }

    /// `BuildPathsWithResults`, emulated with `BuildPaths` and output map
    /// queries on daemons older than protocol 1.34.
    pub fn build_paths_in_mode(
        &mut self,
        targets: &[DerivedPath],
        mode: u64,
    ) -> Result<Vec<(DerivedPath, BuildResult)>> {
        if minor(self.version) < 34 {
            self.build_paths(targets, mode)?;
            let mut out = Vec::new();
            for t in targets {
                let mut res = BuildResult::new(proto::BuildStatus::Built);
                if let DerivedPath::Built { drv, outputs } = t {
                    for (name, p) in self.query_derivation_output_map(drv)? {
                        if outputs.as_ref().is_none_or(|o| o.contains(&name))
                            && let Some(p) = p
                        {
                            res.built_outputs
                                .insert(name.clone(), proto::Realisation::new(name.clone(), p));
                        }
                    }
                }
                out.push((t.clone(), res));
            }
            return Ok(out);
        }
        let v = self.version;
        let sd = self.sd.clone();
        let r = self.simple(Op::BuildPathsWithResults, |w, sd| {
            proto::write_derived_paths(w, sd, targets)?;
            w.write_u64(mode)
        })?;
        let e = ioe("reading reply");
        let n = r.read_u64().map_err(&e)?;
        let mut out = Vec::new();
        for _ in 0..n {
            let p = DerivedPath::parse(&sd, &r.read_string().map_err(&e)?)?;
            out.push((p, BuildResult::read(r, &sd, v).map_err(&e)?));
        }
        Ok(out)
    }

    pub fn build_derivation(
        &mut self,
        drv_path: &StorePath,
        drv: &Derivation,
    ) -> Result<BuildResult> {
        let v = self.version;
        let sd = self.sd.clone();
        let r = self.simple(Op::BuildDerivation, |w, sd| {
            proto::write_path(w, sd, drv_path)?;
            proto::write_basic_derivation(w, sd, drv)?;
            w.write_u64(0)
        })?;
        BuildResult::read(r, &sd, v).map_err(ioe("reading build result"))
    }

    /// The store directory the daemon serves, where it keeps the build
    /// trace of what it builds.
    pub fn remote_store_dir(&mut self) -> Result<StoreDir> {
        Ok(self.sd.clone())
    }

    /// `QueryRealisation`: the realisations of `drv`'s outputs, by output
    /// name. A daemon without `realisation-with-path-not-hash` identifies
    /// a derivation by a hash; none are asked for there, as in Nix 2.35.
    pub fn query_realisations(
        &mut self,
        drv: &StorePath,
        outputs: &[String],
    ) -> Result<Vec<(String, proto::Realisation)>> {
        let mut out = Vec::new();
        if !proto::has(self.version, proto::FEATURE_REALISATION_WITH_PATH) {
            return Ok(out);
        }
        let sd = self.sd.clone();
        for o in outputs {
            let r = self.simple(Op::QueryRealisation, |w, _| {
                proto::write_path(w, &sd, drv)?;
                w.write_str(o)
            })?;
            let e = ioe("reading realisation");
            if r.read_u64().map_err(&e)? != 0 {
                let real = proto::Realisation::read_unkeyed(r, &sd, o).map_err(&e)?;
                out.push((o.clone(), real));
            }
        }
        Ok(out)
    }

    /// `RegisterDrvOutput`, for a daemon that names derivations by their
    /// path.
    pub fn register_realisation(&mut self, r: &StoreRealisation) -> Result<()> {
        if !proto::has(self.version, proto::FEATURE_REALISATION_WITH_PATH) {
            return Ok(());
        }
        self.simple(Op::RegisterDrvOutput, |w, sd| {
            proto::write_path(w, sd, &r.id.drv_path)?;
            w.write_str(&r.id.output)?;
            let mut real = proto::Realisation::new(r.id.output.clone(), r.out_path.clone());
            real.signatures = r.signatures.clone();
            real.write_unkeyed(w, sd)
        })?;
        Ok(())
    }

    /// Adds signatures to a valid path; trusted clients only.
    pub fn add_signatures(&mut self, p: &StorePath, sigs: &[String]) -> Result<()> {
        let r = self.simple(Op::AddSignatures, |w, sd| {
            proto::write_path(w, sd, p)?;
            w.write_strings(sigs.iter().map(String::as_str))
        })?;
        r.read_u64().map_err(ioe("reading reply"))?;
        Ok(())
    }

    /// Streams the NAR of `p` into `out`.
    pub fn nar_from_path(&mut self, p: &StorePath, out: &mut dyn Write) -> Result<()> {
        let r = self.simple(Op::NarFromPath, |w, sd| proto::write_path(w, sd, p))?;
        crate::wire::copy_nar(r, out).map_err(ioe("receiving NAR"))
    }

    /// Uploads one path from its NAR.
    pub fn add_to_store_nar(
        &mut self,
        info: &PathInfo,
        reg: &Registered,
        nar: &mut (dyn Read + Send),
        check_sigs: bool,
    ) -> Result<()> {
        let v = self.version;
        let sd = self.sd.clone();
        let w = self.start(Op::AddToStoreNar)?;
        (|| {
            proto::write_path(w, &sd, &info.path)?;
            proto::write_registered(w, &sd, info, reg, v.max(1 << 8 | 16))?;
            w.write_bool(false)?; // repair
            w.write_bool(!check_sigs)
        })()
        .map_err(ioe("sending request"))?;
        self.framed(|f| io::copy(nar, f).map(|_| ()))
    }

    /// Uploads several paths in one framed stream; `paths` must be in
    /// dependency order. Each NAR is produced by `nar_of`.
    pub fn add_multiple_to_store(
        &mut self,
        paths: &[(PathInfo, Registered)],
        nar_of: &(dyn Fn(&PathInfo, &mut dyn Write) -> io::Result<()> + Sync),
        check_sigs: bool,
    ) -> Result<()> {
        if minor(self.version) < 32 {
            for (info, reg) in paths {
                let mut buf = Vec::new();
                nar_of(info, &mut buf).map_err(ioe("archiving path"))?;
                self.add_to_store_nar(info, reg, &mut &buf[..], check_sigs)?;
            }
            return Ok(());
        }
        let sd = self.sd.clone();
        let w = self.start(Op::AddMultipleToStore)?;
        (|| {
            w.write_bool(false)?;
            w.write_bool(!check_sigs)
        })()
        .map_err(ioe("sending request"))?;
        self.framed(|f| {
            f.write_u64(paths.len() as u64)?;
            for (info, reg) in paths {
                proto::write_path(f, &sd, &info.path)?;
                proto::write_registered(f, &sd, info, reg, 1 << 8 | 16)?;
                nar_of(info, f)?;
            }
            Ok(())
        })
    }

    /// Sends `body` as a framed stream while reading the daemon's log
    /// messages, so a daemon that logs while receiving cannot deadlock us.
    fn framed(
        &mut self,
        body: impl FnOnce(&mut FramedWriter<'_, BufWriter<Box<dyn Write + Send>>>) -> io::Result<()>
        + Send,
    ) -> Result<()> {
        self.w.flush().map_err(ioe("sending request"))?;
        let (r, w, v, log) = (&mut self.r, &mut self.w, self.version, &self.log);
        let (sent, got) = std::thread::scope(|s| {
            let h = s.spawn(move || {
                let mut f = FramedWriter::new(w);
                body(&mut f)?;
                f.finish()
            });
            let got = process_stderr(r, v, log);
            (
                h.join()
                    .unwrap_or_else(|_| Err(io::Error::other("sender panicked"))),
                got,
            )
        });
        got?;
        sent.map_err(ioe("sending data"))
    }
}

/// Options sent with `SetOptions`.
#[derive(Clone, Debug)]
pub struct ClientOptions {
    pub keep_failed: bool,
    pub keep_going: bool,
    pub verbosity: u64,
    pub max_jobs: u64,
    pub max_silent_time: u64,
    pub cores: u64,
    pub verbose_build: bool,
    pub use_substitutes: bool,
    pub overrides: Vec<(String, String)>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            keep_failed: false,
            keep_going: false,
            verbosity: 3,
            max_jobs: 1,
            max_silent_time: 0,
            cores: 0,
            verbose_build: false,
            use_substitutes: true,
            overrides: Vec::new(),
        }
    }
}

fn process_stderr(r: &mut (impl Read + ?Sized), version: u64, log: &LogOptions) -> Result<()> {
    let e = ioe("reading from the daemon");
    let print = |s: &str| {
        let s = s.strip_suffix('\n').unwrap_or(s);
        match &log.sink {
            Some(f) => f(s),
            None => cranix_store::note!("{}{s}", log.prefix),
        }
    };
    if let Some(l) = &log.activities {
        return forward_stderr(r, version, l.as_ref());
    }
    // The names of the builds that run.
    let mut names: HashMap<u64, String> = HashMap::new();
    loop {
        match r.read_u64().map_err(&e)? {
            proto::STDERR_LAST => return Ok(()),
            proto::STDERR_NEXT => print(&r.read_string().map_err(&e)?),
            proto::STDERR_ERROR => return Err(proto::read_error(r, version).map_err(&e)?),
            proto::STDERR_START_ACTIVITY => {
                let id = r.read_u64().map_err(&e)?;
                let level = r.read_u64().map_err(&e)?;
                let ty = r.read_u64().map_err(&e)?;
                let text = r.read_string().map_err(&e)?;
                let fields = proto::read_fields(r).map_err(&e)?;
                if ty == act::BUILD
                    && let Some(Field::Str(drv)) = fields.first()
                {
                    names.insert(id, build_name(drv).to_string());
                }
                let _parent = r.read_u64().map_err(&e)?;
                if level <= 3 && !text.is_empty() && log.sink.is_none() {
                    print(&format!("{text}..."));
                }
            }
            proto::STDERR_STOP_ACTIVITY => {
                names.remove(&r.read_u64().map_err(&e)?);
            }
            proto::STDERR_RESULT => {
                let id = r.read_u64().map_err(&e)?;
                let ty = r.read_u64().map_err(&e)?;
                let fields = proto::read_fields(r).map_err(&e)?;
                // As in the log of a build on this machine.
                if ty == res::SET_PHASE
                    && let (Some(f), Some(Field::Str(phase))) = (&log.sink, fields.first())
                {
                    let phase = serde_json::Value::from(phase.as_str());
                    f(&format!(r#"@nix {{"action":"setPhase","phase":{phase}}}"#));
                }
                if ty == proto::RES_BUILD_LOG_LINE
                    && (log.build_logs || log.sink.is_some())
                    && let Some(Field::Str(s)) = fields.first()
                {
                    // Structured messages of the builder are no output.
                    match names.get(&id).filter(|_| log.sink.is_none()) {
                        Some(_) if s.starts_with("@nix ") => {}
                        Some(n) => print(&cranix_store::activity::log_line(n, s)),
                        None => print(s),
                    }
                }
            }
            proto::STDERR_READ | proto::STDERR_WRITE => {
                return Err("the daemon asked for an unsupported legacy data transfer".into());
            }
            m => return Err(format!("unexpected message {m:#x} from the daemon")),
        }
    }
}

/// [`process_stderr`] passing everything to `l`.
fn forward_stderr(
    r: &mut (impl Read + ?Sized),
    version: u64,
    l: &dyn cranix_store::build::BuildLogger,
) -> Result<()> {
    let e = ioe("reading from the daemon");
    loop {
        match r.read_u64().map_err(&e)? {
            proto::STDERR_LAST => return Ok(()),
            proto::STDERR_NEXT => {
                let s = r.read_string().map_err(&e)?;
                l.message(s.strip_suffix('\n').unwrap_or(&s));
            }
            proto::STDERR_ERROR => return Err(proto::read_error(r, version).map_err(&e)?),
            proto::STDERR_START_ACTIVITY => {
                let id = r.read_u64().map_err(&e)?;
                let level = r.read_u64().map_err(&e)?;
                let ty = r.read_u64().map_err(&e)?;
                let text = r.read_string().map_err(&e)?;
                let fields = proto::read_fields(r).map_err(&e)?;
                let parent = r.read_u64().map_err(&e)?;
                l.start_activity(id, level, ty, &text, &fields, parent);
            }
            proto::STDERR_STOP_ACTIVITY => {
                let id = r.read_u64().map_err(&e)?;
                l.stop(id);
            }
            proto::STDERR_RESULT => {
                let id = r.read_u64().map_err(&e)?;
                let ty = r.read_u64().map_err(&e)?;
                let fields = proto::read_fields(r).map_err(&e)?;
                l.result(id, ty, &fields);
            }
            proto::STDERR_READ | proto::STDERR_WRITE => {
                return Err("the daemon asked for an unsupported legacy data transfer".into());
            }
            m => return Err(format!("unexpected message {m:#x} from the daemon")),
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn localhost_with_a_port_goes_through_ssh() {
        let p = BTreeMap::new();
        assert_eq!(
            ssh_command("localhost", None, &p, "nix-daemon", &["--stdio"])
                .unwrap()
                .get_program(),
            "sh"
        );
        let c = ssh_command("localhost", Some(2222), &p, "nix-daemon", &["--stdio"]).unwrap();
        assert_eq!(c.get_program(), "ssh");
        assert!(c.get_args().any(|a| a == "2222"));
    }

    use super::*;

    #[test]
    fn the_phases_of_a_remote_build_get_to_its_log() {
        let mut sent = Vec::new();
        for (ty, text) in [
            (res::SET_PHASE, "build \"it\""),
            (res::BUILD_LOG_LINE, "hi"),
        ] {
            sent.write_u64(proto::STDERR_RESULT).unwrap();
            sent.write_u64(1).unwrap();
            sent.write_u64(ty).unwrap();
            proto::write_fields(&mut sent, &[Field::Str(text.into())]).unwrap();
        }
        sent.write_u64(proto::STDERR_LAST).unwrap();
        let lines = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = lines.clone();
        let log = LogOptions {
            sink: Some(Arc::new(move |l: &str| {
                kept.lock().unwrap().push(l.to_string())
            })),
            ..LogOptions::default()
        };
        process_stderr(&mut sent.as_slice(), proto::PROTOCOL_VERSION, &log).unwrap();
        let phase = r#"@nix {"action":"setPhase","phase":"build \"it\""}"#;
        assert_eq!(*lines.lock().unwrap(), [phase, "hi"]);
    }

    #[test]
    fn parse_uris() {
        let u = StoreUri::parse("unix:///tmp/x.sock?store=/tmp/s").unwrap();
        assert_eq!(u.kind, UriKind::Unix("/tmp/x.sock".into()));
        assert_eq!(u.store_dir().as_str(), "/tmp/s");
        let u = StoreUri::parse("ssh-ng://me@host:2222?remote-program=cranix%20daemon").unwrap();
        assert_eq!(
            u.kind,
            UriKind::SshNg {
                host: "me@host".into(),
                port: Some(2222)
            }
        );
        assert_eq!(u.params["remote-program"], "cranix daemon");
        assert!(StoreUri::parse("/some/dir").is_none());
        assert!(matches!(
            StoreUri::parse("daemon").unwrap().kind,
            UriKind::Unix(_)
        ));
    }
}
