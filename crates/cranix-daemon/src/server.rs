//! `cranix daemon`: serves a local store to Nix clients over a Unix socket
//! or over stdin/stdout (for `ssh-ng://` access), one thread per client.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::signing::PublicKey;
use cranix_core::{Derivation, FileIngestion, NarInfo, StoreDir, StorePath, nar};
use cranix_store::build::BuildOptions;
use cranix_store::cancel::{Client, Failures};
use cranix_store::gc_roots::GcAction;
use cranix_store::realisation::DrvOutput;
use cranix_store::settings::Settings;
use cranix_store::substitute::{Substituters, default_keys};
use cranix_store::wanted::Wanted;
use cranix_store::{Missing, PathInfo, Registered, Store};

use crate::proto::{self, BuildResult, BuildStatus, DerivedPath, Op, Realisation, minor};
use crate::wire::{FramedReader, ReadExt, WriteExt, bad};

pub type Result<T> = std::result::Result<T, String>;

/// Sends the client the log message `msg`.
fn send_line(w: &Mutex<W>, msg: &str) -> io::Result<()> {
    let mut w = w.lock().unwrap();
    w.write_u64(proto::STDERR_NEXT)?;
    w.write_str(&format!("{msg}\n"))?;
    w.flush()
}

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    /// Users (or `@group`s, or `*`) whose requests are trusted: they may add
    /// unsigned input-addressed paths and build arbitrary derivations. The
    /// daemon's own user is always trusted.
    pub trusted_users: Vec<String>,
    /// Users allowed to connect at all.
    pub allowed_users: Vec<String>,
    /// Trusts clients running as the daemon's own user.
    pub trust_own_user: bool,
    pub build: BuildOptions,
    /// Operations the daemon refuses by closing the connection, such as
    /// the ones that build or reach the network when the daemon serves
    /// untrusted test input.
    pub refused_ops: Vec<Op>,
    /// The daemon's settings. Clients choose their substituters from its
    /// `substituters` and `trusted-substituters`, and the caches they
    /// choose are opened with it.
    pub settings: Settings,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        DaemonConfig {
            trusted_users: vec!["root".into()],
            allowed_users: vec!["*".into()],
            trust_own_user: true,
            build: BuildOptions::default(),
            refused_ops: Vec::new(),
            settings: Settings::default(),
        }
    }
}

pub struct Daemon {
    pub store: Store,
    pub config: DaemonConfig,
    /// The `trusted-public-keys` of the settings.
    keys: Vec<PublicKey>,
    /// Temporary GC roots of each open connection.
    temp_roots: Mutex<HashMap<u64, BTreeSet<StorePath>>>,
    /// Held shared by operations that add paths and exclusively by the
    /// collector, so new paths are rooted before a collection can see them.
    gc: RwLock<()>,
    next_id: AtomicU64,
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred and len are valid for the duration of the call.
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        (r == 0).then_some(cred.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: getpeereid writes to the two integers only.
        let r = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
        (r == 0).then_some(uid)
    }
}

/// Name and primary group of a user id.
fn user_info(uid: u32) -> Option<(String, u32)> {
    let mut buf = vec![0 as libc::c_char; 16384];
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut res = std::ptr::null_mut();
    // SAFETY: all pointers refer to live buffers of the stated sizes.
    let r = unsafe { libc::getpwuid_r(uid, &mut pw, buf.as_mut_ptr(), buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return None;
    }
    // SAFETY: pw_name points into buf, NUL-terminated by getpwuid_r.
    let name = unsafe { CStr::from_ptr(pw.pw_name) }
        .to_string_lossy()
        .into_owned();
    Some((name, pw.pw_gid))
}

fn in_group(user: &str, primary_gid: u32, group: &str) -> bool {
    let Ok(g) = CString::new(group) else {
        return false;
    };
    let mut buf = vec![0 as libc::c_char; 1 << 16];
    let mut gr: libc::group = unsafe { std::mem::zeroed() };
    let mut res = std::ptr::null_mut();
    // SAFETY: all pointers refer to live buffers of the stated sizes.
    let r = unsafe { libc::getgrnam_r(g.as_ptr(), &mut gr, buf.as_mut_ptr(), buf.len(), &mut res) };
    if r != 0 || res.is_null() {
        return false;
    }
    if gr.gr_gid == primary_gid {
        return true;
    }
    let mut p = gr.gr_mem;
    // SAFETY: gr_mem is a NULL-terminated array of C strings inside buf. macOS
    // puts it at any address, so its elements are read as unaligned.
    unsafe {
        while !p.is_null() && !p.read_unaligned().is_null() {
            if CStr::from_ptr(p.read_unaligned()).to_bytes() == user.as_bytes() {
                return true;
            }
            p = p.add(1);
        }
    }
    false
}

fn matches_users(list: &[String], uid: u32) -> bool {
    let info = user_info(uid);
    list.iter().any(|e| {
        if e == "*" {
            return true;
        }
        match (&info, e.strip_prefix('@')) {
            (Some((name, gid)), Some(group)) => in_group(name, *gid, group),
            (Some((name, _)), None) => name == e,
            (None, None) => e.parse::<u32>().is_ok_and(|n| n == uid),
            _ => false,
        }
    })
}

type R = BufReader<Box<dyn Read + Send>>;
type W = BufWriter<Box<dyn Write + Send>>;

/// The client at the other end of `connection`.
pub fn client_of(connection: &impl std::os::fd::AsFd) -> Result<Client> {
    let fd = connection.as_fd().try_clone_to_owned();
    let fd = fd.map_err(|e| format!("watching the connection of a client: {e}"))?;
    Ok(Client(Arc::new(fd)))
}

struct Conn<'d> {
    d: &'d Daemon,
    r: R,
    /// Shared with the threads of running builds, which send log messages.
    w: Arc<Mutex<W>>,
    version: u64,
    trusted: bool,
    id: u64,
    opts: BuildOptions,
    /// The client's `useSubstitutes`: whether its requests may download
    /// from the daemon's substituters.
    substitute: bool,
    /// The store with the substituters the client chose, when they differ
    /// from the daemon's.
    chosen: Option<Store>,
    /// The daemon's store, with the temporary roots of this connection.
    base: Arc<Store>,
}

/// The build mode of `--check` and `--rebuild`.
const MODE_REPAIR: u64 = 1;
const MODE_CHECK: u64 = 2;

/// The substituters a client sends with `SetOptions`. An untrusted
/// client's are restricted to the ones the daemon allows.
#[derive(Default)]
struct ChosenSubstituters {
    /// `substituters`, which replaces the daemon's list.
    base: Option<Vec<String>>,
    /// A trusted client's `trusted-public-keys`, `extra-trusted-public-keys`
    /// and `require-sigs`, in the order Nix applies them.
    sigs: BTreeMap<String, String>,
}

impl ChosenSubstituters {
    /// Whether the client setting `name` names substituters.
    fn names(name: &str) -> bool {
        matches!(
            name,
            "substituters" | "binary-caches" | "extra-substituters" | "extra-binary-caches"
        )
    }

    /// A trusted client's substituters, applied as Nix applies them: in
    /// the order of the setting names, starting from the daemon's
    /// `substituters`, each `substituters` replaces the list and each
    /// `extra-substituters` appends to it. A setting sent twice keeps its
    /// first value.
    fn trusted(daemon: &[String], sent: &BTreeMap<String, String>) -> Self {
        let mut list = daemon.to_vec();
        for (name, value) in sent {
            let urls = value.split_whitespace().map(str::to_string);
            if name.starts_with("extra-") {
                list.extend(urls);
            } else {
                list = urls.collect();
            }
        }
        Self {
            base: Some(list),
            sigs: BTreeMap::new(),
        }
    }

    /// Whether the client setting `name` decides which signatures
    /// substitutes need.
    fn names_signatures(name: &str) -> bool {
        matches!(
            name,
            "trusted-public-keys"
                | "binary-cache-public-keys"
                | "extra-trusted-public-keys"
                | "extra-binary-cache-public-keys"
                | "require-sigs"
        )
    }

    /// The list an untrusted client's setting `name` fills, if it names
    /// substituters the client may set. As in Nix, `extra-substituters`
    /// is a restricted setting for untrusted clients.
    fn slot(&mut self, name: &str) -> Option<&mut Vec<String>> {
        match name {
            "substituters" | "binary-caches" => Some(self.base.insert(Vec::new())),
            _ => None,
        }
    }
}

/// Outcome of an operation: an error goes to the client as `STDERR_ERROR`,
/// a reply is written after `STDERR_LAST`.
/// The protocol features the daemon offers. `disable-set-options` is for
/// the daemon of recursive Nix, which cranix does not have.
const DAEMON_FEATURES: u64 =
    proto::FEATURE_REALISATION_WITH_PATH | proto::FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS;

type Reply = Result<Box<dyn FnOnce(&mut W, &StoreDir, u64) -> io::Result<()>>>;

fn reply(f: impl FnOnce(&mut W, &StoreDir, u64) -> io::Result<()> + 'static) -> Reply {
    Ok(Box::new(f))
}

fn reply_u64(n: u64) -> Reply {
    reply(move |w, _, _| w.write_u64(n))
}

/// How `FindRoots` shows the link of a root: as Nix does, untrusted
/// clients do not learn which processes use a runtime root.
fn root_link(link: &Path, trusted: bool) -> String {
    let l = link.to_string_lossy();
    if !trusted && (l.starts_with("/proc/") || l.starts_with('{')) {
        cranix_store::runtime_roots::CENSORED.to_string()
    } else {
        l.into_owned()
    }
}

fn reply_paths(ps: BTreeSet<StorePath>) -> Reply {
    reply(move |w, sd, _| proto::write_paths(w, sd, &ps))
}

fn reply_none() -> Reply {
    reply(|_, _, _| Ok(()))
}

/// The socket systemd passes under socket activation, else `socket`
/// bound with mode 0666 (creating its directory).
pub fn listen(socket: &Path) -> Result<UnixListener> {
    match activated_listener() {
        Some(l) => {
            eprintln!("cranix listening on the socket passed by systemd");
            Ok(l)
        }
        None => bind_socket(socket),
    }
}

/// The listening socket systemd passes under socket activation (fd 3 with
/// `LISTEN_PID` naming this process), as for `nix-daemon.socket`.
fn activated_listener() -> Option<UnixListener> {
    use std::os::fd::FromRawFd;
    let pid: u32 = std::env::var("LISTEN_PID").ok()?.parse().ok()?;
    let fds: u32 = std::env::var("LISTEN_FDS").ok()?.parse().ok()?;
    if pid != std::process::id() || fds < 1 {
        return None;
    }
    // SAFETY: `serve_socket` calls this before it starts any client thread,
    // and nothing else in the daemon reads the environment concurrently.
    unsafe { std::env::remove_var("LISTEN_PID") };
    // SAFETY: as above.
    unsafe { std::env::remove_var("LISTEN_FDS") };
    // SAFETY: systemd hands this process fd 3 as an open listening socket.
    Some(unsafe { UnixListener::from_raw_fd(3) })
}

fn bind_socket(socket: &Path) -> Result<UnixListener> {
    if let Some(dir) = socket.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    }
    let _ = fs::remove_file(socket);
    let l =
        UnixListener::bind(socket).map_err(|e| format!("binding '{}': {e}", socket.display()))?;
    // Access is decided per connection by `allowed-users`.
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(socket, fs::Permissions::from_mode(0o666))
        .map_err(|e| format!("setting socket permissions: {e}"))?;
    eprintln!("cranix listening on '{}'", socket.display());
    Ok(l)
}

impl Daemon {
    pub fn new(store: Store, config: DaemonConfig) -> Daemon {
        Daemon {
            store,
            keys: default_keys(&config.settings),
            config,
            temp_roots: Mutex::new(HashMap::new()),
            gc: RwLock::new(()),
            next_id: AtomicU64::new(1),
        }
    }

    /// Accepts clients on `socket` forever.
    pub fn serve_socket(self: &Arc<Self>, socket: &Path) -> Result<()> {
        let l = listen(socket)?;
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        for s in l.incoming() {
            let s = match s {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("accepting connection: {e}");
                    continue;
                }
            };
            let uid = peer_uid(&s);
            let allowed = uid
                .is_some_and(|u| u == me || u == 0 || matches_users(&self.config.allowed_users, u));
            if !allowed {
                eprintln!("refusing connection from user {uid:?}: not in allowed-users");
                continue;
            }
            let trusted = uid.is_some_and(|u| {
                (u == me && self.config.trust_own_user)
                    || matches_users(&self.config.trusted_users, u)
            });
            let d = Arc::clone(self);
            std::thread::spawn(move || {
                let r = s.try_clone().map_err(|e| e.to_string()).and_then(|r| {
                    let client = client_of(&s)?;
                    d.serve_client(Box::new(r), Box::new(s), trusted, Some(client))
                });
                if let Err(e) = r {
                    eprintln!("connection from user {uid:?} failed: {e}");
                }
            });
        }
        Ok(())
    }

    /// Serves one client on stdin/stdout.
    pub fn serve_stdio(&self, trusted: bool) -> Result<()> {
        let client = client_of(&io::stdin())?;
        let (r, w) = (Box::new(io::stdin()), Box::new(io::stdout()));
        self.serve_client(r, w, trusted, Some(client))
    }

    pub fn serve(
        &self,
        r: Box<dyn Read + Send>,
        w: Box<dyn Write + Send>,
        trusted: bool,
    ) -> Result<()> {
        self.serve_client(r, w, trusted, None)
    }

    /// [`Daemon::serve`], ending the builds of `client` once it is gone.
    fn serve_client(
        &self,
        r: Box<dyn Read + Send>,
        w: Box<dyn Write + Send>,
        trusted: bool,
        client: Option<Client>,
    ) -> Result<()> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut c = Conn {
            d: self,
            r: BufReader::with_capacity(1 << 16, r),
            w: Arc::new(Mutex::new(BufWriter::with_capacity(1 << 16, w))),
            version: 0,
            trusted,
            id,
            // Each connection records the CPU time of its own builds.
            opts: BuildOptions {
                cpu_times: Default::default(),
                client,
                ..self.config.build.clone()
            },
            substitute: true,
            chosen: None,
            base: Arc::new(self.store.holding()),
        };
        // An entry per connection, so the daemon knows when none is left.
        self.temp_roots.lock().unwrap().entry(id).or_default();
        let res = c.run();
        drop(c);
        self.release_client_roots(id);
        match res {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            r => r.map_err(|e| e.to_string()),
        }
    }

    /// Forgets the temporary roots of client `id`. Those in the daemon's
    /// file ended with the client's handle on the store; once the last
    /// client is gone, none are left.
    fn release_client_roots(&self, id: u64) {
        let mut roots = self.temp_roots.lock().unwrap();
        roots.remove(&id);
        if roots.is_empty()
            && let Err(e) = self.store.release_temp_roots()
        {
            eprintln!("warning: {e}");
        }
    }

    fn all_temp_roots(&self) -> BTreeSet<StorePath> {
        self.temp_roots
            .lock()
            .unwrap()
            .values()
            .flatten()
            .cloned()
            .collect()
    }
}

impl<'d> Conn<'d> {
    fn sd(&self) -> StoreDir {
        self.d.store.dir.clone()
    }

    fn store(&self) -> &Store {
        self.chosen.as_ref().unwrap_or(&self.base)
    }

    fn add_temp_root(&self, p: &StorePath) {
        self.d
            .temp_roots
            .lock()
            .unwrap()
            .entry(self.id)
            .or_default()
            .insert(p.clone());
        // Nix's collector sees it as well, on a store with Nix's database.
        if let Err(e) = self.base.add_temp_root(p) {
            eprintln!("warning: {e}");
        }
    }

    fn run(&mut self) -> io::Result<()> {
        if self.r.read_u64()? != proto::WORKER_MAGIC_1 {
            return Err(bad("protocol mismatch"));
        }
        let w = Arc::clone(&self.w);
        let mut w = w.lock().unwrap();
        w.write_u64(proto::WORKER_MAGIC_2)?;
        w.write_u64(proto::PROTOCOL_VERSION)?;
        w.flush()?;
        let client = self.r.read_u64()?;
        if client >> 8 != 1 || client < proto::MIN_CLIENT_VERSION {
            return Err(bad(format!(
                "unsupported client protocol version {}.{}",
                client >> 8,
                minor(client)
            )));
        }
        self.version = client.min(proto::PROTOCOL_VERSION);
        if minor(self.version) >= 38 {
            let theirs = self.r.read_strings()?;
            w.write_strings(proto::feature_names(DAEMON_FEATURES))?;
            w.flush()?;
            self.version |= proto::feature_bits(&theirs) & DAEMON_FEATURES;
        }
        if minor(self.version) >= 14 && self.r.read_u64()? != 0 {
            self.r.read_u64()?; // obsolete CPU affinity
        }
        if minor(self.version) >= 11 {
            self.r.read_u64()?; // obsolete reserveSpace
        }
        if minor(self.version) >= 33 {
            w.write_str(proto::NIX_VERSION)?;
        }
        if minor(self.version) >= 35 {
            w.write_u64(if self.trusted { 1 } else { 2 })?;
        }
        w.write_u64(proto::STDERR_LAST)?;
        w.flush()?;
        drop(w);

        loop {
            let op = match self.r.read_u64() {
                Ok(op) => op,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            };
            let res = match Op::from_u64(op) {
                None => Err(bad(format!("invalid operation {op}"))),
                Some(op) if self.d.config.refused_ops.contains(&op) => {
                    Err(bad(format!("operation {op:?} is not allowed")))
                }
                Some(op) => self.op(op),
            };
            let res = match res {
                Ok(res) => res,
                Err(e) => {
                    // What follows in the stream has no known meaning, so
                    // the connection ends once the client knows why.
                    if e.kind() == io::ErrorKind::InvalidData {
                        let mut w = self.w.lock().unwrap();
                        proto::write_error(&mut *w, &e.to_string(), self.version)?;
                        w.flush()?;
                    }
                    return Err(e);
                }
            };
            let sd = self.sd();
            let mut w = self.w.lock().unwrap();
            match res {
                Ok(f) => {
                    w.write_u64(proto::STDERR_LAST)?;
                    f(&mut w, &sd, self.version)?;
                }
                Err(e) => proto::write_error(&mut *w, &e, self.version)?,
            }
            w.flush()?;
        }
    }

    fn path(&mut self) -> io::Result<StorePath> {
        proto::read_path(&mut self.r, &self.d.store.dir)
    }

    fn paths(&mut self) -> io::Result<BTreeSet<StorePath>> {
        proto::read_paths(&mut self.r, &self.d.store.dir)
    }

    fn info(&self, p: &StorePath) -> Result<PathInfo> {
        self.store()
            .query_info(p)?
            .ok_or_else(|| format!("path '{}' is not valid", self.store().dir.print(p)))
    }

    /// Reads the operation's arguments, then performs it. I/O errors end
    /// the connection; other failures are reported to the client.
    fn op(&mut self, op: Op) -> io::Result<Reply> {
        let sd = self.sd();
        Ok(match op {
            Op::IsValidPath => {
                let p = self.path()?;
                reply_u64(self.store().is_valid(&p) as u64)
            }
            Op::QueryValidPaths => {
                let ps = self.paths()?;
                let substitute = minor(self.version) >= 27 && self.r.read_bool()?;
                if substitute && self.substitute {
                    let wanted: Vec<StorePath> = ps.iter().cloned().collect();
                    for p in &wanted {
                        self.add_temp_root(p);
                    }
                    let _g = self.d.gc.read().unwrap();
                    if let Err(e) = self.store().substitute_paths(&wanted) {
                        return Ok(Reply::Err(e));
                    }
                }
                reply_paths(
                    ps.into_iter()
                        .filter(|p| self.store().is_valid(p))
                        .collect(),
                )
            }
            Op::QuerySubstitutablePaths => {
                let ps: Vec<StorePath> = self.paths()?.into_iter().collect();
                reply_paths(self.offered_paths(&ps))
            }
            Op::HasSubstitutes => {
                let p = self.path()?;
                reply_u64(!self.offered_paths(&[p]).is_empty() as u64)
            }
            Op::QueryPathHash => {
                let p = self.path()?;
                self.info(&p)
                    .and_then(|i| reply(move |w, _, _| w.write_str(&i.nar_hash.to_base16())))
            }
            Op::QueryReferences => {
                let p = self.path()?;
                self.info(&p).and_then(|i| reply_paths(i.references))
            }
            Op::QueryReferrers => {
                let p = self.path()?;
                self.store().referring_paths(&p).and_then(reply_paths)
            }
            Op::QueryValidDerivers => {
                let p = self.path()?;
                self.store().valid_derivers(&p).and_then(reply_paths)
            }
            Op::QueryDeriver => {
                let p = self.path()?;
                self.info(&p)
                    .map(|i| i.deriver)
                    .and_then(|d| reply(move |w, sd, _| proto::write_opt_path(w, sd, d.as_ref())))
            }
            Op::QueryDerivationOutputs
            | Op::QueryDerivationOutputNames
            | Op::QueryDerivationOutputMap => {
                let p = self.path()?;
                match self.store().read_derivation(&p) {
                    Err(e) => Err(e),
                    Ok(d) => match op {
                        Op::QueryDerivationOutputs => {
                            reply_paths(d.outputs.values().filter_map(|o| o.path.clone()).collect())
                        }
                        Op::QueryDerivationOutputNames => {
                            let names: Vec<String> = d.outputs.keys().cloned().collect();
                            reply(move |w, _, _| w.write_strings(names.iter().map(String::as_str)))
                        }
                        _ => {
                            let mut map = Vec::new();
                            for (name, o) in &d.outputs {
                                let p = match &o.path {
                                    Some(p) => Some(p.clone()),
                                    None => self
                                        .store()
                                        .query_output_realisation(&p, name)
                                        .ok()
                                        .flatten()
                                        .map(|r| r.out_path),
                                };
                                map.push((name.clone(), p));
                            }
                            reply(move |w, sd, _| {
                                w.write_u64(map.len() as u64)?;
                                for (name, p) in &map {
                                    w.write_str(name)?;
                                    proto::write_opt_path(w, sd, p.as_ref())?;
                                }
                                Ok(())
                            })
                        }
                    },
                }
            }
            Op::QueryPathFromHashPart => {
                let h = self.r.read_string()?;
                let found = self.store().path_from_hash_part(&h);
                found.and_then(|p| reply(move |w, sd, _| proto::write_opt_path(w, sd, p.as_ref())))
            }
            Op::QueryPathInfo => {
                let p = self.path()?;
                match self.store().query_info(&p) {
                    Err(e) => Err(e),
                    Ok(None) if minor(self.version) < 17 => {
                        Err(format!("path '{}' is not valid", sd.print(&p)))
                    }
                    Ok(None) => reply_u64(0),
                    Ok(Some(info)) => self.store().query_registered(&p).and_then(|reg| {
                        reply(move |w, sd, v| {
                            if minor(v) >= 17 {
                                w.write_u64(1)?;
                            }
                            proto::write_registered(w, sd, &info, &reg, v)
                        })
                    }),
                }
            }
            Op::QueryAllValidPaths => self
                .store()
                .valid_paths()
                .and_then(|v| reply_paths(v.into_iter().collect())),
            Op::QuerySubstitutablePathInfo => {
                let p = self.path()?;
                let info = self.substitutable_infos(&[p]).into_values().next();
                reply(move |w, sd, _| match &info {
                    None => w.write_u64(0),
                    Some(ni) => {
                        w.write_u64(1)?;
                        write_substitutable(w, sd, ni)
                    }
                })
            }
            Op::QuerySubstitutablePathInfos => {
                let mut ps = Vec::new();
                if minor(self.version) < 22 {
                    ps.extend(self.paths()?);
                } else {
                    let n = self.r.read_u64()?;
                    for _ in 0..n {
                        ps.push(self.path()?);
                        self.r.read_string()?; // content address
                    }
                }
                let infos = self.substitutable_infos(&ps);
                reply(move |w, sd, _| {
                    w.write_u64(infos.len() as u64)?;
                    for (p, ni) in &infos {
                        proto::write_path(w, sd, p)?;
                        write_substitutable(w, sd, ni)?;
                    }
                    Ok(())
                })
            }
            Op::AddToStore => self.add_to_store()?,
            Op::AddTextToStore => {
                let name = self.r.read_string()?;
                let text = self.r.read_bytes()?;
                let refs = self.paths()?;
                let _g = self.d.gc.read().unwrap();
                let r = self.add_text(&name, &text, &refs);
                if let Ok(p) = &r {
                    self.add_temp_root(p);
                }
                r.and_then(|p| reply(move |w, sd, _| proto::write_path(w, sd, &p)))
            }
            Op::AddToStoreNar => self.add_to_store_nar()?,
            Op::AddMultipleToStore => self.add_multiple_to_store()?,
            Op::AddBuildLog => {
                // Nix sends the path without the store directory.
                let p = self.r.read_string()?;
                let p = match p.contains('/') {
                    true => sd.parse(&p),
                    false => StorePath::from_base_name(&p),
                }
                .map_err(io::Error::other)?;
                let mut log = Vec::new();
                let mut sent = FramedReader::new(&mut self.r);
                match self.trusted {
                    true => sent.read_to_end(&mut log)? as u64,
                    false => io::copy(&mut sent, &mut io::sink())?,
                };
                drop(sent);
                if !self.trusted {
                    Err("you are not privileged to add logs".into())
                } else {
                    fs::write(self.store().log_path(&p), log)
                        .map_err(|e| format!("writing build log: {e}"))
                        .and_then(|()| reply_u64(1))
                }
            }
            Op::BuildPaths => {
                let targets = proto::read_derived_paths(&mut self.r, &sd)?;
                let mode = if minor(self.version) >= 15 {
                    self.r.read_u64()?
                } else {
                    0
                };
                self.hold_outputs(&targets);
                self.check_mode(mode)
                    .and_then(|()| {
                        if mode == MODE_CHECK {
                            return self.check_all(&targets);
                        }
                        let r = self.build_targets(&targets, mode == MODE_REPAIR);
                        self.add_build_results(&targets, &r);
                        let built = r?;
                        match mode {
                            MODE_REPAIR => self.repair_targets(
                                &targets,
                                built.into_values().flat_map(BTreeMap::into_values),
                            ),
                            _ => Ok(()),
                        }
                    })
                    .and_then(|_| reply_u64(1))
            }
            Op::BuildPathsWithResults => {
                let targets = proto::read_derived_paths(&mut self.r, &sd)?;
                let mode = self.r.read_u64()?;
                self.hold_outputs(&targets);
                self.check_mode(mode)
                    .and_then(|()| match mode {
                        MODE_CHECK => self.check_with_results(&targets),
                        _ => {
                            let repair = mode == MODE_REPAIR;
                            let results = self.build_with_results(&targets, repair)?;
                            if repair {
                                let built = results.iter().flat_map(|(_, r)| {
                                    r.built_outputs.values().map(|o| o.out_path.clone())
                                });
                                self.repair_targets(&targets, built)?;
                            }
                            Ok(results)
                        }
                    })
                    .and_then(|results| {
                        reply(move |w, sd, v| {
                            w.write_u64(results.len() as u64)?;
                            for (t, res) in &results {
                                w.write_str(&t.render(sd))?;
                                res.write(w, sd, v)?;
                            }
                            Ok(())
                        })
                    })
            }
            Op::BuildDerivation => {
                let drv_path = self.path()?;
                let name = drv_path
                    .name()
                    .strip_suffix(".drv")
                    .unwrap_or(drv_path.name())
                    .to_string();
                let drv = proto::read_basic_derivation(&mut self.r, &sd, &name)?;
                let mode = self.r.read_u64()?;
                let res = self
                    .check_mode(mode)
                    .and_then(|()| self.build_derivation(&drv_path, &drv));
                res.and_then(|res| reply(move |w, sd, v| res.write(w, sd, v)))
            }
            Op::EnsurePath => {
                let p = self.path()?;
                let res = self.substitute(std::slice::from_ref(&p));
                if self.store().is_valid(&p) {
                    self.add_temp_root(&p);
                    reply_u64(1)
                } else {
                    Err(res
                        .err()
                        .unwrap_or_else(|| format!("path '{}' is not valid", sd.print(&p))))
                }
            }
            Op::AddTempRoot => {
                let p = self.path()?;
                // A collection running here took the clients' roots when it
                // started: wait for it, or it may delete the path anyway.
                let _g = self.d.gc.read().unwrap();
                self.add_temp_root(&p);
                reply_u64(1)
            }
            Op::AddPermRoot => {
                let p = self.path()?;
                let link = self.r.read_string()?;
                self.add_perm_root(&p, &link)
                    .and_then(|()| reply(move |w, _, _| w.write_str(&link)))
            }
            Op::AddIndirectRoot => {
                let link = self.r.read_string()?;
                self.store()
                    .add_indirect_root(Path::new(&link))
                    .and_then(|()| reply_u64(1))
            }
            Op::SyncWithGC => reply_u64(1),
            Op::FindRoots => {
                let temp = self.d.temp_roots.lock().unwrap().clone();
                let trusted = self.trusted;
                self.store().list_roots().and_then(|roots| {
                    reply(move |w, sd, _| {
                        let mut all: Vec<(String, &StorePath)> = roots
                            .iter()
                            .map(|(l, p)| (root_link(l, trusted), p))
                            .collect();
                        for (id, ps) in &temp {
                            all.extend(ps.iter().map(|p| (format!("{{temp:{id}}}"), p)));
                        }
                        w.write_u64(all.len() as u64)?;
                        for (l, p) in all {
                            w.write_str(&l)?;
                            proto::write_path(w, sd, p)?;
                        }
                        Ok(())
                    })
                })
            }
            Op::CollectGarbage => {
                let action = self.r.read_u64()?;
                // With `delete-dead-specific-referrers` the paths come as
                // Nix's `GCPaths`: the whole store, or paths and whether
                // their referrers go too.
                let (specific, referrers) =
                    if proto::has(self.version, proto::FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS) {
                        match self.r.read_u64()? {
                            0 => {
                                let p = self.paths()?;
                                (Some(p), self.r.read_bool()?)
                            }
                            1 => (None, false),
                            _ => return Err(bad("invalid whole store indicator")),
                        }
                    } else {
                        (Some(self.paths()?), false)
                    };
                let ignore_liveness = self.r.read_bool()?;
                let max_freed = self.r.read_u64()?;
                for _ in 0..3 {
                    self.r.read_u64()?;
                }
                self.collect_garbage(action, specific, referrers, ignore_liveness, max_freed)
                    .and_then(|(paths, freed)| {
                        reply(move |w, sd, _| {
                            let v: Vec<String> = paths.iter().map(|p| sd.print(p)).collect();
                            w.write_strings(v.iter().map(String::as_str))?;
                            w.write_u64(freed)?;
                            w.write_u64(0)
                        })
                    })
            }
            Op::SetOptions => {
                self.opts.keep_failed = self.r.read_bool()?;
                self.opts.keep_going = self.r.read_bool()?;
                self.r.read_u64()?; // tryFallback
                self.r.read_u64()?; // verbosity
                let jobs = self.r.read_u64()?;
                let max_silent = self.r.read_u64()?;
                self.r.read_u64()?; // obsolete useBuildHook
                self.r.read_u64()?; // verboseBuild
                self.r.read_u64()?; // obsolete logType
                self.r.read_u64()?; // obsolete printBuildTrace
                let cores = self.r.read_u64()?;
                self.substitute = self.r.read_bool()?;
                self.opts.max_silent_time = max_silent;
                if minor(self.version) >= 12 {
                    let n = self.r.read_u64()?;
                    let mut warnings = Vec::new();
                    let mut subs = ChosenSubstituters::default();
                    let mut trusted_subs = BTreeMap::new();
                    let mut trusted_sigs = BTreeMap::new();
                    for _ in 0..n {
                        let k = self.r.read_string()?;
                        let v = self.r.read_string()?;
                        if self.trusted && ChosenSubstituters::names(&k) {
                            trusted_subs.entry(k).or_insert(v);
                        } else if self.trusted && ChosenSubstituters::names_signatures(&k) {
                            trusted_sigs.entry(k).or_insert(v);
                        } else if let Some(list) = subs.slot(&k) {
                            warnings.extend(self.allowed_substituters(&v, list));
                        } else if !self.client_setting(&k, &v) {
                            warnings.push(format!("ignoring the client-specified setting '{k}', because it is a restricted setting and you are not a trusted user"));
                        }
                    }
                    if self.trusted {
                        subs = ChosenSubstituters::trusted(
                            &self.d.config.settings.substituters,
                            &trusted_subs,
                        );
                        subs.sigs = trusted_sigs;
                    }
                    if let Err(e) = self.choose_substituters(subs) {
                        warnings.push(e);
                    }
                    for w in warnings {
                        self.log(&format!("warning: {w}"))?;
                    }
                }
                self.opts.jobs = jobs as usize;
                self.opts.cores = match cores {
                    0 => std::thread::available_parallelism().map_or(1, |n| n.get()),
                    n => n as usize,
                };
                reply_none()
            }
            Op::QueryMissing => {
                let targets = proto::read_derived_paths(&mut self.r, &sd)?;
                self.query_missing(&targets).and_then(|m| {
                    reply(move |w, sd, _| {
                        proto::write_paths(w, sd, &m.build)?;
                        proto::write_paths(w, sd, &m.substitute)?;
                        proto::write_paths(w, sd, &m.unknown)?;
                        w.write_u64(m.download_size)?;
                        w.write_u64(m.nar_size)
                    })
                })
            }
            Op::NarFromPath => {
                let p = self.path()?;
                let real = self.store().real_path(&p);
                self.info(&p).and_then(|_| {
                    self.add_temp_root(&p);
                    reply(move |w, _, _| nar::dump(&real, w))
                })
            }
            Op::QueryRealisation
                if proto::has(self.version, proto::FEATURE_REALISATION_WITH_PATH) =>
            {
                let drv = self.path()?;
                let output = self.r.read_string()?;

                let s = self.store();
                let found = s.query_output_realisation(&drv, &output);
                found.and_then(|r| {
                    reply(move |w, sd, _| match r {
                        None => w.write_u64(0),
                        Some(r) => {
                            w.write_u64(1)?;
                            Realisation::from(&r).write_unkeyed(w, sd)
                        }
                    })
                })
            }
            Op::QueryRealisation => {
                let id = self.r.read_string()?;
                let found =
                    DrvOutput::parse(&id).and_then(|id| self.store().query_realisation(&id));
                found.and_then(|r| {
                    reply(move |w, sd, v| {
                        if minor(v) < 31 {
                            let paths: BTreeSet<StorePath> =
                                r.iter().map(|r| r.out_path.clone()).collect();
                            proto::write_paths(w, sd, &paths)
                        } else {
                            w.write_strings(
                                r.iter()
                                    .map(|r| Realisation::from(r).to_json())
                                    .collect::<Vec<_>>()
                                    .iter()
                                    .map(String::as_str),
                            )
                        }
                    })
                })
            }
            Op::RegisterDrvOutput => {
                let r = if proto::has(self.version, proto::FEATURE_REALISATION_WITH_PATH) {
                    let drv = self.path()?;
                    let output = self.r.read_string()?;
                    let real = Realisation::read_unkeyed(&mut self.r, &sd, &output)?;
                    let mut r = cranix_store::realisation::Realisation::new(
                        DrvOutput::new(drv, output),
                        real.out_path,
                    );
                    r.signatures = real.signatures;
                    Ok(r)
                } else if minor(self.version) < 31 {
                    let id = self.r.read_string()?;
                    let p = self.path()?;
                    DrvOutput::parse(&id)
                        .map(|id| cranix_store::realisation::Realisation::new(id, p))
                } else {
                    let json = self.r.read_string()?;
                    Realisation::from_json(&json)?.to_store()
                };
                r.and_then(|r| self.register_drv_output(r))
                    .and_then(|()| reply_none())
            }
            Op::AddSignatures => {
                let p = self.path()?;
                let sigs = self.r.read_strings()?;
                if !self.trusted {
                    Err("you are not privileged to add signatures".into())
                } else {
                    sigs.iter()
                        .try_for_each(|s| cranix_core::signing::check_form(s))
                        .and_then(|()| self.info(&p))
                        .and_then(|_| self.store().add_signatures(&p, &sigs))
                        .and_then(|()| reply_u64(1))
                }
            }
            Op::OptimiseStore => {
                if !self.trusted {
                    Err("you are not privileged to optimise the store".into())
                } else {
                    self.store().optimise_store().and_then(|o| {
                        let _ = send_line(&self.w, &o.to_string());
                        reply_u64(1)
                    })
                }
            }
            Op::VerifyStore => {
                let contents = self.r.read_bool()?;
                let repair = self.r.read_bool()?;
                let opts = self.build_opts();
                self.check_repair(repair)
                    .and_then(|()| {
                        // No collection of this process takes a path that
                        // is being checked.
                        let _g = self.d.gc.read().unwrap();
                        let mut report = |m: &str| {
                            let _ = send_line(&self.w, m);
                        };
                        self.store()
                            .verify_store(contents, repair.then_some(&opts), &mut report)
                    })
                    .and_then(|errors| reply_u64(errors as u64))
            }
            Op::ExportPath | Op::ImportPaths | Op::QueryFailedPaths | Op::ClearFailedPaths => {
                return Err(bad(format!("operation {op:?} is not supported")));
            }
        })
    }

    fn log(&mut self, msg: &str) -> io::Result<()> {
        send_line(&self.w, msg)
    }

    /// The client's build options, with build output sent to the client.
    fn build_opts(&self) -> BuildOptions {
        let logger = ClientLogger {
            w: Arc::clone(&self.w),
            version: self.version,
        };
        BuildOptions {
            logger: Some(Arc::new(logger)),
            ..self.opts.clone()
        }
    }

    /// Repairs the closures of the paths among `targets` and of what was
    /// `built` for them.
    fn repair_targets(
        &self,
        targets: &[DerivedPath],
        built: impl Iterator<Item = StorePath>,
    ) -> Result<()> {
        let _g = self.d.gc.read().unwrap();
        let mut paths: Vec<StorePath> = built.collect();
        paths.extend(targets.iter().filter_map(|t| match t {
            DerivedPath::Opaque(p) => Some(p.clone()),
            DerivedPath::Built { .. } => None,
        }));
        self.store().repair_closure(&paths, &self.build_opts())
    }

    /// Rebuilds the derivations of `targets` and fails if an output differs.
    fn check_all(&self, targets: &[DerivedPath]) -> Result<()> {
        for (_, res) in self.check_with_results(targets)? {
            if !res.status.success() {
                return Err(res.error_msg);
            }
        }
        Ok(())
    }

    /// Rebuilds the derivations of `targets`, whose outputs have to be
    /// valid, and compares all their outputs. Paths are made valid.
    fn check_with_results(
        &self,
        targets: &[DerivedPath],
    ) -> Result<Vec<(DerivedPath, BuildResult)>> {
        let s = self.store();
        for t in targets {
            if let DerivedPath::Built {
                drv,
                outputs: Some(names),
            } = t
            {
                let mut wanted = Wanted::default();
                wanted.add(drv, Some(names));
                s.check_wanted(&wanted, drv, &s.read_derivation(drv)?)?;
            }
        }
        let mut done: BTreeMap<StorePath, BuildResult> = BTreeMap::new();
        let mut out = Vec::new();
        for t in targets {
            let DerivedPath::Built { drv, outputs } = t else {
                out.extend(self.build_with_results(std::slice::from_ref(t), false)?);
                continue;
            };
            if !done.contains_key(drv) {
                done.insert(drv.clone(), self.check(drv)?);
            }
            let mut res = done[drv].clone();
            res.built_outputs
                .retain(|n, _| outputs.as_ref().is_none_or(|o| o.contains(n)));
            out.push((t.clone(), res));
        }
        Ok(out)
    }

    /// Rebuilds `drv` and compares its outputs.
    fn check(&self, drv: &StorePath) -> Result<BuildResult> {
        // No collection of this process takes what the rebuild uses.
        let _g = self.d.gc.read().unwrap();
        let s = self.store();
        let mut opts = self.build_opts();
        opts.substitute &= self.substitute;
        let failed = |status, error_msg| BuildResult {
            error_msg,
            ..BuildResult::new(status)
        };
        Ok(match s.check_derivation(drv, &opts) {
            Err(e) => failed(BuildStatus::MiscFailure, e),
            Ok(diffs) if diffs.is_empty() => {
                let mut res = BuildResult::new(BuildStatus::Built);
                for (n, p) in self.present_outputs(drv, &s.read_derivation(drv)?) {
                    res.built_outputs
                        .insert(n.clone(), proto::Realisation::new(n, p));
                }
                res
            }
            Ok(diffs) => {
                let msgs: Vec<String> = diffs.iter().map(|d| d.message(&s.dir, drv)).collect();
                failed(BuildStatus::NotDeterministic, msgs.join("\n"))
            }
        })
    }

    fn check_mode(&self, mode: u64) -> Result<()> {
        if matches!(mode, MODE_CHECK | MODE_REPAIR) && !self.trusted {
            return Err(
                "repairing or checking is not allowed because you are not in 'trusted-users'"
                    .into(),
            );
        }
        Ok(())
    }

    /// Adds a text a client sent; a derivation has to name the outputs
    /// that follow from it.
    fn add_text(&self, name: &str, text: &[u8], refs: &BTreeSet<StorePath>) -> Result<StorePath> {
        let s = self.store();
        let p = s.dir.make_text_path(name, &Hash::sha256(text), refs)?;
        if p.is_derivation() && !s.is_valid(&p) {
            s.check_output_paths(&p, text)?;
        }
        s.add_text(name, text, refs)
    }

    /// Refuses a repair that an untrusted client asks for.
    fn check_repair(&self, repair: bool) -> Result<()> {
        match repair && !self.trusted {
            true => Err("you are not privileged to repair store paths".into()),
            false => Ok(()),
        }
    }

    fn add_to_store(&mut self) -> io::Result<Reply> {
        if minor(self.version) < 25 {
            return Err(bad(
                "AddToStore from clients older than protocol 1.25 is not supported",
            ));
        }
        let name = self.r.read_string()?;
        let cam = self.r.read_string()?;
        let refs = self.paths()?;
        let repair = self.r.read_bool()?;
        let tmp =
            self.store()
                .state_dir()
                .join(format!("add-{}-{}.tmp", std::process::id(), self.id));
        let res = (|| -> Result<PathInfo> {
            let mut f =
                fs::File::create(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
            io::copy(&mut FramedReader::new(&mut self.r), &mut f)
                .map_err(|e| format!("receiving data: {e}"))?;
            drop(f);
            self.check_repair(repair)?;
            let _g = self.d.gc.read().unwrap();
            let info = self.add_dump(&name, &cam, &refs, &tmp)?;
            self.add_temp_root(&info.path);
            Ok(info)
        })();
        let _ = fs::remove_file(&tmp);
        Ok(res.and_then(|info| reply(move |w, sd, v| proto::write_path_info(w, sd, &info, v))))
    }

    /// Adds the data `AddToStore` received: the contents of a text or flat
    /// file, or the NAR of a recursively hashed tree.
    fn add_dump(
        &self,
        name: &str,
        cam: &str,
        refs: &BTreeSet<StorePath>,
        data: &Path,
    ) -> Result<PathInfo> {
        let s = self.store();
        let read = || fs::read(data).map_err(|e| format!("reading upload: {e}"));
        if cam == "text:sha256" {
            let p = self.add_text(name, &read()?, refs)?;
            return self.info(&p);
        }
        let (method, algo) = match cam.strip_prefix("fixed:") {
            Some(a) => match (a.strip_prefix("r:"), a.strip_prefix("git:")) {
                (Some(a), _) => (FileIngestion::Recursive, a),
                (_, Some(a)) => (FileIngestion::Git, a),
                _ => (FileIngestion::Flat, a),
            },
            None => return Err(format!("unsupported content-address method '{cam}'")),
        };
        let algo = HashAlgo::parse(algo)?;
        let ca_hash = match method {
            FileIngestion::Flat | FileIngestion::Recursive => {
                let mut sink = HashSink::new(algo);
                io::copy(
                    &mut fs::File::open(data).map_err(|e| e.to_string())?,
                    &mut sink,
                )
                .map_err(|e| e.to_string())?;
                sink.finish().0
            }
            // Git-hashed objects arrive as a NAR.
            FileIngestion::Git => {
                let tree = data.with_extension("git");
                let _ = fs::remove_dir_all(&tree);
                nar::restore(fs::File::open(data).map_err(|e| e.to_string())?, &tree)
                    .map_err(|e| e.to_string())?;
                let h = cranix_core::git::dump_hash(&tree, algo).map_err(|e| e.to_string());
                let _ = std::process::Command::new("chmod")
                    .arg("-R")
                    .arg("u+w")
                    .arg(&tree)
                    .status();
                let _ = fs::remove_dir_all(&tree).or_else(|_| fs::remove_file(&tree));
                h?.1
            }
        };
        let mut refs = refs.clone();
        let p0 = s
            .dir
            .make_fixed_output_path(method, &ca_hash, name, &refs, false)?;
        let self_ref = refs.remove(&p0);
        let p = if self_ref {
            s.dir
                .make_fixed_output_path(method, &ca_hash, name, &refs, true)?
        } else {
            p0
        };
        if self_ref {
            refs.insert(p.clone());
        }
        let r = method.prefix();
        let mut info = PathInfo {
            path: p,
            nar_hash: Hash::sha256(b""),
            nar_size: 0,
            references: refs,
            deriver: None,
            ca: Some(format!("fixed:{r}{algo}:{}", ca_hash.to_nix32())),
        };
        // What arrived for a flat file is its contents.
        if method == FileIngestion::Flat {
            (info.nar_hash, info.nar_size) = Store::nar_hash(data)?;
            cranix_store::pipe::piped(
                |w| nar::dump(data, w).map_err(|e| e.to_string()),
                |nar| s.import_nar(&info, nar),
            )?;
        } else {
            let open = || fs::File::open(data).map_err(|e| format!("reading upload: {e}"));
            let mut sink = HashSink::new(HashAlgo::Sha256);
            io::copy(&mut open()?, &mut sink).map_err(|e| e.to_string())?;
            (info.nar_hash, info.nar_size) = sink.finish();
            s.import_nar(&info, open()?)?;
        }
        self.info(&info.path)
    }

    fn add_to_store_nar(&mut self) -> io::Result<Reply> {
        let sd = self.sd();
        let path = self.path()?;
        let (info, mut reg) =
            proto::read_registered(&mut self.r, &sd, path, self.version.max(1 << 8 | 16))?;
        let allowed = self.r.read_bool().map(|r| self.check_repair(r))?;
        let check_sigs = !self.r.read_bool()?;
        reg.ultimate &= self.trusted;
        let _g = self.d.gc.read().unwrap();
        let ctx = self.import_ctx();
        let mut f = FramedReader::new(&mut self.r);
        let res = match allowed {
            Ok(()) => ctx.import(&info, &reg, check_sigs, &mut f),
            e => io::copy(&mut f, &mut io::sink()).map(|_| e)?,
        };
        drop(f);
        Ok(res.and_then(|()| reply_none()))
    }

    fn add_multiple_to_store(&mut self) -> io::Result<Reply> {
        let sd = self.sd();
        let allowed = self.r.read_bool().map(|r| self.check_repair(r))?;
        let check_sigs = !self.r.read_bool()?;
        let _g = self.d.gc.read().unwrap();
        let ctx = self.import_ctx();
        let mut f = FramedReader::new(&mut self.r);
        let n = f.read_u64()?;
        let mut res = allowed;
        for _ in 0..n {
            let path = proto::read_path(&mut f, &sd)?;
            let (info, mut reg) = proto::read_registered(&mut f, &sd, path, 1 << 8 | 16)?;
            reg.ultimate = false;
            let mut nar = (&mut f).take(info.nar_size);
            let r = if res.is_ok() {
                ctx.import(&info, &reg, check_sigs, &mut nar)
            } else {
                Ok(())
            };
            io::copy(&mut nar, &mut io::sink())?;
            if res.is_ok() {
                res = r;
            }
        }
        drop(f);
        Ok(res.and_then(|()| reply_none()))
    }

    fn import_ctx(&self) -> ImportCtx<'d> {
        ImportCtx {
            d: self.d,
            trusted: self.trusted,
            id: self.id,
            base: Arc::clone(&self.base),
        }
    }

    fn add_perm_root(&self, p: &StorePath, link: &str) -> Result<()> {
        // The link can be anywhere the daemon may write, so like Nix only
        // trusted clients may create one.
        if !self.trusted {
            return Err("you are not privileged to create perm roots".into());
        }
        let s = self.store();
        let link_path = PathBuf::from(link);
        if let Ok(md) = fs::symlink_metadata(&link_path) {
            if !md.file_type().is_symlink() {
                return Err(format!("cannot create symlink '{link}'; already exists"));
            }
            fs::remove_file(&link_path).map_err(|e| format!("removing '{link}': {e}"))?;
        }
        std::os::unix::fs::symlink(s.dir.print(p), &link_path)
            .map_err(|e| format!("creating '{link}': {e}"))?;
        s.add_indirect_root(&link_path)
    }

    fn collect_garbage(
        &self,
        action: u64,
        specific: Option<BTreeSet<StorePath>>,
        referrers: bool,
        ignore_liveness: bool,
        max_freed: u64,
    ) -> Result<(Vec<StorePath>, u64)> {
        if ignore_liveness {
            return Err("you are not allowed to ignore liveness".into());
        }
        let action = match action {
            0 => GcAction::ReturnLive,
            1 => GcAction::ReturnDead,
            2 => GcAction::DeleteDead,
            3 => GcAction::DeleteSpecific,
            4 => GcAction::DeleteDeadWithin,
            5 => GcAction::DeleteDeadWithinWithReferrers,
            a => return Err(format!("invalid garbage collector action {a}")),
        };
        loop {
            if let Some(r) = self.try_collect(action, specific.clone(), referrers, max_freed)? {
                return Ok(r);
            }
            // Other clients go on while another process collects.
            self.store().await_gc()?;
        }
    }

    fn try_collect(
        &self,
        action: GcAction,
        specific: Option<BTreeSet<StorePath>>,
        referrers: bool,
        max_freed: u64,
    ) -> Result<Option<(Vec<StorePath>, u64)>> {
        let _g = self.d.gc.write().unwrap();
        let roots = self.d.all_temp_roots();
        let s = self.store();
        match (action, specific) {
            // The dead ones among the given paths (and their referrers,
            // which are dead when the path is).
            (GcAction::DeleteDead, Some(mut paths)) if !paths.is_empty() => {
                if referrers {
                    let mut todo: Vec<StorePath> = paths.iter().cloned().collect();
                    while let Some(p) = todo.pop() {
                        for q in self.store().referring_paths(&p)? {
                            if paths.insert(q.clone()) {
                                todo.push(q);
                            }
                        }
                    }
                }
                let none = BTreeSet::new();
                let Some((dead, _)) = s.try_collect(GcAction::ReturnDead, &none, &roots, 0)? else {
                    return Ok(None);
                };
                let dead: BTreeSet<StorePath> =
                    dead.into_iter().filter(|p| paths.contains(p)).collect();
                if dead.is_empty() {
                    return Ok(Some((Vec::new(), 0)));
                }
                s.try_collect(GcAction::DeleteSpecific, &dead, &roots, max_freed)
            }
            (action, specific) => {
                s.try_collect(action, &specific.unwrap_or_default(), &roots, max_freed)
            }
        }
    }

    /// The client's logger for messages of this request.
    fn logger(&self) -> Arc<dyn cranix_store::build::BuildLogger> {
        Arc::new(ClientLogger {
            w: Arc::clone(&self.w),
            version: self.version,
        })
    }

    /// The paths that the caches have, unless the client turned them off.
    fn offered_paths(&self, paths: &[StorePath]) -> BTreeSet<StorePath> {
        match self.substitute {
            true => self.store().offered_paths(paths),
            false => BTreeSet::new(),
        }
    }

    /// The narinfos the daemon's substituters offer for `paths`, if the
    /// client allows substitution.
    fn substitutable_infos(&self, paths: &[StorePath]) -> BTreeMap<StorePath, NarInfo> {
        if !self.substitute {
            return BTreeMap::new();
        }
        self.store().substitutable_infos(paths)
    }

    /// Substitutes the invalid ones among `paths`, with progress sent to
    /// the client, and roots them for this connection.
    fn substitute(&self, paths: &[StorePath]) -> Result<()> {
        for p in paths {
            self.add_temp_root(p);
        }
        let missing: Vec<StorePath> = paths
            .iter()
            .filter(|p| !self.store().is_valid(p))
            .cloned()
            .collect();
        if missing.is_empty() || !self.substitute {
            return Ok(());
        }
        let _g = self.d.gc.read().unwrap();
        let failed = self
            .store()
            .substitute_paths_logged(&missing, Some(&self.logger()))?;
        for p in paths.iter().filter(|p| !failed.contains(*p)) {
            self.add_temp_root(p);
        }
        match failed.first() {
            Some(p) => Err(self.store().cannot_create(p)),
            None => Ok(()),
        }
    }

    /// The entries of the client's substituter list `value` that are among
    /// the daemon's `substituters` or `trusted-substituters`, appended to
    /// `list`, as Nix accepts them from untrusted clients: a URL matches
    /// itself or the same URL with a trailing slash. Returns a warning for
    /// each other entry.
    fn allowed_substituters(&self, value: &str, list: &mut Vec<String>) -> Vec<String> {
        let s = &self.d.config.settings;
        let allowed = |u: &str| {
            s.substituters
                .iter()
                .chain(&s.trusted_substituters)
                .any(|a| a == u)
        };
        let mut warnings = Vec::new();
        for u in value.split_whitespace() {
            if allowed(u) {
                list.push(u.to_string());
            } else if !u.ends_with('/') && allowed(&format!("{u}/")) {
                list.push(format!("{u}/"));
            } else {
                warnings.push(format!("ignoring untrusted substituter '{u}', you are not a trusted user.\nRun `man nix.conf` for more information on the `substituters` configuration option."));
            }
        }
        warnings
    }

    /// Makes the connection substitute from the client's choice, or from
    /// the daemon's substituters when the client chose none or the same.
    fn choose_substituters(&mut self, subs: ChosenSubstituters) -> Result<()> {
        let s = &self.d.config.settings;
        let urls = subs.base.unwrap_or_else(|| s.substituters.clone());
        let mut settings = s.clone();
        for (name, value) in &subs.sigs {
            settings.set(name, value)?;
        }
        if urls == s.substituters
            && settings.trusted_public_keys == s.trusted_public_keys
            && settings.require_sigs == s.require_sigs
        {
            self.chosen = None;
            return Ok(());
        }
        settings.set("substituters", &urls.join(" "))?;
        let caches = Substituters::from_settings(&settings)?;
        self.chosen = Some(self.base.with_substituters(caches));
        Ok(())
    }

    /// Applies one setting a client sends with `SetOptions`, for its
    /// connection. The build limits apply to every client. Those of a trusted
    /// client hold whatever they are, such as `sandbox` and `extra-platforms`.
    /// Returns `false` for a setting ignored because the client is untrusted.
    fn client_setting(&mut self, name: &str, value: &str) -> bool {
        let num = || value.parse::<u64>().ok();
        match name {
            "cores" => {
                if let Some(n) = num().filter(|n| *n > 0) {
                    self.opts.cores = n as usize;
                }
            }
            "timeout" | "build-timeout" => self.opts.timeout = num().unwrap_or(self.opts.timeout),
            "max-silent-time" | "build-max-silent-time" => {
                self.opts.max_silent_time = num().unwrap_or(self.opts.max_silent_time)
            }
            "experimental-features" | "extra-experimental-features" if self.trusted => {
                let f: BTreeSet<&str> = value.split_whitespace().collect();
                self.opts.ca_derivations |= f.contains("ca-derivations");
                self.opts.impure_derivations |= f.contains("impure-derivations");
                self.opts.external_builders_enabled |= f.contains("external-builders");
                self.opts.cgroups_feature |= f.contains("cgroups");
                self.opts.auto_allocate_uids_feature |= f.contains("auto-allocate-uids");
            }
            // Nix lets untrusted clients turn off remote builders.
            "builders" if value.is_empty() => self.opts.hook = None,
            // A value that is not valid is as good as none, as for Nix.
            _ if self.trusted => {
                let _ = self.opts.set(name, value);
            }
            _ => return false,
        }
        true
    }

    /// Records a realisation sent by the client. Untrusted clients need a
    /// signature by one of the daemon's trusted keys.
    fn register_drv_output(&self, r: cranix_store::realisation::Realisation) -> Result<()> {
        let s = self.store();
        if !self.trusted && !s.realisation_is_trusted(&r) {
            return Err(format!(
                "cannot register realisation '{}' because it lacks a signature by a trusted key",
                s.dir.print(&r.out_path)
            ));
        }
        if !s.is_valid(&r.out_path) {
            return Err(format!(
                "cannot register realisation '{}': its output path is not valid",
                r.id
            ));
        }
        s.register_realisation(&r)
    }

    /// Derivations (with the outputs asked for) among `targets`; opaque
    /// paths are substituted when they are missing.
    fn drvs_of(&self, targets: &[DerivedPath]) -> Result<Wanted> {
        let mut wanted = Wanted::default();
        let mut opaque = Vec::new();
        for t in targets {
            match t {
                DerivedPath::Opaque(p) => opaque.push(p.clone()),
                DerivedPath::Built { drv, outputs } => {
                    wanted.add(drv, outputs.as_ref());
                }
            }
        }
        self.substitute(&opaque)?;
        for p in &opaque {
            if !self.store().is_valid(p) {
                return Err(format!("path '{}' is not valid", self.store().dir.print(p)));
            }
            self.add_temp_root(p);
        }
        Ok(wanted)
    }

    fn realise(
        &self,
        wanted: &Wanted,
        failures: Option<Arc<Mutex<Failures>>>,
        repair: bool,
    ) -> Result<BTreeMap<StorePath, BTreeMap<String, StorePath>>> {
        let _g = self.d.gc.read().unwrap();
        let mut opts = self.build_opts();
        if repair {
            // What is missing is not built from what has to be repaired.
            opts.intact.get_or_insert_default();
        }
        opts.failures = failures;
        if !self.substitute {
            opts.substitute = false;
        }
        let res = self.store().realise_outputs(wanted, &opts)?;
        // The build trace names a derivation by the path of its resolved
        // form, as Nix does; a build keeps that derivation in the store.
        self.store()
            .register_resolved_graph(wanted.drvs().cloned(), opts.ca_derivations);
        for outs in res.values() {
            for p in outs.values() {
                self.add_temp_root(p);
            }
        }
        Ok(res)
    }

    /// Holds the known outputs of the derivations `targets` name while the
    /// operation runs, as Nix's build goal does: a client that builds the
    /// same outputs again gets them, and a collector keeps them.
    fn hold_outputs(&self, targets: &[DerivedPath]) {
        let s = self.store();
        for t in targets {
            let DerivedPath::Built { drv, .. } = t else {
                continue;
            };
            let Ok(d) = s.read_derivation(drv) else {
                continue;
            };
            for o in d.outputs.values() {
                if let Some(p) = &o.path {
                    self.base.add_temp_root(p).ok();
                }
            }
        }
    }

    fn build_targets(
        &self,
        targets: &[DerivedPath],
        repair: bool,
    ) -> Result<BTreeMap<StorePath, BTreeMap<String, StorePath>>> {
        let drvs = self.drvs_of(targets)?;
        self.realise(&drvs, None, repair)
    }

    /// Holds the outputs of `targets` with the connection (`BuildPaths`
    /// has no build result to carry them), so a collector keeps them until
    /// the client that asked for them is gone, as Nix's own hold does, even
    /// when the client took no result link of its own.
    fn add_build_results(
        &self,
        targets: &[DerivedPath],
        res: &Result<BTreeMap<StorePath, BTreeMap<String, StorePath>>>,
    ) {
        let Ok(built) = res else {
            return;
        };
        for t in targets {
            let DerivedPath::Built { drv, outputs } = t else {
                continue;
            };
            let Some(outs) = built.get(drv) else {
                continue;
            };
            for (name, p) in outs {
                if outputs.as_ref().is_none_or(|o| o.contains(name)) {
                    let _ = self.base.add_temp_root(p);
                }
            }
        }
    }

    /// The outputs of the derivation at `drv_path` that are valid, by name.
    fn present_outputs(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
    ) -> BTreeMap<String, StorePath> {
        let s = self.store();
        let mut out = BTreeMap::new();
        for (n, o) in &drv.outputs {
            let p = match &o.path {
                Some(p) => Some(p.clone()),
                None => s
                    .query_output_realisation(drv_path, n)
                    .ok()
                    .flatten()
                    .map(|r| r.out_path),
            };
            if let Some(p) = p.filter(|p| s.is_valid(p)) {
                out.insert(n.clone(), p);
            }
        }
        out
    }

    fn build_with_results(
        &self,
        targets: &[DerivedPath],
        repair: bool,
    ) -> Result<Vec<(DerivedPath, BuildResult)>> {
        let s = self.store();
        let mut before = BTreeMap::new();
        let mut present_before: BTreeMap<StorePath, BTreeMap<String, StorePath>> = BTreeMap::new();
        for t in targets {
            match t {
                DerivedPath::Built { drv, .. } => {
                    let d = s.read_derivation(drv)?;
                    let present = self.present_outputs(drv, &d);
                    present_before.insert(drv.clone(), present);
                }
                DerivedPath::Opaque(p) => {
                    before.insert(p.clone(), s.is_valid(p));
                }
            }
        }
        let failures = Arc::new(Mutex::new(Failures::default()));
        let all = self
            .drvs_of(targets)
            .and_then(|d| self.realise(&d, Some(failures.clone()), repair));
        let failures = std::mem::take(&mut *failures.lock().unwrap());
        // The message of a build that failed `wanted` outputs of `drv`. All
        // outputs are valid when only the post-build hook failed; it does not
        // concern outputs that were valid before the build.
        let failure = |drv: &StorePath,
                       d: &Derivation,
                       present: &BTreeMap<String, StorePath>,
                       wanted: &[&String]| {
            let e = failures.failed.get(drv)?;
            let missing = wanted.iter().any(|n| !present.contains_key(*n));
            let new = wanted.iter().any(|n| !present_before[drv].contains_key(*n));
            (missing || (new && present.len() == d.outputs.len())).then_some(e)
        };
        let mut cancelled = Vec::new();
        let mut out = Vec::new();
        for t in targets {
            let res = match t {
                DerivedPath::Opaque(p) if s.is_valid(p) => BuildResult::new(if before[p] {
                    BuildStatus::AlreadyValid
                } else {
                    BuildStatus::Substituted
                }),
                DerivedPath::Opaque(p) => {
                    let of_a_path = |e: &String| {
                        let mut targets = targets.iter();
                        targets.any(
                            |t| matches!(t, DerivedPath::Opaque(q) if *e == s.cannot_create(q)),
                        )
                    };
                    let msg = match all.as_ref().err() {
                        // One of several is named, and none of them is there.
                        Some(e) if of_a_path(e) => s.cannot_create(p),
                        Some(e) => e.clone(),
                        None => format!("path '{}' is not valid", s.dir.print(p)),
                    };
                    BuildResult {
                        status: BuildStatus::NoSubstituters,
                        ..BuildResult::failure(msg)
                    }
                }
                DerivedPath::Built { drv, outputs } => {
                    // Building a derivation the client names is not a matter
                    // of trust: Nix asks it of `BuildPaths` and
                    // `BuildPathsWithResults` for any client. Only
                    // `BuildDerivation`, which builds a derivation the client
                    // wrote, needs a trusted one.
                    let front = s.read_derivation(drv)?;
                    let is_floating = front.has_unknown_outputs();
                    if !front.is_impure() && is_floating && !self.opts.ca_derivations {
                        return Err("experimental Nix feature 'ca-derivations' is disabled; add '--extra-experimental-features ca-derivations' to enable it".into());
                    }
                    if front.is_impure() && !self.opts.impure_derivations {
                        return Err("experimental Nix feature 'impure-derivations' is disabled; add '--extra-experimental-features impure-derivations' to enable it".into());
                    }
                    // A derivation with no inputs is its own resolved form,
                    // which is registered only on demand; Nix keys the build
                    // trace of such a derivation by its own path.
                    let resolved = if front.input_drvs.is_empty() {
                        drv.clone()
                    } else {
                        s.register_resolved(drv, self.opts.ca_derivations)
                            .unwrap_or_else(|_| drv.clone())
                    };
                    let front_path = drv.clone();
                    let drv = &resolved;
                    let d = s.read_derivation(drv)?;
                    let mut present = self.present_outputs(drv, &d);
                    // The build registered the outputs under the
                    // derivation it built, which is this one when it is
                    // not floating.
                    for (name, p) in all.as_ref().map(|a| &a[&front_path]).into_iter().flatten() {
                        present.entry(name.clone()).or_insert_with(|| p.clone());
                    }

                    let wanted: Vec<&String> = d
                        .outputs
                        .keys()
                        .filter(|n| outputs.as_ref().is_none_or(|o| o.contains(*n)))
                        .collect();
                    let unknown = outputs.iter().flatten().any(|n| !d.outputs.contains_key(n));
                    if let (true, Err(e)) = (unknown, &all) {
                        return Err(e.clone());
                    }
                    if let Some(e) = failure(&front_path, &d, &present, &wanted) {
                        BuildResult {
                            status: BuildStatus::PermanentFailure,
                            ..BuildResult::failure(e.clone())
                        }
                    } else if wanted.iter().all(|n| present.contains_key(*n)) {
                        let built_here = wanted
                            .iter()
                            .any(|n| s.is_ultimate(&present[*n]).unwrap_or(false));
                        let had = &present_before[&front_path];
                        let status = match wanted.iter().all(|n| had.contains_key(*n)) {
                            true => BuildStatus::AlreadyValid,
                            _ if built_here => BuildStatus::Built,
                            _ => BuildStatus::Substituted,
                        };
                        let mut res = BuildResult::new(status);
                        res.times_built = (status == BuildStatus::Built) as u64;
                        if status == BuildStatus::Built {
                            // A fixed-output derivation is built as it is.
                            res.set_cpu_times(&self.opts, &front_path);
                            if drv != &front_path {
                                res.set_cpu_times(&self.opts, drv);
                            }
                        }
                        let key = drv.clone();
                        for n in wanted {
                            let id =
                                cranix_store::realisation::DrvOutput::new(key.clone(), n.clone());
                            let r = match s.query_realisation(&id)? {
                                Some(r) if r.out_path == present[n] => Realisation::from(&r),
                                _ => Realisation::for_output(key.clone(), n, present[n].clone()),
                            };
                            res.built_outputs.insert(n.clone(), r);
                        }
                        res
                    } else if let Some(msg) = failures.blocked.get(&front_path) {
                        BuildResult {
                            status: BuildStatus::DependencyFailed,
                            ..BuildResult::failure(msg.clone())
                        }
                    } else if !failures.failed.is_empty() {
                        // Another failure ended this build, or kept it from
                        // starting. As in Nix, it has no result.
                        cancelled.push(t);
                        continue;
                    } else {
                        let msg = all
                            .as_ref()
                            .err()
                            .cloned()
                            .unwrap_or_else(|| "build failed".into());
                        BuildResult {
                            status: BuildStatus::PermanentFailure,
                            ..BuildResult::failure(msg)
                        }
                    }
                }
            };
            out.push((t.clone(), res));
        }
        // The outputs wanted of the derivation that failed may be valid from
        // before. Then these results have to tell of the failure.
        if out.iter().all(|(_, r)| r.status.success())
            && let Err(e) = &all
        {
            out.extend(cancelled.into_iter().map(|t| {
                let res = BuildResult {
                    status: BuildStatus::MiscFailure,
                    ..BuildResult::failure(e.clone())
                };
                (t.clone(), res)
            }));
        }
        Ok(out)
    }

    fn build_derivation(&self, drv_path: &StorePath, drv: &Derivation) -> Result<BuildResult> {
        if !self.trusted && !drv.is_fixed_output() {
            return Err("you are not privileged to build input-addressed derivations".into());
        }
        let res = {
            let _g = self.d.gc.read().unwrap();
            let mut opts = self.build_opts();
            opts.substitute &= self.substitute;
            build_basic_result(self.store(), drv_path, drv, &opts)
        };
        for r in res.built_outputs.values() {
            self.add_temp_root(&r.out_path);
        }
        Ok(res)
    }

    /// What realising `targets` would do: the derivations it would build,
    /// the paths it would substitute (with their download and unpacked
    /// sizes), and the targets that are neither valid nor obtainable.
    fn query_missing(&self, targets: &[DerivedPath]) -> Result<Missing> {
        let mut wanted = Wanted::default();
        let mut opaque = Vec::new();
        for t in targets {
            match t {
                DerivedPath::Opaque(p) => opaque.push(p.clone()),
                DerivedPath::Built { drv, outputs } => {
                    wanted.add(drv, outputs.as_ref());
                }
            }
        }
        let mut opts = self.opts.clone();
        opts.substitute = self.substitute;
        let substitution = opts.substitution();
        self.store().query_missing(&wanted, &opaque, substitution)
    }
}

/// A `SubstitutablePathInfo`: deriver, references, download and NAR size.
fn write_substitutable(w: &mut W, sd: &StoreDir, ni: &NarInfo) -> io::Result<()> {
    proto::write_opt_path(w, sd, ni.deriver.as_ref())?;
    proto::write_paths(w, sd, &ni.references)?;
    w.write_u64(ni.file_size.unwrap_or(0))?;
    w.write_u64(ni.nar_size)
}

/// Sends build activity to a client as Nix does: an activity of type
/// `actBuild` per build with one `resBuildLogLine` result per output line.
/// Clients older than protocol 1.20 get plain `STDERR_NEXT` lines.
struct ClientLogger {
    w: Arc<Mutex<W>>,
    version: u64,
}

impl std::fmt::Debug for ClientLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ClientLogger")
    }
}

const ACT_BUILD: u64 = 105;
const LVL_INFO: u64 = 3;

impl ClientLogger {
    /// A client that went away fails its request on the next reply, so
    /// errors from log messages are left to that.
    fn send(&self, f: impl FnOnce(&mut W) -> io::Result<()>) {
        let mut w = self.w.lock().unwrap();
        let _ = f(&mut w).and_then(|()| w.flush());
    }

    fn activities(&self) -> bool {
        minor(self.version) >= 20
    }
}

impl cranix_store::build::BuildLogger for ClientLogger {
    fn start(&self, id: u64, drv_path: &str, text: &str) {
        // Fields of actBuild: derivation, machine, round, total rounds.
        self.start_activity(
            id,
            LVL_INFO,
            ACT_BUILD,
            text,
            &[drv_path.into(), "".into(), 1.into(), 1.into()],
            0,
        );
    }

    fn start_activity(
        &self,
        id: u64,
        level: u64,
        ty: u64,
        text: &str,
        fields: &[proto::Field],
        parent: u64,
    ) {
        if !self.activities() {
            if !text.is_empty() {
                self.message(&format!("{text}..."));
            }
            return;
        }
        self.send(|w| {
            w.write_u64(proto::STDERR_START_ACTIVITY)?;
            w.write_u64(id)?;
            w.write_u64(level)?;
            w.write_u64(ty)?;
            w.write_str(text)?;
            proto::write_fields(w, fields)?;
            w.write_u64(parent)
        })
    }

    fn result(&self, id: u64, ty: u64, fields: &[proto::Field]) {
        if self.activities() {
            self.send(|w| {
                w.write_u64(proto::STDERR_RESULT)?;
                w.write_u64(id)?;
                w.write_u64(ty)?;
                proto::write_fields(w, fields)
            });
        }
    }

    fn line(&self, id: u64, line: &str) {
        if !self.activities() {
            return self.send(|w| {
                w.write_u64(proto::STDERR_NEXT)?;
                w.write_str(&format!("{line}\n"))
            });
        }
        self.send(|w| {
            w.write_u64(proto::STDERR_RESULT)?;
            w.write_u64(id)?;
            w.write_u64(proto::RES_BUILD_LOG_LINE)?;
            w.write_u64(1)?;
            w.write_u64(1)?;
            w.write_str(line)
        })
    }

    fn message(&self, text: &str) {
        self.send(|w| {
            w.write_u64(proto::STDERR_NEXT)?;
            w.write_str(&format!("{text}\n"))
        });
    }

    fn stop(&self, id: u64) {
        if self.activities() {
            self.send(|w| {
                w.write_u64(proto::STDERR_STOP_ACTIVITY)?;
                w.write_u64(id)
            });
        }
    }
}

/// The parts of a connection that importing needs, borrowed apart from its
/// reader (which supplies the data).
struct ImportCtx<'d> {
    d: &'d Daemon,
    trusted: bool,
    id: u64,
    base: Arc<Store>,
}

impl ImportCtx<'_> {
    /// Imports one path received with its metadata. It has to be
    /// content-addressed or signed by a trusted key, unless a trusted
    /// client asks to skip the check or `require-sigs` is off.
    fn import(
        &self,
        info: &PathInfo,
        reg: &Registered,
        check_sigs: bool,
        nar: &mut dyn Read,
    ) -> Result<()> {
        let s = &self.base;
        let settings = &self.d.config.settings;
        let check = settings.require_sigs && (check_sigs || !self.trusted);
        if check && !info.is_trusted(&s.dir, &self.d.keys, &reg.sigs) {
            io::copy(nar, &mut io::sink()).map_err(|e| e.to_string())?;
            return Err(format!(
                "cannot add path '{}' because it lacks a signature by a trusted key",
                s.dir.print(&info.path)
            ));
        }
        s.import_from(info, reg, nar)?;
        self.d
            .temp_roots
            .lock()
            .unwrap()
            .entry(self.id)
            .or_default()
            .insert(info.path.clone());
        Ok(())
    }
}

/// Builds a derivation sent with `BuildDerivation` and describes the
/// outcome as a `BuildResult`.
pub fn build_basic_result(
    s: &Store,
    drv_path: &StorePath,
    drv: &Derivation,
    opts: &BuildOptions,
) -> BuildResult {
    let valid = s
        .output_paths(drv_path, drv)
        .is_ok_and(|o| o.values().all(|p| s.hold(p)));
    let start = now();
    let (mut res, outputs) = if valid {
        (
            BuildResult::new(BuildStatus::AlreadyValid),
            s.output_paths(drv_path, drv).unwrap_or_default(),
        )
    } else {
        match s.build_basic(drv_path, drv, opts) {
            Ok(o) => (
                BuildResult {
                    times_built: 1,
                    ..BuildResult::new(BuildStatus::Built)
                },
                o,
            ),
            Err(e) => (
                BuildResult {
                    status: BuildStatus::PermanentFailure,
                    ..BuildResult::failure(e)
                },
                BTreeMap::new(),
            ),
        }
    };
    res.start_time = start;
    res.stop_time = now();
    if res.status == BuildStatus::Built {
        res.set_cpu_times(opts, drv_path);
    }
    if res.status.success() {
        for (n, p) in &outputs {
            let id = DrvOutput::new(drv_path.clone(), n.clone());
            let r = s
                .query_realisation(&id)
                .ok()
                .flatten()
                .filter(|r| r.out_path == *p);
            let r = r
                .map(|r| Realisation::from(&r))
                .unwrap_or_else(|| Realisation::for_output(drv_path.clone(), n, p.clone()));
            res.built_outputs.insert(n.clone(), r);
        }
    }
    res
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
