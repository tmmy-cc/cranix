//! A local store: a store directory holding immutable objects, plus Nix's
//! SQLite database recording which of them are valid, their NAR hashes and
//! their references (see [`nixdb`]), so cranix and Nix share every store.
//!
//! The logical store directory (the one baked into store paths) may differ
//! from where objects physically live, so a store rooted at e.g.
//! `~/.local/share/cranix` can still compute and hold `/nix/store` paths.

pub mod activity;
pub mod binary_cache;
pub mod build;
pub mod build_users;
pub mod buildenv;
mod ca;
pub mod cancel;
pub mod cgroup;
pub mod check;
pub mod compression;
pub mod dirs;
pub mod external_builder;
pub mod failure;
pub mod fsutil;
pub mod gc_roots;
mod hooks;
pub mod http;
pub mod interrupt;
mod missing;
mod nar_import;
pub mod narinfo_cache;
pub mod nix_roots;
mod nixdb;
pub mod optimise;
mod output_checks;
pub mod pipe;
pub mod policy;
pub mod realisation;
pub mod refs;
pub mod registry;
mod repair;
pub mod retry;
pub mod runtime_roots;
pub mod s3;
pub mod sandbox;
pub mod select;
pub mod settings;
pub mod signer;
pub mod sources;
pub mod ssh;
mod store_source;
pub mod substitute;
pub mod transfer;
pub mod unpack_channel;
pub mod upload;
pub mod wanted;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::narinfo::ca_matches_path;
use cranix_core::signing::{PublicKey, fingerprint, verify_any};
use cranix_core::{Derivation, DrvHash, FileIngestion, StoreDir, StorePath, nar};

pub use fsutil::{canonicalise, copy_new};
pub use missing::Missing;
pub use nar_import::wrong_address;

/// What checking a valid path found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// All as recorded.
    Intact,
    /// The files of the path are gone.
    Missing,
    /// The contents hash to something else than recorded.
    Modified { expected: Hash, got: Hash },
    /// The contents are as recorded, but not those of the content address.
    Misaddressed(String),
    /// The contents could not be read.
    Unreadable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathInfo {
    pub path: StorePath,
    pub nar_hash: Hash,
    pub nar_size: u64,
    pub references: BTreeSet<StorePath>,
    pub deriver: Option<StorePath>,
    pub ca: Option<String>,
}

impl PathInfo {
    /// Whether the path can be trusted with the signatures `sigs`: one is
    /// by one of `keys`, or its name is derived from its content address.
    pub fn is_trusted(&self, dir: &StoreDir, keys: &[PublicKey], sigs: &[String]) -> bool {
        let ca = self.ca.as_deref();
        ca.is_some_and(|ca| ca_matches_path(dir, &self.path, ca, &self.references))
            || fingerprint(
                dir,
                &self.path,
                &self.nar_hash,
                self.nar_size,
                &self.references,
            )
            .is_ok_and(|fp| verify_any(keys, fp.as_bytes(), sigs))
    }
}

/// What a store records of a valid path besides its [`PathInfo`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registered {
    /// In seconds since the epoch, 0 when it is not known.
    pub time: u64,
    pub ultimate: bool,
    pub sigs: Vec<String>,
}

#[derive(Debug)]
pub struct Store {
    pub dir: StoreDir,
    real: PathBuf,
    state: PathBuf,
    /// Serialises this process's builds against its own collector, which
    /// takes no notice of this process's temporary roots. Other processes
    /// are kept apart by theirs.
    gc_excl: Arc<std::sync::RwLock<()>>,
    /// Binary caches consulted for missing paths; none by default.
    subst: Arc<substitute::Substituters>,
    /// `hashDerivationModulo` of `.drv` files, which content-addressed
    /// builds need to name realisations.
    /// The hash modulo of each derivation, by its path and the store
    /// directory it is printed with: the hash covers the derivation's
    /// output paths, so the same `.drv` hashes differently in another
    /// store, as chroot stores of a test are.
    drv_hashes: Arc<Mutex<HashMap<(StoreDir, StorePath), DrvHash>>>,
    /// `secret-key-files`: keys that sign the realisations registered here.
    signing_keys: SigningKeys,
    /// Nix's GC roots, honoured as well for the system store.
    nix_gcroots: Option<PathBuf>,
    /// Nix's database, `var/nix/db` beside the store directory.
    nix: NixRef,
    /// `use-roots-daemon`: runtime roots come from `nix store
    /// roots-daemon`, when the `local-overlay-store` feature (the value)
    /// is enabled.
    use_roots_daemon: Option<bool>,
    /// `ignore-gc-delete-failure`: a collection leaves the paths that it
    /// cannot delete.
    ignore_delete_failure: bool,
    /// How long a collection leaves the temporary objects of others alone.
    temporary_age: std::time::Duration,
    /// Derivations by the path of their resolved form, for the keys of
    /// realisations.
    pub(crate) resolved: Arc<Mutex<HashMap<StorePath, (Derivation, StorePath)>>>,
    /// For tests: the collector ignores the temporary roots this process
    /// registers, which would otherwise keep what a test collects alive.
    unrestrained_gc: bool,
    policy: Arc<Mutex<policy::Policy>>,
    auto_gc: Arc<policy::AutoGc>,
    /// Whose temporary roots this handle adds; those of the process if
    /// nobody's.
    holder: Option<Arc<nixdb::Holder>>,
    /// See [`Store::stand_alone`].
    alone: bool,
}

/// Roots a path in the store of the host.
type HostRoots = Box<dyn Fn(&StorePath) + Send + Sync>;
static HOST_ROOTS: std::sync::OnceLock<HostRoots> = std::sync::OnceLock::new();

/// Lets `root` keep the paths that are read from the store of the host, which
/// a chroot store has no roots in. The first one stays.
pub fn set_host_roots(root: impl Fn(&StorePath) + Send + Sync + 'static) {
    let _ = HOST_ROOTS.set(Box::new(root));
}

/// The Nix database of a store. The handle the database itself keeps on its
/// store holds it weakly: a strong reference both ways would keep every
/// database, with its locks and descriptors, until the process ends.
#[derive(Debug)]
enum NixRef {
    Owned(Arc<nixdb::NixDb>),
    Borrowed(std::sync::Weak<nixdb::NixDb>),
}

/// Secret keys, printed by their names only.
#[derive(Clone, Default)]
pub(crate) struct SigningKeys(pub(crate) Vec<cranix_core::signing::SignerRef>);

impl std::fmt::Debug for SigningKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|k| k.key_name().to_string()))
            .finish()
    }
}

pub(crate) fn flock(f: &fs::File, op: i32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: flock only reads the descriptor, which `f` keeps open.
    if unsafe { libc::flock(f.as_raw_fd(), op) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub type Result<T> = std::result::Result<T, String>;

const TEMPORARY_AGE: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Keeps other writers of the store object at `real` out, in this process
/// and in others, as Nix does with `<path>.lock`. A writer checks again
/// that the path is invalid once it holds this: replacing a valid path
/// takes it away from its readers.
///
/// A thread that holds the output lock already, as a build does that copies
/// an output back from a remote builder, takes no in-process lock: another
/// writer holds that one while it waits for the output lock, and the two
/// would wait for each other.
pub(crate) fn lock_for_writing(
    real: &Path,
) -> Result<(Option<nar_import::PathLock>, build::OutputLock)> {
    let path = (!build::holds_output_lock(real))
        .then(|| nar_import::PathLock::take(real.to_string_lossy().into_owned()));
    Ok((path, build::OutputLock::take(real)?))
}

fn io_err(ctx: impl std::fmt::Display) -> impl FnOnce(io::Error) -> String {
    move |e| format!("{ctx}: {e}")
}

/// NixOS mounts the store read-only, as Nix expects. Like Nix, root
/// remounts it read-write in a mount namespace of its own: the threads this
/// one starts from here on write to it, and the rest of the system keeps the
/// read-only mount.
#[cfg(target_os = "linux")]
fn make_store_writable(real: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    let Ok(c) = std::ffi::CString::new(real.as_os_str().as_bytes()) else {
        return Ok(());
    };
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is NUL-terminated and `st` is a valid out-pointer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 || st.f_flag & libc::ST_RDONLY == 0 {
        return Ok(());
    }
    // SAFETY: unshare and mount take no pointers but `c` and static strings.
    unsafe {
        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            return Err(format!(
                "setting up a mount namespace: {}",
                io::Error::last_os_error()
            ));
        }
        let none = c"none";
        if libc::mount(
            std::ptr::null(),
            c.as_ptr(),
            none.as_ptr(),
            libc::MS_REMOUNT | libc::MS_BIND,
            std::ptr::null(),
        ) != 0
        {
            return Err(format!(
                "remounting '{}' writable: {}",
                real.display(),
                io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// The state directory of the store in `/nix` that `NIX_STATE_DIR` names.
pub fn nix_state_dir() -> Option<PathBuf> {
    std::env::var_os("NIX_STATE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The store directory that `NIX_STORE_DIR` names.
fn nix_store_dir() -> Option<PathBuf> {
    std::env::var_os("NIX_STORE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// The directory that `NIX_STORE_DIR` names, or else `/nix/store`.
pub fn named_store_dir() -> StoreDir {
    nix_store_dir().map_or_else(StoreDir::default, |d| {
        StoreDir::new(d.to_string_lossy().into_owned())
    })
}

/// Whether this user may write to `dir`, or create it.
fn writable(dir: &Path) -> bool {
    let existing = dir.ancestors().find(|d| d.exists());
    existing.is_some_and(|d| {
        CString::new(d.as_os_str().as_encoded_bytes()).is_ok_and(|d| {
            // SAFETY: `d` is a C string.
            unsafe { libc::access(d.as_ptr(), libc::W_OK) == 0 }
        })
    })
}

/// Where cranix keeps its own files of a store: `var`, or a directory in the
/// state directory that `NIX_STATE_DIR` names if this user cannot write to
/// `var`.
fn own_state(var: PathBuf) -> PathBuf {
    match nix_state_dir() {
        Some(state) if !writable(&var) => state.join("cranix"),
        _ => var,
    }
}

/// How a tree gets into the store.
#[derive(Clone, Copy, PartialEq)]
enum How {
    Copy(FileIngestion),
    Move,
}

/// What is known of the source tree `path`.
fn source_info(path: StorePath, nar_hash: Hash, nar_size: u64) -> PathInfo {
    PathInfo {
        path,
        ca: Some(format!("fixed:r:sha256:{}", nar_hash.to_nix32())),
        nar_hash,
        nar_size,
        references: BTreeSet::new(),
        deriver: None,
    }
}

impl Store {
    /// Opens (creating if needed) a store whose objects live in `real` and
    /// whose metadata lives in `state`.
    pub fn open(dir: StoreDir, real: PathBuf, state: PathBuf) -> Result<Store> {
        // Nix keeps its state in `var/nix` beside the store directory:
        // `/nix/var/nix` for `/nix/store`, `<root>/nix/var/nix` for a
        // chroot store.
        let top = real
            .parent()
            .ok_or_else(|| format!("store directory '{}' has no parent", real.display()))?
            .to_path_buf();
        Store::open_with_nix_state(dir, real, state, &top.join("var/nix"))
    }

    /// [`Self::open`], with Nix's state (its database, the collector's
    /// roots and its temporary roots) in `nix_state`: a chroot store reads
    /// the database of the store it lies in.
    fn open_with_nix_state(
        dir: StoreDir,
        real: PathBuf,
        state: PathBuf,
        nix_state: &Path,
    ) -> Result<Store> {
        Store::prepare(&real, &state)?;
        Store::attach_with_nix_state(dir, real, state, nix_state)
    }

    /// Creates the directories of a store without taking its lock.
    pub fn prepare(real: &Path, state: &Path) -> Result<()> {
        #[cfg(target_os = "linux")]
        make_store_writable(real)?;
        for d in [real, &state.join("gcroots"), &state.join("log")] {
            fs::create_dir_all(d).map_err(io_err(format!("creating '{}'", d.display())))?;
        }
        Ok(())
    }

    /// Opens a store whose directories [`prepare`](Self::prepare) made, and
    /// holds a shared lock on it until it closes.
    pub fn attach(dir: StoreDir, real: PathBuf, state: PathBuf) -> Result<Store> {
        // Nix keeps its state in `var/nix` beside the store directory:
        // `/nix/var/nix` for `/nix/store`, `<root>/nix/var/nix` for a
        // chroot store.
        let top = real
            .parent()
            .ok_or_else(|| format!("store directory '{}' has no parent", real.display()))?
            .to_path_buf();
        Store::attach_with_nix_state(dir, real, state, &top.join("var/nix"))
    }

    /// [`Self::attach`], with Nix's state in `nix_state`, which a chroot
    /// store takes from the store it lies in.
    fn attach_with_nix_state(
        dir: StoreDir,
        real: PathBuf,
        state: PathBuf,
        nix_state: &Path,
    ) -> Result<Store> {
        let nix = nixdb::NixDb::open(nix_state, &dir)?;
        let nix_gcroots = Some(nix.state().join("gcroots"));
        let nix = Arc::new(nix);
        let store = Store {
            dir,
            real,
            state,
            gc_excl: Arc::new(std::sync::RwLock::new(())),
            subst: Default::default(),
            drv_hashes: Default::default(),
            signing_keys: SigningKeys::default(),
            nix_gcroots,
            nix: NixRef::Owned(Arc::clone(&nix)),
            use_roots_daemon: None,
            ignore_delete_failure: false,
            temporary_age: TEMPORARY_AGE,
            resolved: Default::default(),
            unrestrained_gc: false,
            alone: false,
            policy: Default::default(),
            auto_gc: Default::default(),
            holder: None,
        };
        nix.attach(&store);
        Ok(store)
    }

    /// Holds off this process's collector for as long as the guard lives, so
    /// a build's paths cannot be removed between registering them and
    /// returning. Those of other processes read the temporary roots.
    pub(crate) fn gc_shared(&self) -> std::sync::RwLockReadGuard<'_, ()> {
        self.gc_excl
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The database. A borrowed reference is only followed while the
    /// database it names is in use, as the handle kept by that database, or
    /// a host database read beside it, is.
    pub(crate) fn nix(&self) -> Arc<nixdb::NixDb> {
        match &self.nix {
            NixRef::Owned(n) => Arc::clone(n),
            NixRef::Borrowed(w) => w.upgrade().expect("the database outlives its own handle"),
        }
    }

    /// [`Self::handle`] for the database to keep: it does not own it.
    pub(crate) fn borrowed_handle(&self) -> Store {
        let mut h = self.handle();
        h.nix = NixRef::Borrowed(Arc::downgrade(&self.nix()));
        h.holder = None;
        h
    }

    /// A handle on the same store whose temporary roots end with it and the
    /// handles made from it.
    pub fn holding(&self) -> Store {
        Store {
            subst: Arc::clone(&self.subst),
            holder: Some(Arc::new(nixdb::Holder::new(self.nix()))),
            ..self.handle()
        }
    }

    /// A handle on the same store: what signing keys, substituters and the
    /// databases are shared through.
    pub(crate) fn handle(&self) -> Store {
        Store {
            dir: self.dir.clone(),
            real: self.real.clone(),
            state: self.state.clone(),
            gc_excl: Arc::clone(&self.gc_excl),
            subst: Default::default(),
            drv_hashes: Arc::clone(&self.drv_hashes),
            signing_keys: self.signing_keys.clone(),
            nix_gcroots: self.nix_gcroots.clone(),
            nix: NixRef::Owned(self.nix()),
            use_roots_daemon: self.use_roots_daemon,
            ignore_delete_failure: self.ignore_delete_failure,
            temporary_age: self.temporary_age,
            resolved: Arc::clone(&self.resolved),
            unrestrained_gc: self.unrestrained_gc,
            policy: Arc::clone(&self.policy),
            auto_gc: Arc::clone(&self.auto_gc),
            holder: self.holder.clone(),
            alone: self.alone,
        }
    }

    /// The store whose build trace is the one of the store at `dir`, read
    /// without Nix's big lock: for a daemon's store, which only root opens.
    /// `None` unless that store keeps a build trace that can be read.
    pub fn trace_store(dir: &StoreDir) -> Result<Option<Store>> {
        nixdb::NixDb::trace_store(dir)
    }

    /// A store whose metadata comes from `db`, in `state`, for reading a
    /// trace that a store elsewhere keeps.
    pub(crate) fn with_nix_database(dir: StoreDir, state: PathBuf, db: nixdb::NixDb) -> Store {
        let db = Arc::new(db);
        let store = Store {
            dir,
            real: std::env::temp_dir(),
            state,
            gc_excl: Arc::new(std::sync::RwLock::new(())),
            subst: Default::default(),
            drv_hashes: Default::default(),
            signing_keys: SigningKeys::default(),
            nix_gcroots: Some(db.state().join("gcroots")),
            nix: NixRef::Owned(Arc::clone(&db)),
            use_roots_daemon: None,
            ignore_delete_failure: false,
            temporary_age: TEMPORARY_AGE,
            resolved: Default::default(),
            unrestrained_gc: false,
            alone: false,
            policy: Default::default(),
            auto_gc: Default::default(),
            holder: None,
        };
        db.attach(&store);
        store
    }

    pub fn set_ignore_delete_failure(&mut self, on: bool) {
        self.ignore_delete_failure = on;
    }

    /// For tests: a collection removes abandoned temporary objects of this
    /// age.
    #[doc(hidden)]
    pub fn set_temporary_age(&mut self, age: std::time::Duration) {
        self.temporary_age = age;
    }

    /// A handle whose garbage collections ignore this process's temporary
    /// roots: for tests that collect what they have just registered.
    #[doc(hidden)]
    pub fn with_unrestrained_gc(&self) -> Store {
        Store {
            unrestrained_gc: true,
            ..self.handle()
        }
    }

    /// A store where the logical and physical directories coincide; this is
    /// the layout in which derivations can be built.
    pub fn open_at(root: &Path) -> Result<Store> {
        if let Some(real) = nix_store_dir().filter(|_| root == Path::new("/nix")) {
            return Store::open_named(&real);
        }
        let real = root.join("store");
        fs::create_dir_all(&real).map_err(io_err(format!("creating '{}'", real.display())))?;
        let real = real
            .canonicalize()
            .map_err(io_err("resolving store directory"))?;
        let dir = StoreDir::new(real.to_string_lossy().into_owned());
        // Nix's state of the system store can be elsewhere.
        match nix_state_dir() {
            Some(s) if dir == StoreDir::default() => {
                Store::open_with_nix_state(dir, real, own_state(root.join("var")), &s)
            }
            _ => Store::open(dir, real, root.join("var")),
        }
    }

    /// The store of this machine: `/nix/store`, or the directory that
    /// `NIX_STORE_DIR` names.
    pub fn open_system() -> Result<Store> {
        Store::open_at(Path::new("/nix"))
    }

    /// The store in `real`, which `NIX_STORE_DIR` names.
    fn open_named(real: &Path) -> Result<Store> {
        fs::create_dir_all(real).map_err(io_err(format!("creating '{}'", real.display())))?;
        let real = real
            .canonicalize()
            .map_err(io_err("resolving store directory"))?;
        let dir = StoreDir::new(real.to_string_lossy().into_owned());
        let var = real.parent().unwrap_or(&real).join("var");
        let state = nix_state_dir().unwrap_or_else(|| PathBuf::from("/nix/var/nix"));
        Store::open_with_nix_state(dir, real, own_state(var), &state)
    }

    /// The store of Nix's URL `local?root=…&real=…&state=…`: `/nix/store`,
    /// or the directory that `NIX_STORE_DIR` names, kept in `real` or below `root`, with Nix's state in `state`.
    pub fn open_local(
        root: Option<&Path>,
        dir: Option<&Path>,
        real: Option<&Path>,
        state: Option<&Path>,
    ) -> Result<Store> {
        let named = nix_store_dir();
        if (dir, real, state) == (None, None, None) {
            match root {
                Some(root) if named.is_none() => return Store::open_chroot(root),
                None => return Store::open_system(),
                Some(_) => {}
            }
        }
        let dir = dir.or(named.as_deref()).unwrap_or(Path::new("/nix/store"));
        if !dir.is_absolute() {
            return Err(format!(
                "the store directory '{}' is not an absolute path",
                dir.display()
            ));
        }
        let top = root.unwrap_or(Path::new("/")).join("nix");
        let real = match (real, root) {
            (Some(real), _) => real.to_path_buf(),
            // A chroot store has its objects there for every `store`.
            (None, Some(_)) => top.join("store"),
            (None, None) => dir.to_path_buf(),
        };
        let env = || nix_state_dir().filter(|_| root.is_none());
        let given = state.map(Path::to_path_buf).or_else(env);
        let state = given.unwrap_or_else(|| top.join("var/nix"));
        // URLs without a root have the files of cranix in one place for each
        // state directory. A store that is opened by its directory has them
        // elsewhere; the lock and the temporary roots of Nix, which both
        // take, hold off a collection there.
        let var = match (root, state.strip_prefix("/nix/var/nix")) {
            (Some(_), _) => top.join("var/cranix"),
            (None, Ok(rest)) if rest.as_os_str().is_empty() => top.join("var"),
            (None, _) if state.ends_with("nix/var/nix") => state.with_file_name("cranix"),
            (None, _) => state.join("cranix"),
        };
        let dir = StoreDir::new(dir.to_string_lossy().into_owned());
        Store::open_with_nix_state(dir, real, var, &state)
    }

    /// Keeps `/nix/store` as the logical directory and stores objects below
    /// `root/nix/store`, like Nix's chroot stores.
    pub fn open_chroot(root: &Path) -> Result<Store> {
        let dir = StoreDir::default();
        let real = root.join(dir.as_str().trim_start_matches('/'));
        Store::open(dir, real, root.join("nix/var/cranix"))
    }

    /// Whether the objects are kept in another directory than the one that
    /// their paths name, as in a chroot store.
    pub fn is_relocated(&self) -> bool {
        Path::new(self.dir.as_str()) != self.real
    }

    /// Has a relocated store keep every object it needs itself, as one that
    /// builds has to. Without this, objects of the host's store at the same
    /// location count as present: the store of an evaluation, whose results
    /// go to a daemon, need not copy them.
    pub fn stand_alone(&mut self) {
        self.alone = true;
    }

    /// Whether objects that only the host's store has count as present.
    pub fn shares_host(&self) -> bool {
        self.is_relocated() && !self.alone
    }

    /// Whether builders can run on this store. In a relocated one they need
    /// a sandbox that shows them the objects at their paths, which Linux has.
    pub fn can_build(&self) -> bool {
        cfg!(target_os = "linux") || !self.is_relocated()
    }

    pub fn state_dir(&self) -> &Path {
        &self.state
    }

    /// Gives what root created below the store's `var` directory to that
    /// directory's owner, when that is not root. The nixpkgs module hands
    /// `/nix/var` to an unprivileged daemon user with systemd-tmpfiles,
    /// which may run before `nix-store --load-db` registers the system as
    /// root at boot; the daemon could not open the lock and the database
    /// root created after it.
    pub fn give_var_to_its_owner(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return Ok(());
        }
        let Some(var) = self.real.parent().map(|t| t.join("var")) else {
            return Ok(());
        };
        let Ok(top) = fs::symlink_metadata(&var) else {
            return Ok(());
        };
        if top.uid() == 0 {
            return Ok(());
        }
        let (uid, gid) = (top.uid(), top.gid());
        let mut todo = vec![var];
        while let Some(dir) = todo.pop() {
            let entries =
                fs::read_dir(&dir).map_err(io_err(format!("reading '{}'", dir.display())))?;
            for e in entries {
                let e = e.map_err(io_err(format!("reading '{}'", dir.display())))?;
                let p = e.path();
                let m = fs::symlink_metadata(&p)
                    .map_err(io_err(format!("reading '{}'", p.display())))?;
                if m.uid() == 0 {
                    std::os::unix::fs::lchown(&p, Some(uid), Some(gid))
                        .map_err(io_err(format!("changing the owner of '{}'", p.display())))?;
                }
                if m.is_dir() {
                    todo.push(p);
                }
            }
        }
        Ok(())
    }

    /// The directory the store's objects are in on this machine.
    pub fn real_dir(&self) -> &Path {
        &self.real
    }

    pub fn real_path(&self, p: &StorePath) -> PathBuf {
        self.real.join(p.base_name())
    }

    /// Maps a logical path to where it can be read on this machine. Paths
    /// under the store directory are looked up in this store first, then in
    /// the host's store at the same location.
    pub fn resolve(&self, logical: &str) -> PathBuf {
        if let Some(rest) = logical
            .strip_prefix(self.dir.as_str())
            .and_then(|r| r.strip_prefix('/'))
        {
            if self.real.as_os_str() == self.dir.as_str() {
                return PathBuf::from(logical);
            }
            let candidate = self.real.join(rest);
            if candidate.symlink_metadata().is_ok() {
                return candidate;
            }
        }
        PathBuf::from(logical)
    }

    /// [`Store::resolve`] of the store path `p`.
    pub fn readable_path(&self, p: &StorePath) -> PathBuf {
        self.resolve(&self.dir.print(p))
    }

    /// The state directory of Nix (`…/var/nix`).
    pub fn nix_state_dir(&self) -> Option<PathBuf> {
        Some(self.nix().state().to_path_buf())
    }

    pub fn is_valid(&self, p: &StorePath) -> bool {
        self.nix().is_valid(p).unwrap_or(false)
    }

    /// Whether `p` can be read: it is valid here, or in the store of the host
    /// at the same location. What a failed build left of `p` in this store
    /// is not registered, and does not count.
    pub fn is_readable(&self, p: &StorePath) -> bool {
        let there = self.readable_path(p);
        self.is_valid(p) || self.shares_host() && there != self.real_path(p) && there.exists()
    }

    /// Keeps `p` from being collected by Nix while this handle lives,
    /// before it is created or used.
    pub fn add_temp_root(&self, p: &StorePath) -> Result<()> {
        self.add_temp_roots([p])
    }

    /// [`Store::add_temp_root`] for all of `paths` at once.
    pub fn add_temp_roots<'a>(&self, paths: impl IntoIterator<Item = &'a StorePath>) -> Result<()> {
        self.nix().add_temp_roots(paths, self.holder.as_deref())
    }

    /// Whether `p` is valid, and stays so while this process lives. The
    /// store of the host keeps it if it is only there.
    pub fn hold(&self, p: &StorePath) -> bool {
        // Somebody who may only read the store cannot root anything.
        let _ = self.add_temp_root(p);
        let valid = self.is_valid(p);
        if !valid
            && let Some(root) = HOST_ROOTS.get()
            && self.is_readable(p)
        {
            root(p);
        }
        valid
    }

    /// Undoes [`Store::add_temp_root`] for every path, once nothing in
    /// this process works on them.
    pub fn release_temp_roots(&self) -> Result<()> {
        self.nix().release_temp_roots()
    }

    pub fn query_info(&self, p: &StorePath) -> Result<Option<PathInfo>> {
        Ok(self.nix().query(p)?.map(|r| r.info))
    }

    /// The paths that `p` refers to, none if it is not valid.
    pub fn references(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        self.nix().references(p)
    }

    /// The valid path whose name starts with `hash_part`.
    pub fn path_from_hash_part(&self, hash_part: &str) -> Result<Option<StorePath>> {
        self.nix().path_from_hash_part(hash_part)
    }

    /// The references of the valid path `p`, which a chroot store may read
    /// from the host's store.
    pub fn references_here_or_on_host(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        if let Some(info) = self.query_info(p)? {
            return Ok(info.references);
        }
        if !self.shares_host() {
            return Ok(BTreeSet::new());
        }
        let row = match self.host_database()? {
            Some(host) => host.query(p)?,
            None => None,
        };
        Ok(row.map(|r| r.info.references).unwrap_or_default())
    }

    /// The Nix database of the host's store at the location of this one.
    fn host_database(&self) -> Result<Option<nixdb::NixDb>> {
        let Some(top) = Path::new(self.dir.as_str()).parent() else {
            return Ok(None);
        };
        let state = top.join("var/nix");
        let schema = state.join("db/schema");
        if !schema
            .try_exists()
            .map_err(io_err(format!("reading '{}'", schema.display())))?
        {
            return Ok(None);
        }
        let host = nixdb::NixDb::open_read_only(&state, &self.dir)?;
        host.attach(self);
        Ok(Some(host))
    }

    pub fn register(&self, info: &PathInfo) -> Result<()> {
        self.register_as(info, &Registered::default())
    }

    /// [`Store::register`] for an output built here, which is `ultimate`.
    pub(crate) fn register_built(&self, info: &PathInfo) -> Result<()> {
        let reg = Registered {
            ultimate: true,
            ..Registered::default()
        };
        self.register_as(info, &reg)
    }

    /// [`Store::register`] with what another store recorded of the path. A
    /// derivation is checked, also one that a build made: what it names as
    /// its outputs is what building it registers.
    pub(crate) fn register_as(&self, info: &PathInfo, reg: &Registered) -> Result<()> {
        if info.path.is_derivation() {
            let text = nar_import::read_file(&self.real_path(&info.path), &info.path)?;
            self.check_output_paths(&info.path, &text)?;
        }
        self.register_checked(info, reg)
    }

    /// [`Store::register_as`] for a path whose contents have been checked.
    pub(crate) fn register_checked(&self, info: &PathInfo, reg: &Registered) -> Result<()> {
        self.add_temp_root(&info.path)?;
        self.import_host_references(info)?;
        self.before_registering(&info.path);
        fsutil::sync_path(&self.real_path(&info.path))?;
        self.nix()
            // As Nix: only a derivation's own outputs are listed, under its
            // own id. Registering an output would otherwise claim it is a
            // derivation producing its deriver's outputs.
            .register(info, reg, &self.drv_outputs(&info.path))
    }

    /// A chroot store reads the objects it lacks from the host's store at
    /// the same location (see [`Store::resolve`]), so a path here may refer
    /// to a path only the host has, as a derivation that names a host path
    /// with `builtins.storePath` does when a daemon client evaluates it.
    /// Such references, with their closures, are registered here from the
    /// host's Nix database first.
    fn import_host_references(&self, info: &PathInfo) -> Result<()> {
        if !self.shares_host() {
            return Ok(());
        }
        let missing: Vec<StorePath> = info
            .references
            .iter()
            .filter(|r| **r != info.path && !self.hold(r))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let Some(host) = self.host_database()? else {
            return Ok(());
        };
        let mut done = BTreeSet::new();
        for root in missing {
            let mut stack = vec![(root, false)];
            while let Some((p, expanded)) = stack.pop() {
                if done.contains(&p) || self.hold(&p) {
                    continue;
                }
                let Some(row) = host.query(&p)? else {
                    continue;
                };
                if expanded {
                    let reg = Registered {
                        sigs: row.sigs,
                        ..Registered::default()
                    };
                    self.nix().register(&row.info, &reg, &Default::default())?;
                    done.insert(p);
                    continue;
                }
                let refs: Vec<StorePath> = row
                    .info
                    .references
                    .iter()
                    .filter(|r| **r != p)
                    .cloned()
                    .collect();
                stack.push((p, true));
                for r in refs {
                    stack.push((r, false));
                }
            }
        }
        Ok(())
    }

    /// The output paths of derivation `p`, which Nix lists in
    /// `DerivationOutputs`.
    pub(crate) fn output_of_derivation(
        store: Option<&Store>,
        p: &StorePath,
    ) -> Vec<(String, StorePath)> {
        store
            .map(|s| s.drv_outputs(p))
            .unwrap_or_default()
            .into_iter()
            .collect()
    }

    /// The output paths of `p` when it is a `.drv` file, which Nix lists in
    /// `DerivationOutputs`.
    fn drv_outputs(&self, p: &StorePath) -> std::collections::BTreeMap<String, StorePath> {
        let of = |d: &StorePath| {
            let Some(name) = d.name().strip_suffix(".drv") else {
                return Default::default();
            };
            let Ok(text) = fs::read_to_string(self.real_path(d)) else {
                return Default::default();
            };
            let Ok(drv) = cranix_core::Derivation::parse(&self.dir, name, &text) else {
                return Default::default();
            };
            drv.outputs
                .into_iter()
                .filter_map(|(n, o)| Some((n, o.path?)))
                .collect()
        };
        of(p)
    }

    /// Forgets that `p` is valid.
    fn unregister(&self, p: &StorePath) -> Result<()> {
        self.nix().unregister(p)
    }

    /// The store path tree `p` lies in, when it is a registered one, with
    /// the path relative to it. Nix 2.35 hashes fetched sources without
    /// copying them, so a path in the store may only be registered, and a
    /// link to it, which the evaluator makes, stands for the tree.
    fn tree_root(&self, p: &Path) -> Option<(StorePath, String)> {
        let dir = self.dir.as_str().trim_end_matches('/');
        // A logical path names the tree even when only registered; a link
        // into the store's real location names the tree it points at.
        let logical = p.to_string_lossy().into_owned();
        let real = self.real.to_string_lossy().into_owned();
        let mut p = match Self::store_rest(&logical, dir, &real) {
            Some(_) => logical,
            None => std::fs::canonicalize(p)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(logical),
        };
        loop {
            let rest = Self::store_rest(&p, dir, &real)?;
            let base = rest.split('/').next().unwrap_or("");
            if let Ok(sp) = StorePath::from_base_name(base)
                && self.query_info(&sp).ok().flatten().is_some()
            {
                let sub = rest[base.len()..].trim_start_matches('/').to_string();
                return Some((sp, sub));
            }
            let i = p.rfind('/')?;
            if i <= dir.len() {
                return None;
            }
            p.truncate(i);
        }
    }

    /// The path below the store directory of `s`, whether it is the
    /// cookbook's or the store's real location.
    fn store_rest<'a>(s: &'a str, dir: &str, real: &str) -> Option<&'a str> {
        s.strip_prefix(&format!("{dir}/"))
            .or_else(|| s.strip_prefix(&format!("{real}/")))
    }

    /// Registers `p` as a copy of a tree that is not in the store, with
    /// the hash and size already computed for it. Nix 2.35 hashes fetched
    /// sources without copying them, so the tree may only be registered.
    pub fn register_missing_tree(
        &self,
        p: &StorePath,
        nar_hash: Hash,
        nar_size: u64,
    ) -> Result<StorePath> {
        self.add_temp_root(p)?;
        if self.is_valid(p) {
            return Ok(p.clone());
        }
        self.register(&source_info(p.clone(), nar_hash, nar_size))?;
        Ok(p.clone())
    }

    pub fn nar_hash(path: &Path) -> Result<(Hash, u64)> {
        let mut sink = HashSink::new(HashAlgo::Sha256);
        nar::dump(path, &mut sink).map_err(io_err(format!("archiving '{}'", path.display())))?;
        Ok(sink.finish())
    }

    /// Adds a text object (`builtins.toFile`, `.drv` files).
    /// Derivations are taken as they are: the evaluator has computed their
    /// outputs. One that comes from a client goes through
    /// [`Store::check_output_paths`] first.
    pub fn add_text(
        &self,
        name: &str,
        contents: &[u8],
        refs: &BTreeSet<StorePath>,
    ) -> Result<StorePath> {
        let p = self
            .dir
            .make_text_path(name, &Hash::sha256(contents), refs)?;
        self.add_temp_root(&p)?;
        if self.is_valid(&p) {
            return Ok(p);
        }
        let real = self.real_path(&p);
        let _lock = lock_for_writing(&real)?;
        if self.is_valid(&p) {
            return Ok(p);
        }
        fsutil::remove_all(&real)?;
        fsutil::write_atomic(&real, contents)?;
        canonicalise(&real)?;
        let mut sink = HashSink::new(HashAlgo::Sha256);
        nar::dump_bytes(contents, false, &mut sink).map_err(|e| e.to_string())?;
        let (nar_hash, nar_size) = sink.finish();
        let info = PathInfo {
            path: p.clone(),
            nar_hash,
            nar_size,
            references: refs.clone(),
            deriver: None,
            ca: Some(format!("text:sha256:{}", Hash::sha256(contents).to_nix32())),
        };
        self.register_checked(&info, &Registered::default())?;
        Ok(p)
    }

    /// Computes the store path `src` would get when added recursively,
    /// honouring `filter`, without copying anything.
    pub fn compute_path(
        &self,
        src: &Path,
        name: &str,
        filter: Option<nar::Filter<'_>>,
    ) -> Result<(StorePath, Hash, u64)> {
        self.compute_path_with_references(src, name, filter, &BTreeSet::new())
    }

    fn compute_path_with_references(
        &self,
        src: &Path,
        name: &str,
        filter: Option<nar::Filter<'_>>,
        refs: &BTreeSet<StorePath>,
    ) -> Result<(StorePath, Hash, u64)> {
        // A link to a store path is hashed as the tree `src` names: its
        // NAR is the NAR of that tree, and the tree may not be there (Nix
        // 2.35 hashes fetched sources without copying them).
        if let Some((root, sub)) = self.tree_root(src) {
            let info = self
                .query_info(&root)?
                .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(&root)))?;
            // Nix hashes the tree as it is fetched, so the hash comes from
            // the narinfo of the path, wherever the contents are. A filter
            // leaves entries out, so it needs an archive of its own.
            let (nar_hash, nar_size) = if sub.is_empty() && filter.is_none() {
                (info.nar_hash, info.nar_size)
            } else {
                // An entry or a filtered copy of the tree is archived as
                // usual.
                let mut sink = HashSink::new(HashAlgo::Sha256);
                nar::dump_filtered(src, &mut sink, filter)
                    .map_err(io_err(format!("archiving '{}'", src.display())))?;
                sink.finish()
            };
            let p = self.dir.make_fixed_output_path(
                FileIngestion::Recursive,
                &nar_hash,
                name,
                refs,
                false,
            )?;
            return Ok((p, nar_hash, nar_size));
        }
        let mut sink = HashSink::new(HashAlgo::Sha256);
        nar::dump_filtered(src, &mut sink, filter)
            .map_err(io_err(format!("archiving '{}'", src.display())))?;
        let (h, size) = sink.finish();
        let p = self
            .dir
            .make_fixed_output_path(FileIngestion::Recursive, &h, name, refs, false)?;
        Ok((p, h, size))
    }

    /// Copies a file system object into the store (`./path` coercion,
    /// `builtins.path`, `filterSource`).
    pub fn add_path(
        &self,
        src: &Path,
        name: &str,
        method: FileIngestion,
        filter: Option<nar::Filter<'_>>,
    ) -> Result<StorePath> {
        self.add_path_with_references(src, name, method, filter, &BTreeSet::new())
    }

    /// [`Store::add_path`] of a copy that refers to `refs`.
    pub fn add_path_with_references(
        &self,
        src: &Path,
        name: &str,
        method: FileIngestion,
        mut filter: Option<nar::Filter<'_>>,
        refs: &BTreeSet<StorePath>,
    ) -> Result<StorePath> {
        if method == FileIngestion::Git {
            if filter.is_some() {
                return Err("Git file ingestion does not support filters".into());
            }
            return self.add_fixed(src, name, method, HashAlgo::Sha256);
        }
        // What the filter keeps while hashing is what is copied, since a
        // filter may answer differently when asked again.
        let mut kept = HashSet::new();
        let mut record = filter.as_mut().map(|f| {
            |path: &Path, md: &fs::Metadata| {
                let keep = f(path, md)?;
                if keep {
                    kept.insert(path.to_path_buf());
                }
                Ok(keep)
            }
        });
        let (p, nar_hash, nar_size, ca) = match method {
            FileIngestion::Recursive => {
                let (p, h, size) = self.compute_path_with_references(
                    src,
                    name,
                    record.as_mut().map(|f| f as nar::Filter<'_>),
                    refs,
                )?;
                let ca = format!("fixed:r:sha256:{}", h.to_nix32());
                (p, h, size, ca)
            }
            FileIngestion::Flat => {
                let data = fs::read(src).map_err(io_err(format!("reading '{}'", src.display())))?;
                let h = Hash::sha256(&data);
                let p =
                    self.dir
                        .make_fixed_output_path(FileIngestion::Flat, &h, name, refs, false)?;
                let mut sink = HashSink::new(HashAlgo::Sha256);
                nar::dump_bytes(&data, false, &mut sink).map_err(|e| e.to_string())?;
                let (nh, ns) = sink.finish();
                (p, nh, ns, format!("fixed:sha256:{}", h.to_nix32()))
            }
            FileIngestion::Git => {
                unreachable!("Git is added by add_fixed")
            }
        };
        let info = PathInfo {
            path: p,
            nar_hash,
            nar_size,
            references: refs.clone(),
            deriver: None,
            ca: Some(ca),
        };
        let mut replay = |path: &Path, _: &fs::Metadata| Ok(kept.contains(path));
        let mut replay = filter.is_some().then_some(&mut replay as nar::Filter<'_>);
        let large = self.policy().large;
        if large > 0 && nar_size >= large {
            crate::note!(
                "warning: copied large path '{}' to the store ({})",
                src.display(),
                optimise::show_bytes(nar_size)
            );
        }
        self.add_computed(src, info, How::Copy(method), &mut replay)
    }

    /// Copies `src` into the store as the path [`Store::compute_path`]
    /// computed with the same `filter`.
    pub fn add_hashed(
        &self,
        src: &Path,
        (path, nar_hash, nar_size): (StorePath, Hash, u64),
        mut filter: Option<nar::Filter<'_>>,
    ) -> Result<StorePath> {
        let info = source_info(path, nar_hash, nar_size);
        self.add_computed(src, info, How::Copy(FileIngestion::Recursive), &mut filter)
    }

    /// [`Store::add_hashed`] of a tree that nobody else uses, which moves
    /// it when it can.
    pub fn move_hashed(
        &self,
        src: &Path,
        (path, nar_hash, nar_size): (StorePath, Hash, u64),
    ) -> Result<StorePath> {
        let info = source_info(path, nar_hash, nar_size);
        self.add_computed(src, info, How::Move, &mut None)
    }

    /// The path [`Store::add_path_with_references`] gives a copy of `src`,
    /// without copying anything.
    pub fn path_of_copy(
        &self,
        src: &Path,
        name: &str,
        method: FileIngestion,
        filter: Option<nar::Filter<'_>>,
        refs: &BTreeSet<StorePath>,
    ) -> Result<StorePath> {
        let hash = match method {
            FileIngestion::Recursive => {
                let (p, ..) = self.compute_path_with_references(src, name, filter, refs)?;
                return Ok(p);
            }
            FileIngestion::Flat => Hash::sha256(
                &fs::read(src).map_err(io_err(format!("reading '{}'", src.display())))?,
            ),
            FileIngestion::Git => {
                cranix_core::git::dump_hash(src, HashAlgo::Sha256)
                    .map_err(io_err(format!("hashing '{}'", src.display())))?
                    .1
            }
        };
        self.dir
            .make_fixed_output_path(method, &hash, name, refs, false)
    }

    /// Puts `src` into the store as the path an add computed, and registers
    /// `info`, which describes it.
    fn add_computed(
        &self,
        src: &Path,
        info: PathInfo,
        how: How,
        filter: &mut Option<nar::Filter<'_>>,
    ) -> Result<StorePath> {
        let p = info.path.clone();
        self.add_temp_root(&p)?;
        if self.is_valid(&p) {
            return Ok(p);
        }
        let real = self.real_path(&p);
        let _lock = lock_for_writing(&real)?;
        if self.is_valid(&p) {
            return Ok(p);
        }
        self.auto_gc();
        fsutil::remove_all(&real)?;
        let tmp = self
            .real
            .join(format!(".tmp-{}-{}", std::process::id(), p.hash_part()));
        fsutil::remove_all(&tmp)?;
        let moved = how == How::Move
            && src.symlink_metadata().is_ok_and(|m| m.is_dir())
            && fsutil::seal_below(src)?
            && fs::rename(src, &tmp).is_ok();
        let method = match how {
            How::Copy(m) => m,
            How::Move => FileIngestion::Recursive,
        };
        let how = fsutil::CopyAs {
            nar: method == FileIngestion::Recursive,
            sealed: true,
        };
        match method {
            _ if moved => {}
            FileIngestion::Recursive | FileIngestion::Git => {
                fsutil::copy_tree(src, &tmp, filter, how)?
            }
            FileIngestion::Flat => {
                fs::copy(src, &tmp).map_err(io_err("copying into store"))?;
                // Only the contents are hashed: the copy is never
                // executable.
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))
                    .map_err(io_err("copying into store"))?;
            }
        }
        // Directories are renamed while still writable (macOS requires
        // that to update their `..` entry), then made read-only in place.
        fs::rename(&tmp, &real).map_err(io_err("moving into store"))?;
        fsutil::canonicalise_top(&real)?;
        self.register(&info)?;
        Ok(p)
    }

    /// Copies `src` into the store with the content address that `method`
    /// and `algo` give it, as `nix store add --mode git --hash-algo` and
    /// `nix-store --add-fixed` do.
    pub fn add_fixed(
        &self,
        src: &Path,
        name: &str,
        method: FileIngestion,
        algo: HashAlgo,
    ) -> Result<StorePath> {
        if algo == HashAlgo::Sha256 && method != FileIngestion::Git {
            return self.add_path(src, name, method, None);
        }
        let info = self.fixed_info(src, name, method, algo)?;
        self.add_computed(src, info, How::Copy(method), &mut None)
    }

    /// The path that [`Store::add_fixed`] gives `src`, which is not copied.
    pub fn path_of_fixed(
        &self,
        src: &Path,
        name: &str,
        method: FileIngestion,
        algo: HashAlgo,
    ) -> Result<StorePath> {
        Ok(self.fixed_info(src, name, method, algo)?.path)
    }

    fn fixed_info(
        &self,
        src: &Path,
        name: &str,
        method: FileIngestion,
        algo: HashAlgo,
    ) -> Result<PathInfo> {
        let reading = || io_err(format!("reading '{}'", src.display()));
        let mut nar = HashSink::new(HashAlgo::Sha256);
        let (kind, h) = match method {
            FileIngestion::Git => {
                let (_, h) = cranix_core::git::dump_hash(src, algo)
                    .map_err(io_err(format!("hashing '{}'", src.display())))?;
                nar::dump(src, &mut nar).map_err(reading())?;
                ("git:", h)
            }
            FileIngestion::Recursive => {
                let mut sink = HashSink::new(algo);
                nar::dump(src, &mut sink).map_err(reading())?;
                nar::dump(src, &mut nar).map_err(reading())?;
                ("r:", sink.finish().0)
            }
            FileIngestion::Flat => {
                let data = fs::read(src).map_err(reading())?;
                nar::dump_bytes(&data, false, &mut nar).map_err(reading())?;
                ("", Hash::digest(algo, &data))
            }
        };
        let path = self
            .dir
            .make_fixed_output_path(method, &h, name, &BTreeSet::new(), false)?;
        let (nar_hash, nar_size) = nar.finish();
        Ok(PathInfo {
            path,
            nar_hash,
            nar_size,
            references: BTreeSet::new(),
            deriver: None,
            ca: Some(format!("fixed:{kind}{}:{}", h.algo, h.to_nix32())),
        })
    }

    /// All paths reachable from `roots` through references.
    pub fn closure(
        &self,
        roots: impl IntoIterator<Item = StorePath>,
    ) -> Result<BTreeSet<StorePath>> {
        let mut seen = BTreeSet::new();
        let mut todo: Vec<StorePath> = roots.into_iter().collect();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) {
                continue;
            }
            let references = self.references(&p)?.into_iter();
            todo.extend(references.filter(|r| !seen.contains(r)));
        }
        Ok(seen)
    }

    pub fn valid_paths(&self) -> Result<Vec<StorePath>> {
        self.nix().valid_paths()
    }

    /// Registers `link` (e.g. a `result` symlink) as an indirect GC root.
    /// It is kept where Nix keeps it,
    /// `gcroots/auto/<nix32 SHA-1 of the link>`.
    pub fn add_indirect_root(&self, link: &Path) -> Result<()> {
        let abs = std::path::absolute(link).map_err(io_err("resolving root"))?;
        let auto = self.nix().state().join("gcroots/auto");
        fs::create_dir_all(&auto).map_err(io_err(format!("creating '{}'", auto.display())))?;
        let root =
            auto.join(Hash::digest(HashAlgo::Sha1, abs.as_os_str().as_encoded_bytes()).to_nix32());
        // A collection at this moment has to find it.
        fsutil::replace_link(&abs, &root).map_err(io_err("creating GC root"))
    }

    fn roots(&self, deleting: bool) -> Result<BTreeSet<StorePath>> {
        let mut roots: BTreeSet<StorePath> = self.own_roots(deleting)?.into_values().collect();
        roots.extend(self.nix_roots()?.into_iter().map(|(_, p)| p));
        roots.extend(self.runtime_roots()?.into_iter().map(|(_, p)| p));
        Ok(roots)
    }

    /// The links in cranix's own directory of roots and the paths they keep
    /// alive. Indirect ones point at a symlink that points into the store.
    /// `prune` removes those whose target is gone.
    fn own_roots(&self, prune: bool) -> Result<BTreeMap<PathBuf, StorePath>> {
        let mut roots = BTreeMap::new();
        for e in fs::read_dir(self.state.join("gcroots")).map_err(io_err("listing GC roots"))? {
            let e = e.map_err(io_err("listing GC roots"))?;
            let mut link = e.path();
            let mut target = link.clone();
            let inside = |t: &Path| t.starts_with(self.dir.as_str()) || t.starts_with(&self.real);
            for _ in 0..2 {
                // An object of the store can be a link itself.
                if inside(&target) {
                    break;
                }
                let t = match fsutil::read_link(&target) {
                    // The target is no link.
                    Err(e) if e.kind() == io::ErrorKind::InvalidInput => break,
                    r => nix_roots::readable(&target, r)?,
                };
                let Some(t) = t else { break };
                link = target;
                target = nix_roots::target_of(&link, t);
            }
            let t = target.to_string_lossy();
            let found = self.dir.to_store_path(&t).map(|(p, _)| p).or_else(|| {
                let rel = target.strip_prefix(&self.real).ok()?;
                StorePath::from_base_name(rel.components().next()?.as_os_str().to_str()?).ok()
            });
            match found {
                Some(p) => {
                    roots.insert(link, p);
                }
                None if prune => {
                    let gone = fs::symlink_metadata(&target)
                        .is_err_and(|e| e.kind() == io::ErrorKind::NotFound);
                    if gone {
                        let _ = fs::remove_file(e.path());
                    }
                }
                None => {}
            }
        }
        Ok(roots)
    }

    /// Deletes every object not reachable from a GC root. Returns the
    /// deleted paths and the bytes freed (as NAR size).
    /// What other processes use stays, as they record it as temporary roots.
    pub fn collect_garbage(&self, dry_run: bool) -> Result<(Vec<StorePath>, u64)> {
        self.collect(
            match dry_run {
                true => gc_roots::GcAction::ReturnDead,
                false => gc_roots::GcAction::DeleteDead,
            },
            u64::MAX,
        )
    }

    /// Like [`Store::collect_garbage`], for the live or the dead paths, or a
    /// deletion that stops once more than `max_freed` bytes are free.
    pub fn collect(
        &self,
        action: gc_roots::GcAction,
        max_freed: u64,
    ) -> Result<(Vec<StorePath>, u64)> {
        let none = BTreeSet::new();
        loop {
            if let Some(r) = self.gc_locked(action, &none, &BTreeSet::new, max_freed)? {
                return Ok(r);
            }
            self.await_gc()?;
        }
    }

    pub fn verify(&self, p: &StorePath) -> Result<bool> {
        let info = self
            .query_info(p)?
            .ok_or_else(|| format!("path '{p}' is not valid"))?;
        let (h, size) = Store::nar_hash(&self.real_path(p))?;
        Ok(h == info.nar_hash && size == info.nar_size)
    }

    /// The valid paths whose contents no longer match their recorded NAR
    /// hash. Paths are hashed on all cores, since reading the store is
    /// slow on network and virtual file systems.
    pub fn verify_all(&self) -> Result<Vec<StorePath>> {
        Ok(self.verify_all_split()?.1)
    }

    /// Verification, separating the paths that are gone from the paths whose
    /// contents no longer match, as Nix reports them apart: a store a
    /// collector emptied while a build was running yields the first, a path
    /// rewritten behind the store's back the second.
    pub fn verify_all_split(&self) -> Result<(Vec<StorePath>, Vec<StorePath>)> {
        let mut expected = Vec::new();
        for p in self.valid_paths()? {
            if let Some(info) = self.query_info(&p)? {
                expected.push((self.real_path(&p), p, info.nar_hash, info.nar_size));
            }
        }
        let gone = std::sync::Mutex::new(Vec::new());
        let bad = std::sync::Mutex::new(Vec::new());
        let jobs = std::thread::available_parallelism().map_or(1, |n| n.get());
        substitute::parallel(&expected, jobs * 2, |(real, p, hash, size)| {
            if real.symlink_metadata().is_err() {
                gone.lock().unwrap().push(p.clone());
                return;
            }
            if !Store::nar_hash(real).is_ok_and(|(h, n)| h == *hash && n == *size) {
                bad.lock().unwrap().push(p.clone());
            }
        });
        let mut gone = gone.into_inner().unwrap();
        gone.sort();
        let mut bad = bad.into_inner().unwrap();
        bad.sort();
        Ok((gone, bad))
    }

    /// Checks valid paths one by one, on all cores: whether they are there
    /// and, with `check_contents`, whether their contents still hash to
    /// what was recorded and match their content address. In the order of
    /// `paths`.
    pub fn verify_paths(
        &self,
        paths: &[StorePath],
        check_contents: bool,
    ) -> Result<Vec<(StorePath, Verdict)>> {
        let held = self.holding();
        if check_contents {
            // A collection leaves them alone while they are read.
            let _ = held.add_temp_roots(paths);
        }
        let mut todo = Vec::new();
        for p in paths {
            // A path that stopped being valid meanwhile, to a collector,
            // is not checked.
            if let Some(info) = self.query_info(p)? {
                todo.push((self.real_path(p), info));
            }
        }
        let done = std::sync::Mutex::new(BTreeMap::new());
        let jobs = std::thread::available_parallelism().map_or(1, |n| n.get());
        substitute::parallel(&todo, jobs * 2, |(real, info)| {
            // Without the contents nothing is read, as in Nix.
            let verdict = if !check_contents {
                Verdict::Intact
            } else if real.symlink_metadata().is_err() {
                Verdict::Missing
            } else {
                match Store::nar_hash(real) {
                    Ok((h, n)) if h == info.nar_hash && n == info.nar_size => {
                        match wrong_address(&self.dir, info, || Ok(real.clone())) {
                            Ok(None) => Verdict::Intact,
                            Ok(Some(e)) => Verdict::Misaddressed(e),
                            Err(e) => Verdict::Unreadable(e),
                        }
                    }
                    Ok((h, _)) => Verdict::Modified {
                        expected: info.nar_hash.clone(),
                        got: h,
                    },
                    Err(e) => Verdict::Unreadable(e),
                }
            };
            done.lock().unwrap().insert(info.path.clone(), verdict);
        });
        let mut done = done.into_inner().unwrap();
        Ok(paths
            .iter()
            .filter_map(|p| done.remove(p).map(|v| (p.clone(), v)))
            .collect())
    }

    pub fn log_path(&self, drv: &StorePath) -> PathBuf {
        self.state.join("log").join(drv.base_name())
    }
}
