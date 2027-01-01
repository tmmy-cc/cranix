//! Nix's own metadata database. A store that Nix made (`/nix/store` with
//! `/nix/var/nix/db/db.sqlite`, or a chroot store of `local?root=…`) keeps
//! its valid paths in SQLite; cranix reads and writes them there in Nix's
//! schema, so both tools see the same store.
//!
//! As Nix does, a handle holds a shared lock on `db/big-lock` while it is
//! open (Nix takes it exclusively only to migrate the schema), and writes
//! go through SQLite's write-ahead log in immediate transactions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use cranix_core::hash::Hash;
use cranix_core::{StoreDir, StorePath};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::realisation::{DrvOutput, Realisation};
use crate::{PathInfo, Registered, Result, Store, flock};

/// The `db/schema` version of Nix 2.24 and later, whose tables match.
const SCHEMA_VERSION: &str = "10";

/// Nix's `schema.sql`, so `sqlite_master` holds the same text a fresh
/// `nix-store --init` leaves. Nix 2.35.6 adds its `SchemaMigrations`
/// table and drops `IndexReferrer` with a migration on first open.
const SCHEMA: &str = "
create table if not exists ValidPaths (
    id               integer primary key autoincrement not null,
    path             text unique not null,
    hash             text not null, -- base16 representation
    registrationTime integer not null,
    deriver          text,
    narSize          integer,
    ultimate         integer, -- null implies \"false\"
    sigs             text, -- space-separated
    ca               text -- if not null, an assertion that the path is content-addressed; see ValidPathInfo
);

create table if not exists Refs (
    referrer  integer not null,
    reference integer not null,
    primary key (referrer, reference),
    foreign key (referrer) references ValidPaths(id) on delete cascade,
    foreign key (reference) references ValidPaths(id) on delete restrict
);

create index if not exists IndexReferrer on Refs(referrer);
create index if not exists IndexReference on Refs(reference);

-- Paths can refer to themselves, causing a tuple (N, N) in the Refs
-- table.  This causes a deletion of the corresponding row in
-- ValidPaths to cause a foreign key constraint violation (due to `on
-- delete restrict' on the `reference' column).  Therefore, explicitly
-- get rid of self-references.
create trigger if not exists DeleteSelfRefs before delete on ValidPaths
  begin
    delete from Refs where referrer = old.id and reference = old.id;
  end;

create table if not exists DerivationOutputs (
    drv  integer not null,
    id   text not null, -- symbolic output id, usually \"out\"
    path text not null,
    primary key (drv, id),
    foreign key (drv) references ValidPaths(id) on delete cascade
);

create index if not exists IndexDerivationOutputs on DerivationOutputs(path);
";

/// The table Nix records the migrations it applied in, created by its
/// `upgradeDBSchema`.
const SCHEMA_MIGRATIONS: &str =
    "create table SchemaMigrations (migration text primary key not null);";

/// The table Nix 2.35 creates for content-addressed derivations
/// (`ca-specific-schema.sql`, the `20251017-ca-derivations` migration),
/// where the store keeps its realisations, keyed by derivation path.
const CA_SCHEMA: &str = "
create table if not exists BuildTraceV3 (
    id integer primary key autoincrement not null,
    drvPath text not null,
    outputName text not null, -- symbolic output id, usually \"out\"
    outputPath text not null,
    signatures text -- space-separated list
);

create index if not exists IndexBuildTraceV3 on BuildTraceV3(drvPath, outputName);
insert or ignore into SchemaMigrations values('20251017-ca-derivations');
";

/// What a row of `ValidPaths` holds beyond [`PathInfo`].
pub(crate) struct Row {
    pub info: PathInfo,
    pub registration_time: u64,
    pub ultimate: bool,
    pub sigs: Vec<String>,
}

/// The temporary roots of this process with the number of their holders,
/// [`FOREVER`] for those that stay while the process lives.
type Rooted = BTreeMap<StorePath, usize>;
const FOREVER: usize = usize::MAX;

/// This process's temporary roots file and the roots written to it.
type TempRoots = Option<(fs::File, Rooted)>;

/// The temporary roots of one user of the store, as a client of the daemon
/// is one, which end with it.
pub(crate) struct Holder {
    db: Arc<NixDb>,
    paths: Mutex<BTreeSet<StorePath>>,
}

impl Holder {
    pub(crate) fn new(db: Arc<NixDb>) -> Holder {
        Holder {
            db,
            paths: Default::default(),
        }
    }
}

impl std::fmt::Debug for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Holder").finish_non_exhaustive()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let paths = self.paths.get_mut().unwrap_or_else(|p| p.into_inner());
        if let Err(e) = self.db.release_holder(paths) {
            crate::note!("warning: {e}");
        }
    }
}

/// The temporary roots of this process for the store with its state in
/// `state`. Every handle on a store shares them, as the file is named by
/// the process.
fn temp_roots_of(state: &Path) -> Arc<Mutex<TempRoots>> {
    type All = HashMap<PathBuf, std::sync::Weak<Mutex<TempRoots>>>;
    static ALL: OnceLock<Mutex<All>> = OnceLock::new();
    let key = fs::canonicalize(state).unwrap_or_else(|_| state.to_path_buf());
    let mut all = ALL.get_or_init(Default::default).lock().unwrap();
    all.retain(|_, r| r.strong_count() > 0);
    if let Some(r) = all.get(&key).and_then(|r| r.upgrade()) {
        return r;
    }
    let new = Arc::new(Mutex::new(None));
    all.insert(key, Arc::downgrade(&new));
    new
}

pub(crate) struct NixDb {
    /// The store this database belongs to, for the derivations the build
    /// trace entries name.
    store: OnceLock<std::sync::Arc<Store>>,
    /// Nix's state directory, `…/var/nix`.
    state: PathBuf,
    dir: StoreDir,
    conn: Mutex<Connection>,
    /// Shared `flock` on `db/big-lock` for the handle's lifetime.
    _big_lock: Option<fs::File>,
    /// `temproots/<pid>`, locked while this process lives, and the paths
    /// written to it, once a path has been rooted.
    temp_roots: Arc<Mutex<TempRoots>>,
}

impl std::fmt::Debug for NixDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NixDb").field("state", &self.state).finish()
    }
}

/// Keeps the `-wal` and `-shm` files when the connection closes, as they
/// stay on a system Nix manages: a reader that may not write the database
/// directory, such as harmonia, can only open a WAL database read-only
/// when they exist.
fn persist_wal(conn: &Connection) {
    let mut on: std::ffi::c_int = 1;
    // SAFETY: the handle is the open connection's, and the persistent-WAL
    // file control takes a pointer to an int it reads and writes.
    unsafe {
        rusqlite::ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            rusqlite::ffi::SQLITE_FCNTL_PERSIST_WAL,
            (&raw mut on).cast(),
        );
    }
}

/// How many statements a connection keeps for the next time they are run.
const STATEMENTS: usize = 64;

fn cached(conn: Connection) -> Mutex<Connection> {
    conn.set_prepared_statement_cache_capacity(STATEMENTS);
    Mutex::new(conn)
}

/// The row that `sql` finds.
fn one<T>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    row: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    conn.prepare_cached(sql)?.query_row(params, row)
}

/// Runs `sql`, which finds nothing.
fn run(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
    conn.prepare_cached(sql)?.execute(params)
}

/// Takes the `flock` `op` by trying until it succeeds, or gives up and
/// returns `false` once `enough` holds. Waiting inside `flock` is not an
/// option for `big-lock`: macOS wakes only one waiter on release, so a
/// shared lock queued behind another one sleeps until that one is gone,
/// which for an open database is when its process ends.
fn poll_lock(lock: &fs::File, op: i32, enough: impl Fn() -> bool) -> std::io::Result<bool> {
    loop {
        if enough() {
            return Ok(false);
        }
        match flock(lock, op | libc::LOCK_NB) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Creates the database in `db_dir` with Nix's schema. The
/// exclusive `big-lock` keeps two processes from doing it at once; the
/// `schema` file, written last, marks it done.
fn init(db_dir: &Path) -> Result<()> {
    fs::create_dir_all(db_dir).map_err(|e| format!("creating '{}': {e}", db_dir.display()))?;
    let lock_path = db_dir.join("big-lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("opening '{}': {e}", lock_path.display()))?;
    // Whoever created the database holds a shared lock for as long as it
    // has it open, so waiting for the exclusive lock must end as soon as
    // the schema is there.
    let schema = db_dir.join("schema");
    let locked = poll_lock(&lock, libc::LOCK_EX, || schema.exists())
        .map_err(|e| format!("locking '{}': {e}", lock_path.display()))?;
    // It may also have been created between the check and the lock.
    if !locked || schema.exists() {
        return Ok(());
    }
    let db_file = db_dir.join("db.sqlite");
    let conn =
        Connection::open(&db_file).map_err(db_err(format!("creating '{}'", db_file.display())))?;
    conn.query_row("pragma journal_mode = wal", [], |_| Ok(()))
        .map_err(db_err("configuring the Nix database"))?;
    persist_wal(&conn);
    // As Nix without `ca-derivations`: the CA tables and `ca-schema`
    // come with the first realisation.
    conn.execute_batch(&format!("begin immediate; {SCHEMA} commit;"))
        .map_err(db_err(format!("creating '{}'", db_file.display())))?;
    crate::fsutil::write_atomic(&schema, SCHEMA_VERSION.as_bytes())
}

fn db_err(ctx: impl std::fmt::Display) -> impl FnOnce(rusqlite::Error) -> String {
    move |e| format!("{ctx}: {e}")
}

/// Nix's `big-lock` of the database below `db_dir`, held shared while the
/// database is open. A lock file root creates (opening the database to
/// `store load-db` at boot, say) is given to the owner of the database
/// directory, the daemon user whose database it is, as Nix gives its lock
/// file: otherwise the daemon could not write the database or drop the
/// lock.
fn big_lock(db_dir: &Path) -> Result<fs::File> {
    let lock_path = db_dir.join("big-lock");
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .or_else(|_| {
            if let Ok(top) = fs::symlink_metadata(db_dir)
                && unsafe { libc::geteuid() } == 0
                && top.uid() != 0
            {
                let _ = std::os::unix::fs::lchown(&lock_path, Some(top.uid()), Some(top.gid()));
            }
            fs::File::open(&lock_path)
        })
        .map_err(|e| format!("opening '{}': {e}", lock_path.display()))?;
    poll_lock(&lock, libc::LOCK_SH, || false)
        .map_err(|e| format!("locking '{}': {e}", lock_path.display()))?;
    Ok(lock)
}

impl NixDb {
    /// Points the database at the store it belongs to, once the store
    /// holds it. Every handle on the store shares the database.
    pub(crate) fn attach(&self, store: &Store) {
        if self.store.get().is_none() {
            let _ = self.store.set(std::sync::Arc::new(store.borrowed_handle()));
        }
    }

    /// The store this database belongs to.
    fn store(&self) -> Result<Store> {
        self.store
            .get()
            .map(|s| s.handle())
            .ok_or_else(|| "the Nix database is not attached to a store".to_string())
    }

    /// Opens Nix's database below the state directory `state`, creating
    /// it as `nix-store --init` does when there is none.
    pub fn open(state: &Path, dir: &StoreDir) -> Result<NixDb> {
        Self::open_at(&state.join("db"), dir)
    }

    /// Opens the Nix database in `db_dir`, creating it as
    /// `nix-store --init` does when there is none.
    pub fn open_at(db_dir: &Path, dir: &StoreDir) -> Result<NixDb> {
        Self::open_once(db_dir, dir).or_else(|e| {
            // A disk without any space keeps SQLite from opening it. What is
            // kept for collections makes room, or none could ever start.
            let full = e.contains("disk I/O error") || e.contains("disk is full");
            match full && fs::remove_file(db_dir.join("reserved")).is_ok() {
                true => Self::open_once(db_dir, dir),
                false => Err(e),
            }
        })
    }

    fn open_once(db_dir: &Path, dir: &StoreDir) -> Result<NixDb> {
        let db_file = db_dir.join("db.sqlite");
        if !db_dir.join("schema").exists() {
            init(db_dir)?;
        }
        let schema = fs::read_to_string(db_dir.join("schema")).unwrap_or_default();
        if schema.trim() != SCHEMA_VERSION {
            return Err(format!(
                "Nix database '{}' has schema version '{}'; cranix reads version {SCHEMA_VERSION}",
                db_file.display(),
                schema.trim()
            ));
        }
        let big_lock = big_lock(db_dir)?;
        let conn = Connection::open_with_flags(
            &db_file,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .or_else(|_| {
            Connection::open_with_flags(
                &db_file,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
        })
        .map_err(db_err(format!("opening '{}'", db_file.display())))?;
        // Nix waits for other writers as long as it takes; so does cranix,
        // up to an hour.
        conn.busy_timeout(Duration::from_secs(3600))
            .map_err(db_err("configuring the Nix database"))?;
        let sync = match crate::fsutil::sync_metadata() {
            true => "normal",
            false => "off",
        };
        conn.execute_batch(&format!(
            "pragma foreign_keys = 1; pragma synchronous = {sync};"
        ))
        .map_err(db_err("configuring the Nix database"))?;
        if !conn.is_readonly(rusqlite::MAIN_DB).unwrap_or(true) {
            conn.query_row("pragma journal_mode = wal", [], |_| Ok(()))
                .map_err(db_err("configuring the Nix database"))?;
            persist_wal(&conn);
        }
        Ok(NixDb {
            store: OnceLock::new(),
            state: db_dir.parent().unwrap_or(db_dir).to_path_buf(),
            dir: dir.clone(),
            conn: cached(conn),
            _big_lock: Some(big_lock),
            temp_roots: temp_roots_of(db_dir.parent().unwrap_or(db_dir)),
        })
    }

    /// Opens an existing Nix database only to read it, without the big
    /// lock, which only root may take on a system store: as a user reads
    /// the host's database beside a chroot store.
    pub fn open_read_only(state: &Path, dir: &StoreDir) -> Result<NixDb> {
        let db_file = state.join("db/db.sqlite");
        let conn = Connection::open_with_flags(
            &db_file,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(db_err(format!("opening '{}'", db_file.display())))?;
        conn.busy_timeout(Duration::from_secs(60))
            .map_err(db_err("configuring the Nix database"))?;
        Ok(NixDb {
            store: OnceLock::new(),
            state: state.to_path_buf(),
            dir: dir.clone(),
            conn: cached(conn),
            _big_lock: None,
            temp_roots: temp_roots_of(state),
        })
    }

    /// A store whose metadata is in `dir`'s Nix database, for the build
    /// trace. `None` when that database is not one cranix initialised.
    pub(crate) fn trace_store(dir: &StoreDir) -> Result<Option<Store>> {
        let state = Path::new(dir.as_str())
            .parent()
            .map(|top| top.join("var/nix"))
            .unwrap_or_else(|| PathBuf::from("/nix/var/nix"));
        let db_file = state.join("db/db.sqlite");
        let read = || {
            Connection::open_with_flags(
                &db_file,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(db_err(format!("reading '{}'", db_file.display())))
        };
        let conn = match read() {
            Ok(c) => c,
            Err(_) => return Ok(None),
        };
        let migrated = conn
            .query_row(
                "select 1 from sqlite_master where type = 'table' and name = 'SchemaMigrations'",
                [],
                |_| Ok(()),
            )
            .optional()
            .map_err(db_err("reading the Nix database"))?
            .is_some();
        drop(conn);
        if !migrated {
            return Ok(None);
        }
        let db = NixDb::from_connection(read()?, state.clone(), dir.clone(), None);
        Ok(Some(Store::with_nix_database(dir.clone(), state, db)))
    }

    /// The database `conn` holds, as [`Self::open`] reads it: a query the
    /// build trace answers.
    pub(crate) fn from_connection(
        conn: Connection,
        state: PathBuf,
        dir: StoreDir,
        big_lock: Option<fs::File>,
    ) -> NixDb {
        NixDb {
            store: OnceLock::new(),
            temp_roots: temp_roots_of(&state),
            state,
            dir,
            conn: cached(conn),
            _big_lock: big_lock,
        }
    }

    pub fn state(&self) -> &Path {
        &self.state
    }

    fn parse_path(&self, s: &str) -> Result<StorePath> {
        self.dir
            .to_store_path(s)
            .filter(|(_, rest)| rest.is_empty())
            .map(|(p, _)| p)
            .ok_or_else(|| format!("invalid store path '{s}' in the Nix database"))
    }

    pub fn is_valid(&self, p: &StorePath) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        one(
            &conn,
            "select 1 from ValidPaths where path = ?",
            [self.dir.print(p)],
            |_| Ok(()),
        )
        .optional()
        .map(|r| r.is_some())
        .map_err(db_err("querying the Nix database"))
    }

    pub fn query(&self, p: &StorePath) -> Result<Option<Row>> {
        let conn = self.conn.lock().unwrap();
        let err = || format!("querying '{}' in the Nix database", self.dir.print(p));
        let row = one(&conn,
                "select id, hash, registrationTime, deriver, narSize, ultimate, sigs, ca from ValidPaths where path = ?",
                [self.dir.print(p)],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<i64>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<i64>>(4)?,
                        r.get::<_, Option<i64>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err(err()))?;
        let Some((id, hash, time, deriver, size, ultimate, sigs, ca)) = row else {
            return Ok(None);
        };
        let references = self.paths_of(
            &conn,
            "select path from Refs join ValidPaths on reference = id where referrer = ?",
            id,
        )?;
        let info = PathInfo {
            path: p.clone(),
            nar_hash: Hash::parse(&hash, None)?,
            nar_size: size.unwrap_or(0) as u64,
            references,
            deriver: deriver
                .filter(|d| !d.is_empty())
                .map(|d| self.parse_path(&d))
                .transpose()?,
            ca: ca.filter(|c| !c.is_empty()),
        };
        Ok(Some(Row {
            info,
            registration_time: time.unwrap_or(0) as u64,
            ultimate: ultimate.unwrap_or(0) != 0,
            sigs: sigs
                .unwrap_or_default()
                .split_whitespace()
                .map(String::from)
                .collect(),
        }))
    }

    /// The paths in the rows that `sql` finds for `key`.
    fn paths_of(
        &self,
        conn: &Connection,
        sql: &str,
        key: impl rusqlite::ToSql,
    ) -> Result<BTreeSet<StorePath>> {
        let fail = |e| db_err("querying the Nix database")(e);
        let mut stmt = conn.prepare_cached(sql).map_err(fail)?;
        let mut rows = stmt.query([key]).map_err(fail)?;
        let mut out = BTreeSet::new();
        while let Some(row) = rows.next().map_err(fail)? {
            let path = row.get_ref(0).map_err(fail)?;
            let path = path.as_str().map_err(|e| fail(e.into()))?;
            out.insert(self.parse_path(path)?);
        }
        Ok(out)
    }

    /// The paths that the valid path `p` refers to.
    pub fn references(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        self.paths_of(
            &self.conn.lock().unwrap(),
            "select path from Refs join ValidPaths on reference = id \
             where referrer = (select id from ValidPaths where path = ?)",
            self.dir.print(p),
        )
    }

    /// The valid paths that refer to `p`.
    pub fn referrers(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        self.paths_of(
            &self.conn.lock().unwrap(),
            "select path from Refs join ValidPaths on referrer = id \
             where reference = (select id from ValidPaths where path = ?)",
            self.dir.print(p),
        )
    }

    /// The valid path whose name starts with `hash_part`.
    pub fn path_from_hash_part(&self, hash_part: &str) -> Result<Option<StorePath>> {
        let start = format!("{}/{hash_part}", self.dir.as_str());
        let found = one(
            &self.conn.lock().unwrap(),
            "select path from ValidPaths where path >= ? limit 1",
            [&start],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .map_err(db_err("querying the Nix database"))?;
        let p = found.map(|p| self.parse_path(&p)).transpose()?;
        Ok(p.filter(|p| p.hash_part() == hash_part))
    }

    /// Records `info` as valid, as Nix's `registerValidPath`: an existing
    /// row keeps its id and gets the new metadata. A time of 0 in `reg`
    /// stands for now. Every reference other
    /// than the path itself must be valid already. `outputs` are the
    /// output paths of a `.drv` file, for `DerivationOutputs`.
    pub fn register(
        &self,
        info: &PathInfo,
        reg: &Registered,
        outputs: &BTreeMap<String, StorePath>,
    ) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let path = self.dir.print(&info.path);
        let err = || format!("registering '{path}' in the Nix database");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err(err()))?;
        let hash = format!("{}:{}", info.nar_hash.algo, info.nar_hash.to_base16());
        let deriver = info.deriver.as_ref().map(|d| self.dir.print(d));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let time = if reg.time == 0 { now } else { reg.time as i64 };
        let ultimate = reg.ultimate.then_some(1);
        let sigs = reg.sigs.join(" ");
        let existing: Option<i64> = one(
            &tx,
            "select id from ValidPaths where path = ?",
            [&path],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err(err()))?;
        let id = match existing {
            Some(id) => {
                run(&tx,
                    "update ValidPaths set narSize = ?, hash = ?, ultimate = ?, deriver = coalesce(?, deriver), sigs = ?, ca = ? where id = ?",
                    params![info.nar_size as i64, hash, ultimate, deriver, sigs, info.ca, id],
                )
                .map_err(db_err(err()))?;
                id
            }
            None => {
                let ca = info.ca.clone();
                run(&tx,
                    "insert into ValidPaths (path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca) values (?, ?, ?, ?, ?, ?, ?, ?)",
                    params![path, hash, time, deriver, info.nar_size as i64, ultimate, sigs, ca],
                )
                .map_err(db_err(err()))?;
                tx.last_insert_rowid()
            }
        };
        for r in &info.references {
            let rp = self.dir.print(r);
            let rid: Option<i64> = one(
                &tx,
                "select id from ValidPaths where path = ?",
                [&rp],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err(err()))?;
            let rid = rid.ok_or_else(|| {
                format!("cannot register '{path}': its reference '{rp}' is not valid")
            })?;
            run(
                &tx,
                "insert or replace into Refs (referrer, reference) values (?, ?)",
                [id, rid],
            )
            .map_err(db_err(err()))?;
        }
        for (name, out) in outputs {
            run(
                &tx,
                "insert or replace into DerivationOutputs (drv, id, path) values (?, ?, ?)",
                params![id, name, self.dir.print(out)],
            )
            .map_err(db_err(err()))?;
        }
        tx.commit().map_err(db_err(err()))
    }

    /// Records that `p` was built here.
    pub fn mark_ultimate(&self, p: &StorePath) -> Result<()> {
        let path = self.dir.print(p);
        let conn = self.conn.lock().unwrap();
        run(
            &conn,
            "update ValidPaths set ultimate = 1 where path = ?",
            [&path],
        )
        .map_err(db_err(format!("updating '{path}' in the Nix database")))?;
        Ok(())
    }

    pub fn add_signatures(&self, p: &StorePath, sigs: &[String]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let path = self.dir.print(p);
        let err = || format!("updating '{path}' in the Nix database");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err(err()))?;
        let have: Option<Option<String>> = one(
            &tx,
            "select sigs from ValidPaths where path = ?",
            [&path],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err(err()))?;
        let have = have
            .ok_or_else(|| format!("path '{path}' is not valid"))?
            .unwrap_or_default();
        let mut all: Vec<String> = have.split_whitespace().map(String::from).collect();
        for s in sigs {
            if !all.contains(s) {
                all.push(s.clone());
            }
        }
        run(
            &tx,
            "update ValidPaths set sigs = ? where path = ?",
            params![all.join(" "), path],
        )
        .map_err(db_err(err()))?;
        tx.commit().map_err(db_err(err()))
    }

    pub fn valid_paths(&self) -> Result<Vec<StorePath>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare_cached("select path from ValidPaths")
            .map_err(db_err("listing the Nix database"))?;
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .map_err(db_err("listing the Nix database"))?
            .collect::<rusqlite::Result<_>>()
            .map_err(db_err("listing the Nix database"))?;
        let mut v = rows
            .iter()
            .filter_map(|s| self.parse_path(s).ok())
            .collect::<Vec<_>>();
        v.sort();
        Ok(v)
    }

    /// The valid derivations that have `p` as an output.
    pub fn valid_derivers(&self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        self.paths_of(
            &self.conn.lock().unwrap(),
            "select v.path from DerivationOutputs d join ValidPaths v on d.drv = v.id \
             where d.path = ?",
            self.dir.print(p),
        )
    }

    /// Forgets `p`. Its referrers other than itself must be gone already;
    /// its realisations go with it.
    pub fn unregister(&self, p: &StorePath) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        run(
            &conn,
            "delete from ValidPaths where path = ?",
            [self.dir.print(p)],
        )
        .map(|_| ())
        .map_err(db_err(format!(
            "unregistering '{}' from the Nix database",
            self.dir.print(p)
        )))
    }

    /// Whether `conn` holds `table`, Nix's `tableExists`.
    fn has_table(conn: &Connection, table: &str) -> Result<bool> {
        one(
            conn,
            "select 1 from sqlite_master where type = 'table' and name = ?",
            [table],
            |_| Ok(()),
        )
        .optional()
        .map(|r| r.is_some())
        .map_err(db_err("querying the Nix database"))
    }

    /// The build trace of `id`: Nix 2.35's `BuildTraceV3`, and the table
    /// of Nix 2.24 and 2.3x whose entries name their derivation by its
    /// hash modulo.
    pub fn query_realisation(&self, id: &DrvOutput) -> Result<Option<Realisation>> {
        // `BuildTraceV3` has no foreign key to `ValidPaths`, so a row can
        // outlive the output it names; a caller reads "a realisation
        // exists" as "the output is present", so a collected output is no
        // realisation.
        Ok(match self.query_realisation_at(id, None)? {
            Some(r) if self.is_valid(&r.out_path)? => Some(r),
            _ => None,
        })
    }

    /// [`Self::query_realisation`], for the output path a write of an old
    /// entry is checked against.
    fn query_realisation_at(
        &self,
        id: &DrvOutput,
        _out_path: Option<&StorePath>,
    ) -> Result<Option<Realisation>> {
        let conn = self.conn.lock().unwrap();
        let err = || format!("querying realisation '{id}' in the Nix database");
        if Self::has_table(&conn, "BuildTraceV3")? {
            let found: Option<(String, Option<String>)> = one(&conn,
                    "select outputPath, signatures from BuildTraceV3 where drvPath = ? and outputName = ?",
                    // Nix binds `StorePath::to_string()`, the base name.
                    params![id.drv_path.base_name(), id.output],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(db_err(err()))?;
            if let Some((path, sigs)) = found {
                let mut r = Realisation::new(id.clone(), self.parse_path(&path)?);
                r.signatures = signatures(sigs);
                return Ok(Some(r));
            }
        }
        if Self::has_table(&conn, "Realisations")? {
            // Nix 2.4x keyed its table by `<algo>:<base16>!<output>`. Its
            // rows are few, though, and SQLite compares a parameter with
            // such a column erratically, so the key is compared here.
            let hash = self.store()?.input_output_hash(&id.drv_path)?;
            let key = format!("{}:{}!{}", hash.algo, hash.to_base16(), id.output);
            let rows: Vec<(String, String, String, Option<String>)> = conn
                .prepare_cached(
                    "select r.drvPath, r.outputName, v.path, r.signatures from Realisations as r \
                     join ValidPaths as v on r.outputPath = v.id order by r.id",
                )
                .map_err(db_err(err()))?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .map_err(db_err(err()))?
                .collect::<rusqlite::Result<_>>()
                .map_err(db_err(err()))?;
            // Nix 2.4x kept the key and the output name apart as its table
            // did, so an entry of that era has the bare hash in `drvPath`.
            if let Some((_, _, path, sigs)) = rows.into_iter().find(|(k, o, _, _)| {
                (k == &key || *k == key[..key.len() - id.output.len() - 1]) && o == &id.output
            }) {
                let mut r = Realisation::new(id.clone(), self.parse_path(&path)?);
                r.signatures = signatures(sigs);
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    /// Records `r` as Nix 2.35's `registerDrvOutput`: a realisation already
    /// there for the same output path gains `r`'s signatures, and another
    /// one for the same key is an error.
    pub fn register_realisation(&self, r: &Realisation) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let err = || format!("registering realisation '{}' in the Nix database", r.id);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err(err()))?;
        if !Self::has_table(&tx, "SchemaMigrations")? {
            tx.execute_batch(SCHEMA_MIGRATIONS).map_err(db_err(err()))?;
        }
        if !Self::has_table(&tx, "BuildTraceV3")? {
            tx.execute_batch(CA_SCHEMA).map_err(db_err(err()))?;
        }
        // Nix stores the derivation's base name here and its output's full
        // path, so that Nix and cranix read each other's entries.
        let key = r.id.drv_path.base_name().to_string();
        let out = self.dir.print(&r.out_path);
        let old: Option<(String, Option<String>)> = one(
            &tx,
            "select outputPath, signatures from BuildTraceV3 where drvPath = ? and outputName = ?",
            params![key, r.id.output],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(db_err(err()))?;
        match old {
            Some((path, sigs)) => {
                if path != out {
                    return Err(format!(
                        "Trying to register a realisation of '{}', but we already have another one locally.\nLocal:  {path}\nRemote: {out}",
                        r.id
                    ));
                }
                let mut all = signatures(sigs);
                all.extend(r.signatures.iter().cloned());
                let all: Vec<String> = all.into_iter().collect();
                run(
                    &tx,
                    "update BuildTraceV3 set signatures = ? where drvPath = ? and outputName = ?",
                    params![all.join(" "), key, r.id.output],
                )
                .map_err(db_err(err()))?;
            }
            None => {
                let sigs: Vec<&str> = r.signatures.iter().map(String::as_str).collect();
                run(&tx,
                    "insert into BuildTraceV3 (drvPath, outputName, outputPath, signatures) values (?, ?, ?, ?)",
                    params![key, r.id.output, out, sigs.join(" ")],
                )
                .map_err(db_err(err()))?;
            }
        }
        // Nix records the outputs of a derivation registered again, which
        // is how the build trace entries of Nix before 2.35 find the
        // derivation they name by hash modulo.
        let drv: Option<i64> = one(
            &tx,
            "select id from ValidPaths where path = ?",
            [key.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err(err()))?;
        if let Some(drv) = drv {
            for (name, path) in
                crate::Store::output_of_derivation(self.store().ok().as_ref(), &r.id.drv_path)
            {
                run(
                    &tx,
                    "insert or replace into DerivationOutputs (drv, id, path) values (?, ?, ?)",
                    params![drv, name, self.dir.print(&path)],
                )
                .map_err(db_err(err()))?;
            }
        }
        tx.commit().map_err(db_err(err()))
    }

    /// The realisations whose output is one of `paths`.
    pub fn realisations_of(&self, paths: &BTreeSet<StorePath>) -> Result<Vec<Realisation>> {
        let mut rows: Vec<(String, String, String)> = Vec::new();
        {
            let conn = self.conn.lock().unwrap();
            for (table, sql) in [
                (
                    "BuildTraceV3",
                    "select drvPath, outputName from BuildTraceV3 where outputPath = ?",
                ),
                (
                    "Realisations",
                    "select r.drvPath, r.outputName from Realisations as r \
                     join ValidPaths as v on r.outputPath = v.id where v.path = ?",
                ),
            ] {
                if !Self::has_table(&conn, table)? {
                    continue;
                }
                let mut stmt = conn
                    .prepare_cached(sql)
                    .map_err(db_err("querying realisations"))?;
                for p in paths {
                    let printed = self.dir.print(p);
                    let found = stmt
                        .query_map([&printed], |r| {
                            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                        })
                        .map_err(db_err("querying realisations"))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .map_err(db_err("querying realisations"))?;
                    rows.extend(found.into_iter().map(|(k, o)| (k, o, printed.clone())));
                }
            }
        }
        let mut out = Vec::new();
        for (key, output, printed) in rows {
            // Entries of Nix before 2.35 name their derivation by its hash
            // modulo; a valid derivation with the output is the one meant.
            let drv_path = match StorePath::from_base_name(&key) {
                // Nix names the derivation by its base name.
                Ok(d) if d.is_derivation() => Some(d),
                // Entries of Nix before 2.35 name it by its hash modulo.
                _ => self
                    .derivations_of_hash(&key, Some(&printed))
                    .map(|d| d.into_iter().next())?,
            };
            if let Some(drv_path) = drv_path
                && let Some(r) = self.query_realisation(&DrvOutput::new(drv_path, output))?
            {
                out.push(r);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out.dedup();
        Ok(out)
    }

    /// The derivation `ValidPaths` records for the path `path`, if any.
    fn deriver_of(&self, path: &str) -> Result<Option<StorePath>> {
        let conn = self.conn.lock().unwrap();
        let deriver: Option<Option<String>> = one(
            &conn,
            "select deriver from ValidPaths where path = ?",
            [path],
            |r| r.get(0),
        )
        .optional()
        .map_err(db_err("querying derivations"))?;
        drop(conn);
        Ok(deriver
            .flatten()
            .and_then(|d| match self.dir.to_store_path(&d) {
                Some((p, "")) => Some(p),
                _ => None,
            }))
    }

    /// The derivations whose hash modulo, in the form `<algo>:<base16>`,
    /// is `key`: Nix before 2.35 keyed its entries by it, against the
    /// derivations a build left in the store.
    ///
    /// A store holds the derivation a build made *and* its resolved form,
    /// which Nix 2.35 registers with pre-build output paths: only the first
    /// is one a build made. A hash can name other derivations still, when
    /// an input changed without its hash changing; Nix looked the
    /// derivation up by the output it made, so the deriver the store
    /// records for the output, when it has the hash, is the one an entry
    /// names.
    fn derivations_of_hash(&self, key: &str, out_path: Option<&str>) -> Result<Vec<StorePath>> {
        let want = match key.split_once(':') {
            Some(_) => key.to_string(),
            None => format!("sha256:{key}"),
        };
        let store = self.store()?;
        let drvs: Vec<StorePath> = store
            .valid_paths()?
            .into_iter()
            .filter(|p| p.is_derivation())
            .filter(|d| {
                store
                    .input_output_hash(d)
                    .is_ok_and(|h| format!("{}:{}", h.algo, h.to_base16()) == want)
            })
            .collect();
        if let Some(out) = out_path
            && let Some(d) = self.deriver_of(out)?
            && drvs.contains(&d)
        {
            // The output records the derivation a build made of it.
            return Ok(vec![d]);
        }
        // The resolved form of a derivation a build made is its twin: it
        // has the same name and differs only in the output paths Nix 2.35
        // registers before a build fills them in.
        let mut by_name: BTreeMap<String, Vec<StorePath>> = BTreeMap::new();
        for d in drvs {
            by_name.entry(d.name().to_string()).or_default().push(d);
        }
        let mut drvs: Vec<StorePath> = Vec::new();
        for (_, twins) in by_name {
            let filled: Vec<StorePath> = twins
                .iter()
                .filter(|d| self.a_build_made(d).unwrap_or(false))
                .cloned()
                .collect();
            // With both of a name, the one a build filled in is the entry's;
            // `ValidPaths` returns them in the order of their ids, as Nix
            // 2.4x found them.
            drvs.extend(if filled.is_empty() { twins } else { filled });
        }
        drvs.sort();
        Ok(drvs)
    }

    /// Whether the derivation `d` has the output paths a build leaves: a
    /// resolved form Nix 2.35 registers has them missing, but it is
    /// written with a name of its own.
    fn a_build_made(&self, d: &StorePath) -> Result<bool> {
        let store = self.store()?;
        let text = fs::read_to_string(store.real_path(d))
            .map_err(|e| format!("reading '{}': {e}", self.dir.print(d)))?;
        let drv = cranix_core::Derivation::parse(&self.dir, d.name(), &text)?;
        Ok(drv.is_impure()
            || drv
                .outputs
                .values()
                .all(|o| o.path.is_some() || o.kind() == cranix_core::OutputKind::Floating))
    }
}

/// The signatures of a row of the database, space-separated.
fn signatures(s: Option<String>) -> BTreeSet<String> {
    s.unwrap_or_default()
        .split_whitespace()
        .map(String::from)
        .collect()
}

/// Temporary roots and the garbage collector's lock, in Nix's protocol:
/// a process records the paths it is about to create or use in
/// `temproots/<pid>`, which it keeps locked while it lives, and while a
/// collector holds `gc.lock` it tells the collector through
/// `gc-socket/socket` instead.
impl NixDb {
    fn open_lock_file(path: &Path) -> Result<fs::File> {
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| format!("opening '{}': {e}", path.display()))
    }

    /// The locked temporary roots file of this process, created on first
    /// use as Nix's `createTempRootsFile`.
    fn temp_roots_file(&self) -> Result<std::sync::MutexGuard<'_, TempRoots>> {
        let mut guard = self.temp_roots.lock().unwrap();
        if guard.is_none() {
            let dir = self.state.join("temproots");
            fs::create_dir_all(&dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
            let path = dir.join(std::process::id().to_string());
            loop {
                // A file with this pid is stale: no two live processes
                // share one.
                let _ = fs::remove_file(&path);
                let f = Self::open_lock_file(&path)?;
                flock(&f, libc::LOCK_EX)
                    .map_err(|e| format!("locking '{}': {e}", path.display()))?;
                // A collector that removed the file before we locked it
                // wrote to it; try again.
                if f.metadata().map(|m| m.len()).unwrap_or(1) == 0 {
                    *guard = Some((f, Rooted::new()));
                    break;
                }
            }
        }
        Ok(guard)
    }

    /// Keeps `paths` from being collected while `holder` or else this
    /// process lives. A path that is valid after this stays so.
    pub fn add_temp_roots<'a>(
        &self,
        paths: impl IntoIterator<Item = &'a StorePath>,
        holder: Option<&Holder>,
    ) -> Result<()> {
        let mut guard = self.temp_roots_file()?;
        let (f, done) = guard.as_mut().expect("temporary roots file is open");
        let paths: BTreeSet<&StorePath> = paths.into_iter().collect();
        let count = |done: &mut Rooted| {
            let Some(h) = holder else {
                return done.extend(paths.iter().map(|p| ((*p).clone(), FOREVER)));
            };
            let mut held = h.paths.lock().unwrap();
            for p in &paths {
                if held.insert((*p).clone()) {
                    let n = done.entry((*p).clone()).or_default();
                    *n = n.saturating_add(1);
                }
            }
        };
        let new: BTreeSet<&StorePath> = paths
            .iter()
            .copied()
            .filter(|p| !done.contains_key(*p))
            .collect();
        if new.is_empty() {
            count(done);
            return Ok(());
        }
        // The file comes first: a collection that starts from now on reads
        // the roots there, and one that runs is told of them below.
        let text: String = new
            .iter()
            .map(|p| format!("{}\0", self.dir.print(p)))
            .collect();
        f.write_all(text.as_bytes())
            .map_err(|e| format!("recording temporary root: {e}"))?;
        let gc_lock = Self::open_lock_file(&self.state.join("gc.lock"))?;
        loop {
            if flock(&gc_lock, libc::LOCK_SH | libc::LOCK_NB).is_ok() {
                break;
            }
            // A collector is running: tell it about the root.
            let (sock, _link) = short_socket_path(&self.state.join("gc-socket"))?;
            if let Ok(mut s) = UnixStream::connect(&sock) {
                // A collection that ends as we connect may leave the
                // connection unanswered (on macOS it is never reset), so the
                // wait for the answer is bounded; then it starts over, with
                // the next collector or with `gc.lock` free.
                let told = s
                    .set_read_timeout(Some(GC_ANSWER_TIMEOUT))
                    .and_then(|()| s.set_write_timeout(Some(GC_ANSWER_TIMEOUT)))
                    .and_then(|()| {
                        new.iter().try_for_each(|p| {
                            s.write_all(format!("{}\n", self.dir.print(p)).as_bytes())?;
                            s.read_exact(&mut [0u8; 1])
                        })
                    });
                if told.is_ok() {
                    break;
                }
            }
            // The collector has not opened its socket yet, has just
            // finished, or did not answer.
            std::thread::sleep(Duration::from_millis(10));
        }
        count(done);
        Ok(())
    }

    /// The temporary roots of this process.
    pub(crate) fn own_temp_roots(&self) -> BTreeSet<StorePath> {
        let guard = self.temp_roots.lock().unwrap();
        guard
            .as_ref()
            .map(|r| r.1.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Stops rooting every path.
    pub(crate) fn release_temp_roots(&self) -> Result<()> {
        self.drop_temp_roots(|done| done.clear())
    }

    /// Takes back what `holder` rooted. What others need stays.
    fn release_holder(&self, holder: &BTreeSet<StorePath>) -> Result<()> {
        self.drop_temp_roots(|done| {
            for p in holder {
                match done.get_mut(p) {
                    Some(&mut FOREVER) | None => {}
                    Some(1) => {
                        done.remove(p);
                    }
                    Some(n) => *n -= 1,
                }
            }
        })
    }

    /// Lets `release` remove roots. The file is rewritten in place while
    /// holding `gc.lock` shared, so no collector reads it half written;
    /// while one runs, nothing is dropped.
    fn drop_temp_roots(&self, release: impl FnOnce(&mut Rooted)) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let mut guard = self.temp_roots.lock().unwrap();
        let Some((f, done)) = guard.as_mut() else {
            return Ok(());
        };
        let before = done.len();
        release(done);
        // What was dropped while a collection ran may still be in the file.
        let stale = done.is_empty() && f.metadata().is_ok_and(|m| m.len() > 0);
        if done.len() == before && !stale {
            return Ok(());
        }
        let gc_lock = Self::open_lock_file(&self.state.join("gc.lock"))?;
        if flock(&gc_lock, libc::LOCK_SH | libc::LOCK_NB).is_err() {
            return Ok(());
        }
        let text: String = done.keys().fold(String::new(), |mut s, p| {
            s.push_str(&self.dir.print(p));
            s.push('\0');
            s
        });
        let err = |e: std::io::Error| format!("rewriting temporary roots: {e}");
        f.seek(SeekFrom::Start(0)).map_err(err)?;
        f.write_all(text.as_bytes()).map_err(err)?;
        f.set_len(text.len() as u64).map_err(err)?;
        // Later roots are appended after the rewritten ones.
        f.seek(SeekFrom::End(0)).map_err(err)?;
        Ok(())
    }

    /// The temporary roots of other live processes. Files of processes
    /// that died are removed, as Nix's `findTempRoots`. This process's own
    /// roots do not count: a collection that is asked for runs apart from
    /// its builds, and the daemon passes the roots of its clients.
    fn temp_roots(&self) -> Result<BTreeSet<StorePath>> {
        let mut out = BTreeSet::new();
        let dir = self.state.join("temproots");
        // What cannot be read may keep a path alive.
        let err = |path: &Path, e: io::Error| format!("reading '{}': {e}", path.display());
        let entries = match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(out),
            r => r.map_err(|e| err(&dir, e))?,
        };
        let own = dir.join(std::process::id().to_string());
        for e in entries {
            let path = e.map_err(|e| err(&dir, e))?.path();
            let hidden = |n: &std::ffi::OsStr| n.as_encoded_bytes().starts_with(b".");
            if path == own || path.file_name().is_some_and(hidden) {
                continue;
            }
            let mut f = match fs::OpenOptions::new().read(true).write(true).open(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                r => r.map_err(|e| err(&path, e))?,
            };
            if flock(&f, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
                let _ = fs::remove_file(&path);
                let _ = f.write_all(b"d");
                continue;
            }
            let mut text = String::new();
            f.read_to_string(&mut text).map_err(|e| err(&path, e))?;
            for s in text.split('\0').filter(|s| !s.is_empty()) {
                if let Some((p, _)) = self.dir.to_store_path(s) {
                    out.insert(p);
                }
            }
        }
        Ok(out)
    }

    /// Waits until a collection can start.
    pub(crate) fn await_gc(&self) -> Result<()> {
        let lock_path = self.state.join("gc.lock");
        let lock = Self::open_lock_file(&lock_path)?;
        if flock(&lock, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
            return Ok(());
        }
        crate::note!("waiting for the big garbage collector lock...");
        flock(&lock, libc::LOCK_EX).map_err(|e| format!("locking '{}': {e}", lock_path.display()))
    }

    /// Waits for a running collection, and keeps others from starting until
    /// the file is closed.
    pub(crate) fn hold_off_gc(&self) -> Result<fs::File> {
        let lock_path = self.state.join("gc.lock");
        let lock = Self::open_lock_file(&lock_path)?;
        if flock(&lock, libc::LOCK_SH | libc::LOCK_NB).is_ok() {
            return Ok(lock);
        }
        crate::note!("waiting for the big garbage collector lock...");
        flock(&lock, libc::LOCK_SH)
            .map_err(|e| format!("locking '{}': {e}", lock_path.display()))?;
        Ok(lock)
    }

    /// Takes Nix's GC lock and listens for the roots that clients add
    /// while the collection runs. `None` while another process collects or
    /// holds collections off.
    pub fn start_gc(&self) -> Result<Option<GcSession>> {
        let lock_path = self.state.join("gc.lock");
        let lock = Self::open_lock_file(&lock_path)?;
        match flock(&lock, libc::LOCK_EX | libc::LOCK_NB) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            r => r.map_err(|e| format!("locking '{}': {e}", lock_path.display()))?,
        }
        let sock_dir = self.state.join("gc-socket");
        fs::create_dir_all(&sock_dir)
            .map_err(|e| format!("creating '{}': {e}", sock_dir.display()))?;
        let sock = sock_dir.join("socket");
        let _ = fs::remove_file(&sock);
        let listener = {
            let (short, _link) = short_socket_path(&sock_dir)?;
            UnixListener::bind(short)
                .map_err(|e| format!("listening on '{}': {e}", sock.display()))?
        };
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("listening on '{}': {e}", sock.display()))?;
        let roots = Arc::new(Mutex::new(BTreeSet::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let pending: Arc<Pending> = Arc::new((Mutex::new(None), std::sync::Condvar::new()));
        let thread = {
            let (roots, stop, dir) = (roots.clone(), stop.clone(), self.dir.clone());
            let pending = pending.clone();
            std::thread::spawn(move || serve_gc_socket(listener, &dir, &roots, &pending, &stop))
        };
        // Roots recorded before the lock was taken.
        roots.lock().unwrap().extend(self.temp_roots()?);
        Ok(Some(GcSession {
            _lock: lock,
            sock,
            roots,
            pending,
            stop,
            thread: Some(thread),
        }))
    }
}

/// A path for `dir/socket` that fits in a socket address (about 100
/// bytes): the path itself, or one through a short symlink to `dir`, which
/// is removed when the guard drops.
fn short_socket_path(dir: &Path) -> Result<(PathBuf, Option<TempLink>)> {
    let sock = dir.join("socket");
    if sock.as_os_str().len() < 100 {
        return Ok((sock, None));
    }
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let base = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let link = base.join(format!(
        "cranix-gc-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_file(&link);
    std::os::unix::fs::symlink(dir, &link)
        .map_err(|e| format!("creating '{}': {e}", link.display()))?;
    Ok((link.join("socket"), Some(TempLink(link))))
}

struct TempLink(PathBuf);

impl Drop for TempLink {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The hash part of the path the collector is deleting, which a client
/// that asks to root it must wait out: the client would otherwise write the
/// path while it is being removed.
type Pending = (Mutex<Option<String>>, std::sync::Condvar);

/// Answers clients that add temporary roots during a collection: one path
/// per line, each acknowledged with `1`.
fn serve_gc_socket(
    listener: UnixListener,
    dir: &StoreDir,
    roots: &Mutex<BTreeSet<StorePath>>,
    pending: &Pending,
    stop: &AtomicBool,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((mut s, _)) => {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while let Ok(1) = s.read(&mut byte) {
                    if byte[0] != b'\n' {
                        buf.push(byte[0]);
                        continue;
                    }
                    if let Some((p, _)) = dir.to_store_path(&String::from_utf8_lossy(&buf)) {
                        let hash = p.hash_part().to_string();
                        roots.lock().unwrap().insert(p);
                        // Not answered while the path is being deleted.
                        let mut cur = pending.0.lock().unwrap();
                        while cur.as_deref() == Some(hash.as_str()) && !stop.load(Ordering::Relaxed)
                        {
                            cur = pending
                                .1
                                .wait_timeout(cur, Duration::from_millis(50))
                                .unwrap()
                                .0;
                        }
                    }
                    buf.clear();
                    if s.write_all(b"1").is_err() {
                        break;
                    }
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

/// How long a process waits for the collector to confirm a temporary
/// root before it tries again.
const GC_ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// A running collection on a Nix store: holds `gc.lock` exclusively and
/// collects the temporary roots of other processes until dropped.
pub(crate) struct GcSession {
    _lock: fs::File,
    sock: PathBuf,
    roots: Arc<Mutex<BTreeSet<StorePath>>>,
    pending: Arc<Pending>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GcSession {
    /// Announces that the path with this hash part is about to be deleted.
    /// False when a client roots it: it is not to be deleted. After true,
    /// [`GcSession::end_removal`] must follow.
    pub fn begin_removal(&self, hash_part: &str) -> bool {
        *self.pending.0.lock().unwrap() = Some(hash_part.to_string());
        let rooted = self
            .roots
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.hash_part() == hash_part);
        if rooted {
            self.end_removal();
        }
        !rooted
    }

    /// The deletion is over: clients waiting for it are answered.
    pub fn end_removal(&self) {
        *self.pending.0.lock().unwrap() = None;
        self.pending.1.notify_all();
    }

    /// The temporary roots known so far.
    pub fn roots(&self) -> BTreeSet<StorePath> {
        self.roots.lock().unwrap().clone()
    }
}

impl Drop for GcSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = fs::remove_file(&self.sock);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;
    use crate::gc_roots::GcAction;

    /// Handles queued behind the database's creator all get their shared
    /// lock when it lets go, although macOS wakes only one `flock` waiter
    /// and the others would sleep until that one closes its database.
    #[test]
    fn handles_queued_behind_the_creator_all_open() {
        let dir = std::env::temp_dir().join(format!("cranix-lock-queue-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let creator = std::fs::File::create(dir.join("big-lock")).unwrap();
        flock(&creator, libc::LOCK_EX).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..3 {
            let (dir, tx) = (dir.clone(), tx.clone());
            std::thread::spawn(move || tx.send(big_lock(&dir)).unwrap());
        }
        std::thread::sleep(Duration::from_millis(100));
        flock(&creator, libc::LOCK_UN).unwrap();
        // Each handle is kept, as an open database keeps its lock.
        let held: Vec<_> = (0..3)
            .map(|n| {
                rx.recv_timeout(Duration::from_secs(10))
                    .unwrap_or_else(|_| panic!("only {n} of 3 handles got the lock"))
            })
            .collect();
        assert!(held.iter().all(Result::is_ok));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A first open that loses the race to create the database must not
    /// wait for the winner to close it: the winner holds its shared lock
    /// as long as it lives.
    #[test]
    fn init_does_not_wait_for_handles_on_a_created_database() {
        let dir = std::env::temp_dir().join(format!("cranix-init-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // The winner: its lock is held before the schema is there.
        let winner = big_lock(&dir).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let loser = {
            let dir = dir.clone();
            std::thread::spawn(move || tx.send(init(&dir)).unwrap())
        };
        std::thread::sleep(Duration::from_millis(100));
        std::fs::write(dir.join("schema"), SCHEMA_VERSION).unwrap();
        let r = rx.recv_timeout(Duration::from_secs(30));
        drop(winner);
        loser.join().unwrap();
        assert_eq!(r.expect("init waits for the shared lock"), Ok(()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A database cranix created keeps its WAL files, so a reader that
    /// may not write the directory can open it read-only.
    #[test]
    fn wal_files_stay_for_read_only_readers() {
        let tmp = std::env::temp_dir().join(format!("cranix-nixdb-wal-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let db = tmp.join("db");
        init(&db).unwrap();
        drop(NixDb::open(&tmp, &StoreDir::new("/nix/store")).unwrap());
        assert!(db.join("db.sqlite-wal").exists());
        assert!(db.join("db.sqlite-shm").exists());
        let ro = Connection::open_with_flags(
            db.join("db.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        let n: i64 = ro
            .query_row("select count(*) from ValidPaths", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A store laid out as `nix-store --init` with `local?store=…&state=…`.
    fn nix_store(tag: &str) -> (PathBuf, Store) {
        // A fresh store: a directory an earlier run left behind would hold
        // another database. Named by `tag` so that stores of other tests
        // are never taken for this one's.
        let tmp = std::env::temp_dir().join(format!(
            "cranix-nixdb-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or_default()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let store = Store::open_at(&tmp).unwrap();
        (tmp, store)
    }

    fn sql(tmp: &Path, q: &str) -> Vec<String> {
        let c = Connection::open(tmp.join("var/nix/db/db.sqlite")).unwrap();
        let rows = {
            let mut s = c.prepare(q).unwrap();
            let v: Vec<String> = s
                .query_map([], |r| {
                    Ok(match r.get_ref(0).unwrap() {
                        rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                        _ => r.get::<_, String>(0)?,
                    })
                })
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            v
        };
        // End the read transaction, so that the next write, in another
        // connection, need not wait for this one.
        let _ = c.execute_batch("commit");
        drop(c);
        rows
    }

    /// Writes derivation `idx`, which builds `content`, into `store`. Each
    /// index gets its own derivation name and the store hashes the bytes,
    /// so every derivation differs from the others.
    fn drv(store: &Store, idx: u32, content: &str) -> StorePath {
        // The derivations differ in their builder: the store hashes the
        // parsed text, which does not keep trailing white space.
        let text = format!(
            "Derive([(\"out\",\"\",\"\",\"\")],[],[],\"x86_64-linux\",\"/bin/sh\",[\"-c\",\"echo {idx}\",\"-c\",\"{content}\"],[])"
        );
        store
            .add_text(&format!("d-{idx}.drv"), text.as_bytes(), &BTreeSet::new())
            .unwrap()
    }

    #[test]
    fn paths_go_to_the_nix_database() {
        let (tmp, store) = nix_store("paths");
        let none = BTreeSet::new();
        let a = store.add_text("a", b"a", &none).unwrap();
        let b = store.add_text("b", b"b", &[a.clone()].into()).unwrap();
        let info = store.query_info(&b).unwrap().unwrap();
        assert_eq!(info.references, [a.clone()].into());
        assert!(info.ca.as_deref().unwrap().starts_with("text:sha256:"));
        assert_eq!(store.valid_paths().unwrap(), {
            let mut v = vec![a.clone(), b.clone()];
            v.sort();
            v
        });
        // Nix's encoding: full paths and base16 hashes.
        let rows = sql(
            &tmp,
            "select path || ' ' || hash from ValidPaths order by id",
        );
        assert_eq!(
            rows[0],
            format!("{} sha256:{}", store.dir.print(&a), info_hash(&store, &a))
        );
        assert!(
            !tmp.join("var/db").join(a.base_name()).exists(),
            "metadata file written as well"
        );

        store
            .add_signatures(&b, &["k:1".into(), "k:2".into()])
            .unwrap();
        store.add_signatures(&b, &["k:2".into()]).unwrap();
        assert_eq!(
            store.query_sigs(&b).unwrap(),
            vec!["k:1".to_string(), "k:2".to_string()]
        );
        assert!(!store.is_ultimate(&b).unwrap());
        assert!(store.registration_time(&b).unwrap() > 0);

        // A reference that is not valid is refused, as Nix does.
        let c = StorePath::from_base_name("00000000000000000000000000000000-c").unwrap();
        let mut bad = info.clone();
        bad.path = StorePath::from_base_name("11111111111111111111111111111111-d").unwrap();
        bad.references = [c].into();
        assert!(store.register(&bad).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }

    fn info_hash(store: &Store, p: &StorePath) -> String {
        store.query_info(p).unwrap().unwrap().nar_hash.to_base16()
    }

    /// A row as Nix 2.35.6 writes it: the derivation by its base name, the
    /// output by its full path, read back by cranix.
    #[test]
    fn a_row_of_nix_is_read() {
        let (tmp, store) = nix_store("nix-row");
        let none = BTreeSet::new();
        let drv_path = drv(&store, 41, "echo a > $out");
        let out = store.add_text("out", b"a", &none).unwrap();
        let signed_drv = drv(&store, 42, "echo b > $out");
        let signed_out = store.add_text("out", b"b", &none).unwrap();
        // Nix creates the table with its migration; do the same, then
        // insert through it rather than through cranix's writer.
        {
            // Nix's own DDL, then `insert into BuildTraceV3` as Nix binds it:
            // `to_string()` of the derivation is its base name, the output
            // its printed path.
            let c = Connection::open(tmp.join("var/nix/db/db.sqlite")).unwrap();
            c.execute_batch(&format!("{SCHEMA_MIGRATIONS}{CA_SCHEMA}"))
                .unwrap();
            let _ = c.execute_batch("begin immediate");
            for (d, o, sigs) in [(&drv_path, &out, ""), (&signed_drv, &signed_out, "k:1")] {
                c.execute(
                    "insert into BuildTraceV3 (drvPath, outputName, outputPath, signatures) values (?, ?, ?, ?)",
                    params![d.base_name(), "out", store.dir.print(o), sigs],
                )
                .unwrap();
            }
            let _ = c.execute_batch("commit");
        }
        let r = store
            .query_realisation(&DrvOutput::new(drv_path.clone(), "out"))
            .unwrap()
            .expect("the row of Nix is read");
        assert_eq!(r.out_path, out);
        let mut signed = Realisation::new(
            DrvOutput::new(signed_drv.clone(), "out"),
            signed_out.clone(),
        );
        signed.signatures.insert("k:1".into());
        assert_eq!(store.query_realisation(&signed.id).unwrap(), Some(signed));
        // And the entry found by its output names the derivation.
        let found = store.realisations_of(&[out.clone()].into()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, DrvOutput::new(drv_path, "out"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn realisations_go_to_the_nix_database() {
        let (tmp, store) = nix_store("realisations");
        let none = BTreeSet::new();
        let dep_drv = drv(&store, 1, "echo dep > $out");
        let d_drv = drv(&store, 2, "echo d > $out");
        let dep_out = store.add_text("dep", b"dep", &none).unwrap();
        let out = store
            .add_text("out", b"out", &[dep_out.clone()].into())
            .unwrap();
        let mut dep = Realisation::new(DrvOutput::new(dep_drv.clone(), "out"), dep_out.clone());
        dep.signatures.insert("builder-1:AAAA".into());
        let r = Realisation::new(DrvOutput::new(d_drv.clone(), "out"), out.clone());
        store.register_realisation(&dep).unwrap();
        store.register_realisation(&r).unwrap();

        // Nix 2.35's table, with the migration that creates it recorded.
        assert!(!tmp.join("var/nix/db/ca-schema").exists());
        assert_eq!(
            sql(&tmp, "select migration from SchemaMigrations"),
            vec!["20251017-ca-derivations".to_string()]
        );
        assert_eq!(
            sql(
                &tmp,
                "select drvPath || '|' || outputName || '|' || outputPath || '|' || signatures from BuildTraceV3 order by id"
            ),
            vec![
                // Nix names the derivation by its base name and its output
                // by the full path.
                format!(
                    "{}|out|{}|builder-1:AAAA",
                    dep_drv.base_name(),
                    store.dir.print(&dep_out)
                ),
                format!("{}|out|{}|", d_drv.base_name(), store.dir.print(&out)),
            ]
        );
        assert_eq!(store.query_realisation(&r.id).unwrap(), Some(r.clone()));
        assert_eq!(
            store.realisations_of(&[out.clone()].into()).unwrap(),
            vec![r.clone()]
        );
        // Registering the same output again adds its signatures.
        let mut signed = r.clone();
        signed.signatures.insert("builder-2:BBBB".into());
        store.register_realisation(&signed).unwrap();
        assert_eq!(
            store.query_realisation(&r.id).unwrap().unwrap().signatures,
            ["builder-2:BBBB".to_string()].into()
        );
        // Another output path for the same key is refused, as Nix does.
        let other = store.add_text("other", b"other", &none).unwrap();
        let clash = Realisation::new(r.id.clone(), other);
        assert!(store.register_realisation(&clash).is_err());
        let unrestrained = store.with_unrestrained_gc();

        // The entries outlive the paths they name, as they have no foreign
        // key to the store objects.
        let (dead, _) = unrestrained
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert_eq!(dead.len(), 5);
        assert_eq!(
            sql(&tmp, "select count(*) from BuildTraceV3"),
            vec!["2".to_string()]
        );
        // ...but a collected output is no realisation: a caller reads one
        // as "the output is present".
        assert!(store.query_realisation(&r.id).unwrap().is_none());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn entries_are_read_through_their_derivation() {
        let (tmp, store) = nix_store("derivation");
        let none = BTreeSet::new();
        // The derivation a build left in the store...
        let drv = drv(&store, 31, "echo a > $out");
        let out = store.add_text("out", b"a", &none).unwrap();
        // ...and its resolved form, which Nix 2.35 registers with the output
        // paths of the derivation it resolves: the two have the same name,
        // and a hash modulo that differs only in its name. A lookup by hash
        // alone names whichever `ValidPaths` returns first, which is the
        // one added first.
        let resolved = store
            .read_derivation(&drv)
            .and_then(|d| {
                store.add_text(
                    "resolved.drv",
                    d.to_aterm(&store.dir).as_bytes(),
                    &BTreeSet::new(),
                )
            })
            .unwrap();
        let out_r = store.add_text("out", b"resolved", &none).unwrap();
        let hash = store.input_output_hash(&drv).unwrap();
        // The store records the derivation that made an output in
        // `ValidPaths`, as its deriver.
        for (d, o) in [(&drv, &out), (&resolved, &out_r)] {
            let mut info = store.query_info(o).unwrap().unwrap();
            info.deriver = Some(d.clone());
            store.register(&info).unwrap();
        }
        if resolved > drv {
            // The test needs the case it is about; a store directory where
            // the derivation sorts first has nothing to show.
            eprintln!("skipped: {} sorts first", drv.base_name());
            let _ = fs::remove_dir_all(&tmp);
            return;
        }
        {
            let _ = store.is_valid(&out);
            let c = Connection::open(tmp.join("var/nix/db/db.sqlite")).unwrap();
            c.execute_batch(
                "create table Realisations (id integer primary key autoincrement not null, \
                 drvPath text not null, outputName text not null, outputPath integer not null, \
                 signatures text);",
            )
            .unwrap();
            c.execute(
                "insert into Realisations (drvPath, outputName, outputPath, signatures) values (?, 'out', ?, 'k:1')",
                params![
                    format!("{}:{}", hash.algo, hash.to_base16()),
                    c.query_row(
                        "select id from ValidPaths where path = ?",
                        [store.dir.print(&out)],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap()
                ],
            )
            .unwrap();
            let _ = c.execute_batch("commit");
        }
        let found = store.realisations_of(&[out.clone()].into()).unwrap();
        assert_eq!(found.len(), 1);
        // The output records the derivation a build made, not its twin.
        assert_eq!(found[0].id, DrvOutput::new(drv.clone(), "out"));
        assert_eq!(found[0].out_path, out);
        assert_eq!(found[0].signatures, ["k:1".to_string()].into());
        // Writing goes to 2.35's table; the entry of 2.4x stays as it was.
        store
            .register_realisation(&Realisation::new(found[0].id.clone(), out))
            .unwrap();
        assert_eq!(
            sql(&tmp, "select count(*) from Realisations"),
            vec!["1".to_string()]
        );
        assert_eq!(
            sql(&tmp, "select drvPath from BuildTraceV3"),
            vec![drv.base_name().to_string()]
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn old_entries_are_read_through_their_derivation() {
        let (tmp, store) = nix_store("legacy");
        let none = BTreeSet::new();
        // The derivation a build left, which an entry of Nix 2.4x hashes,
        // and the output its deriver records.
        let third_drv = store
            .read_derivation(&drv(&store, 3, "echo third > $out"))
            .and_then(|d| {
                store.add_text(
                    "d-3.drv",
                    d.to_aterm(&store.dir).as_bytes(),
                    &BTreeSet::new(),
                )
            })
            .unwrap();
        let third_out = store.add_text("out", b"third", &none).unwrap();
        let hash = store.input_output_hash(&third_drv).unwrap();
        {
            let mut info = store.query_info(&third_out).unwrap().unwrap();
            info.deriver = Some(third_drv.clone());
            store.register(&info).unwrap();
            // A read prepared before the write below would not see it.
            let _ = store.is_valid(&third_out);
            let c = Connection::open(tmp.join("var/nix/db/db.sqlite")).unwrap();
            c.execute_batch(
                "create table Realisations (id integer primary key autoincrement not null, \
                 drvPath text not null, outputName text not null, outputPath integer not null, \
                 signatures text);",
            )
            .unwrap();
            c.execute(
                "insert into Realisations (drvPath, outputName, outputPath, signatures) values (?, 'out', ?, 'k:1')",
                params![
                    format!("{}:{}", hash.algo, hash.to_base16()),
                    c.query_row(
                        "select id from ValidPaths where path = ?",
                        [store.dir.print(&third_out)],
                        |r| r.get::<_, i64>(0),
                    )
                    .unwrap()
                ],
            )
            .unwrap();
            let _ = c.execute_batch("commit");
        }
        let r = store.realisations_of(&[third_out.clone()].into()).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].id, DrvOutput::new(third_drv.clone(), "out"));
        assert_eq!(r[0].out_path, third_out);
        assert_eq!(r[0].signatures, ["k:1".to_string()].into());
        assert_eq!(
            store.query_realisation(&r[0].id).unwrap(),
            Some(r[0].clone())
        );

        // Writing goes to the new table; the old one stays as it was.
        store
            .register_realisation(&Realisation::new(r[0].id.clone(), third_out))
            .unwrap();
        assert_eq!(
            sql(&tmp, "select drvPath from BuildTraceV3"),
            vec![third_drv.base_name().to_string()]
        );
        assert_eq!(
            sql(&tmp, "select count(*) from Realisations"),
            vec!["1".to_string()]
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn roots_live_where_nix_keeps_them() {
        let (tmp, store) = nix_store("roots");
        let none = BTreeSet::new();
        let kept = store.add_text("kept", b"kept", &none).unwrap();
        let temp = store.add_text("temp", b"temp", &none).unwrap();
        let gone = store.add_text("gone", b"gone", &none).unwrap();
        let link = tmp.join("result");
        std::os::unix::fs::symlink(store.dir.print(&kept), &link).unwrap();
        store.add_indirect_root(&link).unwrap();
        let auto: Vec<_> = fs::read_dir(tmp.join("var/nix/gcroots/auto"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(auto.len(), 1);
        assert_eq!(fs::read_link(auto[0].path()).unwrap(), link);

        // Another process's temporary roots: a locked file in Nix's format.
        let other = tmp.join("var/nix/temproots/999999999");
        fs::write(&other, format!("{}\0", store.dir.print(&temp))).unwrap();
        let held = fs::File::open(&other).unwrap();
        // flock locks belong to the open file, so this one holds against
        // the collector's own.
        flock(&held, libc::LOCK_EX).unwrap();
        let (dead, _) = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert_eq!(dead, vec![gone.clone()]);
        assert!(store.is_valid(&temp));
        // Once its owner is gone the file is stale and removed. Closing alone
        // does not unlock it while a process another test just forked holds a
        // copy of the descriptor.
        flock(&held, libc::LOCK_UN).unwrap();
        drop(held);
        let (dead, _) = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert!(dead.contains(&temp));
        assert!(!other.exists());
        assert!(store.is_valid(&kept));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn released_temp_roots_leave_the_file() {
        let (tmp, store) = nix_store("release");
        let none = BTreeSet::new();
        let a = store.add_text("a", b"a", &none).unwrap();
        let b = store.add_text("b", b"b", &none).unwrap();
        let file = tmp
            .join("var/nix/temproots")
            .join(std::process::id().to_string());
        let read = || fs::read_to_string(&file).unwrap();
        assert!(read().contains(a.base_name()) && read().contains(b.base_name()));
        store.release_temp_roots().unwrap();
        store.add_temp_root(&b).unwrap();
        // A path stays as long as one of its holders.
        let (one, two) = (store.holding(), store.holding());
        for s in [&one, &one, &two] {
            s.add_temp_roots([&a, &b]).unwrap();
        }
        drop(one);
        assert!(read().contains(a.base_name()));
        drop(two);
        assert_eq!(read(), format!("{}\0", store.dir.print(&b)));
        // Rooting again appends after the kept roots.
        store.add_temp_root(&a).unwrap();
        assert_eq!(
            read(),
            format!("{}\0{}\0", store.dir.print(&b), store.dir.print(&a))
        );
        // Nothing is dropped while a collector holds the GC lock.
        let gc = NixDb::open_lock_file(&tmp.join("var/nix/gc.lock")).unwrap();
        flock(&gc, libc::LOCK_EX).unwrap();
        store.release_temp_roots().unwrap();
        assert!(read().contains(b.base_name()));
        // A program that another test starts may still have the file open.
        flock(&gc, libc::LOCK_UN).unwrap();
        store.release_temp_roots().unwrap();
        assert_eq!(read(), "");
        let _ = fs::remove_dir_all(&tmp);
    }

    /// A process that needs a path tells the collector that runs, and
    /// waits while that very path is being deleted.
    #[test]
    fn a_running_collection_learns_of_roots() {
        let (tmp, store) = nix_store("gc-socket");
        let none = BTreeSet::new();
        let path = |n: &str| store.add_text(n, n.as_bytes(), &none).unwrap();
        let (a, b) = (path("a"), path("b"));
        store.release_temp_roots().unwrap();
        let state = tmp.join("var/nix");
        let db = NixDb::open(&state, &store.dir).unwrap();
        // A program that another test starts may have the lock for a moment.
        let gc = loop {
            match db.start_gc().unwrap() {
                Some(gc) => break gc,
                None => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        assert!(db.start_gc().unwrap().is_none());
        assert!(gc.roots().is_empty());
        db.add_temp_roots([&a], None).unwrap();
        assert_eq!(gc.roots(), [a.clone()].into());
        assert!(!gc.begin_removal(a.hash_part()));
        assert!(gc.begin_removal(b.hash_part()));
        let ended = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                db.add_temp_roots([&b], None).unwrap();
                assert!(ended.load(Ordering::SeqCst));
            });
            while !gc.roots().contains(&b) {
                std::thread::sleep(Duration::from_millis(5));
            }
            std::thread::sleep(Duration::from_millis(50));
            ended.store(true, Ordering::SeqCst);
            gc.end_removal();
        });
        assert!(format!("{db:?}").contains("state"));
        drop(gc);
        db.release_temp_roots().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }
}
