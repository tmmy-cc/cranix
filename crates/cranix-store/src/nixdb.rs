//! Nix's own metadata database. A store that Nix made (`/nix/store` with
//! `/nix/var/nix/db/db.sqlite`, or a chroot store of `local?root=…`) keeps
//! its valid paths in SQLite; cranix reads and writes them there in Nix's
//! schema, so both tools see the same store.
//!
//! As Nix does, a handle holds a shared lock on `db/big-lock` while it is
//! open (Nix takes it exclusively only to migrate the schema), and writes
//! go through SQLite's write-ahead log in immediate transactions.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use cranix_core::hash::Hash;
use cranix_core::{StoreDir, StorePath};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::realisation::{DrvOutput, Realisation};
use crate::{PathInfo, Result, flock};

/// The `db/schema` version of Nix 2.24 and later, whose tables match.
const SCHEMA_VERSION: &str = "10";
/// The `db/ca-schema` version that marks the realisation tables as made.
const CA_SCHEMA_VERSION: &str = "4";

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

/// The tables Nix created for content-addressed derivations up to
/// CA-schema version 4, where the store keeps its realisations.
const CA_SCHEMA: &str = "
create table if not exists Realisations (
    id integer primary key autoincrement not null,
    drvPath text not null,
    outputName text not null, -- symbolic output id, usually \"out\"
    outputPath integer not null,
    signatures text, -- space-separated list
    foreign key (outputPath) references ValidPaths(id) on delete cascade
);
create index if not exists IndexRealisations on Realisations(drvPath, outputName);
create trigger if not exists DeleteSelfRefsViaRealisations before delete on ValidPaths
  begin
    delete from RealisationsRefs where realisationReference in (
      select id from Realisations where outputPath = old.id
    );
  end;
create table if not exists RealisationsRefs (
    referrer integer not null,
    realisationReference integer,
    foreign key (referrer) references Realisations(id) on delete cascade,
    foreign key (realisationReference) references Realisations(id) on delete restrict
);
create index if not exists IndexRealisationsRefsRealisationReference on RealisationsRefs(realisationReference);
create index if not exists IndexRealisationsRefs on RealisationsRefs(referrer);
create index if not exists IndexRealisationsRefsOnOutputPath on Realisations(outputPath);
";

/// What a row of `ValidPaths` holds beyond [`PathInfo`].
pub(crate) struct Row {
    pub info: PathInfo,
    pub registration_time: u64,
    pub ultimate: bool,
    pub sigs: Vec<String>,
}

/// This process's temporary roots file and the roots written to it.
type TempRoots = Option<(fs::File, BTreeSet<StorePath>)>;

pub(crate) struct NixDb {
    /// Nix's state directory, `…/var/nix`.
    state: PathBuf,
    dir: StoreDir,
    conn: Mutex<Connection>,
    /// Shared `flock` on `db/big-lock` for the handle's lifetime.
    _big_lock: Option<fs::File>,
    /// `temproots/<pid>`, locked while this process lives, and the paths
    /// written to it, once a path has been rooted.
    temp_roots: Mutex<TempRoots>,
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
    flock(&lock, libc::LOCK_EX).map_err(|e| format!("locking '{}': {e}", lock_path.display()))?;
    let schema = db_dir.join("schema");
    if schema.exists() {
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

impl NixDb {
    /// Opens Nix's database below the state directory `state`, creating
    /// it as `nix-store --init` does when there is none.
    pub fn open(state: &Path, dir: &StoreDir) -> Result<NixDb> {
        let db_dir = state.join("db");
        let db_file = db_dir.join("db.sqlite");
        if !db_dir.join("schema").exists() {
            init(&db_dir)?;
        }
        let schema = fs::read_to_string(db_dir.join("schema")).unwrap_or_default();
        if schema.trim() != SCHEMA_VERSION {
            return Err(format!(
                "Nix database '{}' has schema version '{}'; cranix reads version {SCHEMA_VERSION}",
                db_file.display(),
                schema.trim()
            ));
        }
        let lock_path = db_dir.join("big-lock");
        let big_lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_path)
            .or_else(|_| fs::File::open(&lock_path))
            .map_err(|e| format!("opening '{}': {e}", lock_path.display()))?;
        flock(&big_lock, libc::LOCK_SH)
            .map_err(|e| format!("locking '{}': {e}", lock_path.display()))?;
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
        conn.execute_batch("pragma foreign_keys = 1; pragma synchronous = normal;")
            .map_err(db_err("configuring the Nix database"))?;
        if !conn.is_readonly(rusqlite::MAIN_DB).unwrap_or(true) {
            conn.query_row("pragma journal_mode = wal", [], |_| Ok(()))
                .map_err(db_err("configuring the Nix database"))?;
            persist_wal(&conn);
        }
        Ok(NixDb {
            state: state.to_path_buf(),
            dir: dir.clone(),
            conn: Mutex::new(conn),
            _big_lock: Some(big_lock),
            temp_roots: Mutex::new(None),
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
            state: state.to_path_buf(),
            dir: dir.clone(),
            conn: Mutex::new(conn),
            _big_lock: None,
            temp_roots: Mutex::new(None),
        })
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
        conn.query_row(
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
        let row = conn
            .query_row(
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
        let mut stmt = conn
            .prepare_cached(
                "select path from Refs join ValidPaths on reference = id where referrer = ?",
            )
            .map_err(db_err(err()))?;
        let refs: Vec<String> = stmt
            .query_map([id], |r| r.get(0))
            .map_err(db_err(err()))?
            .collect::<rusqlite::Result<_>>()
            .map_err(db_err(err()))?;
        let mut references = BTreeSet::new();
        for r in refs {
            references.insert(self.parse_path(&r)?);
        }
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

    /// Records `info` as valid, as Nix's `registerValidPath`: an existing
    /// row keeps its id and gets the new metadata. Every reference other
    /// than the path itself must be valid already. `outputs` are the
    /// output paths of a `.drv` file, for `DerivationOutputs`.
    pub fn register(&self, info: &PathInfo, outputs: &BTreeMap<String, StorePath>) -> Result<()> {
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
        let existing: Option<i64> = tx
            .query_row("select id from ValidPaths where path = ?", [&path], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err(err()))?;
        let id = match existing {
            Some(id) => {
                tx.execute(
                    "update ValidPaths set narSize = ?, hash = ?, ultimate = 1, deriver = coalesce(?, deriver), ca = ? where id = ?",
                    params![info.nar_size as i64, hash, deriver, info.ca, id],
                )
                .map_err(db_err(err()))?;
                id
            }
            None => {
                tx.execute(
                    "insert into ValidPaths (path, hash, registrationTime, deriver, narSize, ultimate, sigs, ca) values (?, ?, ?, ?, ?, 1, '', ?)",
                    params![path, hash, now, deriver, info.nar_size as i64, info.ca],
                )
                .map_err(db_err(err()))?;
                tx.last_insert_rowid()
            }
        };
        for r in &info.references {
            let rp = self.dir.print(r);
            let rid: Option<i64> = tx
                .query_row("select id from ValidPaths where path = ?", [&rp], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(db_err(err()))?;
            let rid = rid.ok_or_else(|| {
                format!("cannot register '{path}': its reference '{rp}' is not valid")
            })?;
            tx.execute(
                "insert or replace into Refs (referrer, reference) values (?, ?)",
                [id, rid],
            )
            .map_err(db_err(err()))?;
        }
        for (name, out) in outputs {
            tx.execute(
                "insert or replace into DerivationOutputs (drv, id, path) values (?, ?, ?)",
                params![id, name, self.dir.print(out)],
            )
            .map_err(db_err(err()))?;
        }
        tx.commit().map_err(db_err(err()))
    }

    /// Adds the signatures in `sigs` that `p` lacks.
    pub fn add_signatures(&self, p: &StorePath, sigs: &[String]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let path = self.dir.print(p);
        let err = || format!("updating '{path}' in the Nix database");
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err(err()))?;
        let have: Option<Option<String>> = tx
            .query_row("select sigs from ValidPaths where path = ?", [&path], |r| {
                r.get(0)
            })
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
        tx.execute(
            "update ValidPaths set sigs = ? where path = ?",
            params![all.join(" "), path],
        )
        .map_err(db_err(err()))?;
        tx.commit().map_err(db_err(err()))
    }

    /// Marks `p` as fetched from a substituter (`ultimate` cleared).
    pub fn mark_substituted(&self, p: &StorePath) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "update ValidPaths set ultimate = null where path = ?",
            [self.dir.print(p)],
        )
        .map(|_| ())
        .map_err(db_err(format!(
            "updating '{}' in the Nix database",
            self.dir.print(p)
        )))
    }

    pub fn valid_paths(&self) -> Result<Vec<StorePath>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("select path from ValidPaths")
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

    /// Forgets `p`. Its referrers other than itself must be gone already;
    /// its realisations go with it.
    pub fn unregister(&self, p: &StorePath) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("delete from ValidPaths where path = ?", [self.dir.print(p)])
            .map(|_| ())
            .map_err(db_err(format!(
                "unregistering '{}' from the Nix database",
                self.dir.print(p)
            )))
    }

    fn has_ca_schema(conn: &Connection) -> Result<bool> {
        conn.query_row(
            "select 1 from sqlite_master where type = 'table' and name = 'Realisations'",
            [],
            |_| Ok(()),
        )
        .optional()
        .map(|r| r.is_some())
        .map_err(db_err("querying the Nix database"))
    }

    fn realisation_core(
        conn: &Connection,
        id: &DrvOutput,
    ) -> rusqlite::Result<Option<(i64, String, Option<String>)>> {
        conn.query_row(
            "select Realisations.id, path, signatures from Realisations join ValidPaths on outputPath = ValidPaths.id \
             where drvPath = ? and outputName = ?",
            params![drv_hash_str(id), id.output],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
    }

    pub fn query_realisation(&self, id: &DrvOutput) -> Result<Option<Realisation>> {
        let conn = self.conn.lock().unwrap();
        if !Self::has_ca_schema(&conn)? {
            return Ok(None);
        }
        let err = || format!("querying realisation '{id}' in the Nix database");
        let Some((rid, path, sigs)) = Self::realisation_core(&conn, id).map_err(db_err(err()))?
        else {
            return Ok(None);
        };
        let mut r = Realisation::new(id.clone(), self.parse_path(&path)?);
        r.signatures = sigs
            .unwrap_or_default()
            .split_whitespace()
            .map(String::from)
            .collect();
        let mut stmt = conn
            .prepare_cached(
                "select drvPath, outputName, path from RealisationsRefs \
                 join Realisations on realisationReference = Realisations.id \
                 join ValidPaths on outputPath = ValidPaths.id where referrer = ?",
            )
            .map_err(db_err(err()))?;
        let deps: Vec<(String, String, String)> = stmt
            .query_map([rid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .map_err(db_err(err()))?
            .collect::<rusqlite::Result<_>>()
            .map_err(db_err(err()))?;
        for (h, o, p) in deps {
            r.dependent_realisations
                .insert(DrvOutput::parse(&format!("{h}!{o}"))?, self.parse_path(&p)?);
        }
        Ok(Some(r))
    }

    /// Records `r` as Nix's `registerDrvOutput`: a realisation already
    /// there for the same output path gains `r`'s signatures.
    pub fn register_realisation(&self, r: &Realisation) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let err = || format!("registering realisation '{}' in the Nix database", r.id);
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err(err()))?;
        if !Self::has_ca_schema(&tx)? {
            tx.execute_batch(CA_SCHEMA).map_err(db_err(err()))?;
            let file = self.state.join("db/ca-schema");
            crate::fsutil::write_atomic(&file, CA_SCHEMA_VERSION.as_bytes())?;
        }
        let out = self.dir.print(&r.out_path);
        let out_id: i64 = tx
            .query_row("select id from ValidPaths where path = ?", [&out], |r| {
                r.get(0)
            })
            .optional()
            .map_err(db_err(err()))?
            .ok_or_else(|| {
                format!(
                    "cannot register realisation '{}': '{out}' is not valid",
                    r.id
                )
            })?;
        let rid = match Self::realisation_core(&tx, &r.id).map_err(db_err(err()))? {
            Some((rid, path, sigs)) => {
                if path != out {
                    return Err(format!(
                        "realisation '{}' maps to '{path}' in the Nix database, not to '{out}'",
                        r.id
                    ));
                }
                let mut all: BTreeSet<String> = sigs
                    .unwrap_or_default()
                    .split_whitespace()
                    .map(String::from)
                    .collect();
                all.extend(r.signatures.iter().cloned());
                let all: Vec<String> = all.into_iter().collect();
                tx.execute(
                    "update Realisations set signatures = ? where id = ?",
                    params![all.join(" "), rid],
                )
                .map_err(db_err(err()))?;
                rid
            }
            None => {
                let sigs: Vec<&str> = r.signatures.iter().map(String::as_str).collect();
                tx.execute(
                    "insert into Realisations (drvPath, outputName, outputPath, signatures) values (?, ?, ?, ?)",
                    params![drv_hash_str(&r.id), r.id.output, out_id, sigs.join(" ")],
                )
                .map_err(db_err(err()))?;
                tx.last_insert_rowid()
            }
        };
        for dep in r.dependent_realisations.keys() {
            let Some((dep_id, _, _)) = Self::realisation_core(&tx, dep).map_err(db_err(err()))?
            else {
                return Err(format!(
                    "cannot register realisation '{}': its dependency '{dep}' is not registered",
                    r.id
                ));
            };
            let have: Option<i64> = tx
                .query_row(
                    "select 1 from RealisationsRefs where referrer = ? and realisationReference = ?",
                    [rid, dep_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err(err()))?;
            if have.is_none() {
                tx.execute(
                    "insert into RealisationsRefs (referrer, realisationReference) values (?, ?)",
                    [rid, dep_id],
                )
                .map_err(db_err(err()))?;
            }
        }
        tx.commit().map_err(db_err(err()))
    }

    /// The realisations whose output is one of `paths`.
    pub fn realisations_of(&self, paths: &BTreeSet<StorePath>) -> Result<Vec<Realisation>> {
        let ids: Vec<(String, String)> = {
            let conn = self.conn.lock().unwrap();
            if !Self::has_ca_schema(&conn)? {
                return Ok(Vec::new());
            }
            let mut stmt = conn
                .prepare_cached(
                    "select drvPath, outputName from Realisations join ValidPaths on outputPath = ValidPaths.id where path = ?",
                )
                .map_err(db_err("querying realisations"))?;
            let mut ids = Vec::new();
            for p in paths {
                let rows = stmt
                    .query_map([self.dir.print(p)], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(db_err("querying realisations"))?;
                ids.extend(
                    rows.collect::<rusqlite::Result<Vec<_>>>()
                        .map_err(db_err("querying realisations"))?,
                );
            }
            ids
        };
        let mut out = Vec::new();
        for (h, o) in ids {
            out.extend(self.query_realisation(&DrvOutput::parse(&format!("{h}!{o}"))?)?);
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }
}

/// `DrvOutput::strHash` of Nix: the derivation hash as `<algo>:<base16>`.
fn drv_hash_str(id: &DrvOutput) -> String {
    format!("{}:{}", id.drv_hash.algo, id.drv_hash.to_base16())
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
                    *guard = Some((f, BTreeSet::new()));
                    break;
                }
            }
        }
        Ok(guard)
    }

    /// Keeps `p` from being collected while this process lives.
    pub fn add_temp_root(&self, p: &StorePath) -> Result<()> {
        let mut guard = self.temp_roots_file()?;
        if guard.as_ref().is_some_and(|(_, done)| done.contains(p)) {
            return Ok(());
        }
        let printed = self.dir.print(p);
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
                    .and_then(|()| s.write_all(format!("{printed}\n").as_bytes()))
                    .and_then(|()| s.read_exact(&mut [0u8; 1]));
                if told.is_ok() {
                    break;
                }
            }
            // The collector has not opened its socket yet, has just
            // finished, or did not answer.
            std::thread::sleep(Duration::from_millis(10));
        }
        let (f, done) = guard.as_mut().expect("temporary roots file is open");
        f.write_all(format!("{printed}\0").as_bytes())
            .map_err(|e| format!("recording temporary root: {e}"))?;
        done.insert(p.clone());
        Ok(())
    }

    /// Stops rooting `paths`, or every path when `None`. The file is
    /// rewritten in place while holding `gc.lock` shared, so no collector
    /// reads it half written; while one runs, nothing is dropped.
    pub fn release_temp_roots(&self, paths: Option<&BTreeSet<StorePath>>) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        let mut guard = self.temp_roots.lock().unwrap();
        let Some((f, done)) = guard.as_mut() else {
            return Ok(());
        };
        let before = done.len();
        match paths {
            Some(ps) => done.retain(|p| !ps.contains(p)),
            None => done.clear(),
        }
        if done.len() == before {
            return Ok(());
        }
        let gc_lock = Self::open_lock_file(&self.state.join("gc.lock"))?;
        if flock(&gc_lock, libc::LOCK_SH | libc::LOCK_NB).is_err() {
            return Ok(());
        }
        let text: String = done.iter().fold(String::new(), |mut s, p| {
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
    /// roots do not count: cranix guards its own work with the store lock
    /// and, in the daemon, with the clients' roots.
    fn temp_roots(&self) -> Result<BTreeSet<StorePath>> {
        let mut out = BTreeSet::new();
        let dir = self.state.join("temproots");
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(out);
        };
        let own = dir.join(std::process::id().to_string());
        for e in entries.flatten() {
            let path = e.path();
            if path == own {
                continue;
            }
            let Ok(mut f) = fs::OpenOptions::new().read(true).write(true).open(&path) else {
                continue;
            };
            if flock(&f, libc::LOCK_EX | libc::LOCK_NB).is_ok() {
                let _ = fs::remove_file(&path);
                let _ = f.write_all(b"d");
                continue;
            }
            let mut text = String::new();
            let _ = f.read_to_string(&mut text);
            for s in text.split('\0').filter(|s| !s.is_empty()) {
                if let Some((p, _)) = self.dir.to_store_path(s) {
                    out.insert(p);
                }
            }
        }
        Ok(out)
    }

    /// Takes Nix's GC lock and listens for the roots that clients add
    /// while the collection runs.
    pub fn start_gc(&self) -> Result<GcSession> {
        let lock_path = self.state.join("gc.lock");
        let lock = Self::open_lock_file(&lock_path)?;
        flock(&lock, libc::LOCK_EX)
            .map_err(|e| format!("locking '{}': {e}", lock_path.display()))?;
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
        let thread = {
            let (roots, stop, dir) = (roots.clone(), stop.clone(), self.dir.clone());
            std::thread::spawn(move || serve_gc_socket(listener, &dir, &roots, &stop))
        };
        // Roots recorded before the lock was taken.
        roots.lock().unwrap().extend(self.temp_roots()?);
        Ok(GcSession {
            _lock: lock,
            sock,
            roots,
            stop,
            thread: Some(thread),
        })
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

/// Answers clients that add temporary roots during a collection: one path
/// per line, each acknowledged with `1`.
fn serve_gc_socket(
    listener: UnixListener,
    dir: &StoreDir,
    roots: &Mutex<BTreeSet<StorePath>>,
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
                        roots.lock().unwrap().insert(p);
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
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl GcSession {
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
        let tmp = std::env::temp_dir().join(format!("cranix-nixdb-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let db = tmp.join("var/nix/db");
        fs::create_dir_all(&db).unwrap();
        fs::write(db.join("schema"), "10").unwrap();
        Connection::open(db.join("db.sqlite"))
            .unwrap()
            .execute_batch(super::SCHEMA)
            .unwrap();
        let store = Store::open_at(&tmp).unwrap();
        (tmp, store)
    }

    fn sql(tmp: &Path, q: &str) -> Vec<String> {
        let c = Connection::open(tmp.join("var/nix/db/db.sqlite")).unwrap();
        let mut s = c.prepare(q).unwrap();
        s.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect()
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
        assert!(store.is_ultimate(&b).unwrap());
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

    #[test]
    fn realisations_go_to_the_nix_database() {
        let (tmp, store) = nix_store("realisations");
        let none = BTreeSet::new();
        let dep_out = store.add_text("dep", b"dep", &none).unwrap();
        let out = store
            .add_text("out", b"out", &[dep_out.clone()].into())
            .unwrap();
        let dep = Realisation::new(
            DrvOutput {
                drv_hash: Hash::sha256(b"dep-drv"),
                output: "out".into(),
            },
            dep_out.clone(),
        );
        let mut r = Realisation::new(
            DrvOutput {
                drv_hash: Hash::sha256(b"drv"),
                output: "out".into(),
            },
            out.clone(),
        );
        r.dependent_realisations
            .insert(dep.id.clone(), dep_out.clone());
        store.register_realisation(&dep).unwrap();
        store.register_realisation(&r).unwrap();
        assert_eq!(
            fs::read_to_string(tmp.join("var/nix/db/ca-schema")).unwrap(),
            "4"
        );
        assert_eq!(store.query_realisation(&r.id).unwrap(), Some(r.clone()));
        assert_eq!(
            store.realisations_of(&[out.clone()].into()).unwrap(),
            vec![r.clone()]
        );
        assert_eq!(
            sql(&tmp, "select drvPath from Realisations order by id")[1],
            format!("sha256:{}", Hash::sha256(b"drv").to_base16())
        );

        // Collecting both paths drops their realisations with them; the
        // referrer goes first, as the foreign keys demand.
        let (dead, _) = store
            .collect_garbage_with(GcAction::DeleteDead, &none, &none, u64::MAX)
            .unwrap();
        assert_eq!(dead.len(), 2);
        assert_eq!(store.query_realisation(&r.id).unwrap(), None);
        assert!(sql(&tmp, "select drvPath from Realisations").is_empty());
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
        // Once its owner is gone the file is stale and removed.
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
        store.release_temp_roots(Some(&[a.clone()].into())).unwrap();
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
        store.release_temp_roots(None).unwrap();
        assert!(read().contains(b.base_name()));
        drop(gc);
        store.add_temp_root(&a).unwrap();
        store.release_temp_roots(None).unwrap();
        assert_eq!(read(), "");
        let _ = fs::remove_dir_all(&tmp);
    }
}
