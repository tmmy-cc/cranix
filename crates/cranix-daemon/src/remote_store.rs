//! The operations remote building and `--store URI` need, over either a
//! worker protocol connection (`daemon`, `unix://`, `ssh-ng://`) or a
//! serve protocol one (`ssh://`).

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::sync::Arc;

use cranix_core::{Derivation, StoreDir, StorePath};
use cranix_store::cancel::Cancel;
use cranix_store::realisation::Realisation;
use cranix_store::{Missing, PathInfo, Registered};

use crate::client::{ClientOptions, Connection, LogOptions, StoreUri, UriKind};
use crate::proto::{BuildResult, DerivedPath};
use crate::serve::ServeConnection;

pub type Result<T> = std::result::Result<T, String>;

/// Writes the NAR of a path being copied.
pub type NarOf<'a> = dyn Fn(&PathInfo, &mut dyn Write) -> io::Result<()> + Sync + 'a;

pub trait RemoteStore: Send {
    /// What ends an exchange with the store that another thread waits for.
    fn link(&self) -> Link;
    fn store_dir(&self) -> &StoreDir;
    fn set_store_dir(&mut self, sd: StoreDir);
    fn set_log(&mut self, log: LogOptions);
    fn set_options(&mut self, opts: &ClientOptions) -> Result<()>;
    fn query_valid_paths(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>>;
    /// [`RemoteStore::query_valid_paths`] once the store has fetched what
    /// its caches have of `ps`.
    fn valid_or_substituted(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>>;
    /// The valid paths among `ps` once the store has substituted what it can
    /// of them.
    fn substitute_and_query(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>>;
    /// The paths its substituters have, where the protocol can say.
    fn query_substitutable_paths(
        &mut self,
        _: &BTreeSet<StorePath>,
    ) -> Result<BTreeSet<StorePath>> {
        Ok(BTreeSet::new())
    }
    fn query_path_info(&mut self, p: &StorePath) -> Result<Option<PathInfo>>;
    /// [`RemoteStore::query_path_info`] with what the store recorded of the
    /// path, as far as the protocol can say.
    fn query_registered(&mut self, p: &StorePath) -> Result<Option<(PathInfo, Registered)>>;
    /// Every valid path, where the protocol can say.
    fn query_all_valid_paths(&mut self) -> Result<BTreeSet<StorePath>> {
        Err("operation 'queryAllValidPaths' is not supported by this store".into())
    }
    /// The valid derivations that have `p` as an output, where the protocol
    /// can say.
    fn query_valid_derivers(&mut self, _p: &StorePath) -> Result<BTreeSet<StorePath>> {
        Ok(BTreeSet::new())
    }
    /// The valid paths that refer to `p`, where the protocol can say.
    fn query_referrers(&mut self, _p: &StorePath) -> Result<BTreeSet<StorePath>> {
        Err("operation 'queryReferrers' is not supported by this store".into())
    }
    /// The roots of the garbage collector, where the protocol can say.
    fn find_roots(&mut self) -> Result<Vec<(String, StorePath)>> {
        Err("operation 'findRoots' is not supported by this store".into())
    }
    /// Adds paths given in dependency order.
    /// With `check_sigs` they have to be content-addressed or signed by a
    /// key the store trusts, where the protocol can say so.
    fn add_paths(
        &mut self,
        infos: &[(PathInfo, Registered)],
        nar_of: &NarOf<'_>,
        check_sigs: bool,
    ) -> Result<()>;
    fn nar_from_path(&mut self, p: &StorePath, out: &mut dyn Write) -> Result<()>;
    fn build_derivation(&mut self, drv_path: &StorePath, drv: &Derivation) -> Result<BuildResult>;
    fn build_paths(&mut self, targets: &[DerivedPath]) -> Result<Vec<(DerivedPath, BuildResult)>>;
    /// Rebuilds `targets`, which are valid, and compares their outputs.
    fn check_paths(&mut self, _targets: &[DerivedPath]) -> Result<Vec<(DerivedPath, BuildResult)>> {
        Err("a store reached with ssh:// cannot check builds; use ssh-ng://".into())
    }
    /// Builds `targets` and repairs what of their closures was changed.
    fn repair_paths(
        &mut self,
        _targets: &[DerivedPath],
    ) -> Result<Vec<(DerivedPath, BuildResult)>> {
        Err("a store reached with ssh:// cannot repair paths; use ssh-ng://".into())
    }
    /// Checks the store, and repairs it with `repair`; whether errors are
    /// left.
    fn verify_store(&mut self, _contents: bool, _repair: bool) -> Result<bool> {
        Err("a store reached with ssh:// cannot be verified; use ssh-ng://".into())
    }
    /// Stores the build log of `drv`.
    fn add_build_log(&mut self, _drv: &StorePath, _log: &[u8]) -> Result<()> {
        Err("a store reached with ssh:// does not take build logs; use ssh-ng://".into())
    }
    /// Registers a GC root on the remote side where the protocol allows.
    fn add_indirect_root(&mut self, link: &str) -> Result<()>;
    /// Hard-links identical files of the store, where the protocol can.
    fn optimise_store(&mut self) -> Result<()> {
        Err("this store cannot be optimised".into())
    }
    /// The valid path with the hash part `hash`, where the protocol can
    /// say.
    fn query_path_from_hash_part(&mut self, _hash: &str) -> Result<Option<StorePath>> {
        Err("this store does not look paths up by their hash part".into())
    }
    /// Adds signatures to a valid path, where the protocol can say so.
    fn add_signatures(&mut self, _p: &StorePath, _sigs: &[String]) -> Result<()> {
        Err("operation 'addSignatures' is not supported by this store".into())
    }
    /// The store directory this connection serves.
    fn remote_store_dir(&mut self) -> Result<StoreDir> {
        Ok(self.store_dir().clone())
    }
    /// The realisations of `drv`'s outputs, by output name; empty where the
    /// protocol cannot say.
    fn query_realisations(
        &mut self,
        _drv: &StorePath,
        _outputs: &[String],
    ) -> Result<Vec<(String, crate::proto::Realisation)>> {
        Ok(Vec::new())
    }
    /// Tells the store what a build made, where the protocol can.
    fn register_realisation(&mut self, _r: &Realisation) -> Result<()> {
        Ok(())
    }
    /// What building `targets` would do, where the protocol can say.
    fn query_missing(&mut self, _targets: &[DerivedPath]) -> Result<Missing> {
        Ok(Missing::default())
    }
    /// Keeps `p` alive on the remote side for the rest of the session,
    /// where the protocol allows.
    fn add_temp_root(&mut self, p: &StorePath) -> Result<()> {
        let _ = p;
        Ok(())
    }
}

/// What a connection to a store goes over.
pub enum Link {
    Program(libc::pid_t),
    Socket(Arc<OwnedFd>),
    Other,
}

/// Has `cancel` cut a connection until it is dropped.
pub struct CutBy<'a>(&'a Cancel, Link);

impl<'a> CutBy<'a> {
    pub fn new(cancel: &'a Cancel, link: Link) -> CutBy<'a> {
        match &link {
            Link::Program(pid) => cancel.add(*pid),
            Link::Socket(s) => cancel.add_connection(Arc::clone(s)),
            Link::Other => {}
        }
        CutBy(cancel, link)
    }
}

impl Drop for CutBy<'_> {
    fn drop(&mut self) {
        match &self.1 {
            Link::Program(pid) => {
                self.0.remove(*pid);
            }
            Link::Socket(s) => self.0.remove_connection(s),
            Link::Other => {}
        }
    }
}

pub fn open(uri: &StoreUri) -> Result<Box<dyn RemoteStore>> {
    open_until(uri, None)
}

/// [`open`], which `cancel` ends.
pub fn open_until(uri: &StoreUri, cancel: Option<&Cancel>) -> Result<Box<dyn RemoteStore>> {
    Ok(match uri.kind {
        UriKind::Ssh { .. } => Box::new(ServeConnection::open_until(uri, cancel)?),
        _ => Box::new(Connection::open_until(uri, cancel)?),
    })
}

impl RemoteStore for Connection {
    fn link(&self) -> Link {
        Connection::link(self)
    }
    fn add_temp_root(&mut self, p: &StorePath) -> Result<()> {
        Connection::add_temp_root(self, p)
    }
    fn store_dir(&self) -> &StoreDir {
        &self.sd
    }
    fn set_store_dir(&mut self, sd: StoreDir) {
        self.sd = sd;
    }
    fn set_log(&mut self, log: LogOptions) {
        self.log = log;
    }
    fn set_options(&mut self, opts: &ClientOptions) -> Result<()> {
        Connection::set_options(self, opts)
    }
    fn query_valid_paths(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        Connection::query_valid_paths(self, ps)
    }
    fn valid_or_substituted(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        Connection::valid_or_substituted(self, ps, true)
    }
    fn add_signatures(&mut self, p: &StorePath, sigs: &[String]) -> Result<()> {
        Connection::add_signatures(self, p, sigs)
    }
    fn substitute_and_query(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        self.valid_or_substituted(ps, true)
    }
    fn query_substitutable_paths(
        &mut self,
        ps: &BTreeSet<StorePath>,
    ) -> Result<BTreeSet<StorePath>> {
        Connection::query_substitutable_paths(self, ps)
    }
    fn query_path_info(&mut self, p: &StorePath) -> Result<Option<PathInfo>> {
        Connection::query_path_info(self, p)
    }
    fn query_registered(&mut self, p: &StorePath) -> Result<Option<(PathInfo, Registered)>> {
        Connection::query_registered(self, p)
    }
    fn query_all_valid_paths(&mut self) -> Result<BTreeSet<StorePath>> {
        Connection::query_all_valid_paths(self)
    }
    fn query_valid_derivers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        Connection::query_valid_derivers(self, p)
    }
    fn query_referrers(&mut self, p: &StorePath) -> Result<BTreeSet<StorePath>> {
        Connection::query_referrers(self, p)
    }
    fn find_roots(&mut self) -> Result<Vec<(String, StorePath)>> {
        Connection::find_roots(self)
    }
    fn query_path_from_hash_part(&mut self, hash: &str) -> Result<Option<StorePath>> {
        Connection::query_path_from_hash_part(self, hash)
    }
    fn optimise_store(&mut self) -> Result<()> {
        Connection::optimise_store(self)
    }
    fn add_paths(
        &mut self,
        infos: &[(PathInfo, Registered)],
        nar_of: &NarOf<'_>,
        check_sigs: bool,
    ) -> Result<()> {
        self.add_multiple_to_store(infos, nar_of, check_sigs)
    }
    fn nar_from_path(&mut self, p: &StorePath, out: &mut dyn Write) -> Result<()> {
        Connection::nar_from_path(self, p, out)
    }
    fn build_derivation(&mut self, drv_path: &StorePath, drv: &Derivation) -> Result<BuildResult> {
        Connection::build_derivation(self, drv_path, drv)
    }
    fn build_paths(&mut self, targets: &[DerivedPath]) -> Result<Vec<(DerivedPath, BuildResult)>> {
        self.build_paths_with_results(targets)
    }
    fn check_paths(&mut self, targets: &[DerivedPath]) -> Result<Vec<(DerivedPath, BuildResult)>> {
        self.build_paths_in_mode(targets, 2)
    }
    fn repair_paths(&mut self, targets: &[DerivedPath]) -> Result<Vec<(DerivedPath, BuildResult)>> {
        self.build_paths_in_mode(targets, 1)
    }
    fn verify_store(&mut self, contents: bool, repair: bool) -> Result<bool> {
        Connection::verify_store(self, contents, repair)
    }
    fn add_build_log(&mut self, drv: &StorePath, log: &[u8]) -> Result<()> {
        Connection::add_build_log(self, drv, log)
    }
    fn query_missing(&mut self, targets: &[DerivedPath]) -> Result<Missing> {
        Connection::query_missing(self, targets)
    }
    fn query_realisations(
        &mut self,
        drv: &StorePath,
        outputs: &[String],
    ) -> Result<Vec<(String, crate::proto::Realisation)>> {
        Connection::query_realisations(self, drv, outputs)
    }
    fn register_realisation(&mut self, r: &Realisation) -> Result<()> {
        Connection::register_realisation(self, r)
    }
    fn add_indirect_root(&mut self, link: &str) -> Result<()> {
        Connection::add_indirect_root(self, link)
    }
}

impl RemoteStore for ServeConnection {
    fn link(&self) -> Link {
        ServeConnection::link(self)
    }
    fn store_dir(&self) -> &StoreDir {
        &self.sd
    }
    fn set_store_dir(&mut self, sd: StoreDir) {
        self.sd = sd;
    }
    fn set_log(&mut self, log: LogOptions) {
        ServeConnection::set_log(self, log)
    }
    /// The serve protocol sends build settings with each build request.
    fn set_options(&mut self, opts: &ClientOptions) -> Result<()> {
        self.keep_failed = opts.keep_failed;
        Ok(())
    }
    fn query_valid_paths(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        ServeConnection::query_valid_paths(self, ps)
    }
    fn valid_or_substituted(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        ServeConnection::valid_or_substituted(self, ps, true)
    }
    fn substitute_and_query(&mut self, ps: &BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        self.valid_or_substituted(ps, true)
    }
    fn query_path_info(&mut self, p: &StorePath) -> Result<Option<PathInfo>> {
        ServeConnection::query_path_info(self, p)
    }
    fn query_registered(&mut self, p: &StorePath) -> Result<Option<(PathInfo, Registered)>> {
        ServeConnection::query_registered(self, p)
    }
    fn add_paths(
        &mut self,
        infos: &[(PathInfo, Registered)],
        nar_of: &NarOf<'_>,
        _check_sigs: bool,
    ) -> Result<()> {
        ServeConnection::add_paths(self, infos, nar_of)
    }
    fn nar_from_path(&mut self, p: &StorePath, out: &mut dyn Write) -> Result<()> {
        ServeConnection::nar_from_path(self, p, out)
    }
    fn build_derivation(&mut self, drv_path: &StorePath, drv: &Derivation) -> Result<BuildResult> {
        ServeConnection::build_derivation(self, drv_path, drv)
    }
    fn build_paths(&mut self, targets: &[DerivedPath]) -> Result<Vec<(DerivedPath, BuildResult)>> {
        ServeConnection::build_paths(self, targets)
    }
    /// `nix-store --serve` keeps no roots for its clients.
    fn add_indirect_root(&mut self, _link: &str) -> Result<()> {
        Ok(())
    }
}
