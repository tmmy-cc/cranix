//! The settings of a store: which derivations a collection keeps, when a
//! collection starts by itself, and what happens as paths are added.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use cranix_core::StorePath;

use crate::gc_roots::GcAction;
use crate::settings::Settings;
use crate::{Result, Store};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// `keep-derivations`: the derivation of a live path is live.
    pub keep_derivations: bool,
    /// `keep-outputs`: the outputs of a live derivation are live.
    pub keep_outputs: bool,
    /// `auto-optimise-store`: files with the same contents are linked as
    /// paths are added.
    pub auto_optimise: bool,
    /// `min-free`: a collection starts when less is free.
    pub min_free: u64,
    /// `max-free`: that collection ends once so much is free.
    pub max_free: u64,
    /// `min-free-check-interval`, in seconds.
    pub check_interval: u64,
    /// `warn-large-path-threshold`: copies of so many bytes are told of.
    pub large: u64,
    /// `sync-before-registering`.
    pub sync: bool,
    /// `gc-reserved-space`: the size of a file that a collection deletes
    /// first, so that it has room to work on a full disk.
    pub reserved: u64,
}

impl Default for Policy {
    fn default() -> Policy {
        Policy {
            keep_derivations: true,
            keep_outputs: false,
            auto_optimise: false,
            min_free: 0,
            max_free: i64::MAX as u64,
            check_interval: 5,
            large: 0,
            sync: false,
            reserved: 0,
        }
    }
}

impl Policy {
    pub fn of(settings: &Settings) -> Policy {
        let b = &settings.build;
        Policy {
            keep_derivations: b.on("keep-derivations"),
            keep_outputs: b.on("keep-outputs"),
            auto_optimise: b.on("auto-optimise-store"),
            min_free: b.number("min-free"),
            max_free: b.number("max-free"),
            check_interval: b.number("min-free-check-interval"),
            large: b.number("warn-large-path-threshold"),
            sync: b.on("sync-before-registering"),
            reserved: b.number("gc-reserved-space"),
        }
    }
}

/// When a store was last looked at for its free space, and how much there
/// was after the last collection that started by itself.
#[derive(Debug, Default)]
pub(crate) struct AutoGc(Mutex<(Option<Instant>, Option<u64>)>);

impl Store {
    pub fn set_policy(&self, policy: Policy) {
        self.reserve(policy.reserved);
        *self.policy.lock().unwrap() = policy;
    }

    fn reserved_file(&self) -> Option<PathBuf> {
        Some(self.nix_state_dir()?.join("db/reserved"))
    }

    /// Keeps `size` bytes for collections, as Nix does. Stores that this
    /// user cannot change are left as they are.
    fn reserve(&self, size: u64) {
        let Some(file) = self.reserved_file() else {
            return;
        };
        if fs::metadata(&file).map_or(0, |m| m.len()) == size {
            return;
        }
        let _ = match size {
            0 => fs::remove_file(&file),
            _ => fs::File::create(&file).and_then(|f| {
                std::io::copy(&mut std::io::repeat(b'X').take(size), &mut &f).map(|_| ())
            }),
        };
    }

    /// Gives a collection the space that was kept for it.
    pub(crate) fn free_reserve(&self) {
        if let Some(file) = self.reserved_file() {
            let _ = fs::remove_file(file);
        }
    }

    pub fn policy(&self) -> Policy {
        self.policy.lock().unwrap().clone()
    }

    /// The closure of `roots` that a collection of the whole store keeps.
    pub(crate) fn live_closure(&self, roots: BTreeSet<StorePath>) -> Result<BTreeSet<StorePath>> {
        let policy = self.policy();
        let mut seen = BTreeSet::new();
        let mut todo: Vec<StorePath> = roots.into_iter().collect();
        while let Some(p) = todo.pop() {
            if !seen.insert(p.clone()) {
                continue;
            }
            let Some(info) = self.query_info(&p)? else {
                continue;
            };
            todo.extend(info.references);
            if policy.keep_derivations {
                todo.extend(info.deriver.filter(|d| self.is_valid(d)));
            }
            if policy.keep_outputs
                && p.is_derivation()
                && let Ok(drv) = self.read_derivation(&p)
            {
                for o in drv.outputs.keys() {
                    todo.extend(self.output_path(&p, &drv, o)?.filter(|o| self.is_valid(o)));
                }
            }
        }
        Ok(seen)
    }

    /// Collects garbage when less than `min-free` bytes are free. As in
    /// Nix, a collection that fails is no reason for what was asked to fail.
    pub(crate) fn auto_gc(&self) {
        let policy = self.policy();
        if policy.min_free == 0 {
            return;
        }
        let mut state = self.auto_gc.0.lock().unwrap();
        let interval = Duration::from_secs(policy.check_interval);
        if state.0.is_some_and(|t| t.elapsed() < interval) {
            return;
        }
        let Some(free) = self.free_space() else {
            return;
        };
        state.0 = Some(Instant::now());
        if free >= policy.min_free.min(policy.max_free)
            || state.1.is_some_and(|a| free as f64 > a as f64 * 0.97)
        {
            return;
        }
        let wanted = policy.max_free - free;
        crate::note!("running auto-GC to free {wanted} bytes");
        let none = BTreeSet::new();
        // The paths that builds of this process use stay.
        let own = || match self.unrestrained_gc {
            true => BTreeSet::new(),
            false => self.nix().own_temp_roots(),
        };
        // Builds wait here, so that a process that collects or holds
        // collections off for long is left alone until the next check.
        let mut done = Ok(None);
        for _ in 0..20 {
            done = self.gc_locked(GcAction::DeleteDead, &none, &own, wanted);
            if !matches!(done, Ok(None)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        match done {
            Ok(None) => return,
            Ok(Some((paths, freed))) => {
                for p in &paths {
                    crate::note!("deleting '{}'", self.dir.print(p));
                }
                if freed > wanted {
                    crate::note!("deleted more than {wanted} bytes; stopping");
                }
            }
            Err(e) => crate::note!("error (ignored): {e}"),
        }
        *state = (Some(Instant::now()), self.free_space());
    }

    /// The bytes that are free for the store. `_NIX_TEST_FREE_SPACE_FILE`
    /// names a file that tells them in tests, as for Nix.
    fn free_space(&self) -> Option<u64> {
        if let Some(f) = std::env::var_os("_NIX_TEST_FREE_SPACE_FILE") {
            return std::fs::read_to_string(f).ok()?.trim().parse().ok();
        }
        use std::os::unix::ffi::OsStrExt;
        let dir = std::ffi::CString::new(self.real_dir().as_os_str().as_bytes()).ok()?;
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `dir` is NUL-terminated and `st` is a valid out-pointer.
        if unsafe { libc::statvfs(dir.as_ptr(), &mut st) } != 0 {
            return None;
        }
        #[allow(clippy::unnecessary_cast)]
        Some(st.f_bavail as u64 * st.f_frsize as u64)
    }

    /// Does what the settings ask for `path`, whose files are in place and
    /// which is about to be registered.
    pub(crate) fn before_registering(&self, path: &StorePath) {
        let policy = self.policy();
        if policy.auto_optimise
            && let Err(e) = self.optimise_path(path)
        {
            crate::note!("warning: {e}");
        }
        if policy.sync {
            // SAFETY: sync has no preconditions.
            unsafe { libc::sync() };
        }
    }
}
