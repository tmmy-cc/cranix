//! Activities in Nix's logging model: an activity has an id, a type, a
//! text and typed fields, may have a parent, receives results while it
//! runs and ends with a stop. Builds, substitutions and uploads report
//! through them, so that front ends see the same stream Nix writes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::build::BuildLogger;

/// Activity types, numbered as in Nix.
pub mod act {
    pub const UNKNOWN: u64 = 0;
    pub const COPY_PATH: u64 = 100;
    pub const FILE_TRANSFER: u64 = 101;
    pub const REALISE: u64 = 102;
    pub const COPY_PATHS: u64 = 103;
    pub const BUILDS: u64 = 104;
    pub const BUILD: u64 = 105;
    pub const SUBSTITUTE: u64 = 108;
    pub const BUILD_WAITING: u64 = 111;
}

/// Result types, numbered as in Nix.
pub mod res {
    pub const BUILD_LOG_LINE: u64 = 101;
    pub const SET_PHASE: u64 = 104;
    pub const PROGRESS: u64 = 105;
    pub const SET_EXPECTED: u64 = 106;
}

/// The name of the derivation at the path `drv`, which starts the lines its
/// build prints.
pub fn build_name(drv: &str) -> &str {
    let base = drv.rsplit('/').next().unwrap_or(drv);
    let name = base.split_once('-').map_or(base, |(_, n)| n);
    name.strip_suffix(".drv").unwrap_or(name)
}

/// Verbosity levels, numbered as in Nix.
pub mod lvl {
    pub const ERROR: u64 = 0;
    pub const NOTICE: u64 = 2;
    pub const INFO: u64 = 3;
}

/// Typed activity fields: 0 is an integer, 1 a string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    Int(u64),
    Str(String),
}

impl From<u64> for Field {
    fn from(n: u64) -> Field {
        Field::Int(n)
    }
}

impl From<&str> for Field {
    fn from(s: &str) -> Field {
        Field::Str(s.to_string())
    }
}

static PLAIN_LOGS: AtomicBool = AtomicBool::new(false);

/// Prints the output of builders as it is, as the older commands of Nix do.
pub fn show_plain_logs() {
    PLAIN_LOGS.store(true, Ordering::Relaxed);
}

/// Whether [`show_plain_logs`] was called.
pub fn shows_plain_logs() -> bool {
    PLAIN_LOGS.load(Ordering::Relaxed)
}

static HIDE_RESOLVED: AtomicBool = AtomicBool::new(false);

/// Leaves out what derivations resolve to, as `nix` does.
pub fn hide_resolved() {
    HIDE_RESOLVED.store(true, Ordering::Relaxed);
}

/// Whether the text of activities of the type `ty` is shown.
pub fn shows(ty: u64) -> bool {
    ty != act::BUILD_WAITING || !HIDE_RESOLVED.load(Ordering::Relaxed)
}

/// How a line of the output of the build `name` is shown.
pub fn log_line(name: &str, line: &str) -> String {
    match shows_plain_logs() {
        true => line.to_string(),
        false => format!("{name}> {line}"),
    }
}

/// A fresh activity id, unique within this process.
pub fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The build activity running here, which a Ctrl-C stops; 0 when none is.
static CURRENT: AtomicU64 = AtomicU64::new(0);

pub fn set_current(id: u64) {
    CURRENT.store(id, Ordering::Relaxed);
}

pub fn current() -> u64 {
    CURRENT.load(Ordering::Relaxed)
}

/// A running activity that stops when dropped. Without a logger its text
/// goes to stderr and results are dropped.
pub struct Act {
    logger: Option<Arc<dyn BuildLogger>>,
    pub id: u64,
}

impl Act {
    pub fn start(
        logger: Option<&Arc<dyn BuildLogger>>,
        ty: u64,
        text: &str,
        fields: &[Field],
        parent: u64,
    ) -> Act {
        let id = next_id();
        match logger {
            Some(l) => l.start_activity(id, ty, text, fields, parent),
            None if !text.is_empty() && shows(ty) => eprintln!("{text}"),
            None => {}
        }
        Act {
            logger: logger.cloned(),
            id,
        }
    }

    pub fn result(&self, ty: u64, fields: &[Field]) {
        if let Some(l) = &self.logger {
            l.result(self.id, ty, fields);
        }
    }

    /// `done` of `expected` units, as `resProgress`.
    pub fn progress(&self, done: u64, expected: u64, running: u64, failed: u64) {
        self.result(
            res::PROGRESS,
            &[done.into(), expected.into(), running.into(), failed.into()],
        );
    }
}

impl Drop for Act {
    fn drop(&mut self) {
        if let Some(l) = &self.logger {
            l.stop(self.id);
        }
    }
}
