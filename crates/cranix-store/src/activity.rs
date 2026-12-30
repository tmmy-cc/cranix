//! Activities in Nix's logging model: an activity has an id, a type, a
//! text and typed fields, may have a parent, receives results while it
//! runs and ends with a stop. Builds, substitutions and uploads report
//! through them, so that front ends see the same stream Nix writes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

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
    pub const OPTIMISE_STORE: u64 = 106;
    pub const VERIFY_PATHS: u64 = 107;
    pub const SUBSTITUTE: u64 = 108;
    pub const QUERY_PATH_INFO: u64 = 109;
    pub const POST_BUILD_HOOK: u64 = 110;
    pub const BUILD_WAITING: u64 = 111;
}

/// Result types, numbered as in Nix.
pub mod res {
    pub const FILE_LINKED: u64 = 100;
    pub const BUILD_LOG_LINE: u64 = 101;
    pub const SET_PHASE: u64 = 104;
    pub const PROGRESS: u64 = 105;
    pub const SET_EXPECTED: u64 = 106;
    pub const POST_BUILD_LOG_LINE: u64 = 107;
}

/// The name of the derivation at the path `drv` without its version, which
/// starts the lines its build prints.
pub fn build_name(drv: &str) -> &str {
    without_version(name_of(drv))
}

/// `name` of a store path `/nix/store/<hash>-<name>`, without `.drv`.
pub fn name_of(path: &str) -> &str {
    let base = path.rsplit('/').next().unwrap_or(path);
    let name = base.split_once('-').map_or(base, |(_, n)| n);
    name.strip_suffix(".drv").unwrap_or(name)
}

/// `name` up to the first dash that no letter follows, where Nix takes the
/// version to begin.
fn without_version(name: &str) -> &str {
    let dash = name.match_indices('-').find(|(i, _)| {
        let next = name[i + 1..].chars().next();
        next.is_some_and(|c| !c.is_ascii_alphabetic())
    });
    dash.map_or(name, |(i, _)| &name[..i])
}

/// Verbosity levels, numbered as in Nix.
pub mod lvl {
    pub const ERROR: u64 = 0;
    pub const WARN: u64 = 1;
    pub const NOTICE: u64 = 2;
    pub const INFO: u64 = 3;
    pub const TALKATIVE: u64 = 4;
    pub const CHATTY: u64 = 5;
}

/// The level Nix gives activities of type `ty`.
pub fn level_of(ty: u64) -> u64 {
    match ty {
        act::REALISE | act::COPY_PATHS | act::BUILDS => lvl::ERROR,
        _ => lvl::INFO,
    }
}

/// The level of a message without one, by how it begins.
pub fn level_of_text(text: &str) -> u64 {
    let text = text.trim_start();
    let starts = |words: &[&str]| words.iter().any(|w| text.starts_with(w));
    if starts(&["error", "\u{1b}[31;1merror", "trace: ", "note: keeping"]) {
        lvl::ERROR
    } else if starts(&["warning:", "evaluation warning:"]) {
        lvl::WARN
    } else {
        lvl::INFO
    }
}

static LOGGER: OnceLock<Arc<dyn BuildLogger>> = OnceLock::new();

/// Has the messages and activities of this process that name no logger go
/// to `logger`. Without one they are lines on stderr.
pub fn set_logger(logger: Arc<dyn BuildLogger>) {
    let _ = LOGGER.set(logger);
}

/// What was given to [`set_logger`].
pub fn logger() -> Option<Arc<dyn BuildLogger>> {
    LOGGER.get().cloned()
}

/// Keeps a live display off the terminal until it is dropped, for a program
/// that may ask for a password there.
pub struct Pause(());

pub fn pause() -> Pause {
    if let Some(l) = LOGGER.get() {
        l.pause(true);
    }
    Pause(())
}

impl Drop for Pause {
    fn drop(&mut self) {
        if let Some(l) = LOGGER.get() {
            l.pause(false);
        }
    }
}

/// Prints `text`, a message of `level`, where the program shows messages.
pub fn say(level: u64, text: &str) {
    match LOGGER.get() {
        Some(l) => l.message_at(level, text),
        None => eprintln!("{text}"),
    }
}

/// Prints a message as `eprintln!` does, where the program shows messages.
#[macro_export]
macro_rules! note {
    ($($arg:tt)*) => {{
        let text = format!($($arg)*);
        $crate::activity::say($crate::activity::level_of_text(&text), &text)
    }};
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

/// How a line of the output of the build `name` is shown.
pub fn log_line(name: &str, line: &str) -> String {
    match shows_plain_logs() {
        true => line.to_string(),
        false => format!("{name}> {line}"),
    }
}

/// A fresh activity id. As in Nix it has the process in its upper half, so
/// that the activities of a daemon have others.
pub fn next_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    u64::from(std::process::id()) << 32 | NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The build activity running here, which a Ctrl-C stops; 0 when none is.
static CURRENT: AtomicU64 = AtomicU64::new(0);

pub fn set_current(id: u64) {
    CURRENT.store(id, Ordering::Relaxed);
}

pub fn current() -> u64 {
    CURRENT.load(Ordering::Relaxed)
}

/// A running activity that stops when dropped. Without a logger it goes to
/// the one of the process, and without that its text goes to stderr.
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
        Act::at(level_of(ty), logger, ty, text, fields, parent)
    }

    /// [`Act::start`] with a level of its own.
    pub fn at(
        level: u64,
        logger: Option<&Arc<dyn BuildLogger>>,
        ty: u64,
        text: &str,
        fields: &[Field],
        parent: u64,
    ) -> Act {
        let id = next_id();
        let logger = logger.or(LOGGER.get());
        match logger {
            Some(l) => l.start_activity(id, level, ty, text, fields, parent),
            None if !text.is_empty() && level <= lvl::INFO => eprintln!("{text}..."),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_lines_begin_with_the_name() {
        assert_eq!(build_name("/nix/store/abc-hello-2.12.1.drv"), "hello");
        assert_eq!(
            build_name("/nix/store/abc-gcc-wrapper-14.drv"),
            "gcc-wrapper"
        );
        assert_eq!(build_name("/nix/store/abc-a-b.drv"), "a-b");
        assert_eq!(name_of("/nix/store/abc-hello-2.12.1"), "hello-2.12.1");
    }

    #[test]
    fn texts_have_levels() {
        assert_eq!(level_of_text("error (ignored): x"), lvl::ERROR);
        assert_eq!(level_of_text("warning: x"), lvl::WARN);
        assert_eq!(level_of_text("copying 2 paths..."), lvl::INFO);
    }
}
