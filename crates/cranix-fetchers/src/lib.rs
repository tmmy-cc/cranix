//! Fetching source trees and files into the store, compatible with Nix's
//! fetchers: the same input attributes, store paths, locking rules and
//! URL syntax.
//!
//! Network access goes through `curl`, archives are decompressed with the
//! usual command line tools and parsed here, and Git repositories are read
//! with the `git` command line tool.

pub mod attrs;
pub mod cache;
pub mod download;
pub mod git;
mod github;
pub mod hg;
pub mod input;
mod lfs;
pub mod registry;
pub mod settings;
pub mod storeutil;
pub mod tar;
pub mod url;

pub use attrs::{Attr, Attrs};
pub use input::Input;
pub use settings::{Settings, set_settings, settings};

pub type Result<T> = std::result::Result<T, String>;

/// A temporary directory removed when dropped.
pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    /// Creates a fresh directory below `parent`.
    pub fn new_in(parent: &std::path::Path, prefix: &str) -> Result<TempDir> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("creating '{}': {e}", parent.display()))?;
        loop {
            let n = N.fetch_add(1, Ordering::Relaxed);
            let p = parent.join(format!("{prefix}-{}-{n}", std::process::id()));
            match std::fs::create_dir(&p) {
                Ok(()) => return Ok(TempDir(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("creating '{}': {e}", p.display())),
            }
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        storeutil::remove_tree(&self.0);
    }
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `20231225143000`-style UTC timestamp, as in `lastModifiedDate`.
pub fn format_date(t: u64) -> String {
    format_date_signed(t as i64)
}

/// `format_date` for times that may lie before 1970.
pub fn format_date_signed(secs: i64) -> String {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}{m:02}{d:02}{:02}{:02}{:02}",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

static MESSAGES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The verbosity levels of [`message`], numbered as in Nix.
pub const LEVEL_ERROR: u64 = 0;
pub const LEVEL_WARN: u64 = 1;
pub(crate) const LEVEL_TALKATIVE: u64 = 4;

static PRINTER: std::sync::OnceLock<fn(u64, &str)> = std::sync::OnceLock::new();

/// Has [`message`] call `print` with the level and the text.
pub fn print_messages_with(print: fn(u64, &str)) {
    let _ = PRINTER.set(print);
}

/// Prints a warning or a trace for the user. It is counted, so that a result
/// is not cached without it.
pub fn message(level: u64, text: &str) {
    MESSAGES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    say(level, text);
}

/// Prints what is going on, which is not counted.
pub(crate) fn say(level: u64, text: &str) {
    match PRINTER.get() {
        Some(print) => print(level, text),
        None => eprintln!("{text}"),
    }
}

/// How many warnings and traces were printed so far.
pub fn messages() -> usize {
    MESSAGES.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn warn(msg: impl AsRef<str>) {
    message(LEVEL_WARN, &format!("warning: {}", msg.as_ref()));
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::format_date(0), "19700101000000");
        assert_eq!(super::format_date(1700000000), "20231114221320");
        assert_eq!(super::format_date(951782400), "20000229000000");
    }
}
