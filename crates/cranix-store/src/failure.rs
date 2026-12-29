//! What kinds of builds failed in this process, for its exit status.

use std::sync::atomic::{AtomicU8, Ordering};

/// The kinds, as the bits that Nix gives them in its exit status.
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Failure {
    TimedOut = 0x01,
    HashMismatch = 0x02,
    Build = 0x04,
    NotDeterministic = 0x08,
}

static SEEN: AtomicU8 = AtomicU8::new(0);

pub fn note(f: Failure) {
    SEEN.fetch_or(f as u8, Ordering::Relaxed);
}

/// Forgets the failures: a command that reports each of them ends with 1.
pub fn clear() {
    SEEN.store(0, Ordering::Relaxed);
}

/// The exit status of Nix after these failures: 100 for a failed build,
/// 101 for one that took too long,
/// 102 for a hash mismatch and 104 for a rebuild that differs, or with the
/// bits of several.
pub fn status() -> u8 {
    match SEEN.load(Ordering::Relaxed) {
        0 => 1,
        seen if seen & (Failure::HashMismatch as u8 | Failure::TimedOut as u8) != 0 => 0x64 | seen,
        seen => 0x60 | seen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_are_those_of_nix() {
        assert_eq!(status(), 1);
        note(Failure::Build);
        assert_eq!(status(), 100);
        note(Failure::HashMismatch);
        assert_eq!(status(), 102);
        clear();
        note(Failure::TimedOut);
        assert_eq!(status(), 101);
        clear();
        note(Failure::NotDeterministic);
        assert_eq!(status(), 104);
        clear();
    }
}
