//! What kinds of builds failed in this process, for its exit status.

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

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

/// Whether errors have the words of Nix also where cranix says more.
pub static AS_NIX: AtomicBool = AtomicBool::new(false);

/// `own`, or what Nix says instead under its names.
pub fn either(own: &str, nix: &str) -> String {
    match AS_NIX.load(Ordering::Relaxed) {
        true => nix.into(),
        false => own.into(),
    }
}

/// The program that shows the log of a derivation, if it is not `nix log`.
pub static LOG_COMMAND: OnceLock<String> = OnceLock::new();

pub(crate) fn log_command() -> &'static str {
    LOG_COMMAND.get().map_or("nix log", String::as_str)
}

/// The further lines of the error `text` below the first, after `error: `.
fn indented(text: &str) -> String {
    let mut out = String::new();
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
            if !line.is_empty() && !line.starts_with("Try '") {
                out.push_str("       ");
            }
        }
        out.push_str(line);
    }
    out
}

/// The error `text` as it is printed.
pub fn shown(text: &str) -> String {
    // One that says what it is about, and colours, are laid out already.
    if text.starts_with("error:") || text.starts_with('\u{1b}') {
        return text.into();
    }
    // The fetchers put what they were doing after the message.
    match text.rsplit_once("\n       … ") {
        Some((text, what)) => while_doing(what, text),
        None => format!("error: {}", indented(text)),
    }
}

/// The error `text` with what was being done, as Nix lays it out.
pub fn while_doing(what: &str, text: &str) -> String {
    let inner = match text.strip_prefix("error:\n") {
        Some(inner) => inner.into(),
        None => format!("       {}", shown(text)),
    };
    format!("error:\n       … {what}\n\n{inner}")
}

/// The error for `failed`, the wanted things that were not made, each with
/// the reason if it has one of its own. Of several, `log` gets the reasons.
pub fn report(failed: Vec<(String, Option<String>)>, log: &dyn Fn(&str)) -> String {
    if let [(_, Some(why))] = &failed[..] {
        return why.clone();
    }
    for why in failed.iter().filter_map(|(_, why)| why.as_ref()) {
        log(&shown(why));
    }
    let names: BTreeSet<String> = failed.into_iter().map(|(n, _)| format!("'{n}'")).collect();
    let names: Vec<String> = names.into_iter().collect();
    format!("build of {} failed", names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_say_what_was_done() {
        assert_eq!(shown("a\nb"), "error: a\n       b");
        let one = while_doing("reading 'x'", "bad");
        assert_eq!(one, "error:\n       … reading 'x'\n\n       error: bad");
        assert_eq!(shown(&one), one);
        assert_eq!(
            while_doing("parsing", &one),
            "error:\n       … parsing\n\n       … reading 'x'\n\n       error: bad"
        );
    }

    #[test]
    fn one_failure_is_the_error() {
        let log = std::cell::RefCell::new(Vec::new());
        let say = |l: &str| log.borrow_mut().push(l.to_string());
        let one = |n: &str, why: &str| (n.to_string(), Some(why.to_string()));
        assert_eq!(report(vec![one("a^*", "why\nso")], &say), "why\nso");
        assert!(log.borrow().is_empty());
        let failed = vec![one("b^out", "why\n\nso"), ("a^*".into(), None)];
        assert_eq!(report(failed, &say), "build of 'a^*', 'b^out' failed");
        assert_eq!(*log.borrow(), ["error: why\n\n       so"]);
    }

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
