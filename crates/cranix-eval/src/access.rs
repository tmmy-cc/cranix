//! What an evaluation may read. In pure mode that is what it added to the
//! store itself; with `restrict-eval` the search path as well, and URLs
//! have to match `allowed-uris`.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::ops::Bound;
use std::path::PathBuf;

use cranix_core::StorePath;

use crate::builtins::{resolve_links, resolve_symlinks};
use crate::error::{ErrKind, EvalError};
use crate::eval::{Eval, R, err};
use crate::parser::canon_path;

#[derive(Default)]
pub struct Access {
    /// Whether `restrict-eval` is on.
    restricted: Cell<bool>,
    uris: RefCell<Vec<String>>,
    /// Readable paths, each with all that is below it.
    allowed: RefCell<BTreeSet<String>>,
    /// The paths that are readable with all they refer to.
    closures: RefCell<BTreeSet<StorePath>>,
    /// Where the symbolic links seen so far lead, `None` for other files.
    links: RefCell<HashMap<String, Option<String>>>,
}

impl Eval {
    /// Turns `restrict-eval` on, with the `allowed-uris` given.
    pub fn restrict(&self, uris: Vec<String>) -> R<()> {
        self.access.restricted.set(true);
        *self.access.uris.borrow_mut() = uris;
        for (_, entry) in &self.opts.search_path {
            // A flake or tarball is fetched, and let in, once it is used.
            if !entry.contains(':')
                && let Some(p) = self.resolve_search_entry(entry)
            {
                let p = canon_path(&p);
                if let Some((sp, _)) = self.store.dir.to_store_path(&p) {
                    self.allow_closure([sp])?;
                }
                self.access.allowed.borrow_mut().insert(p);
            }
        }
        Ok(())
    }

    /// Whether only some files may be read.
    pub fn is_restricted(&self) -> bool {
        self.opts.pure || self.access.restricted.get()
    }

    /// Lets the evaluation read `p`.
    pub fn allow(&self, p: &StorePath) {
        if self.is_restricted() {
            let p = self.store.dir.print(p);
            self.access.allowed.borrow_mut().insert(p);
        }
    }

    /// Lets the evaluation read the file `path`, in the store or outside.
    pub fn allow_file(&self, path: &str) {
        if self.is_restricted() {
            self.access.allowed.borrow_mut().insert(canon_path(path));
        }
    }

    /// Lets the evaluation read `paths` and all they refer to.
    pub fn allow_closure(&self, paths: impl IntoIterator<Item = StorePath>) -> R<()> {
        if self.is_restricted() {
            for p in paths {
                if self.access.closures.borrow().contains(&p) {
                    continue;
                }
                let closure = match (self.store.is_valid(&p), self.realiser.get()) {
                    (true, _) => self.store.closure([p.clone()]).or_else(err)?,
                    (false, Some(r)) => r.closure(&p).or_else(err)?,
                    (false, None) => [p.clone()].into(),
                };
                for q in closure {
                    self.allow(&q);
                }
                self.access.closures.borrow_mut().insert(p);
            }
        }
        Ok(())
    }

    /// Whether `path` is in a readable path or on the way to one.
    pub fn may_read(&self, path: &str) -> bool {
        !self.is_restricted() || self.is_allowed(path)
    }

    /// Whether `path` is only on the way to a readable path, so that a copy
    /// of it leaves out what may not be read.
    pub(crate) fn is_partial(&self, path: &str) -> bool {
        self.is_restricted() && !self.is_inside(path)
    }

    /// Whether `path` is a readable path or below one.
    fn is_inside(&self, path: &str) -> bool {
        let allowed = self.access.allowed.borrow();
        let mut p = path;
        while !p.is_empty() {
            if allowed.contains(p) {
                return true;
            }
            p = &p[..p.rfind('/').unwrap_or(0)];
        }
        false
    }

    fn is_allowed(&self, path: &str) -> bool {
        if self.is_inside(path) {
            return true;
        }
        let allowed = self.access.allowed.borrow();
        let below = format!("{}/", path.trim_end_matches('/'));
        allowed
            .range::<str, _>((Bound::Included(below.as_str()), Bound::Unbounded))
            .next()
            .is_some_and(|a| a.starts_with(&below))
    }

    /// Fails if `path`, which has no links, may not be read.
    pub fn check_access(&self, path: &str) -> R<()> {
        if !self.is_restricted() || self.is_allowed(path) {
            return Ok(());
        }
        let mode = match self.opts.pure {
            true => "in pure evaluation mode (use '--impure' to override)",
            false => "in restricted mode",
        };
        Err(Box::new(EvalError::new(
            ErrKind::Restricted,
            format!("access to absolute path '{path}' is forbidden {mode}"),
        )))
    }

    /// `path` with the links in it followed that may be looked at.
    pub fn real_path(&self, path: &str) -> R<String> {
        match self.is_restricted() {
            true => resolve_links(&canon_path(path), |p| self.link_at(p)),
            false => resolve_symlinks(self, &canon_path(path)),
        }
    }

    /// Where `path` can be read on this machine. When not all files may be
    /// read, that is with its links followed, except for the last part
    /// unless `follow` is set, and fails if they lead elsewhere.
    pub fn host_path(&self, path: &str, follow: bool) -> R<PathBuf> {
        Ok(self.store.resolve(&self.checked_path(path, follow)?))
    }

    /// The path that [`Eval::host_path`] finds on this machine.
    pub(crate) fn checked_path(&self, path: &str, follow: bool) -> R<String> {
        let path = canon_path(path);
        if !self.is_restricted() {
            return Ok(path);
        }
        let (dir, last) = match follow {
            true => (path.as_str(), None),
            false => match path.rsplit_once('/') {
                Some((dir, last)) if !last.is_empty() => (dir, Some(last)),
                _ => (path.as_str(), None),
            },
        };
        let mut real = self.real_path(dir)?;
        if let Some(last) = last {
            real = format!("{}/{last}", real.trim_end_matches('/'));
        }
        self.check_access(&real)?;
        Ok(real)
    }

    /// The target of the link at `path`. One that may not be looked at
    /// counts as a file.
    fn link_at(&self, path: &str) -> Option<String> {
        if let Some(l) = self.access.links.borrow().get(path) {
            return l.clone();
        }
        if !self.is_allowed(path) {
            return None;
        }
        let host = self.store.resolve(path);
        let link = match std::fs::read_link(&host) {
            Ok(to) => Some(to.to_string_lossy().into_owned()),
            // What is not there yet may be built later.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => None,
        };
        let mut links = self.access.links.borrow_mut();
        links.insert(path.to_string(), link.clone());
        link
    }

    /// Fails if `restrict-eval` keeps the evaluation from fetching `uri`.
    pub fn check_uri(&self, uri: &str) -> R<()> {
        if !self.access.restricted.get()
            || (self.access.uris.borrow().iter()).any(|prefix| matches_prefix(uri, prefix))
        {
            return Ok(());
        }
        if uri.starts_with('/') {
            return self.check_access(&canon_path(uri));
        }
        if let Ok(u) = cranix_fetchers::url::parse_url(uri)
            && u.scheme == "file"
        {
            return self.check_access(&canon_path(&u.path));
        }
        err(format!(
            "access to URI '{uri}' is forbidden in restricted mode"
        ))
    }
}

/// Whether `uri` is `prefix` or below it; `https://github.co` does not
/// stand for `https://github.com`.
fn matches_prefix(uri: &str, prefix: &str) -> bool {
    let Some(rest) = uri.strip_prefix(prefix) else {
        return false;
    };
    let scheme = prefix.strip_suffix(':').is_some_and(|s| {
        s.starts_with(|c: char| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    rest.is_empty()
        || (!prefix.is_empty() && (prefix.ends_with('/') || rest.starts_with('/') || scheme))
}

#[cfg(test)]
mod tests {
    use super::matches_prefix;

    #[test]
    fn uris_match_whole_parts() {
        for (uri, prefix, want) in [
            ("https://a.b/c", "https://a.b/c", true),
            ("https://a.b/c", "https://a.b/", true),
            ("https://a.b/c", "https://a.b", true),
            ("https://a.bc/", "https://a.b", false),
            ("github:o/r", "github:", true),
            ("github:o/r", "", false),
            ("x/y", "x/", true),
        ] {
            assert_eq!(matches_prefix(uri, prefix), want, "{uri} {prefix}");
        }
    }
}
