//! Fetcher inputs: attribute sets with a `type` naming the scheme, their
//! URL syntax, locking rules and fetching into the store.

use std::path::PathBuf;

use cranix_core::StorePath;
use cranix_core::hash::{Hash, HashAlgo};
use cranix_store::Store;
use cranix_store::failure::{Failure, note};

use crate::attrs::{self, Attr, Attrs, get_bool, get_int, get_str, req_str};
use crate::url::{self, ParsedUrl, parse_url};
use crate::{Result, TempDir, cache, storeutil};

#[derive(Clone, Debug, Default)]
pub struct Input {
    pub attrs: Attrs,
}

impl PartialEq for Input {
    fn eq(&self, o: &Input) -> bool {
        self.attrs == o.attrs
    }
}
impl Eq for Input {}

/// A fetched file system tree, before it is copied into the store.
/// Decides which paths of a directory tree are kept.
pub type KeepFn = Box<dyn Fn(&str) -> bool>;

pub enum Tree {
    /// A directory (or file) on disk; `keep` filters entries by their path
    /// relative to the root.
    Dir {
        path: PathBuf,
        keep: Option<KeepFn>,
        tmp: Option<TempDir>,
    },
    /// A store object that already holds the tree.
    Store(StorePath),
}

const SCHEMES: &[&str] = &[
    "file",
    "git",
    "github",
    "gitlab",
    "hg",
    "indirect",
    "path",
    "sourcehut",
    "tarball",
];

/// The attributes a scheme takes. `dir` is the subdirectory of the flake
/// in the input, which every reference carries.
fn allowed_attrs(ty: &str) -> &'static [&'static str] {
    match ty {
        "file" | "tarball" => &[
            "type",
            "url",
            "narHash",
            "name",
            "unpack",
            "rev",
            "revCount",
            "lastModified",
            "dir",
        ],
        "path" => &[
            "type",
            "path",
            "rev",
            "revCount",
            "lastModified",
            "narHash",
            "dir",
        ],
        "git" => &[
            "type",
            "url",
            "ref",
            "rev",
            "shallow",
            "submodules",
            "lfs",
            "exportIgnore",
            "lastModified",
            "revCount",
            "narHash",
            "allRefs",
            "name",
            "dir",
            "dirtyRev",
            "dirtyShortRev",
            "verifyCommit",
            "keytype",
            "publicKey",
            "publicKeys",
        ],
        "github" | "gitlab" | "sourcehut" => &[
            "type",
            "owner",
            "repo",
            "ref",
            "rev",
            "narHash",
            "lastModified",
            "host",
            "treeHash",
            "dir",
        ],
        "hg" => &[
            "type", "url", "ref", "rev", "revCount", "narHash", "name", "dir",
        ],
        "indirect" => &["type", "id", "ref", "rev", "narHash", "dir"],
        _ => &[],
    }
}

fn has_tarball_ext(p: &str) -> bool {
    [
        ".zip", ".tar", ".tgz", ".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst",
    ]
    .iter()
    .any(|e| p.ends_with(e))
}

/// Parses a Git revision (40 hex digits or another SHA-1 encoding) into
/// lowercase hex.
pub fn parse_rev(s: &str) -> Result<String> {
    let s2 = s.strip_prefix("sha1:").unwrap_or(s);
    Hash::parse_bare(s2, HashAlgo::Sha1)
        .map(|h| h.to_base16())
        .map_err(|_| format!("invalid Git revision '{s}'"))
}

impl Input {
    pub fn from_attrs_unchecked(attrs: Attrs) -> Input {
        Input { attrs }
    }

    pub fn from_url(u: &str, require_tree: bool) -> Result<Input> {
        Input::from_parsed_url(&parse_url(u)?, require_tree)
    }

    pub fn from_parsed_url(u: &ParsedUrl, require_tree: bool) -> Result<Input> {
        let input = Input::from_parsed_url_inner(u, require_tree)?;
        input.fixup()?;
        Ok(input)
    }

    fn from_parsed_url_inner(u: &ParsedUrl, require_tree: bool) -> Result<Input> {
        let (app, transport) = url::split_scheme(&u.scheme);
        // Schemes are tried in name order, as in Nix's scheme registry.
        if ["file", "http", "https"].contains(&transport) {
            let ext = has_tarball_ext(&u.path);
            let ty = match app {
                Some("file") => Some("file"),
                Some("tarball") => Some("tarball"),
                Some(_) => None,
                None if !require_tree && !ext => Some("file"),
                None => Some("tarball"),
            };
            if let Some(ty) = ty {
                return curl_from_url(u, ty, transport);
            }
        }
        match u.scheme.as_str() {
            "git" | "git+http" | "git+https" | "git+ssh" | "git+file" => return git_from_url(u),
            "hg+http" | "hg+https" | "hg+ssh" | "hg+file" => return hg_from_url(u),
            "github" | "gitlab" | "sourcehut" => return crate::github::from_url(u),
            "flake" => return indirect_from_url(u),
            "path" => return path_from_url(u),
            _ => {}
        }
        Err(format!("input '{}' is unsupported", u.url))
    }

    pub fn from_attrs(attrs: Attrs) -> Result<Input> {
        let ty = get_str(&attrs, "type")?
            .ok_or("'type' attribute to specify input scheme is required but not provided")?;
        let input = Input { attrs };
        if !SCHEMES.contains(&ty.as_str()) {
            input.fixup()?;
            return Ok(input);
        }
        let allowed = allowed_attrs(&ty);
        for k in input.attrs.keys() {
            if !allowed.contains(&k.as_str()) {
                return Err(format!(
                    "input attribute '{k}' not supported by scheme '{ty}'"
                ));
            }
        }
        let mut input = input;
        match ty.as_str() {
            "path" => {
                req_str(&input.attrs, "path")?;
            }
            "git" => {
                for k in ["verifyCommit", "keytype", "publicKey", "publicKeys"] {
                    if input.attrs.contains_key(k) {
                        return Err(format!(
                            "input attribute '{k}' requires the 'verified-fetches' experimental feature"
                        ));
                    }
                }
                if let Some(r) = input.get_ref()?
                    && url::is_bad_git_ref(&r)
                {
                    return Err(format!("invalid Git branch/tag name '{r}'"));
                }
                let u = url::fix_git_url(&req_str(&input.attrs, "url")?);
                parse_url(&u)?;
                input.attrs.insert("url".into(), Attr::Str(u));
                for k in ["shallow", "submodules", "lfs", "allRefs", "exportIgnore"] {
                    get_bool(&input.attrs, k)?;
                }
            }
            "hg" => {
                if let Some(r) = input.get_ref()?
                    && !url::ref_regex().is_match(&r)
                {
                    return Err(format!("invalid Mercurial branch/tag name '{r}'"));
                }
                parse_url(&req_str(&input.attrs, "url")?)?;
            }
            "github" | "gitlab" | "sourcehut" => {
                crate::github::check(&input.attrs)?;
            }
            "indirect" => {
                let id = req_str(&input.attrs, "id")?;
                if !url::flake_id_regex().is_match(&id) {
                    return Err(format!("'{id}' is not a valid flake ID"));
                }
            }
            _ => {}
        }
        input.fixup()?;
        Ok(input)
    }

    /// Checks the attributes common to all schemes, as Nix's `fixupInput`
    /// does: a bad `rev` or `narHash` is an error here rather than when the
    /// input is printed or fetched.
    fn fixup(&self) -> Result<()> {
        self.get_ref()?;
        self.get_rev()?;
        self.get_nar_hash()?;
        get_int(&self.attrs, "revCount")?;
        get_int(&self.attrs, "lastModified")?;
        Ok(())
    }

    pub fn ty(&self) -> String {
        get_str(&self.attrs, "type")
            .ok()
            .flatten()
            .unwrap_or_default()
    }

    /// Whether its type is one that can be fetched.
    pub fn known(&self) -> bool {
        SCHEMES.contains(&self.ty().as_str())
    }

    pub fn get_ref(&self) -> Result<Option<String>> {
        get_str(&self.attrs, "ref")
    }

    pub fn get_rev(&self) -> Result<Option<String>> {
        get_str(&self.attrs, "rev")?
            .map(|r| parse_rev(&r))
            .transpose()
    }

    pub fn get_nar_hash(&self) -> Result<Option<Hash>> {
        match get_str(&self.attrs, "narHash")? {
            None => Ok(None),
            Some(s) if s.is_empty() => Ok(Some(Hash::from_bytes(HashAlgo::Sha256, &[0; 32]))),
            Some(s) => {
                let h = Hash::parse(&s, None)?;
                if h.algo != HashAlgo::Sha256 {
                    return Err("narHash must use SHA-256".into());
                }
                Ok(Some(h))
            }
        }
    }

    pub fn get_last_modified(&self) -> Result<Option<u64>> {
        get_int(&self.attrs, "lastModified")
    }

    pub fn get_rev_count(&self) -> Result<Option<u64>> {
        get_int(&self.attrs, "revCount")
    }

    pub fn get_name(&self) -> String {
        get_str(&self.attrs, "name")
            .ok()
            .flatten()
            .unwrap_or_else(|| "source".into())
    }

    pub fn set(&mut self, k: &str, v: impl Into<Attr>) {
        self.attrs.insert(k.into(), v.into());
    }

    pub fn is_direct(&self) -> bool {
        self.ty() != "indirect"
    }

    /// The path of a `path:` input that is relative to the flake naming it.
    pub fn relative_path(&self) -> Option<String> {
        if self.ty() != "path" {
            return None;
        }
        let p = get_str(&self.attrs, "path").ok().flatten()?;
        (!p.starts_with('/')).then_some(p)
    }

    pub fn is_locked(&self) -> bool {
        match self.ty().as_str() {
            "file" | "tarball" | "path" => matches!(self.get_nar_hash(), Ok(Some(_))),
            "git" | "hg" | "github" | "gitlab" | "sourcehut" => {
                matches!(self.get_rev(), Ok(Some(_)))
            }
            _ => false,
        }
    }

    pub fn to_url(&self) -> Result<ParsedUrl> {
        let a = &self.attrs;
        let nar_query = |u: &mut ParsedUrl| -> Result<()> {
            if let Some(h) = self.get_nar_hash()? {
                u.query.insert("narHash".into(), h.to_sri());
            }
            Ok(())
        };
        match self.ty().as_str() {
            "file" | "tarball" => {
                let mut u = parse_url(&req_str(a, "url")?)?;
                nar_query(&mut u)?;
                Ok(u)
            }
            "path" => {
                let mut q = attrs::to_query(a);
                q.remove("path");
                q.remove("type");
                let mut u = ParsedUrl::new("path", None, &req_str(a, "path")?);
                u.query = q;
                Ok(u)
            }
            "git" => {
                let mut u = parse_url(&req_str(a, "url")?)?;
                if u.scheme != "git" {
                    u.scheme = format!("git+{}", u.scheme);
                }
                if let Some(r) = self.get_rev()? {
                    u.query.insert("rev".into(), r);
                }
                if let Some(r) = self.get_ref()? {
                    u.query.insert("ref".into(), r);
                }
                for k in [
                    "shallow",
                    "submodules",
                    "lfs",
                    "exportIgnore",
                    "verifyCommit",
                ] {
                    if get_bool(a, k)?.unwrap_or(false) {
                        u.query.insert(k.into(), "1".into());
                    }
                }
                Ok(u)
            }
            "hg" => {
                let mut u = parse_url(&req_str(a, "url")?)?;
                u.scheme = format!("hg+{}", u.scheme);
                if let Some(r) = self.get_rev()? {
                    u.query.insert("rev".into(), r);
                }
                if let Some(r) = self.get_ref()? {
                    u.query.insert("ref".into(), r);
                }
                Ok(u)
            }
            "github" | "gitlab" | "sourcehut" => {
                let mut path = vec![req_str(a, "owner")?, req_str(a, "repo")?];
                path.extend(self.get_ref()?);
                path.extend(self.get_rev()?);
                let mut u = ParsedUrl::new(&self.ty(), None, &path.join("/"));
                u.segments = path;
                nar_query(&mut u)?;
                if let Some(h) = get_str(a, "host")? {
                    u.query.insert("host".into(), h);
                }
                Ok(u)
            }
            "indirect" => {
                let mut path = req_str(a, "id")?;
                if let Some(r) = self.get_ref()? {
                    path = format!("{path}/{r}");
                }
                if let Some(r) = self.get_rev()? {
                    path = format!("{path}/{r}");
                }
                Ok(ParsedUrl::new("flake", None, &path))
            }
            _ => Err(format!(
                "cannot show unsupported input '{}'",
                attrs::to_json_string(a)
            )),
        }
    }

    pub fn to_url_string(&self, extra: &[(&str, &str)]) -> String {
        match self.to_url() {
            Ok(mut u) => {
                for (k, v) in extra {
                    u.query.entry(k.to_string()).or_insert(v.to_string());
                }
                u.to_url_string()
            }
            Err(_) => attrs::to_json_string(&self.attrs),
        }
    }

    /// Whether `other` equals this input, possibly after removing its
    /// `ref` and `rev`.
    pub fn contains(&self, other: &Input) -> bool {
        if self == other {
            return true;
        }
        let mut o = other.attrs.clone();
        o.remove("ref");
        o.remove("rev");
        self.attrs == o
    }

    pub fn apply_overrides(&self, r#ref: Option<String>, rev: Option<String>) -> Result<Input> {
        let mut i = self.clone();
        match self.ty().as_str() {
            "indirect" => {
                if let Some(rev) = rev {
                    i.set("rev", rev);
                }
                if let Some(r) = r#ref {
                    i.set("ref", r);
                }
            }
            "git" => {
                if let Some(rev) = rev {
                    i.set("rev", rev);
                }
                if let Some(r) = r#ref {
                    i.set("ref", r);
                }
                if i.get_ref()?.is_none() && i.get_rev()?.is_some() {
                    return Err(format!(
                        "Git input '{}' has a commit hash but no branch/tag name",
                        i
                    ));
                }
            }
            "github" | "gitlab" | "sourcehut" => {
                if rev.is_some() && r#ref.is_some() {
                    return Err(format!(
                        "cannot apply both a commit hash and a branch/tag name to input '{}'",
                        self
                    ));
                }
                if let Some(rev) = rev {
                    i.set("rev", rev);
                    i.attrs.remove("ref");
                }
                if let Some(r) = r#ref {
                    i.set("ref", r);
                    i.attrs.remove("rev");
                }
            }
            _ => {
                if let Some(r) = r#ref {
                    return Err(format!(
                        "don't know how to set branch/tag name of input '{}' to '{r}'",
                        self
                    ));
                }
                if let Some(r) = rev {
                    return Err(format!(
                        "don't know how to set revision of input '{}' to '{r}'",
                        self
                    ));
                }
            }
        }
        Ok(i)
    }

    /// The local directory holding this input's source, for inputs whose
    /// files can be edited in place.
    pub fn get_source_path(&self) -> Option<String> {
        match self.ty().as_str() {
            "path" => get_str(&self.attrs, "path").ok().flatten(),
            "git" => crate::git::local_path(self),
            "hg" => crate::hg::local_path(self),
            _ => None,
        }
    }

    /// Writes a file into the input's source (used for `flake.lock`).
    pub fn put_file(&self, rel: &str, contents: &str) -> Result<()> {
        match self.ty().as_str() {
            "path" => {
                let dir = req_str(&self.attrs, "path")?;
                storeutil::write_below(std::path::Path::new(&dir), rel, contents)
            }
            "git" => crate::git::put_file(self, rel, contents),
            "hg" => crate::hg::put_file(self, rel, contents),
            _ => Err(format!(
                "input '{}' does not support modifying file '{rel}'",
                self
            )),
        }
    }

    pub fn compute_store_path(&self, store: &Store) -> Result<StorePath> {
        let h = self
            .get_nar_hash()?
            .ok_or_else(|| format!("cannot compute store path for unlocked input '{}'", self))?;
        storeutil::fixed_path(store, &self.get_name(), &h)
    }

    /// Identifies the tree's contents for caching; `None` for unlocked inputs.
    pub fn fingerprint(&self, store: &Store) -> Option<String> {
        match self.ty().as_str() {
            "git" => {
                let (rev, changes) = match self.get_rev().ok()? {
                    Some(rev) => (rev, String::new()),
                    None => crate::git::workdir_fingerprint(self)?,
                };
                let mut fp = rev;
                for (k, mark) in [("submodules", ";s"), ("exportIgnore", ";e"), ("lfs", ";l")] {
                    if get_bool(&self.attrs, k).ok()?.unwrap_or(false) {
                        fp.push_str(mark);
                    }
                }
                fp.push_str(&changes);
                Some(fp)
            }
            "github" | "gitlab" | "sourcehut" => self.get_rev().ok()?,
            // Nix 2.35: the NAR hash of the copy in the store, which the
            // locked input records.
            "path" => match self.get_nar_hash().ok()? {
                Some(h) => Some(format!("path:{}", h.to_sri())),
                None => {
                    let p = get_str(&self.attrs, "path").ok()??;
                    let (sp, _) = store.dir.to_store_path(&p)?;
                    let h = storeutil::nar_hash(store, &sp).ok()?;
                    Some(format!("path:{}", h.to_sri()))
                }
            },
            _ => match self.get_nar_hash().ok()? {
                Some(h) => Some(h.to_sri()),
                None => self.get_rev().ok()?,
            },
        }
    }

    /// Fetches the tree without copying it into the store.
    pub fn fetch_tree(&self, store: &Store) -> Result<(Tree, Input)> {
        match self.ty().as_str() {
            "path" => fetch_path(store, self),
            "file" => {
                let mut i = self.clone();
                let f = crate::download::download_file(
                    store,
                    &req_str(&i.attrs, "url")?,
                    &i.get_name(),
                    &Vec::new(),
                )?;
                let h = storeutil::nar_hash(store, &f.store_path)?;
                i.set("narHash", h.to_sri());
                Ok((Tree::Store(f.store_path), i))
            }
            "tarball" => fetch_tarball_input(store, self),
            "git" => crate::git::fetch(store, self),
            "hg" => crate::hg::fetch(store, self),
            "github" | "gitlab" | "sourcehut" => crate::github::fetch(store, self),
            "indirect" => Err(format!(
                "indirect input '{}' cannot be fetched directly",
                self
            )),
            _ => Err(format!(
                "cannot fetch unsupported input '{}'",
                attrs::to_json_string(&self.attrs)
            )),
        }
    }

    /// Fetches the tree and checks it against the locked attributes.
    pub fn fetch_checked(&self, store: &Store) -> Result<(Tree, Input)> {
        let (t, f) = self.fetch_tree(store).map_err(|e| self.trace(e))?;
        check_locks(self, &f).map_err(|e| self.trace(e))?;
        Ok((t, f))
    }

    fn trace(&self, e: String) -> String {
        format!("{e}\n       … while fetching the input '{}'", self)
    }

    /// Fetches the input into the store, returning its path and the final
    /// (locked) input with `narHash` set.
    pub fn fetch_to_store(&self, store: &Store) -> Result<(StorePath, Input)> {
        if !self.known() {
            return Err(format!(
                "cannot fetch unsupported input '{}'",
                attrs::to_json_string(&self.attrs)
            ));
        }
        if self.get_nar_hash()?.is_some() {
            let sp = self.compute_store_path(store)?;
            if storeutil::is_available(store, &sp) {
                return Ok((sp, self.clone()));
            }
            // As Nix, a store that keeps its objects itself takes the tree
            // from a substituter before it is fetched.
            if !store.shares_host()
                && !store.substituters().is_empty()
                && store.ensure_path(&sp).is_ok()
            {
                return Ok((sp, self.clone()));
            }
        }
        let r = (|| {
            let (tree, mut fin) = self.fetch_tree(store)?;
            // The files of a working tree can change while they are copied.
            let fixed = fin.ty() != "git" || fin.get_rev()?.is_some();
            let print = fixed.then(|| fin.fingerprint(store)).flatten();
            let sp = tree_to_store(store, tree, print, &fin.get_name())?;
            fin.set("narHash", storeutil::nar_hash(store, &sp)?.to_sri());
            Ok((sp, fin))
        })();
        let (sp, fin) = r.map_err(|e: String| self.trace(e))?;
        // Nix hashes a download as it fetches it, and other trees later.
        check_locks(self, &fin).map_err(|e| match fin.ty().as_str() {
            "file" | "tarball" => self.trace(e),
            _ => e,
        })?;
        Ok((sp, fin))
    }
}

/// Copies a fetched tree into the store under `name`, remembering the
/// result per fingerprint.
pub fn tree_to_store(
    store: &Store,
    tree: Tree,
    fingerprint: Option<String>,
    name: &str,
) -> Result<StorePath> {
    let key: Option<Attrs> = fingerprint.map(|f| {
        [
            ("name".to_string(), Attr::Str(name.into())),
            ("fingerprint".to_string(), Attr::Str(f)),
            ("method".to_string(), Attr::from("nar")),
            ("path".to_string(), Attr::from("/")),
        ]
        .into()
    });
    if let Some(k) = &key
        && let Some((_, sp, _)) = cache::lookup_path(store, "fetchToStore", k)
    {
        return Ok(sp);
    }
    let sp = match tree {
        Tree::Store(sp) => {
            let real = storeutil::real_path(store, &sp);
            if sp.name() == name && real.is_dir() {
                // A recursive store object of the same name is its own copy.
                if let Ok(h) = storeutil::nar_hash(store, &sp)
                    && storeutil::fixed_path(store, name, &h)? == sp
                {
                    return Ok(sp);
                }
            }
            storeutil::add_to_store(store, &real, name)?.0
        }
        Tree::Dir {
            path,
            keep: Some(keep),
            ..
        } => storeutil::add_filtered(store, &path, name, &*keep)?.0,
        Tree::Dir {
            path, keep: None, ..
        } => storeutil::add_to_store(store, &path, name)?.0,
    };
    if let Some(k) = &key {
        cache::upsert_path(store, "fetchToStore", k, &Attrs::new(), &sp);
    }
    Ok(sp)
}

pub fn check_locks(specified: &Input, fin: &Input) -> Result<()> {
    if let Some(prev) = specified.get_nar_hash()? {
        if fin.get_nar_hash()?.as_ref() != Some(&prev) {
            note(Failure::HashMismatch);
        }
        match fin.get_nar_hash()? {
            Some(h) if h == prev => {}
            Some(h) => {
                return Err(format!(
                    "NAR hash mismatch in input '{}', expected '{}' but got '{}'",
                    specified,
                    prev.to_sri(),
                    h.to_sri()
                ));
            }
            None => {
                return Err(format!(
                    "NAR hash mismatch in input '{}', expected '{}' but got none",
                    specified,
                    prev.to_sri()
                ));
            }
        }
    }
    if let Some(prev) = specified.get_rev()?
        && fin.get_rev()? != Some(prev.clone())
    {
        return Err(format!(
            "'rev' attribute mismatch in input '{}', expected {prev}",
            fin
        ));
    }
    Ok(())
}

fn curl_from_url(u: &ParsedUrl, ty: &str, transport: &str) -> Result<Input> {
    let mut u = u.clone();
    u.scheme = transport.to_string();
    let mut i = Input::default();
    if let Some(h) = u.query.get("narHash") {
        i.set("narHash", h.clone());
    }
    if let Some(r) = u.query.get("rev") {
        i.set("rev", r.clone());
    }
    for k in ["revCount", "lastModified"] {
        if let Some(n) = u.query.get(k).and_then(|v| v.parse::<u64>().ok()) {
            i.set(k, n);
        }
    }
    for k in allowed_attrs(ty) {
        u.query.remove(*k);
    }
    i.set("type", ty);
    i.set("url", u.to_url_string());
    Ok(i)
}

fn git_from_url(u: &ParsedUrl) -> Result<Input> {
    let mut u2 = u.clone();
    if let Some(s) = u2.scheme.strip_prefix("git+") {
        u2.scheme = s.to_string();
    }
    u2.query.clear();
    let mut a = Attrs::new();
    a.insert("type".into(), "git".into());
    for (k, v) in &u.query {
        match k.as_str() {
            "rev" | "ref" | "keytype" | "publicKey" | "publicKeys" => {
                a.insert(k.clone(), Attr::Str(v.clone()));
            }
            "shallow" | "submodules" | "lfs" | "exportIgnore" | "allRefs" | "verifyCommit" => {
                a.insert(k.clone(), Attr::Bool(v == "1"));
            }
            _ => {
                u2.query.insert(k.clone(), v.clone());
            }
        }
    }
    a.insert("url".into(), Attr::Str(u2.to_url_string()));
    Input::from_attrs(a)
}

fn hg_from_url(u: &ParsedUrl) -> Result<Input> {
    let mut u2 = u.clone();
    u2.scheme = u.scheme.trim_start_matches("hg+").to_string();
    u2.query.clear();
    let mut a = Attrs::new();
    a.insert("type".into(), "hg".into());
    for (k, v) in &u.query {
        if k == "rev" || k == "ref" {
            a.insert(k.clone(), Attr::Str(v.clone()));
        } else {
            u2.query.insert(k.clone(), v.clone());
        }
    }
    a.insert("url".into(), Attr::Str(u2.to_url_string()));
    Input::from_attrs(a)
}

fn indirect_from_url(u: &ParsedUrl) -> Result<Input> {
    let parts: Vec<&str> = u.path.split('/').filter(|s| !s.is_empty()).collect();
    let (mut r, mut rev) = (None, None);
    match parts.len() {
        1 => {}
        2 => {
            if url::rev_regex().is_match(parts[1]) {
                rev = Some(parse_rev(parts[1])?);
            } else if !url::is_bad_git_ref(parts[1]) {
                r = Some(parts[1].to_string());
            } else {
                return Err(format!(
                    "in flake URL '{}', '{}' is not a commit hash or branch/tag name",
                    u.url, parts[1]
                ));
            }
        }
        3 => {
            if url::is_bad_git_ref(parts[1]) {
                return Err(format!(
                    "in flake URL '{}', '{}' is not a branch/tag name",
                    u.url, parts[1]
                ));
            }
            r = Some(parts[1].to_string());
            if !url::rev_regex().is_match(parts[2]) {
                return Err(format!(
                    "in flake URL '{}', '{}' is not a commit hash",
                    u.url, parts[2]
                ));
            }
            rev = Some(parse_rev(parts[2])?);
        }
        _ => return Err(format!("GitHub URL '{}' is invalid", u.url)),
    }
    let id = parts.first().copied().unwrap_or("");
    if !url::flake_id_regex().is_match(id) {
        return Err(format!("'{id}' is not a valid flake ID"));
    }
    let mut i = Input::default();
    i.set("type", "indirect");
    i.set("id", id);
    if let Some(rev) = rev {
        i.set("rev", rev);
    }
    if let Some(r) = r {
        i.set("ref", r);
    }
    Ok(i)
}

fn path_from_url(u: &ParsedUrl) -> Result<Input> {
    if u.authority.as_deref().is_some_and(|a| !a.is_empty()) {
        return Err(format!(
            "path URL '{}' should not have an authority ('{}')",
            u.url,
            u.authority.as_deref().unwrap()
        ));
    }
    let mut i = Input::default();
    i.set("type", "path");
    // Empty parts of a relative path are left out, as in Nix.
    let mut path = u.path.clone();
    while !path.starts_with('/') && path.contains("//") {
        path = path.replace("//", "/");
    }
    i.set("path", path);
    for (k, v) in &u.query {
        match k.as_str() {
            "rev" | "narHash" => i.set(k, v.clone()),
            "revCount" | "lastModified" => match v.parse::<u64>() {
                Ok(n) => i.set(k, n),
                Err(_) => {
                    return Err(format!(
                        "path URL '{}' has invalid parameter '{k}'",
                        u.to_url_string()
                    ));
                }
            },
            _ => {
                return Err(format!(
                    "path URL '{}' has unsupported parameter '{k}'",
                    u.to_url_string()
                ));
            }
        }
    }
    Ok(i)
}

fn fetch_path(store: &Store, input: &Input) -> Result<(Tree, Input)> {
    let mut i = input.clone();
    let path = req_str(&i.attrs, "path")?;
    if i.relative_path().is_some() {
        return Err(format!(
            "cannot fetch input '{input}' because it uses a relative path"
        ));
    }
    let abs = canon(&path);
    let as_store_path = store
        .dir
        .to_store_path(&abs)
        .filter(|(_, rest)| rest.is_empty())
        .map(|(p, _)| p);
    let (tree, mtime) = match as_store_path {
        Some(sp) if sp.name() == "source" && storeutil::is_available(store, &sp) => {
            (Tree::Store(sp), 0)
        }
        _ => {
            let real = store.resolve(&abs);
            if real.symlink_metadata().is_err() {
                return Err(format!("path '{abs}' does not exist"));
            }
            let m = storeutil::max_mtime(&real);
            // The tree is always stored under the name "source".
            let (sp, _) = storeutil::add_to_store(store, &real, "source")?;
            (Tree::Store(sp), m)
        }
    };
    // The one of a lock file holds, whatever happened to the files' times.
    if i.get_last_modified()?.is_none() {
        i.set("lastModified", mtime);
    }
    Ok((tree, i))
}

/// Normalises `.` and `..` components of an absolute path.
pub fn canon(p: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    format!("/{}", out.join("/"))
}

pub struct TarballResult {
    pub store_path: StorePath,
    pub last_modified: u64,
    pub immutable_url: Option<String>,
}

/// Rejects a `file:` URL that cannot name a tarball, with Nix's reasons,
/// before the cache or the downloader see it.
fn check_local_tarball(u: &str) -> Result<()> {
    let url = parse_url(u)?;
    if url.scheme != "file" {
        return Ok(());
    }
    let path = std::path::Path::new(&url.path);
    if !path.is_absolute() {
        return Err(format!(
            "tarball '{u}' must use an absolute path. The 'file' scheme does not support relative paths."
        ));
    }
    if !path.exists() {
        return Err(format!("tarball \"{}\" does not exist.", url.path));
    }
    if path.is_dir() {
        return Err(if path.join(".git").exists() {
            format!(
                "tarball \"{}\" is a git repository, not a tarball. Please use `git+file` as the scheme.",
                url.path
            )
        } else {
            format!("tarball \"{}\" is a directory, not a file.", url.path)
        });
    }
    Ok(())
}

/// Downloads and unpacks a tarball into a store path named `source`,
/// cached per URL with `tarball-ttl` and ETag revalidation.
pub fn download_tarball(
    store: &Store,
    u: &str,
    headers: &crate::download::Headers,
) -> Result<TarballResult> {
    check_local_tarball(u)?;
    let mut key: Attrs = [("url".to_string(), Attr::from(u))].into();
    let cached = cache::lookup_path(store, "tarball", &key);
    let to_result = |v: &Attrs, sp: &StorePath| -> Result<TarballResult> {
        Ok(TarballResult {
            store_path: sp.clone(),
            last_modified: get_int(v, "lastModified")?.unwrap_or(0),
            immutable_url: get_str(v, "immutableUrl")?,
        })
    };
    if let Some((v, sp, false)) = &cached {
        return to_result(v, sp);
    }
    let tmp = TempDir::new_in(&store.state_dir().join("tmp"), "tarball")?;
    let file = tmp.path().join("archive");
    let etag = cached
        .as_ref()
        .and_then(|c| get_str(&c.0, "etag").ok().flatten());
    let res = crate::download::download(u, headers, etag.as_deref(), &file)?;
    let (info, sp) = match (&cached, res.not_modified) {
        (Some((v, sp, _)), true) => (v.clone(), sp.clone()),
        _ => {
            let dest = tmp.path().join("unpacked");
            std::fs::create_dir(&dest).map_err(|e| e.to_string())?;
            let last_modified = crate::tar::unpack(&file, &dest)?;
            let root = crate::tar::singleton_root(&dest);
            let sp = storeutil::move_to_store(store, &root, "source")?;
            let mut info: Attrs = [
                ("etag".to_string(), Attr::Str(res.etag.clone())),
                ("lastModified".to_string(), Attr::Int(last_modified)),
            ]
            .into();
            if let Some(iu) = &res.immutable_url {
                info.insert("immutableUrl".into(), Attr::Str(iu.clone()));
            }
            (info, sp)
        }
    };
    for x in &res.urls {
        key.insert("url".into(), Attr::Str(x.clone()));
        cache::upsert_path(store, "tarball", &key, &info, &sp);
    }
    to_result(&info, &sp)
}

fn fetch_tarball_input(store: &Store, input: &Input) -> Result<(Tree, Input)> {
    let mut i = input.clone();
    let r = download_tarball(store, &req_str(&i.attrs, "url")?, &Vec::new())?;
    if let Some(iu) = &r.immutable_url {
        let imm = Input::from_url(iu, false)?;
        if imm.ty() != "tarball" {
            return Err(
                "tarball 'Link' headers that redirect to non-tarball URLs are not supported".into(),
            );
        }
        i = imm;
    }
    if r.last_modified != 0 && !i.attrs.contains_key("lastModified") {
        i.set("lastModified", r.last_modified);
    }
    i.set(
        "narHash",
        storeutil::nar_hash(store, &r.store_path)?.to_sri(),
    );
    Ok((Tree::Store(r.store_path), i))
}

impl std::fmt::Display for Input {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s: String = { self.to_url_string(&[]) };
        f.write_str(&s)
    }
}

#[cfg(test)]
mod tests {
    use super::{Input, check_local_tarball};

    #[test]
    fn a_file_url_that_names_no_tarball_is_rejected() {
        let dir = std::env::temp_dir().join(format!("cranix-tarball-url-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("plain")).unwrap();
        std::fs::create_dir_all(dir.join("repo/.git")).unwrap();
        std::fs::write(dir.join("a.tar"), "x").unwrap();
        let url = |p: &str| format!("file://{}/{p}", dir.display());
        let error = |u: &str| check_local_tarball(u).unwrap_err();
        for relative in ["file:./x.tar.gz", "file:x.tar.gz"] {
            assert!(error(relative).contains("must use an absolute path"));
        }
        assert!(error(&url("nope.tar")).ends_with("does not exist."));
        assert!(error(&url("plain")).ends_with("is a directory, not a file."));
        assert!(error(&url("repo")).contains("is a git repository"));
        assert!(check_local_tarball(&url("a.tar")).is_ok());
        assert!(check_local_tarball("https://example.org/a.tar").is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Found by the `flakeref` fuzz target: these parsed, then printed as
    /// JSON attributes that are no flake reference, since the bad hash
    /// only failed when the URL was formed.
    #[test]
    fn bad_rev_and_nar_hash_fail_to_parse() {
        for u in [
            "https://egit::a?narHash=sxh",
            "git:hf6b:Nix2OS/nix?rev=&/&&~3v66a",
            "git+https://example.org/r?rev=oaaaaa",
            "github:o/r?narHash=sha256-x",
        ] {
            assert!(Input::from_url(u, true).is_err(), "{u}");
        }
        let ok = format!("git+https://example.org/r?rev={}", "a".repeat(40));
        let i = Input::from_url(&ok, true).unwrap();
        assert_eq!(Input::from_url(&i.to_string(), true).unwrap(), i);
    }
}
