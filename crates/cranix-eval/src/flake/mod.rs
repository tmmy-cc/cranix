//! Flakes: reading `flake.nix`, computing and writing `flake.lock`, and
//! calling a locked flake's `outputs` function.

pub mod flakeref;
pub mod lockfile;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use cranix_core::StorePath;
use cranix_fetchers::Attr;

use crate::eval::{Eval, EvalError, R, err};
use crate::fetch::lift;
use crate::value::*;
pub use flakeref::FlakeRef;
use lockfile::{Edge, InputPath, LockFile, Locked, Node, print_input_path};

/// `call-flake.nix` from Nix 2.35: turns a lock file plus the trees
/// fetched while locking into the flake's outputs.
const CALL_FLAKE_NIX: &str = include_str!("call-flake.nix");

fn trace<T>(r: R<T>, f: impl FnOnce() -> String) -> R<T> {
    r.map_err(|mut e: Box<EvalError>| {
        e.trace.push(f());
        e
    })
}

#[derive(Clone, Debug, Default)]
pub struct FlakeInput {
    pub r#ref: Option<FlakeRef>,
    pub is_flake: bool,
    pub follows: Option<InputPath>,
    pub overrides: BTreeMap<String, FlakeInput>,
}

pub type FlakeInputs = BTreeMap<String, FlakeInput>;

/// Which registries an indirect reference is looked up in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UseRegistries {
    No,
    All,
    /// `--override-flake` and the global registry: what a lock file is
    /// computed from is the same for every user.
    Limited,
}

#[derive(Clone, Debug)]
pub enum ConfigValue {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<String>),
}

#[derive(Clone, Debug)]
pub struct Flake {
    pub original_ref: FlakeRef,
    pub resolved_ref: FlakeRef,
    pub locked_ref: FlakeRef,
    pub store_path: StorePath,
    /// Logical path of the directory holding `flake.nix`.
    pub dir: String,
    pub description: Option<String>,
    pub inputs: FlakeInputs,
    /// `inputs.self`: attributes the flake's own source is fetched with.
    pub self_attrs: cranix_fetchers::Attrs,
    pub config: BTreeMap<String, ConfigValue>,
    pub force_dirty: bool,
}

impl Flake {
    pub fn lock_file_path(&self) -> String {
        format!("{}/flake.lock", self.dir)
    }
}

type FlakeCache = Vec<(FlakeRef, (StorePath, FlakeRef))>;

fn fetch_or_substitute_tree(
    ev: &Eval,
    original: &FlakeRef,
    registries: UseRegistries,
    cache: &mut FlakeCache,
) -> R<(StorePath, FlakeRef, FlakeRef)> {
    let find =
        |c: &FlakeCache, r: &FlakeRef| c.iter().find(|(k, _)| k == r).map(|(_, v)| v.clone());
    let mut resolved = original.clone();
    let fetched = match find(cache, original) {
        Some(f) => f,
        None => {
            let f = if original.input.is_direct() {
                lift(original.fetch_tree(&ev.store))?
            } else if registries != UseRegistries::No {
                let limited = registries == UseRegistries::Limited;
                resolved = lift(original.resolve(&ev.store, limited))?;
                let f = match find(cache, &resolved) {
                    Some(f) => f,
                    None => lift(resolved.fetch_tree(&ev.store))?,
                };
                cache.push((resolved.clone(), f.clone()));
                f
            } else {
                return err(format!(
                    "'{}' is an indirect flake reference, but registry lookups are not allowed",
                    original
                ));
            };
            cache.push((original.clone(), f.clone()));
            f
        }
    };
    Ok((fetched.0, resolved, fetched.1))
}

fn expect_str(ev: &Eval, v: &Value, what: &str) -> R<String> {
    match ev.force_trivial(v)? {
        Value::Str(s) => Ok(s.s.to_string()),
        v => err(format!(
            "expected a string but got {} at {what}",
            v.describe()
        )),
    }
}

/// An attribute of a flake reference written as a set.
fn input_attr(ev: &Eval, name: &str, v: &Value) -> R<Attr> {
    match ev.force_trivial(v)? {
        Value::Str(s) => Ok(Attr::Str(s.s.to_string())),
        Value::Bool(b) => Ok(Attr::Bool(b)),
        Value::Int(i) if i < 0 => err(format!(
            "negative value given for flake input attribute {name}: {i}"
        )),
        Value::Int(i) => Ok(Attr::Int(i as u64)),
        v => err(format!(
            "flake input attribute '{name}' is {} while a string, Boolean, or integer is expected",
            v.describe()
        )),
    }
}

/// The path that leads from the directory `from` to `to`.
fn relative_path(from: &str, to: &str) -> String {
    let split = |p: &str| -> Vec<String> {
        p.split('/')
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect()
    };
    let (from, to) = (split(from), split(to));
    let same = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut out = vec!["..".to_string(); from.len() - same];
    out.extend(to[same..].iter().cloned());
    if out.is_empty() {
        ".".into()
    } else {
        out.join("/")
    }
}

/// The inputs of the flake in `dir`. `self_attrs` takes the attributes of
/// `self`, which only the flake's own inputs may have.
fn parse_inputs(
    ev: &Eval,
    v: &Value,
    dir: &str,
    lock_root: &InputPath,
    mut self_attrs: Option<&mut cranix_fetchers::Attrs>,
) -> R<FlakeInputs> {
    let a = match ev.force_trivial(v)? {
        Value::Attrs(a) => a,
        v => return err(format!("expected a set but got {}", v.describe())),
    };
    let mut out = FlakeInputs::new();
    for (k, v) in a.iter() {
        if k.as_str() == "self" {
            let Some(attrs) = self_attrs.as_deref_mut() else {
                return err("'self' input attribute not allowed");
            };
            match ev.force_trivial(&v.get())? {
                Value::Attrs(a) => {
                    for (k, v) in a.iter() {
                        attrs.insert(k.as_str().into(), input_attr(ev, k.as_str(), &v.get())?);
                    }
                }
                v => return err(format!("expected a set but got {}", v.describe())),
            }
            continue;
        }
        let i = trace(parse_input(ev, &v.get(), dir, lock_root), || {
            format!("while evaluating flake input '{}'", k.as_str())
        })?;
        out.insert(k.as_str().to_string(), i);
    }
    Ok(out)
}

fn parse_input(ev: &Eval, v: &Value, dir: &str, lock_root: &InputPath) -> R<FlakeInput> {
    let a = match ev.force_trivial(v)? {
        Value::Attrs(a) => a,
        v => return err(format!("expected a set but got {}", v.describe())),
    };
    let mut input = FlakeInput {
        is_flake: true,
        ..Default::default()
    };
    let mut attrs = cranix_fetchers::Attrs::new();
    let mut url = None;
    for (k, v) in a.iter() {
        let r: R<()> = (|| {
            match k.as_str() {
                "url" => {
                    let s = match ev.force_trivial(&v.get())? {
                        Value::Str(s) => s.s.to_string(),
                        Value::Path(p) => {
                            let p = crate::parser::real_path(&p).to_string();
                            let tree = |p: &str| ev.store.dir.to_store_path(p).map(|(s, _)| s);
                            if tree(&p).is_none() || tree(&p) != tree(dir) {
                                return err(format!(
                                    "input attribute path '{p}' must be in the same source tree as '{dir}'"
                                ));
                            }
                            format!("path:{}", relative_path(dir, &p))
                        }
                        v => {
                            return err(format!(
                                "expected a string or a path but got {}",
                                v.describe()
                            ));
                        }
                    };
                    attrs.insert("url".into(), Attr::Str(s.clone()));
                    url = Some(s);
                }
                "flake" => match ev.force_trivial(&v.get())? {
                    Value::Bool(b) => input.is_flake = b,
                    v => return err(format!("expected a Boolean but got {}", v.describe())),
                },
                "inputs" => input.overrides = parse_inputs(ev, &v.get(), dir, lock_root, None)?,
                "follows" => {
                    let s = expect_str(ev, &v.get(), "follows")?;
                    let mut p = lock_root.clone();
                    p.extend(lift(lockfile::parse_input_path(&s))?);
                    input.follows = Some(p);
                }
                n => {
                    attrs.insert(n.to_string(), input_attr(ev, n, &v.get())?);
                }
            }
            Ok(())
        })();
        trace(r, || {
            format!("while evaluating flake attribute '{}'", k.as_str())
        })?;
    }
    if attrs.contains_key("type") {
        input.r#ref = Some(lift(FlakeRef::from_attrs(attrs))?);
    } else {
        attrs.remove("url");
        if let Some(k) = attrs.keys().next() {
            return err(format!("unexpected flake input attribute '{k}'"));
        }
        if let Some(u) = url {
            input.r#ref = Some(lift(flakeref::parse_input(&u, input.is_flake))?);
        }
    }
    if input.follows.is_some() && input.r#ref.is_some() {
        return err("flake input has both a flake reference and a follows attribute");
    }
    Ok(input)
}

/// Reads the `flake.nix` in the directory `dir` of the store.
fn read_flake(
    ev: &Eval,
    original: FlakeRef,
    resolved: FlakeRef,
    locked: FlakeRef,
    dir: &str,
    lock_root: &InputPath,
) -> R<Flake> {
    let dir = cranix_fetchers::input::canon(dir);
    let Some((sp, _)) = ev.store.dir.to_store_path(&dir) else {
        return err(format!("path '{dir}' is not in the Nix store"));
    };
    ev.allow(&sp);
    let file = format!("{dir}/flake.nix");
    if !ev.store.resolve(&file).exists() {
        return err(format!(
            "source tree referenced by '{}' does not contain a '{}flake.nix' file",
            resolved,
            if resolved.subdir.is_empty() {
                String::new()
            } else {
                format!("{}/", resolved.subdir)
            }
        ));
    }
    let v = ev.import_set(&file)?;
    let a = ev.force_attrs(&v)?;
    let mut flake = Flake {
        original_ref: original,
        resolved_ref: resolved.clone(),
        locked_ref: locked,
        store_path: sp,
        dir: dir.clone(),
        description: None,
        inputs: FlakeInputs::new(),
        self_attrs: Default::default(),
        config: BTreeMap::new(),
        force_dirty: false,
    };
    if let Some(d) = a.get_str("description") {
        flake.description = Some(expect_str(ev, &d, "description")?);
    }
    if let Some(i) = a.get_str("inputs") {
        flake.inputs = parse_inputs(ev, &i, &dir, lock_root, Some(&mut flake.self_attrs))?;
    }
    match a.get_str("outputs") {
        Some(o) => match ev.force_trivial(&o)? {
            Value::Lambda(def, _) => {
                if let Some(f) = &def.get().formals {
                    for (s, _) in f.entries.iter() {
                        if s.as_str() != "self" && !flake.inputs.contains_key(s.as_str()) {
                            let r = lift(flakeref::parse(s.as_str(), None, false, true))?;
                            flake.inputs.insert(
                                s.as_str().into(),
                                FlakeInput {
                                    r#ref: Some(r),
                                    is_flake: true,
                                    ..Default::default()
                                },
                            );
                        }
                    }
                }
            }
            Value::PrimOp(_) => {}
            v => return err(format!("expected a function but got {}", v.describe())),
        },
        None => return err(format!("flake '{}' lacks attribute 'outputs'", resolved)),
    }
    if let Some(c) = a.get_str("nixConfig") {
        let c = match ev.force_trivial(&c)? {
            Value::Attrs(a) => a,
            v => return err(format!("expected a set but got {}", v.describe())),
        };
        for (k, v) in c.iter() {
            let cv = match ev.force_trivial(&v.get())? {
                Value::Str(s) => ConfigValue::Str(s.s.to_string()),
                Value::Path(p) => ConfigValue::Str(p.to_string()),
                Value::Int(n) => ConfigValue::Int(n),
                Value::Bool(b) => ConfigValue::Bool(b),
                Value::List(l) => {
                    let mut ss = Vec::new();
                    for x in l.iter() {
                        match ev.force_trivial(&x.get())? {
                            Value::Str(s) => ss.push(s.s.to_string()),
                            _ => {
                                return err(format!(
                                    "list element in flake configuration setting '{}' is a list while a string is expected",
                                    k.as_str()
                                ));
                            }
                        }
                    }
                    ConfigValue::List(ss)
                }
                v => {
                    return err(format!(
                        "flake configuration setting '{}' is {}",
                        k.as_str(),
                        v.describe()
                    ));
                }
            };
            flake.config.insert(k.as_str().into(), cv);
        }
    }
    for (k, _) in a.iter() {
        if !matches!(
            k.as_str(),
            "description" | "inputs" | "outputs" | "nixConfig"
        ) {
            return err(format!(
                "flake '{}' has an unsupported attribute '{}'",
                resolved,
                k.as_str()
            ));
        }
    }
    Ok(flake)
}

/// `r` with the attributes `flake` sets for `inputs.self`, or `None` if it
/// has them already.
fn with_self_attrs(r: &FlakeRef, flake: &Flake) -> R<Option<FlakeRef>> {
    let mut new = r.clone();
    for (k, v) in &flake.self_attrs {
        if k != "submodules" && k != "lfs" {
            return err(format!("flake 'self' attribute '{k}' is not supported"));
        }
        new.input.attrs.insert(k.clone(), v.clone());
    }
    Ok((new != *r).then_some(new))
}

fn get_flake(
    ev: &Eval,
    r: &FlakeRef,
    registries: UseRegistries,
    cache: &mut FlakeCache,
    lock_root: &InputPath,
) -> R<Flake> {
    let (sp, resolved, locked) = fetch_or_substitute_tree(ev, r, registries, cache)?;
    let read = |sp: &StorePath, locked: FlakeRef| {
        let dir = format!("{}/{}", ev.store.dir.print(sp), resolved.subdir);
        read_flake(ev, r.clone(), resolved.clone(), locked, &dir, lock_root)
    };
    let flake = read(&sp, locked.clone())?;
    match with_self_attrs(&locked, &flake)? {
        None => Ok(flake),
        Some(mut wanted) => {
            wanted.input.attrs.remove("narHash");
            let (sp, _, locked) = fetch_or_substitute_tree(ev, &wanted, UseRegistries::No, cache)?;
            read(&sp, locked)
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct LockFlags {
    pub recreate_lock_file: bool,
    pub update_lock_file: bool,
    pub write_lock_file: bool,
    pub use_registries: Option<bool>,
    pub allow_unlocked: bool,
    /// An unlocked input is an error rather than a warning.
    pub fail_on_unlocked: bool,
    pub commit_lock_file: bool,
    pub reference_lock_file: Option<String>,
    pub output_lock_file: Option<String>,
    pub input_overrides: Vec<(InputPath, FlakeRef)>,
    pub input_updates: BTreeSet<InputPath>,
    /// Takes over the `nixConfig` of the flake.
    pub use_config: Option<UseConfig>,
}

pub type UseConfig = fn(&BTreeMap<String, ConfigValue>) -> Result<(), String>;

impl LockFlags {
    pub fn cli() -> LockFlags {
        LockFlags {
            update_lock_file: true,
            write_lock_file: true,
            allow_unlocked: true,
            ..Default::default()
        }
    }
}

pub struct LockedFlake {
    pub flake: Flake,
    pub lock_file: LockFile,
    /// Where each node fetched while locking lives (logical paths).
    pub node_paths: Vec<(Rc<Node>, String)>,
}

impl LockedFlake {
    /// Nix's flake fingerprint (the evaluation cache key).
    pub fn fingerprint(&self, store: &cranix_store::Store) -> Option<String> {
        if self.lock_file.is_unlocked().is_some() {
            return None;
        }
        let r = &self.flake.locked_ref;
        // What `inputs.self` adds is in `flake.nix`, which the revision
        // covers; Nix keeps the fingerprint from before it is applied.
        let mut input = r.input.clone();
        for k in self.flake.self_attrs.keys() {
            match self.flake.original_ref.input.attrs.get(k) {
                Some(v) => input.attrs.insert(k.clone(), v.clone()),
                None => input.attrs.remove(k),
            };
        }
        let mut f = input.fingerprint(store)?;
        f.push_str(&format!(";{};{}", r.subdir, self.lock_file));
        // Nix 2.35: a revision count the fetcher computed is lazy and only
        // its presence counts; one given in the reference is part of it.
        if let Ok(Some(n)) = r.input.get_rev_count() {
            if matches!(self.flake.original_ref.input.get_rev_count(), Ok(Some(_))) {
                f.push_str(&format!(";revCount={n}"));
            } else {
                f.push_str(";hasRevCount");
            }
        }
        if let Ok(Some(n)) = r.input.get_last_modified() {
            f.push_str(&format!(";lastModified={n}"));
        }
        Some(cranix_core::Hash::sha256(f.as_bytes()).to_base16())
    }
}

fn read_lock_file(ev: &Eval, path: &str) -> R<LockFile> {
    let real = ev.store.resolve(path);
    // A link could lead out of the flake.
    if real.is_symlink() {
        return err(format!("path '{path}' is a symlink"));
    }
    match std::fs::read_to_string(&real) {
        Ok(t) => lift(LockFile::parse(&t, path)),
        Err(_) => Ok(LockFile::default()),
    }
}

/// An input set by a flake above it or by `--override-input`.
struct Override {
    input: FlakeInput,
    /// The directory relative paths start from.
    dir: String,
    /// The node of the flake that sets it.
    parent: Option<InputPath>,
}

struct Locker<'a> {
    ev: &'a Eval,
    flags: &'a LockFlags,
    registries: UseRegistries,
    cache: FlakeCache,
    overrides: BTreeMap<InputPath, Override>,
    explicit_cli: BTreeSet<InputPath>,
    overrides_used: BTreeSet<InputPath>,
    updates_used: BTreeSet<InputPath>,
    node_paths: Vec<(Rc<Node>, String)>,
    parents: Vec<FlakeRef>,
}

impl Locker<'_> {
    /// Notes the overrides below `input`; those of flakes further up win.
    fn add_overrides(
        &mut self,
        input: &FlakeInput,
        path: &InputPath,
        parent: &InputPath,
        dir: &str,
    ) {
        for (id, o) in &input.overrides {
            let mut p = path.clone();
            p.push(id.clone());
            if o.r#ref.is_some() || o.follows.is_some() {
                self.overrides.entry(p.clone()).or_insert_with(|| Override {
                    input: o.clone(),
                    dir: dir.to_string(),
                    parent: Some(parent.clone()),
                });
            }
            self.add_overrides(o, &p, parent, dir);
        }
    }

    /// Locks the inputs of `node`, the input at `prefix`, whose flake is in
    /// the directory `dir`. `old_node` is where locks are taken from, and
    /// `lock_root` what the `follows` in it are relative to.
    #[allow(clippy::too_many_arguments)]
    fn compute(
        &mut self,
        inputs: &FlakeInputs,
        node: &Rc<Node>,
        prefix: &InputPath,
        old_node: Option<&Rc<Node>>,
        lock_root: &InputPath,
        dir: &str,
        trust_lock: bool,
    ) -> R<()> {
        for (id, input) in inputs {
            let mut p = prefix.clone();
            p.push(id.clone());
            self.add_overrides(input, &p, prefix, dir);
        }
        for p in self.overrides.keys() {
            let Some((last, head)) = p.split_last() else {
                continue;
            };
            if head == prefix.as_slice() && !inputs.contains_key(last) {
                cranix_fetchers::warn(format!(
                    "input '{}' has an override for a non-existent input '{last}'",
                    print_input_path(prefix)
                ));
            }
        }
        for (id, input) in inputs {
            let mut path = prefix.clone();
            path.push(id.clone());
            let r = self.compute_one(id, input, node, &path, old_node, lock_root, dir, trust_lock);
            trace(r, || {
                format!(
                    "while updating the flake input '{}'",
                    print_input_path(&path)
                )
            })?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_one(
        &mut self,
        id: &str,
        input2: &FlakeInput,
        node: &Rc<Node>,
        path: &InputPath,
        old_node: Option<&Rc<Node>>,
        lock_root: &InputPath,
        dir: &str,
        trust_lock: bool,
    ) -> R<()> {
        let set = |e: Edge| node.inputs.borrow_mut().insert(id.into(), e);
        let has_cli = self.explicit_cli.contains(path);
        let mut input = input2.clone();
        // Relative paths start from the flake that names them.
        let mut base = dir.to_string();
        let mut parent = Some(path[..path.len() - 1].to_vec());
        if let Some(o) = self.overrides.get(path) {
            self.overrides_used.insert(path.clone());
            input = o.input.clone();
            input.is_flake = input2.is_flake;
            base = o.dir.clone();
            parent = o.parent.clone();
        }
        if let Some(f) = &input.follows {
            set(Edge::Follows(f.clone()));
            return Ok(());
        }
        let iref = match input.r#ref {
            Some(r) => r,
            None => {
                let mut a = cranix_fetchers::Attrs::new();
                a.insert("type".into(), "indirect".into());
                a.insert("id".into(), Attr::Str(id.into()));
                lift(FlakeRef::from_attrs(a))?
            }
        };
        let relative = iref.input.relative_path();
        if relative.is_none() {
            parent = None;
        }
        self.updates_used.insert(path.clone());
        let old_lock = old_node
            .filter(|_| !self.flags.input_updates.contains(path))
            .and_then(|on| match on.inputs.borrow().get(id) {
                Some(Edge::Node(n)) => Some(n.clone()),
                _ => None,
            });
        if let Some(ol) = &old_lock
            && let Some(l) = &ol.locked
            && !has_cli
            && l.parent == parent
            && l.original.canonicalize() == iref.canonicalize()
        {
            let child = Node::locked(l.clone());
            set(Edge::Node(child.clone()));
            let update_below = self
                .flags
                .input_updates
                .iter()
                .any(|u| u.len() > path.len() && u.starts_with(path));
            let known = if update_below {
                None
            } else {
                self.locked_inputs(ol, path, lock_root, trust_lock)
            };
            // Without changes below, the locks are copied and the flake is
            // left unfetched.
            return match known {
                Some(inputs) => self.compute(&inputs, &child, path, Some(ol), lock_root, dir, true),
                None => {
                    let f = self.input_flake(&l.locked, &base, self.registries, path)?;
                    self.node_paths.push((child.clone(), f.dir.clone()));
                    self.compute(&f.inputs, &child, path, Some(ol), lock_root, &f.dir, false)
                }
            };
        }
        if !self.flags.allow_unlocked && !iref.input.is_locked() && relative.is_none() {
            return err(format!(
                "cannot update unlocked flake input '{}' in pure mode",
                print_input_path(path)
            ));
        }
        // An override from the command line stays until the next update: the
        // reference of the flake is what is recorded.
        let original = match &input2.r#ref {
            Some(r) if has_cli => r.clone(),
            _ => iref.clone(),
        };
        if input.is_flake {
            let registries = match has_cli {
                true => UseRegistries::All,
                false => self.registries,
            };
            let f = self.input_flake(&iref, &base, registries, path)?;
            let child = Node::locked(Locked {
                locked: f.locked_ref.clone(),
                original,
                is_flake: true,
                parent,
            });
            set(Edge::Node(child.clone()));
            if self.parents.contains(&iref) {
                return err(format!("found circular import of flake '{iref}'"));
            }
            self.parents.push(iref);
            self.node_paths.push((child.clone(), f.dir.clone()));
            let old = read_lock_file(self.ev, &f.lock_file_path())?;
            let r = self.compute(
                &f.inputs,
                &child,
                path,
                Some(&old.root),
                path,
                &f.dir,
                false,
            );
            self.parents.pop();
            r?;
        } else {
            // Nix records a path that leads out of the tree; reading it fails.
            let (at, locked) = match relative {
                Some(p) => (self.relative_dir(&base, &p).ok(), iref),
                None => {
                    let (sp, _, locked) =
                        fetch_or_substitute_tree(self.ev, &iref, self.registries, &mut self.cache)?;
                    let locked = FlakeRef::new(locked.input, iref.subdir.clone());
                    (Some(self.ev.store.dir.print(&sp)), locked)
                }
            };
            let child = Node::locked(Locked {
                locked,
                original,
                is_flake: false,
                parent,
            });
            if let Some(at) = at {
                self.node_paths.push((child.clone(), at));
            }
            set(Edge::Node(child));
        }
        Ok(())
    }

    /// The inputs of the locked node `ol` as its flake would give them, or
    /// `None` if the flake has to be read again: the lock file has a
    /// `follows` that no override accounts for.
    fn locked_inputs(
        &self,
        ol: &Rc<Node>,
        path: &InputPath,
        lock_root: &InputPath,
        trust_lock: bool,
    ) -> Option<FlakeInputs> {
        let mut out = FlakeInputs::new();
        for (k, e) in ol.inputs.borrow().iter() {
            let input = match e {
                Edge::Node(n) => {
                    let l = n.locked.as_ref()?;
                    FlakeInput {
                        r#ref: Some(l.original.clone()),
                        is_flake: l.is_flake,
                        ..Default::default()
                    }
                }
                Edge::Follows(f) => {
                    let mut p = path.clone();
                    p.push(k.clone());
                    if !trust_lock && !self.overrides.contains_key(&p) {
                        return None;
                    }
                    FlakeInput {
                        follows: Some(lock_root.iter().chain(f).cloned().collect()),
                        is_flake: true,
                        ..Default::default()
                    }
                }
            };
            out.insert(k.clone(), input);
        }
        Some(out)
    }

    /// The directory a relative input names, which is in the source tree
    /// of the flake that names it.
    fn relative_dir(&self, base: &str, path: &str) -> R<String> {
        let at = cranix_fetchers::input::canon(&format!("{base}/{path}"));
        let tree = |p: &str| self.ev.store.dir.to_store_path(p).map(|(sp, _)| sp);
        match (tree(base), tree(&at)) {
            (Some(a), Some(b)) if a == b => Ok(at),
            (a, _) => err(format!(
                "relative path '{path}' points outside of its parent's store path '{}'",
                a.map(|a| self.ev.store.dir.print(&a)).unwrap_or_default()
            )),
        }
    }

    /// Fails when a part of `dir` below the tree of `base` is a symlink, or
    /// its `flake.nix` one that leads out of the tree in pure mode.
    fn refuse_symlinks(&self, base: &str, dir: &str) -> R<()> {
        let root = self.ev.store.dir.to_store_path(base).map(|(sp, _)| sp);
        let root = root.map_or(0, |sp| self.ev.store.dir.print(&sp).len());
        let dir = cranix_fetchers::input::canon(dir);
        for (i, _) in dir.match_indices('/').chain([(dir.len(), "")]) {
            let part = &dir[..i];
            if i > root
                && std::fs::symlink_metadata(self.ev.store.resolve(part))
                    .is_ok_and(|m| m.is_symlink())
            {
                return err(format!("path '{part}' (or its ancestor) is a symlink"));
            }
        }
        let real = |p: &str| std::fs::canonicalize(self.ev.store.resolve(p));
        if self.ev.opts.pure
            && root > 0
            && let (Ok(tree), Ok(file)) = (real(&dir[..root]), real(&format!("{dir}/flake.nix")))
            && !file.starts_with(tree)
        {
            return err(format!(
                "access to absolute path '{}' is forbidden in pure evaluation mode (use '--impure' to override)",
                file.display()
            ));
        }
        Ok(())
    }

    /// Reads the flake of an input. A relative path starts from `base`.
    fn input_flake(
        &mut self,
        r: &FlakeRef,
        base: &str,
        registries: UseRegistries,
        path: &InputPath,
    ) -> R<Flake> {
        match r.input.relative_path() {
            Some(p) => {
                let dir = format!("{}/{}", self.relative_dir(base, &p)?, r.subdir);
                self.refuse_symlinks(base, &dir)?;
                read_flake(self.ev, r.clone(), r.clone(), r.clone(), &dir, path)
            }
            None => get_flake(self.ev, r, registries, &mut self.cache, path),
        }
    }
}

/// Computes the lock file of `top`, writing it back when it changed and
/// `flags` allow it.
pub fn lock_flake(ev: &Eval, top: &FlakeRef, flags: &LockFlags) -> R<LockedFlake> {
    let use_registries = flags
        .use_registries
        .unwrap_or_else(|| cranix_fetchers::settings().use_registries);
    let mut cache = FlakeCache::new();
    let registries = match use_registries {
        true => UseRegistries::All,
        false => UseRegistries::No,
    };
    let mut flake = get_flake(ev, top, registries, &mut cache, &Vec::new())?;
    if let Some(use_config) = flags.use_config {
        lift(use_config(&flake.config))?;
    }
    lock_flake_of(ev, top, &mut flake, use_registries, cache, flags)
}

/// Locks a flake whose source tree has already been read.
fn lock_flake_of(
    ev: &Eval,
    top: &FlakeRef,
    flake: &mut Flake,
    use_registries: bool,
    cache: FlakeCache,
    flags: &LockFlags,
) -> R<LockedFlake> {
    let r: R<LockedFlake> = (|| {
        let old = read_lock_file(
            ev,
            flags
                .reference_lock_file
                .as_deref()
                .unwrap_or(&flake.lock_file_path()),
        )?;
        let mut locker = Locker {
            ev,
            flags,
            registries: match use_registries {
                true => UseRegistries::Limited,
                false => UseRegistries::No,
            },
            cache,
            overrides: BTreeMap::new(),
            explicit_cli: BTreeSet::new(),
            overrides_used: BTreeSet::new(),
            updates_used: BTreeSet::new(),
            node_paths: Vec::new(),
            parents: Vec::new(),
        };
        for (p, r) in &flags.input_overrides {
            locker.overrides.insert(
                p.clone(),
                Override {
                    input: FlakeInput {
                        r#ref: Some(r.clone()),
                        ..Default::default()
                    },
                    dir: flake.dir.clone(),
                    parent: None,
                },
            );
            locker.explicit_cli.insert(p.clone());
        }
        let new = LockFile::default();
        locker
            .node_paths
            .push((new.root.clone(), flake.dir.clone()));
        let old_root = if flags.recreate_lock_file {
            None
        } else {
            Some(&old.root)
        };
        let dir = flake.dir.clone();
        locker.compute(
            &flake.inputs.clone(),
            &new.root,
            &Vec::new(),
            old_root,
            &Vec::new(),
            &dir,
            false,
        )?;
        for (p, r) in &flags.input_overrides {
            if !locker.overrides_used.contains(p) {
                cranix_fetchers::warn(format!(
                    "the flag '--override-input {} {}' does not match any input",
                    print_input_path(p),
                    r
                ));
            }
        }
        for p in &flags.input_updates {
            if !locker.updates_used.contains(p) {
                cranix_fetchers::warn(format!(
                    "'{}' does not match any input of this flake",
                    print_input_path(p)
                ));
            }
        }
        lift(new.check())?;
        let source_path = top.input.get_source_path();
        if new != old || flags.output_lock_file.is_some() {
            let diff = LockFile::diff(&old, &new);
            let diff = diff.trim_end();
            if flags.write_lock_file {
                if source_path.is_some() || flags.output_lock_file.is_some() {
                    if let Some(u) = new.is_unlocked() {
                        if flags.fail_on_unlocked {
                            return err(format!(
                                "Not writing lock file of flake '{top}' because it has an unlocked input ('{u}'). Use '--allow-dirty-locks' to allow this anyway."
                            ));
                        }
                        if cranix_fetchers::settings().warn_dirty {
                            cranix_fetchers::warn(format!(
                                "not writing lock file of flake '{top}' because it has an unlocked input ('{u}')"
                            ));
                        }
                    } else {
                        if !flags.update_lock_file {
                            return err(format!(
                                "flake '{}' requires lock file changes but they're not allowed due to '--no-update-lock-file'",
                                top
                            ));
                        }
                        let text = format!("{}\n", new);
                        if let Some(out) = &flags.output_lock_file {
                            if flags.commit_lock_file {
                                return err(
                                    "'--commit-lock-file' and '--output-lock-file' are incompatible",
                                );
                            }
                            std::fs::write(out, &text)
                                .or_else(|e| err(format!("writing '{out}': {e}")))?;
                        } else {
                            let rel = if top.subdir.is_empty() {
                                "flake.lock".to_string()
                            } else {
                                format!("{}/flake.lock", top.subdir)
                            };
                            let out = format!("{}/{rel}", source_path.unwrap());
                            let exists = std::path::Path::new(&out).exists();
                            if exists {
                                if diff.is_empty() {
                                    cranix_fetchers::warn(format!("updating lock file \"{out}\""));
                                } else {
                                    cranix_fetchers::warn(format!(
                                        "updating lock file \"{out}\":\n{diff}"
                                    ));
                                }
                            } else {
                                cranix_fetchers::warn(format!(
                                    "creating lock file \"{out}\": \n{diff}"
                                ));
                            }
                            lift(top.input.put_file(&rel, &text))?;
                            if flags.commit_lock_file {
                                commit_lock_file(top, &rel, exists, diff)?;
                            }
                        }
                    }
                } else {
                    return err(format!(
                        "cannot write modified lock file of flake '{}' (use '--no-write-lock-file' to ignore)",
                        top
                    ));
                }
            } else {
                cranix_fetchers::warn(format!(
                    "not writing modified lock file of flake '{}':\n{diff}",
                    top
                ));
                flake.force_dirty = true;
            }
        }
        Ok(LockedFlake {
            flake: flake.clone(),
            lock_file: new,
            node_paths: locker.node_paths,
        })
    })();
    let locked = flake.locked_ref.to_string();
    trace(r, || {
        format!("while updating the lock file of flake '{locked}'")
    })
}

fn commit_lock_file(top: &FlakeRef, rel: &str, existed: bool, diff: &str) -> R<()> {
    let Some(dir) = top.input.get_source_path() else {
        return Ok(());
    };
    let msg = format!(
        "{rel}: {}\n\nFlake lock file updates:\n\n{diff}\n",
        if existed { "Update" } else { "Add" }
    );
    let mut child = std::process::Command::new("git")
        .arg("-C")
        .arg(&dir)
        .args(["commit", rel, "-F", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .spawn()
        .or_else(|e| err(format!("running git: {e}")))?;
    use std::io::Write;
    child.stdin.take().unwrap().write_all(msg.as_bytes()).ok();
    if !child.wait().map(|s| s.success()).unwrap_or(false) {
        return err("committing the lock file failed");
    }
    Ok(())
}

/// Evaluates a locked flake: its outputs with `self`, `inputs`,
/// `sourceInfo` and the source attributes.
pub fn call_flake(ev: &Eval, lf: &LockedFlake) -> R<Value> {
    let (json, keys) = lf.lock_file.to_json();
    let lock_str = serde_json::to_string_pretty(&json).unwrap();
    let mut overrides = Vec::new();
    for (node, path) in &lf.node_paths {
        let (sp, sub) = ev
            .store
            .dir
            .to_store_path(path)
            .ok_or(())
            .or_else(|_| err(format!("'{path}' is not in the store")))?;
        let key = keys
            .iter()
            .find(|(n, _)| Rc::ptr_eq(n, node))
            .map(|(_, k)| k.clone())
            .unwrap();
        let (input, dirty) = match &node.locked {
            Some(l) => (&l.locked.input, false),
            None => (&lf.flake.locked_ref.input, lf.flake.force_dirty),
        };
        let si = crate::fetch::emit_tree_attrs(ev, &sp, input, false, dirty)?;
        let o = Value::attrs(Attrs::from_unsorted(vec![
            (Sym::new("sourceInfo"), si),
            (Sym::new("dir"), Value::str(sub.trim_start_matches('/'))),
        ]));
        overrides.push((Sym::new(&key), o));
    }
    let e = ev.parse(CALL_FLAKE_NIX, "<nix/call-flake.nix>", "/")?;
    let f = ev.eval(e, &ev.base_env().clone())?;
    let f2 = ev.call(&f, Value::str(lock_str))?;
    ev.call(&f2, Value::attrs(Attrs::from_unsorted(overrides)))
}

/// The path a path value names, with symlinked ancestors such as `/tmp`
/// resolved as Nix's `realisePath` does, also below a path that does not
/// exist.
fn resolve_path_value(p: &str) -> std::path::PathBuf {
    let path = std::path::Path::new(p);
    for a in path.ancestors() {
        if let Ok(c) = std::fs::canonicalize(a) {
            return match path.strip_prefix(a) {
                Ok(rest) if !rest.as_os_str().is_empty() => c.join(rest),
                _ => c,
            };
        }
    }
    path.to_path_buf()
}

/// Locks a flake whose root is a path value: `dir` is a directory in the
/// store, so nothing is fetched or copied.
fn lock_flake_at_path(ev: &Eval, dir: &str, flags: &LockFlags) -> R<LockedFlake> {
    // Nix names a flake given as a path value `flake:get-flake`.
    let r = lift(flakeref::parse("flake:get-flake", None, false, true))?;
    let mut flake = read_flake(ev, r.clone(), r.clone(), r.clone(), dir, &Vec::new())?;
    let use_registries = flags
        .use_registries
        .unwrap_or_else(|| cranix_fetchers::settings().use_registries);
    lock_flake_of(ev, &r, &mut flake, use_registries, FlakeCache::new(), flags)
}

fn get_flake_flags(ev: &Eval) -> LockFlags {
    LockFlags {
        update_lock_file: false,
        write_lock_file: false,
        use_registries: Some(!ev.opts.pure && cranix_fetchers::settings().use_registries),
        allow_unlocked: !ev.opts.pure,
        ..Default::default()
    }
}

pub fn prim_get_flake(ev: &Eval, a: &[Value]) -> R<Value> {
    let arg = ev.force(&a[0])?;
    let flags = get_flake_flags(ev);
    if let Value::Path(p) = &arg {
        // A path value is a flake root: it must hold a flake.nix and
        // already be in the store. It is locked where it is, so its
        // source info is the store path and nothing is copied.
        let named = crate::parser::real_path(p);
        // A store path may exist only in the store cranix evaluates into,
        // so it is looked up there and not resolved on the host.
        let root = if ev.store.dir.is_in_store(named) {
            named.to_string()
        } else {
            resolve_path_value(named).to_string_lossy().into_owned()
        };
        if !ev.host_path(&format!("{root}/flake.nix"), true)?.is_file() {
            return err(format!("path '{root}/flake.nix' does not exist"));
        }
        let lf = lock_flake_at_path(ev, &root, &flags)?;
        return call_flake(ev, &lf);
    }
    let s = ev.force_plain_str(&arg)?;
    let r = lift(flakeref::parse(&s, None, true, true))?;
    if ev.opts.pure && !r.input.is_locked() {
        return err(format!(
            "cannot call 'getFlake' on unlocked flake reference '{s}' (use --impure to override)"
        ));
    }
    let lf = lock_flake(ev, &r, &flags)?;
    call_flake(ev, &lf)
}

pub fn prim_parse_flake_ref(ev: &Eval, a: &[Value]) -> R<Value> {
    let s = ev.force_plain_str(&a[0])?;
    let r = lift(flakeref::parse(&s, None, true, true))?;
    Ok(attrs_value(&r.to_attrs()))
}

pub fn attrs_value(a: &cranix_fetchers::Attrs) -> Value {
    Value::attrs(Attrs::from_unsorted(
        a.iter()
            .map(|(k, v)| {
                let x = match v {
                    Attr::Str(s) => Value::str(s.as_str()),
                    Attr::Int(n) => Value::Int(*n as i64),
                    Attr::Bool(b) => Value::Bool(*b),
                };
                (Sym::new(k), x)
            })
            .collect(),
    ))
}

pub fn prim_flake_ref_to_string(ev: &Eval, a: &[Value]) -> R<Value> {
    let attrs = ev.force_attrs(&a[0])?;
    let fa = crate::fetch::value_to_input_attrs(ev, &attrs, false, "flakeRefToString")?;
    let r = lift(FlakeRef::from_attrs(fa))?;
    if !r.input.known() {
        let shown = cranix_fetchers::attrs::to_json_string(&r.input.attrs);
        return err(format!("cannot show unsupported input '{shown}'"));
    }
    Ok(Value::str(r.to_string()))
}
