//! Lowers the syntax tree to an executable form in which every statically
//! bound variable is a (depth, slot) pair. Only names that can only be
//! resolved through `with` are looked up by name at run time.
//!
//! Compiled expressions are leaked: they live as long as the evaluator,
//! which lets thunks refer to them with a plain `&'static` pointer.

use std::alloc::Layout;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::BTreeMap;

use crate::ast::{self, Ast, AttrName, BinOp, Binding, Pos, StrPart};
use crate::debug::{self, Kind, Traced, What};
use crate::hash::HashMap;
use crate::parser::Deprecation;
use crate::value::{Attrs, Names, Sym, Value};

pub enum Key {
    /// A name, and where a set last had it: see [`Attrs::get_hinted`].
    ///
    /// [`Attrs::get_hinted`]: crate::value::Attrs::get_hinted
    Static(Sym, Cell<u32>),
    Dynamic(&'static Expr),
}

pub struct FormalsDef {
    pub entries: Box<[(Sym, Option<&'static Expr>)]>,
    pub ellipsis: bool,
    /// Where each argument is named.
    pub positions: Box<[Pos]>,
    /// The result of `functionArgs`, once that is asked for.
    pub args: OnceCell<Attrs>,
}

impl FormalsDef {
    /// Whether each argument has a default, as `functionArgs` returns.
    pub fn function_args(&self) -> Attrs {
        let entry = |((k, d), pos): (&(Sym, Option<_>), &Pos)| {
            (k.clone(), Value::Bool(d.is_some()), Some(*pos))
        };
        let mut v: Vec<_> = self
            .entries
            .iter()
            .zip(&self.positions)
            .map(entry)
            .collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Attrs::from_defined(v)
    }
}

pub struct LambdaDef {
    pub name: Option<Sym>,
    pub arg: Option<Sym>,
    pub formals: Option<FormalsDef>,
    pub n_slots: usize,
    pub body: &'static Expr,
    pub pos: Pos,
}

pub struct AttrsDef {
    /// Slots of the environment the attribute values are evaluated in.
    /// Recursive sets put every binding here; non-recursive sets only the
    /// sources of `inherit (expr)`. Empty means no new environment.
    pub slots: Box<[&'static Expr]>,
    pub new_env: bool,
    /// Slot expressions are evaluated in the new environment itself.
    pub rec: bool,
    /// The names of the static attributes, and what defines each.
    pub names: Names,
    pub statics: Box<[&'static Expr]>,
    /// Names, values and where the names are.
    pub dynamics: Box<[(&'static Expr, &'static Expr, Pos)]>,
}

pub enum Expr {
    Const(Value),
    Local {
        up: u32,
        idx: u32,
    },
    WithVar {
        name: Sym,
        /// Where a set last had it, as in [`Key::Static`].
        at: Cell<u32>,
        pos: Pos,
    },
    Select {
        e: &'static Expr,
        path: Box<[Key]>,
        default: Option<&'static Expr>,
        pos: Pos,
    },
    HasAttr {
        e: &'static Expr,
        path: Box<[Key]>,
    },
    Attrs(&'static AttrsDef),
    Let {
        slots: Box<[&'static Expr]>,
        body: &'static Expr,
    },
    List(Box<[&'static Expr]>),
    Lambda(&'static LambdaDef),
    App {
        f: &'static Expr,
        args: Box<[&'static Expr]>,
        pos: Pos,
    },
    With {
        attrs: &'static Expr,
        body: &'static Expr,
    },
    If {
        c: &'static Expr,
        t: &'static Expr,
        e: &'static Expr,
        pos: Pos,
    },
    Assert {
        c: &'static Expr,
        body: &'static Expr,
        pos: Pos,
    },
    BinOp {
        op: BinOp,
        l: &'static Expr,
        r: &'static Expr,
        pos: Pos,
        /// Offset of the left operand.
        left: u32,
    },
    Not(&'static Expr, Pos),
    Neg(&'static Expr, Pos),
    Concat {
        parts: Box<[&'static Expr]>,
        path: bool,
        pos: Pos,
    },
    CurPos(Pos),
    /// The expression run as bytecode, compiled on first use.
    Code(crate::vm::Code),
    /// An expression the debugger can stop at.
    Traced(&'static Traced),
    /// A variable of the scope being defined, as `b` in `let a = b; b = a;`,
    /// with its position for the infinite recursion it can lead to.
    Located(&'static Expr, Pos),
}

/// Room for the compiled code of many expressions, which lives as long as
/// the process.
const ARENA: usize = 64 << 10;

/// Keeps `t` for good, side by side with what was kept before it.
pub(crate) fn leak<T>(t: T) -> &'static T {
    thread_local! {
        static FREE: Cell<(*mut u8, usize)> = const { Cell::new((std::ptr::null_mut(), 0)) };
    }
    let layout = Layout::new::<T>().pad_to_align();
    let size = layout.size().next_multiple_of(align_of::<u64>());
    if align_of::<T>() > align_of::<u64>() || size > ARENA / 16 {
        return Box::leak(Box::new(t));
    }
    let (mut at, mut left) = FREE.get();
    if left < size {
        let room = Box::leak(Box::<[u64]>::new_uninit_slice(ARENA / size_of::<u64>()));
        (at, left) = (room.as_mut_ptr().cast(), ARENA);
    }
    // SAFETY: `at` starts at least `size` bytes that nothing else uses,
    // aligned as a `u64`, and moves in steps of that alignment.
    unsafe {
        FREE.set((at.add(size), left - size));
        let p = at.cast::<T>();
        p.write(t);
        &*p
    }
}

/// A reference to a variable. The few with small numbers make up most of
/// them, and are shared.
fn local(up: u32, idx: u32) -> &'static Expr {
    shared_or_new(up, idx, true).expect("a new expression")
}

/// The variable `idx` of the innermost scope, if it is one of those shared.
pub(crate) fn shared_local(idx: usize) -> Option<&'static Expr> {
    shared_or_new(0, u32::try_from(idx).ok()?, false)
}

fn shared_or_new(up: u32, idx: u32, new: bool) -> Option<&'static Expr> {
    const UPS: usize = 8;
    const SLOTS: usize = 32;
    thread_local! {
        static SHARED: [[Cell<Option<&'static Expr>>; SLOTS]; UPS] =
            const { [const { [const { Cell::new(None) }; SLOTS] }; UPS] };
    }
    SHARED.with(|s| {
        let known = s.get(up as usize).and_then(|s| s.get(idx as usize));
        if let Some(e) = known.and_then(Cell::get) {
            return Some(e);
        }
        if known.is_none() && !new {
            return None;
        }
        let e = leak(Expr::Local { up, idx });
        if let Some(c) = known {
            c.set(Some(e));
        }
        Some(e)
    })
}

/// `e`, a variable at `at`, with that position if it is one of the
/// innermost scope.
fn located(e: &'static Expr, at: Option<Pos>) -> &'static Expr {
    match (e, at) {
        (Expr::Local { up: 0, .. }, Some(pos)) => leak(Expr::Located(e, pos)),
        _ => e,
    }
}

struct Scope {
    names: HashMap<Sym, u32>,
    with: bool,
    /// The bindings of a `rec` set.
    rec: bool,
}

pub struct Compiler {
    scopes: Vec<Scope>,
    /// The names in scope as the debugger shows them, if there is one.
    names: Option<&'static debug::Names>,
    /// Whether to look for the `rec-shadowing` deprecation.
    lint_rec: bool,
    /// The deprecated constructs found, with their positions.
    pub deprecated: RefCell<Vec<(Deprecation, Pos)>>,
}

pub struct CompileError {
    pub pos: Pos,
    pub msg: String,
    /// An earlier definition the error refers to.
    pub prev: Option<Pos>,
    pub hint: Option<String>,
    /// For a duplicate attribute reached through a dotted path: the path
    /// so far, which the enclosing sets extend as the error leaves them.
    dup_path: Option<Vec<String>>,
}

impl CompileError {
    fn new(pos: Pos, msg: impl Into<String>) -> CompileError {
        CompileError {
            pos,
            msg: msg.into(),
            prev: None,
            hint: None,
            dup_path: None,
        }
    }
}

pub(crate) type R<T> = Result<T, CompileError>;

pub(crate) enum Node {
    Leaf(Ast, Pos),
    Inherit(Sym, Pos),
    InheritFrom(usize, Sym, Pos),
    Nested(Tree, Pos),
}

#[derive(Default)]
pub(crate) struct Tree {
    pub(crate) statics: BTreeMap<Sym, Node>,
    pub(crate) dynamics: Vec<(Ast, Node)>,
    pub(crate) sources: Vec<Ast>,
    /// A `rec` set that later definitions of the same name merge into.
    pub(crate) rec: bool,
    /// Built from the rest of a dotted path such as `a.b.c = 1;`.
    from_path: bool,
}

/// A duplicate `name`. Like Nix, when `incoming` is the rest of a dotted
/// path, the error names the whole path as written.
fn dup(name: &Sym, pos: Pos, prev: Option<&Node>, incoming: &Node) -> CompileError {
    let mut path = vec![name.to_string()];
    let mut node = incoming;
    while let Node::Nested(t, _) = node {
        if !t.from_path || t.statics.len() != 1 {
            break;
        }
        let (k, v) = t.statics.iter().next().unwrap();
        path.push(k.to_string());
        node = v;
    }
    let mut e = CompileError::new(
        pos,
        format!("attribute '{}' already defined", path.join(".")),
    );
    e.prev = prev.map(Node::pos);
    e.dup_path = Some(path);
    e
}

impl Node {
    fn pos(&self) -> Pos {
        match self {
            Node::Leaf(_, p)
            | Node::Inherit(_, p)
            | Node::InheritFrom(_, _, p)
            | Node::Nested(_, p) => *p,
        }
    }
}

impl Tree {
    pub(crate) fn from_bindings(bindings: Vec<Binding>) -> R<Tree> {
        let mut t = Tree::default();
        for b in bindings {
            t.add(b)?;
        }
        Ok(t)
    }

    fn add(&mut self, b: Binding) -> R<()> {
        match b {
            Binding::Inherit(from, names) => {
                let src = from.map(|f| {
                    self.sources.push(f);
                    self.sources.len() - 1
                });
                for (n, pos) in names {
                    let node = match src {
                        Some(i) => Node::InheritFrom(i, n.clone(), pos),
                        None => Node::Inherit(n.clone(), pos),
                    };
                    if let Some(prev) = self.statics.get(&n) {
                        return Err(dup(&n, pos, Some(prev), &node));
                    }
                    self.statics.insert(n, node);
                }
                Ok(())
            }
            Binding::Attr(mut path, value, pos) => {
                let first = path.remove(0);
                let node = if path.is_empty() {
                    Node::Leaf(value, pos)
                } else {
                    let mut sub = Tree {
                        from_path: true,
                        ..Tree::default()
                    };
                    sub.add(Binding::Attr(path, value, pos))?;
                    Node::Nested(sub, pos)
                };
                match first {
                    AttrName::Dynamic(e) => {
                        self.dynamics.push((*e, node));
                        Ok(())
                    }
                    AttrName::Static(name) => self.insert(name, node, pos),
                }
            }
        }
    }

    fn insert(&mut self, name: Sym, node: Node, pos: Pos) -> R<()> {
        let Some(existing) = self.statics.remove(&name) else {
            self.statics.insert(name, node);
            return Ok(());
        };
        // `a.b = 1; a.c = 2;` and `a = { b = 1; }; a.c = 2;` merge.
        let prev_pos = existing.pos();
        let mut merged = match existing {
            Node::Nested(t, p) => (t, p),
            // A recursive set stays recursive, and what merges into it can
            // refer to its attributes.
            Node::Leaf(Ast::Attrs { rec, bindings, .. }, p) => {
                let mut t = Tree::from_bindings(bindings.into_vec())?;
                t.rec = rec;
                (t, p)
            }
            e => return Err(dup(&name, pos, Some(&e), &node)),
        };
        let incoming = match node {
            Node::Nested(t, _) => t,
            // The `rec` of a later definition does not count.
            Node::Leaf(Ast::Attrs { bindings, .. }, _) => Tree::from_bindings(bindings.into_vec())?,
            node => {
                let mut e = dup(&name, pos, None, &node);
                e.prev = Some(prev_pos);
                return Err(e);
            }
        };
        merged.0.merge(incoming).map_err(|mut e| {
            // The attribute that was merged comes in front of the name.
            match e.dup_path.as_mut() {
                Some(path) => {
                    path.insert(0, name.to_string());
                    e.msg = format!("attribute '{}' already defined", path.join("."));
                }
                _ => e.dup_path = None,
            }
            e
        })?;
        merged.0.from_path = false;
        self.statics.insert(name, Node::Nested(merged.0, merged.1));
        Ok(())
    }

    fn merge(&mut self, other: Tree) -> R<()> {
        let offset = self.sources.len();
        self.sources.extend(other.sources);
        for (k, v) in other.statics {
            let v = match v {
                Node::InheritFrom(i, n, p) => Node::InheritFrom(i + offset, n, p),
                v => v,
            };
            let pos = v.pos();
            self.insert(k, v, pos)?;
        }
        self.dynamics.extend(other.dynamics);
        Ok(())
    }
}

impl Compiler {
    /// `globals` are the names in the base environment, in slot order.
    pub fn new(globals: &[Sym]) -> Compiler {
        let names = globals
            .iter()
            .enumerate()
            .map(|(i, s)| (s.clone(), i as u32))
            .collect();
        Compiler {
            scopes: vec![Scope {
                names,
                with: false,
                rec: false,
            }],
            names: None,
            lint_rec: false,
            deprecated: RefCell::new(Vec::new()),
        }
    }

    /// Reports the `rec-shadowing` deprecation in [`Compiler::deprecated`].
    pub fn lint_rec_shadowing(mut self, on: bool) -> Compiler {
        self.lint_rec = on;
        self
    }

    /// Notes a new binding of `name` at `pos` that hides a binding of an
    /// enclosing `rec` set.
    fn check_shadow(&self, name: &Sym, pos: Pos) {
        if !self.lint_rec {
            return;
        }
        let outer = self
            .scopes
            .iter()
            .rev()
            .find(|s| !s.with && s.names.contains_key(name));
        if outer.is_some_and(|s| s.rec) {
            self.deprecated
                .borrow_mut()
                .push((Deprecation::RecShadowing, pos));
        }
    }

    /// Keeps what the debugger needs. For a compiler whose scopes are the
    /// globals only.
    pub fn trace(mut self) -> Compiler {
        let mut names: Vec<_> = self.scopes[0].names.iter().collect();
        names.sort_unstable_by_key(|(_, i)| **i);
        let names = names.into_iter().map(|(s, _)| s.clone()).collect();
        self.names = Some(leak(debug::Names {
            names,
            kind: Kind::Variables,
            up: None,
        }));
        self
    }

    /// Compiles `ast`, the contents of `file` if it has a name.
    pub fn compile(&mut self, ast: Ast, file: Option<&str>) -> R<&'static Expr> {
        let e = self.expr(ast, None)?;
        Ok(match file {
            Some(f) => self.traced(e, || What::File(f.into())),
            None => e,
        })
    }

    /// `e` as an expression the debugger can stop at, if there is one.
    fn traced(&self, e: &'static Expr, what: impl FnOnce() -> What) -> &'static Expr {
        match self.names {
            None => e,
            Some(names) => leak(Expr::Traced(leak(Traced {
                e,
                names,
                what: what(),
            }))),
        }
    }

    /// Adds a scope of `names` in front of the globals, in slot order, as
    /// `scopedImport` does with the attributes it is given.
    pub fn with_scope(mut self, names: impl IntoIterator<Item = Sym>) -> Compiler {
        self.push(names);
        self
    }

    fn resolve(&self, name: &Sym, skip: usize, pos: Pos) -> R<&'static Expr> {
        let mut has_with = false;
        for (depth, s) in self.scopes.iter().rev().enumerate().skip(skip) {
            if s.with {
                has_with = true;
                continue;
            }
            if let Some(&idx) = s.names.get(name) {
                if self.lint_rec && has_with && s.rec {
                    self.deprecated
                        .borrow_mut()
                        .push((Deprecation::RecShadowing, pos));
                }
                return Ok(local(depth as u32, idx));
            }
        }
        if has_with {
            let e = leak(Expr::WithVar {
                at: Cell::new(0),
                name: name.clone(),
                pos,
            });
            Ok(self.traced(e, || What::Itself))
        } else {
            let mut e = CompileError::new(pos, format!("undefined variable '{name}'"));
            let names = self
                .scopes
                .iter()
                .flat_map(|s| s.names.keys())
                .map(Sym::as_str)
                .filter(|n| !n.starts_with("__"));
            e.hint = crate::error::did_you_mean(name.as_str(), names);
            Err(e)
        }
    }

    fn push(&mut self, names: impl IntoIterator<Item = Sym>) {
        let names: Vec<Sym> = names.into_iter().collect();
        self.push_traced(|| names.iter().cloned().collect(), Kind::Variables);
        let names = names
            .into_iter()
            .enumerate()
            .map(|(i, s)| (s, i as u32))
            .collect();
        self.scopes.push(Scope {
            names,
            with: false,
            rec: false,
        });
    }

    /// Adds a scope to what the debugger shows.
    fn push_traced(&mut self, names: impl FnOnce() -> Box<[Sym]>, kind: Kind) {
        if let Some(up) = self.names {
            self.names = Some(leak(debug::Names {
                names: names(),
                kind,
                up: Some(up),
            }));
        }
    }

    fn pop_traced(&mut self) {
        self.names = self.names.and_then(|n| n.up);
    }

    fn pop(&mut self) {
        self.scopes.pop();
        self.pop_traced();
    }

    fn keys(&mut self, path: Vec<AttrName>) -> R<Box<[Key]>> {
        path.into_iter()
            .map(|k| {
                Ok(match k {
                    AttrName::Static(s) => Key::Static(s, Cell::new(0)),
                    AttrName::Dynamic(e) => Key::Dynamic(self.expr(*e, None)?),
                })
            })
            .collect()
    }

    fn concat(&mut self, parts: Vec<StrPart>, path: bool, pos: Pos) -> R<&'static Expr> {
        if !path {
            if parts.is_empty() {
                return Ok(leak(Expr::Const(Value::str(""))));
            }
            if let [StrPart::Lit(_)] = parts.as_slice() {
                let Some(StrPart::Lit(s)) = parts.into_iter().next() else {
                    unreachable!()
                };
                return Ok(leak(Expr::Const(Value::str(s))));
            }
        }
        let parts = parts
            .into_iter()
            .map(|p| match p {
                StrPart::Lit(s) => Ok(leak(Expr::Const(Value::str(s)))),
                StrPart::Interp(e) => self.expr(*e, None),
            })
            .collect::<R<_>>()?;
        Ok(leak(Expr::Concat { parts, path, pos }))
    }

    fn expr(&mut self, ast: Ast, name: Option<&Sym>) -> R<&'static Expr> {
        let e = self.untraced(ast, name)?;
        Ok(match e {
            Expr::App { .. }
            | Expr::Select { .. }
            | Expr::If { .. }
            | Expr::Assert { .. }
            | Expr::BinOp { .. }
            | Expr::Not(..)
            | Expr::Neg(..)
            | Expr::Concat { .. } => self.traced(e, || What::Itself),
            e => e,
        })
    }

    fn untraced(&mut self, ast: Ast, name: Option<&Sym>) -> R<&'static Expr> {
        Ok(match ast {
            Ast::Int(n) => leak(Expr::Const(Value::Int(n))),
            Ast::Float(f) => leak(Expr::Const(Value::Float(f))),
            Ast::Str(parts, pos) => self.concat(parts.into_vec(), false, pos)?,
            Ast::Path(p) => leak(Expr::Const(Value::Path(p.into()))),
            Ast::PathInterp(parts, pos) => self.concat(parts.into_vec(), true, pos)?,
            Ast::SearchPath(p, pos) => {
                let f = self.resolve(&Sym::new("__findFile"), 0, pos)?;
                let np = self.resolve(&Sym::new("__nixPath"), 0, pos)?;
                let s = leak(Expr::Const(Value::str(p.into_string())));
                leak(Expr::App {
                    f,
                    args: Box::new([np, s]),
                    pos,
                })
            }
            Ast::Var(n, pos) => self.resolve(&n, 0, pos)?,
            Ast::CurPos(pos) => leak(Expr::CurPos(pos)),
            Ast::Select(node, pos) => {
                let ast::SelectNode {
                    expr,
                    path,
                    default: def,
                } = *node;
                let e = self.expr(expr, None)?;
                let path = self.keys(path.into_vec())?;
                let default = match def {
                    Some(d) => Some(self.expr(d, None)?),
                    None => None,
                };
                leak(Expr::Select {
                    e,
                    path,
                    default,
                    pos,
                })
            }
            Ast::HasAttr(e, path) => {
                let e = self.expr(*e, None)?;
                let path = self.keys(path.into_vec())?;
                leak(Expr::HasAttr { e, path })
            }
            Ast::Attrs {
                rec,
                bindings,
                pos: _,
            } => {
                let tree = Tree::from_bindings(bindings.into_vec())?;
                if rec {
                    self.rec_attrs(tree)?
                } else {
                    self.attrs(tree)?
                }
            }
            // Nothing is left to evaluate, which printing shows.
            Ast::List(items) if items.is_empty() => leak(Expr::Const(Value::list(Vec::new()))),
            Ast::List(items) => {
                let items = items
                    .into_iter()
                    .map(|i| self.expr(i, None))
                    .collect::<R<_>>()?;
                leak(Expr::List(items))
            }
            Ast::Lambda(node, pos) => {
                let ast::LambdaNode { arg, formals, body } = *node;
                let mut names: Vec<Sym> = Vec::new();
                if let Some(f) = &formals {
                    names.extend(f.entries.iter().map(|(s, _)| s.clone()));
                    for ((s, _), p) in f.entries.iter().zip(&f.positions) {
                        self.check_shadow(s, *p);
                    }
                }
                if let Some(a) = &arg {
                    self.check_shadow(a, pos);
                    names.push(a.clone());
                }
                let n_slots = names.len();
                self.push(names);
                let formals = match formals.map(|f| *f) {
                    Some(ast::Formals {
                        entries,
                        ellipsis,
                        positions,
                    }) => {
                        let entries = entries
                            .into_iter()
                            .map(|(s, d)| {
                                let at = match &d {
                                    Some(Ast::Var(_, pos)) => Some(*pos),
                                    _ => None,
                                };
                                let d = d.map(|d| self.expr(d, None)).transpose()?;
                                Ok((s, d.map(|d| located(d, at))))
                            })
                            .collect::<R<_>>()?;
                        Some(FormalsDef {
                            entries,
                            ellipsis,
                            positions: positions.into(),
                            args: OnceCell::new(),
                        })
                    }
                    None => None,
                };
                // The name of `f = x: y: z` is that of both functions.
                let inner = name.filter(|_| matches!(body, Ast::Lambda(..)));
                let body = self
                    .expr(body, inner)
                    .map(|e| self.traced(e, || What::Call(name.cloned(), pos)));
                self.pop();
                let def = leak(LambdaDef {
                    name: name.cloned(),
                    arg,
                    formals,
                    n_slots,
                    body: body?,
                    pos,
                });
                leak(Expr::Lambda(def))
            }
            Ast::App(node, pos) => {
                let ast::AppNode { fun, args } = *node;
                let f = self.expr(fun, None)?;
                let args = args
                    .into_vec()
                    .into_iter()
                    .map(|a| self.expr(a, None))
                    .collect::<R<_>>()?;
                leak(Expr::App { f, args, pos })
            }
            Ast::Let(node, pos) => {
                let ast::LetNode { bindings, body } = *node;
                let tree = Tree::from_bindings(bindings.into_vec())?;
                if !tree.dynamics.is_empty() {
                    return Err(CompileError::new(
                        pos,
                        "dynamic attributes not allowed in let",
                    ));
                }
                let (slots, _statics) = self.rec_scope(tree, false)?;
                let body = self.expr(body, None).map(|e| self.traced(e, || What::Let));
                self.pop();
                leak(Expr::Let { slots, body: body? })
            }
            Ast::LegacyLet(bindings, pos) => {
                // `let { a = 1; body = a; }` evaluates to the `body` attribute.
                let tree = Tree::from_bindings(bindings.into_vec())?;
                let attrs = self.rec_attrs(tree)?;
                leak(Expr::Select {
                    e: attrs,
                    path: Box::new([Key::Static(Sym::new("body"), Cell::new(0))]),
                    default: None,
                    pos,
                })
            }
            Ast::With(a, body, _) => {
                let attrs = self.expr(*a, None)?;
                self.push_traced(Box::default, Kind::With);
                self.scopes.push(Scope {
                    names: HashMap::default(),
                    with: true,
                    rec: false,
                });
                let body = self.expr(*body, None);
                self.pop();
                leak(Expr::With { attrs, body: body? })
            }
            Ast::If(node, pos) => {
                let ast::IfNode {
                    cond,
                    then,
                    otherwise,
                } = *node;
                let c = self.expr(cond, None)?;
                let t = self.expr(then, None)?;
                let e = self.expr(otherwise, None)?;
                leak(Expr::If { c, t, e, pos })
            }
            Ast::Assert(c, b, pos) => {
                let c = self.expr(*c, None)?;
                let body = self.expr(*b, None)?;
                leak(Expr::Assert { c, body, pos })
            }
            Ast::BinOp(op, l, r, pos, left) => {
                let l = self.expr(*l, None)?;
                let r = self.expr(*r, None)?;
                leak(Expr::BinOp {
                    op,
                    l,
                    r,
                    pos,
                    left,
                })
            }
            Ast::Not(e, pos) => leak(Expr::Not(self.expr(*e, None)?, pos)),
            Ast::Neg(e, pos) => leak(Expr::Neg(self.expr(*e, None)?, pos)),
        })
    }

    /// Value expression of a node inside a set whose own scope is on top of
    /// the stack. `inherit x` looks past that scope.
    fn node(&mut self, name: &Sym, node: Node, sources_base: Option<u32>) -> R<&'static Expr> {
        Ok(match node {
            Node::Leaf(ast, _) => self.expr(ast, Some(name))?,
            Node::Inherit(n, pos) => self.resolve(&n, 1, pos)?,
            Node::InheritFrom(i, n, pos) => {
                let base = sources_base.expect("inherit source without environment");
                let src = local(0, base + i as u32);
                let e = leak(Expr::Select {
                    e: src,
                    path: Box::new([Key::Static(n, Cell::new(0))]),
                    default: None,
                    pos,
                });
                self.traced(e, || What::Itself)
            }
            Node::Nested(tree, _) if tree.rec => self.rec_attrs(tree)?,
            Node::Nested(tree, _) => self.attrs(tree)?,
        })
    }

    fn attrs(&mut self, tree: Tree) -> R<&'static Expr> {
        let new_env = !tree.sources.is_empty();
        let mut slots = Vec::new();
        if new_env {
            // Sources are evaluated in the enclosing scope.
            for s in tree.sources {
                slots.push(self.expr(s, None)?);
            }
            self.push([]);
            // The scope has the sources only.
            self.pop_traced();
            self.push_traced(Box::default, Kind::Hidden);
        }
        let result = (|| {
            let mut statics = Vec::new();
            let names = Names::defined(tree.statics.iter().map(|(k, v)| (k.clone(), v.pos())));
            for (k, v) in tree.statics {
                let v = match v {
                    // Without a new scope `inherit x` resolves right here.
                    Node::Inherit(n, pos) if !new_env => self.resolve(&n, 0, pos)?,
                    v => self.node(&k, v, Some(0))?,
                };
                statics.push(v);
            }
            let mut dynamics = Vec::new();
            for (k, v) in tree.dynamics {
                let k = self.expr(k, None)?;
                let pos = v.pos();
                let v = self.node(&Sym::new("<dynamic>"), v, Some(0))?;
                dynamics.push((k, v, pos));
            }
            Ok(leak(Expr::Attrs(leak(AttrsDef {
                slots: slots.into_boxed_slice(),
                new_env,
                rec: false,
                statics: statics.into_boxed_slice(),
                dynamics: dynamics.into_boxed_slice(),
                names,
            }))))
        })();
        if new_env {
            self.pop();
        }
        result
    }

    /// Pushes a recursive scope holding the tree's bindings followed by its
    /// inherit sources and compiles them. The caller pops the scope.
    fn rec_scope(&mut self, tree: Tree, rec: bool) -> R<(Box<[&'static Expr]>, Vec<Sym>)> {
        for (k, v) in &tree.statics {
            self.check_shadow(k, v.pos());
        }
        let names: Vec<Sym> = tree.statics.keys().cloned().collect();
        let n = names.len() as u32;
        self.push(names.clone());
        if let Some(s) = self.scopes.last_mut() {
            s.rec = rec;
        }
        let mut slots = Vec::new();
        for (k, v) in tree.statics {
            let at = match &v {
                Node::Leaf(Ast::Var(_, pos), _) => Some(*pos),
                _ => None,
            };
            slots.push(located(self.node(&k, v, Some(n))?, at));
        }
        for s in tree.sources {
            slots.push(self.expr(s, None)?);
        }
        Ok((slots.into_boxed_slice(), names))
    }

    fn rec_attrs(&mut self, tree: Tree) -> R<&'static Expr> {
        let Tree {
            statics,
            dynamics: dyn_asts,
            sources,
            ..
        } = tree;
        let names = Names::defined(statics.iter().map(|(k, v)| (k.clone(), v.pos())));
        let (slots, _) = self.rec_scope(
            Tree {
                statics,
                dynamics: Vec::new(),
                sources,
                rec: true,
                from_path: false,
            },
            true,
        )?;
        let result = (|| {
            let local = |idx| shared_or_new(0, idx, true).expect("an expression");
            let statics = (0..names.list().len() as u32).map(local).collect();
            let mut dynamics = Vec::new();
            for (k, v) in dyn_asts {
                let k = self.expr(k, None)?;
                let pos = v.pos();
                let v = self.node(&Sym::new("<dynamic>"), v, None)?;
                dynamics.push((k, v, pos));
            }
            Ok(leak(Expr::Attrs(leak(AttrsDef {
                slots,
                new_env: true,
                rec: true,
                statics,
                dynamics: dynamics.into_boxed_slice(),
                names,
            }))))
        })();
        self.pop();
        result
    }
}
