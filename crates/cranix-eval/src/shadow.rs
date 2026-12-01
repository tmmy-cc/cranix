//! Finds the bindings of `rec { … }` sets that an inner scope shadows, for
//! the `rec-shadowing` deprecation.

use std::collections::BTreeSet;

use crate::ast::{Ast, AttrName, Binding, Pos, StrPart};
use crate::value::Sym;

/// A scope on the way from the root to the expression being walked.
enum Scope {
    /// The names a `rec` set binds.
    Rec(Vec<Sym>),
    /// The names a `let` or a function binds.
    Plain(Vec<Sym>),
    /// A `with`, whose attributes lose to every enclosing binding.
    With(Pos),
}

/// The offsets of each `let` binding, function argument or `with` that
/// makes a name of an enclosing `rec` set ambiguous to a reader: the
/// first two shadow the name, and a `with` is ignored for a name of the
/// set that its body uses.
pub fn rec_shadowing(ast: &Ast) -> Vec<usize> {
    let mut w = Walk {
        scopes: Vec::new(),
        found: BTreeSet::new(),
    };
    w.expr(ast);
    w.found.into_iter().map(|o| o as usize).collect()
}

struct Walk {
    scopes: Vec<Scope>,
    found: BTreeSet<u32>,
}

/// The names that the bindings of a set or `let` introduce, with where
/// they are named and whether they can shadow: `inherit x;` binds the
/// value the name already has.
fn bound(bindings: &[Binding]) -> Vec<(Sym, Pos, bool)> {
    let mut out = Vec::new();
    for b in bindings {
        match b {
            Binding::Attr(path, _, pos) => {
                if let Some(AttrName::Static(s)) = path.first() {
                    out.push((s.clone(), *pos, true));
                }
            }
            Binding::Inherit(from, names) => {
                out.extend(names.iter().map(|(n, p)| (n.clone(), *p, from.is_some())))
            }
        }
    }
    out
}

impl Walk {
    /// Whether the innermost binding of `name` belongs to a `rec` set.
    fn rec_binds(&self, name: &Sym) -> bool {
        for s in self.scopes.iter().rev() {
            match s {
                Scope::Rec(names) if names.contains(name) => return true,
                Scope::Plain(names) if names.contains(name) => return false,
                _ => {}
            }
        }
        false
    }

    /// Opens a `let` or function scope, noting each name that shadows a
    /// name of a `rec` set.
    fn open(&mut self, names: Vec<(Sym, Pos, bool)>) {
        for (n, pos, shadows) in &names {
            if *shadows && self.rec_binds(n) {
                self.found.insert(pos.offset);
            }
        }
        self.scopes
            .push(Scope::Plain(names.into_iter().map(|(n, ..)| n).collect()));
    }

    fn var(&mut self, name: &Sym) {
        let mut with = None;
        for s in self.scopes.iter().rev() {
            match s {
                Scope::Rec(names) if names.contains(name) => {
                    if let Some(pos) = with {
                        self.found.insert(pos);
                    }
                    return;
                }
                Scope::Plain(names) if names.contains(name) => return,
                Scope::With(pos) => {
                    with = with.or(Some(pos.offset));
                }
                _ => {}
            }
        }
    }

    fn names(&mut self, names: &[AttrName]) {
        for n in names {
            if let AttrName::Dynamic(e) = n {
                self.expr(e);
            }
        }
    }

    fn parts(&mut self, parts: &[StrPart]) {
        for p in parts {
            if let StrPart::Interp(e) = p {
                self.expr(e);
            }
        }
    }

    /// The values of `bindings`, in the scope that is open; the sources of
    /// `inherit (e)` are evaluated there too. `inherit x;` looks `x` up
    /// outside the bindings' own scope, which `scoped` says is open.
    fn bindings(&mut self, bindings: &[Binding], scoped: bool) {
        for b in bindings {
            match b {
                Binding::Attr(path, e, _) => {
                    self.names(path);
                    self.expr(e);
                }
                Binding::Inherit(Some(e), _) => self.expr(e),
                Binding::Inherit(None, names) => {
                    let own = scoped.then(|| self.scopes.pop()).flatten();
                    for (n, _) in names {
                        self.var(n);
                    }
                    self.scopes.extend(own);
                }
            }
        }
    }

    fn expr(&mut self, e: &Ast) {
        match e {
            Ast::Int(_) | Ast::Float(_) | Ast::Path(_) | Ast::SearchPath(..) | Ast::CurPos(_) => {}
            Ast::Str(parts, _) | Ast::PathInterp(parts, _) => self.parts(parts),
            Ast::Var(n, _) => self.var(n),
            Ast::Select(e, path, default, _) => {
                self.expr(e);
                self.names(path);
                if let Some(d) = default {
                    self.expr(d);
                }
            }
            Ast::HasAttr(e, path) => {
                self.expr(e);
                self.names(path);
            }
            Ast::Attrs {
                rec: false,
                bindings,
                ..
            } => self.bindings(bindings, false),
            Ast::Attrs {
                rec: true,
                bindings,
                ..
            } => {
                let names = bound(bindings).into_iter().map(|(n, ..)| n).collect();
                self.scopes.push(Scope::Rec(names));
                self.bindings(bindings, true);
                self.scopes.pop();
            }
            Ast::List(items) => items.iter().for_each(|e| self.expr(e)),
            Ast::Lambda {
                arg,
                formals,
                body,
                pos,
            } => {
                let mut names: Vec<_> = arg.iter().map(|a| (a.clone(), *pos, true)).collect();
                if let Some(f) = formals {
                    names.extend(
                        f.entries
                            .iter()
                            .zip(&f.positions)
                            .map(|((n, _), p)| (n.clone(), *p, true)),
                    );
                }
                self.open(names);
                if let Some(f) = formals {
                    for (_, d) in &f.entries {
                        if let Some(d) = d {
                            self.expr(d);
                        }
                    }
                }
                self.expr(body);
                self.scopes.pop();
            }
            Ast::App(f, args, _) => {
                self.expr(f);
                args.iter().for_each(|e| self.expr(e));
            }
            Ast::Let(bindings, body, _) => {
                self.open(bound(bindings));
                self.bindings(bindings, true);
                self.expr(body);
                self.scopes.pop();
            }
            Ast::LegacyLet(bindings, _) => {
                self.open(bound(bindings));
                self.bindings(bindings, true);
                self.scopes.pop();
            }
            Ast::With(attrs, body, pos) => {
                self.expr(attrs);
                self.scopes.push(Scope::With(*pos));
                self.expr(body);
                self.scopes.pop();
            }
            Ast::If(a, b, c, _) => {
                self.expr(a);
                self.expr(b);
                self.expr(c);
            }
            Ast::Assert(a, b, _) | Ast::BinOp(_, a, b, _) => {
                self.expr(a);
                self.expr(b);
            }
            Ast::Not(e, _) | Ast::Neg(e, _) => self.expr(e),
        }
    }
}
