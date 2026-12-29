//! The parsed expression as `nix-instantiate --parse` prints it: operators
//! that are builtins appear as calls, attribute sets with their dotted paths
//! merged and their names sorted.

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::ast::{Ast, AttrName, BinOp, StrPart};
use crate::compile::{Node, R, Tree};
use crate::print::{fmt_float, is_ident, nix_string};
use crate::value::Sym;

/// `ast` in the syntax of Nix. Fails where the definitions of a set clash.
pub(crate) fn show(ast: Ast) -> R<String> {
    let mut out = String::new();
    expr(ast, &mut out)?;
    Ok(out)
}

pub(crate) fn name(s: &Sym, out: &mut String) {
    match is_ident(s.as_str()) {
        true => out.push_str(s.as_str()),
        false => nix_string(s.as_str(), out),
    }
}

fn dynamic(e: Ast, out: &mut String) -> R<()> {
    out.push_str("\"${");
    expr(e, out)?;
    out.push_str("}\"");
    Ok(())
}

fn attr_path(path: Vec<AttrName>, out: &mut String) -> R<()> {
    for (i, a) in path.into_iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        match a {
            AttrName::Static(s) => name(&s, out),
            AttrName::Dynamic(e) => dynamic(*e, out)?,
        }
    }
    Ok(())
}

/// The operands between parentheses, with `sep` between them.
fn joined(parts: impl IntoIterator<Item = Ast>, sep: &str, out: &mut String) -> R<()> {
    out.push('(');
    for (i, e) in parts.into_iter().enumerate() {
        if i > 0 {
            out.push_str(sep);
        }
        expr(e, out)?;
    }
    out.push(')');
    Ok(())
}

/// A call of the builtin `f`, which operators stand for.
fn builtin(f: &str, l: Ast, r: Ast, out: &mut String) -> R<()> {
    write!(out, "({f} ").unwrap();
    expr(l, out)?;
    out.push(' ');
    expr(r, out)?;
    out.push(')');
    Ok(())
}

fn string(parts: Vec<StrPart>, path: bool, out: &mut String) -> R<()> {
    match &parts[..] {
        [] => nix_string("", out),
        [StrPart::Lit(s)] => nix_string(s, out),
        _ => {
            out.push('(');
            for (i, part) in parts.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(" + ");
                }
                match part {
                    StrPart::Lit(s) if i == 0 && path => out.push_str(&s),
                    StrPart::Lit(s) => nix_string(&s, out),
                    StrPart::Interp(e) => expr(*e, out)?,
                }
            }
            out.push(')');
        }
    }
    Ok(())
}

fn node(n: Node, out: &mut String) -> R<()> {
    match n {
        Node::Leaf(e, _) => expr(e, out),
        Node::Nested(t, _) => set(t, out),
        Node::Inherit(..) | Node::InheritFrom(..) => Ok(()),
    }
}

fn set(t: Tree, out: &mut String) -> R<()> {
    out.push_str(if t.rec { "rec { " } else { "{ " });
    bindings(t, out)?;
    out.push('}');
    Ok(())
}

fn bindings(t: Tree, out: &mut String) -> R<()> {
    let mut plain = Vec::new();
    let mut inherited = Vec::new();
    let mut from: BTreeMap<usize, Vec<Sym>> = BTreeMap::new();
    for (k, n) in t.statics {
        match n {
            Node::Inherit(..) => inherited.push(k),
            Node::InheritFrom(i, ..) => from.entry(i).or_default().push(k),
            n => plain.push((k, n)),
        }
    }
    let names = |names: Vec<Sym>, out: &mut String| {
        for n in &names {
            out.push(' ');
            name(n, out);
        }
        out.push_str("; ");
    };
    if !inherited.is_empty() {
        out.push_str("inherit");
        names(inherited, out);
    }
    for (i, source) in t.sources.into_iter().enumerate() {
        if let Some(syms) = from.remove(&i) {
            out.push_str("inherit (");
            expr(source, out)?;
            out.push(')');
            names(syms, out);
        }
    }
    for (k, n) in plain {
        name(&k, out);
        out.push_str(" = ");
        node(n, out)?;
        out.push_str("; ");
    }
    for (k, n) in t.dynamics {
        dynamic(k, out)?;
        out.push_str(" = ");
        node(n, out)?;
        out.push_str("; ");
    }
    Ok(())
}

/// Whether `ast` is a call to Nix, which some operators are.
fn is_call(ast: &Ast) -> bool {
    use BinOp::*;
    match ast {
        Ast::App(..) | Ast::SearchPath(..) | Ast::Neg(..) => true,
        Ast::BinOp(op, ..) => matches!(op, Sub | Mul | Div | Lt | Gt),
        _ => false,
    }
}

fn expr(ast: Ast, out: &mut String) -> R<()> {
    match ast {
        Ast::Int(n) => write!(out, "{n}").unwrap(),
        Ast::Float(f) => out.push_str(&fmt_float(f)),
        Ast::Str(parts, _) => string(parts.into_vec(), false, out)?,
        Ast::PathInterp(parts, _) => string(parts.into_vec(), true, out)?,
        Ast::Path(p) => out.push_str(&p),
        Ast::SearchPath(p, _) => {
            out.push_str("(__findFile __nixPath ");
            nix_string(&p, out);
            out.push(')');
        }
        Ast::Var(n, _) => name(&n, out),
        Ast::CurPos(_) => out.push_str("__curPos"),
        Ast::Select(s, _) => {
            joined([s.expr], "", out)?;
            out.push('.');
            attr_path(s.path.into_vec(), out)?;
            if let Some(d) = s.default {
                out.push_str(" or ");
                joined([d], "", out)?;
            }
        }
        Ast::HasAttr(e, path) => {
            out.push('(');
            joined([*e], "", out)?;
            out.push_str(" ? ");
            attr_path(path.into_vec(), out)?;
            out.push(')');
        }
        Ast::Attrs { rec, bindings, .. } => {
            let mut t = Tree::from_bindings(bindings.into_vec())?;
            t.rec = rec;
            set(t, out)?;
        }
        Ast::List(items) => {
            out.push_str("[ ");
            for e in items {
                joined([e], "", out)?;
                out.push(' ');
            }
            out.push(']');
        }
        Ast::Lambda(l, _) => {
            out.push('(');
            if let Some(f) = l.formals {
                out.push_str("{ ");
                let ellipsis = f.ellipsis;
                let mut entries = f.entries;
                entries.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
                let empty = entries.is_empty();
                for (i, (n, default)) in entries.into_iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    name(&n, out);
                    if let Some(d) = default {
                        out.push_str(" ? ");
                        expr(d, out)?;
                    }
                }
                if ellipsis {
                    out.push_str(if empty { "..." } else { ", ..." });
                }
                out.push_str(" }");
                if l.arg.is_some() {
                    out.push_str(" @ ");
                }
            }
            if let Some(a) = &l.arg {
                name(a, out);
            }
            out.push_str(": ");
            expr(l.body, out)?;
            out.push(')');
        }
        Ast::App(a, _) => {
            let nested = is_call(&a.fun);
            if !nested {
                out.push('(');
            }
            expr(a.fun, out)?;
            if nested {
                // A call of a call is one with more arguments.
                out.pop();
            }
            for e in a.args {
                out.push(' ');
                expr(e, out)?;
            }
            out.push(')');
        }
        Ast::Let(l, _) => {
            out.push_str("(let ");
            bindings(Tree::from_bindings(l.bindings.into_vec())?, out)?;
            out.push_str("in ");
            expr(l.body, out)?;
            out.push(')');
        }
        Ast::LegacyLet(b, _) => {
            let mut t = Tree::from_bindings(b.into_vec())?;
            t.rec = true;
            out.push('(');
            set(t, out)?;
            out.push_str(").body");
        }
        Ast::With(a, body, _) => {
            out.push_str("(with ");
            expr(*a, out)?;
            out.push_str("; ");
            expr(*body, out)?;
            out.push(')');
        }
        Ast::If(i, _) => {
            out.push_str("(if ");
            expr(i.cond, out)?;
            out.push_str(" then ");
            expr(i.then, out)?;
            out.push_str(" else ");
            expr(i.otherwise, out)?;
            out.push(')');
        }
        Ast::Assert(c, body, _) => {
            out.push_str("assert ");
            expr(*c, out)?;
            out.push_str("; ");
            expr(*body, out)?;
        }
        Ast::BinOp(op, l, r, ..) => {
            let (l, r) = (*l, *r);
            let infix = match op {
                BinOp::Eq => " == ",
                BinOp::Neq => " != ",
                BinOp::And => " && ",
                BinOp::Or => " || ",
                BinOp::Impl => " -> ",
                BinOp::Update => " // ",
                BinOp::Concat => " ++ ",
                BinOp::Add => " + ",
                BinOp::Sub => return builtin("__sub", l, r, out),
                BinOp::Mul => return builtin("__mul", l, r, out),
                BinOp::Div => return builtin("__div", l, r, out),
                BinOp::Lt => return builtin("__lessThan", l, r, out),
                BinOp::Gt => return builtin("__lessThan", r, l, out),
                BinOp::Le | BinOp::Ge => {
                    let (l, r) = if op == BinOp::Ge { (l, r) } else { (r, l) };
                    out.push_str("(! ");
                    builtin("__lessThan", l, r, out)?;
                    out.push(')');
                    return Ok(());
                }
            };
            joined([l, r], infix, out)?;
        }
        Ast::Not(e, _) => {
            out.push_str("(! ");
            expr(*e, out)?;
            out.push(')');
        }
        Ast::Neg(e, _) => builtin("__sub", Ast::Int(0), *e, out)?,
    }
    Ok(())
}
