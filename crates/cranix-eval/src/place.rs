//! Places in the source that the compiled expressions do not record. They
//! are found by reading the text again, when an error is shown.

use crate::ast::{Ast, AttrName, BinOp, Binding, Pos, StrPart};
use crate::eval::Eval;
use crate::parser::Parser;

/// The part of the construct at a position that a frame or an error is
/// about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Part {
    #[default]
    Itself,
    /// The operands of an operator.
    Left,
    Right,
    /// The condition of an `if` or an `assert`, or the operand of `!`.
    Operand,
    /// The `${` of a part of a string or path.
    Interp(u32),
    /// The expression in it.
    Inside(u32),
    /// A name of a selection.
    Key(u32),
}

impl Eval {
    /// The interpolated name `i` of the selection at `pos`, as `--parse`
    /// shows it.
    pub(crate) fn key_text(&self, pos: Pos, i: usize) -> Option<String> {
        let (dir, src) = self.source_at(pos)?;
        let mut p = Parser::new(&src, pos.file, &dir);
        p.pipe_operators = true;
        let (Ast::Select(node, _), _) = p.construct_at(pos.offset as usize)? else {
            return None;
        };
        match node.path.into_vec().into_iter().nth(i)? {
            AttrName::Dynamic(e) => crate::show::show(*e).ok(),
            AttrName::Static(_) => None,
        }
    }

    /// The directory and the text of the file that `pos` is in.
    fn source_at(&self, pos: Pos) -> Option<(String, String)> {
        let files = self.files.borrow();
        let (name, src) = files.get(pos.file as usize)?;
        let src = src.text().to_string();
        // The file may have changed since it was read.
        src.is_char_boundary(pos.offset as usize)
            .then(|| (crate::eval::source_dir(name).to_string(), src))
    }

    /// Where `part` of the construct at `pos` is.
    pub(crate) fn place(&self, pos: Pos, part: Part) -> Option<Pos> {
        if part == Part::Itself {
            return Some(pos);
        }
        let (dir, src) = self.source_at(pos)?;
        let mut p = Parser::new(&src, pos.file, &dir);
        p.pipe_operators = true;
        if let Part::Left | Part::Right = part {
            let whole = p.parse_file().ok()?;
            let mut found = None;
            operands(&whole, pos, &mut |l, r| {
                let side = if part == Part::Left { l } else { r };
                found = position(side, &src);
            });
            return found;
        }
        let (ast, parts) = p.construct_at(pos.offset as usize)?;
        match (part, &ast) {
            (Part::Operand, Ast::Not(e, _)) => position(e, &src),
            (Part::Operand, Ast::Assert(c, _, _)) => position(c, &src),
            (Part::Operand, Ast::If(node, _)) => position(&node.cond, &src),
            (Part::Key(i), Ast::Select(node, _)) => match node.path.get(i as usize)? {
                AttrName::Dynamic(e) => position(e, &src),
                AttrName::Static(_) => None,
            },
            (Part::Interp(i), _) => parts.get(nth_interp(&ast, i)?).map(|at| Pos {
                offset: *at as u32,
                ..pos
            }),
            (Part::Inside(i), Ast::Str(parts, _) | Ast::PathInterp(parts, _)) => {
                match parts.get(i as usize)? {
                    StrPart::Interp(e) => position(e, &src),
                    StrPart::Lit(_) => None,
                }
            }
            _ => None,
        }
    }
}

/// How many interpolations are in front of part `i` of the string `ast`.
fn nth_interp(ast: &Ast, i: u32) -> Option<usize> {
    let (Ast::Str(parts, _) | Ast::PathInterp(parts, _)) = ast else {
        return None;
    };
    let before = parts.get(..i as usize)?;
    Some(
        before
            .iter()
            .filter(|p| matches!(p, StrPart::Interp(_)))
            .count(),
    )
}

/// The position Nix gives an expression. Literals have none.
fn position(e: &Ast, src: &str) -> Option<Pos> {
    Some(match e {
        Ast::Int(_) | Ast::Float(_) | Ast::Path(_) | Ast::Let(..) => return None,
        Ast::Str(parts, _) if matches!(**parts, [] | [StrPart::Lit(_)]) => return None,
        Ast::List(items) => return position(items.first()?, src),
        Ast::HasAttr(e, _) | Ast::Not(e, _) => return position(e, src),
        // The tree has the position of the right operand.
        Ast::BinOp(BinOp::Add, _, _, pos, _) => Pos {
            offset: src.get(..pos.offset as usize)?.rfind('+')? as u32,
            ..*pos
        },
        Ast::Str(_, pos)
        | Ast::PathInterp(_, pos)
        | Ast::SearchPath(_, pos)
        | Ast::Var(_, pos)
        | Ast::CurPos(pos)
        | Ast::Select(_, pos)
        | Ast::Attrs { pos, .. }
        | Ast::Lambda(_, pos)
        | Ast::App(_, pos)
        | Ast::LegacyLet(_, pos)
        | Ast::With(_, _, pos)
        | Ast::If(_, pos)
        | Ast::Assert(_, _, pos)
        | Ast::BinOp(_, _, _, pos, _)
        | Ast::Neg(_, pos) => *pos,
    })
}

/// Calls `found` with the operands of the operator at `at` in `e`.
fn operands(e: &Ast, at: Pos, found: &mut dyn FnMut(&Ast, &Ast)) {
    let names = |path: &[AttrName], found: &mut dyn FnMut(&Ast, &Ast)| {
        for n in path {
            if let AttrName::Dynamic(e) = n {
                operands(e, at, found);
            }
        }
    };
    let bindings = |bs: &[Binding], found: &mut dyn FnMut(&Ast, &Ast)| {
        for b in bs {
            match b {
                Binding::Attr(path, e, _) => {
                    names(path, found);
                    operands(e, at, found);
                }
                Binding::Inherit(Some(e), _) => operands(e, at, found),
                Binding::Inherit(None, _) => {}
            }
        }
    };
    match e {
        Ast::BinOp(_, l, r, pos, _) => {
            if *pos == at {
                return found(l, r);
            }
            operands(l, at, found);
            operands(r, at, found);
        }
        Ast::Str(parts, _) | Ast::PathInterp(parts, _) => {
            for p in parts {
                if let StrPart::Interp(e) = p {
                    operands(e, at, found);
                }
            }
        }
        Ast::Select(node, _) => {
            operands(&node.expr, at, found);
            names(&node.path, found);
            if let Some(d) = &node.default {
                operands(d, at, found);
            }
        }
        Ast::HasAttr(e, path) => {
            operands(e, at, found);
            names(path, found);
        }
        Ast::Attrs { bindings: b, .. } | Ast::LegacyLet(b, _) => bindings(b, found),
        Ast::List(items) => items.iter().for_each(|i| operands(i, at, found)),
        Ast::Lambda(node, _) => {
            for (_, d) in node.formals.iter().flat_map(|f| &f.entries) {
                if let Some(d) = d {
                    operands(d, at, found);
                }
            }
            operands(&node.body, at, found);
        }
        Ast::App(node, _) => {
            operands(&node.fun, at, found);
            node.args.iter().for_each(|a| operands(a, at, found));
        }
        Ast::Let(node, _) => {
            bindings(&node.bindings, found);
            operands(&node.body, at, found);
        }
        Ast::With(a, b, _) | Ast::Assert(a, b, _) => {
            operands(a, at, found);
            operands(b, at, found);
        }
        Ast::If(node, _) => {
            for e in [&node.cond, &node.then, &node.otherwise] {
                operands(e, at, found);
            }
        }
        Ast::Not(e, _) | Ast::Neg(e, _) => operands(e, at, found),
        Ast::Int(_)
        | Ast::Float(_)
        | Ast::Path(_)
        | Ast::SearchPath(..)
        | Ast::Var(..)
        | Ast::CurPos(_) => {}
    }
}
