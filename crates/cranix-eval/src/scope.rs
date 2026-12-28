//! The variables of `nix repl`: expressions and bindings evaluated with
//! names in front of the globals that later ones replace.

use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{Ast, AttrName, Pos};
use crate::compile::Expr;
use crate::error::{EvalError, R};
use crate::eval::Eval;
use crate::parser::{Docs, Parser};
use crate::value::{Attrs, Env, Sym, Value};

/// The name that errors give to text typed in.
const TYPED: &str = "«string»";

/// Variables and their values, in layers that later ones hide. A value that
/// is not evaluated yet keeps the layers it was made with, so a new variable
/// goes into a layer of its own instead of a copy of them all.
#[derive(Default)]
pub struct Scope {
    layers: Vec<Layer>,
}

struct Layer {
    names: Vec<Sym>,
    /// The values, in the order of `names`, in front of the layers before.
    env: Env,
}

/// What [`Eval::doc`] found.
pub enum Doc {
    Builtin(&'static str),
    /// A function: its name, where it is and the text of its comment.
    Function {
        name: Option<String>,
        pos: String,
        text: String,
    },
    /// An attribute whose value has no documentation of its own.
    Attribute {
        name: String,
        pos: String,
        text: Option<String>,
    },
}

impl Scope {
    /// Adds variables, which replace those of the same name.
    pub fn add(&mut self, ev: &Eval, vars: impl IntoIterator<Item = (Sym, Value)>) {
        let mut vars: BTreeMap<Sym, Value> = vars.into_iter().collect();
        if vars.is_empty() {
            return;
        }
        // Each layer has more than twice the names of the next one, which
        // keeps them few.
        while let Some(last) = self.layers.pop_if(|l| l.names.len() <= 2 * vars.len()) {
            for (i, name) in last.names.into_iter().enumerate() {
                vars.entry(name).or_insert_with(|| last.env.slot(i));
            }
        }
        let (names, values) = vars.into_iter().unzip();
        let env = Env::new(Some(self.env(ev)), values);
        self.layers.push(Layer { names, env });
    }

    /// Adds the attributes of `set`.
    pub fn extend(&mut self, ev: &Eval, set: &Attrs) {
        self.add(ev, set.iter().map(|(k, v)| (k.clone(), v.get())));
    }

    /// The names, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        let names = self.layers.iter().flat_map(|l| &l.names);
        names.map(Sym::as_str).collect::<BTreeSet<_>>().into_iter()
    }

    fn syms(&self) -> Vec<&[Sym]> {
        self.layers.iter().map(|l| l.names.as_slice()).collect()
    }

    fn env(&self, ev: &Eval) -> Env {
        match self.layers.last() {
            Some(l) => l.env.clone(),
            None => ev.base_env().clone(),
        }
    }
}

/// Whether the text only ends too early, so that more lines may complete it.
pub fn is_incomplete(msg: &str) -> bool {
    msg.contains("unexpected end of file")
}

impl Eval {
    /// Parses `src` with the variables of `scope`.
    pub fn parse_in(&self, src: &str, base_dir: &str, scope: &Scope) -> R<&'static Expr> {
        self.parse_scoped(src, TYPED, base_dir, &scope.syms())
    }

    /// Evaluates `src` with the variables of `scope`.
    pub fn eval_in(&self, src: &str, base_dir: &str, scope: &Scope) -> R<Value> {
        self.eval_parsed(self.parse_in(src, base_dir, scope)?, scope)
    }

    /// Evaluates what [`Eval::parse_in`] parsed with the same `scope`.
    pub fn eval_parsed(&self, e: &'static Expr, scope: &Scope) -> R<Value> {
        self.force(&self.eval(e, &scope.env(self))?)
    }

    /// The bindings `src` consists of, such as `x = 1; inherit (y) z`, with
    /// their unevaluated values, or `None` if it is something else. The last
    /// `;` may be left out. An error that [`is_incomplete`] asks for more
    /// text.
    pub fn bindings_in(
        &self,
        src: &str,
        base_dir: &str,
        scope: &Scope,
    ) -> R<Option<Vec<(Sym, Value)>>> {
        let parse = |text: &str| {
            let file = {
                let mut files = self.files.borrow_mut();
                files.push((TYPED.to_string(), crate::eval::Source::Text(src.into())));
                (files.len() - 1) as u32
            };
            Parser::new(text, file, base_dir)
                .parse_bindings()
                .map_err(|e| (e, file))
        };
        let more = |file, offset| {
            let msg = "syntax error, unexpected end of file";
            let mut err = EvalError::new(crate::error::ErrKind::Other, msg);
            err.pos = Some(Pos { file, offset });
            Box::new(err)
        };
        let ast = match parse(src).or_else(|_| parse(&format!("{src};"))) {
            // Only comments.
            Ok(Ast::Attrs { bindings, pos, .. }) if bindings.is_empty() => {
                return Err(more(pos.file, src.len() as u32));
            }
            Ok(ast) => ast,
            Err((e, file)) if is_incomplete(&e.msg) => {
                let mut err = EvalError::new(crate::error::ErrKind::Other, e.msg);
                err.pos = Some(Pos {
                    file,
                    offset: e.offset as u32,
                });
                return Err(Box::new(err));
            }
            Err(_) => return Ok(None),
        };
        let e = match self.compile(ast, &scope.syms()) {
            Ok(e) => e,
            Err(e) if e.msg.starts_with("undefined variable") => return Err(e),
            // Such as a name bound twice.
            Err(_) => return Ok(None),
        };
        let set = self.force_attrs(&self.eval(e, &scope.env(self))?)?;
        Ok(Some(
            set.iter().map(|(k, v)| (k.clone(), v.get())).collect(),
        ))
    }

    /// The documentation of what `src` evaluates to, or of the attribute it
    /// selects.
    pub fn doc(&self, src: &str, base_dir: &str, scope: &Scope) -> R<Option<Doc>> {
        let selected = self.last_select(src, base_dir, scope)?;
        let v = self.eval_in(src, base_dir, scope)?;
        if let Some(doc) = self.value_doc(&v)? {
            return Ok(Some(doc));
        }
        Ok(selected.map(|(name, pos)| Doc::Attribute {
            name,
            pos: self.fmt_pos(pos),
            text: self.doc_comment(pos),
        }))
    }

    /// The attribute that `src` selects last and where it is defined, if
    /// `src` is a selection.
    fn last_select(&self, src: &str, base_dir: &str, scope: &Scope) -> R<Option<(String, Pos)>> {
        let Ast::Select(mut node, pos) = self.syntax_tree(src, TYPED, base_dir, false)? else {
            return Ok(None);
        };
        let mut path = std::mem::take(&mut node.path).into_vec();
        let last = path.pop();
        node.path = path.into();
        let set = match node.path.is_empty() {
            true => node.expr,
            false => Ast::Select(node, pos),
        };
        let eval =
            |ast| self.force(&self.eval(self.compile(ast, &scope.syms())?, &scope.env(self))?);
        let name = match last {
            Some(AttrName::Static(name)) => name,
            Some(AttrName::Dynamic(name)) => Sym::new(&self.force_plain_str(&eval(*name)?)?),
            None => return Ok(None),
        };
        let set = self.force_attrs(&eval(set)?)?;
        Ok(set.position(&name).map(|pos| (name.to_string(), pos)))
    }

    fn value_doc(&self, v: &Value) -> R<Option<Doc>> {
        Ok(match v {
            Value::PrimOp(p) if p.args().is_empty() => Some(Doc::Builtin(p.op().name)),
            Value::Lambda(def, _) => Some(Doc::Function {
                name: def.get().name.as_ref().map(|n| n.to_string()),
                pos: self.fmt_pos(def.get().pos),
                text: self.doc_comment(def.get().pos).unwrap_or_default(),
            }),
            Value::Attrs(a) => match a.get(&self.syms.functor) {
                Some(f) => {
                    let called = self
                        .call(&self.force(&f)?, v.clone())
                        .and_then(|f| self.value_doc(&self.force(&f)?));
                    called.map_err(|mut e| {
                        e.trace.push(crate::error::Frame::new(
                            "while partially calling '__functor' to retrieve documentation",
                            None,
                        ));
                        e
                    })?
                }
                None => None,
            },
            _ => None,
        })
    }

    /// The text of the `/** … */` comment of the attribute or function at
    /// `pos`.
    fn doc_comment(&self, pos: Pos) -> Option<String> {
        let (name, src) = self.files.borrow().get(pos.file as usize)?.clone();
        let src = src.text();
        let docs = match name == TYPED {
            true => Docs::read_typed(&src, "/"),
            false => Docs::read(&src, "/"),
        };
        docs.text(&src, pos.offset as usize)
    }
}

#[cfg(test)]
mod tests {
    use crate::parser::Docs;

    fn doc(src: &str, at: &str) -> Option<String> {
        let offset = src.find(at).expect("the text to look for");
        Docs::read(src, "/").text(src, offset)
    }

    #[test]
    fn a_function_has_the_comment_closest_to_it() {
        let src = "{ /** outer */ f = /** inner */ x: 1; /** set */ g = (a: b: 2); h = c: 3; }";
        assert_eq!(doc(src, "x: 1").as_deref(), Some("inner \n"));
        assert_eq!(doc(src, "b: 2").as_deref(), Some("set \n"));
        assert_eq!(doc(src, "c: 3"), None);
        // An ordinary comment in between does not matter.
        assert_eq!(
            doc("{ /** a */ /* b */ x = 1; }", "x =").as_deref(),
            Some("a \n")
        );
        assert_eq!(doc("{ /*** a */ x = 1; }", "x ="), None);
    }
}
