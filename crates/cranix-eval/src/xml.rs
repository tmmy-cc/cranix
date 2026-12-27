//! `builtins.toXML`: the XML form of a value, in the exact layout Nix
//! writes.

use std::collections::HashSet;
use std::fmt::Write as _;

use crate::eval::{Eval, R};
use crate::print::fmt_float;
use crate::value::*;

struct Writer<'a> {
    ev: &'a Eval,
    out: String,
    /// The elements that are open.
    open: Vec<&'static str>,
    ctx: Context,
    opts: XmlOptions,
    /// How deep the value being written is nested.
    level: usize,
    /// `.drv` paths already written; repeats print as `<repeated />`.
    drvs_seen: HashSet<String>,
}

/// How values are written as XML.
#[derive(Clone, Copy)]
pub struct XmlOptions {
    /// Evaluates nested values; without it they are `<unevaluated />`.
    pub strict: bool,
    /// Says where attributes and functions are defined.
    pub location: bool,
}

/// The XML document for `v`, forcing it deeply, and the union of the
/// contexts of all strings in it.
pub fn to_xml(ev: &Eval, v: &Value) -> R<(String, Context)> {
    let opts = XmlOptions {
        strict: true,
        location: false,
    };
    let (text, r) = write_xml(ev, v, opts);
    r.map(|ctx| (text, ctx))
}

/// The XML document for `v` as far as it could be written.
pub fn write_xml(ev: &Eval, v: &Value, opts: XmlOptions) -> (String, R<Context>) {
    let mut w = Writer {
        ev,
        out: String::new(),
        open: Vec::new(),
        ctx: Context::new(),
        drvs_seen: HashSet::new(),
        opts,
        level: 0,
    };
    w.out.push_str("<?xml version='1.0' encoding='utf-8'?>\n");
    w.open("expr", &[]);
    let r = w.value(v, true);
    // Nix closes the elements on its way out of an error as well.
    while !w.open.is_empty() {
        w.close();
    }
    (w.out, r.map(|()| w.ctx))
}

/// Where something is defined, as attributes of its element.
#[derive(Default)]
struct Location {
    at: Option<(String, String)>,
    path: Option<String>,
}

impl Location {
    /// The attributes, sorted, with the `name` of the element.
    fn attrs<'a>(&'a self, name: Option<&'a str>) -> Vec<(&'static str, &'a str)> {
        let mut out = Vec::new();
        if let Some((column, line)) = &self.at {
            out.push(("column", column.as_str()));
            out.push(("line", line.as_str()));
        }
        out.extend(name.map(|n| ("name", n)));
        out.extend(self.path.as_deref().map(|p| ("path", p)));
        out
    }
}

fn escape(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\n' => out.push_str("&#xA;"),
            c => out.push(c),
        }
    }
}

impl Writer<'_> {
    fn start_tag(&mut self, name: &str, attrs: &[(&str, &str)]) {
        for _ in 0..self.open.len() {
            self.out.push_str("  ");
        }
        self.out.push('<');
        self.out.push_str(name);
        for (k, v) in attrs {
            write!(self.out, " {k}=\"").unwrap();
            escape(v, &mut self.out);
            self.out.push('"');
        }
    }

    /// `attrs` must be sorted by name, as Nix writes them.
    fn open(&mut self, name: &'static str, attrs: &[(&str, &str)]) {
        self.start_tag(name, attrs);
        self.out.push_str(">\n");
        self.open.push(name);
    }

    /// Ends the element opened last.
    fn close(&mut self) {
        let Some(name) = self.open.pop() else { return };
        for _ in 0..self.open.len() {
            self.out.push_str("  ");
        }
        writeln!(self.out, "</{name}>").unwrap();
    }

    fn empty(&mut self, name: &str, attrs: &[(&str, &str)]) {
        self.start_tag(name, attrs);
        self.out.push_str(" />\n");
    }

    /// Each value written counts as evaluation steps, one more per 64 levels
    /// of nesting to pay for the indentation, and checks the stack: a set
    /// that contains itself, such as `builtins`, is written forever without
    /// forcing anything new.
    fn value(&mut self, v: &Value, top: bool) -> R<()> {
        for _ in 0..=self.open.len() / 64 {
            self.ev.count_step()?;
        }
        crate::stack::check()?;
        // Attributes add an element of their own to each level.
        if self.level > self.ev.opts.max_call_depth {
            return crate::error::err_kind(
                crate::error::ErrKind::Overflow,
                "stack overflow; max-call-depth exceeded",
            );
        }
        self.level += 1;
        let r = self.element(v, top);
        self.level -= 1;
        r
    }

    fn element(&mut self, v: &Value, top: bool) -> R<()> {
        let v = match v {
            Value::Thunk(t) if !self.opts.strict => t.peek(),
            Value::Lambda(_) if !self.opts.strict && !top => None,
            v => Some(self.ev.force(v)?),
        };
        let Some(v) = v else {
            self.empty("unevaluated", &[]);
            return Ok(());
        };
        match &v {
            Value::Int(n) => self.empty("int", &[("value", &n.to_string())]),
            Value::Bool(b) => self.empty("bool", &[("value", if *b { "true" } else { "false" })]),
            Value::Str(s) => {
                self.ctx.union(&s.ctx);
                self.empty("string", &[("value", &s.s)]);
            }
            // A search path value prints as the accessor shows it, `&lt;nix/...&gt;`,
            // the way Nix does.
            Value::Path(p) => match crate::parser::search_path_parts(p) {
                Some((label, shown, _)) => {
                    let shown = format!("{label}{shown}>");
                    self.empty("path", &[("value", &shown)])
                }
                None => self.empty("path", &[("value", p)]),
            },
            Value::Null => self.empty("null", &[]),
            Value::Float(f) => self.empty("float", &[("value", &fmt_float(*f))]),
            Value::List(l) => {
                self.open("list", &[]);
                for x in l.iter() {
                    self.value(&x.get(), false)?;
                }
                self.close();
            }
            Value::Attrs(a) if self.ev.is_derivation(a)? => {
                let drv_path = self.string_attr(a, &self.ev.syms.drv_path.clone())?;
                let out_path = self.string_attr(a, &self.ev.syms.out_path.clone())?;
                let mut attrs = Vec::new();
                if let Some(p) = &drv_path {
                    attrs.push(("drvPath", p.as_str()));
                }
                if let Some(p) = &out_path {
                    attrs.push(("outPath", p.as_str()));
                }
                self.open("derivation", &attrs);
                let first = matches!(&drv_path, Some(p) if !p.is_empty() && self.drvs_seen.insert(p.clone()));
                if first {
                    self.attrs(a)?;
                } else {
                    self.empty("repeated", &[]);
                }
                self.close();
            }
            Value::Attrs(a) => {
                self.open("attrs", &[]);
                self.attrs(a)?;
                self.close();
            }
            Value::Lambda(c) => {
                let at = self.location(Some(c.def.pos));
                self.open("function", &at.attrs(None));
                match &c.def.formals {
                    Some(f) => {
                        let mut attrs = Vec::new();
                        if f.ellipsis {
                            attrs.push(("ellipsis", "1"));
                        }
                        if let Some(n) = &c.def.arg {
                            attrs.push(("name", n.as_str()));
                        }
                        self.open("attrspat", &attrs);
                        let mut names: Vec<&str> =
                            f.entries.iter().map(|(n, _)| n.as_str()).collect();
                        names.sort_unstable();
                        for n in names {
                            self.empty("attr", &[("name", n)]);
                        }
                        self.close();
                    }
                    None => {
                        let arg = c.def.arg.as_ref().map_or("", |a| a.as_str());
                        self.empty("varpat", &[("name", arg)]);
                    }
                }
                self.close();
            }
            Value::PrimOp(_)
            | Value::Thunk(_)
            | Value::Lazy(..)
            | Value::LazyAttr(..)
            | Value::Busy => self.empty("unevaluated", &[]),
        }
        Ok(())
    }

    /// Where `pos` is, if locations are written.
    fn location(&self, pos: Option<crate::ast::Pos>) -> Location {
        let Some(pos) = pos.filter(|_| self.opts.location) else {
            return Location::default();
        };
        let (file, line, column) = self.ev.pos_info(pos);
        Location {
            path: file.starts_with('/').then_some(file),
            at: Some((column.to_string(), line.to_string())),
        }
    }

    /// The value of a derivation's `drvPath` or `outPath`, if it is a
    /// string. Its context is collected when the attribute itself is written.
    fn string_attr(&mut self, a: &Attrs, k: &Sym) -> R<Option<String>> {
        let Some(v) = a.get(k) else { return Ok(None) };
        let v = match &v {
            Value::Thunk(t) if !self.opts.strict => match t.peek() {
                Some(v) => v,
                None => return Ok(None),
            },
            v => self.ev.force(v)?,
        };
        Ok(match v {
            Value::Str(s) => Some(s.s.to_string()),
            _ => None,
        })
    }

    fn attrs(&mut self, a: &Attrs) -> R<()> {
        for (k, x) in a.iter() {
            let at = self.location(a.position(k));
            self.open("attr", &at.attrs(Some(k.as_str())));
            self.value(&x.get(), false)?;
            self.close();
        }
        Ok(())
    }
}
