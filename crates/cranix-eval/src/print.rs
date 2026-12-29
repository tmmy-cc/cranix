//! Rendering values as Nix syntax and JSON, and parsing JSON.

use std::fmt::Write as _;

use crate::error::{ErrKind, EvalError};
use crate::eval::{CoerceOpts, Eval, R, err};
use crate::hash::HashSet;
use crate::value::*;

/// `%g` with six significant digits, as Nix prints floats.
pub fn fmt_float(f: f64) -> String {
    if f.is_nan() {
        return "nan".into();
    }
    if f.is_infinite() {
        return if f > 0.0 { "inf".into() } else { "-inf".into() };
    }
    if f == 0.0 {
        return if f.is_sign_negative() {
            "-0".into()
        } else {
            "0".into()
        };
    }
    let exp = f.abs().log10().floor() as i32;
    let sci = format!("{:.5e}", f);
    let (mant, e) = sci.split_once('e').unwrap();
    let e: i32 = e.parse().unwrap();
    let exp = if (exp - e).abs() <= 1 { e } else { exp };
    if !(-4..6).contains(&exp) {
        let m = trim_zeros(mant);
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{m}e{sign}{:02}", exp.abs())
    } else {
        let decimals = (5 - exp).max(0) as usize;
        trim_zeros(&format!("{:.*}", decimals, f)).to_string()
    }
}

fn trim_zeros(s: &str) -> &str {
    if s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.')
    } else {
        s
    }
}

/// Whether `s` prints as an attribute name without quotes. `or` is one,
/// as in Nix: it is a keyword only after a selection.
pub fn is_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'\'' || c == b'-')
        && !matches!(
            s,
            "if" | "then" | "else" | "assert" | "with" | "let" | "in" | "rec" | "inherit"
        )
}

pub fn nix_string(s: &str, out: &mut String) {
    out.push('"');
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// How values without a syntax of their own print.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Style {
    /// As `nix eval` prints them: `«lambda f @ FILE:1:2»`, `«primop map»`,
    /// `«thunk»`, and the message of an error in its place.
    Value,
    /// As `nix-instantiate --eval` does: `<LAMBDA>`, `<PRIMOP>`, `<CODE>`.
    Ambiguous,
}

/// Prints a value as `nix eval` does. With `strict`, nested values are
/// forced, one that fails prints as its error, and a derivation prints as
/// the path of its `.drv` file; otherwise unevaluated parts print as
/// `«thunk»`. A set or list printed before prints as `«repeated»`.
pub fn print_value(ev: &Eval, v: &Value, strict: bool) -> R<String> {
    Printer::new(ev, strict).print(v)
}

/// Prints a value as `nix-instantiate --eval` does. Without `strict`, what
/// is not evaluated prints as `<CODE>`.
pub fn print_ambiguous(ev: &Eval, v: &Value, strict: bool) -> R<String> {
    let mut p = Printer::new(ev, strict);
    p.style = Style::Ambiguous;
    p.print(v)
}

/// Prints a value as `nix repl` does, evaluating what it shows: in `color`,
/// with a set or list of several items spread over lines, and one nested
/// `max_depth` levels deep as `{ ... }` or `[ ... ]`. The text up to the
/// failure comes with an error.
pub fn print_repl(ev: &Eval, v: &Value, max_depth: usize, color: bool) -> (String, R<()>) {
    let mut p = Printer::new(ev, true);
    p.pretty = true;
    p.color = color;
    p.max_depth = max_depth;
    let r = p.value(v, 0);
    (p.out, r)
}

/// Prints `v` for an error message, forcing nothing and cut short.
pub fn preview(ev: &Eval, v: &Value) -> String {
    let mut p = Printer::new(ev, false);
    p.max_depth = 10;
    p.max_items = 10;
    // Nothing is evaluated that could fail.
    p.print(v).unwrap_or_default()
}

/// The longest string [`preview`] prints whole, in bytes.
const MAX_PREVIEW_STRING: usize = 1024;

fn elided(out: &mut String, n: usize, what: &str) {
    let s = if n == 1 { "" } else { "s" };
    write!(out, "«{n} {what}{s} elided»").unwrap();
}

struct Printer<'a> {
    ev: &'a Eval,
    strict: bool,
    style: Style,
    /// Prints over several lines.
    pretty: bool,
    color: bool,
    max_depth: usize,
    /// The most attributes, and the most list items, printed in all.
    max_items: usize,
    items: usize,
    attrs: usize,
    out: String,
    seen: HashSet<usize>,
}

/// The colours of `nix repl`.
mod color {
    pub const RED: u8 = 31;
    pub const GREEN: u8 = 32;
    pub const BLUE: u8 = 34;
    pub const MAGENTA: u8 = 35;
    pub const CYAN: u8 = 36;
}

impl<'a> Printer<'a> {
    fn new(ev: &'a Eval, strict: bool) -> Self {
        Printer {
            ev,
            strict,
            style: Style::Value,
            pretty: false,
            color: false,
            max_depth: usize::MAX,
            max_items: usize::MAX,
            items: 0,
            attrs: 0,
            out: String::new(),
            seen: HashSet::default(),
        }
    }

    fn print(mut self, v: &Value) -> R<String> {
        self.value(v, 0)?;
        Ok(self.out)
    }

    /// `v` forced when strict, otherwise its value if already evaluated;
    /// `None` for a thunk left alone.
    fn resolve(&self, v: &Value) -> R<Option<Value>> {
        if self.strict {
            return self.ev.force(v).map(Some);
        }
        Ok(match v {
            Value::Thunk(t) => t.peek(),
            v => Some(v.clone()),
        })
    }

    /// The derivation file `a` prints as: `Some(None)` if it has none.
    fn derivation(&self, a: &Attrs) -> R<Option<Option<String>>> {
        let shown = self.style == Style::Value && self.strict;
        if !shown || !self.ev.is_derivation(a)? {
            return Ok(None);
        }
        let Some(p) = a.get(&self.ev.syms.drv_path) else {
            return Ok(Some(None));
        };
        let path =
            self.ev
                .force_str(&p)
                .and_then(|p| match self.ev.store.dir.to_store_path(&p.s) {
                    Some((sp, _)) => Ok(Some(Some(self.ev.store.dir.print(&sp)))),
                    None => err(format!("path '{}' is not in the Nix store", &p.s)),
                });
        path.map_err(|mut e| {
            e.trace.push(crate::error::Frame::new(
                "while evaluating the drvPath of a derivation",
                a.position(&self.ev.syms.drv_path),
            ));
            e
        })
    }

    /// Writes what `f` prints in colour `c`.
    fn colored(&mut self, c: u8, f: impl FnOnce(&mut String)) {
        if self.color {
            write!(self.out, "\x1b[{c};1m").unwrap();
        }
        f(&mut self.out);
        if self.color {
            self.out.push_str("\x1b[0m");
        }
    }

    /// Whether the items go on lines of their own: several do, and a single
    /// one that is a set or list itself.
    fn spread(&self, len: usize, first: impl FnOnce() -> Option<Value>) -> R<bool> {
        if !self.pretty || len != 1 {
            return Ok(self.pretty && len > 1);
        }
        let first = first().map(|x| self.ev.force(&x)).transpose()?;
        Ok(matches!(first, Some(Value::List(_) | Value::Attrs(_))))
    }

    /// Writes the space before an item, or a new line at `depth` when spread.
    fn sep(&mut self, spread: bool, depth: usize) {
        if spread {
            self.out.push('\n');
            for _ in 0..depth {
                self.out.push_str("  ");
            }
        } else {
            self.out.push(' ');
        }
    }

    fn value(&mut self, v: &Value, depth: usize) -> R<()> {
        // A lazily produced structure can be infinitely deep without a call.
        if depth > self.ev.opts.max_call_depth {
            return crate::error::err_kind(
                crate::error::ErrKind::Overflow,
                "stack overflow; max-call-depth exceeded",
            );
        }
        self.ev.count_step()?;
        match self.value_at(v, depth) {
            // `nix repl` fails when the value itself does.
            Err(e)
                if self.style == Style::Value
                    && !matches!(e.kind, ErrKind::Overflow | ErrKind::Interrupted)
                    && !(self.pretty && depth == 0) =>
            {
                self.colored(color::RED, |out| write!(out, "«error: {}»", e.msg).unwrap());
                Ok(())
            }
            r => r,
        }
    }

    fn value_at(&mut self, v: &Value, depth: usize) -> R<()> {
        let top = depth == 0;
        let thunk = match self.style {
            Style::Value => "«thunk»",
            Style::Ambiguous => "<CODE>",
        };
        // A function written in a set or list is evaluated with it here, and
        // on its first use in Nix.
        if !self.strict && !top && matches!(v, Value::Lambda(..)) {
            self.out.push_str(thunk);
            return Ok(());
        }
        // A value is repeated when the same slot, a thunk here, comes again,
        // as Nix compares the addresses of its values.
        let slot = match v {
            Value::Thunk(t) => Some(t.as_ptr() as usize),
            _ => None,
        };
        let Some(v) = self.resolve(v)? else {
            let busy = matches!(v, Value::Thunk(t) if t.is_blackhole());
            let (c, text) = match busy {
                true => (color::RED, "«potential infinite recursion»"),
                false => (color::MAGENTA, thunk),
            };
            self.colored(c, |out| out.push_str(text));
            return Ok(());
        };
        let ev = self.ev;
        let style = self.style;
        let max_items = self.max_items;
        let cut = max_items != usize::MAX;
        match &v {
            Value::Null => self.colored(color::CYAN, |out| out.push_str("null")),
            Value::Bool(b) => self.colored(color::CYAN, |out| {
                out.push_str(if *b { "true" } else { "false" })
            }),
            Value::Int(n) => self.colored(color::CYAN, |out| write!(out, "{n}").unwrap()),
            Value::Float(f) => self.colored(color::CYAN, |out| out.push_str(&fmt_float(*f))),
            Value::Str(s) if cut && s.s.len() > MAX_PREVIEW_STRING => {
                let mut end = MAX_PREVIEW_STRING;
                while !s.s.is_char_boundary(end) {
                    end -= 1;
                }
                nix_string(&s.s[..end], &mut self.out);
                self.out.push(' ');
                elided(&mut self.out, s.s.len() - end, "byte");
            }
            Value::Str(s) => self.colored(color::MAGENTA, |out| nix_string(&s.s, out)),
            Value::Path(p) => {
                let shown = crate::parser::shown_form(p);
                self.colored(color::GREEN, |out| {
                    out.push_str(shown.as_deref().unwrap_or(p))
                });
            }
            Value::Lambda(..) if style == Style::Ambiguous => self.out.push_str("<LAMBDA>"),
            Value::Lambda(def, _) => self.colored(color::BLUE, |out| {
                let def = def.get();
                out.push_str("«lambda");
                if let Some(n) = &def.name {
                    write!(out, " {n}").unwrap();
                }
                write!(out, " @ {}»", ev.fmt_pos(def.pos)).unwrap();
            }),
            Value::PrimOp(p) => {
                let (whole, n) = (p.args().is_empty(), p.op().name);
                self.colored(color::BLUE, |out| match (style, whole) {
                    (Style::Ambiguous, true) => out.push_str("<PRIMOP>"),
                    (Style::Ambiguous, false) => out.push_str("<PRIMOP-APP>"),
                    (Style::Value, true) => write!(out, "«primop {n}»").unwrap(),
                    (Style::Value, false) => write!(out, "«partially applied primop {n}»").unwrap(),
                });
            }
            Value::Thunk(_) | Value::Lazy(..) | Value::LazyAttr(..) | Value::Busy => {
                self.out.push_str(thunk)
            }
            Value::List(l) => {
                let id = slot.unwrap_or(l.addr());
                // Empty lists print as themselves every time.
                if !top && !l.is_empty() && !self.seen.insert(id) {
                    self.colored(color::MAGENTA, |out| out.push_str("«repeated»"));
                    return Ok(());
                }
                if depth >= self.max_depth {
                    self.out.push_str("[ ... ]");
                    return Ok(());
                }
                self.out.push('[');
                let spread = self.spread(l.len(), || l.first().map(Item::get))?;
                for (n, x) in l.iter().enumerate() {
                    self.sep(spread, depth + 1);
                    if self.items >= max_items {
                        elided(&mut self.out, l.len() - n, "item");
                        break;
                    }
                    self.value(&x.get(), depth + 1)?;
                    self.items += 1;
                }
                self.sep(spread, depth);
                self.out.push(']');
            }
            Value::Attrs(a) => {
                // All empty sets are one for `nix eval`.
                let id = match a.is_empty() {
                    true => 0,
                    false => a.addr(),
                };
                let counted = self.style == Style::Value;
                if (counted || !a.is_empty()) && !self.seen.insert(id) {
                    self.colored(color::MAGENTA, |out| out.push_str("«repeated»"));
                    return Ok(());
                }
                if let Some(p) = self.derivation(a)? {
                    let p = p.map(|p| format!(" {p}")).unwrap_or_default();
                    self.colored(color::GREEN, |out| write!(out, "«derivation{p}»").unwrap());
                    return Ok(());
                }
                if depth >= self.max_depth {
                    self.out.push_str("{ ... }");
                    return Ok(());
                }
                self.out.push('{');
                let mut entries: Vec<_> = a.iter().collect();
                if cut {
                    // What says the most comes first.
                    entries.sort_by_key(|(k, _)| !matches!(k.as_str(), "type" | "_type"));
                }
                let len = entries.len();
                let spread = self.spread(len, || entries.first().map(|(_, x)| x.get()))?;
                for (n, (k, x)) in entries.into_iter().enumerate() {
                    self.sep(spread, depth + 1);
                    if self.attrs >= max_items {
                        elided(&mut self.out, len - n, "attribute");
                        break;
                    }
                    if is_ident(k.as_str()) {
                        self.out.push_str(k.as_str());
                    } else {
                        nix_string(k.as_str(), &mut self.out);
                    }
                    self.out.push_str(" = ");
                    self.value(&x.get(), depth + 1)?;
                    self.out.push(';');
                    self.attrs += 1;
                }
                self.sep(spread, depth);
                self.out.push('}');
            }
        }
        Ok(())
    }
}

pub fn json_string(s: &str, out: &mut String) {
    out.reserve(s.len() + 2);
    out.push('"');
    let special = |c| c < 0x20 || c == b'"' || c == b'\\';
    cranix_core::text::push_escaped(out, s, special, |c, out| match c {
        b'"' => out.push_str("\\\""),
        b'\\' => out.push_str("\\\\"),
        b'\n' => out.push_str("\\n"),
        b'\r' => out.push_str("\\r"),
        b'\t' => out.push_str("\\t"),
        0x8 => out.push_str("\\b"),
        0xc => out.push_str("\\f"),
        c => write!(out, "\\u{c:04x}").unwrap(),
    });
    out.push('"');
}

/// A float as nlohmann/json writes it, which Nix uses: the shortest
/// digits that round-trip, in fixed notation for decimal exponents from
/// -4 to 15 and in exponent notation otherwise; `null` if not finite.
fn json_float(f: f64) -> String {
    if !f.is_finite() {
        return "null".into();
    }
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').unwrap();
    let digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    let k = digits.len() as i32;
    // The value is 0.DIGITS × 10^n.
    let n = exp.parse::<i32>().unwrap() + 1;
    let sign = if f.is_sign_negative() { "-" } else { "" };
    let body = if k <= n && n <= 15 {
        format!("{digits}{}.0", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 15 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -4 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let m = if k == 1 {
            digits.clone()
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        let e = n - 1;
        format!("{m}e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs())
    };
    format!("{sign}{body}")
}

/// How values are written as JSON.
#[derive(Clone, Copy)]
pub struct JsonOptions {
    /// Evaluates nested values; without it they are an error.
    pub strict: bool,
    /// Copies paths to the store and writes their store path.
    pub copy: bool,
}

/// `builtins.toJSON`; path values are copied to the store.
pub fn to_json(ev: &Eval, v: &Value, out: &mut String, ctx: &mut Context) -> R<()> {
    let opts = JsonOptions {
        strict: true,
        copy: true,
    };
    to_json_at(ev, v, out, ctx, 1, opts, None)
}

/// [`to_json`] with other `opts`.
pub fn to_json_with(
    ev: &Eval,
    v: &Value,
    out: &mut String,
    ctx: &mut Context,
    opts: JsonOptions,
) -> R<()> {
    to_json_at(ev, v, out, ctx, 1, opts, None)
}

/// [`to_json`] at a nesting `depth`. Nix bounds the recursion of its JSON
/// writer by `max-call-depth` rather than by the C++ stack, since a lazily
/// produced structure can be infinitely deep without a call: `let f = n:
/// { inner = f (n + 1); }; in f 0`.
fn to_json_at(
    ev: &Eval,
    v: &Value,
    out: &mut String,
    ctx: &mut Context,
    depth: usize,
    opts: JsonOptions,
    pos: Option<crate::ast::Pos>,
) -> R<()> {
    ev.deeper(pos, || {
        let v = match v {
            Value::Thunk(t) if !opts.strict => match t.peek() {
                Some(v) => v,
                None => return err("cannot convert a thunk to JSON"),
            },
            Value::Lambda(..) if !opts.strict && depth > 1 => {
                return err("cannot convert a thunk to JSON");
            }
            v => ev.force(v)?,
        };
        match &v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Int(n) => write!(out, "{n}").unwrap(),
            Value::Float(f) => out.push_str(&json_float(*f)),
            Value::Str(s) => {
                // A Nix string cannot hold a NUL byte, so refuse rather than write
                // a \u0000 that fromJSON would reject, keeping toJSON's output
                // readable.
                check_no_nul(&s.s)?;
                ctx.union(&s.ctx);
                json_string(&s.s, out);
            }
            Value::Path(_) => {
                let s = ev.coerce_to_string(
                    &v,
                    &CoerceOpts {
                        more: false,
                        copy: opts.copy,
                    },
                    ctx,
                )?;
                json_string(&s, out);
            }
            Value::List(l) => {
                out.push('[');
                for (i, x) in l.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    to_json_at(ev, &x.get(), out, ctx, depth + 1, opts, pos).map_err(|mut e| {
                        let what = format!("while evaluating list element at index {i}");
                        e.trace.push(crate::error::Frame::new(what, pos));
                        e
                    })?;
                }
                out.push(']');
            }
            Value::Attrs(a) => {
                if a.get(&ev.syms.to_string).is_some() {
                    let s = ev.coerce_to_string(
                        &v,
                        &CoerceOpts {
                            more: false,
                            copy: opts.copy,
                        },
                        ctx,
                    )?;
                    json_string(&s, out);
                    return Ok(());
                }
                if let Some(p) = a.get(&ev.syms.out_path) {
                    // Nix re-enters `printValueAsJSON`, which counts a level.
                    let at = a.position(&ev.syms.out_path);
                    return to_json_at(ev, &p, out, ctx, depth + 1, opts, at);
                }
                out.push('{');
                for (i, (k, x)) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    check_no_nul(k.as_str())?;
                    json_string(k.as_str(), out);
                    out.push(':');
                    let at = a.position(k);
                    to_json_at(ev, &x.get(), out, ctx, depth + 1, opts, at).map_err(|mut e| {
                        let what = format!("while evaluating attribute '{k}'");
                        e.trace.push(crate::error::Frame::new(what, at));
                        e
                    })?;
                }
                out.push('}');
            }
            v => {
                let mut e = EvalError::new(
                    ErrKind::Other,
                    format!("cannot convert {} to JSON", v.describe()),
                );
                e.pos = match &v {
                    Value::Lambda(def, _) => Some(def.get().pos),
                    _ => pos,
                };
                return Err(Box::new(e));
            }
        }
        Ok(())
    })
}

/// The deepest nesting of arrays and objects `fromJSON` accepts. Nix has
/// no limit; serde_json's default of 128 rejected JSON that `toJSON`
/// writes. This bound keeps the recursive parse, conversion and drop well
/// within a thread's stack.
pub const MAX_JSON_DEPTH: usize = 2048;

/// The deepest nesting of arrays and objects in `s`, outside strings.
fn json_depth(s: &str) -> usize {
    let (mut depth, mut max, mut in_str, mut esc) = (0usize, 0, false, false);
    for b in s.bytes() {
        if in_str {
            match b {
                _ if esc => esc = false,
                b'\\' => esc = true,
                b'"' => in_str = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    max
}

pub fn from_json(s: &str) -> R<Value> {
    if json_depth(s) > MAX_JSON_DEPTH {
        return err(format!(
            "invalid JSON: nested deeper than {MAX_JSON_DEPTH} levels"
        ));
    }
    let mut de = serde_json::Deserializer::from_str(s);
    de.disable_recursion_limit();
    let j = <serde_json::Value as serde::Deserialize>::deserialize(&mut de)
        .and_then(|j| de.end().map(|()| j))
        .or_else(|e| err(format!("invalid JSON: {e}")))
        .map_err(|mut e| {
            e.trace.push("while decoding a JSON string");
            e
        })?;
    convert(j)
}

/// The JSON object `s` as Nix writes it: without spaces, its keys sorted.
pub fn normal_json_object(s: &str) -> Result<String, String> {
    if json_depth(s) > MAX_JSON_DEPTH {
        return Err(format!("nested deeper than {MAX_JSON_DEPTH} levels"));
    }
    let mut de = serde_json::Deserializer::from_str(s);
    de.disable_recursion_limit();
    let j = <serde_json::Value as serde::Deserialize>::deserialize(&mut de)
        .and_then(|j| de.end().map(|()| j))
        .map_err(|e| e.to_string())?;
    let what = match &j {
        serde_json::Value::Object(_) => {
            let mut out = String::new();
            write_json(&j, &mut out);
            return Ok(out);
        }
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
    };
    Err(format!("type must be object, but is {what}"))
}

fn write_json(j: &serde_json::Value, out: &mut String) {
    use serde_json::Value as J;
    match j {
        J::Number(n) if n.is_f64() => out.push_str(&json_float(n.as_f64().unwrap_or(0.0))),
        J::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(x, out);
            }
            out.push(']');
        }
        J::Object(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write!(out, "{}:", J::from(k.as_str())).unwrap();
                write_json(x, out);
            }
            out.push('}');
        }
        j => write!(out, "{j}").unwrap(),
    }
}

/// Fails, as Nix 2.35 does, for a string holding NUL bytes, which Nix
/// strings cannot represent.
pub fn check_no_nul(s: &str) -> R<()> {
    if s.contains('\0') {
        return err(format!(
            "input string '{}' cannot be represented as Nix string because it contains null bytes",
            s.replace('\0', "\u{2400}")
        ));
    }
    Ok(())
}

fn convert(j: serde_json::Value) -> R<Value> {
    Ok(match j {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => Value::Int(i),
            (None, Some(u)) => {
                return err(format!(
                    "unsigned json number {u} outside of Nix integer range"
                ));
            }
            _ => Value::Float(n.as_f64().unwrap_or(0.0)),
        },
        serde_json::Value::String(s) => {
            check_no_nul(&s)?;
            Value::str(s)
        }
        serde_json::Value::Array(a) => {
            Value::list(a.into_iter().map(convert).collect::<R<Vec<_>>>()?)
        }
        serde_json::Value::Object(o) => {
            let mut v = Vec::with_capacity(o.len());
            for (k, x) in o {
                check_no_nul(&k)?;
                v.push((Sym::new(&k), convert(x)?));
            }
            Value::attrs(Attrs::from_unsorted(v))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::{fmt_float, is_ident};

    #[test]
    fn identifiers_like_nix() {
        for s in ["or", "x'", "_'12", "foldl'", "true", "a-b"] {
            assert!(is_ident(s), "{s}");
        }
        for s in ["if", "rec", "inherit", "2x", "a.b", "-a", ""] {
            assert!(!is_ident(s), "{s}");
        }
    }

    #[test]
    fn floats_like_printf_g() {
        assert_eq!(fmt_float(0.1), "0.1");
        assert_eq!(fmt_float(1.0), "1");
        assert_eq!(fmt_float(1.23456789), "1.23457");
        assert_eq!(fmt_float(1e20), "1e+20");
        assert_eq!(fmt_float(123456.0), "123456");
        assert_eq!(fmt_float(1234567.0), "1.23457e+06");
        assert_eq!(fmt_float(0.0001), "0.0001");
        assert_eq!(fmt_float(0.00001), "1e-05");
    }

    #[test]
    fn json_floats_like_nlohmann() {
        use super::json_float;
        assert_eq!(json_float(1000.0), "1000.0");
        assert_eq!(json_float(-0.0), "-0.0");
        assert_eq!(json_float(0.1), "0.1");
        assert_eq!(json_float(2.5), "2.5");
        assert_eq!(json_float(1e100), "1e+100");
        assert_eq!(json_float(1e-7), "1e-07");
        assert_eq!(json_float(1.5e-7), "1.5e-07");
        assert_eq!(json_float(0.0001), "0.0001");
        assert_eq!(json_float(123456789.0), "123456789.0");
        assert_eq!(json_float(1e15), "1e+15");
        assert_eq!(json_float(1e14), "100000000000000.0");
        assert_eq!(json_float(1e16), "1e+16");
        assert_eq!(json_float(f64::INFINITY), "null");
        assert_eq!(json_float(f64::NAN), "null");
    }

    /// Found by the `formats` fuzz target: JSON floats must parse to the
    /// nearest double, as with nlohmann/json in Nix, so they survive a
    /// `toJSON`/`fromJSON` round trip.
    #[test]
    fn json_floats_parse_correctly_rounded() {
        use crate::print::{from_json, json_float};
        use crate::value::Value;
        for src in [
            "4444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444444",
            "1111111111111111111111111",
            "660000000000000001420289650",
            "4.4444444444444447e+107",
        ] {
            let Value::Float(f) = from_json(src).unwrap() else {
                panic!("{src} is no float")
            };
            assert_eq!(f, src.parse::<f64>().unwrap(), "{src}");
            let Value::Float(g) = from_json(&json_float(f)).unwrap() else {
                panic!()
            };
            assert_eq!(f.to_bits(), g.to_bits(), "{src}");
        }
    }

    /// Found by the `formats` fuzz target: `toJSON` of values nested more
    /// than 128 levels deep did not parse with `fromJSON`.
    #[test]
    fn deeply_nested_json_parses() {
        // cranix evaluates on a thread with 1 GiB of stack; 8 MiB, a main
        // thread's, is plenty even in a debug build.
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(deeply_nested_json_parses_inner)
            .unwrap()
            .join()
            .unwrap();
    }

    fn deeply_nested_json_parses_inner() {
        use crate::print::{MAX_JSON_DEPTH, from_json};
        let n = MAX_JSON_DEPTH;
        let deep = format!("{}1{}", "[{\"a\":".repeat(n / 2), "}]".repeat(n / 2));
        assert!(from_json(&deep).is_ok());
        let deeper = format!("{}{}", "[".repeat(n + 1), "]".repeat(n + 1));
        assert!(from_json(&deeper).is_err());
        assert!(from_json("[\"[[[[\", \"\\\"{\"]").is_ok());
        assert!(from_json("[1] x").is_err());
    }
}
