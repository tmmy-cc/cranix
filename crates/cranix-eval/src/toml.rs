//! TOML 1.0 parser for `builtins.fromTOML`.
//!
//! Follows Nix 2.35.6 where it differs from the specification's choices:
//! dates and times are rejected, integers outside the 64-bit range are
//! errors, and a string holding NUL cannot be a Nix string, so it is an
//! error too. Nix 2.24 saturated such integers and truncated strings at
//! their first NUL.

use std::collections::BTreeMap;

use crate::error::{R, err};
use crate::value::{Attrs, Sym, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Created as the parent of a table header; may be defined later.
    Implicit,
    /// Defined by a `[header]`.
    Header,
    /// Created by a dotted key; extendable by dotted keys only.
    Dotted,
    /// An inline table or one inside it; immutable once parsed.
    Inline,
}

struct Table {
    map: BTreeMap<String, Node>,
    kind: Kind,
}

enum Node {
    Value(Value),
    Table(Table),
    Array(Vec<Node>),
    /// An array of tables defined by `[[header]]`s.
    Tables(Vec<Table>),
}

impl Table {
    fn new(kind: Kind) -> Table {
        Table {
            map: BTreeMap::new(),
            kind,
        }
    }

    fn seal(&mut self) {
        self.kind = Kind::Inline;
        for n in self.map.values_mut() {
            n.seal();
        }
    }

    fn into_value(self) -> Value {
        let entries = self
            .map
            .into_iter()
            .map(|(k, n)| (Sym::new(&k), n.into_value()))
            .collect();
        Value::attrs(Attrs::from_sorted(entries))
    }
}

impl Node {
    fn seal(&mut self) {
        match self {
            Node::Table(t) => t.seal(),
            Node::Array(a) => a.iter_mut().for_each(Node::seal),
            _ => {}
        }
    }

    fn into_value(self) -> Value {
        match self {
            Node::Value(v) => v,
            Node::Table(t) => t.into_value(),
            Node::Array(a) => Value::list(a.into_iter().map(Node::into_value).collect()),
            Node::Tables(ts) => Value::list(ts.into_iter().map(Table::into_value).collect()),
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    /// Dates and times become `{ _type = "timestamp"; value = …; }`, as
    /// with Nix's `parse-toml-timestamps` experimental feature.
    timestamps: bool,
    /// How many tables and arrays enclose the current value.
    depth: usize,
}

/// How deeply tables and arrays may nest, whether by brackets, dotted keys
/// or table headers.
pub const MAX_TOML_DEPTH: usize = 2048;

pub fn from_toml(src: &str) -> R<Value> {
    from_toml_with(src, false)
}

pub fn from_toml_with(src: &str, timestamps: bool) -> R<Value> {
    let mut p = Parser {
        s: src.as_bytes(),
        i: 0,
        timestamps,
        depth: 0,
    };
    p.document().map_err(|e| {
        // What Nix finds wrong with a document that toml11 has read.
        let read = e.msg.starts_with("input string") || e.msg.starts_with("Dates and times");
        let msg = match read {
            true if e.msg.starts_with("input") => format!("error: {}", e.msg),
            true => e.msg.to_string(),
            false => p.excerpt(&e.msg),
        };
        Box::new(crate::error::EvalError::new(
            crate::error::ErrKind::Other,
            format!("while parsing TOML: {msg}"),
        ))
    })
}

impl Parser<'_> {
    /// `msg` with the line that the parser is at, as toml11 shows it. What
    /// is wrong there follows the message after a line break.
    fn excerpt(&self, msg: &str) -> String {
        let upto = &self.s[..self.i.min(self.s.len())];
        let line = upto.iter().filter(|&&c| c == b'\n').count() + 1;
        let start = upto.iter().rposition(|&c| c == b'\n').map_or(0, |p| p + 1);
        let text = self.s[start..].split(|&c| c == b'\n').next();
        let text = String::from_utf8_lossy(text.unwrap_or_default());
        let (msg, what) = msg.split_once('\n').unwrap_or((msg, "here"));
        let number = line.to_string();
        let (pad, col) = (" ".repeat(number.len()), " ".repeat(upto.len() - start));
        format!(
            "[error] {msg}\n{pad}--> fromTOML\n {pad} |\n {number} | {}\n {pad} | {col}^-- {what}",
            text.trim_end_matches('\r')
        )
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn at(&self, lit: &str) -> bool {
        self.s[self.i..].starts_with(lit.as_bytes())
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: u8, what: &str) -> R<()> {
        if self.eat(c) {
            Ok(())
        } else {
            err(format!("expected {what}"))
        }
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    fn comment(&mut self) {
        if self.peek() == Some(b'#') {
            while !matches!(self.peek(), None | Some(b'\n')) {
                self.i += 1;
            }
        }
    }

    fn newline(&mut self) -> bool {
        if self.at("\r\n") {
            self.i += 2;
            true
        } else {
            self.eat(b'\n')
        }
    }

    /// Whitespace, comments and newlines, as allowed inside arrays.
    fn ws_nl(&mut self) {
        loop {
            self.ws();
            self.comment();
            if !self.newline() {
                return;
            }
        }
    }

    /// The rest of a line after an expression: only a comment may follow.
    fn end_of_line(&mut self) -> R<()> {
        self.ws();
        self.comment();
        if self.peek().is_none() || self.newline() {
            Ok(())
        } else {
            err("expected a newline or the end of the document after an expression")
        }
    }

    fn document(&mut self) -> R<Value> {
        let mut root = Table::new(Kind::Header);
        // Path of the table that key/value pairs currently go into.
        let mut current: Vec<String> = Vec::new();
        loop {
            self.ws_nl();
            match self.peek() {
                None => break,
                Some(b'[') => {
                    let array = self.at("[[");
                    self.i += if array { 2 } else { 1 };
                    self.ws();
                    self.depth = 0;
                    let key = self.key()?;
                    self.enter(key.len())?;
                    self.ws();
                    if array {
                        if !self.at("]]") {
                            return err("expected ']]' to close the array of tables header");
                        }
                        self.i += 2;
                    } else {
                        self.expect(b']', "']' to close the table header")?;
                    }
                    self.end_of_line()?;
                    define_table(&mut root, &key, array)?;
                    current = key;
                }
                Some(_) => {
                    let table = table_at(&mut root, &current);
                    self.key_value(table)?;
                    self.end_of_line()?;
                }
            }
        }
        Ok(root.into_value())
    }

    fn key_value(&mut self, table: &mut Table) -> R<()> {
        let key = self.key()?;
        for k in &key {
            crate::print::check_no_nul(k)?;
        }
        self.ws();
        self.expect(b'=', "'=' after a key")?;
        self.ws();
        // Each part of the key but the last is a table around the value.
        self.enter(key.len() - 1)?;
        let v = self.value()?;
        self.depth -= key.len() - 1;
        insert_dotted(table, &key, v)
    }

    /// Goes `levels` tables or arrays deeper. Bounded like fromJSON, so that
    /// nesting cannot exhaust the stack.
    fn enter(&mut self, levels: usize) -> R<()> {
        if self.depth + levels > MAX_TOML_DEPTH {
            return err(format!(
                "tables and arrays nested deeper than {MAX_TOML_DEPTH} levels"
            ));
        }
        self.depth += levels;
        Ok(())
    }

    /// A possibly dotted key.
    fn key(&mut self) -> R<Vec<String>> {
        let mut parts = vec![self.simple_key()?];
        loop {
            let save = self.i;
            self.ws();
            if self.eat(b'.') {
                self.ws();
                parts.push(self.simple_key()?);
            } else {
                self.i = save;
                return Ok(parts);
            }
        }
    }

    fn simple_key(&mut self) -> R<String> {
        match self.peek() {
            Some(b'"') => {
                self.i += 1;
                self.basic_string()
            }
            Some(b'\'') => {
                self.i += 1;
                self.literal_string()
            }
            _ => {
                let start = self.i;
                while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
                {
                    self.i += 1;
                }
                if start == self.i {
                    return err("expected a key");
                }
                Ok(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
            }
        }
    }

    fn value(&mut self) -> R<Node> {
        if matches!(self.peek(), Some(b'[' | b'{')) {
            self.enter(1)?;
            let v = self.nested();
            self.depth -= 1;
            return v;
        }
        match self.peek() {
            None | Some(b'\n' | b'\r' | b'#') => err("expected a value after '='"),
            Some(b'"') => {
                let s = if self.at("\"\"\"") {
                    self.i += 3;
                    self.ml_basic_string()?
                } else {
                    self.i += 1;
                    self.basic_string()?
                };
                Ok(Node::Value(nix_string(s)?))
            }
            Some(b'\'') => {
                let s = if self.at("'''") {
                    self.i += 3;
                    self.ml_literal_string()?
                } else {
                    self.i += 1;
                    self.literal_string()?
                };
                Ok(Node::Value(nix_string(s)?))
            }
            Some(b't') if self.at("true") => {
                self.i += 4;
                Ok(Node::Value(Value::Bool(true)))
            }
            Some(b'f') if self.at("false") => {
                self.i += 5;
                Ok(Node::Value(Value::Bool(false)))
            }
            Some(_) => self.number(),
        }
    }

    /// An array or an inline table.
    fn nested(&mut self) -> R<Node> {
        match self.peek() {
            Some(b'[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.ws_nl();
                    if self.eat(b']') {
                        break;
                    }
                    items.push(self.value()?);
                    self.ws_nl();
                    if self.eat(b',') {
                        continue;
                    }
                    self.expect(b']', "',' or ']' in an array")?;
                    break;
                }
                Ok(Node::Array(items))
            }
            Some(b'{') => {
                self.i += 1;
                let mut t = Table::new(Kind::Dotted);
                self.ws();
                if !self.eat(b'}') {
                    loop {
                        self.ws();
                        self.key_value(&mut t)?;
                        self.ws();
                        if self.eat(b',') {
                            self.ws();
                            if self.peek() == Some(b'}') {
                                return err("trailing comma in an inline table");
                            }
                            continue;
                        }
                        self.expect(b'}', "',' or '}' in an inline table")?;
                        break;
                    }
                }
                t.seal();
                Ok(Node::Table(t))
            }
            _ => unreachable!("nested() is called on an array or inline table"),
        }
    }

    fn number(&mut self) -> R<Node> {
        let start = self.i;
        if self.is_datetime() {
            if !self.timestamps {
                return err("Dates and times are not supported");
            }
            return Ok(Node::Value(self.datetime()));
        }
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'+' | b'-'))
        {
            // A sign only belongs to the number after an exponent marker.
            if matches!(self.peek(), Some(b'+' | b'-'))
                && self.i > start
                && !matches!(self.s[self.i - 1], b'e' | b'E')
            {
                break;
            }
            self.i += 1;
        }
        let tok = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
        if tok.is_empty() {
            return err("expected a value after '='");
        }
        match parse_number(tok) {
            Ok(v) => Ok(Node::Value(v)),
            Err(Some(msg)) => err(msg),
            Err(None) => err(format!("invalid value '{tok}'")),
        }
    }

    /// Whether a date (`1979-05-27`) or time (`07:32:00`) starts here.
    /// A date, time or date-time, in the form Nix prints it: `T` between
    /// date and time, upper-case `T` and `Z`.
    fn datetime(&mut self) -> Value {
        let start = self.i;
        while let Some(c) = self.peek() {
            let space_sep = c == b' '
                && self.s.get(self.i + 1).is_some_and(u8::is_ascii_digit)
                && self.i - start == 10;
            if c.is_ascii_digit()
                || matches!(c, b'-' | b':' | b'.' | b'+' | b'T' | b't' | b'Z' | b'z')
                || space_sep
            {
                self.i += 1;
            } else {
                break;
            }
        }
        let text: String = std::str::from_utf8(&self.s[start..self.i])
            .unwrap_or("")
            .chars()
            .map(|c| match c {
                ' ' | 't' => 'T',
                'z' => 'Z',
                c => c,
            })
            .collect();
        let text = normalize_datetime(&text);
        Value::attrs(crate::value::Attrs::from_unsorted(vec![
            (crate::value::Sym::new("_type"), Value::str("timestamp")),
            (crate::value::Sym::new("value"), Value::str(text)),
        ]))
    }
}

/// Rewrites a date-time the way Nix's toml11 prints it: fractional seconds
/// cut to nanoseconds, then shown as 3, 6 or 9 digits (milli, micro or
/// nanoseconds) or dropped when zero, and a zero offset written as `Z`.
fn normalize_datetime(text: &str) -> String {
    let Some(dot) = text.find('.') else {
        return zero_offset(text.to_owned());
    };
    let (head, rest) = text.split_at(dot);
    let rest = &rest[1..];
    let n = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (frac, tail) = rest.split_at(n);
    let mut digits: String = frac.chars().take(9).collect();
    while digits.len() < 9 {
        digits.push('0');
    }
    while !digits.is_empty() && digits.ends_with("000") {
        digits.truncate(digits.len() - 3);
    }
    let mut out = head.to_owned();
    if !digits.is_empty() {
        out.push('.');
        out.push_str(&digits);
    }
    out.push_str(tail);
    zero_offset(out)
}

fn zero_offset(mut text: String) -> String {
    if text.ends_with("+00:00") || text.ends_with("-00:00") {
        text.truncate(text.len() - 6);
        text.push('Z');
    }
    text
}

impl Parser<'_> {
    fn is_datetime(&self) -> bool {
        let rest = &self.s[self.i..];
        let digits = |n: usize| rest.len() > n && rest[..n].iter().all(u8::is_ascii_digit);
        (digits(4) && rest[4] == b'-') || (digits(2) && rest[2] == b':')
    }

    fn basic_string(&mut self) -> R<String> {
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None | Some(b'\n') => return err("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(utf8(out));
                }
                Some(b'\\') => {
                    self.i += 1;
                    self.escape(&mut out)?;
                }
                Some(c) => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }

    fn escape(&mut self, out: &mut Vec<u8>) -> R<()> {
        let Some(c) = self.peek() else {
            return err("unterminated string");
        };
        self.i += 1;
        let simple = match c {
            b'b' => Some(b'\x08'),
            b't' => Some(b'\t'),
            b'n' => Some(b'\n'),
            b'f' => Some(b'\x0c'),
            b'r' => Some(b'\r'),
            b'"' => Some(b'"'),
            b'\\' => Some(b'\\'),
            _ => None,
        };
        if let Some(b) = simple {
            out.push(b);
            return Ok(());
        }
        let n = match c {
            b'u' => 4,
            b'U' => 8,
            c => return err(format!("invalid escape sequence '\\{}'", c as char)),
        };
        let hex = self
            .s
            .get(self.i..self.i + n)
            .and_then(|h| std::str::from_utf8(h).ok());
        let ch = hex
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .and_then(char::from_u32);
        let Some(ch) = ch else {
            return err("invalid unicode escape");
        };
        self.i += n;
        let mut buf = [0; 4];
        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        Ok(())
    }

    fn ml_basic_string(&mut self) -> R<String> {
        self.newline();
        let mut out = Vec::new();
        loop {
            if self.at("\"\"\"") {
                return Ok(utf8(self.close_ml(b'"', out)));
            }
            match self.peek() {
                None => return err("unterminated multi-line string"),
                Some(b'\\') => {
                    self.i += 1;
                    // A backslash at the end of a line trims the line break
                    // and the whitespace that follows.
                    let save = self.i;
                    self.ws();
                    if self.newline() {
                        loop {
                            self.ws();
                            if !self.newline() {
                                break;
                            }
                        }
                    } else {
                        self.i = save;
                        self.escape(&mut out)?;
                    }
                }
                Some(c) => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }

    fn literal_string(&mut self) -> R<String> {
        let start = self.i;
        loop {
            match self.peek() {
                None | Some(b'\n') => return err("unterminated string"),
                Some(b'\'') => {
                    self.i += 1;
                    return Ok(utf8(self.s[start..self.i - 1].to_vec()));
                }
                Some(_) => self.i += 1,
            }
        }
    }

    fn ml_literal_string(&mut self) -> R<String> {
        self.newline();
        let mut out = Vec::new();
        loop {
            if self.at("'''") {
                return Ok(utf8(self.close_ml(b'\'', out)));
            }
            match self.peek() {
                None => return err("unterminated multi-line string"),
                Some(c) => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }

    /// Consumes the closing delimiter of a multi-line string. Up to two
    /// quotes directly before it belong to the content.
    fn close_ml(&mut self, q: u8, mut out: Vec<u8>) -> Vec<u8> {
        let mut n = 0;
        while self.peek() == Some(q) && n < 5 {
            self.i += 1;
            n += 1;
        }
        out.extend(std::iter::repeat_n(q, n - 3));
        out
    }
}

fn utf8(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// A Nix string; since Nix 2.35 one holding a NUL character is an error.
fn nix_string(s: String) -> R<Value> {
    crate::print::check_no_nul(&s)?;
    Ok(Value::str(s))
}

/// Digits with single underscores between them.
fn digits(s: &str, ok: impl Fn(u8) -> bool) -> Option<String> {
    let b = s.as_bytes();
    if b.is_empty() || b[0] == b'_' || b[b.len() - 1] == b'_' || s.contains("__") {
        return None;
    }
    b.iter()
        .all(|&c| c == b'_' || ok(c))
        .then(|| s.replace('_', ""))
}

/// A number, or why it is not one: `Some` for an integer out of the
/// range of Nix integers, which Nix 2.35 rejects.
fn parse_number(tok: &str) -> Result<Value, Option<String>> {
    let too_large = || {
        Some(
            "toml::parse_dec_integer: too large integer: current max digits = 2^63\nmust be < 2^63"
                .to_string(),
        )
    };
    let (sign, body) = match tok.as_bytes()[0] {
        b'+' => ("", &tok[1..]),
        b'-' => ("-", &tok[1..]),
        _ => ("", tok),
    };
    match body {
        "inf" => {
            return Ok(Value::Float(if sign == "-" {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            }));
        }
        "nan" => return Ok(Value::Float(f64::NAN)),
        _ => {}
    }
    for (prefix, radix) in [("0x", 16), ("0o", 8), ("0b", 2)] {
        if let Some(d) = tok.strip_prefix(prefix) {
            let d = digits(d, |c| (c as char).is_digit(radix)).ok_or(None)?;
            let n = u64::from_str_radix(&d, radix).map_err(|_| too_large())?;
            return i64::try_from(n).map(Value::Int).map_err(|_| too_large());
        }
    }
    let no_leading_zero = |d: &str| !(d.len() > 1 && d.starts_with('0'));
    let (mantissa, exp) = match body.find(['e', 'E']) {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    let (int, frac) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    let int = digits(int, |c| c.is_ascii_digit())
        .filter(|d| no_leading_zero(d))
        .ok_or(None)?;
    if frac.is_none() && exp.is_none() {
        return format!("{sign}{int}")
            .parse::<i64>()
            .map(Value::Int)
            .map_err(|_| too_large());
    }
    let mut f = format!("{sign}{int}");
    if let Some(frac) = frac {
        f.push('.');
        f.push_str(&digits(frac, |c| c.is_ascii_digit()).ok_or(None)?);
    }
    if let Some(exp) = exp {
        let (esign, e) = match exp.as_bytes().first() {
            Some(b'+') => ("", &exp[1..]),
            Some(b'-') => ("-", &exp[1..]),
            _ => ("", exp),
        };
        f.push('e');
        f.push_str(esign);
        f.push_str(&digits(e, |c| c.is_ascii_digit()).ok_or(None)?);
    }
    f.parse::<f64>().map(Value::Float).map_err(|_| None)
}

/// Descends to the table at `path`, entering the last table of arrays
/// of tables. The path was validated when its header was defined.
fn table_at<'t>(mut t: &'t mut Table, path: &[String]) -> &'t mut Table {
    for k in path {
        t = match t.map.get_mut(k) {
            Some(Node::Table(sub)) => sub,
            Some(Node::Tables(ts)) => ts.last_mut().unwrap(),
            _ => unreachable!("table header path not defined"),
        };
    }
    t
}

fn define_table(root: &mut Table, key: &[String], array: bool) -> R<()> {
    let (last, parents) = key.split_last().unwrap();
    let mut t = root;
    for k in parents {
        let n = t
            .map
            .entry(k.clone())
            .or_insert_with(|| Node::Table(Table::new(Kind::Implicit)));
        t = match n {
            Node::Table(sub) if sub.kind != Kind::Inline => sub,
            Node::Tables(ts) => ts.last_mut().unwrap(),
            _ => return err(format!("key '{k}' is already defined and is not a table")),
        };
    }
    match (t.map.get_mut(last), array) {
        (None, false) => {
            t.map
                .insert(last.clone(), Node::Table(Table::new(Kind::Header)));
        }
        (None, true) => {
            t.map
                .insert(last.clone(), Node::Tables(vec![Table::new(Kind::Header)]));
        }
        (Some(Node::Table(sub)), false) if sub.kind == Kind::Implicit => sub.kind = Kind::Header,
        (Some(Node::Tables(ts)), true) => ts.push(Table::new(Kind::Header)),
        _ => return err(format!("table '{}' is already defined", key.join("."))),
    }
    Ok(())
}

fn insert_dotted(t: &mut Table, key: &[String], v: Node) -> R<()> {
    let (last, parents) = key.split_last().unwrap();
    let mut t = t;
    for k in parents {
        let n = t
            .map
            .entry(k.clone())
            .or_insert_with(|| Node::Table(Table::new(Kind::Dotted)));
        t = match n {
            Node::Table(sub) if sub.kind == Kind::Dotted => sub,
            _ => {
                return err(format!(
                    "key '{k}' is already defined and cannot be extended with dotted keys"
                ));
            }
        };
    }
    if t.map.contains_key(last) {
        return err(format!("key '{}' is already defined", key.join(".")));
    }
    t.map.insert(last.clone(), v);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_TOML_DEPTH, from_toml};

    #[test]
    fn deeply_nested_toml_is_bounded() {
        // 8 MiB, the size of a main thread's stack, is plenty for the bound.
        std::thread::Builder::new()
            .stack_size(8 << 20)
            .spawn(deeply_nested_toml_is_bounded_inner)
            .unwrap()
            .join()
            .unwrap();
    }

    fn deeply_nested_toml_is_bounded_inner() {
        let n = MAX_TOML_DEPTH;
        let deep = format!("a = {}1{}", "[{ b = ".repeat(n / 2), " }]".repeat(n / 2));
        assert!(from_toml(&deep).is_ok());
        // The fuzzer's crash: unclosed arrays far deeper than the bound.
        let deeper = format!("1={}", "[".repeat(13145));
        assert!(from_toml(&deeper).is_err());

        // Dotted keys and table headers nest without brackets.
        let dotted = |n: usize| vec!["a"; n].join(".");
        assert!(from_toml(&format!("{} = 1", dotted(n + 1))).is_ok());
        assert!(from_toml(&format!("{} = 1", dotted(n + 2))).is_err());
        assert!(from_toml(&format!("{} = 1", dotted(22000))).is_err());
        assert!(from_toml(&format!("[{}]", dotted(n))).is_ok());
        assert!(from_toml(&format!("[{}]", dotted(n + 1))).is_err());
        assert!(from_toml(&format!("[[{}]]", dotted(22000))).is_err());
        // The bound covers all three together.
        let half = dotted(n / 2);
        assert!(from_toml(&format!("[{half}]\n{half} = [1]")).is_ok());
        assert!(from_toml(&format!("[{half}]\n{half} = [[1]]")).is_err());
        // A header starts at the root again.
        assert!(from_toml(&format!("[{half}]\n[{}]\nb = 1", dotted(n))).is_ok());
    }
}

#[cfg(test)]
mod timestamp_tests {
    use super::normalize_datetime;

    // Issue #67: Nix prints fractional seconds as 3, 6 or 9 digits.
    #[test]
    fn fractional_seconds_follow_nix() {
        for (input, want) in [
            ("07:32:00.5", "07:32:00.500"),
            ("07:32:00.1234", "07:32:00.123400"),
            ("07:32:00.1234567", "07:32:00.123456700"),
            ("07:32:00.1234567891", "07:32:00.123456789"),
            ("07:32:00.000", "07:32:00"),
            ("1979-05-27T07:32:00.123456Z", "1979-05-27T07:32:00.123456Z"),
            (
                "1979-05-27T07:32:00.0001-07:30",
                "1979-05-27T07:32:00.000100-07:30",
            ),
        ] {
            assert_eq!(normalize_datetime(input), want, "{input}");
        }
    }

    // Issue #67: Nix prints a zero offset as `Z`.
    #[test]
    fn zero_offset_is_z() {
        assert_eq!(
            normalize_datetime("1979-05-27T07:32:00+00:00"),
            "1979-05-27T07:32:00Z"
        );
        assert_eq!(
            normalize_datetime("1979-05-27T07:32:00.5-00:00"),
            "1979-05-27T07:32:00.500Z"
        );
        assert_eq!(
            normalize_datetime("1979-05-27T07:32:00+01:00"),
            "1979-05-27T07:32:00+01:00"
        );
    }
}
