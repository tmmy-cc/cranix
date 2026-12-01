//! Rendering values as Nix syntax and JSON, and parsing JSON.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::rc::Rc;

use crate::eval::{CoerceOpts, Eval, R, err};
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

/// Prints a value in Nix syntax, as `nix-instantiate --eval` does. With
/// `strict`, nested values are forced; otherwise unevaluated parts print as
/// `«thunk»`. A set or list printed before prints as `«repeated»`; the
/// value itself is a copy for Nix, so its own first nested occurrence still
/// prints.
pub fn print_value(ev: &Eval, v: &Value, strict: bool) -> R<String> {
    let mut out = String::new();
    let mut seen = HashSet::new();
    print_inner(ev, v, strict, &mut out, &mut seen, true)?;
    Ok(out)
}

fn print_inner(
    ev: &Eval,
    v: &Value,
    strict: bool,
    out: &mut String,
    seen: &mut HashSet<usize>,
    top: bool,
) -> R<()> {
    // A value is repeated when the same slot, a thunk here, comes again,
    // as Nix compares the addresses of its values.
    let slot = match v {
        Value::Thunk(t) => Some(Rc::as_ptr(t) as usize),
        _ => None,
    };
    let v = if strict {
        ev.force(v)?
    } else {
        match v {
            Value::Thunk(t) => match t.peek() {
                Some(v) => v,
                _ => {
                    out.push_str("«thunk»");
                    return Ok(());
                }
            },
            v => v.clone(),
        }
    };
    match &v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => write!(out, "{n}").unwrap(),
        Value::Float(f) => out.push_str(&fmt_float(*f)),
        Value::Str(s) => nix_string(&s.s, out),
        Value::Path(p) => out.push_str(p),
        Value::Lambda(_) => out.push_str("<LAMBDA>"),
        Value::PrimOp(p) if p.args.is_empty() => out.push_str("<PRIMOP>"),
        Value::PrimOp(_) => out.push_str("<PRIMOP-APP>"),
        Value::Thunk(_) => out.push_str("«thunk»"),
        Value::List(l) => {
            let id = slot.unwrap_or(Rc::as_ptr(l) as usize);
            // Empty lists and sets print as themselves every time.
            if !top && !l.is_empty() && !seen.insert(id) {
                out.push_str("«repeated»");
                return Ok(());
            }
            out.push('[');
            for x in l.iter() {
                out.push(' ');
                print_inner(ev, x, strict, out, seen, false)?;
            }
            out.push_str(" ]");
        }
        Value::Attrs(a) => {
            if ev.is_derivation(a)?
                && let Some(p) = a.get(&ev.syms.drv_path)
            {
                let p = ev.force_str(p)?;
                write!(out, "«derivation {}»", p.s).unwrap();
                return Ok(());
            }
            let id = slot.unwrap_or(Rc::as_ptr(a) as usize);
            if !top && !a.is_empty() && !seen.insert(id) {
                out.push_str("«repeated»");
                return Ok(());
            }
            out.push('{');
            for (k, x) in a.iter() {
                out.push(' ');
                if is_ident(k.as_str()) {
                    out.push_str(k.as_str());
                } else {
                    nix_string(k.as_str(), out);
                }
                out.push_str(" = ");
                print_inner(ev, x, strict, out, seen, false)?;
                out.push(';');
            }
            out.push_str(" }");
        }
    }
    Ok(())
}

pub fn json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32).unwrap(),
            c => out.push(c),
        }
    }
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

/// `builtins.toJSON`; path values are copied to the store.
pub fn to_json(ev: &Eval, v: &Value, out: &mut String, ctx: &mut Context) -> R<()> {
    let v = ev.force(v)?;
    match &v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => write!(out, "{n}").unwrap(),
        Value::Float(f) => out.push_str(&json_float(*f)),
        Value::Str(s) => {
            ctx.extend(s.ctx.iter().cloned());
            json_string(&s.s, out);
        }
        Value::Path(_) => {
            let s = ev.coerce_to_string(
                &v,
                &CoerceOpts {
                    more: false,
                    copy: true,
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
                to_json(ev, x, out, ctx)?;
            }
            out.push(']');
        }
        Value::Attrs(a) => {
            if a.get(&ev.syms.to_string).is_some() {
                let s = ev.coerce_to_string(
                    &v,
                    &CoerceOpts {
                        more: false,
                        copy: true,
                    },
                    ctx,
                )?;
                json_string(&s, out);
                return Ok(());
            }
            if let Some(p) = a.get(&ev.syms.out_path) {
                return to_json(ev, p, out, ctx);
            }
            out.push('{');
            for (i, (k, x)) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                json_string(k.as_str(), out);
                out.push(':');
                to_json(ev, x, out, ctx).map_err(|mut e| {
                    e.trace.push(format!("while evaluating attribute '{k}'"));
                    e
                })?;
            }
            out.push('}');
        }
        v => return err(format!("cannot convert {} to JSON", v.describe())),
    }
    Ok(())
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
        .or_else(|e| err(format!("invalid JSON: {e}")))?;
    Ok(convert(j))
}

fn convert(j: serde_json::Value) -> Value {
    match j {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::Int(i),
            None => Value::Float(n.as_f64().unwrap_or(0.0)),
        },
        serde_json::Value::String(s) => Value::str(s),
        serde_json::Value::Array(a) => Value::list(a.into_iter().map(convert).collect()),
        serde_json::Value::Object(o) => Value::attrs(Attrs::from_unsorted(
            o.into_iter()
                .map(|(k, v)| (Sym::new(&k), convert(v)))
                .collect(),
        )),
    }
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
