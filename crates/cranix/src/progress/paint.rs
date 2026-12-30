//! Colours of messages and the width of text on a terminal.

use std::iter::Peekable;
use std::str::Chars;

use cranix_store::activity::lvl;

pub const BOLD: &str = "1";
pub const FAINT: &str = "2";
pub const RED: &str = "31;1";
pub const GREEN: &str = "32;1";
pub const YELLOW: &str = "33;1";
pub const BLUE: &str = "34;1";
pub const MAGENTA: &str = "35;1";

/// `s` in the colour `code`.
pub fn paint(code: &str, s: &str) -> String {
    format!("\x1b[{code}m{s}\x1b[0m")
}

/// The columns `c` takes in a terminal.
fn columns(c: char) -> usize {
    match c as u32 {
        0..0x20 | 0x7f..0xa0 => 0,
        // Marks that combine with the character before, and joiners.
        0x300..=0x36f | 0x200b..=0x200f | 0x20d0..=0x20ff | 0xfe00..=0xfe0f | 0xfeff => 0,
        0x1100..=0x115f
        | 0x231a..=0x231b
        | 0x23e9..=0x23ec
        | 0x23f0
        | 0x23f3
        | 0x2705
        | 0x274c
        | 0x2e80..=0x303e
        | 0x3041..=0xa4cf
        | 0xac00..=0xd7a3
        | 0xf900..=0xfaff
        | 0xfe30..=0xfe6f
        | 0xff00..=0xff60
        | 0xffe0..=0xffe6
        | 0x1f300..=0x1f64f
        | 0x1f680..=0x1f6ff
        | 0x1f900..=0x1f9ff
        | 0x20000..=0x3fffd => 2,
        _ => 1,
    }
}

/// The columns that `s` takes, without its escape sequences.
pub fn width(s: &str) -> usize {
    plain(s).chars().map(columns).sum()
}

/// An escape sequence after its `ESC`, and whether it sets a colour or style.
fn escape(rest: &mut Peekable<Chars>) -> (String, bool) {
    let mut seq = String::from('\x1b');
    let mut take = |rest: &mut Peekable<Chars>, ok: &dyn Fn(char) -> bool| {
        let c = rest.next_if(|c| ok(*c));
        seq.extend(c);
        c
    };
    match rest.peek() {
        Some('[') => {
            take(rest, &|_| true);
            while take(rest, &|c| ('\x20'..='\x3f').contains(&c)).is_some() {}
            let last = take(rest, &|c| ('\x40'..='\x7e').contains(&c));
            (seq, last == Some('m'))
        }
        // A command for the terminal, such as a link, ends with BEL or ESC \.
        Some(']') => {
            while take(rest, &|c| c != '\x07' && c != '\x1b').is_some() {}
            if take(rest, &|_| true) == Some('\x1b') {
                take(rest, &|c| c == '\\');
            }
            (seq, false)
        }
        _ => {
            take(rest, &|c| ('\x40'..='\x5f').contains(&c));
            (seq, false)
        }
    }
}

/// `s` as it may be shown: without the escape sequences that do more than
/// set colours, or without any of them unless `color` is set, with spaces
/// for tabs, and cut after `limit` columns.
pub fn clean(s: &str, color: bool, limit: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    let mut rest = s.chars().peekable();
    while let Some(c) = rest.next() {
        match c {
            '\x1b' => {
                let (seq, is_style) = escape(&mut rest);
                if color && is_style {
                    out.push_str(&seq);
                }
            }
            '\t' => loop {
                if used == limit {
                    return out;
                }
                out.push(' ');
                used += 1;
                if used % 8 == 0 {
                    break;
                }
            },
            '\n' => {
                out.push(c);
                used = 0;
            }
            // Terminals ignore it, and Nix prints it.
            '\0' => out.push(c),
            // Some move the cursor, and one begins a sequence.
            c if c.is_control() => {}
            _ => {
                used += columns(c);
                if used > limit {
                    return out;
                }
                out.push(c);
            }
        }
    }
    out
}

/// `s` without colours and other escape sequences.
pub fn plain(s: &str) -> String {
    clean(s, false, usize::MAX)
}

/// `s` on one line in at most `limit` columns, with an ellipsis where it was
/// cut.
pub fn fit(s: &str, limit: usize) -> String {
    let s = &clean(&s.replace('\n', " "), true, usize::MAX);
    if width(s) <= limit {
        return s.to_string();
    }
    let reset = if s.contains('\x1b') { "\x1b[0m" } else { "" };
    format!("{}…{reset}", clean(s, true, limit.saturating_sub(1)))
}

/// The text of a message of `level` in Nix's colours: what kind it is, and
/// of an error the names in quotes. A text with colours stays as it is.
pub fn message(level: u64, text: &str) -> String {
    if text.contains('\x1b') {
        return text.to_string();
    }
    let kinds: &[(&str, &str)] = match level {
        lvl::ERROR => &[("error:", RED), ("error (ignored):", RED)],
        lvl::WARN => &[("evaluation warning:", MAGENTA), ("warning:", MAGENTA)],
        _ => &[],
    };
    let Some((kind, color)) = kinds.iter().find(|(k, _)| text.starts_with(k)) else {
        return text.to_string();
    };
    let rest = &text[kind.len()..];
    let kind = paint(color, kind);
    match level {
        lvl::ERROR => format!("{kind}{}", error(rest)),
        _ => format!("{kind}{rest}"),
    }
}

/// The colours in the text of an error, after its `error:`.
fn error(text: &str) -> String {
    let mut out = String::new();
    // What the lines below belong to: outputs, the log or its command.
    let mut part = "";
    for (n, line) in text.split('\n').enumerate() {
        if n > 0 {
            out.push('\n');
        }
        let start = line.len() - line.trim_start().len();
        let (space, words) = line.split_at(start);
        out.push_str(space);
        if let Some(why) = words.strip_prefix("Reason: ") {
            let (why, dot) = why.strip_suffix('.').map_or((why, ""), |w| (w, "."));
            out.push_str(&format!("Reason: {}{dot}", paint(RED, why)));
        } else if words.starts_with("> ") || words.starts_with("Try '") {
            out.push_str(words);
        } else if words == "Output paths:" || words == "For full logs, run:" {
            part = words;
            out.push_str(words);
        } else if words.starts_with("Did you mean ") {
            out.push_str(&cranix_eval::error::paint_hint(words));
        } else if words.starts_with("error:") {
            out.push_str(&message(lvl::ERROR, words));
        } else if part == "Output paths:" && words.starts_with('/') {
            out.push_str(&paint(MAGENTA, words));
        } else if part == "For full logs, run:" && !words.is_empty() {
            out.push_str(&paint(BOLD, words));
        } else {
            out.push_str(&names(words));
        }
    }
    out
}

/// The names in a line of an error. Nix paints a list of them, and a path in
/// double quotes, as a whole.
fn names(line: &str) -> String {
    let list = line
        .strip_prefix("build of ")
        .and_then(|l| l.strip_suffix(" failed"));
    if let Some(list) = list.filter(|l| l.starts_with('\'')) {
        return format!("build of {} failed", paint(MAGENTA, list));
    }
    let start = line.find("\"/");
    let end = start.and_then(|s| line[s + 1..].find('"').map(|e| s + e + 2));
    match (start, end) {
        (Some(s), Some(e)) => {
            let quoted = cranix_eval::error::paint_quoted;
            let (before, after) = (quoted(&line[..s]), quoted(&line[e..]));
            format!("{before}{}{after}", paint(MAGENTA, &line[s..e]))
        }
        _ => cranix_eval::error::paint_quoted(line),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_by_columns() {
        assert_eq!(clean("a\tb", true, 80), "a       b");
        assert_eq!(clean("a\tb", true, 4), "a   ");
        assert_eq!(clean("\x1b[31mred\x1b[0m\x1b[2J!", true, 2), "\x1b[31mre");
        assert_eq!(
            plain("\x1b[31mred\x1b[0m\x1b[2J \x1b]8;;http://x\x1b\\link\r"),
            "red link"
        );
        assert_eq!(clean("日本語", true, 4), "日本");
        assert_eq!(width("⏳ 1s"), 5);
        assert_eq!(fit("abcdef", 4), "abc…");
        assert_eq!(fit("abcd", 4), "abcd");
        assert_eq!(fit("a\x1b[5Ab\x0b\u{9b}2Jc\nd", 9), "ab2Jc d");
    }

    #[test]
    fn messages_have_colours() {
        assert_eq!(
            message(lvl::ERROR, "error: path 'x' isn't valid"),
            "\x1b[31;1merror:\x1b[0m path '\x1b[35;1mx\x1b[0m' isn't valid"
        );
        assert_eq!(
            message(lvl::WARN, "warning: 'x' is old"),
            "\x1b[35;1mwarning:\x1b[0m 'x' is old"
        );
        let failed = "error: Cannot build 'd'.\n       Reason: builder failed.\n       Output paths:\n         /o\n       Last 1 log lines:\n       > it's 'x'\n       For full logs, run:\n         nix log d";
        assert_eq!(
            message(lvl::ERROR, failed),
            "\x1b[31;1merror:\x1b[0m Cannot build '\x1b[35;1md\x1b[0m'.\n       Reason: \x1b[31;1mbuilder failed\x1b[0m.\n       Output paths:\n         \x1b[35;1m/o\x1b[0m\n       Last 1 log lines:\n       > it's 'x'\n       For full logs, run:\n         \x1b[1mnix log d\x1b[0m"
        );
    }
}
