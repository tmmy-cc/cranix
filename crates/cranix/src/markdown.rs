//! Markdown as text for a terminal, laid out the way `nix repl` shows the
//! documentation of builtins and functions.

use std::collections::HashMap;

/// The narrowest text, and its width when the output is no terminal.
const MIN_WIDTH: usize = 60;

const RULE: usize = 20;

/// The colours and weights of the parts, as the numbers of `ESC [ … m`.
mod style {
    pub const PLAIN: &str = "";
    pub const EMPHASIS: &str = "3";
    pub const STRONG: &str = "1";
    pub const BOTH: &str = "1;3";
    pub const CODE: &str = "1;94";
    pub const CODE_TEXT: &str = "1";
    pub const LINK: &str = "1;93";
    pub const URL: &str = "4;32";
    pub const TITLE: &str = "1;91";
    pub const HEADING: &str = "1;36";
    pub const MARGIN: &str = "93";
    pub const RULE: &str = "37";
}

#[derive(Debug, PartialEq)]
enum Block {
    Paragraph(String),
    Heading(usize, String),
    Code(Vec<String>),
    Html(Vec<String>),
    Quote(Vec<Block>),
    /// The items, the number of the first if they are numbered, and whether
    /// blank lines separate them.
    List(Vec<Vec<Block>>, Option<usize>, bool),
    Rule,
}

/// A piece of text in one style.
type Span = (String, &'static str);

pub struct Options {
    /// The columns to fill.
    pub width: usize,
    pub color: bool,
    /// Whether `[text]` is a reference whose definition is left out, so that
    /// it shows without its brackets.
    pub bare_references: bool,
}

impl Options {
    /// For the terminal that standard output is, or for a file.
    pub fn for_stdout(bare_references: bool) -> Options {
        use std::io::IsTerminal;
        Self::on(1, std::io::stdout().is_terminal(), bare_references)
    }

    /// The same for standard error.
    pub fn for_stderr() -> Options {
        use std::io::IsTerminal;
        Self::on(2, std::io::stderr().is_terminal(), false)
    }

    fn on(fd: i32, terminal: bool, bare_references: bool) -> Options {
        let columns = match terminal {
            true => crate::lineedit::columns(fd).unwrap_or(0),
            false => 0,
        };
        Options {
            width: columns.saturating_sub(5).max(MIN_WIDTH),
            color: terminal && !crate::no_color(),
            bare_references,
        }
    }
}

/// Lays out `text`.
pub fn render(text: &str, options: &Options) -> String {
    let mut refs = HashMap::new();
    let lines = take_definitions(text, &mut refs);
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let renderer = Renderer { options, refs };
    let out = renderer.blocks(&parse(&lines, false), options.width);
    let lines: Vec<String> = out.into_iter().map(Option::unwrap_or_default).collect();
    lines.join("\n").trim().to_string()
}

/// The lines of `text` without the `[name]: url` definitions, which go to
/// `refs`.
fn take_definitions(text: &str, refs: &mut HashMap<String, String>) -> Vec<String> {
    let mut fenced = false;
    let mut lines = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("```") {
            fenced = !fenced;
        }
        let definition = t
            .strip_prefix('[')
            .and_then(|t| t.split_once("]:"))
            .filter(|(name, url)| !fenced && !name.contains(']') && !url.trim().is_empty());
        match definition {
            Some((name, url)) => {
                refs.insert(name.to_lowercase(), url.trim().to_string());
            }
            None => lines.push(line.to_string()),
        }
    }
    lines
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// The number of an item (0 for a bullet), and where its text starts.
fn item_start(line: &str) -> Option<(Option<usize>, usize)> {
    let indent = indent_of(line);
    let t = &line[indent..];
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    let (number, marker) = match t.as_bytes() {
        [b'-' | b'*' | b'+', b' ', ..] => (None, 1),
        [.., _] if digits > 0 && t[digits..].starts_with(". ") => {
            (Some(t[..digits].parse().ok()?), digits + 1)
        }
        _ => return None,
    };
    let rest = &t[marker..];
    Some((number, indent + marker + indent_of(rest).min(4)))
}

fn is_rule(line: &str) -> bool {
    let t: String = line.split_whitespace().collect();
    t.len() >= 3 && ["-", "*", "_"].iter().any(|c| t.replace(c, "").is_empty())
}

fn heading(line: &str) -> Option<(usize, &str)> {
    let level = line.bytes().take_while(|c| *c == b'#').count();
    let text = line[level..].strip_prefix(' ')?;
    (1..=6).contains(&level).then_some((level, text.trim()))
}

/// The blocks of `lines`. In an item a list follows a paragraph without a
/// blank line, elsewhere it continues the paragraph.
fn parse(lines: &[&str], in_item: bool) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    let mut i = 0;
    // Whether the last block is a paragraph that the next line continues.
    let mut open = false;
    while i < lines.len() {
        let line = lines[i];
        let t = line.trim_start();
        if t.is_empty() {
            open = false;
            i += 1;
            continue;
        }
        if open && indent_of(line) >= 4 {
            // Too far in to start a block.
            if let Some(Block::Paragraph(p)) = out.last_mut() {
                p.push('\n');
                p.push_str(t);
            }
            i += 1;
            continue;
        }
        if t.starts_with("```") {
            let indent = indent_of(line);
            let end = lines[i + 1..]
                .iter()
                .position(|l| l.trim_start().starts_with("```"))
                .map_or(lines.len(), |n| i + 1 + n);
            let code = lines[i + 1..end].iter();
            out.push(Block::Code(
                code.map(|l| l[indent_of(l).min(indent)..].to_string())
                    .collect(),
            ));
            i = end + 1;
        } else if let Some(text) = t.strip_prefix('>') {
            let mut quoted = vec![text.strip_prefix(' ').unwrap_or(text)];
            i += 1;
            while let Some(l) = lines.get(i).filter(|l| !l.trim().is_empty()) {
                let l = l.trim_start();
                let l = l.strip_prefix('>').unwrap_or(l);
                quoted.push(l.strip_prefix(' ').unwrap_or(l));
                i += 1;
            }
            out.push(Block::Quote(parse(&quoted, false)));
        } else if !open && indent_of(line) >= 4 {
            let end = lines[i..]
                .iter()
                .position(|l| !l.trim().is_empty() && indent_of(l) < 4)
                .map_or(lines.len(), |n| i + n);
            let mut code: Vec<String> = lines[i..end]
                .iter()
                .map(|l| l.get(4..).unwrap_or_default().to_string())
                .collect();
            while code.last().is_some_and(|l| l.trim().is_empty()) {
                code.pop();
            }
            out.push(Block::Code(code));
            i = end;
        } else if let Some((level, text)) = heading(line) {
            out.push(Block::Heading(level, text.to_string()));
            i += 1;
        } else if is_rule(line) {
            out.push(Block::Rule);
            i += 1;
        } else if let Some((first, _)) = item_start(line).filter(|_| in_item || !open) {
            let (items, loose, end) = parse_items(lines, i, first.is_some());
            out.push(Block::List(items, first, loose));
            i = end;
        } else if !open && t.starts_with("<!--") {
            let end = lines[i..]
                .iter()
                .position(|l| l.contains("-->"))
                .map_or(lines.len(), |n| i + n + 1);
            out.push(Block::Html(
                lines[i..end].iter().map(|l| l.to_string()).collect(),
            ));
            i = end;
        } else {
            match out.last_mut() {
                Some(Block::Paragraph(p)) if open => {
                    p.push('\n');
                    p.push_str(t);
                }
                _ => out.push(Block::Paragraph(t.to_string())),
            }
            open = true;
            i += 1;
            continue;
        }
        open = false;
    }
    out
}

/// The items of the list that starts at line `i`, whether blank lines
/// separate them, and the line after the list.
fn parse_items(lines: &[&str], mut i: usize, numbered: bool) -> (Vec<Vec<Block>>, bool, usize) {
    let base = indent_of(lines[i]);
    let mut items = Vec::new();
    let mut loose = false;
    while let Some((number, text)) = lines.get(i).and_then(|l| item_start(l)) {
        let indent = indent_of(lines[i]);
        if number.is_some() != numbered || indent < base || is_rule(lines[i]) {
            break;
        }
        let mut item = vec![&lines[i][text..]];
        i += 1;
        let mut blank = false;
        while let Some(l) = lines.get(i) {
            if l.trim().is_empty() {
                blank = true;
                item.push("");
            } else if indent_of(l) > indent
                || blank && indent > 0 && indent_of(l) == indent && item_start(l).is_none()
            {
                // A blank line inside the item separates its blocks.
                loose |= blank;
                blank = false;
                item.push(&l[indent_of(l).min(text)..]);
            } else if blank || item_start(l).is_some() || l.trim_start().starts_with('>') {
                break;
            } else {
                item.push(l.trim_start());
            }
            i += 1;
        }
        loose |= blank
            && (lines.get(i).and_then(|l| item_start(l)))
                .is_some_and(|(n, _)| n.is_some() == numbered);
        items.push(parse(&item, true));
    }
    (items, loose, i)
}

struct Renderer<'a> {
    options: &'a Options,
    refs: HashMap<String, String>,
}

/// Lines, `None` for a blank one that takes no margin.
type Lines = Vec<Option<String>>;

impl Renderer<'_> {
    fn paint(&self, text: &str, style: &str) -> String {
        match self.options.color && !style.is_empty() && !text.is_empty() {
            true => format!("\x1b[{style}m{text}\x1b[0m"),
            false => text.to_string(),
        }
    }

    fn blocks(&self, blocks: &[Block], width: usize) -> Lines {
        let mut out = Vec::new();
        for (n, b) in blocks.iter().enumerate() {
            if n > 0 {
                out.push(Some(String::new()));
            }
            out.extend(self.block(b, width));
        }
        out
    }

    /// `lines` with `first` in front of the first one and `rest` in front of
    /// the others.
    fn margin(&self, lines: Lines, first: &str, rest: &str, style: &str) -> Lines {
        lines
            .into_iter()
            .enumerate()
            .map(|(n, l)| {
                let margin = if n == 0 { first } else { rest };
                let painted = match margin.trim().is_empty() {
                    true => margin.to_string(),
                    false => self.paint(margin, style),
                };
                l.map(|l| painted + &l)
            })
            .collect()
    }

    fn block(&self, b: &Block, width: usize) -> Lines {
        match b {
            Block::Paragraph(p) => self.wrap(&self.spans(p, style::PLAIN), width),
            Block::Heading(level, text) => {
                let (style, marks) = match level {
                    1 => (style::TITLE, String::new()),
                    n => (style::HEADING, "#".repeat(*n) + " "),
                };
                let mut spans = vec![(marks, style)];
                spans.extend(self.spans(text, style));
                self.wrap(&spans, width)
            }
            Block::Code(lines) => {
                let lines = lines.iter().map(|l| Some(self.paint(l, style::CODE_TEXT)));
                self.margin(lines.collect(), "  │ ", "  │ ", style::CODE)
            }
            Block::Html(lines) => lines.iter().cloned().map(Some).collect(),
            Block::Quote(blocks) => {
                let inner = self.blocks(blocks, width.saturating_sub(4));
                self.margin(inner, "  │ ", "  │ ", style::MARGIN)
            }
            Block::List(items, first, loose) => {
                let mut out = Vec::new();
                for (n, item) in items.iter().enumerate() {
                    if n > 0 && *loose {
                        out.push(None);
                    }
                    let mark = match first {
                        Some(first) => format!("{:>2}. ", first.saturating_add(n)),
                        None => "  · ".to_string(),
                    };
                    let inner = self.item(item, *loose, width.saturating_sub(4));
                    out.extend(self.margin(inner, &mark, "    ", style::MARGIN));
                }
                out
            }
            Block::Rule => vec![Some(self.paint(&"─".repeat(RULE), style::RULE))],
        }
    }

    /// The blocks of an item, which follow each other directly in a list
    /// without blank lines.
    fn item(&self, blocks: &[Block], loose: bool, width: usize) -> Lines {
        if loose {
            return self.blocks(blocks, width);
        }
        let mut out = Vec::new();
        for b in blocks {
            let mut lines = self.block(b, width);
            if let (Block::Paragraph(_), Some(Some(last))) = (b, lines.last_mut()) {
                last.push(' ');
            }
            out.extend(lines);
        }
        out
    }

    /// Fills lines of `width` columns with the words of `spans`. A line
    /// breaks at a space, which stays at its end where a span ends in it.
    fn wrap(&self, spans: &[Span], width: usize) -> Lines {
        let mut lines = Vec::new();
        let mut line = String::new();
        let mut col = 0;
        let mut spaced = false;
        for (text, style) in spans {
            let mut painted = String::new();
            let mut rest = text.as_str();
            while !rest.is_empty() {
                if let Some(after) = rest.strip_prefix('\u{b}') {
                    // A hard break.
                    line.push_str(&self.paint(&std::mem::take(&mut painted), style));
                    lines.push(Some(std::mem::take(&mut line)));
                    (col, spaced, rest) = (0, false, after.trim_start());
                    continue;
                }
                let word = rest.trim_start_matches([' ', '\n']);
                let space = word.len() < rest.len();
                let end = word.find([' ', '\n', '\u{b}']).unwrap_or(word.len());
                // Nix measures text in bytes.
                let len = word[..end].len();
                let breaks = space || spaced && end > 0;
                if breaks && col > 0 && col + usize::from(space) + len >= width {
                    line.push_str(&self.paint(&std::mem::take(&mut painted), style));
                    lines.push(Some(std::mem::take(&mut line)));
                    col = 0;
                } else if space && col > 0 {
                    painted.push(' ');
                    col += 1;
                }
                painted.push_str(&word[..end]);
                col += len;
                spaced = end == 0 && col > 0;
                rest = &word[end..];
            }
            line.push_str(&self.paint(&painted, style));
        }
        lines.push(Some(line));
        lines
    }

    /// The styled pieces of `text`.
    fn spans(&self, text: &str, style: &'static str) -> Vec<Span> {
        let mut out: Vec<Span> = Vec::new();
        let mut plain = String::new();
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            if let Some((spans, len)) = self.span(rest, style) {
                if !plain.is_empty() {
                    out.push((std::mem::take(&mut plain), style));
                }
                out.extend(spans);
                rest = &rest[len..];
                continue;
            }
            let escaped = rest.chars().nth(1);
            if c == '\\' && escaped.is_some_and(|c| c.is_ascii_punctuation()) {
                plain.extend(escaped);
                rest = &rest[2..];
            } else if let Some(after) =
                (rest.strip_prefix("  \n")).or_else(|| rest.strip_prefix("\\\n"))
            {
                plain.push('\u{b}');
                rest = after;
            } else {
                let entity = [
                    ("&amp;", '&'),
                    ("&lt;", '<'),
                    ("&gt;", '>'),
                    ("&quot;", '"'),
                ]
                .into_iter()
                .find(|(name, _)| rest.starts_with(name));
                let (len, c) = entity.map_or((c.len_utf8(), c), |(name, c)| (name.len(), c));
                plain.push(c);
                rest = &rest[len..];
            }
        }
        if !plain.is_empty() {
            out.push((plain, style));
        }
        out
    }

    /// The code, link or emphasis that `text` starts with, and its length.
    /// As in Nix, `_` marks emphasis inside a word too.
    fn span(&self, text: &str, style: &'static str) -> Option<(Vec<Span>, usize)> {
        match text.as_bytes()[0] {
            b'`' => {
                let ticks = text.bytes().take_while(|c| *c == b'`').count();
                let inner = &text[ticks..];
                let end = inner.find(&text[..ticks])?;
                let code = inner[..end].trim().to_string();
                Some((vec![(code, style::CODE)], end + 2 * ticks))
            }
            b'<' => {
                let end = text.find('>')?;
                let url = &text[1..end];
                let is_url = url.contains("://") && !url.contains(char::is_whitespace);
                is_url.then(|| (vec![(url.to_string(), style::URL)], end + 1))
            }
            b'[' => self.link(text),
            c @ (b'*' | b'_') => {
                let n = text.bytes().take_while(|d| *d == c).count().min(3);
                let inner = &text[n..];
                if inner.starts_with(char::is_whitespace) {
                    return None;
                }
                let end = closing(inner, &text[..n])?;
                let style = match (n, style) {
                    (1, style::PLAIN) => style::EMPHASIS,
                    (2, style::PLAIN) => style::STRONG,
                    (_, style::PLAIN) => style::BOTH,
                    _ => style,
                };
                Some((self.spans(&inner[..end], style), end + 2 * n))
            }
            _ => None,
        }
    }

    /// The link that `text` starts with. Its address follows it if it is
    /// one of the web.
    fn link(&self, text: &str) -> Option<(Vec<Span>, usize)> {
        let mut depth = 0;
        let mut code = false;
        let end = text.char_indices().find_map(|(i, c)| {
            match c {
                '`' => code = !code,
                '[' if !code => depth += 1,
                ']' if !code => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(i)
        })?;
        let label = &text[1..end];
        let after = &text[end + 1..];
        let (url, len) = if let Some(target) = after.strip_prefix('(') {
            let close = target.find(')')?;
            (Some(target[..close].to_string()), end + 1 + close + 2)
        } else {
            let (name, len) = match after.strip_prefix('[').and_then(|a| a.split_once(']')) {
                Some(("", _)) => (label, end + 3),
                Some((name, _)) => (name, end + 1 + name.len() + 2),
                None => (label, end + 1),
            };
            let url = self.refs.get(&name.to_lowercase()).cloned();
            if url.is_none() && !self.options.bare_references {
                return None;
            }
            (url, len)
        };
        let mut spans = self.spans(label, style::LINK);
        if let Some(url) = url.filter(|u| u.contains("://")) {
            spans.push((" ".into(), style::PLAIN));
            spans.push((url, style::URL));
        }
        Some((spans, len))
    }
}

/// Where the emphasis `mark` closes in `text`, outside of code.
fn closing(text: &str, mark: &str) -> Option<usize> {
    let mut code = false;
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let c = rest.chars().next()?;
        if c == '`' {
            code = !code;
        } else if c == '\\' {
            i += 1 + rest[1..].chars().next().map_or(0, char::len_utf8);
            continue;
        } else if i > 0
            && !code
            && rest.starts_with(mark)
            && !text[..i].ends_with(char::is_whitespace)
        {
            return Some(i);
        }
        i += c.len_utf8();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(text: &str) -> String {
        let options = Options {
            width: MIN_WIDTH,
            color: false,
            bare_references: false,
        };
        render(text, &options)
    }

    #[test]
    fn emphasis_inside_words() {
        for (text, shown) in [
            ("a_b_c", "abc"),
            ("foo_bar", "foo_bar"),
            ("a__b__c", "abc"),
            ("a_b_c_d", "abc_d"),
            ("_a b_c_", "a bc_"),
            ("\\_a\\_", "_a_"),
            ("a_ b_", "a_ b_"),
            ("`a_b_c`", "a_b_c"),
        ] {
            assert_eq!(plain(text).trim(), shown, "{text}");
        }
    }

    #[test]
    fn text_is_filled_and_loses_its_marks() {
        assert_eq!(
            plain("A *b* **c** `d`\n[e](./f.md) [g](https://h.example/) a\\*b [x]"),
            "A b c d e g https://h.example/ a*b [x]"
        );
        assert_eq!(
            plain("one two three four five six seven eight nine ten eleven twelve"),
            "one two three four five six seven eight nine ten eleven\ntwelve"
        );
        assert_eq!(
            plain("[a b] [c][d]\n\n[a b]: https://x.example/\n[d]: ./rel"),
            "a b https://x.example/ c"
        );
    }

    #[test]
    fn blocks_have_margins() {
        assert_eq!(
            plain("# T\n## U\n- a\n- b\n\n> q\n\n```nix\n{ }\n```"),
            "T\n\n## U\n\n  · a \n  · b \n\n  │ q\n\n  │ { }"
        );
        assert_eq!(
            plain("- `a`\n\n  text\n\n- `b`\n\n1. x\n2. y"),
            "· a\n    \n    text\n\n  · b\n\n 1. x \n 2. y"
        );
    }

    #[test]
    fn odd_text_does_not_fail() {
        for text in [
            "*", "[", "[a](", "`", "\\", "<", "> ", "-", "- ", "```", "**é", "_é_é", "1.",
        ] {
            plain(text);
        }
    }

    #[test]
    fn colors_are_for_terminals() {
        let options = Options {
            width: MIN_WIDTH,
            color: true,
            bare_references: false,
        };
        let want = "a \x1b[1;94mb\x1b[0m";
        assert_eq!(render("a `b`", &options), want);
    }
}
