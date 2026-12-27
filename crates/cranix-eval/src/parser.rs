//! Hand-written lexer and recursive-descent parser for the Nix language.
//!
//! The lexer is driven by the parser: string and path bodies are scanned
//! on demand so interpolations nest without a separate lexer state stack.

use std::collections::HashMap;

use crate::ast::*;
use crate::value::Sym;

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Id(String),
    Int(i64),
    Float(f64),
    Path(String),
    /// A path immediately followed by `${`.
    PathStart(String),
    HPath(String),
    SPath(String),
    Uri(String),
    DQuote,
    IndOpen,
    Interp, // ${
    Sym(&'static str),
    Kw(&'static str),
    Eof,
}

const KEYWORDS: &[&str] = &[
    "if", "then", "else", "assert", "with", "let", "in", "rec", "inherit", "or",
];

const PUNCT: &[&str] = &[
    "...", "->", "||", "&&", "==", "!=", "<=", ">=", "//", "++", "{", "}", "[", "]", "(", ")", ";",
    ":", ",", ".", "@", "=", "?", "!", "+", "-", "*", "/", "<", ">",
];

pub struct ParseError {
    pub offset: usize,
    pub msg: String,
}

type R<T> = Result<T, ParseError>;

/// A lexed token with its start, end and following position.
type Lexed = (usize, Tok, usize, usize);

pub struct Parser<'a> {
    src: &'a [u8],
    /// Last lexed token: lookahead and consumption hit the same position.
    cache: std::cell::RefCell<[Option<Lexed>; 2]>,
    pos: usize,
    file: u32,
    base_dir: String,
    home: String,
    /// Nesting of the expressions being parsed, bounded by [`MAX_NESTING`].
    depth: usize,
    /// Deprecated constructs seen, with their offsets, for the warnings
    /// that `deprecation-warnings` and `deprecation-errors` turn on.
    pub deprecated: Vec<(Deprecation, usize)>,
    /// Literals the `lint-*` settings of Nix 2.35 look at, with their text
    /// and offsets.
    pub lints: Vec<(LiteralLint, String, usize)>,
    /// The `/** … */` comments, when they are wanted.
    pub docs: Option<Docs>,
}

/// The documentation comments of a file, by the offsets they belong to.
#[derive(Default)]
pub struct Docs {
    /// Start and end of the comment in front of the token at an offset.
    comments: std::cell::RefCell<HashMap<usize, (usize, usize)>>,
    /// For the function at an offset, the offset of the attribute it is the
    /// value of, or of the function it is the body of.
    outer: HashMap<usize, usize>,
}

impl Docs {
    /// Reads the comments of `src`.
    pub fn read(src: &str, base_dir: &str) -> Docs {
        let mut parser = Parser::new(src, 0, base_dir);
        parser.docs = Some(Docs::default());
        // What was read up to a syntax error is all there is.
        let _ = parser.parse_file();
        parser.docs.unwrap_or_default()
    }

    /// Reads the comments of an input of `nix repl`: bindings, the last of
    /// which may lack its `;`, or an expression.
    pub fn read_typed(src: &str, base_dir: &str) -> Docs {
        for text in [src, &format!("{src};")] {
            let mut parser = Parser::new(text, 0, base_dir);
            parser.docs = Some(Docs::default());
            if parser.parse_bindings().is_ok() {
                return parser.docs.unwrap_or_default();
            }
        }
        Docs::read(src, base_dir)
    }

    /// The text of the comment in front of the attribute or function at
    /// `offset`. A function without one has that of its attribute, or of the
    /// function it is the body of.
    pub fn text(&self, src: &str, mut offset: usize) -> Option<String> {
        let comments = self.comments.borrow();
        let (start, end) = loop {
            match comments.get(&offset) {
                Some(c) => break *c,
                None => offset = *self.outer.get(&offset)?,
            }
        };
        let inner = &src[start + "/**".len()..end - "*/".len()];
        // The opening of the comment counts as indentation.
        (!inner.is_empty()).then(|| strip_indentation(&format!("   {inner}")))
    }

    fn set_outer(&mut self, value: &Ast, outer: usize) {
        if let Ast::Lambda(_, pos) = value {
            self.outer.insert(pos.offset as usize, outer);
        }
    }
}

/// Drops the indentation that all lines of `s` with text share.
pub fn strip_indentation(s: &str) -> String {
    let indent = |l: &str| l.len() - l.trim_start_matches(' ').len();
    let min = s
        .lines()
        .filter(|l| !l.trim_matches(' ').is_empty())
        .map(indent)
        .min()
        .unwrap_or(0);
    s.lines()
        .map(|l| l.get(min..).unwrap_or_default().to_string() + "\n")
        .collect()
}

/// The literals Nix 2.35's `lint-url-literals`, `lint-short-path-literals`
/// and `lint-absolute-path-literals` warn about or reject.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LiteralLint {
    Url,
    ShortPath,
    AbsolutePath,
    HomePath,
}

impl LiteralLint {
    /// The setting that controls the lint.
    pub fn setting(self) -> &'static str {
        match self {
            LiteralLint::Url => "lint-url-literals",
            LiteralLint::ShortPath => "lint-short-path-literals",
            LiteralLint::AbsolutePath | LiteralLint::HomePath => "lint-absolute-path-literals",
        }
    }

    /// Nix's message about the literal `lit`, phrased for the severity it is
    /// reported at ("disallowed" for fatal, "discouraged" for a warning).
    pub fn message(self, lit: &str, fatal: bool) -> String {
        match self {
            LiteralLint::Url => format!(
                "URL literals are {}. Consider using a string literal \"{lit}\" instead",
                if fatal { "disallowed" } else { "discouraged" }
            ),
            LiteralLint::ShortPath => format!(
                "relative path literal '{lit}' should be prefixed with '.' for clarity: './{lit}'"
            ),
            LiteralLint::AbsolutePath => format!(
                "absolute path literals are not portable. Consider replacing path literal '{lit}' by a string, relative path, or parameter"
            ),
            LiteralLint::HomePath => format!(
                "home path literals are not portable. Consider replacing path literal '{lit}' by a string, relative path, or parameter"
            ),
        }
    }
}

/// Constructs that still work as in Nix 2.35.6 but that Lix, or cranix's
/// own lints, warn about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Deprecation {
    /// `http://example.org` without quotes.
    UrlLiterals,
    /// `__curPos`; `builtins.unsafeGetAttrPos` does the same.
    CurPos,
    /// An attribute named `__overrides` in a set.
    RecSetOverrides,
    /// `let { …; body = …; }`.
    AncientLet,
    /// A binding of a `rec` set shadowed by an inner `let`, function
    /// argument or `rec` set, or a name inside a `with` that resolves to a
    /// binding of a `rec` set around the `with`.
    RecShadowing,
}

impl Deprecation {
    pub const ALL: [Deprecation; 5] = [
        Deprecation::UrlLiterals,
        Deprecation::CurPos,
        Deprecation::RecSetOverrides,
        Deprecation::AncientLet,
        Deprecation::RecShadowing,
    ];

    /// The name used in the settings, as in Lix.
    pub fn name(self) -> &'static str {
        match self {
            Deprecation::UrlLiterals => "url-literals",
            Deprecation::CurPos => "cur-pos",
            Deprecation::RecSetOverrides => "rec-set-overrides",
            Deprecation::AncientLet => "ancient-let",
            Deprecation::RecShadowing => "rec-shadowing",
        }
    }

    pub fn from_name(s: &str) -> Option<Deprecation> {
        Deprecation::ALL.into_iter().find(|d| d.name() == s)
    }

    pub fn message(self) -> &'static str {
        match self {
            Deprecation::UrlLiterals => {
                "URL literals are deprecated; write the URL as a string, e.g. \"https://…\""
            }
            Deprecation::CurPos => "__curPos is deprecated; use builtins.unsafeGetAttrPos instead",
            Deprecation::RecSetOverrides => {
                "__overrides is deprecated; use the // operator or a let binding instead"
            }
            Deprecation::AncientLet => {
                "'let { … }' is deprecated; write 'let … in { … }' or 'rec { … }.body' instead"
            }
            Deprecation::RecShadowing => {
                "this name hides, or is resolved past a 'with' to, a binding of an enclosing 'rec' set; rename one of them or bind the set with 'let'"
            }
        }
    }
}

/// The deepest nesting the parser accepts, like the 10000 entries of the
/// Bison stack of Nix's parser. Deeper input fails with an error instead of
/// overflowing the stack of the recursive descent.
pub const MAX_NESTING: usize = 10_000;

fn is_id_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}
fn is_id_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'\'' || c == b'-'
}
fn is_path_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-' | b'+')
}
fn is_uri_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"%/?:@&=+$,-_.!~*'".contains(&c)
}

/// Removes `.`/`..` components and duplicate or trailing slashes.
/// The root of the virtual paths a search path lookup yields, as Nix shows
/// them: `<nix/some/path>` is a path below an accessor displayed as `<nix>`.
/// A value is stored as the root, the label of its accessor, the path Nix
/// prints for it, and the real path to read, each separated by NUL.
pub const SEARCH_PATH_ROOT: &str = "/\u{0}<nix>";

/// The real path of a search path value that has no file behind it. Nix's
/// corepkgs accessor below `<nix>` holds no name but `fetchurl.nix`, so a
/// lookup like `<nix/etc/passwd>` is a value that reads nothing — and must
/// never fall through to the host's own `/etc/passwd`. It is empty, so no
/// file operation on it can name a host path.
pub const NO_FILE: &str = "";

/// Whether a search path value's real path names a file: a value without
/// one has no real path.
pub fn has_file(real: &str) -> bool {
    !real.is_empty()
}

/// A path of a search path lookup: shown as `<label...>`, printed as
/// `shown`, and read from `real` when there is a file behind it.
pub fn search_path_value(label: &str, shown: &str, real: &str) -> String {
    format!("{SEARCH_PATH_ROOT}{label}\u{0}{shown}\u{0}{real}")
}

/// The form `printValue` and diagnostics show of `p`, as Nix's `showPath`
/// does: `<nix/some/path>` for a search path value, nothing otherwise.
pub fn shown_form(p: &str) -> Option<String> {
    search_path_parts(p).map(|(label, shown, _)| format!("{label}{shown}>"))
}

/// [`search_path_value`] reversed: the accessor label, the path printed
/// for the value, and the real path to read.
pub fn search_path_parts(p: &str) -> Option<(&str, &str, &str)> {
    let rest = p.strip_prefix(SEARCH_PATH_ROOT)?;
    let mut it = rest.split('\u{0}');
    Some((it.next()?, it.next()?, it.next()?))
}

/// What `toString` and the store see of `p`: the path printed for a search
/// path value, any other path as itself.
pub fn displayed_path(p: &str) -> &str {
    search_path_parts(p).map_or(p, |(_, shown, _)| shown)
}

/// The file behind the path `p`, for `import`, `readFile` and the other
/// readers: the real path of a search path value, any other path as
/// itself.
pub fn real_path(p: &str) -> &str {
    search_path_parts(p).map_or(p, |(_, _, real)| real)
}

pub fn canon_path(p: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut s = String::with_capacity(p.len());
    for c in &parts {
        s.push('/');
        s.push_str(c);
    }
    if s.is_empty() {
        s.push('/');
    }
    s
}

impl<'a> Parser<'a> {
    pub fn new(src: &'a str, file: u32, base_dir: &str) -> Parser<'a> {
        Parser {
            src: src.as_bytes(),
            cache: std::cell::RefCell::new([None, None]),
            pos: 0,
            file,
            base_dir: base_dir.to_string(),
            home: std::env::var("HOME").unwrap_or_default(),
            depth: 0,
            deprecated: Vec::new(),
            lints: Vec::new(),
            docs: None,
        }
    }

    fn err<T>(&self, offset: usize, msg: impl Into<String>) -> R<T> {
        Err(ParseError {
            offset,
            msg: msg.into(),
        })
    }

    /// Records a path literal for the `lint-*-path-literals` settings.
    fn lint_path(&mut self, p: &str, at: usize) {
        if p.starts_with('/') {
            self.lints
                .push((LiteralLint::AbsolutePath, p.to_string(), at));
        } else if !p.starts_with('.') {
            self.lints.push((LiteralLint::ShortPath, p.to_string(), at));
        }
    }

    /// Fails, as Nix 2.35 does, for a string literal holding NUL bytes.
    fn no_nul(&self, off: usize, parts: Vec<StrPart>) -> R<Vec<StrPart>> {
        let lit: String = parts
            .iter()
            .filter_map(|p| match p {
                StrPart::Lit(l) => Some(l.as_str()),
                StrPart::Interp(_) => None,
            })
            .collect();
        if lit.contains('\0') {
            return self.err(
                off,
                format!(
                    "input string '{}' cannot be represented as Nix string because it contains null bytes",
                    lit.replace('\0', "\u{2400}")
                ),
            );
        }
        Ok(parts)
    }

    fn mkpos(&self, off: usize) -> Pos {
        Pos {
            file: self.file,
            offset: off as u32,
        }
    }

    // ---- lexing ----

    fn skip_ws(&self, mut i: usize) -> R<usize> {
        let s = self.src;
        let mut doc = None;
        loop {
            while i < s.len() && s[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < s.len() && s[i] == b'#' {
                // A line comment ends at LF, CR or CRLF.
                while i < s.len() && s[i] != b'\n' && s[i] != b'\r' {
                    i += 1;
                }
            } else if s[i..].starts_with(b"/*") {
                let start = i;
                i += 2;
                loop {
                    if i + 1 >= s.len() {
                        return self
                            .err(start, "unterminated comment: '/*' without a matching '*/'");
                    }
                    if s[i] == b'*' && s[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                let is_doc = s[start..].starts_with(b"/**") && !b"/*".contains(&s[start + 3]);
                if is_doc {
                    doc = Some((start, i));
                }
            } else {
                if let Some((docs, doc)) = self.docs.as_ref().zip(doc) {
                    docs.comments.borrow_mut().insert(i, doc);
                }
                return Ok(i);
            }
        }
    }

    /// Length of the longest path match at `i` (`PATH_CHAR*(/PATH_CHAR+)+`,
    /// or a prefix ending in `/` directly before `${`), plus whether an
    /// interpolation follows.
    fn match_path(&self, i: usize) -> Option<(usize, bool)> {
        let s = self.src;
        let mut j = i;
        while j < s.len() && is_path_char(s[j]) {
            j += 1;
        }
        let mut segs = 0;
        while j < s.len() && s[j] == b'/' {
            let mut k = j + 1;
            while k < s.len() && is_path_char(s[k]) {
                k += 1;
            }
            if k == j + 1 {
                if s[k..].starts_with(b"${") {
                    return Some((k - i, true));
                }
                break;
            }
            segs += 1;
            j = k;
        }
        if segs == 0 {
            return None;
        }
        Some((j - i, s[j..].starts_with(b"${")))
    }

    fn lex_at(&self, at: usize) -> R<(Tok, usize, usize)> {
        {
            let c = self.cache.borrow();
            for (p, t, s, e) in c.iter().flatten() {
                if *p == at {
                    return Ok((t.clone(), *s, *e));
                }
            }
        }
        let r = self.lex_uncached(at)?;
        let mut c = self.cache.borrow_mut();
        c[1] = c[0].take();
        c[0] = Some((at, r.0.clone(), r.1, r.2));
        Ok(r)
    }

    fn lex_uncached(&self, at: usize) -> R<(Tok, usize, usize)> {
        let i = self.skip_ws(at)?;
        let s = self.src;
        if i >= s.len() {
            return Ok((Tok::Eof, i, i));
        }
        let c = s[i];
        let text = |a: usize, b: usize| String::from_utf8_lossy(&s[a..b]).into_owned();

        if c == b'"' {
            return Ok((Tok::DQuote, i, i + 1));
        }
        if s[i..].starts_with(b"''") {
            let mut j = i + 2;
            // A whitespace-only first line is dropped.
            let mut k = j;
            while k < s.len() && s[k] == b' ' {
                k += 1;
            }
            if k < s.len() && s[k] == b'\n' {
                j = k + 1;
            }
            return Ok((Tok::IndOpen, i, j));
        }
        if s[i..].starts_with(b"${") {
            return Ok((Tok::Interp, i, i + 2));
        }
        if c == b'~'
            && s.get(i + 1) == Some(&b'/')
            && let Some((n, interp)) = self.match_path(i + 1)
        {
            if interp {
                return Ok((Tok::PathStart(text(i, i + 1 + n)), i, i + 1 + n));
            }
            return Ok((Tok::HPath(text(i + 1, i + 1 + n)), i, i + 1 + n));
        }
        if c == b'<' {
            let mut j = i + 1;
            while j < s.len() && (is_path_char(s[j]) || s[j] == b'/') {
                j += 1;
            }
            if j > i + 1 && s.get(j) == Some(&b'>') {
                return Ok((Tok::SPath(text(i + 1, j)), i, j + 1));
            }
        }

        // Identifiers, numbers, paths and URIs: take the longest match.
        let mut best: Option<(Tok, usize)> = None;
        let mut consider = |t: Tok, len: usize| {
            if best.as_ref().is_none_or(|(_, l)| len > *l) {
                best = Some((t, len));
            }
        };
        if is_id_start(c) {
            let mut j = i;
            while j < s.len() && is_id_char(s[j]) {
                j += 1;
            }
            let w = text(i, j);
            match KEYWORDS.iter().find(|k| **k == w) {
                Some(k) => consider(Tok::Kw(k), j - i),
                None => consider(Tok::Id(w), j - i),
            }
            if c.is_ascii_alphabetic() {
                let mut k = i;
                while k < s.len() && (s[k].is_ascii_alphanumeric() || b"+-.".contains(&s[k])) {
                    k += 1;
                }
                if k < s.len() && s[k] == b':' {
                    let mut m = k + 1;
                    while m < s.len() && is_uri_char(s[m]) {
                        m += 1;
                    }
                    if m > k + 1 {
                        consider(Tok::Uri(text(i, m)), m - i);
                    }
                }
            }
        }
        if c.is_ascii_digit() || (c == b'.' && s.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            let mut j = i;
            while j < s.len() && s[j].is_ascii_digit() {
                j += 1;
            }
            let int_end = j;
            if c != b'.' && j > i {
                if let Ok(n) = text(i, j).parse::<i64>() {
                    consider(Tok::Int(n), j - i);
                } else {
                    return self.err(i, format!("invalid integer '{}'", text(i, j)));
                }
            }
            // Float: ([1-9][0-9]*\.[0-9]*|0?\.[0-9]+)([Ee][+-]?[0-9]+)?
            let mut f_end = None;
            if j < s.len() && s[j] == b'.' && !(c == b'0' && int_end - i > 1) {
                let mut k = j + 1;
                while k < s.len() && s[k].is_ascii_digit() {
                    k += 1;
                }
                let valid = if c == b'0' || c == b'.' {
                    k > j + 1
                } else {
                    true
                };
                if valid {
                    f_end = Some(k);
                }
            }
            if let Some(mut k) = f_end {
                if k < s.len() && (s[k] == b'e' || s[k] == b'E') {
                    let mut m = k + 1;
                    if m < s.len() && (s[m] == b'+' || s[m] == b'-') {
                        m += 1;
                    }
                    let d = m;
                    while m < s.len() && s[m].is_ascii_digit() {
                        m += 1;
                    }
                    if m > d {
                        k = m;
                    }
                }
                if let Ok(f) = text(i, k).parse::<f64>() {
                    consider(Tok::Float(f), k - i);
                }
            }
        }
        if (is_path_char(c) || c == b'/')
            && let Some((n, interp)) = self.match_path(i)
        {
            let t = text(i, i + n);
            consider(
                if interp {
                    Tok::PathStart(t)
                } else {
                    Tok::Path(t)
                },
                n,
            );
        }
        if let Some((t, n)) = best {
            return Ok((t, i, i + n));
        }
        for p in PUNCT {
            if s[i..].starts_with(p.as_bytes()) {
                return Ok((Tok::Sym(p), i, i + p.len()));
            }
        }
        self.err(i, format!("unexpected character '{}'", c as char))
    }

    fn peek(&self) -> R<Tok> {
        Ok(self.lex_at(self.pos)?.0)
    }

    fn peek2(&self) -> R<(Tok, Tok)> {
        let (a, _, e) = self.lex_at(self.pos)?;
        // An opening quote or path prefix starts string text, which the
        // caller scans itself.
        if matches!(
            a,
            Tok::DQuote | Tok::IndOpen | Tok::PathStart(_) | Tok::Interp
        ) {
            return Ok((a, Tok::Eof));
        }
        let (b, _, _) = self.lex_at(e)?;
        Ok((a, b))
    }

    fn next(&mut self) -> R<(Tok, usize)> {
        let (t, start, end) = self.lex_at(self.pos)?;
        self.pos = end;
        Ok((t, start))
    }

    fn tok_start(&self) -> R<usize> {
        Ok(self.lex_at(self.pos)?.1)
    }

    fn expect(&mut self, sym: &'static str) -> R<usize> {
        let (t, start) = self.next()?;
        match t {
            Tok::Sym(s) | Tok::Kw(s) if s == sym => Ok(start),
            t => self.err(
                start,
                format!(
                    "syntax error, unexpected {}, expecting '{sym}'",
                    describe(&t)
                ),
            ),
        }
    }

    fn is(&self, sym: &str) -> R<bool> {
        Ok(matches!(self.peek()?, Tok::Sym(s) | Tok::Kw(s) if s == sym))
    }

    // ---- grammar ----

    /// Runs `f` one nesting level deeper.
    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> R<T>) -> R<T> {
        if self.depth >= MAX_NESTING {
            let at = self.pos;
            return self.err(
                at,
                format!("expression nested more than {MAX_NESTING} levels deep"),
            );
        }
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    pub fn parse_file(&mut self) -> R<Ast> {
        let e = self.expr()?;
        let (t, at) = self.next()?;
        if t != Tok::Eof {
            return self.err(
                at,
                format!(
                    "syntax error, unexpected {}, expecting end of file",
                    describe(&t)
                ),
            );
        }
        Ok(e)
    }

    /// The bindings of a line of the REPL, as the set that has them.
    pub fn parse_bindings(&mut self) -> R<Ast> {
        Ok(Ast::Attrs {
            rec: false,
            bindings: self.bindings("")?.into(),
            pos: self.mkpos(0),
        })
    }

    fn expr(&mut self) -> R<Ast> {
        self.nested(|p| p.expr_inner())
    }

    fn expr_inner(&mut self) -> R<Ast> {
        let e = self.expr_inner_undocumented()?;
        if let (Some(docs), Ast::Lambda(l, pos)) = (&mut self.docs, &e) {
            docs.set_outer(&l.body, pos.offset as usize);
        }
        Ok(e)
    }

    fn expr_inner_undocumented(&mut self) -> R<Ast> {
        let start = self.tok_start()?;
        let pos = self.mkpos(start);
        match self.peek2()? {
            (Tok::Id(name), Tok::Sym(":")) => {
                self.next()?;
                self.next()?;
                let body = self.expr()?;
                Ok(Ast::Lambda(
                    Box::new(LambdaNode {
                        arg: Some(Sym::new(&name)),
                        formals: None,
                        body,
                    }),
                    pos,
                ))
            }
            (Tok::Id(name), Tok::Sym("@")) => {
                self.next()?;
                self.next()?;
                self.expect("{")?;
                let formals = self.formals()?;
                let arg = Sym::new(&name);
                if formals.entries.iter().any(|(s, _)| *s == arg) {
                    return self.err(
                        start,
                        format!("duplicate formal function argument '{name}'"),
                    );
                }
                self.expect(":")?;
                let body = self.expr()?;
                Ok(Ast::Lambda(
                    Box::new(LambdaNode {
                        arg: Some(arg),
                        formals: Some(Box::new(formals)),
                        body,
                    }),
                    pos,
                ))
            }
            (Tok::Sym("{"), _) if self.looks_like_formals()? => {
                self.next()?;
                let formals = self.formals()?;
                let mut arg = None;
                if self.is("@")? {
                    self.next()?;
                    match self.next()? {
                        (Tok::Id(n), _) => {
                            let sym = Sym::new(&n);
                            if formals.entries.iter().any(|(s, _)| *s == sym) {
                                return self.err(
                                    start,
                                    format!("duplicate formal function argument '{n}'"),
                                );
                            }
                            arg = Some(sym)
                        }
                        (t, at) => {
                            return self
                                .err(at, format!("syntax error, unexpected {}", describe(&t)));
                        }
                    }
                }
                self.expect(":")?;
                let body = self.expr()?;
                Ok(Ast::Lambda(
                    Box::new(LambdaNode {
                        arg,
                        formals: Some(Box::new(formals)),
                        body,
                    }),
                    pos,
                ))
            }
            (Tok::Kw("if"), _) => {
                self.next()?;
                let c = self.expr()?;
                self.expect("then")?;
                let t = self.expr()?;
                self.expect("else")?;
                let e = self.expr()?;
                Ok(Ast::If(
                    Box::new(IfNode {
                        cond: c,
                        then: t,
                        otherwise: e,
                    }),
                    pos,
                ))
            }
            (Tok::Kw("assert"), _) => {
                self.next()?;
                let c = self.expr()?;
                self.expect(";")?;
                let b = self.expr()?;
                Ok(Ast::Assert(Box::new(c), Box::new(b), pos))
            }
            (Tok::Kw("with"), _) => {
                self.next()?;
                let a = self.expr()?;
                self.expect(";")?;
                let b = self.expr()?;
                Ok(Ast::With(Box::new(a), Box::new(b), pos))
            }
            (Tok::Kw("let"), Tok::Sym("{")) => {
                self.next()?;
                self.next()?;
                self.deprecated.push((Deprecation::AncientLet, start));
                let b = self.bindings("}")?;
                self.expect("}")?;
                Ok(Ast::LegacyLet(b.into(), pos))
            }
            (Tok::Kw("let"), _) => {
                self.next()?;
                let b = self.bindings("in")?;
                self.expect("in")?;
                let body = self.expr()?;
                Ok(Ast::Let(
                    Box::new(LetNode {
                        bindings: b.into(),
                        body,
                    }),
                    pos,
                ))
            }
            _ => self.binop(0),
        }
    }

    fn looks_like_formals(&self) -> R<bool> {
        let (_, _, e1) = self.lex_at(self.pos)?;
        let (t1, _, e2) = self.lex_at(e1)?;
        Ok(match t1 {
            Tok::Sym("}") => {
                let (t2, _, _) = self.lex_at(e2)?;
                matches!(t2, Tok::Sym(":") | Tok::Sym("@"))
            }
            Tok::Sym("...") => true,
            Tok::Id(_) => {
                let (t2, _, _) = self.lex_at(e2)?;
                matches!(t2, Tok::Sym(",") | Tok::Sym("?") | Tok::Sym("}"))
            }
            _ => false,
        })
    }

    fn formals(&mut self) -> R<Formals> {
        let mut f = Formals {
            entries: Vec::new(),
            ellipsis: false,
            positions: Vec::new(),
        };
        loop {
            match self.next()? {
                (Tok::Sym("}"), _) => break,
                (Tok::Sym("..."), _) => {
                    f.ellipsis = true;
                    self.expect("}")?;
                    break;
                }
                (Tok::Id(n), at) => {
                    let sym = Sym::new(&n);
                    if f.entries.iter().any(|(s, _)| *s == sym) {
                        return self.err(at, format!("duplicate formal function argument '{n}'"));
                    }
                    let def = if self.is("?")? {
                        self.next()?;
                        Some(self.expr()?)
                    } else {
                        None
                    };
                    f.entries.push((sym, def));
                    f.positions.push(self.mkpos(at));
                    match self.next()? {
                        (Tok::Sym(","), _) => {}
                        (Tok::Sym("}"), _) => break,
                        (t, at) => {
                            return self.err(
                                at,
                                format!(
                                    "syntax error, unexpected {}, expecting ',' or '}}'",
                                    describe(&t)
                                ),
                            );
                        }
                    }
                }
                (t, at) => return self.err(
                    at,
                    format!(
                        "syntax error, unexpected {}, expecting an argument name, '...' or '}}'",
                        describe(&t)
                    ),
                ),
            }
        }
        Ok(f)
    }

    /// Bindings up to the token `end`, or up to the end of the text when it
    /// is empty.
    fn bindings(&mut self, end: &str) -> R<Vec<Binding>> {
        let mut out = Vec::new();
        loop {
            if self.is(end)? || end.is_empty() && self.peek()? == Tok::Eof {
                return Ok(out);
            }
            let start = self.tok_start()?;
            if self.is("inherit")? {
                self.next()?;
                let from = if self.is("(")? {
                    self.next()?;
                    let e = self.expr()?;
                    self.expect(")")?;
                    Some(e)
                } else {
                    None
                };
                let mut names = Vec::new();
                loop {
                    let at = self.tok_start()?;
                    match self.peek()? {
                        Tok::Sym(";") => {
                            self.next()?;
                            break;
                        }
                        Tok::Id(n) => {
                            self.next()?;
                            names.push((Sym::new(&n), self.mkpos(at)));
                        }
                        Tok::Kw("or") => {
                            self.next()?;
                            names.push((Sym::new("or"), self.mkpos(at)));
                        }
                        Tok::DQuote => {
                            self.next()?;
                            let parts = self.string_body()?;
                            let parts = self.no_nul(at + 1, parts)?;
                            match static_string(&parts) {
                                Some(s) => names.push((Sym::new(&s), self.mkpos(at))),
                                None => {
                                    return self
                                        .err(at, "dynamic attributes not allowed in inherit");
                                }
                            }
                        }
                        // `${"a"}` names a in Nix 2.35: a static string.
                        Tok::Interp => {
                            self.next()?;
                            let e = self.expr()?;
                            self.expect("}")?;
                            match &e {
                                Ast::Str(parts, _) if static_string(parts).is_some() => {
                                    let n = static_string(parts).unwrap_or_default();
                                    names.push((Sym::new(&n), self.mkpos(at)));
                                }
                                _ => {
                                    return self
                                        .err(at, "dynamic attributes not allowed in inherit");
                                }
                            }
                        }
                        t => return self.err(
                            at,
                            format!(
                                "syntax error, unexpected {}, expecting an attribute name or ';'",
                                describe(&t)
                            ),
                        ),
                    }
                }
                out.push(Binding::Inherit(from, names));
                continue;
            }
            let path = self.attrpath().map_err(|mut e| {
                if e.offset == start {
                    e.msg = e.msg.replace(
                        "expecting an attribute name",
                        &format!("expecting an attribute name, 'inherit' or '{end}'"),
                    );
                }
                e
            })?;
            self.expect("=")?;
            let e = self.expr()?;
            self.expect(";")?;
            if let Some(docs) = &mut self.docs {
                docs.set_outer(&e, start);
            }
            out.push(Binding::Attr(path, e, self.mkpos(start)));
        }
    }

    fn attrpath(&mut self) -> R<Vec<AttrName>> {
        let mut path = vec![self.attrname()?];
        while self.is(".")? {
            self.next()?;
            path.push(self.attrname()?);
        }
        Ok(path)
    }

    fn attrname(&mut self) -> R<AttrName> {
        let (t, at) = self.next()?;
        match t {
            Tok::Id(n) => {
                if n == "__overrides" {
                    self.deprecated.push((Deprecation::RecSetOverrides, at));
                }
                Ok(AttrName::Static(Sym::new(&n)))
            }
            Tok::Kw(k) if k == "or" => Ok(AttrName::Static(Sym::new(k))),
            Tok::DQuote => {
                let parts = self.string_body()?;
                let parts = self.no_nul(at + 1, parts)?;
                match static_string(&parts) {
                    Some(s) => Ok(AttrName::Static(Sym::new(&s))),
                    None => Ok(AttrName::Dynamic(Box::new(Ast::Str(
                        parts.into(),
                        self.mkpos(at),
                    )))),
                }
            }
            Tok::Interp => {
                let e = self.expr()?;
                self.expect("}")?;
                // An interpolated string literal is a static name.
                match &e {
                    Ast::Str(parts, _) => match static_string(parts) {
                        Some(s) => Ok(AttrName::Static(Sym::new(&s))),
                        None => Ok(AttrName::Dynamic(Box::new(e))),
                    },
                    _ => Ok(AttrName::Dynamic(Box::new(e))),
                }
            }
            t => self.err(
                at,
                format!(
                    "syntax error, unexpected {}, expecting an attribute name",
                    describe(&t)
                ),
            ),
        }
    }

    fn binop(&mut self, min: u8) -> R<Ast> {
        let mut lhs = self.prefix()?;
        loop {
            let at = self.tok_start()?;
            let t = self.peek()?;
            let Tok::Sym(s) = t else { break };
            let (prec, op, assoc) = match s {
                "->" => (1, BinOp::Impl, 'r'),
                "||" => (2, BinOp::Or, 'l'),
                "&&" => (3, BinOp::And, 'l'),
                "==" => (4, BinOp::Eq, 'n'),
                "!=" => (4, BinOp::Neq, 'n'),
                "<" => (5, BinOp::Lt, 'n'),
                ">" => (5, BinOp::Gt, 'n'),
                "<=" => (5, BinOp::Le, 'n'),
                ">=" => (5, BinOp::Ge, 'n'),
                "//" => (6, BinOp::Update, 'r'),
                "+" => (8, BinOp::Add, 'l'),
                "-" => (8, BinOp::Sub, 'l'),
                "*" => (9, BinOp::Mul, 'l'),
                "/" => (9, BinOp::Div, 'l'),
                "++" => (10, BinOp::Concat, 'r'),
                "?" => (11, BinOp::Eq, 'q'),
                _ => break,
            };
            if prec < min {
                break;
            }
            self.next()?;
            if assoc == 'q' {
                let path = self.attrpath()?;
                lhs = Ast::HasAttr(Box::new(lhs), path.into());
                continue;
            }
            let rhs = self.nested(|p| p.binop(if assoc == 'r' { prec } else { prec + 1 }))?;
            lhs = Ast::BinOp(op, Box::new(lhs), Box::new(rhs), self.mkpos(at));
        }
        Ok(lhs)
    }

    fn prefix(&mut self) -> R<Ast> {
        let at = self.tok_start()?;
        if self.is("!")? {
            self.next()?;
            let e = self.nested(|p| p.binop(7))?;
            return Ok(Ast::Not(Box::new(e), self.mkpos(at)));
        }
        if self.is("-")? {
            self.next()?;
            let e = self.nested(|p| p.binop(12))?;
            return Ok(Ast::Neg(Box::new(e), self.mkpos(at)));
        }
        self.app()
    }

    fn starts_primary(t: &Tok) -> bool {
        match t {
            Tok::Id(_)
            | Tok::Int(_)
            | Tok::Float(_)
            | Tok::Path(_)
            | Tok::PathStart(_)
            | Tok::HPath(_)
            | Tok::SPath(_)
            | Tok::Uri(_)
            | Tok::DQuote
            | Tok::IndOpen => true,
            Tok::Sym(s) => matches!(*s, "{" | "[" | "("),
            Tok::Kw(k) => matches!(*k, "rec"),
            _ => false,
        }
    }

    fn app(&mut self) -> R<Ast> {
        let at = self.tok_start()?;
        let f = self.select()?;
        let mut args = Vec::new();
        loop {
            let t = self.peek()?;
            if t == Tok::Kw("let") {
                let (_, t2) = self.peek2()?;
                if t2 != Tok::Sym("{") {
                    break;
                }
            } else if !Self::starts_primary(&t) {
                break;
            }
            args.push(self.select()?);
        }
        if args.is_empty() {
            Ok(f)
        } else {
            Ok(Ast::App(
                Box::new(AppNode {
                    fun: f,
                    args: args.into(),
                }),
                self.mkpos(at),
            ))
        }
    }

    fn select(&mut self) -> R<Ast> {
        let at = self.tok_start()?;
        let e = self.primary()?;
        if !self.is(".")? {
            // `f or` applies `f` to the variable `or`, which Nix accepts
            // for an old nixpkgs function of that name.
            if self.is("or")? {
                let (_, or_at) = self.next()?;
                let or = Ast::Var(Sym::new("or"), self.mkpos(or_at));
                return Ok(Ast::App(
                    Box::new(AppNode {
                        fun: e,
                        args: Box::new([or]),
                    }),
                    self.mkpos(at),
                ));
            }
            return Ok(e);
        }
        self.next()?;
        let path = self.attrpath()?;
        let def = if self.is("or")? {
            self.next()?;
            Some(self.select()?)
        } else {
            None
        };
        Ok(Ast::Select(
            Box::new(SelectNode {
                expr: e,
                path: path.into(),
                default: def,
            }),
            self.mkpos(at),
        ))
    }

    fn resolve_path(&self, raw: &str) -> String {
        if raw.starts_with('/') {
            canon_path(raw)
        } else {
            canon_path(&format!("{}/{}", self.base_dir, raw))
        }
    }

    fn primary(&mut self) -> R<Ast> {
        let (t, at) = self.next()?;
        let pos = self.mkpos(at);
        Ok(match t {
            Tok::Id(n) if n == "__curPos" => {
                self.deprecated.push((Deprecation::CurPos, at));
                Ast::CurPos(pos)
            }
            Tok::Id(n) => Ast::Var(Sym::new(&n), pos),
            Tok::Int(n) => Ast::Int(n),
            Tok::Float(f) => Ast::Float(f),
            Tok::Path(p) => {
                self.lint_path(&p, at);
                Ast::Path(self.resolve_path(&p))
            }
            Tok::HPath(p) => {
                self.lints
                    .push((LiteralLint::HomePath, format!("~{p}"), at));
                Ast::Path(canon_path(&format!("{}{}", self.home, p)))
            }
            Tok::SPath(p) => Ast::SearchPath(p.into(), pos),
            Tok::Uri(u) => {
                self.deprecated.push((Deprecation::UrlLiterals, at));
                self.lints.push((LiteralLint::Url, u.clone(), at));
                Ast::Str(Box::new([StrPart::Lit(u)]), pos)
            }
            Tok::PathStart(p) => {
                let mut prefix = match p.strip_prefix('~') {
                    Some(rest) => canon_path(&format!("{}{rest}", self.home)),
                    None => self.resolve_path(&p),
                };
                if p.ends_with('/') && !prefix.ends_with('/') {
                    prefix.push('/');
                }
                let mut parts = vec![StrPart::Lit(prefix)];
                self.expect_interp()?;
                loop {
                    let e = self.expr()?;
                    self.expect("}")?;
                    parts.push(StrPart::Interp(Box::new(e)));
                    let s = self.src;
                    let mut j = self.pos;
                    while j < s.len()
                        && (is_path_char(s[j]) || s[j] == b'/')
                        && !s[j..].starts_with(b"${")
                    {
                        j += 1;
                    }
                    if j > self.pos {
                        parts.push(StrPart::Lit(
                            String::from_utf8_lossy(&s[self.pos..j]).into_owned(),
                        ));
                        self.pos = j;
                    }
                    if self.src[self.pos..].starts_with(b"${") {
                        self.pos += 2;
                        continue;
                    }
                    break;
                }
                Ast::PathInterp(parts.into(), pos)
            }
            Tok::DQuote => {
                let parts = self.string_body()?;
                Ast::Str(self.no_nul(at + 1, parts)?.into(), pos)
            }
            Tok::IndOpen => {
                let parts = self.ind_string_body()?;
                Ast::Str(self.no_nul(at + 2, parts)?.into(), pos)
            }
            Tok::Sym("(") => {
                let e = self.expr()?;
                self.expect(")")?;
                e
            }
            Tok::Sym("[") => {
                let mut items = Vec::new();
                while !self.is("]")? {
                    items.push(self.nested(|p| p.select())?);
                }
                self.next()?;
                Ast::List(items)
            }
            Tok::Sym("{") => {
                let b = self.bindings("}")?;
                self.expect("}")?;
                Ast::Attrs {
                    rec: false,
                    bindings: b.into(),
                    pos,
                }
            }
            Tok::Kw("rec") => {
                self.expect("{")?;
                let b = self.bindings("}")?;
                self.expect("}")?;
                Ast::Attrs {
                    rec: true,
                    bindings: b.into(),
                    pos,
                }
            }
            Tok::Kw("let") => {
                self.deprecated.push((Deprecation::AncientLet, at));
                self.expect("{")?;
                let b = self.bindings("}")?;
                self.expect("}")?;
                Ast::LegacyLet(b.into(), pos)
            }
            t => {
                return self.err(
                    at,
                    format!(
                        "syntax error, unexpected {}, expecting an expression",
                        describe(&t)
                    ),
                );
            }
        })
    }

    fn expect_interp(&mut self) -> R<()> {
        if self.src[self.pos..].starts_with(b"${") {
            self.pos += 2;
            Ok(())
        } else {
            self.err(self.pos, "expected '${'")
        }
    }

    /// Body of a `"..."` string; the opening quote is consumed.
    fn string_body(&mut self) -> R<Vec<StrPart>> {
        let s = self.src;
        let mut parts = Vec::new();
        let mut buf: Vec<u8> = Vec::new();
        loop {
            let i = self.pos;
            if i >= s.len() {
                return self.err(i, "syntax error, unexpected end of file, expecting '\"'");
            }
            match s[i] {
                b'"' => {
                    self.pos += 1;
                    break;
                }
                b'\\' if i + 1 < s.len() => {
                    buf.push(match s[i + 1] {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        c => c,
                    });
                    self.pos += 2;
                }
                b'$' if s.get(i + 1) == Some(&b'{') => {
                    if !buf.is_empty() {
                        parts.push(StrPart::Lit(
                            String::from_utf8_lossy(&std::mem::take(&mut buf)).into_owned(),
                        ));
                    }
                    self.pos += 2;
                    let e = self.expr()?;
                    self.expect("}")?;
                    parts.push(StrPart::Interp(Box::new(e)));
                }
                b'$' => {
                    buf.push(b'$');
                    self.pos += 1;
                    if let Some(&c) = s.get(i + 1)
                        && c != b'"'
                        && c != b'\\'
                    {
                        buf.push(c);
                        self.pos += 1;
                    }
                }
                c => {
                    buf.push(c);
                    self.pos += 1;
                }
            }
        }
        if !buf.is_empty() {
            parts.push(StrPart::Lit(String::from_utf8_lossy(&buf).into_owned()));
        }
        Ok(parts)
    }

    /// Body of a `''...''` string, with indentation stripped.
    fn ind_string_body(&mut self) -> R<Vec<StrPart>> {
        enum P {
            Text(Vec<u8>),
            Escaped(Vec<u8>),
            Interp(Ast),
        }
        let s = self.src;
        let mut raw: Vec<P> = Vec::new();
        let mut buf: Vec<u8> = Vec::new();
        let flush = |buf: &mut Vec<u8>, raw: &mut Vec<P>| {
            if !buf.is_empty() {
                raw.push(P::Text(std::mem::take(buf)));
            }
        };
        loop {
            let i = self.pos;
            if i >= s.len() {
                return self.err(i, "syntax error, unexpected end of file, expecting \"''\"");
            }
            if s[i] == b'\'' && s.get(i + 1) == Some(&b'\'') {
                match s.get(i + 2) {
                    Some(b'$') => {
                        flush(&mut buf, &mut raw);
                        raw.push(P::Escaped(b"$".to_vec()));
                        self.pos += 3;
                    }
                    Some(b'\'') => {
                        flush(&mut buf, &mut raw);
                        raw.push(P::Escaped(b"''".to_vec()));
                        self.pos += 3;
                    }
                    Some(b'\\') if i + 3 < s.len() => {
                        flush(&mut buf, &mut raw);
                        let c = match s[i + 3] {
                            b'n' => b'\n',
                            b'r' => b'\r',
                            b't' => b'\t',
                            c => c,
                        };
                        raw.push(P::Escaped(vec![c]));
                        self.pos += 4;
                    }
                    _ => {
                        self.pos += 2;
                        break;
                    }
                }
            } else if s[i] == b'$' && s.get(i + 1) == Some(&b'{') {
                flush(&mut buf, &mut raw);
                self.pos += 2;
                let e = self.expr()?;
                self.expect("}")?;
                raw.push(P::Interp(e));
            } else if s[i] == b'$' && s.get(i + 1).is_some_and(|&c| c != b'\'') {
                buf.push(b'$');
                buf.push(s[i + 1]);
                self.pos += 2;
            } else {
                buf.push(s[i]);
                self.pos += 1;
            }
        }
        flush(&mut buf, &mut raw);

        // Pass 1: minimum indentation over lines that have content.
        let mut min_indent = usize::MAX;
        let mut cur = 0;
        let mut at_sol = true;
        for p in &raw {
            match p {
                P::Text(t) => {
                    for &c in t {
                        if at_sol {
                            if c == b' ' {
                                cur += 1;
                            } else if c == b'\n' {
                                cur = 0;
                            } else {
                                at_sol = false;
                                min_indent = min_indent.min(cur);
                            }
                        } else if c == b'\n' {
                            at_sol = true;
                            cur = 0;
                        }
                    }
                }
                P::Escaped(_) | P::Interp(_) => {
                    if at_sol {
                        at_sol = false;
                        min_indent = min_indent.min(cur);
                    }
                }
            }
        }
        if min_indent == usize::MAX {
            min_indent = cur;
        }

        // Pass 2: drop the indentation and a whitespace-only last line.
        let n = raw.len();
        let mut out: Vec<StrPart> = Vec::new();
        let mut lit: Vec<u8> = Vec::new();
        let mut at_sol = true;
        let mut dropped = 0;
        for (idx, p) in raw.into_iter().enumerate() {
            match p {
                P::Text(t) => {
                    for c in t {
                        if at_sol {
                            if c == b' ' {
                                if dropped >= min_indent {
                                    lit.push(c);
                                }
                                dropped += 1;
                            } else if c == b'\n' {
                                dropped = 0;
                                lit.push(c);
                            } else {
                                at_sol = false;
                                dropped = 0;
                                lit.push(c);
                            }
                        } else {
                            lit.push(c);
                            if c == b'\n' {
                                at_sol = true;
                            }
                        }
                    }
                    if idx == n - 1
                        && let Some(p) = lit.iter().rposition(|&c| c == b'\n')
                        && lit[p + 1..].iter().all(|&c| c == b' ')
                    {
                        lit.truncate(p + 1);
                    }
                }
                P::Escaped(t) => {
                    at_sol = false;
                    dropped = 0;
                    lit.extend(t);
                }
                P::Interp(e) => {
                    at_sol = false;
                    dropped = 0;
                    if !lit.is_empty() {
                        out.push(StrPart::Lit(
                            String::from_utf8_lossy(&std::mem::take(&mut lit)).into_owned(),
                        ));
                    }
                    out.push(StrPart::Interp(Box::new(e)));
                }
            }
        }
        if !lit.is_empty() {
            out.push(StrPart::Lit(String::from_utf8_lossy(&lit).into_owned()));
        }
        Ok(out)
    }
}

/// Source text of the condition of the `assert` keyword at `offset`.
pub fn assert_condition(src: &str, offset: usize) -> Option<String> {
    let mut p = Parser::new(src, 0, "/");
    p.pos = offset;
    if p.next().ok()?.0 != Tok::Kw("assert") {
        return None;
    }
    let start = p.tok_start().ok()?;
    p.expr().ok()?;
    Some(src.get(start..p.pos)?.to_string())
}

fn static_string(parts: &[StrPart]) -> Option<String> {
    let mut s = String::new();
    for p in parts {
        match p {
            StrPart::Lit(l) => s.push_str(l),
            StrPart::Interp(_) => return None,
        }
    }
    Some(s)
}

fn describe(t: &Tok) -> String {
    match t {
        Tok::Id(n) => format!("identifier '{n}'"),
        Tok::Int(n) => format!("integer {n}"),
        Tok::Float(f) => format!("float {f}"),
        Tok::Path(p) | Tok::PathStart(p) | Tok::HPath(p) => format!("path '{p}'"),
        Tok::SPath(p) => format!("search path <{p}>"),
        Tok::Uri(u) => format!("URI '{u}'"),
        Tok::DQuote => "'\"'".into(),
        Tok::IndOpen => "''".into(),
        Tok::Interp => "'${'".into(),
        Tok::Sym(s) | Tok::Kw(s) => format!("'{s}'"),
        Tok::Eof => "end of file".into(),
    }
}
