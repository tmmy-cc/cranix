//! Evaluation errors: their source positions, the trace of frames that
//! were active when they were raised, and rendering them for the terminal
//! with code snippets, in the layout Nix uses.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::rc::Rc;

use crate::ast::Pos;
use crate::eval::Eval;
pub use crate::place::Part;
use crate::value::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrKind {
    /// `throw`; catchable by `tryEval`.
    Throw,
    /// Failed `assert`; catchable by `tryEval`.
    Assert,
    Abort,
    /// The evaluation is nested too deeply.
    Overflow,
    /// The user asked to stop the evaluation.
    Interrupted,
    /// An import from a derivation that is not allowed.
    Ifd,
    /// A file the expression is not allowed to read.
    Restricted,
    /// A word that is none of those a builtin knows, which Nix reports as
    /// a wrong command line.
    Usage,
    Other,
}

/// One step of the evaluation that was in progress when an error was
/// raised ("while calling the 'map' builtin").
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Frame {
    pub msg: String,
    pub pos: Option<Pos>,
    /// What of the construct at `pos` is meant.
    pub part: Part,
    /// Shown only with `--show-trace`: frames that every function call or
    /// branch adds and that rarely help locating the problem.
    pub detail: bool,
    /// Shown in a short trace too: what `addErrorContext` adds.
    pub always: bool,
}

impl Frame {
    pub fn new(msg: impl Into<String>, pos: Option<Pos>) -> Frame {
        Frame {
            msg: msg.into(),
            pos,
            part: Part::Itself,
            detail: false,
            always: false,
        }
    }

    pub fn detail(msg: impl Into<String>, pos: Option<Pos>) -> Frame {
        Frame {
            msg: msg.into(),
            pos,
            part: Part::Itself,
            detail: true,
            always: false,
        }
    }

    /// The frame for a part of the construct at its position.
    pub fn of(self, part: Part) -> Frame {
        Frame { part, ..self }
    }
}

impl From<String> for Frame {
    fn from(msg: String) -> Frame {
        Frame::new(msg, None)
    }
}

impl From<&str> for Frame {
    fn from(msg: &str) -> Frame {
        Frame::new(msg, None)
    }
}

/// Frames in the order they were added, innermost first. Copies share
/// their frames, so that a failed thunk can keep its error.
#[derive(Debug, Clone, Default)]
pub struct Trace(Option<Rc<Link>>);

#[derive(Debug)]
struct Link {
    frame: Frame,
    /// The frames added before.
    inner: Trace,
}

impl Trace {
    pub fn push(&mut self, f: impl Into<Frame>) {
        let inner = std::mem::take(self);
        let frame = f.into();
        self.0 = Some(Rc::new(Link { frame, inner }));
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// The frames from the outermost inwards.
    pub fn outermost(&self) -> impl Iterator<Item = &Frame> {
        std::iter::successors(self.0.as_deref(), |l| l.inner.0.as_deref()).map(|l| &l.frame)
    }

    /// The frames from the innermost outwards.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Frame> {
        self.outermost().collect::<Vec<_>>().into_iter().rev()
    }
}

impl Drop for Trace {
    /// Drops the frames one after another: a long trace would use up the
    /// stack otherwise.
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(mut link) = next.and_then(Rc::into_inner) {
            next = link.inner.0.take();
        }
    }
}

#[derive(Debug, Clone)]
pub struct EvalError {
    pub kind: ErrKind,
    pub msg: String,
    /// Where the error was raised, when that is known.
    pub pos: Option<Pos>,
    /// What of the construct at `pos` raised it.
    pub part: Part,
    /// Advice printed after the message ("Did you mean foo?").
    pub hint: Option<String>,
    /// Whether the hint is one that Nix does not give.
    pub own_hint: bool,
    pub trace: Trace,
    /// Whether the debugger is done with it.
    pub(crate) shown: bool,
}

impl EvalError {
    /// Whether evaluating the same again gives this error again.
    pub(crate) fn lasts(&self) -> bool {
        self.kind != ErrKind::Interrupted && !self.msg.contains(cranix_store::interrupt::MESSAGE)
    }

    /// Whether a value, or an element of a list, could not be coerced to a
    /// string.
    pub(crate) fn is_uncoerced(&self) -> bool {
        match self.trace.outermost().next() {
            None => self.msg.starts_with("cannot coerce"),
            Some(f) => f.msg == LIST_ELEMENT || f.msg.is_empty(),
        }
    }

    pub fn new(kind: ErrKind, msg: impl Into<String>) -> EvalError {
        EvalError {
            kind,
            msg: msg.into(),
            pos: None,
            part: Part::Itself,
            hint: None,
            own_hint: false,
            trace: Trace::default(),
            shown: false,
        }
    }
}

/// Plain one-line-per-frame rendering for contexts without access to the
/// sources; `Eval::render_error` is the full form.
impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for t in self.trace.outermost() {
            writeln!(f, "       … {}", t.msg)?;
        }
        write!(f, "error: {}", self.msg)?;
        if let Some(h) = &self.hint {
            write!(f, "\n       {h}")?;
        }
        Ok(())
    }
}

pub type R<T> = Result<T, Box<EvalError>>;

/// Says in the trace of an error what was being evaluated, as Nix does for
/// the arguments of the builtins.
pub trait Within: Sized {
    fn within_with<F: Into<Frame>>(self, what: impl FnOnce() -> F) -> Self;

    fn within(self, what: &str) -> Self {
        self.within_with(|| what)
    }

    /// [`Within::within`] for the argument `which` of the builtin `of`.
    fn arg(self, which: &str, of: &str) -> Self {
        self.within_with(|| {
            format!("while evaluating the {which} argument passed to builtins.{of}")
        })
    }

    /// [`Within::within`] for a value that cannot be coerced to a string.
    /// Errors in evaluating it say enough themselves.
    fn coerced(self, what: &str) -> Self;
}

/// What the trace says of a list that is coerced to a string.
pub(crate) const LIST_ELEMENT: &str = "while evaluating one element of the list";

/// What evaluation gives. As in Nix, an error raised in evaluating a set or
/// a list does not name what wanted it, while a value of another type does.
pub trait Wanted {
    const ONLY_MISTYPED: bool = false;
}

impl Wanted for crate::value::Attrs {
    const ONLY_MISTYPED: bool = true;
}

impl Wanted for crate::value::List {
    const ONLY_MISTYPED: bool = true;
}

impl Wanted for i64 {}
impl Wanted for bool {}
impl Wanted for () {}
impl Wanted for String {}
impl Wanted for crate::value::StrRef {}
impl Wanted for Value {}
impl Wanted for cranix_core::StorePath {}

impl<T: Wanted> Within for R<T> {
    fn within_with<F: Into<Frame>>(self, what: impl FnOnce() -> F) -> R<T> {
        self.map_err(|mut e| {
            let fresh = || e.trace.is_empty() && e.msg.starts_with("expected a");
            if T::ONLY_MISTYPED && !fresh() {
                return e;
            }
            e.trace.push(what());
            e
        })
    }

    fn coerced(self, what: &str) -> R<T> {
        match self {
            Err(e) if e.is_uncoerced() => Err(e).within(what),
            r => r,
        }
    }
}

pub fn err<T>(msg: impl Into<String>) -> R<T> {
    Err(Box::new(EvalError::new(ErrKind::Other, msg)))
}

pub fn err_kind<T>(kind: ErrKind, msg: impl Into<String>) -> R<T> {
    Err(Box::new(EvalError::new(kind, msg)))
}

/// An error raised at `pos`.
pub fn err_at<T>(pos: Pos, msg: impl Into<String>) -> R<T> {
    let mut e = EvalError::new(ErrKind::Other, msg);
    e.pos = Some(pos);
    Err(Box::new(e))
}

/// An error with advice for fixing it.
pub fn err_hint<T>(pos: Option<Pos>, msg: impl Into<String>, hint: Option<String>) -> R<T> {
    let mut e = EvalError::new(ErrKind::Other, msg);
    e.pos = pos;
    e.hint = hint;
    Err(Box::new(e))
}

impl EvalError {
    /// Marks an error in coercing an element of a list, which the trace
    /// names what wanted the list for. The mark is a frame that is not
    /// shown.
    pub(crate) fn in_list(mut self: Box<Self>) -> Box<Self> {
        if !self.is_uncoerced() {
            self.trace.push("");
        }
        self
    }

    /// Marks the hint as one that Nix does not give.
    pub(crate) fn with_own_hint(mut self: Box<Self>) -> Box<Self> {
        self.own_hint = true;
        self
    }
}

/// The lines of `src`, which end as in Nix with a line feed, a carriage
/// return or both.
pub(crate) fn lines(src: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(src);
    std::iter::from_fn(move || {
        let text = rest?;
        let Some(end) = text.find(['\n', '\r']) else {
            rest = None;
            return Some(text);
        };
        let both = text[end..].starts_with("\r\n");
        rest = Some(&text[end + 1 + both as usize..]);
        Some(&text[..end])
    })
}

// ---- suggestions ----

/// The number of letters to change, add or remove to get from `a` to `b`, if
/// there are at most `max`.
fn distance_within(max: usize, a: &str, b: &str) -> Option<usize> {
    let a_len = a.chars().count();
    if a_len.abs_diff(b.chars().count()) > max {
        return None;
    }
    // The distances of the start of `b` so far to every start of `a`.
    let mut row: Vec<usize> = (0..=a_len).collect();
    for (i, cb) in b.chars().enumerate() {
        let mut diagonal = std::mem::replace(&mut row[0], i + 1);
        for (j, ca) in a.chars().enumerate() {
            let changed = diagonal + usize::from(ca != cb);
            diagonal = row[j + 1];
            row[j + 1] = changed.min(diagonal + 1).min(row[j] + 1);
        }
        // Later rows have none below the smallest one of this.
        if row.iter().all(|d| *d > max) {
            return None;
        }
    }
    Some(row[a_len]).filter(|d| *d <= max)
}

/// The `candidates` that `name` may be a misspelling of, closest first: as
/// in Nix up to five that differ in at most two letters.
pub fn close_matches<'a>(
    name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Vec<&'a str> {
    let mut found: Vec<(usize, &str)> = candidates
        .into_iter()
        .filter(|c| *c != name)
        .filter_map(|c| Some((distance_within(2, name, c)?, c)))
        .collect();
    found.sort();
    found.dedup();
    found.into_iter().take(5).map(|(_, c)| c).collect()
}

/// "a", "a or b", "a, b or c".
pub fn or_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [a] => a.to_string(),
        [init @ .., last] => format!("{} or {last}", init.join(", ")),
    }
}

/// "a", "a and b", "a, b and c"; long lists are cut after ten items.
pub fn and_list(items: &[&str]) -> String {
    let shown: Vec<String> = items.iter().take(10).map(|s| format!("'{s}'")).collect();
    match (shown.as_slice(), items.len()) {
        ([], _) => String::new(),
        ([a], _) => a.clone(),
        (s, n) if n > 10 => format!("{} and {} more", s.join(", "), n - 10),
        ([init @ .., last], _) => format!("{} and {last}", init.join(", ")),
    }
}

/// "Did you mean foo?" for the close matches, if there are any.
pub fn did_you_mean<'a>(
    name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    let close = close_matches(name, candidates);
    match close.len() {
        0 => None,
        1 => Some(format!("Did you mean {}?", close[0])),
        _ => Some(format!("Did you mean one of {}?", or_list(&close))),
    }
}

// ---- rendering ----

/// `text` with what is in quotes in the colour Nix gives the names in its
/// messages. An apostrophe within a word is no quote.
pub fn paint_quoted(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('\'') {
        let (before, quoted) = (&rest[..start], &rest[start + 1..]);
        let opens = before
            .chars()
            .next_back()
            .is_none_or(|c| c.is_whitespace() || "([{,:«".contains(c));
        let ends = |i: &usize| {
            let next = quoted[i + 1..].chars().next();
            next.is_none_or(|c| !c.is_alphanumeric())
        };
        let end = match opens {
            true => quoted.match_indices('\'').map(|(i, _)| i).find(ends),
            false => None,
        };
        let Some(end) = end else {
            out.push_str(&rest[..=start]);
            rest = quoted;
            continue;
        };
        out.push_str(&format!("{before}'\x1b[35;1m{}\x1b[0m'", &quoted[..end]));
        rest = &quoted[end + 1..];
    }
    out + rest
}

/// Advice, with the names of "Did you mean one of a, b or c?" painted.
pub fn paint_hint(text: &str) -> String {
    let names = text.strip_suffix('?').and_then(|s| {
        let names = s.strip_prefix("Did you mean ")?;
        Some(names.strip_prefix("one of ").unwrap_or(names))
    });
    let Some(names) = names else {
        return text.to_string();
    };
    let st = Style { on: true };
    let list = names.split(", ").map(|n| match n.split_once(" or ") {
        Some((a, b)) => format!("{} or {}", st.magenta(a), st.magenta(b)),
        None => st.magenta(n),
    });
    let list: Vec<String> = list.collect();
    let start = &text[..text.len() - names.len() - 1];
    format!("{start}{}?", list.join(", "))
}

pub struct RenderOptions {
    /// Show every frame, detail frames included.
    pub show_trace: bool,
    pub color: bool,
    /// The layout of Nix, without the advice that Nix does not give.
    pub plain: bool,
}

/// How many frames a short trace shows before it truncates, as Nix counts
/// them: a frame with a position counts two.
const SHORT_TRACE_FRAMES: usize = 3;

const INDENT: &str = "       ";

/// The columns of the line numbers in Nix.
const NIX_GUTTER: usize = 13;

struct Style {
    on: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    fn red(&self, s: &str) -> String {
        self.paint("31;1", s)
    }
    fn magenta(&self, s: &str) -> String {
        self.paint("35;1", s)
    }
    fn blue(&self, s: &str) -> String {
        self.paint("34;1", s)
    }
    fn cyan(&self, s: &str) -> String {
        self.paint("36;1", s)
    }
    fn faint(&self, s: &str) -> String {
        self.paint("2", s)
    }

    /// The text of a message, whose names stand out. A value that has the
    /// wrong type stays as it is.
    fn message(&self, s: &str) -> String {
        if !self.on {
            return s.to_string();
        }
        let wrong = [" but found ", "cannot coerce "].iter().find_map(|w| {
            let start = s.find(w)? + w.len();
            let end = match *w {
                "cannot coerce " => s[start..].find(" to a string")?,
                _ => s[start..].find(": ")?,
            };
            Some((start, start + end))
        });
        match wrong {
            Some((start, end)) => {
                let before = paint_quoted(&s[..start]);
                format!("{before}{}{}", self.magenta(&s[start..end]), &s[end..])
            }
            None => paint_quoted(s),
        }
    }

    fn hint(&self, s: &str) -> String {
        if self.on {
            paint_hint(s)
        } else {
            s.to_string()
        }
    }
}

enum Item<'a> {
    Frame(&'a Frame),
    /// Repeats of frames that were already shown.
    Duplicates(usize),
    /// Where a short trace leaves out frames, and how many, which Nix does
    /// not tell.
    Cut(usize),
}

impl Eval {
    /// Renders an error with its trace from the outermost frame inwards,
    /// then the message and the source it refers to: as Nix does if `plain`
    /// is set, and in cranix's shorter layout otherwise.
    pub fn render_error(&self, e: &EvalError, o: &RenderOptions) -> String {
        let st = Style { on: o.color };
        match o.plain {
            true => self.render_as_nix(e, o.show_trace, &st),
            false => self.render_short(e, o.show_trace, &st),
        }
    }

    fn render_as_nix(&self, e: &EvalError, show_trace: bool, st: &Style) -> String {
        let items = select_frames(e, show_trace);
        let mut out = String::new();
        let msg = st.message(&indent_rest(&e.msg));
        if items.is_empty() {
            write!(out, "{} {msg}", st.red("error:")).unwrap();
        } else {
            writeln!(out, "{}", st.red("error:")).unwrap();
            for it in items {
                match it {
                    Item::Frame(f) => {
                        write!(out, "{INDENT}… {}", st.message(&indent_rest(&f.msg))).unwrap();
                        let pos = f.pos.and_then(|p| self.place(p, f.part));
                        self.render_pos(&mut out, pos, "         ", NIX_GUTTER, st);
                        out.push_str("\n\n");
                    }
                    Item::Duplicates(n) => {
                        let s = duplicates(n);
                        write!(out, "{INDENT}{}\n\n", st.magenta(&s)).unwrap();
                    }
                    Item::Cut(_) => {
                        let s = "(stack trace truncated; use '--show-trace' to show the full, detailed trace)";
                        write!(out, "{INDENT}{}\n\n", st.magenta(s)).unwrap();
                    }
                }
            }
            write!(out, "{INDENT}{} {msg}", st.red("error:")).unwrap();
        }
        self.render_pos(&mut out, self.error_pos(e), INDENT, NIX_GUTTER, st);
        if let Some(h) = e.hint.as_ref().filter(|_| !e.own_hint) {
            write!(out, "\n{INDENT}{}", st.hint(&indent_rest(h))).unwrap();
        }
        out
    }

    /// The layout of cranix: steps of the trace take a line or two, the
    /// source stands below the message, and advice comes last.
    fn render_short(&self, e: &EvalError, show_trace: bool, st: &Style) -> String {
        let place = self.error_pos(e);
        let items = match show_trace {
            true => select_frames(e, true),
            false => shortest_frames(e),
        };
        let mut out = String::new();
        if !items.is_empty() {
            writeln!(out, "{}", st.red("error:")).unwrap();
        }
        // Without a place of its own the message is about the last step.
        let last = items.iter().rposition(|i| matches!(i, Item::Frame(_)));
        for (n, item) in items.iter().enumerate() {
            match item {
                Item::Frame(f) => {
                    let msg = f.msg.replace('\n', "\n    ");
                    write!(out, "  {} {}", st.faint("…"), st.message(&msg)).unwrap();
                    let pos = f.pos.and_then(|p| self.place(p, f.part));
                    if show_trace || (place.is_none() && Some(n) == last) {
                        self.render_pos(&mut out, pos, "    ", 8, st);
                    } else if let Some(at) = pos.and_then(|p| self.shown_pos(p)) {
                        write!(out, "\n    {} {}", st.faint("at"), st.blue(&at)).unwrap();
                    }
                }
                Item::Duplicates(n) => write!(out, "  {}", st.faint(&duplicates(*n))).unwrap(),
                Item::Cut(n) => {
                    let s = if *n == 1 { "" } else { "s" };
                    let note =
                        format!("… ({n} more step{s}; use '--show-trace' to see all of them)");
                    write!(out, "  {}", st.faint(&note)).unwrap();
                }
            }
            out.push('\n');
        }
        if !items.is_empty() {
            out.push('\n');
        }
        let msg = st.message(&indent_rest(&e.msg));
        write!(out, "{} {msg}", st.red("error:")).unwrap();
        self.render_pos(&mut out, place, "  ", 6, st);
        if let Some(h) = &e.hint {
            let hint = h.replace('\n', "\n      ");
            write!(out, "\n{} {}", st.cyan("hint:"), st.hint(&hint)).unwrap();
        }
        out
    }

    /// `FILE:LINE:COL`.
    fn shown_pos(&self, pos: Pos) -> Option<String> {
        let files = self.files.borrow();
        let (name, _) = files.get(pos.file as usize)?;
        let (_, line, col) = self.pos_info(pos);
        Some(format!("{name}:{line}:{col}"))
    }

    /// Where `e` was raised.
    pub fn error_pos(&self, e: &EvalError) -> Option<Pos> {
        e.pos.and_then(|p| self.place(p, e.part))
    }

    /// `at FILE:LINE:COL:` and the lines around it, without colour, on
    /// lines of their own.
    pub(crate) fn show_pos(&self, pos: Pos, at_indent: &str) -> String {
        let mut out = String::new();
        self.render_pos(
            &mut out,
            Some(pos),
            at_indent,
            NIX_GUTTER,
            &Style { on: false },
        );
        out
    }

    /// The lines around `pos`, with a caret under the column, each after its
    /// number.
    pub(crate) fn code_lines(&self, pos: Pos, color: bool) -> Vec<String> {
        let files = self.files.borrow();
        let Some((_, src)) = files.get(pos.file as usize) else {
            return Vec::new();
        };
        let (_, line, col) = self.pos_info(pos);
        source_lines(&src.text(), line, col, 6, &Style { on: color })
    }

    /// Appends `at FILE:LINE:COL:` and the lines around it, with a caret
    /// under the column. The numbers of the lines take `gutter` columns.
    fn render_pos(
        &self,
        out: &mut String,
        pos: Option<Pos>,
        at_indent: &str,
        gutter: usize,
        st: &Style,
    ) {
        let Some(pos) = pos else { return };
        let files = self.files.borrow();
        let Some((name, src)) = files.get(pos.file as usize) else {
            return;
        };
        let (_, line, col) = self.pos_info(pos);
        let at = format!("{name}:{line}:{col}");
        match st.on {
            true => write!(out, "\n{at_indent}\x1b[34;1mat \x1b[35;1m{at}\x1b[0m:"),
            false => write!(out, "\n{at_indent}at {at}:"),
        }
        .unwrap();
        for l in source_lines(&src.text(), line, col, gutter, st) {
            write!(out, "\n{l}").unwrap();
        }
    }

    /// A short rendering of a value for error messages. Nothing is forced:
    /// unevaluated parts print as `«thunk»`, and long strings, lists and
    /// sets are cut short.
    pub fn preview(&self, v: &Value) -> String {
        crate::print::preview(self, v)
    }

    /// "expected a list but found an integer: 5".
    pub fn type_error<T>(&self, expected: &str, v: &Value) -> R<T> {
        err(format!(
            "expected {expected} but found {}: {}",
            v.describe(),
            self.preview(v)
        ))
    }
}

/// The lines of `src` around `line`, each after its number and a bar in
/// `width` columns, with a caret under column `col`.
fn source_lines(src: &str, line: usize, col: usize, width: usize, st: &Style) -> Vec<String> {
    let lines: Vec<&str> = lines(src).collect();
    let first = line.saturating_sub(1).max(1);
    let last = (line + 1).min(lines.len());
    let mut out = Vec::new();
    for n in first..=last {
        let text = lines[n - 1];
        out.push(format!("{n:>width$}| {text}"));
        if n == line {
            // Tabs keep their width so the caret lines up.
            let pad: String = text
                .chars()
                .take(col - 1)
                .map(|c| if c == '\t' { '\t' } else { ' ' })
                .collect();
            let gutter = format!("{:>1$}", "|", width + 1);
            out.push(format!("{gutter} {pad}{}", st.red("^")));
        }
    }
    out
}

fn duplicates(n: usize) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("({n} duplicate frame{s} omitted)")
}

/// How many steps of a trace cranix shows next to the error, and how many
/// more at the start.
const INNER_STEPS: usize = 3;
const OUTER_STEPS: usize = 1;

/// The frames of a short trace of cranix: where it began, what led to the
/// error directly, and what `addErrorContext` adds.
fn shortest_frames(e: &EvalError) -> Vec<Item<'_>> {
    let mut frames: Vec<&Frame> = Vec::new();
    let mut hidden = 0;
    for f in e.trace.outermost().filter(|f| !f.msg.is_empty()) {
        match f.detail || frames.contains(&f) {
            true => hidden += 1,
            false => frames.push(f),
        }
    }
    // One step more takes no more room than the line that counts it.
    let fits = frames.len() <= OUTER_STEPS + INNER_STEPS + 1;
    let inner = frames.len().saturating_sub(INNER_STEPS);
    let mut items = Vec::new();
    let mut at = None;
    for (n, f) in frames.into_iter().enumerate() {
        if fits || n < OUTER_STEPS || n >= inner || f.always {
            items.push(Item::Frame(f));
        } else {
            hidden += 1;
            at.get_or_insert(items.len());
        }
    }
    if hidden > 0 && !items.is_empty() {
        let at = at.unwrap_or(items.len());
        items.insert(at, Item::Cut(hidden));
    }
    items
}

/// Continuation lines of a multi-line message line up with its first line.
fn indent_rest(s: &str) -> String {
    s.replace('\n', &format!("\n{INDENT}"))
}

/// The frames to print, outermost first, as Nix renders them.
///
/// Without `show_trace` only a few frames show: once more than
/// [`SHORT_TRACE_FRAMES`] of them were counted, a frame with a position
/// counting two, others than those of `addErrorContext` are left out and a
/// `stack trace truncated` line stands just before the error. Frames that
/// repeat one shown before are counted, unless a few of them in a row come
/// first.
fn select_frames(e: &EvalError, show_trace: bool) -> Vec<Item<'_>> {
    let mut seen: HashSet<(&String, Option<Pos>, Part)> = HashSet::new();
    let mut items = Vec::new();
    let mut skipped: Vec<&Frame> = Vec::new();
    let mut count = 0;
    let mut cut = false;
    let mut left_out = 0;
    for f in e.trace.outermost() {
        if f.msg.is_empty() || (!show_trace && f.detail) {
            continue;
        }
        cut |= !show_trace && count > SHORT_TRACE_FRAMES;
        if cut && !f.always {
            left_out += 1;
            continue;
        }
        if !seen.insert((&f.msg, f.pos, f.part)) {
            skipped.push(f);
            continue;
        }
        print_skipped(&mut items, &mut skipped);
        count += 1;
        items.push(Item::Frame(f));
        if f.pos.is_some() {
            count += 1;
        }
    }
    print_skipped(&mut items, &mut skipped);
    if cut {
        items.push(Item::Cut(left_out));
    }
    items
}

/// Appends the frames that repeated one shown before: a few in a row are
/// shown as they are, others are counted.
fn print_skipped<'a>(items: &mut Vec<Item<'a>>, skipped: &mut Vec<&'a Frame>) {
    if skipped.is_empty() {
        return;
    }
    if skipped.len() <= 5 {
        items.extend(skipped.drain(..).map(Item::Frame));
    } else {
        items.push(Item::Duplicates(skipped.len()));
        skipped.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distances_end_at_the_limit() {
        for (a, b, max, want) in [
            ("", "", 0, Some(0)),
            ("abc", "abc", 2, Some(0)),
            ("abc", "abd", 2, Some(1)),
            ("abc", "bc", 2, Some(1)),
            ("ab", "ba", 2, Some(2)),
            ("é", "ab", 2, Some(2)),
            ("abc", "xyz", 2, None),
            ("abc", "xyz", 3, Some(3)),
            ("abcdef", "abc", 2, None),
            ("kitten", "sitting", 3, Some(3)),
        ] {
            assert_eq!(distance_within(max, a, b), want, "{a} {b}");
            assert_eq!(distance_within(max, b, a), want, "{b} {a}");
        }
    }
}
