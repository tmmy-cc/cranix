//! The debugger (`--debugger`): the steps an evaluation is in, with the
//! variables of each, and where it stops for a look at them.
//!
//! [`Eval::debug_with`] turns it on before anything is compiled. The
//! compiler then wraps the expressions that count as a step, or that can
//! fail by themselves, in [`Expr::Traced`] nodes, which know the names of
//! the variables around them. An evaluation without the debugger has no such
//! nodes and pays nothing for it.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::fmt::Write as _;
use std::rc::Rc;

use crate::ast::Pos;
use crate::compile::{Expr, Key};
use crate::error::{ErrKind, EvalError, R};
use crate::eval::Eval;
use crate::value::{Attrs, Env, Sym, Value};

/// The names of the variables of a scope, by slot, and the scopes around it.
pub struct Names {
    pub(crate) names: Box<[Sym]>,
    pub(crate) kind: Kind,
    pub(crate) up: Option<&'static Names>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Variables,
    /// The scope of a `with`, whose names are those of its set.
    With,
    /// A scope for what the evaluator itself keeps there.
    Hidden,
}

/// An expression the debugger can stop at.
pub struct Traced {
    pub(crate) e: &'static Expr,
    pub(crate) names: &'static Names,
    pub(crate) what: What,
}

pub(crate) enum What {
    /// The expression as it stands.
    Itself,
    /// The body of a `let`.
    Let,
    /// The body of the function of this name, defined there.
    Call(Option<Sym>, Pos),
    /// The contents of a file.
    File(Box<str>),
}

/// A step that the evaluation is in.
pub struct Step {
    text: Cow<'static, str>,
    pos: Option<Pos>,
    /// The error that ended the evaluation, or where it was raised.
    error: bool,
    scope: Option<(&'static Names, Env)>,
}

/// Why the evaluation stops.
pub enum Stop<'a> {
    /// It failed; `caught` says whether inside of a `tryEval`.
    Error { error: &'a EvalError, caught: bool },
    /// It reached a `builtins.break`.
    Break,
    /// It got to the next step, or to a `trace` or `warn` to stop at.
    Step,
}

/// How to go on.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    /// To the next step.
    Step,
    /// To the next breakpoint or error.
    Continue,
    /// No further: a breakpoint fails.
    Quit,
}

type Hook = dyn Fn(Stop) -> Resume;

/// What the debugger does besides stopping at errors and breakpoints.
#[derive(Clone, Copy, Default)]
pub struct Settings {
    /// `ignore-try`: errors inside of a `tryEval` do not stop.
    pub ignore_try: bool,
    /// `debugger-on-trace`: `trace` and `warn` stop.
    pub on_trace: bool,
    /// `debugger-on-warn`: `warn` stops.
    pub on_warn: bool,
}

pub struct Debugger {
    stop: Box<Hook>,
    pub(crate) settings: Settings,
    /// The steps the evaluation is in, the innermost last.
    steps: RefCell<Vec<Rc<Step>>>,
    /// Whether to stop at the next step.
    stepping: Cell<bool>,
    /// Whether nothing stops: the evaluation has stopped already.
    off: Cell<bool>,
    /// How many `tryEval` calls the evaluation is in.
    tries: Cell<usize>,
}

impl Debugger {
    /// Runs `f`, during which nothing stops.
    fn paused<T>(&self, f: impl FnOnce() -> T) -> T {
        let before = self.off.replace(true);
        let r = f();
        self.off.set(before);
        r
    }

    /// Lets the user look around and says how to go on.
    fn enter(&self, stop: Stop) -> Resume {
        let how = self.paused(|| (self.stop)(stop));
        self.stepping.set(how == Resume::Step);
        how
    }

    fn top(&self) -> Option<Rc<Step>> {
        self.steps.borrow().last().cloned()
    }

    /// Runs `f` in the steps so far and `more`.
    fn inside<T>(&self, more: impl IntoIterator<Item = Step>, f: impl FnOnce() -> T) -> T {
        let n = self.steps.borrow().len();
        self.steps
            .borrow_mut()
            .extend(more.into_iter().map(Rc::new));
        let r = f();
        self.steps.borrow_mut().truncate(n);
        r
    }
}

impl Eval {
    /// Turns the debugger on: `stop` is called where the evaluation stops.
    pub fn debug_with(&self, settings: Settings, stop: impl Fn(Stop) -> Resume + 'static) {
        let _ = self.debugger.set(Debugger {
            stop: Box::new(stop),
            settings,
            steps: RefCell::default(),
            stepping: Cell::new(false),
            off: Cell::new(false),
            tries: Cell::new(0),
        });
    }

    /// The debugger, if it is on and the evaluation has not stopped.
    pub(crate) fn debugging(&self) -> Option<&Debugger> {
        self.debugger.get().filter(|d| !d.off.get())
    }

    /// The step `i` that the evaluation is in, the innermost being 0.
    pub fn debug_step(&self, i: usize) -> Option<Rc<Step>> {
        let steps = self.debugger.get()?.steps.borrow();
        steps.iter().rev().nth(i).cloned()
    }

    /// Runs `f` as the step that `step` gives.
    fn in_step<T>(&self, d: &Debugger, step: Step, f: impl FnOnce() -> R<T>) -> R<T> {
        d.inside([step], || {
            if d.stepping.get() && d.enter(Stop::Step) == Resume::Quit {
                return Err(quit());
            }
            self.stop_at(f(), None)
        })
    }

    /// Stops at an error in `r` that has just been raised. `at` is the
    /// expression that raised it, for those that Nix shows as a step.
    pub(crate) fn stop_at<T>(&self, r: R<T>, at: Option<Step>) -> R<T> {
        let mut e = match r {
            Err(e) if !e.shown => e,
            r => return r,
        };
        let Some(d) = self.debugging() else {
            return Err(e);
        };
        e.shown = true;
        if e.kind == ErrKind::Interrupted {
            return Err(e);
        }
        d.inside(at, || {
            let Some(top) = d.top() else { return };
            // What `throw` and `abort` raise has the place of the step.
            let place = match e.kind {
                ErrKind::Throw | ErrKind::Abort => e.pos.or(top.pos),
                _ => e.pos,
            };
            let error = top.pos.is_some().then(|| Step {
                text: e.msg.clone().into(),
                pos: place,
                error: true,
                scope: top.scope.clone(),
            });
            let caught = d.tries.get() > 0;
            d.inside(error, || d.enter(Stop::Error { error: &e, caught }));
        });
        Err(e)
    }

    pub(crate) fn eval_traced(&self, t: &'static Traced, env: &Env) -> R<Value> {
        let Some(d) = self.debugging() else {
            return self.eval(t.e, env);
        };
        let step = |text: Cow<'static, str>, pos| Step {
            text,
            pos,
            error: false,
            scope: Some((t.names, env.clone())),
        };
        let raised_at = |pos| Step {
            error: true,
            ..step("Fake frame for debugging purposes".into(), Some(pos))
        };
        let whole = || self.eval(t.e, env);
        match (&t.what, t.e) {
            (What::File(f), _) => {
                let text = format!("while evaluating the file '{f}':");
                self.in_step(d, step(text.into(), None), whole)
            }
            (What::Let, _) => self.in_step(
                d,
                step("while evaluating a 'let' expression".into(), None),
                whole,
            ),
            (What::Call(name, pos), _) => {
                let text = match name {
                    Some(n) => format!("while calling '{n}'").into(),
                    None => "while calling anonymous lambda".into(),
                };
                self.in_step(d, step(text, Some(*pos)), whole)
            }
            (What::Itself, Expr::App { pos, .. }) => self.in_step(
                d,
                step("while calling a function".into(), Some(*pos)),
                whole,
            ),
            (
                What::Itself,
                Expr::Select {
                    e,
                    path,
                    default,
                    pos,
                },
            ) => {
                let v = self.eval(e, env)?;
                let text = format!(
                    "while evaluating the attribute '{}'",
                    self.selected(path, env)
                );
                self.in_step(d, step(text.into(), Some(*pos)), || {
                    let r = self.select(v, path, *default, env, *pos);
                    // An attribute that is missing, which has no trace yet.
                    let missing = matches!(&r, Err(e) if e.trace.is_empty()
                        && e.msg.ends_with("' missing"));
                    self.stop_at(r, missing.then(|| raised_at(*pos)))
                })
            }
            (What::Itself, e) => {
                let r = self.eval(e, env);
                // Nix shows no step for a variable that depends on itself.
                let loops = matches!(&r, Err(e) if e.msg.starts_with("infinite recursion"));
                let at = self.raises_at(e).filter(|_| !loops);
                self.stop_at(r, at.map(raised_at))
            }
        }
    }

    /// Where an error that evaluating `e` raises by itself gets a step.
    fn raises_at(&self, e: &Expr) -> Option<Pos> {
        use crate::ast::BinOp;
        match e {
            Expr::WithVar { pos, .. }
            | Expr::If { pos, .. }
            | Expr::Assert { pos, .. }
            | Expr::Not(_, pos)
            | Expr::Concat { pos, .. } => Some(*pos),
            // The expression has the place of the right operand.
            Expr::BinOp {
                op: BinOp::Add,
                pos,
                ..
            } => {
                let files = self.files.borrow();
                let (_, src) = files.get(pos.file as usize)?;
                let text = src.text();
                let offset = text.get(..pos.offset as usize)?.rfind('+')?;
                Some(Pos {
                    offset: offset as u32,
                    ..*pos
                })
            }
            Expr::BinOp { op, pos, .. } => {
                matches!(op, BinOp::And | BinOp::Or | BinOp::Impl).then_some(*pos)
            }
            _ => None,
        }
    }

    /// The path of a selection, with the names it comes to.
    fn selected(&self, path: &[Key], env: &Env) -> String {
        let shown = |name: &Sym| {
            let mut out = String::new();
            crate::show::name(name, &mut out);
            out
        };
        let name = |k: &Key| match k {
            Key::Static(name, _) => shown(name),
            Key::Dynamic(e) => match self.dynamic_key(e, env, || "".into()) {
                Ok(name) => shown(&name),
                Err(_) => "\"${...}\"".into(),
            },
        };
        path.iter().map(name).collect::<Vec<_>>().join(".")
    }

    /// Runs `f`, which evaluates the attribute `name` of a set that is
    /// evaluated as a whole, whose value is `v`.
    pub(crate) fn in_attribute<T>(&self, name: &Sym, v: &Value, f: impl FnOnce() -> R<T>) -> R<T> {
        let waiting = |v: &Value| match v {
            Value::Thunk(t) => t.pending(),
            Value::Lazy(code, env) => Some((code.expr(), env.clone())),
            _ => None,
        };
        let Some((d, (e, env))) = self.debugging().and_then(|d| Some((d, waiting(v)?))) else {
            return f();
        };
        let step = Step {
            text: format!("while evaluating the attribute '{name}'").into(),
            pos: None,
            error: false,
            scope: match e {
                Expr::Traced(t) => Some((t.names, env)),
                _ => None,
            },
        };
        self.in_step(d, step, f)
    }

    /// An error in the argument of the function whose body is `body`,
    /// defined at `pos` in `scope`.
    pub(crate) fn stop_at_function<T>(
        &self,
        r: R<T>,
        body: &'static Expr,
        pos: Pos,
        scope: &Env,
    ) -> R<T> {
        if r.is_ok() || self.debugging().is_none() {
            return r;
        }
        let names = match body {
            Expr::Traced(t) => t.names.up,
            _ => None,
        };
        let at = Step {
            text: "Fake frame for debugging purposes".into(),
            pos: Some(pos),
            error: true,
            scope: names.map(|n| (n, scope.clone())),
        };
        self.stop_at(r, Some(at))
    }

    /// Stops at a `builtins.break`, which fails if the user quits there.
    pub(crate) fn stop_at_break(&self) -> R<()> {
        let Some((d, top)) = self.debugging().and_then(|d| Some((d, d.top()?))) else {
            return Ok(());
        };
        let step = Step {
            text: "breakpoint reached".into(),
            pos: None,
            error: true,
            scope: top.scope.clone(),
        };
        match d.inside([step], || d.enter(Stop::Break)) {
            Resume::Quit => {
                let mut e = EvalError::new(ErrKind::Other, "breakpoint reached");
                e.shown = true;
                Err(Box::new(e))
            }
            _ => Ok(()),
        }
    }

    /// Stops at a message of `trace` or, if `warns`, of `warn`, when the
    /// settings say so.
    pub(crate) fn stop_at_message(&self, warns: bool) -> R<()> {
        let stops = |d: &&Debugger| d.settings.on_trace || warns && d.settings.on_warn;
        match self.debugging().filter(stops) {
            Some(d) if d.top().is_some() && d.enter(Stop::Step) == Resume::Quit => Err(quit()),
            _ => Ok(()),
        }
    }

    /// Runs `f`, whose errors a `tryEval` catches.
    pub(crate) fn trying<T>(&self, f: impl FnOnce() -> T) -> T {
        match self.debugging() {
            None => f(),
            Some(d) if d.settings.ignore_try => d.paused(f),
            Some(d) => {
                d.tries.set(d.tries.get() + 1);
                let r = f();
                d.tries.set(d.tries.get() - 1);
                r
            }
        }
    }

    /// A step as text: what it does and the lines of its place.
    pub fn show_step(&self, step: &Step, color: bool) -> String {
        let mut out = String::new();
        if step.error {
            out.push_str(match color {
                true => "\x1b[31;1merror:\x1b[0m ",
                false => "error: ",
            });
        }
        writeln!(out, "{}", step.text).unwrap();
        if let Some(pos) = step.pos {
            writeln!(out, "{}", self.fmt_pos(pos)).unwrap();
            for line in self.code_lines(pos, color) {
                write!(out, "\n{line}").unwrap();
            }
            out.push('\n');
        }
        out
    }
}

/// The user leaves where nothing failed, which ends the program.
fn quit() -> Box<EvalError> {
    let mut e = EvalError::new(ErrKind::Interrupted, "the debugger was left");
    e.shown = true;
    Box::new(e)
}

impl Expr {
    /// The expression without what the debugger or the VM put around it.
    pub(crate) fn plain(&'static self) -> &'static Expr {
        match self {
            Expr::Code(c) => c.source(),
            Expr::Traced(t) => t.e.plain(),
            Expr::Located(e, _) => e,
            e => e,
        }
    }
}

impl Step {
    /// The variables that can be used at this step, the innermost last.
    /// Those of a `with` count once its set is evaluated.
    pub fn variables(&self) -> Vec<(Sym, Value)> {
        let mut levels: Vec<_> = self.levels().collect();
        // The outermost scope has the builtins, which are there anyway.
        levels.pop();
        let mut out = Vec::new();
        for (names, env) in levels.into_iter().rev() {
            if names.kind == Kind::With {
                if let Some(set) = evaluated_set(env) {
                    out.extend(set.iter().map(|(k, v)| (k.clone(), v.get())));
                }
                continue;
            }
            let variables = names.names.iter().enumerate();
            out.extend(variables.map(|(i, n)| (n.clone(), env.slot(i).unthunked())));
        }
        out
    }

    /// The scopes from the innermost to the outermost.
    fn levels(&self) -> impl Iterator<Item = (&'static Names, &Env)> {
        let mut next = self.scope.as_ref().map(|(names, env)| (*names, env));
        std::iter::from_fn(move || {
            let (names, env) = next?;
            next = names.up.zip(env.parent());
            Some((names, env))
        })
        .filter(|(names, _)| names.kind != Kind::Hidden)
    }

    /// The names of the variables, scope by scope.
    pub fn show_scopes(&self, color: bool) -> String {
        let list = |names: &mut dyn Iterator<Item = &Sym>| {
            let mut names: Vec<&str> = names.map(Sym::as_str).collect();
            names.sort_unstable();
            let names: String = names.iter().map(|n| format!("{n} ")).collect();
            match color {
                true => format!("\x1b[35;1m{names}\x1b[0m\n"),
                false => format!("{names}\n"),
            }
        };
        let mut out = String::new();
        let mut levels = self.levels().enumerate().peekable();
        while let Some((i, (names, env))) = levels.next() {
            writeln!(out, "Env level {i}").unwrap();
            if levels.peek().is_none() {
                let shown = |n: &&Sym| !n.as_str().starts_with("__");
                out.push_str(&list(&mut names.names.iter().filter(shown)));
            } else {
                out.push_str("static: ");
                out.push_str(&list(&mut names.names.iter()));
            }
            if names.kind == Kind::With
                && let Some(set) = evaluated_set(env)
            {
                out.push_str("with: ");
                out.push_str(&list(&mut set.iter().map(|(k, _)| k)));
            }
            out.push('\n');
        }
        out
    }
}

/// The set of a `with`, if it is evaluated.
fn evaluated_set(env: &Env) -> Option<Attrs> {
    match env.with_attrs()? {
        Value::Attrs(a) => Some(a),
        Value::Thunk(t) => match t.peek()? {
            Value::Attrs(a) => Some(a),
            _ => None,
        },
        _ => None,
    }
}
