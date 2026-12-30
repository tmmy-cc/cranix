//! `nix repl`: reads expressions and prints their values. Variables bound
//! with `x = …`, files loaded with `:l` and flakes loaded with `:lf` stay
//! in scope for later lines.

use std::io::{BufRead as _, IsTerminal, Write as _};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};

use cranix_eval::debug::{Resume, Stop};
use cranix_eval::error::{ErrKind, Frame, R};
use cranix_eval::flake::{self, flakeref};
use cranix_eval::scope::{self, Doc, Scope};
use cranix_eval::value::Value;
use cranix_eval::{Eval, EvalError, print};
use cranix_store::interrupt::{self, Collect};

use crate::Cli;
use crate::installable::Source;
use crate::lineedit::{Editor, Input};
use crate::markdown;

const HELP: &str = "\
The following commands are available:

  <expr>                       Evaluate and print expression
  <x> = <expr>                 Bind expression to variable
  :a, :add <expr>              Add attributes from resulting set to scope
  :b <expr>                    Build a derivation
  :bl <expr>                   Build a derivation, creating GC roots in the
                               working directory
  :e, :edit <expr>             Open package or function in $EDITOR
  :i <expr>                    Build derivation, then install result into
                               current profile
  :l, :load <path>             Load Nix expression and add it to scope
  :lf, :load-flake <ref>       Load Nix flake and add it to scope
  :ll, :last-loaded            Show most recently loaded variables added to scope
  :p, :print <expr>            Evaluate and print expression recursively
                               Strings are printed directly, without escaping.
  :q, :quit                    Exit nix-repl
  :r, :reload                  Reload all files
  :sh <expr>                   Build dependencies of derivation, then start
                               nix-shell
  :t <expr>                    Describe result of evaluation
  :u <expr>                    Build derivation, then start nix-shell
  :doc <expr>                  Show documentation of a builtin function
  :log <expr>                  Show logs for a derivation
  :te, :trace-enable [bool]    Enable, disable or toggle showing traces for
                               errors
  :?, :help                    Brings up this help menu
";

const DEBUG_HELP: &str = "
        Debug mode commands
  :env             Show env stack
  :bt, :backtrace  Show trace stack
  :st              Show current trace
  :st <idx>        Change to another trace in the stack
  :c, :continue    Go until end of program, exception, or builtins.break
  :s, :step        Go one step
";

/// What the repl does after an input.
enum Next {
    Prompt,
    End(Resume),
}

/// Why an input was not carried out.
enum Failure {
    /// The text ends too early: the next line continues it.
    More,
    /// The error to show.
    Error(String),
}

impl From<String> for Failure {
    fn from(message: String) -> Failure {
        Failure::Error(format!("error: {message}"))
    }
}

type Done<T> = Result<T, Failure>;

struct Repl<'a> {
    cli: &'a Cli,
    ev: Rc<Eval>,
    scope: Scope,
    /// The attributes that were added last.
    last_loaded: Option<Vec<String>>,
    /// The files and flakes that `:r` loads again.
    files: Vec<String>,
    flakes: Vec<String>,
    /// What the command line names: attributes of `--file` or `--expr`, or
    /// of flakes.
    source: Source,
    installables: Vec<String>,
    show_trace: bool,
    /// The step of the evaluation the debugger shows.
    step: usize,
}

/// Whether the greeting is still to be printed.
static GREETS: AtomicBool = AtomicBool::new(true);

fn greet(debugger: bool) {
    if GREETS.swap(false, Ordering::Relaxed) {
        let what = if debugger { "debugger" } else { "repl" };
        let version = cranix_core::version::nix_version_line();
        notice!("cranix {what}, compatible with Nix {version}\nType :? for help.");
    }
}

/// Turns the debugger on in `ev` if the command line asks for it.
pub fn debug(ev: &Rc<Eval>, cli: &Cli) -> Result<(), String> {
    if !cli.debugger {
        return Ok(());
    }
    let setting = |name| crate::given_bool(cli, name).map(|v| v.unwrap_or(false));
    let settings = cranix_eval::debug::Settings {
        ignore_try: setting("ignore-try")?,
        on_trace: setting("debugger-on-trace")?,
        on_warn: setting("debugger-on-warn")?,
    };
    let (cli, weak) = (cli.clone(), Rc::downgrade(ev));
    ev.debug_with(settings, move |stop| match weak.upgrade() {
        Some(ev) => stopped(&ev, &cli, stop),
        None => Resume::Continue,
    });
    Ok(())
}

/// Shows why the evaluation stopped and lets the user look around.
fn stopped(ev: &Rc<Eval>, cli: &Cli, stop: Stop) -> Resume {
    let mut repl = Repl {
        cli,
        ev: ev.clone(),
        scope: Scope::default(),
        last_loaded: None,
        files: Vec::new(),
        flakes: Vec::new(),
        source: Source::default(),
        installables: Vec::new(),
        show_trace: cli.show_trace,
        step: 0,
    };
    let step = matches!(stop, Stop::Step);
    match stop {
        Stop::Error { error, caught } => {
            crate::progress::message(cranix_fetchers::LEVEL_ERROR, &repl.render(error));
            if caught {
                let note =
                    "This exception occurred in a 'tryEval' call. Use --ignore-try to skip these.";
                crate::progress::message(cranix_fetchers::LEVEL_ERROR, note);
            }
            eprintln!();
        }
        Stop::Break => {
            crate::progress::message(cranix_fetchers::LEVEL_ERROR, "info: breakpoint reached\n");
        }
        Stop::Step => {}
    }
    greet(true);
    repl.load_step();
    match repl.run() {
        // Nothing failed that would end the program.
        Ok(Resume::Quit) if step => {
            crate::progress::finish(None);
            std::process::exit(0)
        }
        Ok(how) => how,
        Err(_) => Resume::Quit,
    }
}

pub fn cmd_repl(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = crate::installable::take_source(&mut args)?;
    let given = args.len();
    args.retain(|a| a != "--stdin");
    if args.len() < given {
        args.extend(crate::installable::from_stdin()?);
    }
    if let Some(a) = args.iter().find(|a| a.starts_with('-')) {
        return Err(format!("nix repl: unknown option '{a}'"));
    }
    // A file or a directory with a `default.nix` is loaded like `:l` does.
    let is_file = |a: &String| {
        let p = std::path::Path::new(a);
        source.file.is_none()
            && source.expr.is_none()
            && (p.is_file() || p.join("default.nix").is_file() && !p.join("flake.nix").is_file())
    };
    let (files, mut installables): (Vec<_>, Vec<_>) = args.into_iter().partition(is_file);
    if installables.is_empty() && (source.file.is_some() || source.expr.is_some()) {
        installables.push(".".into());
    }
    let mut repl = Repl {
        cli,
        ev: crate::new_eval(cli)?,
        scope: Scope::default(),
        last_loaded: None,
        files,
        flakes: Vec::new(),
        source,
        installables,
        show_trace: cli.show_trace,
        step: 0,
    };
    greet(cli.debugger);
    repl.load_files()?;
    repl.run().map(|_| ())
}

impl Repl<'_> {
    /// Reads and carries out inputs until one of them, or the end of the
    /// input, ends the session.
    fn run(&mut self) -> Result<Resume, String> {
        let interactive = std::io::stdin().is_terminal();
        let mut editor = Editor::new(crate::lineedit::history_file());
        let mut input = String::new();
        loop {
            let line = if interactive {
                let prompt = match input.is_empty() {
                    true => "nix-repl> ",
                    false => "        > ",
                };
                let mut complete = |before: &str| completions(&self.ev, &self.scope, before);
                crate::progress::rest();
                match editor.read_line(prompt, &mut complete) {
                    Input::Line(l) => {
                        editor.add_history(&l);
                        Some(l)
                    }
                    Input::Interrupt => {
                        input.clear();
                        Some(String::new())
                    }
                    Input::Eof => None,
                }
            } else {
                let mut line = Vec::new();
                let read = std::io::stdin().lock().read_until(b'\n', &mut line);
                let line = String::from_utf8_lossy(&line);
                let line = line.trim_end_matches(['\n', '\r']).to_string();
                (read.map_err(|e| e.to_string())? > 0).then_some(line)
            };
            let Some(line) = line else {
                println!();
                return Ok(Resume::Quit);
            };
            input.push_str(&line);
            input.push('\n');
            let done = {
                let _interrupts = interactive.then(Collect::start);
                let before = self.ev.limit(u64::MAX - 1, Some(interrupt::is_pending));
                let done = self.process(input.trim());
                self.ev.limit(before.0, before.1);
                match done {
                    // Programs that the interrupt ended fail in other words.
                    Err(Failure::Error(e))
                        if interrupt::is_pending()
                            && !e.to_string().contains(interrupt::MESSAGE) =>
                    {
                        Err(interrupt::MESSAGE.to_string().into())
                    }
                    done => done,
                }
            };
            // Without a prompt to return to, the signal ends the program.
            if !interactive && interrupt::is_pending() {
                return Err(interrupt::MESSAGE.into());
            }
            match done {
                Ok(Next::Prompt) => {}
                Ok(Next::End(how)) => return Ok(how),
                Err(Failure::More) => continue,
                Err(Failure::Error(e)) => problem!("{e}"),
            }
            input.clear();
            println!();
        }
    }

    /// Carries out a command, a binding or an expression.
    fn process(&mut self, input: &str) -> Done<Next> {
        if input.is_empty() {
            return Ok(Next::Prompt);
        }
        if !input.starts_with(':') {
            self.bind_or_print(input)?;
            return Ok(Next::Prompt);
        }
        let (command, arg) = input.split_once(char::is_whitespace).unwrap_or((input, ""));
        let arg = arg.trim();
        match command {
            ":q" | ":quit" => return Ok(Next::End(Resume::Quit)),
            ":?" | ":help" => {
                print!("{HELP}");
                if self.cli.debugger {
                    print!("{DEBUG_HELP}");
                }
            }
            ":c" | ":continue" if self.cli.debugger => {
                return Ok(Next::End(Resume::Continue));
            }
            ":s" | ":step" if self.cli.debugger => return Ok(Next::End(Resume::Step)),
            ":bt" | ":backtrace" if self.cli.debugger => {
                let steps = (0..).map_while(|i| self.show_step(i));
                steps.for_each(|s| print!("{s}"));
            }
            ":env" if self.cli.debugger => {
                if let Some(step) = self.ev.debug_step(self.step) {
                    print!("{}", step.show_scopes(!crate::no_color()));
                }
            }
            ":st" if self.cli.debugger => {
                if let Ok(i) = arg.parse() {
                    self.step = i;
                }
                if let Some(shown) = self.show_step(self.step)
                    && let Some(step) = self.ev.debug_step(self.step)
                {
                    println!("{shown}");
                    print!("{}", step.show_scopes(!crate::no_color()));
                    self.load_step();
                }
            }
            ":a" | ":add" => {
                let v = self.eval(arg)?;
                self.add_attrs(&v)?;
            }
            ":l" | ":load" => {
                self.ev.reset_file_cache();
                self.load_file(arg)?;
            }
            ":lf" | ":load-flake" => self.load_flake(arg)?,
            ":ll" | ":last-loaded" => match &self.last_loaded {
                Some(names) => names.iter().for_each(|n| println!("{n}")),
                None => return Err("nothing has been loaded yet".to_string().into()),
            },
            ":r" | ":reload" => self.reload()?,
            ":e" | ":edit" => {
                let v = self.eval(arg)?;
                let (file, line) = self.edit_target(&v, arg)?;
                edit(&file, line)?;
                self.reload()?;
            }
            ":t" => println!("{}", describe(&self.eval(arg)?)),
            ":p" | ":print" => match self.eval(arg)? {
                Value::Str(s) => println!("{}", &s.s),
                v => self.print(&v, usize::MAX)?,
            },
            ":doc" => self.doc(arg)?,
            ":te" | ":trace-enable" => {
                self.show_trace = match arg {
                    "true" => true,
                    "false" => false,
                    "" => !self.show_trace,
                    a => return Err(format!("unexpected argument '{a}' to {command}").into()),
                };
                let not = if self.show_trace { "" } else { "not " };
                println!("{not}showing error traces");
            }
            ":b" | ":bl" => {
                let drv = self.derivation(arg)?;
                let roots = command == ":bl";
                let outputs = build(&self.ev, self.cli, &drv, roots)?;
                println!("\nThis derivation produced the following outputs:");
                for (name, path) in outputs {
                    match roots {
                        true => println!("  ./repl-result-{name} -> {path}"),
                        false => println!("  {name} -> {path}"),
                    }
                }
            }
            ":i" => install(&self.ev, self.cli, &self.derivation(arg)?)?,
            ":log" => log(&self.ev, &self.derivation(arg)?)?,
            ":sh" => shell_env(&self.ev, self.cli, &self.derivation(arg)?)?,
            ":u" => {
                let v = self.eval(arg)?;
                let shell = self.eval(SHELL_WITH)?;
                let shell = self.lift(self.ev.call(&shell, v))?;
                let drv = self.lift(derivation_path(&self.ev, &shell))?;
                shell_env(&self.ev, self.cli, &drv)?;
            }
            c => return Err(format!("unknown command '{c}'").into()),
        }
        Ok(Next::Prompt)
    }

    /// The step `i` of the evaluation that stopped, after its number.
    fn show_step(&self, i: usize) -> Option<String> {
        let color = !crate::no_color();
        let step = self.ev.show_step(&*self.ev.debug_step(i)?, color);
        Some(match color {
            true => format!("\n\x1b[34;1m{i}\x1b[0m: {step}"),
            false => format!("\n{i}: {step}"),
        })
    }

    /// Adds the variables of the step that is shown to the scope.
    fn load_step(&mut self) {
        if let Some(step) = self.ev.debug_step(self.step) {
            self.scope.add(&self.ev, step.variables());
        }
    }

    /// The result, or its error as it is shown.
    fn lift<T>(&self, r: R<T>) -> Done<T> {
        r.map_err(|e| Failure::Error(self.render(&e)))
    }

    /// An error with its traces if they are on, in colour on a terminal.
    fn render(&self, e: &EvalError) -> String {
        self.ev.render_error(
            e,
            &cranix_eval::RenderOptions {
                plain: crate::multicall::program().is_some(),
                show_trace: self.show_trace,
                color: std::io::stderr().is_terminal() && !crate::no_color(),
            },
        )
    }

    /// The result of parsing what was typed.
    fn parsed<T>(&self, r: R<T>) -> Done<T> {
        match r {
            Err(e) if scope::is_incomplete(&e.msg) => Err(Failure::More),
            r => self.lift(r),
        }
    }

    /// The value of an expression.
    fn eval(&self, expr: &str) -> Done<Value> {
        let e = self.parsed(self.ev.parse_in(expr, &crate::cwd(), &self.scope))?;
        self.lift(self.ev.eval_parsed(e, &self.scope))
    }

    /// The derivation an expression evaluates to.
    fn derivation(&self, expr: &str) -> Done<cranix_core::StorePath> {
        let v = self.eval(expr)?;
        self.lift(derivation_path(&self.ev, &v))
    }

    fn bind_or_print(&mut self, input: &str) -> Done<()> {
        let bindings = self.ev.bindings_in(input, &crate::cwd(), &self.scope);
        match self.parsed(bindings)? {
            Some(bindings) => {
                self.scope.add(&self.ev, bindings);
                Ok(())
            }
            None => self.print(&self.eval(input)?, 1),
        }
    }

    /// Prints a value, and as much of it as there is if it fails. An
    /// interrupt ends the output where it is.
    fn print(&self, v: &Value, max_depth: usize) -> Done<()> {
        let (text, r) = print::print_repl(&self.ev, v, max_depth, !crate::no_color());
        if matches!(&r, Err(e) if e.kind == ErrKind::Interrupted) {
            return self.lift(r);
        }
        let mut out = std::io::stdout().lock();
        for part in text.as_bytes().chunks(1 << 16) {
            if interrupt::is_pending() {
                return Err(interrupt::MESSAGE.to_string().into());
            }
            out.write_all(part).map_err(|e| e.to_string())?;
        }
        if r.is_ok() {
            writeln!(out).map_err(|e| e.to_string())?;
        }
        drop(out);
        self.lift(r)
    }

    fn doc(&self, expr: &str) -> Done<()> {
        self.parsed(self.ev.parse_in(expr, &crate::cwd(), &self.scope))?;
        let doc = self.lift(self.ev.doc(expr, &crate::cwd(), &self.scope))?;
        let none = || Failure::from("value does not have documentation".to_string());
        let builtin = matches!(doc, Some(Doc::Builtin(_)));
        let text = match doc.ok_or_else(none)? {
            Doc::Builtin(name) => {
                let name = name.strip_prefix("__").unwrap_or(name);
                let (args, text) = builtin_doc(name).ok_or_else(none)?;
                let args: String = args.split(' ').map(|a| format!(" *{a}*")).collect();
                format!("**Synopsis:** `builtins.{name}`{args}\n\n{text}")
            }
            Doc::Function { name, pos, text } => {
                let start = match name {
                    Some(name) => format!("Function `{name}`  \n… "),
                    None => "Function ".into(),
                };
                format!("{start}defined at {pos}\n\n{text}")
            }
            Doc::Attribute { name, pos, text } => {
                let text = text.unwrap_or_else(|| "No documentation found.".into());
                format!("Attribute `{name}`\n\n… defined at {pos}\n\n{text}")
            }
        };
        let options = markdown::Options::for_stdout(builtin);
        println!("{}", markdown::render(&text, &options));
        Ok(())
    }

    /// Adds the attributes of `v` to the scope.
    fn add_attrs(&mut self, v: &Value) -> Done<()> {
        let set = self.ev.force_attrs(v).map_err(|mut e| {
            e.trace.push(Frame::new(
                "while evaluating an attribute set to be merged in the global scope",
                None,
            ));
            e
        });
        let set = self.lift(set)?;
        self.scope.extend(&self.ev, &set);
        let names: Vec<String> = set.iter().map(|(k, _)| k.to_string()).collect();
        notice!("Added {} variables.", names.len());
        let shown = names.iter().take(MAX_NAMES).map(|n| attribute_name(n));
        notice!("{}", shown.collect::<Vec<_>>().join(", "));
        if names.len() > MAX_NAMES {
            notice!("... and {} more; view with :ll", names.len() - MAX_NAMES);
        }
        self.last_loaded = Some(names);
        Ok(())
    }

    /// Adds the attributes of the file at `path`, and keeps it for `:r`.
    fn load_file(&mut self, path: &str) -> Done<()> {
        let v = crate::import_file(&self.ev, path)
            .and_then(|v| crate::auto_call(&self.ev, self.cli, v));
        let v = self.lift(v)?;
        self.add_attrs(&v)?;
        self.files.retain(|f| f != path);
        self.files.push(path.to_string());
        Ok(())
    }

    /// Adds the outputs and the attributes of a flake, and keeps it for `:r`.
    fn load_flake(&mut self, r: &str) -> Done<()> {
        if r.is_empty() {
            return Err("cannot use ':load-flake' without a path specified. (Use '.' for the current working directory.)".to_string().into());
        }
        let flake_ref = flakeref::parse(r, Some(&crate::cwd()), true, true)?;
        let pure = self.ev.opts.pure;
        if pure && !flake_ref.input.is_locked() {
            return Err(format!(
                "cannot use ':load-flake' on unlocked flake reference '{r}' (use --impure to override)"
            )
            .into());
        }
        let flags = flake::LockFlags {
            use_registries: pure.then_some(false),
            allow_unlocked: !pure,
            ..Default::default()
        };
        let v = flake::lock_flake(&self.ev, &flake_ref, &flags)
            .and_then(|locked| flake::call_flake(&self.ev, &locked));
        let v = self.lift(v)?;
        self.add_attrs(&v)?;
        self.flakes.retain(|f| f != r);
        self.flakes.push(r.to_string());
        Ok(())
    }

    /// Starts over with what the files, the command line and the flakes
    /// have now.
    fn reload(&mut self) -> Done<()> {
        self.ev.reset_file_cache();
        self.scope = Scope::default();
        self.load_files()?;
        for r in std::mem::take(&mut self.flakes) {
            notice!("Loading flake '{r}'...");
            if let Err(Failure::Error(e)) = self.load_flake(&r) {
                self.flakes.push(r);
                problem!("{e}");
            }
        }
        Ok(())
    }

    /// Loads the files and what the command line names. A file that fails
    /// stays for the next `:r`.
    fn load_files(&mut self) -> Result<(), String> {
        for path in std::mem::take(&mut self.files) {
            notice!("Loading \"{path}\"...");
            if let Err(Failure::Error(e)) = self.load_file(&path) {
                self.files.push(path);
                problem!("{e}");
            }
        }
        let values = self.installables.iter().map(|spec| self.installable(spec));
        let values: Result<Vec<_>, String> = values
            .map(|r| r.map_err(|e| crate::render_error(&self.ev, self.cli, &e)))
            .collect();
        for (what, v) in values? {
            notice!("Loading installable '{what}'...");
            if let Err(Failure::Error(e)) = self.add_attrs(&v) {
                problem!("{e}");
            }
        }
        Ok(())
    }

    /// The value an argument names, and how it is called.
    fn installable(&self, spec: &str) -> R<(String, Value)> {
        let (ev, cli) = (&self.ev, self.cli);
        if self.source.file.is_some() || self.source.expr.is_some() {
            let path = if spec == "." { "" } else { spec };
            let v = crate::select_attr(ev, cli, self.source.value(ev)?, path)?;
            let v = match self.source.file {
                Some(_) => crate::auto_call(ev, cli, v)?,
                None => v,
            };
            return Ok((path.to_string(), v));
        }
        use crate::flake_cmd::{Kind, eval_locked, lock_installable};
        let inst = lock_installable(ev, &self.source.flags, spec)?;
        let what = format!("{}#{}", inst.flake_ref, inst.frag);
        let v = eval_locked(ev, cli, &inst, Kind::Repl)?.value;
        // A flake as a whole stands for its outputs.
        match inst.frag.is_empty() {
            true => Ok((what, crate::select_attr(ev, cli, v, "outputs")?)),
            false => Ok((what, v)),
        }
    }

    /// The file to edit and the line to start at: a path, where a function
    /// is written, or the `meta.position` of a package.
    fn edit_target(&self, v: &Value, what: &str) -> Done<(String, Option<u32>)> {
        let ev = &self.ev;
        let path = |v: &Value| self.lift(ev.coerce_to_path(v, &mut Default::default()));
        match v {
            Value::Path(_) | Value::Str(_) => Ok((path(v)?, None)),
            Value::Lambda(def, _) => {
                let (file, line, _) = ev.pos_info(def.get().pos);
                if !file.starts_with('/') {
                    let pos = ev.fmt_pos(def.get().pos);
                    return Err(format!("'{pos}' cannot be shown in an editor").into());
                }
                Ok((file, u32::try_from(line).ok()))
            }
            _ => {
                let (file, line) = package_position(ev, self.cli, v)?.ok_or_else(|| {
                    format!("package '{what}' has no source location information")
                })?;
                Ok((file, Some(line)))
            }
        }
    }
}

/// The file and line of `meta.position` of the package `v`, if it has one.
pub fn package_position(ev: &Eval, cli: &Cli, v: &Value) -> Result<Option<(String, u32)>, String> {
    let Ok(pos) = crate::select_attr(ev, cli, v.clone(), "meta.position") else {
        return Ok(None);
    };
    let pos = ev
        .coerce_to_path(&pos, &mut Default::default())
        .map_err(|e| crate::render_error(ev, cli, &e))?
        .to_string();
    let parts = pos.rsplit_once(':');
    let parts = parts.and_then(|(f, l)| Some((f.to_string(), l.parse().ok()?)));
    parts
        .map(Some)
        .ok_or_else(|| format!("cannot parse 'meta.position' attribute '{pos}'"))
}

/// How many of the names that were added are shown.
const MAX_NAMES: usize = 20;

/// A shell with a package in it, for `:u`.
const SHELL_WITH: &str =
    "drv: (import <nixpkgs> {}).runCommand \"shell\" { buildInputs = [ drv ]; } \"\"";

/// An attribute name as it is written in Nix.
fn attribute_name(name: &str) -> String {
    match print::is_ident(name) {
        true => name.to_string(),
        false => crate::profiles::nix_string(name),
    }
}

/// What `:t` says of a value.
fn describe(v: &Value) -> String {
    match v {
        Value::Str(s) if !s.ctx.is_empty() => "a string with context".into(),
        v => v.describe().into_owned(),
    }
}

/// Nix 2.35.6's documentation of the builtins, from `nix __dump-language`:
/// name, arguments and the Markdown text, with newlines as `\n`.
const BUILTIN_DOCS: &str = include_str!("builtin-docs.tsv");

/// The documentation of builtin `name`, as its arguments and text.
fn builtin_doc(name: &str) -> Option<(&'static str, String)> {
    BUILTIN_DOCS.lines().find_map(|l| {
        let mut f = l.splitn(3, '\t');
        (f.next()? == name).then_some(())?;
        let args = f.next()?;
        let mut text = String::new();
        let mut it = f.next()?.chars();
        while let Some(c) = it.next() {
            match (c, c == '\\') {
                (_, true) => match it.next() {
                    Some('n') => text.push('\n'),
                    Some(o) => text.push(o),
                    None => {}
                },
                _ => text.push(c),
            }
        }
        Some((args, text))
    })
}

/// Words of the Nix language and the names the global scope has that the
/// repl offers without evaluating anything.
const KEYWORDS: &[&str] = &[
    "assert",
    "builtins",
    "derivation",
    "else",
    "false",
    "if",
    "import",
    "in",
    "inherit",
    "let",
    "null",
    "or",
    "rec",
    "then",
    "throw",
    "true",
    "with",
];

const COMMANDS: &[&str] = &[
    ":?",
    ":a",
    ":add",
    ":b",
    ":bl",
    ":doc",
    ":e",
    ":edit",
    ":help",
    ":i",
    ":l",
    ":last-loaded",
    ":lf",
    ":ll",
    ":load",
    ":load-flake",
    ":log",
    ":p",
    ":print",
    ":q",
    ":quit",
    ":r",
    ":reload",
    ":sh",
    ":t",
    ":te",
    ":trace-enable",
    ":u",
];

/// Tab completion for the text `before` the cursor: where the word being
/// completed starts, and its candidates.
fn completions(ev: &Eval, scope: &Scope, before: &str) -> (usize, Vec<String>) {
    if !before.contains(char::is_whitespace) && before.starts_with(':') {
        let words = COMMANDS.iter().filter(|c| c.starts_with(before));
        return (0, words.map(|c| c.to_string()).collect());
    }
    let start = before
        .rfind(|c: char| !(c.is_alphanumeric() || "_'-./~".contains(c)))
        .map_or(0, |i| {
            i + before[i..].chars().next().map_or(1, char::len_utf8)
        });
    let word = &before[start..];
    if let Some((dir, partial)) = word.rsplit_once('/') {
        let entries = std::fs::read_dir(format!("{dir}/")).into_iter().flatten();
        let names = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok());
        let names = names.filter(|n| !n.starts_with('.') && n.starts_with(partial));
        return (start, names.map(|n| format!("{dir}/{n}")).collect());
    }
    let (names, prefix, partial) = match word.rsplit_once('.') {
        Some((path, partial)) if !path.is_empty() => {
            let set = ev
                .eval_in(path, &crate::cwd(), scope)
                .and_then(|v| ev.force_attrs(&v));
            let names = set.map(|a| a.iter().map(|(k, _)| k.to_string()).collect());
            (names.unwrap_or_default(), format!("{path}."), partial)
        }
        Some(_) => return (start, Vec::new()),
        None => {
            let mut names: Vec<String> = KEYWORDS.iter().map(|s| s.to_string()).collect();
            names.extend(ev.global_names().map(str::to_string));
            names.extend(scope.names().map(str::to_string));
            (names, String::new(), word)
        }
    };
    let words = names
        .into_iter()
        .filter(|n| n.starts_with(partial))
        .map(|n| format!("{prefix}{}", attribute_name(&n)))
        .collect();
    (start, words)
}

/// The derivation `v` is, as the commands that build it need it.
fn derivation_path(ev: &Eval, v: &Value) -> R<cranix_core::StorePath> {
    use cranix_eval::eval::err;
    let set = match ev.force(v)? {
        Value::Attrs(a) if ev.is_derivation(&a)? => a,
        _ => return err("expression does not evaluate to a derivation, so I can't build it"),
    };
    let Some(path) = set.get_str("drvPath") else {
        return err("expression did not evaluate to a valid derivation (no 'drvPath' attribute)");
    };
    let path = ev.force_str(&path)?.s.to_string();
    match ev.store.dir.parse(&path) {
        Ok(p) if ev.store.is_valid(&p) => Ok(p),
        _ => err(format!(
            "expression evaluated to invalid derivation '{path}'"
        )),
    }
}

/// The command line that opens `file` at `line` in `editor` (`$EDITOR`,
/// split at spaces): `+LINE` only for the editors that take it, as Nix.
fn editor_command(editor: &str, file: &str, line: Option<u32>) -> Vec<String> {
    let mut args: Vec<String> = editor.split_whitespace().map(str::to_string).collect();
    if let Some(l) = line.filter(|l| *l > 0)
        && ["emacs", "nano", "vim", "kak"]
            .iter()
            .any(|e| editor.contains(e))
    {
        args.push(format!("+{l}"));
    }
    args.push(file.to_string());
    args
}

/// Runs `$EDITOR` (`cat` when unset, as Nix) on `file` and waits for it.
pub fn edit(file: &str, line: Option<u32>) -> Result<(), String> {
    let editor = std::env::var("EDITOR").unwrap_or_else(|_| "cat".into());
    let args = editor_command(&editor, file, line);
    let (prog, rest) = args.split_first().ok_or("EDITOR is empty")?;
    let status = std::process::Command::new(prog)
        .args(rest)
        .status()
        .map_err(|e| format!("cannot run editor '{prog}': {e}"))?;
    if !status.success() {
        return Err(format!("editor '{prog}' failed: {status}"));
    }
    Ok(())
}

/// Builds `drv` and returns its outputs. With `gc_roots`, each output is
/// linked as `repl-result-OUTPUT` in the working directory and kept from
/// the GC, as `:bl` does.
fn build(
    ev: &cranix_eval::Eval,
    cli: &Cli,
    drv: &cranix_core::StorePath,
    gc_roots: bool,
) -> Result<Vec<(String, String)>, String> {
    let mut opts = crate::build_options(cli);
    crate::remote::configure_builders(&mut opts, &cli.settings.builders)?;
    let res = ev.store.realise(std::slice::from_ref(drv), &opts)?;
    let outs: Vec<(String, String)> = res
        .get(drv)
        .map(|o| {
            o.iter()
                .map(|(n, p)| (n.clone(), ev.store.dir.print(p)))
                .collect()
        })
        .unwrap_or_default();
    if gc_roots {
        for (name, p) in &outs {
            // As Nix: creating the link is the point of `:bl`.
            add_result_root(ev, cli, name, p)?;
        }
    }
    Ok(outs)
}

/// Links `repl-result-NAME` in the working directory to `output` and makes
/// the link a GC root.
fn add_result_root(
    ev: &cranix_eval::Eval,
    cli: &Cli,
    name: &str,
    output: &str,
) -> Result<(), String> {
    let abs = crate::profiles::absolute(std::path::Path::new(&format!("repl-result-{name}")))?;
    let _ = std::fs::remove_file(&abs);
    std::os::unix::fs::symlink(output, &abs)
        .map_err(|e| format!("creating '{}': {e}", abs.display()))?;
    match &cli.remote {
        Some(u) => crate::remote::Session::open(u)?.add_indirect_root(&abs),
        None => ev.store.add_indirect_root(&abs),
    }
}

/// Builds `drv` and installs it into the current profile, as `:i` does.
fn install(ev: &cranix_eval::Eval, cli: &Cli, drv: &cranix_core::StorePath) -> Result<(), String> {
    crate::nix_env_cmd::install_derivation(cli, ev, drv)
}

/// Builds the inputs of `drv` and starts the bash shell of its build
/// environment, as `nix-shell DRV` does.
fn shell_env(
    ev: &cranix_eval::Eval,
    cli: &Cli,
    drv: &cranix_core::StorePath,
) -> Result<(), String> {
    let program = crate::remote::own_program()?;
    let mut args = Vec::new();
    if let Some(s) = &cli.store {
        args.extend(["--store".to_string(), s.to_string_lossy().into_owned()]);
    } else if let Some(u) = &cli.remote {
        args.extend(["--store".to_string(), u.to_string()]);
    }
    args.extend(["__nix-shell".to_string(), ev.store.dir.print(drv)]);
    crate::flake_cmd::run_and_wait(&program, &args, &Default::default())
}

/// `:log drv`: the build log of `drv`, printed as the builder wrote it.
fn log(ev: &cranix_eval::Eval, drv: &cranix_core::StorePath) -> Result<(), String> {
    let text = crate::logs_cmd::local_log(&ev.store, drv).ok_or_else(|| {
        format!(
            "build log of '{}' is not available",
            ev.store.dir.print(drv)
        )
    })?;
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    out.write_all(&text)
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_gets_the_line_when_it_takes_one() {
        assert_eq!(
            editor_command("vim", "/a/b.nix", Some(12)),
            ["vim", "+12", "/a/b.nix"]
        );
        assert_eq!(
            editor_command("code --wait", "/a/b.nix", Some(12)),
            ["code", "--wait", "/a/b.nix"]
        );
        assert_eq!(
            editor_command("nano", "/a/b.nix", None),
            ["nano", "/a/b.nix"]
        );
    }

    fn test_eval(name: &str) -> std::rc::Rc<cranix_eval::Eval> {
        let root = std::env::temp_dir().join(format!("cranix-repl-{name}-{}", std::process::id()));
        let store = cranix_store::Store::open_at(&root).expect("opening a temporary store");
        let opts = cranix_eval::Options {
            search_path: Vec::new(),
            system: "x86_64-linux".into(),
            pure: false,
            trace_verbose: false,
            experimental_features: Default::default(),
            resolve_search: None,
            deprecations: Default::default(),
            literal_lints: Default::default(),
            max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
        };
        cranix_eval::Eval::new(store, opts)
    }

    #[test]
    fn commands_are_the_ones_nix_has() {
        assert_eq!(
            COMMANDS,
            [
                ":?",
                ":a",
                ":add",
                ":b",
                ":bl",
                ":doc",
                ":e",
                ":edit",
                ":help",
                ":i",
                ":l",
                ":last-loaded",
                ":lf",
                ":ll",
                ":load",
                ":load-flake",
                ":log",
                ":p",
                ":print",
                ":q",
                ":quit",
                ":r",
                ":reload",
                ":sh",
                ":t",
                ":te",
                ":trace-enable",
                ":u"
            ]
        );
        let ev = test_eval("commands");
        let scope = Scope::default();
        for c in ["bl", "i", "ll", "r", "sh", "u", "log", "te", "a"] {
            let (start, words) = completions(&ev, &scope, &format!(":{c}"));
            assert_eq!(start, 0);
            assert!(words.iter().any(|w| w == &format!(":{c}")), ":{c}");
        }
        let (_, words) = completions(&ev, &scope, ":t");
        assert!(words.contains(&":t".to_string()));
        assert!(words.contains(&":te".to_string()));
        assert!(words.contains(&":trace-enable".to_string()));
        assert!(HELP.contains("  :ll, :last-loaded"));
        assert!(HELP.contains("  :te, :trace-enable [bool]"));
        assert!(HELP.contains("  :r, :reload"));
        let (start, words) = completions(&ev, &scope, "1 + builtins.attrN");
        assert_eq!((start, words), (4, vec!["builtins.attrNames".to_string()]));
    }
}
