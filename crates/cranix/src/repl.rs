//! `nix repl`: reads expressions and prints their values. Variables bound
//! with `x = …`, files loaded with `:l` and flakes loaded with `:lf` stay
//! in scope for later lines.

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal};
use std::rc::Rc;

use cranix_eval::print;

use crate::Cli;
use crate::lineedit::{Editor, Input};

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

/// What is in scope: variables, and sets whose attributes are.
#[derive(Default)]
struct Scope {
    vars: BTreeMap<String, String>,
    /// The sets whose attributes are in scope, in the order they were
    /// added: the latest definition of an attribute wins.
    sets: Vec<Loaded>,
    /// The attributes of the most recent `:l`, `:lf` or `:a`.
    last_loaded: Vec<String>,
}

/// A set whose attributes are in scope.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Loaded {
    /// The set an expression named, from `--expr` or `:a`.
    Expr(String),
    /// The attributes of the file at this path, which `:r` reads again.
    File(String),
    /// The attributes of a flake, by reference.
    Flake(String),
}

impl Loaded {
    /// The expression that binds the attributes of this set.
    fn set(&self) -> String {
        match self {
            Loaded::Expr(set) => set.clone(),
            Loaded::File(path) => Scope::file_set(path),
            Loaded::Flake(r) => Scope::flake_set(r),
        }
    }
}

impl Scope {
    /// `expr` with the scope around it, as source text.
    fn wrap(&self, expr: &str) -> String {
        let mut s = String::new();
        for set in &self.sets {
            s.push_str(&format!("with ({}); ", set.set()));
        }
        if !self.vars.is_empty() {
            s.push_str("let ");
            for (k, v) in &self.vars {
                s.push_str(&format!("{k} = ({v}); "));
            }
            s.push_str("in ");
        }
        s.push_str(&format!("(\n{expr}\n)"));
        s
    }

    /// The expression that binds the attributes of a file to the scope.
    fn file_set(path: &str) -> String {
        let p = if path.starts_with('/') || path.starts_with('<') {
            path.to_string()
        } else {
            format!("./{path}")
        };
        format!("let x = import {p}; in if builtins.isFunction x then x {{ }} else x")
    }

    /// The expression that binds the attributes of a flake to the scope.
    fn flake_set(r: &str) -> String {
        let r = if r == "." || r.starts_with("./") || r.starts_with('/') {
            format!(
                "path:{}",
                std::path::absolute(r)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| r.into())
            )
        } else {
            r.to_string()
        };
        format!(
            "let f = builtins.getFlake {}; in f // (f.inputs or {{ }})",
            crate::profiles::nix_string(&r)
        )
    }

    /// Adds `loaded` and returns the names of the attributes it binds. What
    /// it adds replaces an earlier load of the same file or flake, so the
    /// latest definition of an attribute is the one in scope.
    fn add_set(&mut self, ev: &cranix_eval::Eval, loaded: Loaded) -> cranix_eval::R<Vec<String>> {
        let set = loaded.set();
        let names = self.names(ev, &set)?;
        self.sets.retain(|s| *s != loaded);
        self.sets.push(loaded);
        Ok(names)
    }

    /// The names of the attributes of `set`, read with the scope around it,
    /// and with `set` itself at the end of it.
    fn names(&self, ev: &cranix_eval::Eval, set: &str) -> cranix_eval::R<Vec<String>> {
        let mut scope = Scope {
            vars: self.vars.clone(),
            sets: self.sets.clone(),
            last_loaded: Vec::new(),
        };
        scope.sets.push(Loaded::Expr(set.to_string()));
        let src = scope.wrap(&format!(
            "let v = ({set}); in if builtins.isAttrs v then builtins.concatStringsSep \"\\n\" (builtins.attrNames v) else \"\""
        ));
        let names = ev.force_plain_str(&ev.eval_string(&src, &crate::cwd())?)?;
        Ok(names.lines().map(str::to_string).collect())
    }

    /// Adds the file at `path` and returns the names of the attributes it
    /// binds. As Nix: a file that fails to read leaves the scope as it was,
    /// and stays in it for the next reload.
    fn load_file(&mut self, ev: &cranix_eval::Eval, path: &str) -> cranix_eval::R<Vec<String>> {
        ev.force(&ev.eval_string(&self.wrap("null"), &crate::cwd())?)?;
        self.add_set(ev, Loaded::File(path.to_string()))
    }

    /// Adds the flake at `r` and returns the names of the attributes it
    /// binds, keeping that flake in the scope for the next reload.
    fn load_flake(&mut self, ev: &cranix_eval::Eval, r: &str) -> cranix_eval::R<Vec<String>> {
        self.add_set(ev, Loaded::Flake(r.to_string()))
    }
}

/// The expression of a binding: all of the input, or the line that ends it
/// with the lines after that line.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Expr {
    Open(String),
    Closed(String, String),
}

impl Expr {
    /// The expression as source text.
    fn text(&self) -> &str {
        match self {
            Expr::Open(text) | Expr::Closed(text, _) => text,
        }
    }
}

/// `x = expr` (not `x == …`), as the variable and its expression. The
/// expression is read up to the end of its line, unless that line ends
/// before the expression does.
fn binding(line: &str) -> Option<(String, Expr)> {
    let (name, rest) = line.split_once('=')?;
    let name = name.trim();
    if rest.starts_with('=')
        || name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || "_'-".contains(c))
    {
        return None;
    }
    if name.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '\'') {
        return None;
    }
    let (first, more) = rest.split_once('\n').unwrap_or((rest, ""));
    let first = first.trim();
    // The expression reads on while it ends inside itself. A first line that
    // ended early reads the rest as more of the expression.
    if first.is_empty() || opens_more(first) {
        return Some((name.to_string(), Expr::Open(rest.trim().to_string())));
    }
    if opens_more(rest.trim()) {
        return Some((name.to_string(), Expr::Open(rest.trim().to_string())));
    }
    Some((
        name.to_string(),
        Expr::Closed(
            first.trim_end_matches(';').to_string(),
            more.trim().to_string(),
        ),
    ))
}

/// The lines of `input` after `expr`, when a complete expression is the
/// start of it.
fn expression_rest(input: &str, expr: &str) -> Option<String> {
    let rest = input[expr.len()..].trim();
    match rest.is_empty() {
        true => None,
        false => Some(rest.to_string()),
    }
}

/// Whether `expr` ends inside brackets, a string or a `let`, so that the
/// next lines belong to it.
fn opens_more(expr: &str) -> bool {
    let mut depth: i32 = 0;
    let mut quote: Option<char> = None;
    let mut chars = expr.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some('"'), '\\') => {
                chars.next();
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"') | (None, '\'') => quote = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') => depth -= 1,
            (None, _) => {}
        }
    }
    depth > 0 || quote.is_some() || starts_let(expr)
}

/// Whether `expr` has a `let` keyword that has not reached its `in` yet,
/// as `let` has none other, which a name could.
fn starts_let(expr: &str) -> bool {
    expr.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\''))
        .any(|word| word == "let")
        && !expr.contains(" in ")
}

/// The commands that take an expression which may name a derivation.
fn is_builder(cmd: &str) -> bool {
    matches!(cmd, "b" | "bl" | "i" | "log" | "sh" | "u" | "a" | "add")
}

/// Whether a command reads its argument as an expression.
fn takes_expression(cmd: &str) -> bool {
    matches!(cmd, "p" | "print" | "t") || is_builder(cmd)
}

pub fn cmd_repl(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut scope = Scope::default();
    let mut it = args.iter();
    let mut files = Vec::new();
    let mut flakes = Vec::new();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-f" | "--file" => files.push(it.next().ok_or("--file requires an argument")?.clone()),
            "--expr" => scope.sets.push(Loaded::Expr(
                it.next().ok_or("--expr requires an argument")?.clone(),
            )),
            "--impure" => {}
            _ if a.starts_with('-') => return Err(format!("nix repl: unknown option '{a}'")),
            // As Nix: a file or directory is loaded as an expression,
            // anything else as a flake.
            _ if std::path::Path::new(a).is_file()
                || std::path::Path::new(a).join("default.nix").is_file()
                    && !std::path::Path::new(a).join("flake.nix").is_file() =>
            {
                files.push(a.clone())
            }
            _ => flakes.push(a.clone()),
        }
    }
    let mut ev = crate::new_eval(cli)?;
    for f in &files {
        scope.last_loaded = load(&ev, &mut scope, f, true);
    }
    for f in &flakes {
        scope.last_loaded = load(&ev, &mut scope, f, false);
    }
    // `:te` toggles the traces of errors, from where `--show-trace` left.
    let mut show_trace = cli.show_trace;
    let interactive = std::io::stdin().is_terminal();
    if interactive {
        eprintln!(
            "cranix repl, compatible with Nix {}\nType :? for help.",
            cranix_core::version::nix_version_line()
        );
    }
    // Off a terminal, the lines of stdin, read in one go so that a line can
    // go in front of the others when a complete input ends early.
    let mut queued: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut stdin_read = false;
    let mut editor = Editor::new(crate::lineedit::history_file());
    let mut pending = String::new();
    'outer: loop {
        let line = if interactive {
            let prompt = if pending.is_empty() {
                "nix-repl> "
            } else {
                "          "
            };
            let mut complete = |before: &str| completions(&ev, &scope, before);
            match editor.read_line(prompt, &mut complete) {
                Input::Line(l) => {
                    editor.add_history(&l);
                    l
                }
                Input::Interrupt => {
                    pending.clear();
                    continue;
                }
                Input::Eof => break,
            }
        } else {
            if !stdin_read {
                stdin_read = true;
                for l in std::io::stdin().lock().lines() {
                    queued.push_back(l.map_err(|e| e.to_string())?);
                }
            }
            match queued.pop_front() {
                Some(l) => l,
                None => break 'outer,
            }
        };
        if pending.is_empty() && line.trim().is_empty() {
            continue;
        }
        pending.push_str(&line);
        pending.push('\n');
        // The command is the first word of the input, and its argument the
        // rest of it; an expression reads on over the lines it needs.
        let input = pending.trim().to_string();
        let (cmd, rest) = match input.strip_prefix(':') {
            Some(c) => {
                let (c, a) = c.split_once(char::is_whitespace).unwrap_or((c, ""));
                (c.to_string(), a.trim().to_string())
            }
            None => (String::new(), input.clone()),
        };
        // What the input is: a binding, which reads its expression; or the
        // expression or argument itself.
        let binding = binding(&rest);
        let body = match &binding {
            Some((_, expr)) => expr.text().to_string(),
            None => rest.clone(),
        };
        // A binding reads the lines after it while its expression ends
        // inside itself: in brackets, a string or a `let`.
        let reads_lines = match &binding {
            Some((_, expr)) => opens_more(expr.text().trim()),
            None => false,
        };
        // As Nix: a binding whose expression ends before its line does, as
        // `x = 1 +` and `x =` do, is reported as it stands and binds nothing.
        if let Some((_, expr)) = &binding
            && !reads_lines
            && (expr.text().trim().is_empty()
                || ev
                    .parse(expr.text(), "«string»", &crate::cwd())
                    .is_err_and(|e| incomplete(&e.to_string())))
            && let Err(e) = ev.parse(&rest, "«string»", &crate::cwd())
        {
            eprintln!("{}", render_with_trace(&ev, show_trace, &e));
            pending.clear();
            continue;
        }
        // Any other input that ends early continues on the next line.
        if reads_lines
            || (cmd.is_empty() || takes_expression(&cmd))
                && ev
                    .parse(&body, "«string»", &crate::cwd())
                    .is_err_and(|e| incomplete(&e.to_string()))
        {
            continue;
        }
        // The lines after a complete expression start the next input.
        let (binding, body, unread) = match binding {
            Some(b) => (Some(b), body, String::new()),
            None => match expression_rest(&rest, &body) {
                Some(more) => (None, body, more),
                None => (None, body, String::new()),
            },
        };
        for l in unread.lines().rev() {
            queued.push_front(l.to_string());
        }
        // A command whose argument is on one line reads that line, as Nix
        // does; the rest of the input is read next.
        let arg = match cmd.is_empty() || body == rest {
            true => rest.clone(),
            false => rest
                .split_once('\n')
                .map_or(rest.clone(), |(first, _)| first.trim().to_string()),
        };
        pending.clear();
        let expr = match cmd.as_str() {
            "q" | "quit" => break,
            "?" | "help" => {
                println!("{HELP}");
                pending.clear();
                continue;
            }
            "doc" => {
                match doc(&ev, &scope, &arg) {
                    Ok(s) => println!("{s}"),
                    Err(e) => eprintln!("error: {e}"),
                }
                pending.clear();
                continue;
            }
            "e" | "edit" => {
                match edit_target(&ev, &scope, &arg).and_then(|(f, l)| edit(&f, l)) {
                    // As Nix: files read before the edit are read again.
                    Ok(()) => ev = crate::new_eval(cli)?,
                    Err(e) => eprintln!("error: {e}"),
                }
                pending.clear();
                continue;
            }
            "l" | "load" => {
                // As Nix: the path defaults to `default.nix` here.
                let path = match arg.is_empty() {
                    true => ".".to_string(),
                    false => arg.clone(),
                };
                scope.last_loaded = load(&ev, &mut scope, &path, true);
                pending.clear();
                continue;
            }
            "lf" | "load-flake" => {
                if arg.is_empty() {
                    eprintln!(
                        "error: cannot use ':load-flake' without a path specified. (Use '.' for the current working directory.)"
                    );
                } else {
                    scope.last_loaded = load(&ev, &mut scope, &arg, false);
                }
                pending.clear();
                continue;
            }
            "ll" | "last-loaded" => {
                if scope.last_loaded.is_empty() {
                    eprintln!("error: nothing has been loaded yet");
                }
                for name in &scope.last_loaded {
                    println!("{name}");
                }
                pending.clear();
                continue;
            }
            "r" | "reload" => {
                reload_with(&mut ev, cli, &mut scope, show_trace);
                pending.clear();
                continue;
            }
            "te" | "trace-enable" => {
                // As Nix: a bare `:te` toggles, `true` and `false` set.
                let next = match arg.as_str() {
                    "true" => true,
                    "false" => false,
                    "" => !show_trace,
                    a => {
                        eprintln!("error: unexpected argument '{a}' to :{cmd}");
                        pending.clear();
                        continue;
                    }
                };
                show_trace = next;
                println!("{}showing error traces", if next { "" } else { "not " });
                pending.clear();
                continue;
            }
            "a" | "add" => {
                let r = add_attrs(&ev, &mut scope, &body);
                match r {
                    Ok(names) => println!("Added {} variables.", names.len()),
                    Err(e) => eprintln!("{}", render_with_trace(&ev, show_trace, &e)),
                }
                pending.clear();
                continue;
            }
            "" => match binding {
                Some((k, _)) => {
                    // Kept only if the scope still parses with it.
                    let old = scope.vars.insert(k.clone(), body.clone());
                    if let Err(e) = ev.parse(&scope.wrap("null"), "«string»", &crate::cwd()) {
                        eprintln!("{}", render_with_trace(&ev, show_trace, &e));
                        match old {
                            Some(o) => scope.vars.insert(k, o),
                            None => scope.vars.remove(&k),
                        };
                    }
                    pending.clear();
                    continue;
                }
                None => arg.clone(),
            },
            "p" | "print" | "t" => arg.clone(),
            c if is_builder(c) => arg.clone(),
            c => {
                eprintln!("error: unknown command ':{c}'");
                pending.clear();
                continue;
            }
        };
        let src = scope.wrap(&expr);
        let r = ev.eval_string(&src, &crate::cwd());
        pending.clear();
        let out = r.and_then(|v| match cmd.as_str() {
            "t" => Ok(describe(ev.force(&v)?.type_name()).to_string()),
            "p" | "print" => {
                ev.deep_force(&v)?;
                // Strings come without their quotes and escapes.
                match ev.force(&v)? {
                    cranix_eval::value::Value::Str(ref s) => Ok(s.s.to_string()),
                    _ => print::print_pretty(&ev, &v, true, print::Limits::NONE),
                }
            }
            "b" | "bl" | "i" | "log" | "sh" | "u" => {
                Ok(ev.store.dir.print(&derivation_path(&ev, &v)?))
            }
            _ => {
                ev.force(&v)?;
                print::print_pretty(&ev, &v, false, print::Limits::REPL)
            }
        });
        match out {
            Ok(s) => match act_on(&ev, cli, &cmd, &s) {
                Ok(()) => {}
                Err(e) => eprintln!("error: {e}"),
            },
            Err(e) => eprintln!("{}", render_with_trace(&ev, show_trace, &e)),
        }
    }
    Ok(())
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

/// `:doc expr`: the documentation of the builtin `expr` names or
/// evaluates to.
fn doc(ev: &cranix_eval::Eval, scope: &Scope, expr: &str) -> Result<String, String> {
    let bare = expr.strip_prefix("builtins.").unwrap_or(expr);
    let bare = bare.strip_prefix("__").unwrap_or(bare);
    let name = if builtin_doc(bare).is_some() {
        bare.to_string()
    } else {
        let v = ev
            .eval_string(&scope.wrap(expr), &crate::cwd())
            .and_then(|v| ev.force(&v))
            .map_err(|e| e.msg.clone())?;
        match v {
            cranix_eval::value::Value::PrimOp(p) => p.op.name.to_string(),
            _ => return Err("value does not have documentation".into()),
        }
    };
    let (args, text) = builtin_doc(&name).ok_or("value does not have documentation")?;
    let args: String = args.split(' ').map(|a| format!(" {a}")).collect();
    let body: String = text
        .lines()
        .map(|l| {
            if l.is_empty() {
                "\n".into()
            } else {
                format!("    {l}\n")
            }
        })
        .collect();
    Ok(format!(
        "Synopsis: builtins.{name}{args}\n\n{}",
        body.trim_end()
    ))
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

/// The names `expr` (an expression of the scope) has as attributes, or
/// none when it fails or is no set.
fn attr_names(ev: &cranix_eval::Eval, scope: &Scope, expr: &str) -> Vec<String> {
    let src = scope.wrap(&format!(
        "let v = ({expr}); in if builtins.isAttrs v then builtins.concatStringsSep \"\\n\" (builtins.attrNames v) else \"\""
    ));
    ev.eval_string(&src, &crate::cwd())
        .and_then(|v| ev.force_plain_str(&v))
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// `:edit expr`: the file to edit and the line to start at, from a path,
/// or from the `meta.position` of a package, as Nix 2.35.6 finds them.
fn edit_target(
    ev: &cranix_eval::Eval,
    scope: &Scope,
    expr: &str,
) -> Result<(String, Option<u32>), String> {
    let src = scope.wrap(&format!(
        "let v = ({expr}); in \
         if builtins.isPath v then toString v \
         else if builtins.isAttrs v && v ? meta.position then v.meta.position \
         else \"\""
    ));
    let pos = ev
        .eval_string(&src, &crate::cwd())
        .and_then(|v| ev.force_str(&v).map(|s| s.s.to_string()))
        .map_err(|e| e.msg.clone())?;
    if pos.is_empty() {
        return Err(format!("cannot find position information for '{expr}'"));
    }
    Ok(match pos.rsplit_once(':') {
        Some((file, line)) if line.parse::<u32>().is_ok() => (file.to_string(), line.parse().ok()),
        _ => (pos, None),
    })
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
fn edit(file: &str, line: Option<u32>) -> Result<(), String> {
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

/// Tab completion for the text `before` the cursor: where the word being
/// completed starts, and its candidates.
fn completions(ev: &cranix_eval::Eval, scope: &Scope, before: &str) -> (usize, Vec<String>) {
    if !before.contains(char::is_whitespace) && before.starts_with(':') {
        let words = COMMANDS.iter().filter(|c| c.starts_with(before));
        return (0, words.map(|c| c.to_string()).collect());
    }
    let start = before
        .rfind(|c: char| !(c.is_alphanumeric() || "_'-.".contains(c)))
        .map_or(0, |i| i + 1);
    let word = &before[start..];
    let (names, prefix, partial) = match word.rsplit_once('.') {
        Some((path, partial)) if !path.is_empty() => {
            (attr_names(ev, scope, path), format!("{path}."), partial)
        }
        Some(_) => return (start, Vec::new()),
        None => {
            let mut names: Vec<String> = KEYWORDS.iter().map(|s| s.to_string()).collect();
            names.extend(scope.vars.keys().cloned());
            for set in &scope.sets {
                names.extend(attr_names(ev, scope, &format!("({})", set.set())));
            }
            (names, String::new(), word)
        }
    };
    let words = names
        .into_iter()
        .filter(|n| n.starts_with(partial))
        .map(|n| {
            if cranix_eval::print::is_ident(&n) {
                format!("{prefix}{n}")
            } else {
                format!("{prefix}{}", crate::profiles::nix_string(&n))
            }
        })
        .collect();
    (start, words)
}

/// Renders an error for stderr, with the traces of `show_trace`, in colour
/// when stderr is a terminal and `NO_COLOR` is unset.
fn render_with_trace(
    ev: &cranix_eval::Eval,
    show_trace: bool,
    e: &cranix_eval::EvalError,
) -> String {
    ev.render_error(
        e,
        &cranix_eval::RenderOptions {
            show_trace,
            color: std::io::stderr().is_terminal() && !crate::no_color(),
        },
    )
}

/// The derivation `v` evaluates to, as the commands that build it find it.
fn derivation_path(
    ev: &cranix_eval::Eval,
    v: &cranix_eval::value::Value,
) -> cranix_eval::R<cranix_core::StorePath> {
    use cranix_eval::eval::err;
    let path = match ev.force(v)? {
        cranix_eval::value::Value::Attrs(a) => match a.get_str("drvPath") {
            Some(d) => ev.force_str(&d)?.s.to_string(),
            None => {
                return err(
                    "expression did not evaluate to a valid derivation (no 'drvPath' attribute)",
                );
            }
        },
        // As Nix: a string that names a derivation, with the context Nix's
        // derivations carry.
        cranix_eval::value::Value::Str(s) => s.s.to_string(),
        _ => return err("expression does not evaluate to a derivation, so I can't build it"),
    };
    // A `.drv` that the store holds is a valid derivation.
    if !path.ends_with(".drv") {
        return err("expression does not evaluate to a derivation, so I can't build it");
    }
    let p = match ev.store.dir.parse(&path) {
        Ok(p) => p,
        Err(_) => {
            return err(format!(
                "expression evaluated to invalid derivation '{path}'"
            ));
        }
    };
    if !ev.store.is_valid(&p) {
        return err(format!(
            "expression evaluated to invalid derivation '{path}'"
        ));
    }
    Ok(p)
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
/// Builds the inputs of `drv` and starts the bash shell of its build
/// environment, as `nix-shell DRV` does.
fn shell_env(
    ev: &cranix_eval::Eval,
    cli: &Cli,
    drv: &cranix_core::StorePath,
) -> Result<(), String> {
    let (rc, tmp, env) = crate::flake_cmd::dev_env(ev, cli, drv)?;
    crate::flake_cmd::run_shell(ev, cli, &env, &rc, &tmp, None)
}

/// `:log drv`: the build log of `drv`, printed as the builder wrote it.
/// `:log drv`: the build log of `drv`, printed as the builder wrote it.
fn log(ev: &cranix_eval::Eval, drv: &cranix_core::StorePath) -> Result<(), String> {
    let path = ev.store.log_path(drv);
    if !path.exists() {
        return Err(format!(
            "build log of '{}' is not available",
            ev.store.dir.print(drv)
        ));
    }
    let text = std::fs::read(&path).map_err(|e| format!("reading '{}': {e}", path.display()))?;
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    out.write_all(&text)
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// What a command does once its expression evaluated to the string `value`.
fn act_on(ev: &cranix_eval::Eval, cli: &Cli, cmd: &str, value: &str) -> Result<(), String> {
    match cmd {
        "b" | "bl" => {
            let drv = ev.store.dir.parse(value)?;
            let outs = build(ev, cli, &drv, cmd == "bl")?;
            println!("This derivation produced the following outputs:");
            for (name, p) in outs {
                if cmd == "bl" {
                    // As Nix: the link `:bl` made is what it names.
                    println!("  ./repl-result-{name} -> {p}");
                } else {
                    println!("  {name} -> {p}");
                }
            }
            Ok(())
        }
        "i" => install(ev, cli, &ev.store.dir.parse(value)?),
        "log" => log(ev, &ev.store.dir.parse(value)?),
        "sh" => shell_env(ev, cli, &ev.store.dir.parse(value)?),
        "u" => {
            let drv = ev.store.dir.parse(value)?;
            build(ev, cli, &drv, false)?;
            shell_env(ev, cli, &drv)
        }
        _ => {
            println!("{value}");
            Ok(())
        }
    }
}

/// How Nix's `:t` names a type.
fn describe(t: &str) -> &str {
    match t {
        "int" => "an integer",
        "float" => "a float",
        "bool" => "a Boolean",
        "string" => "a string",
        "path" => "a path",
        "null" => "null",
        "set" => "a set",
        "list" => "a list",
        "lambda" => "a function",
        t => t,
    }
}

/// `:r`: reads the variables and the loaded files and flakes again. A file
/// that fails to load keeps the attributes it bound and stays in the list
/// for the next reload, as Nix keeps it.
fn reload_with(ev: &mut Rc<cranix_eval::Eval>, cli: &Cli, scope: &mut Scope, show_trace: bool) {
    match crate::new_eval(cli) {
        Ok(e) => *ev = e,
        Err(e) => return eprintln!("error: {e}"),
    }
    let vars = std::mem::take(&mut scope.vars);
    for (k, v) in vars {
        scope.vars.insert(k.clone(), v);
        if let Err(e) = ev.parse(&scope.wrap("null"), "«string»", &crate::cwd()) {
            eprintln!("{}", render_with_trace(ev, show_trace, &e));
            scope.vars.remove(&k);
        }
    }
    // Files and flakes are read again in place, so their order among the
    // sets stays as it was.
    let sets = std::mem::take(&mut scope.sets);
    for set in sets {
        match set {
            Loaded::File(path) => scope.last_loaded = load(ev, scope, &path, true),
            Loaded::Flake(r) => scope.last_loaded = load(ev, scope, &r, false),
            Loaded::Expr(expr) => scope.sets.push(Loaded::Expr(expr)),
        }
    }
}

/// `:l path` or `:lf ref`: adds what it names to the scope and returns the
/// attributes it bound. A failed load prints its error and leaves the scope
/// as it was, as a failure inside Nix's `try` unwinds its environment.
fn load(ev: &cranix_eval::Eval, scope: &mut Scope, arg: &str, file: bool) -> Vec<String> {
    let loaded = if file {
        scope.load_file(ev, arg)
    } else {
        scope.load_flake(ev, arg)
    };
    match loaded {
        Ok(names) => names,
        Err(e) => {
            eprintln!("{}", render_with_trace(ev, false, &e));
            scope.last_loaded.clone()
        }
    }
}

/// `:a`: adds the attributes of the set `expr` evaluates to to the scope
/// and returns their names. The expression itself becomes part of the
/// scope, so that a lambda, a derivation or a string with context keeps
/// its value; the names are read from the set it evaluates to.
fn add_attrs(ev: &cranix_eval::Eval, scope: &mut Scope, expr: &str) -> cranix_eval::R<Vec<String>> {
    let v = ev.eval_string(&scope.wrap(expr), &crate::cwd())?;
    ev.force_attrs(&v).map_err(|mut e| {
        e.trace.push(cranix_eval::error::Frame::new(
            "while evaluating an attribute set to be merged in the global scope",
            None,
        ));
        e
    })?;
    let names = scope.add_set(ev, Loaded::Expr(expr.to_string()))?;
    scope.last_loaded = names.clone();
    Ok(names)
}

/// Whether a parse error is only the input ending early, so that more
/// lines may complete it.
fn incomplete(msg: &str) -> bool {
    msg.contains("unexpected end of file")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn closed(line: &str) -> Option<String> {
        binding(line).and_then(|(_, e)| match e {
            Expr::Closed(text, more) if more.is_empty() => Some(text),
            _ => None,
        })
    }

    #[test]
    fn bindings_and_comparisons() {
        assert_eq!(closed("x = 1"), Some("1".into()));
        assert_eq!(
            closed("pkgs = import <nixpkgs> { };"),
            Some("import <nixpkgs> { }".into())
        );
        assert_eq!(binding("x == 1"), None);
        assert_eq!(binding("{ a = 1; }"), None);
        assert_eq!(binding("f { a = 1; }"), None);
    }

    #[test]
    fn a_binding_reads_on_only_from_inside_the_expression() {
        // A line that ends inside an expression reads on; one that ends
        // outside it is complete, and the lines after it are read next.
        assert!(matches!(binding("f = {"), Some((_, Expr::Open(_)))));
        assert!(matches!(
            binding("f = {\n a = 1;"),
            Some((_, Expr::Open(_)))
        ));
        assert!(matches!(binding("x ="), Some((_, Expr::Open(_)))));
        assert!(matches!(
            binding("x = 1 +\n2"),
            Some((_, Expr::Closed(text, more))) if text == "1 +" && more == "2"
        ));
        assert!(matches!(
            binding("x = 1\ny = 2"),
            Some((_, Expr::Closed(text, more))) if text == "1" && more == "y = 2"
        ));
    }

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

    fn test_cli() -> Cli {
        crate::parse_cli(vec!["cranix".to_string()]).expect("parsing the command line")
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
    fn edit_finds_paths_and_package_positions() {
        let ev = test_eval("edit");
        let scope = Scope::default();
        assert_eq!(
            edit_target(&ev, &scope, "/a/b.nix"),
            Ok(("/a/b.nix".into(), None))
        );
        assert_eq!(
            edit_target(&ev, &scope, "{ meta.position = \"/p/default.nix:7\"; }"),
            Ok(("/p/default.nix".into(), Some(7)))
        );
        assert!(edit_target(&ev, &scope, "1").is_err());
    }

    #[test]
    fn scope_wraps_vars_and_sets() {
        let mut s = Scope::default();
        s.vars.insert("x".into(), "1".into());
        s.sets.push(Loaded::Expr("{ y = 2; }".into()));
        assert_eq!(
            s.wrap("x + y"),
            "with ({ y = 2; }); let x = (1); in (\nx + y\n)"
        );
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
    }

    #[test]
    fn loaded_files_bind_their_attributes() {
        let ev = test_eval("loaded");
        let dir = std::env::temp_dir().join(format!("cranix-repl-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.nix");
        std::fs::write(&f, "{ one = 1; two = { x = 2; }; }").unwrap();
        let mut scope = Scope::default();
        assert_eq!(
            scope.load_file(&ev, f.to_str().unwrap()).unwrap(),
            ["one", "two"]
        );
        assert_eq!(scope.sets, [Loaded::File(f.to_str().unwrap().to_string())]);
        let v = ev.eval_string(&scope.wrap("two.x"), "/").unwrap();
        assert_eq!(ev.force_int(&v).unwrap(), 2);
        // Reading it again prefers the attributes of the file read again.
        std::fs::write(&f, "{ one = 2; }").unwrap();
        let ev = test_eval("loaded-again");
        assert_eq!(scope.load_file(&ev, f.to_str().unwrap()).unwrap(), ["one"]);
        let v = ev.eval_string(&scope.wrap("one"), "/").unwrap();
        assert_eq!(ev.force_int(&v).unwrap(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_reads_the_loaded_files_again() {
        let ev = test_eval("reload");
        let dir = std::env::temp_dir().join(format!("cranix-repl-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.nix");
        std::fs::write(&f, "{ one = 1; }").unwrap();
        let mut scope = Scope::default();
        let mut ev = Rc::clone(&ev);
        scope.last_loaded = scope.load_file(&ev, f.to_str().unwrap()).unwrap();
        scope.vars.insert("x".to_string(), "1".to_string());
        std::fs::write(&f, "{ one = 5; }").unwrap();
        // Each reload reads the file again, and keeps it loaded.
        for _ in 0..2 {
            reload_with(&mut ev, &test_cli(), &mut scope, false);
            assert_eq!(scope.vars.get("x"), Some(&"1".to_string()));
            assert_eq!(scope.last_loaded, ["one"]);
            assert_eq!(scope.sets, [Loaded::File(f.to_str().unwrap().to_string())]);
            let v = ev.eval_string(&scope.wrap("one"), "/").unwrap();
            assert_eq!(ev.force_int(&v).unwrap(), 5);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attributes_are_added_to_the_scope() {
        let ev = test_eval("add");
        let mut scope = Scope::default();
        assert_eq!(
            add_attrs(&ev, &mut scope, "{ z = 1; q = \"s\"; }").unwrap(),
            ["q", "z"]
        );
        assert_eq!(scope.last_loaded, ["q", "z"]);
        assert_eq!(scope.sets, [Loaded::Expr("{ z = 1; q = \"s\"; }".into())]);
        let v = ev.eval_string(&scope.wrap("z + 1"), "/").unwrap();
        assert_eq!(ev.force_int(&v).unwrap(), 2);
        assert!(add_attrs(&ev, &mut scope, "1").is_err());
        assert_eq!(scope.sets, [Loaded::Expr("{ z = 1; q = \"s\"; }".into())]);
    }

    #[test]
    fn added_values_keep_their_expression() {
        let ev = test_eval("add-values");
        let mut scope = Scope::default();
        add_attrs(&ev, &mut scope, "{ f = x: x + 1; s = \"a\"; }").unwrap();
        add_attrs(&ev, &mut scope, "{ g = y: y * 2; }").unwrap();
        let v = ev.eval_string(&scope.wrap("f (g 2)"), "/").unwrap();
        assert_eq!(ev.force_int(&v).unwrap(), 5);
        let v = ev.eval_string(&scope.wrap("s + \"b\""), "/").unwrap();
        assert_eq!(ev.force_plain_str(&v).unwrap(), "ab");
    }

    #[test]
    fn a_failed_load_keeps_the_scope() {
        let ev = test_eval("failed-load");
        let mut scope = Scope::default();
        assert!(scope.load_file(&ev, "/nonexistent/a.nix").is_err());
        assert!(scope.sets.is_empty());
        assert!(scope.last_loaded.is_empty());
    }

    #[test]
    fn open_expressions_continue_on_the_next_line() {
        assert!(opens_more("{"));
        assert!(opens_more("{ a = 1;"));
        assert!(opens_more("let a = 1;"));
        assert!(opens_more("\"open"));
        assert!(!opens_more("{ a = 1; }"));
        assert!(!opens_more("let a = 1; in a"));
        assert!(!opens_more("1 + 2"));
    }

    fn pretty(ev: &cranix_eval::Eval, src: &str, strict: bool, limits: print::Limits) -> String {
        let v = ev.eval_string(src, "/").expect("evaluating");
        if strict {
            ev.deep_force(&v).expect("forcing");
        } else {
            ev.force(&v).expect("forcing");
        }
        print::print_pretty(ev, &v, strict, limits).expect("printing")
    }

    #[test]
    fn flat_values_stay_on_one_line() {
        let ev = test_eval("flat");
        let p = |s| pretty(&ev, s, true, print::Limits::NONE);
        assert_eq!(
            p("{ a = 1; b = [ 2 3 ]; }"),
            "{\n  a = 1;\n  b = [ 2 3 ];\n}"
        );
        assert_eq!(p("{ a = 1; b = \"x\"; }"), "{ a = 1; b = \"x\"; }");
        assert_eq!(p("[ 1 [ ] { } ]"), "[ 1 [ ] { } ]");
    }

    #[test]
    fn nested_values_are_indented() {
        let ev = test_eval("nested");
        assert_eq!(
            pretty(
                &ev,
                "{ a.b = [ 1 { c = 2; } ]; d = 3; }",
                true,
                print::Limits::NONE
            ),
            "{\n  a = {\n    b = [\n      1\n      { c = 2; }\n    ];\n  };\n  d = 3;\n}"
        );
    }

    #[test]
    fn repl_limits_elide_deep_and_long_values() {
        let ev = test_eval("limits");
        assert_eq!(
            pretty(&ev, "{ a.b.c.d = 1; }", true, print::Limits::REPL),
            "{\n  a = {\n    b = {\n      c = { «…» };\n    };\n  };\n}"
        );
        assert_eq!(
            pretty(&ev, "builtins.genList (x: x) 60", true, print::Limits::REPL),
            format!(
                "[ {} «10 items elided» ]",
                (0..50).map(|i| i.to_string()).collect::<Vec<_>>().join(" ")
            )
        );
        assert_eq!(
            pretty(
                &ev,
                "{ a = 1; b = 2; c = 3; }",
                true,
                print::Limits {
                    max_depth: 3,
                    max_items: 2
                }
            ),
            "{ a = 1; b = 2; «1 attributes elided» }"
        );
        assert_eq!(
            pretty(
                &ev,
                "builtins.genList (x: { inherit x; }) 3",
                false,
                print::Limits::REPL
            ),
            "[ «thunk» «thunk» «thunk» ]"
        );
    }
}
