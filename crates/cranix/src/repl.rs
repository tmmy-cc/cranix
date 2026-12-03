//! `nix repl`: reads expressions and prints their values. Variables bound
//! with `x = …`, files loaded with `:l` and flakes loaded with `:lf` stay
//! in scope for later lines.

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal};

use cranix_eval::print;

use crate::Cli;
use crate::lineedit::{Editor, Input};

const HELP: &str = "\
The following commands are available:

  <expr>        Evaluate and print expression
  <x> = <expr>  Bind expression to variable
  :b <expr>     Build a derivation
  :doc <expr>   Show documentation of a builtin function
  :e <expr>     Open package or function in $EDITOR
  :l <path>     Load Nix expression and add it to scope
  :lf <ref>     Load Nix flake and add it to scope
  :p <expr>     Evaluate and print expression recursively
  :t <expr>     Describe result of evaluation
  :q            Exit nix-repl
  :?            Show this help

Tab completes variables, attribute paths and commands; the history is kept
in $XDG_STATE_HOME/cranix/repl-history.";

/// What is in scope: variables, and sets whose attributes are.
#[derive(Default)]
struct Scope {
    vars: BTreeMap<String, String>,
    sets: Vec<String>,
}

impl Scope {
    /// `expr` with the scope around it, as source text.
    fn wrap(&self, expr: &str) -> String {
        let mut s = String::new();
        for set in &self.sets {
            s.push_str(&format!("with ({set}); "));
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

    fn load_file(&mut self, path: &str) {
        let p = if path.starts_with('/') || path.starts_with('<') {
            path.to_string()
        } else {
            format!("./{path}")
        };
        self.sets.push(format!(
            "let x = import {p}; in if builtins.isFunction x then x {{ }} else x"
        ));
    }

    fn load_flake(&mut self, r: &str) {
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
        self.sets.push(format!(
            "let f = builtins.getFlake {}; in f // (f.inputs or {{ }})",
            crate::profiles::nix_string(&r)
        ));
    }
}

/// `x = expr` (not `x == …`), as the variable and the expression.
fn binding(line: &str) -> Option<(String, String)> {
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
    Some((
        name.to_string(),
        rest.trim().trim_end_matches(';').to_string(),
    ))
}

pub fn cmd_repl(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut scope = Scope::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-f" | "--file" => scope.load_file(it.next().ok_or("--file requires an argument")?),
            "--expr" => scope
                .sets
                .push(it.next().ok_or("--expr requires an argument")?.clone()),
            "--impure" => {}
            _ if a.starts_with('-') => return Err(format!("nix repl: unknown option '{a}'")),
            // As Nix: a file or directory is loaded as an expression,
            // anything else as a flake.
            _ if std::path::Path::new(a).is_file()
                || std::path::Path::new(a).join("default.nix").is_file()
                    && !std::path::Path::new(a).join("flake.nix").is_file() =>
            {
                scope.load_file(a)
            }
            _ => scope.load_flake(a),
        }
    }
    let mut ev = crate::new_eval(cli)?;
    let interactive = std::io::stdin().is_terminal();
    if interactive {
        eprintln!("cranix repl, compatible with Nix 2.24\nType :? for help.");
    }
    // Locked only off a terminal: the line editor reads stdin itself.
    let mut lines = (!interactive).then(|| std::io::stdin().lock().lines());
    let mut editor = Editor::new(crate::lineedit::history_file());
    let mut pending = String::new();
    loop {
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
            match lines.as_mut().and_then(|l| l.next()) {
                Some(l) => l.map_err(|e| e.to_string())?,
                None => break,
            }
        };
        if pending.is_empty() && line.trim().is_empty() {
            continue;
        }
        pending.push_str(&line);
        pending.push('\n');
        let input = pending.trim().to_string();
        let (cmd, arg) = match input.strip_prefix(':') {
            Some(c) => {
                let (c, a) = c.split_once(char::is_whitespace).unwrap_or((c, ""));
                (c.to_string(), a.trim().to_string())
            }
            None => (String::new(), input.clone()),
        };
        // Input that ends early continues on the next line.
        let body = binding(&arg).map_or(arg.clone(), |(_, v)| v);
        let takes_expr = matches!(
            cmd.as_str(),
            "" | "p" | "print" | "t" | "type" | "b" | "build"
        );
        if takes_expr
            && let Err(e) = ev.parse(&body, "«string»", &crate::cwd())
            && incomplete(&e.to_string())
        {
            continue;
        }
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
                scope.load_file(&arg);
                pending.clear();
                continue;
            }
            "lf" | "load-flake" => {
                scope.load_flake(&arg);
                pending.clear();
                continue;
            }
            "" => match binding(&arg) {
                Some((k, v)) => {
                    // Kept only if the scope still parses with it.
                    let old = scope.vars.insert(k.clone(), v);
                    if let Err(e) = ev.parse(&scope.wrap("null"), "«string»", &crate::cwd()) {
                        eprintln!("{}", crate::render_error(&ev, cli, &e));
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
            "p" | "print" | "t" | "type" | "b" | "build" => arg.clone(),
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
            "t" | "type" => Ok(describe(ev.force(&v)?.type_name()).to_string()),
            "p" | "print" => {
                ev.deep_force(&v)?;
                print::print_pretty(&ev, &v, true, print::Limits::NONE)
            }
            "b" | "build" => {
                let a = ev.force_attrs(&v)?;
                let drv = a
                    .get_str("drvPath")
                    .ok_or(())
                    .or_else(|_| cranix_eval::eval::err("expression is not a derivation"))?;
                Ok(ev.force_str(&drv)?.s.clone())
            }
            _ => {
                ev.force(&v)?;
                print::print_pretty(&ev, &v, false, print::Limits::REPL)
            }
        });
        match out {
            Ok(s) if matches!(cmd.as_str(), "b" | "build") => match build(&ev, cli, &s) {
                Ok(outs) => {
                    println!("\nThis derivation produced the following outputs:");
                    for (name, p) in outs {
                        println!("  {name} -> {p}");
                    }
                }
                Err(e) => eprintln!("error: {e}"),
            },
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("{}", crate::render_error(&ev, cli, &e)),
        }
    }
    Ok(())
}

/// Nix 2.24's documentation of the builtins, from `nix __dump-language`:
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
    ":b",
    ":build",
    ":doc",
    ":e",
    ":edit",
    ":help",
    ":l",
    ":lf",
    ":load",
    ":load-flake",
    ":p",
    ":print",
    ":q",
    ":quit",
    ":t",
    ":type",
];

/// The names `expr` (an expression of the scope) has as attributes, or
/// none when it fails or is no set.
fn attr_names(ev: &cranix_eval::Eval, scope: &Scope, expr: &str) -> Vec<String> {
    let src = scope.wrap(&format!(
        "let v = ({expr}); in if builtins.isAttrs v then builtins.concatStringsSep \"\\n\" (builtins.attrNames v) else \"\""
    ));
    ev.eval_string(&src, &crate::cwd())
        .and_then(|v| ev.force_str(&v).map(|s| s.s.to_string()))
        .map(|s| s.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// `:edit expr`: the file to edit and the line to start at, from a path,
/// or from the `meta.position` of a package, as Nix 2.24 finds them.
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
                names.extend(attr_names(ev, scope, &format!("({set})")));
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

/// Builds the derivation at `drv` and returns its outputs.
fn build(ev: &cranix_eval::Eval, cli: &Cli, drv: &str) -> Result<Vec<(String, String)>, String> {
    let d = ev.store.dir.parse(drv)?;
    let mut opts = crate::build_options(cli);
    crate::remote::configure_builders(&mut opts, &cli.settings.builders)?;
    let res = ev.store.realise(std::slice::from_ref(&d), &opts)?;
    Ok(res
        .get(&d)
        .map(|o| {
            o.iter()
                .map(|(n, p)| (n.clone(), ev.store.dir.print(p)))
                .collect()
        })
        .unwrap_or_default())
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

/// Whether a parse error is only the input ending early, so that more
/// lines may complete it.
fn incomplete(msg: &str) -> bool {
    msg.contains("unexpected end of file")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bindings_and_comparisons() {
        assert_eq!(binding("x = 1"), Some(("x".into(), "1".into())));
        assert_eq!(
            binding("pkgs = import <nixpkgs> { };"),
            Some(("pkgs".into(), "import <nixpkgs> { }".into()))
        );
        assert_eq!(binding("x == 1"), None);
        assert_eq!(binding("{ a = 1; }"), None);
        assert_eq!(binding("f { a = 1; }"), None);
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

    fn test_eval(name: &str) -> std::rc::Rc<cranix_eval::Eval> {
        let root = std::env::temp_dir().join(format!("cranix-repl-{name}-{}", std::process::id()));
        let store = cranix_store::Store::open_at(&root).expect("opening a temporary store");
        let opts = cranix_eval::Options {
            search_path: Vec::new(),
            system: "x86_64-linux".into(),
            pure: true,
            trace_verbose: false,
            experimental_features: Default::default(),
            resolve_search: None,
            deprecations: Default::default(),
            literal_lints: Default::default(),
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
        s.sets.push("{ y = 2; }".into());
        assert_eq!(
            s.wrap("x + y"),
            "with ({ y = 2; }); let x = (1); in (\nx + y\n)"
        );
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
