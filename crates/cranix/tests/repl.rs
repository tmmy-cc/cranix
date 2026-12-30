//! `repl` run without a terminal, as a script pipes it in: the commands of
//! Nix 2.35.6, their aliases, and what they do to the scope.

use std::fs;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::process::{Command, Output, Stdio};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Repl {
    root: std::path::PathBuf,
}

impl Repl {
    fn new(name: &str) -> Repl {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-repl-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("files")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        Repl { root }
    }

    /// Runs the repl on `input`, from the root, and returns its output.
    fn run(&self, input: &str) -> Output {
        self.run_with(input, &[])
    }

    /// Runs the repl with `args` on `input`, from the root.
    fn run_with(&self, input: impl AsRef<[u8]>, args: &[&str]) -> Output {
        finish(&mut self.command(args), input.as_ref())
    }

    /// Runs the repl on `input` with the program `editor` as `$EDITOR`.
    fn edit(&self, input: &str, editor: &std::path::Path) -> Output {
        finish(self.command(&[]).env("EDITOR", editor), input.as_bytes())
    }

    /// The repl with `args`, started from the root.
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(CRANIX);
        c.env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env("HOME", self.root.join("home"))
            .env("NIX_PATH", "")
            .env_remove("NIX_PROFILE")
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(self.root.join("store"))
            .arg("repl")
            .args(args)
            .current_dir(&self.root);
        c
    }
}

/// The output of `c` for `input`.
fn finish(c: &mut Command, input: &[u8]) -> Output {
    let mut c = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.as_mut().unwrap().write_all(input).unwrap();
    c.wait_with_output().unwrap()
}

impl Drop for Repl {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The lines of `output` that are not blank, without their colours.
fn lines(output: &[u8]) -> Vec<String> {
    let mut text = String::new();
    for (n, part) in String::from_utf8_lossy(output).split("\x1b[").enumerate() {
        text.push_str(match n {
            0 => part,
            _ => part.split_once('m').map_or("", |(_, rest)| rest),
        });
    }
    text.lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

#[test]
fn help_lists_the_commands_of_nix() {
    let repl = Repl::new("help");
    let o = repl.run(":?\n:q\n");
    assert!(o.status.success());
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    for line in [
        "  :a, :add <expr>              Add attributes from resulting set to scope",
        "  :bl <expr>                   Build a derivation, creating GC roots in the",
        "  :i <expr>                    Build derivation, then install result into",
        "  :ll, :last-loaded            Show most recently loaded variables added to scope",
        "  :r, :reload                  Reload all files",
        "  :sh <expr>                   Build dependencies of derivation, then start",
        "  :te, :trace-enable [bool]    Enable, disable or toggle showing traces for",
        "  :?, :help                    Brings up this help menu",
    ] {
        assert!(text.contains(line), "{line} in {text}");
    }
    // `:help` is the same menu.
    let h = repl.run(":help\n:q\n");
    assert_eq!(h.stdout, o.stdout);
}

#[test]
fn traces_are_switched_by_trace_enable() {
    let repl = Repl::new("trace");
    let o = repl.run(":te\nundef\n:te false\nundef\n:te true\nundef\n:te foo\n:q\n");
    assert!(o.status.success());
    let out = lines(&o.stdout);
    let err = lines(&o.stderr);
    assert_eq!(
        out,
        [
            "showing error traces",
            "not showing error traces",
            "showing error traces"
        ]
    );
    assert_eq!(
        err.last().map(String::as_str),
        Some("error: unexpected argument 'foo' to :te")
    );
    // The second error shows no traces: only the message and its line.
    let short = err
        .iter()
        .filter(|l| l.contains("undefined variable 'undef'"))
        .nth(1)
        .expect("the second error");
    let after: Vec<&String> = err
        .iter()
        .skip_while(|l| l != &short)
        .skip(1)
        .take_while(|l| !l.contains("undefined variable"))
        .collect();
    assert!(!after.iter().any(|l| l.contains("while")), "{after:?}");
}

#[test]
fn add_binds_the_attributes_of_a_set() {
    let repl = Repl::new("add");
    let o = repl.run(
        ":te false\n\
         :a { z = 1; q = \"s\"; }\n\
         z\n\
         q\n\
         :ll\n\
         :add { a = 2; }\n\
         a + z\n\
         :a 1\n\
         :q\n",
    );
    assert!(o.status.success());
    let out = lines(&o.stdout);
    assert_eq!(
        out,
        ["not showing error traces", "1", "\"s\"", "q", "z", "3"]
    );
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        err.contains("while evaluating an attribute set to be merged in the global scope"),
        "{err}"
    );
    assert!(
        err.contains("expected a set but found an integer: 1"),
        "{err}"
    );
}

#[test]
fn nothing_is_loaded_before_load() {
    let repl = Repl::new("last-loaded");
    let o = repl.run(":ll\n:last-loaded\n:q\n");
    assert!(o.status.success());
    assert_eq!(
        reports(&o),
        [
            "error: nothing has been loaded yet",
            "error: nothing has been loaded yet"
        ]
    );
}

#[test]
fn load_and_reload_read_files() {
    let repl = Repl::new("reload");
    fs::write(
        repl.root.join("files/a.nix"),
        "{ one = 1; two = { x = 2; }; }",
    )
    .unwrap();
    let o = repl.run(
        ":te false\n\
         :l files/a.nix\n\
         :ll\n\
         two.x\n\
         :q\n",
    );
    assert!(o.status.success());
    assert_eq!(
        lines(&o.stdout),
        ["not showing error traces", "one", "two", "2"]
    );

    // `:r` reads the files again, so a changed file gives new values.
    fs::write(
        repl.root.join("files/a.nix"),
        "{ one = 7; two = { x = 3; }; }",
    )
    .unwrap();
    let changed = fs::read_to_string(repl.root.join("files/a.nix")).unwrap();
    assert!(changed.contains("one = 7"));
    let o = repl.run(
        ":te false\n\
         :load files/a.nix\n\
         :r\n\
         one + two.x\n\
         :q\n",
    );
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "10"]);
}

#[test]
fn log_without_a_build_log_fails() {
    let repl = Repl::new("log");
    let system = cranix_store::build::host_system();
    let drv = format!(
        "(derivation {{ name = \"repl-unlogged\"; system = \"{system}\"; builder = \"/bin/sh\"; args = [ \"-c\" \"echo hi > $out\" ]; }})"
    );
    let o = repl.run(&format!(":te false\n:log {drv}\n:q\n"));
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        err.contains("is not available") && err.contains("repl-unlogged.drv"),
        "{err}"
    );
}

#[test]
fn install_refuses_a_profile_environment() {
    let repl = Repl::new("install-env");
    let profile = repl.root.join("state/nix/profiles/profile");
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join("manifest.json"), "[ ]\n").unwrap();
    fs::create_dir_all(repl.root.join("home")).unwrap();
    std::os::unix::fs::symlink(&profile, repl.root.join("home/.nix-profile")).unwrap();
    let system = cranix_store::build::host_system();
    let drv = format!(
        "(derivation {{ name = \"repl-env\"; system = \"{system}\"; builder = \"/bin/sh\"; args = [ \"-c\" \"echo hi > $out\" ]; }})"
    );
    let o = repl.run(&format!(":te false\n:i {drv}\n:q\n"));
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        err.contains(&format!(
            "profile \"{}\" is incompatible with 'nix-env'; please use 'nix profile' instead",
            profile.display()
        )),
        "{err}"
    );
    // The environment is left alone.
    assert_eq!(
        fs::read_to_string(profile.join("manifest.json")).unwrap(),
        "[ ]\n"
    );
    assert_eq!(
        fs::read_link(repl.root.join("home/.nix-profile")).unwrap(),
        profile
    );
    assert_eq!(
        fs::read_dir(repl.root.join("state/nix/profiles"))
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn install_adds_the_package_to_the_profile() {
    let repl = Repl::new("install");
    let system = cranix_store::build::host_system();
    let drv = format!(
        "(derivation {{ name = \"repl-installed\"; system = \"{system}\"; builder = \"/bin/sh\"; args = [ \"-c\" \"echo hi > $out\" ]; }})"
    );
    let o = repl.run(&format!(":te false\n:i {drv}\n:q\n"));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("installing 'repl-installed'"), "{err}");
    let profile = repl.root.join("state/nix/profiles/profile");
    assert_eq!(
        fs::read_link(repl.root.join("home/.nix-profile")).unwrap(),
        repl.root.join("state/nix/profiles/profile")
    );
    let manifest = fs::read_to_string(find_file(&profile, "manifest.nix").unwrap()).unwrap();
    assert!(manifest.contains("repl-installed"), "{manifest}");
}

#[test]
fn reload_reads_the_files_again_and_again() {
    let repl = Repl::new("reload-twice");
    let file = repl.root.join("files/a.nix");
    fs::write(&file, "{ one = 1; }").unwrap();
    // Each `:r` reads the file again, with the scope it built before.
    let o = repl.run_with(
        ":te false\n\
         :l files/a.nix\n\
         :r\n\
         :r\n\
         one + three\n\
         :q\n",
        &["--expr", "{ three = 3; }"],
    );
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "4"]);
    fs::write(&file, "{ one = 5; }").unwrap();
    let o = repl.run(":te false\n:l files/a.nix\n:r\n:r\none\n:q\n");
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "5"]);
}

#[test]
fn add_keeps_lambdas_derivations_and_context() {
    let repl = Repl::new("add-values");
    let system = cranix_store::build::host_system();
    let o = repl.run(&format!(
        ":te false\n\
         :a {{ f = x: x + 1; }}\n\
         f 3\n\
         :a {{ d = derivation {{ name = \"added\"; system = \"{system}\"; builder = \"/bin/sh\"; }}; }}\n\
         d.name\n\
         :a {{ p = \"${{toString ./files}}//${{toString ./files}}\"; }}\n\
         p\n\
         :q\n"
    ));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = lines(&o.stdout);
    assert_eq!(
        out,
        [
            "not showing error traces",
            "4",
            "\"added\"",
            // The string keeps the context of the files it names.
            &format!(
                "\"{}/files//{}/files\"",
                repl.root.display(),
                repl.root.display()
            )
        ]
    );
}

#[test]
fn failed_load_keeps_the_scope_and_the_loaded_names() {
    let repl = Repl::new("failed-load");
    fs::write(repl.root.join("files/a.nix"), "{ one = 1; two = 2; }").unwrap();
    let o = repl.run(
        ":te false\n\
         :l files/a.nix\n\
         :l files/missing.nix\n\
         :ll\n\
         :q\n",
    );
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("missing.nix"), "{err}");
    // The error is reported, and `:ll` still names what loaded last.
    assert_eq!(lines(&o.stdout), ["not showing error traces", "one", "two"]);
}

#[test]
fn build_commands_fail_on_values_that_are_no_derivations() {
    let repl = Repl::new("build");
    let o = repl.run(":te false\n:b 1\n:bl 1\n:i 1\n:sh 1\n:log 1\n:q\n");
    assert!(o.status.success());
    assert_eq!(
        reports(&o),
        ["error: expression does not evaluate to a derivation, so I can't build it"; 5]
    );
}

/// The lines of what the repl reports after its banner.
fn reports(o: &Output) -> Vec<String> {
    let all = lines(&o.stderr);
    assert_eq!(all[1], "Type :? for help.");
    all[2..].to_vec()
}

/// The directories named `name` under `dir`, `depth` levels deep.
fn find_dir(dir: &std::path::Path, name: &str, depth: usize) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    if depth > 6 {
        return found;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return found;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == name) {
                found.push(p.clone());
            } else {
                found.extend(find_dir(&p, name, depth + 1));
            }
        }
    }
    found
}

/// A file named `name` under `dir`, if there is one at any depth.
fn find_file(dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    for e in fs::read_dir(dir).ok()?.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(f) = find_file(&p, name) {
                return Some(f);
            }
        } else if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
    }
    None
}

#[test]
fn build_creates_result_roots_for_bl() {
    let repl = Repl::new("bl");
    let system = cranix_store::build::host_system();
    let drv = format!(
        "(derivation {{ name = \"repl-test\"; system = \"{system}\"; builder = \"/bin/sh\"; args = [ \"-c\" \"echo hi > $out\" ]; }})"
    );
    let o = repl.run(&format!(":te false\n:b {drv}\n:bl {drv}\n:log {drv}\n:q\n"));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let path = out
        .lines()
        .find_map(|l| l.strip_prefix("  ./repl-result-out -> "))
        .expect("the output of the derivation");
    // `:b` names the outputs, as the outputs themselves.
    assert!(out.contains(&format!("  out -> {path}")), "{out}");
    // The log of a derivation built here is what the builder wrote.
    assert!(out.contains("hi"), "{out}");
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!err.contains("not available"), "{err}");
    let link = repl.root.join("repl-result-out");
    assert_eq!(fs::read_link(&link).unwrap().to_str(), Some(path));
    // The link is registered as an indirect GC root of the store.
    assert!(
        find_dir(&repl.root, "auto", 0)
            .iter()
            .any(|d| fs::read_dir(d)
                .map(|e| e
                    .flatten()
                    .any(|e| fs::read_link(e.path()).is_ok_and(|t| t == link)))
                .unwrap_or(false)),
        "no GC root for {}",
        link.display()
    );
}

#[test]
fn the_latest_definition_wins_across_scope_kinds() {
    let repl = Repl::new("order");
    fs::write(repl.root.join("files/a.nix"), "{ one = 1; }").unwrap();
    // `:a` after `:l` gives its attribute, and `:l` after `:a` gives the
    // file's.
    let o = repl.run(
        ":te false\n\
         :l files/a.nix\n\
         :a { one = 99; }\n\
         one\n\
         :q\n",
    );
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "99"]);
    let o = repl.run(
        ":te false\n\
         :a { one = 99; }\n\
         :l files/a.nix\n\
         one\n\
         :q\n",
    );
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "1"]);
    // The same holds after a binding, and with a flake reference.
    let o = repl.run(
        ":te false\n\
         :a { one = 99; }\n\
         :l files/a.nix\n\
         :a { one = 5; }\n\
         one\n\
         :q\n",
    );
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "5"]);
}

#[test]
fn command_expressions_continue_over_lines() {
    let repl = Repl::new("continue-command");
    let o = repl.run(
        ":te false\n\
         :a {\n\
         \x20f = x: x + 1;\n\
         }\n\
         f 3\n\
         :p [\n\
         \x201 2 ]\n\
         :q\n",
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        lines(&o.stdout),
        ["not showing error traces", "4", "[", "  1", "  2", "]"]
    );
}

#[test]
fn an_expression_that_ends_on_its_line_leaves_the_next_to_the_input() {
    let repl = Repl::new("complete-line");
    // Nix reads `x = 1 +` as an incomplete binding, and `2` on its own, so
    // `x` keeps the errors of its first line.
    let o = repl.run(":te false\nx = 1 +\n2\n:ll\n:q\n");
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(
        err.contains("unexpected '='") || err.contains("unexpected end"),
        "{err}"
    );
    assert_eq!(lines(&o.stdout), ["not showing error traces", "2"]);
}

#[test]
fn expressions_continue_over_the_lines_they_need() {
    let repl = Repl::new("continue");
    let o = repl.run(":te false\n(1 +\n2)\nf = { a = 1; }\nf.a\n:q\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(lines(&o.stdout), ["not showing error traces", "3", "1"]);
}

#[test]
fn expressions_that_end_early_read_the_next_line() {
    // Each of these ends before its expression does, as Nix reads it.
    let cases: &[(&str, &[&str])] = &[
        ("1 +\n2\n", &["3"]),
        (":p 1 +\n2\n", &["3"]),
        ("if true\nthen 1\nelse 2\n", &["1"]),
        ("with { a = 1; };\na\n", &["1"]),
        ("# comment\n1 + 2\n", &["3"]),
        ("(1 +\n2)\n", &["3"]),
        ("let\n a = 1;\nin a\n", &["1"]),
    ];
    for (input, want) in cases {
        let repl = Repl::new("early");
        let o = repl.run(&format!(":te false\n{input}:q\n"));
        assert!(o.status.success(), "{input:?}");
        let mut expected = vec!["not showing error traces".to_string()];
        expected.extend(want.iter().map(|w| w.to_string()));
        assert_eq!(
            lines(&o.stdout),
            expected,
            "{input:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            reports(&o).is_empty(),
            "{input:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn a_lambda_reads_the_line_after_it() {
    let repl = Repl::new("lambda");
    let o = repl.run(":te false\nx:\nx + 1\n:q\n");
    assert!(o.status.success());
    // The value is the lambda that starts on the line before.
    assert_eq!(
        lines(&o.stdout),
        ["not showing error traces", "«lambda @ «string»:1:1»"]
    );
}

#[test]
fn add_reads_the_set_from_the_next_line() {
    let repl = Repl::new("add-next-line");
    let o = repl.run(":te false\n:a\n{ x = 1; }\nx\n:q\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(lines(&o.stdout), ["not showing error traces", "1"]);
}

#[test]
fn a_binding_whose_expression_ends_early_is_reported() {
    // Nix reports the line and binds nothing, rather than reading on.
    let repl = Repl::new("binding-early");
    let o = repl.run(":te false\nx =\n5\nx + 1\n:q\n");
    assert!(o.status.success());
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("syntax error, unexpected '='"), "{err}");
    assert!(err.contains("undefined variable 'x'"), "{err}");
    assert_eq!(lines(&o.stdout), ["not showing error traces", "5"]);
}

#[test]
fn print_of_a_string_has_no_escapes() {
    let repl = Repl::new("print");
    let o = repl.run(":te false\n:p \"a\\nb\"\n:q\n");
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "a", "b"]);
}

#[test]
fn a_line_binds_several_names_from_the_scope_before_it() {
    let repl = Repl::new("bindings");
    let o = repl.run(
        ":te false\nx = 1\nx = 2; y = x; inherit (rec { a = 3; b = a; }) a b\n\
         [ x y a b ]\nz = {\n:q\n",
    );
    assert_eq!(
        lines(&o.stdout),
        [
            "not showing error traces",
            "[",
            "  2",
            "  1",
            "  3",
            "  3",
            "]"
        ]
    );
    // A binding has to end on its line.
    let err = reports(&o).join("\n");
    assert!(err.contains("syntax error, unexpected"), "{err}");
}

#[test]
fn values_are_shown_one_level_deep_with_colours() {
    let repl = Repl::new("print-depth");
    let o = repl.run("{ a = { b = 1; }; c = [ 1 [ 2 ] ]; d = \"s\"; }\n:q\n");
    let shown = lines(&o.stdout).join("\n");
    assert!(shown.contains("a = { ... };"), "{shown}");
    assert!(shown.contains("d = \"s\";"), "{shown}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("\x1b[35;1m\"s\""));
    let o = repl.run(":p { a = { b = 1; }; }\n:q\n");
    assert!(lines(&o.stdout).join("\n").contains("b = 1;"));
}

#[test]
fn doc_shows_builtins_and_comments() {
    let repl = Repl::new("doc");
    let file = "{\n  /**\n    Adds *one*.\n  */\n  inc = x: x + 1;\n}";
    fs::write(repl.root.join("files/a.nix"), file).unwrap();
    let o = repl.run(":l files/a.nix\n:doc inc\n:doc builtins.add\n:doc 1\n:q\n");
    let out = lines(&o.stdout).join("\n");
    assert!(out.contains("Function inc"), "{out}");
    assert!(out.contains("Adds one."), "{out}");
    assert!(out.contains("Synopsis: builtins.add e1 e2"), "{out}");
    let err = reports(&o).join("\n");
    assert!(err.contains("value does not have documentation"), "{err}");
}

#[test]
fn doc_finds_comments_typed_in() {
    let repl = Repl::new("doc-typed");
    let o = repl.run(
        "x = /** in *front* */ y: y\n/** before */ z = y: y\nh = a: b: 1\n\
         :doc x\n:doc z\n:doc h 1\nh 1\n:q\n",
    );
    let out = lines(&o.stdout).join("\n");
    assert!(out.contains("in front"), "{out}");
    assert!(out.contains("before"), "{out}");
    assert!(out.contains("Function h"), "{out}");
    assert!(out.contains("«lambda h @ «string»:1:8»"), "{out}");
}

#[test]
fn odd_input_does_not_end_the_session() {
    let repl = Repl::new("odd-input");
    let mut input = b"\xff\xfe\n# only a comment\n40 + 2\n".to_vec();
    input.extend(b":q\n");
    let o = repl.run_with(&input, &[]);
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["42"]);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("unexpected"), "{err}");
}

#[test]
fn a_shell_returns_to_the_repl() {
    let repl = Repl::new("shell");
    let drv =
        "derivation { name = \"d\"; system = builtins.currentSystem; builder = \"/bin/sh\"; }";
    // The shell reads the rest of the input, of which nothing is left.
    let input = format!("x = 41\n:sh {drv}\nx + 1\n:q\n");
    let mut c = repl.command(&[]);
    let o = finish(c.env("NIX_BUILD_SHELL", "bash"), input.as_bytes());
    assert!(lines(&o.stdout).contains(&"42".to_string()), "{o:?}");
}

/// Types `inputs` into a repl on a terminal, each once the prompt is there
/// again, and returns what it prints. An input of `^C` is typed while the
/// one before it runs. With `^C late`, the programs that the repl started get
/// the signal first.
fn on_a_terminal(repl: &Repl, inputs: &[&str]) -> (Vec<String>, String) {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    use std::ptr::null_mut;
    let (mut parent, mut child) = (0, 0);
    // SAFETY: openpty fills in the two descriptors, which the files own.
    let (mut terminal, side) = unsafe {
        assert_eq!(
            libc::openpty(&mut parent, &mut child, null_mut(), null_mut(), null_mut()),
            0
        );
        (fs::File::from_raw_fd(parent), fs::File::from_raw_fd(child))
    };
    let mut process = Command::new(CRANIX)
        .args(["--store", repl.root.join("store").to_str().unwrap(), "repl"])
        .env("HOME", repl.root.join("home"))
        .env("NIX_CONF_DIR", repl.root.join("etc"))
        .env("NIX_PATH", "")
        .env_remove("NIX_CONFIG")
        .env_remove("CRANIX_CONFIG")
        .stdin(side.try_clone().unwrap())
        .stderr(side)
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .unwrap();
    let mut keyboard = terminal.try_clone().unwrap();
    let mut all = String::new();
    let mut shown = String::new();
    let mut read_until = |shown: &mut String, done: fn(&str) -> bool| {
        let mut buf = [0; 1024];
        while !done(shown) {
            let len = terminal.read(&mut buf).unwrap();
            assert!(len > 0, "the repl ended: {shown}");
            shown.push_str(&String::from_utf8_lossy(&buf[..len]));
        }
    };
    // Each line is typed once the prompt for it is there.
    for line in inputs {
        if line.starts_with("^C") {
            // The line before is echoed whole when it is carried out.
            read_until(&mut shown, |s| s.contains("\r\r\n"));
            std::thread::sleep(std::time::Duration::from_millis(500));
            if *line == "^C late" {
                let repl = process.id().to_string();
                let _ = Command::new("pkill").args(["-INT", "-P", &repl]).status();
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            // SAFETY: the process is a child that has not been waited for. It
            // leads a group, which a terminal interrupts as a whole.
            unsafe { libc::kill(-(process.id() as i32), libc::SIGINT) };
            continue;
        }
        read_until(&mut shown, |s| s.ends_with("> \x1b[K"));
        all.push_str(&std::mem::take(&mut shown));
        keyboard.write_all(format!("{line}\r").as_bytes()).unwrap();
    }
    // The repl leaves once all it wrote is read.
    while terminal.read(&mut [0; 1024]).is_ok_and(|n| n > 0) {}
    let mut out = Vec::new();
    process
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut out)
        .unwrap();
    process.wait().unwrap();
    (lines(&out), all)
}

#[test]
fn a_terminal_is_read_line_by_line() {
    let repl = Repl::new("terminal");
    let (out, _) = on_a_terminal(&repl, &["let a = 40;", "in a + 2", ":q"]);
    assert_eq!(out, ["42"]);
}

#[test]
fn an_interrupt_ends_the_evaluation_only() {
    let repl = Repl::new("interrupt");
    let endless = "builtins.genericClosure { startSet = [ { key = 0; } ]; operator = x: [ { key = x.key + 1; } ]; }";
    let sleep = "builtins.readFile (derivation { name = \"d\"; system = builtins.currentSystem; builder = \"/bin/sh\"; args = [ \"-c\" \"while :; do :; done\" ]; })";
    let begun = std::time::Instant::now();
    let (out, shown) = on_a_terminal(
        &repl,
        &["x = 41", endless, "^C", sleep, "^C", "x + 1", ":q"],
    );
    assert_eq!(out, ["42"], "{shown}");
    assert_eq!(
        shown.matches("interrupted by the user").count(),
        2,
        "{shown}"
    );
    assert!(begun.elapsed() < std::time::Duration::from_secs(60));
}

#[test]
fn an_interrupt_ends_waiting_for_a_server() {
    let repl = Repl::new("interrupt-server");
    // It takes connections and never answers.
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", server.local_addr().unwrap());
    fs::create_dir_all(repl.root.join("etc")).unwrap();
    fs::write(
        repl.root.join("etc/nix.conf"),
        format!("substituters = {url}\nconnect-timeout = 100\n"),
    )
    .unwrap();
    let build =
        ":b derivation { name = \"d\"; system = builtins.currentSystem; builder = \"/bin/sh\"; }";
    let fetch = format!("builtins.fetchTarball \"{url}/x.tar.gz\"");
    let git = format!("builtins.fetchGit \"{url}/x\"");
    let begun = std::time::Instant::now();
    let (out, shown) = on_a_terminal(
        &repl,
        &[
            build, "^C", build, "^C late", &fetch, "^C", &fetch, "^C late", &git, "^C", &git,
            "^C late", "40 + 2", ":q",
        ],
    );
    assert_eq!(out, ["42"], "{shown}");
    assert_eq!(
        shown.matches("interrupted by the user").count(),
        6,
        "{shown}"
    );
    assert!(!shown.contains("retrying"), "{shown}");
    assert!(!shown.contains("ignoring substituter"), "{shown}");
    assert!(begun.elapsed() < std::time::Duration::from_secs(60));
}

#[test]
fn an_interrupted_download_is_made_again() {
    use std::io::Read;
    let repl = Repl::new("interrupt-download");
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/x", server.local_addr().unwrap());
    std::thread::spawn(move || {
        // No answer comes to the second request.
        let mut waiting = Vec::new();
        for (n, client) in server.incoming().enumerate() {
            let mut client = client.unwrap();
            let _ = client.read(&mut [0; 4096]);
            let body = match n {
                0 => "old",
                1 => {
                    waiting.push(client);
                    continue;
                }
                _ => "new",
            };
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\n";
            let _ = client.write_all(format!("{head}{body}").as_bytes());
        }
    });
    fs::create_dir_all(repl.root.join("etc")).unwrap();
    let conf = "substituters =\ntarball-ttl = 0\n";
    fs::write(repl.root.join("etc/nix.conf"), conf).unwrap();
    let fetch = format!("builtins.fetchurl \"{url}\"");
    let read = format!("builtins.readFile ({fetch})");
    let (out, shown) = on_a_terminal(
        &repl,
        &[
            &read,
            &format!("x = {fetch}"),
            "builtins.readFile x",
            "^C",
            "builtins.readFile x",
            ":q",
        ],
    );
    assert_eq!(out, ["\"old\"", "\"new\""], "{shown}");
}

#[test]
fn flakes_and_the_editor() {
    let r = Repl::new("flake");
    let flake = r.root.join("f");
    fs::create_dir_all(&flake).unwrap();
    fs::write(
        flake.join("flake.nix"),
        "{ outputs = _: { answer = 41; }; }",
    )
    .unwrap();
    // An editor that changes the file it is given.
    let editor = r.root.join("editor");
    fs::write(
        &editor,
        "#!/bin/sh\nfor f; do case $f in /*) file=$f ;; esac; done\n\
         echo \"edits $(basename \"$file\")\"\nsed 's/41/42/' \"$file\" > \"$file.new\"\n\
         cat \"$file.new\" > \"$file\"\n",
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&editor, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(r.root.join("f.nix"), "{\n  f = x: x + 41;\n}\n").unwrap();
    let input = format!(
        "builtins.setEnv or 1\n:lf {0}\nanswer\n:e {0}/flake.nix\nanswer\n:l f.nix\nf 0\n:e f\nf 0\n:e {{ }}\n:lf\n",
        flake.display()
    );
    let o = r.edit(&input, &editor);
    let out = lines(&o.stdout);
    let numbers: Vec<&str> = out
        .iter()
        .map(String::as_str)
        .filter(|l| l.parse::<u32>().is_ok() || l.starts_with("edits"))
        .collect();
    let want = [
        "1",
        "41",
        "edits flake.nix",
        "42",
        "41",
        "edits f.nix",
        "42",
    ];
    assert_eq!(numbers, want, "{o:?}");
    let err = lines(&o.stderr).join("\n");
    assert!(err.contains("has no source location information"), "{err}");
    assert!(err.contains("without a path specified"), "{err}");
}

/// A terminal: the side a user types on, and the side of the program.
fn terminal() -> (fs::File, fs::File) {
    use std::os::fd::FromRawFd;
    unsafe {
        let user = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(user >= 0);
        assert_eq!(libc::grantpt(user), 0);
        assert_eq!(libc::unlockpt(user), 0);
        let name = std::ffi::CStr::from_ptr(libc::ptsname(user)).to_owned();
        let program = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
        assert!(program >= 0);
        (fs::File::from_raw_fd(user), fs::File::from_raw_fd(program))
    }
}

#[test]
fn lines_are_edited_on_a_terminal() {
    use std::io::Read;
    let r = Repl::new("terminal");
    let (mut user, program) = terminal();
    let mut c = r
        .command(&[])
        .env("TERM", "xterm")
        .stdin(program)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut screen = c.stderr.take().unwrap();
    // What was typed counts once the prompt is there with an empty line.
    let mut shown = String::new();
    let mut prompt = |shown: &mut String| {
        let mut b = [0u8; 4096];
        // The line is drawn once since the last one ended: a line that was
        // cleared again looks the same.
        let fresh = |shown: &str| {
            let line = shown.rsplit("\r\n").next().unwrap();
            line.ends_with("> \x1b[K") && line.matches('\r').count() == 1
        };
        while !fresh(shown) {
            let n = screen.read(&mut b).unwrap();
            assert!(n > 0, "{shown}");
            shown.push_str(&String::from_utf8_lossy(&b[..n]));
        }
        std::mem::take(shown)
    };
    let mut typed = |keys: &str| {
        prompt(&mut shown);
        user.write_all(keys.as_bytes()).unwrap();
    };
    typed("greeting = \"hi\"\r");
    // Moves with the arrows and Control, and deletes both ways.
    typed("1 + 30\x1b[D\x1b[3~\x01\x0540\x7f\r");
    typed("2x\x02\x04\x06 * 4\x01\x1b[C\x1b[D0\x1b[F\x1b[H\x1b[4~\r");
    // Words, the start and the end of the line are cut.
    typed("junk 5 junk junk\x17\x17\x1b[1~\x1b[C\x1b[C\x1b[C\x1b[C\x1b[C\x15\r");
    typed("6 junk\x1b[D\x1b[D\x1b[D\x1b[D\x1b[D\x0b\r");
    // Completes a name, and lists those that share what was typed.
    typed("gree\t + \"!\"\r");
    typed("builtins.to\t\t\x15\"\u{e4}\u{20ac}\"\r");
    // The history, back to `gree…` and forth again.
    typed("\x1b[A\x1b[A\x1b[B\x1bOB\x1b[A\r");
    typed("half a line\x03");
    typed("7\x0c\r");
    typed("\x04");
    let mut out = String::new();
    c.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    assert!(c.wait().unwrap().success());
    let out = lines(out.as_bytes());
    let text = "\"\u{e4}\u{20ac}\"";
    assert_eq!(out, ["35", "8", "5", "6", "\"hi!\"", text, text, "7"]);
}
