//! `repl` run without a terminal, as a script pipes it in: the commands of
//! Nix 2.35.6, their aliases, and what they do to the scope.

use std::fs;
use std::io::Write;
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
    fn run_with(&self, input: &str, args: &[&str]) -> Output {
        let mut c = Command::new(CRANIX)
            .env("XDG_DATA_HOME", self.root.join("data"))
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
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        c.wait_with_output().unwrap()
    }
}

impl Drop for Repl {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The lines of `output`, split at the repl's blank lines.
fn lines(output: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(output)
        .lines()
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
        [
            "not showing error traces",
            "Added 2 variables.",
            "1",
            "\"s\"",
            "q",
            "z",
            "Added 1 variables.",
            "3"
        ]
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
        lines(&o.stderr),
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
            "Added 1 variables.",
            "4",
            "Added 1 variables.",
            "\"added\"",
            "Added 1 variables.",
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
    let o = repl.run(":te false\n:b 1\n:bl 1\n:i 1\n:sh 1\n:u 1\n:log 1\n:q\n");
    assert!(o.status.success());
    assert_eq!(
        lines(&o.stderr),
        ["error: expression does not evaluate to a derivation, so I can't build it"; 6]
    );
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
    assert_eq!(
        lines(&o.stdout),
        ["not showing error traces", "Added 1 variables.", "99"]
    );
    let o = repl.run(
        ":te false\n\
         :a { one = 99; }\n\
         :l files/a.nix\n\
         one\n\
         :q\n",
    );
    assert!(o.status.success());
    assert_eq!(
        lines(&o.stdout),
        ["not showing error traces", "Added 1 variables.", "1"]
    );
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
    assert_eq!(
        lines(&o.stdout),
        [
            "not showing error traces",
            "Added 1 variables.",
            "Added 1 variables.",
            "5"
        ]
    );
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
        [
            "not showing error traces",
            "Added 1 variables.",
            "4",
            "[ 1 2 ]"
        ]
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
    let o = repl.run(":te false\n(1 +\n2)\nf = {\n a = 1;\n}\nf.a\n:q\n");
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
            String::from_utf8_lossy(&o.stderr).is_empty(),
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
        ["not showing error traces", "«lambda @ «string»:2:1»"]
    );
}

#[test]
fn add_reads_the_set_from_the_next_line() {
    let repl = Repl::new("add-next-line");
    let o = repl.run(":te false\n:a\n{ x = 1; }\nx\n:q\n");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        lines(&o.stdout),
        ["not showing error traces", "Added 1 variables.", "1"]
    );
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
