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
    fn run_in(&self, dir: &std::path::Path, input: &str) -> Output {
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
            .args(["repl"])
            .current_dir(dir)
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

    fn run(&self, input: &str) -> Output {
        self.run_in(&self.root, input)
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
    eprintln!("DEBUG err={err:?}");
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
    let o = repl.run(&format!(":te false\n:bl {drv}\n:log {drv}\n:q\n"));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    let path = out
        .lines()
        .find_map(|l| l.strip_prefix("  out -> "))
        .expect("the output of the derivation");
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
fn print_of_a_string_has_no_escapes() {
    let repl = Repl::new("print");
    let o = repl.run(":te false\n:p \"a\\nb\"\n:q\n");
    assert!(o.status.success());
    assert_eq!(lines(&o.stdout), ["not showing error traces", "a", "b"]);
}
