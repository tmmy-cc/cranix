//! `registry` and `fmt`, with a registry and a flake of the test's own.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let s = Scratch(base.join(format!("cranix-{name}-{}", std::process::id())));
        let _ = fs::remove_dir_all(&s.0);
        fs::create_dir_all(s.0.join("flake/sub")).unwrap();
        s
    }

    /// What `cranix ARGS` prints in `dir`, or its errors.
    fn run_in(&self, dir: &str, args: &[&str]) -> Result<String, String> {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg("--store")
            .arg(self.0.join("store"))
            .args(args)
            .current_dir(self.0.join(dir))
            .env("HOME", self.0.join("home"))
            .env("NIX_CONF_DIR", self.0.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env(
                "NIX_CONFIG",
                "substituters =\nflake-registry =\nsandbox = false",
            )
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env_remove("CRANIX_CONFIG")
            .env_remove("PRJ_ROOT")
            .output()
            .unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap()),
            false => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
        }
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        self.run_in("flake", args)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn registry_entries_are_added_and_removed() {
    let s = Scratch::new("registry");
    let list = || s.run(&["registry", "list"]).unwrap();
    assert_eq!(list(), "");
    let to = "github:o/r?dir=sub";
    s.run(&["registry", "add", "mine", to]).unwrap();
    s.run(&["registry", "add", "other", "path:/tmp"]).unwrap();
    let all = list();
    assert!(all.contains("user   flake:mine github:o/r\n"), "{all}");
    assert!(all.contains("user   flake:other path:/tmp\n"), "{all}");
    let resolved = s.run(&["registry", "resolve", "mine"]).unwrap();
    assert_eq!(resolved, "github:o/r?dir=sub\n");
    // An entry replaces the one with its name.
    s.run(&["registry", "add", "mine", "github:o/new"]).unwrap();
    s.run(&["registry", "remove", "other"]).unwrap();
    assert_eq!(list(), "user   flake:mine github:o/new\n");

    // A file of one's own leaves that of the user as it is.
    let file = s.0.join("registry.json");
    let named = ["--registry", file.to_str().unwrap()];
    s.run(&[&["registry", "add"][..], &named, &["a", "path:/a"]].concat())
        .unwrap();
    let text = fs::read_to_string(&file).unwrap();
    assert!(
        text.contains("\"id\": \"a\"") || text.contains("\"id\":\"a\""),
        "{text}"
    );
    s.run(&[&["registry", "remove"][..], &named, &["a"]].concat())
        .unwrap();
    assert!(!fs::read_to_string(&file).unwrap().contains("/a"));
    assert_eq!(list(), "user   flake:mine github:o/new\n");
}

#[test]
fn registry_checks_its_arguments() {
    let s = Scratch::new("registry-args");
    for (args, error) in [
        (&["add", "a"][..], "more arguments are required"),
        (&["add", "a", "path:/a", "b"], "unexpected argument 'b'"),
        (&["remove"], "more arguments are required"),
        (&["remove", "a", "b"], "unexpected argument 'b'"),
        (&["polish"], "unknown registry subcommand 'polish'"),
        (
            &["list", "--registry"],
            "flag '--registry' requires 1 argument(s)",
        ),
        (&[], "usage: cranix registry"),
    ] {
        let e = s.run(&[&["registry"][..], args].concat()).unwrap_err();
        assert!(e.contains(error), "{args:?}: {e}");
    }
}

/// A flake whose formatter prints its arguments, and fails for `bad`.
fn formatter(name: &str, attrs: &str) -> Scratch {
    let s = Scratch::new(name);
    let script = "echo formats $*; case $* in *bad*) exit 3;; esac";
    fs::write(
        s.0.join("flake/flake.nix"),
        format!(
            "{{ outputs = _: {{ formatter = builtins.listToAttrs (map (system: {{ name = system; value = derivation {{ \
             {attrs} inherit system; builder = \"/bin/sh\"; script = \"#!/bin/sh\\n{script}\\n\"; \
             args = [ \"-c\" \"/bin/mkdir -p $out/bin; printf '%s' \\\"$script\\\" > $out/bin/fmt; /bin/chmod +x $out/bin/fmt\" ]; \
             }}; }}) [ \"x86_64-linux\" \"aarch64-linux\" \"x86_64-darwin\" \"aarch64-darwin\" ]); }}; }}"
        ),
    )
    .unwrap();
    s
}

#[test]
fn fmt_runs_the_formatter_of_the_flake() {
    let s = formatter("fmt", "name = \"fmt-1.0\";");
    assert_eq!(s.run(&["fmt"]).unwrap(), "formats\n");
    // The flake is looked for in the directories above.
    let out = s.run_in("flake/sub", &["fmt", "a", "--", "--check", "b"]);
    assert_eq!(out.unwrap(), "formats a --check b\n");
    let out = s.run(&["formatter", "run", "--no-write-lock-file", "c"]);
    assert_eq!(out.unwrap(), "formats c\n");
    let e = s.run(&["fmt", "bad"]).unwrap_err();
    assert!(e.contains("failed with exit code 3"), "{e}");
    let e = s.run(&["fmt", "--colour"]).unwrap_err();
    assert!(e.contains("unrecognised flag '--colour'"), "{e}");
    let e = s.run(&["formatter"]).unwrap_err();
    assert!(e.contains("nix formatter requires a sub-command"), "{e}");
}

#[test]
fn formatter_build_prints_and_links_the_program() {
    let s = formatter("fmt-build", "name = \"tool-2\"; pname = \"fmt\";");
    let out = s.run(&["formatter", "build"]).unwrap();
    assert!(out.ends_with("-tool-2/bin/fmt\n"), "{out}");
    let link = fs::read_link(s.0.join("flake/result")).unwrap();
    assert!(link.to_str().unwrap().ends_with("-tool-2"), "{link:?}");
    s.run(&["formatter", "build", "--out-link", "other"])
        .unwrap();
    assert!(s.0.join("flake/other").is_symlink());
    fs::remove_file(s.0.join("flake/result")).unwrap();
    s.run(&["formatter", "build", "--no-link"]).unwrap();
    assert!(!s.0.join("flake/result").is_symlink());
}

#[test]
fn a_flake_without_a_formatter() {
    let s = Scratch::new("fmt-none");
    let e = s.run(&["fmt"]).unwrap_err();
    assert!(e.contains("could not find a flake.nix file"), "{e}");
    for outputs in ["{ }", "{ formatter = { }; }"] {
        let text = format!("{{ outputs = _: {outputs}; }}");
        fs::write(s.0.join("flake/flake.nix"), text).unwrap();
        let e = s.run(&["fmt"]).unwrap_err();
        assert!(e.contains("does not provide attribute 'formatter."), "{e}");
    }
}
