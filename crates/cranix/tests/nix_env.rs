//! `nix-env` lists and selects the packages of an expression as Nix does.
//! The expected texts are those of Nix 2.35.6.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const PACKAGES: &str = r#"
{ greeting ? "hi" }:
let
  drv = name: more: derivation ({ inherit name; system = "x86_64-linux"; builder = "/bin/sh"; } // more) // { meta = { description = "${name} says\n${greeting}"; }; };
  hello = drv "hello-2.12" { };
in
{
  inherit hello;
  again = hello;
  newer = drv "hello-2.13" { } // { meta.priority = 10; };
  other = drv "Hello-1.0" { system = "aarch64-darwin"; };
  _private = drv "private-1" { };
  "with space" = drv "space-1" { };
  "1st" = drv "first-1" { };
  broken = throw "unsupported";
  halfBroken = drv "half-1" { } // { outPath = throw "no path"; meta = throw "no meta"; };
  noName = { type = "derivation"; name = throw "no name"; };
  multi = drv "multi-1.5pre" { outputs = [ "out" "dev" "bin" ]; };
  set = { inner = drv "inner-1" { }; };
  into = { recurseForDerivations = true; deep = drv "deep-1" { }; list = [ (drv "unseen-1" { }) ]; };
  number = 1;
}
"#;

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-nix-env-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("packages.nix"), PACKAGES).unwrap();
        Env { root }
    }

    fn output(&self, file: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg0("nix-env")
            .env("HOME", &self.root)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env("NIX_CONFIG", "substituters =")
            .env_remove("CRANIX_CONFIG")
            .env("CRANIX_STORE", self.root.join("store"))
            .arg("-p")
            .arg(self.root.join("profile"))
            .arg("-f")
            .arg(self.root.join(file))
            .args(args)
            .output()
            .unwrap()
    }

    /// The lines a query of the packages prints, with single spaces.
    fn query(&self, args: &[&str]) -> Vec<String> {
        lines(&self.output("packages.nix", args))
    }
}

fn lines(out: &Output) -> Vec<String> {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    let text = String::from_utf8_lossy(&out.stdout);
    let words = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
    text.lines().map(words).collect()
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn queries_list_what_nix_lists() {
    let env = Env::new("list");
    // A package with two names is listed under the first, names that are no
    // identifiers are passed over, and so are packages that fail.
    let all = [
        "into.deep deep-1",
        "halfBroken half-1",
        "other Hello-1.0",
        "again hello-2.12",
        "newer hello-2.13",
        "multi multi-1.5pre",
        "_private private-1",
    ];
    assert_eq!(env.query(&["-qaP"]), all);
    assert_eq!(env.query(&["-qa", "hello"]), ["hello-2.12", "hello-2.13"]);
    assert_eq!(env.query(&["-qa", "hello-2.13"]), ["hello-2.13"]);
    assert_eq!(env.query(&["-qa", "h.*o", "deep"]).len(), 3);
    assert_eq!(
        env.query(&["-qaP", "-A", "into.list"]),
        ["into.list.0 unseen-1"]
    );
    let darwin = ["-qa", "--system-filter", "aarch64-darwin"];
    assert_eq!(env.query(&darwin), ["Hello-1.0"]);

    let out = env.output("packages.nix", &["-qa", "nothing"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("selector 'nothing' matches no derivations"),
        "{err}"
    );
    assert!(
        !env.output("packages.nix", &["-qaPA", "number"])
            .status
            .success()
    );
}

#[test]
fn columns_are_evaluated_when_they_are_shown() {
    let env = Env::new("columns");
    // The path of `halfBroken` fails, so it goes when paths are shown.
    let paths = env.query(&["-qa", "--out-path"]);
    assert_eq!(paths.len(), 6);
    assert!(!paths.iter().any(|l| l.contains("half-1")), "{paths:?}");
    let multi = paths.iter().find(|l| l.starts_with("multi")).unwrap();
    assert!(
        multi.contains("bin=/") && multi.contains(";dev=/"),
        "{multi}"
    );
    let texts = env.query(&["-qa", "--description", "--argstr", "greeting", "x"]);
    assert_eq!(texts[0], "deep-1 deep-1 says x");
    assert!(!texts.iter().any(|l| l.contains("half-1")), "{texts:?}");
    assert_eq!(env.query(&["-qas", "hello-2.13"]), ["--- hello-2.13"]);
    assert_eq!(env.query(&["-qac", "deep"]), ["deep-1 - ?"]);
}

#[test]
fn lists_are_searched_too() {
    let env = Env::new("nested");
    let list = "let p = import ./packages.nix { }; in [ p.hello [ p.multi ] { x = p.other; } ]";
    fs::write(env.root.join("list.nix"), list).unwrap();
    let query = |args: &[&str]| lines(&env.output("list.nix", args));
    assert_eq!(
        query(&["-qaP"]),
        ["2.x Hello-1.0", "0 hello-2.12", "1.0 multi-1.5pre"]
    );
    assert_eq!(query(&["-qaPA", "0"]), ["0 hello-2.12"]);
    let out = env.output("list.nix", &["-qaPA", "7"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("list index 7 in selection path '7' is out of range"),
        "{err}"
    );
}

#[test]
fn installing_and_upgrading_choose_the_best_version() {
    let env = Env::new("install");
    let named = |out: Output| {
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stderr).trim().to_string()
    };
    // The higher version of the two has the lower priority.
    let out = env.output("packages.nix", &["-i", "--dry-run", "hello"]);
    assert!(named(out).ends_with("installing 'hello-2.12'"));
    let out = env.output("packages.nix", &["-i", "--dry-run", "hello-2.13"]);
    assert!(named(out).ends_with("installing 'hello-2.13'"));
    // Building is not needed for a derivation that makes no files of its own.
    let own = r#"
      let pkg = version: derivation { name = "tool-${version}"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo > $out" ]; };
      in { old = pkg "1.0"; mid = pkg "1.5"; new = pkg "1.10"; }
    "#;
    fs::write(env.root.join("tool.nix"), own).unwrap();
    assert!(named(env.output("tool.nix", &["-iA", "old"])).contains("installing 'tool-1.0'"));
    let out = env.output("tool.nix", &["-u", "--dry-run"]);
    assert!(named(out).ends_with("upgrading 'tool-1.0' to 'tool-1.10'"));
    let out = env.output("tool.nix", &["-qc"]);
    assert_eq!(lines(&out), ["tool-1.0 < 1.10"]);
}
