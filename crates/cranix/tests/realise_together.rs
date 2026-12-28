//! `nix-store --realise` and `build` with several derivations plan and build
//! them together.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-realise-{name}-{}", std::process::id()));
        remove(&root);
        fs::create_dir_all(&root).unwrap();
        Env { root }
    }

    /// Runs the binary under the name `arg0`.
    fn output(&self, arg0: &str, args: &[&str]) -> Output {
        Command::new(CRANIX)
            .arg0(arg0)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env(
                "NIX_CONFIG",
                "substituters =\nexperimental-features = nix-command ca-derivations impure-derivations",
            )
            .env_remove("CRANIX_CONFIG")
            .env("CRANIX_STORE", self.root.join("store"))
            .args(args)
            .output()
            .unwrap()
    }

    /// Like `output`, for a command that must succeed.
    fn run(&self, arg0: &str, args: &[&str]) -> Output {
        let out = self.output(arg0, args);
        assert!(
            out.status.success(),
            "{arg0} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    /// The path of a derivation named `name` with the attributes `extra`
    /// whose output holds its name.
    fn drv(&self, name: &str, extra: &str) -> String {
        let expr = format!(
            r#"derivation {{ name = "{name}"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo {name} > $out" ]; {extra} }}"#
        );
        let out = self.run("cranix", &["instantiate", "--expr", &expr]);
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        remove(&self.root);
    }
}

fn remove(p: &Path) {
    let _ = Command::new("/bin/chmod")
        .args(["-R", "u+w"])
        .arg(p)
        .output();
    let _ = fs::remove_dir_all(p);
}

/// The one plan `out` announces holds both derivations.
fn check_plan(out: &Output) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("these 2 derivations will be built"), "{err}");
}

/// The names of the output paths `out` printed.
fn names(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.rsplit('-').next().unwrap().to_string())
        .collect()
}

#[test]
fn several_derivations_are_built_together() {
    for (arg0, cmd) in [
        ("nix-store", &["--realise"][..]),
        ("cranix", &["build", "--no-link"]),
    ] {
        let env = Env::new(arg0);
        let (a, b) = (env.drv("one", ""), env.drv("two", ""));
        let a_out = format!("{a}!out");
        let out = env.run(arg0, &[cmd, &[&b, &a_out]].concat());
        check_plan(&out);
        // The outputs are printed in the order of the arguments, and valid
        // outputs and a repeated derivation are fine.
        assert_eq!(names(&out), ["two", "one"]);
        let again = env.run(arg0, &[cmd, &[&a, &b, &a]].concat());
        assert_eq!(names(&again), ["one", "two", "one"]);
    }
}

/// An impure derivation is built each time it is asked for, so it must be
/// asked for once.
#[test]
fn impure_derivations_are_built_once() {
    let env = Env::new("impure");
    let impure = r#"__impure = true; outputHashMode = "recursive"; outputHashAlgo = "sha256";"#;
    let (a, b) = (env.drv("one", impure), env.drv("two", impure));
    let out = env.run("nix-store", &["--realise", &a, &b]);
    assert_eq!(names(&out), ["one", "two"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(err.matches("building '").count(), 2, "{err}");
}

#[test]
fn links_are_numbered_by_derivation() {
    let env = Env::new("links");
    let two = r#"outputs = [ "out" "dev" ]; args = [ "-c" "echo > $out; echo > $dev" ];"#;
    let expr = format!(
        r#"derivation {{ name = "two"; system = builtins.currentSystem; builder = "/bin/sh"; {two} }}"#
    );
    let out = env.run("cranix", &["instantiate", "--expr", &expr]);
    let m = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap()
        .to_string();
    let a = env.drv("one", "");
    let link = env.root.join("result").display().to_string();
    env.run("cranix", &["build", "-o", &link, &m, &a]);
    let target = |l: &str| {
        let to = fs::read_link(env.root.join(l)).unwrap();
        to.display().to_string()
    };
    assert!(target("result").ends_with("-two"));
    assert!(target("result-dev").ends_with("-two-dev"));
    assert!(target("result-1").ends_with("-one"));
}

#[test]
fn plain_paths_are_fetched_together() {
    let env = Env::new("plain");
    let cache = format!("file://{}", env.root.join("cache").display());
    let store = env.root.join("store");
    let built: Vec<String> = ["a", "b", "c"]
        .map(|n| {
            let out = env.run("nix-store", &["--realise", &env.drv(n, "")]);
            String::from_utf8(out.stdout).unwrap().trim().to_string()
        })
        .into();
    let paths: Vec<&str> = built.iter().map(String::as_str).collect();
    env.run("cranix", &[&["copy", "--to", &cache], &paths[..]].concat());
    let from_cache = |more: &[&str]| {
        let options = [
            "--option",
            "substituters",
            &cache,
            "--option",
            "require-sigs",
            "false",
            "--realise",
        ];
        env.output("nix-store", &[&options[..], more].concat())
    };
    remove(&store);
    let out = from_cache(&paths);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    let printed = String::from_utf8(out.stdout).unwrap();
    assert_eq!(printed.lines().collect::<Vec<_>>(), paths);
    assert!(paths.iter().all(|p| Path::new(p).exists()));

    // One that no cache has is named, and the others are there.
    remove(&store);
    let missing = format!("{}/{}-none", store.join("store").display(), "0".repeat(32));
    let out = from_cache(&[paths[0], &missing]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains(&format!("path '{missing}' does not exist")),
        "{err}"
    );
    assert!(Path::new(paths[0]).exists());
}
