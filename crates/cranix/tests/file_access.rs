//! What pure evaluation and `restrict-eval` keep an expression from reading.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("cranix-access-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("t/sub")).unwrap();
        let d = d.canonicalize().unwrap();
        fs::write(d.join("a.nix"), "1").unwrap();
        fs::write(d.join("t/x.nix"), "2").unwrap();
        fs::write(d.join("t/sub/default.nix"), "3").unwrap();
        std::os::unix::fs::symlink("../a.nix", d.join("t/up")).unwrap();
        std::os::unix::fs::symlink("sub", d.join("t/s")).unwrap();
        std::os::unix::fs::symlink("x.nix", d.join("t/in")).unwrap();
        std::os::unix::fs::symlink(&d, d.join("t/dir")).unwrap();
        Dir(d)
    }

    fn eval(&self, args: &[&str], e: &str) -> Result<String, String> {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg("eval")
            .args(args)
            .args(["--expr", &e.replace("DIR", self.0.to_str().unwrap())])
            .env("HOME", &self.0)
            .env("CRANIX_STORE", self.0.join("store"))
            .env("NIX_CONFIG", "substituters =")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap().trim_end().to_string()),
            false => Err(String::from_utf8(o.stderr).unwrap()),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pure_evaluation_reads_what_it_added() {
    let d = Dir::new("pure");
    for e in [
        "import DIR/a.nix",
        "builtins.readFile DIR/a.nix",
        "builtins.readDir DIR",
        "builtins.readFileType DIR",
        "builtins.hashFile \"sha256\" DIR/a.nix",
        "builtins.path { path = DIR/t; }",
        "\"${DIR/a.nix}\"",
        "(builtins.getFlake DIR/t).v",
    ] {
        let err = d.eval(&["--pure"], e).unwrap_err();
        assert!(
            err.contains("is forbidden in pure evaluation mode (use '--impure' to override)"),
            "{e}: {err}"
        );
    }
    for (e, want) in [
        ("builtins.pathExists DIR/a.nix", "false"),
        ("import (builtins.toFile \"x\" \"42\")", "42"),
        (
            "builtins ? currentSystem || builtins ? currentTime",
            "false",
        ),
        ("builtins.nixPath", "[ ]"),
        ("(builtins.tryEval <foo>).success", "false"),
    ] {
        assert_eq!(d.eval(&["--pure"], e).unwrap(), want, "{e}");
    }
    let err = d.eval(&["--pure", "-I", "foo=/"], "<foo>");
    assert!(err.unwrap_err().contains("in pure evaluation mode"));
}

#[test]
fn restricted_evaluation_reads_the_search_path() {
    let d = Dir::new("restrict");
    let path = format!("foo={}/t", d.0.display());
    let run = |uris: &str, e: &str| {
        d.eval(
            &[
                "--option",
                "restrict-eval",
                "true",
                "--option",
                "allowed-uris",
                uris,
                "-I",
                &path,
            ],
            e,
        )
    };
    for (e, want) in [
        ("import <foo/x.nix>", "2"),
        ("import <foo/sub>", "3"),
        ("import <foo/in>", "2"),
        ("builtins.pathExists DIR/a.nix", "false"),
        ("builtins.pathExists <foo/up>", "false"),
        (
            "builtins.attrNames (builtins.readDir <foo/dir>)",
            "[ \"t\" ]",
        ),
        ("<foo/s>", "DIR/t/sub"),
        ("builtins.getEnv \"HOME\"", "\"\""),
    ] {
        let want = want.replace("DIR", d.0.to_str().unwrap());
        assert_eq!(run("", e).unwrap(), want, "{e}");
    }
    for e in [
        "import DIR/a.nix",
        "import <foo/up>",
        "import \"${<foo>}/up\"",
        "builtins.fetchurl \"file://DIR/a.nix\"",
        "builtins.fetchurl \"https://example.invalid/x\"",
    ] {
        let err = run("", e).unwrap_err();
        assert!(
            err.contains("is forbidden in restricted mode"),
            "{e}: {err}"
        );
    }
    // A copy of a directory above a readable one has only that in it.
    let sub = format!("sub={}/t/sub", d.0.display());
    for copy in [
        "builtins.path { path = DIR/t; name = \"x\"; }",
        "builtins.filterSource (p: t: baseNameOf p != \"x.nix\" || throw p) DIR/t",
        "\"${DIR/t}\"",
    ] {
        let e = format!("let p = {copy}; in builtins.attrNames (builtins.readDir p)");
        let args = ["--option", "restrict-eval", "true", "-I", &sub];
        assert_eq!(d.eval(&args, &e).unwrap(), "[ \"sub\" ]", "{copy}");
    }
    let tree = "(builtins.fetchTree { type = \"path\"; path = \"DIR/t\"; }).outPath";
    let feature = |uris: &str| run(uris, &format!("builtins.isString {tree}"));
    assert!(feature("").unwrap_err().contains("access to URI 'path:"));
    assert_eq!(feature("path:").unwrap(), "true");
}

#[test]
fn a_copy_has_what_was_hashed() {
    let d = Dir::new("snapshot");
    // The filter adds paths to the directory that is copied.
    let e = "let a = builtins.toFile \"seed\" \"s\"; in builtins.seq a (builtins.length
        (builtins.attrNames (builtins.readDir (builtins.path {
          path = /. + dirOf (builtins.unsafeDiscardStringContext a); name = \"x\";
          filter = p: t: builtins.seq (builtins.toFile \"late\" \"l\") true;
        }))))";
    assert_eq!(d.eval(&["--pure"], e).unwrap(), "1");
}

#[test]
fn a_linked_lock_file_is_refused() {
    let d = Dir::new("lock");
    let f = d.0.join("f");
    fs::create_dir(&f).unwrap();
    fs::write(f.join("flake.nix"), "{ outputs = _: { v = 1; }; }").unwrap();
    fs::write(d.0.join("lock"), "{}").unwrap();
    std::os::unix::fs::symlink("../lock", f.join("flake.lock")).unwrap();
    let g = d.0.join("g");
    fs::create_dir(&g).unwrap();
    let outer = format!(
        "{{ inputs.f.url = \"path:{}\"; outputs = {{ f, ... }}: {{ v = f.v; }}; }}",
        f.display()
    );
    fs::write(g.join("flake.nix"), outer).unwrap();
    for flake in ["f", "g"] {
        let e = format!("(builtins.getFlake \"path:DIR/{flake}\").v");
        let err = d.eval(&["--impure"], &e).unwrap_err();
        assert!(err.contains("flake.lock' is a symlink"), "{err}");
    }
}

#[test]
fn restricted_evaluation_does_not_use_cached_results() {
    let d = Dir::new("cached");
    let write = |name: &str, text: String| {
        fs::create_dir(d.0.join(name)).unwrap();
        fs::write(d.0.join(name).join("flake.nix"), text).unwrap();
    };
    write("p", "{ outputs = _: { v = 1; }; }".into());
    let url = d.0.join("p").display().to_string();
    write(
        "f",
        format!("{{ inputs.p.url = \"path:{url}\"; outputs = {{ p, ... }}: {{ v = p.v; }}; }}"),
    );
    let run = |options: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .args(["eval", &format!("path:{}/f#v", d.0.display())])
            .args(options)
            .env("HOME", &d.0)
            .env_remove("XDG_CACHE_HOME")
            .env("CRANIX_STORE", d.0.join("store"))
            .env("NIX_CONFIG", "substituters =")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    assert!(run(&[]).status.success());
    for on in ["true", "yes", "1"] {
        let o = run(&["--option", "restrict-eval", on]);
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success(), "{on}");
        assert!(err.contains("is forbidden in restricted mode"), "{err}");
    }
}
