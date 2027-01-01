//! `build --dry-run` lists what a build would do and builds nothing.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("cranix-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    fs::write(
        root.join("x.nix"),
        r#"let d = a: derivation ({ system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo > $out" ]; } // a);
in { plain = d { name = "plain"; };
  floating = d { name = "floating"; __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; }; }"#,
    )
    .unwrap();
    root.canonicalize().unwrap()
}

fn cranix(root: &Path, arg0: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cranix"))
        .arg0(arg0)
        .args(args)
        .current_dir(root)
        .env("HOME", root.join("home"))
        .env("CRANIX_STORE", root.join("store"))
        .env(
            "NIX_CONFIG",
            "substituters =\nbuilders =\nsandbox = false\nextra-experimental-features = ca-derivations",
        )
        .output()
        .unwrap()
}

fn text(o: Output) -> (String, String) {
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(o.status.success(), "{err}");
    (String::from_utf8(o.stdout).unwrap(), err)
}

#[test]
fn dry_run_builds_nothing() {
    let root = scratch("dry");
    let run = |arg0: &str, args: &[&str]| text(cranix(&root, arg0, args));
    let left = || root.join("result").symlink_metadata().is_ok();

    let (out, err) = run("nix-build", &["--dry-run", "x.nix", "-A", "plain"]);
    assert_eq!(out, "");
    assert!(err.contains("this derivation will be built:\n"), "{err}");
    assert!(!err.contains("building '"), "{err}");
    assert!(!left());

    let (drv, _) = run("nix-instantiate", &["x.nix", "-A", "plain"]);
    for outputs in ["", "!out", "!*"] {
        let spec = format!("{}{outputs}", drv.trim());
        let (out, err) = run("nix-store", &["--realise", "--dry-run", &spec]);
        assert_eq!(out, "");
        assert!(err.contains("this derivation will be built:\n"), "{err}");
    }

    let args = ["build", "--dry-run", "--json", "x.nix", "-A"];
    let (out, _) = run("cranix", &[&args[..], &["floating"]].concat());
    assert!(
        out.ends_with("-floating.drv\",\"outputs\":{\"out\":null}}]\n"),
        "{out}"
    );
    let (planned, _) = run("cranix", &[&args[..], &["plain"]].concat());

    let (built, _) = run("cranix", &["build", "--json", "x.nix", "-A", "plain"]);
    assert_eq!(planned, built);
    assert!(left());
    let (_, err) = run("nix-build", &["--dry-run", "x.nix", "-A", "plain"]);
    assert_eq!(err, "");

    let one = format!("{}!out", drv.trim());
    for how in ["--check", "--repair"] {
        let (out, _) = run("nix-store", &["--realise", how, &one]);
        assert!(
            built.contains(out.trim()) && !out.trim().is_empty(),
            "{how}: {out}"
        );
    }

    // A path that is there needs nothing, and the link stays as it is.
    fs::remove_file(root.join("result")).unwrap();
    let path = built.split('"').rev().nth(1).unwrap();
    let (out, err) = run("cranix", &["build", "--dry-run", path]);
    assert_eq!((out.as_str(), err.as_str()), ("", ""));
    let (out, _) = run("cranix", &["build", "--dry-run", "--json", path]);
    assert_eq!(out, format!("[\"{path}\"]\n"));
    assert!(!left());

    // The path of a content-addressed output is known once it was built.
    let args = ["build", "--no-link", "--json", "x.nix", "-A", "floating"];
    let (built, _) = run("cranix", &args);
    let (planned, _) = run("cranix", &[&args[..], &["--dry-run"]].concat());
    assert_eq!(planned, built);
    let _ = fs::remove_dir_all(&root);
}

/// `ssh-ng://localhost` and `ssh://localhost` run the program directly.
#[test]
fn content_addressed_outputs_of_another_store() {
    let root = scratch("dry-remote");
    let bin = env!("CARGO_BIN_EXE_cranix");
    let uri = |scheme: &str, program: &str, store: &str| {
        let store = root.join(store);
        let store = store.display();
        format!(
            "{scheme}://localhost?remote-program={program}&remote-store={store}&store={store}/store"
        )
    };
    let args = ["build", "--no-link", "--json", "x.nix", "-A", "floating"];

    let ng = uri("ssh-ng", &format!("{bin} daemon"), "ng");
    let run = |more: &[&str]| {
        text(cranix(
            &root,
            "cranix",
            &[&["--store", ng.as_str()], &args[..], more].concat(),
        ))
        .0
    };
    assert!(run(&["--dry-run"]).ends_with("{\"out\":null}}]\n"));
    let built = run(&[]);
    assert!(built.contains("-floating\"}}]"), "{built}");
    assert_eq!(run(&["--dry-run"]), built);

    // The serve protocol does not say where the output is.
    let ssh = uri("ssh", bin, "serve");
    let o = cranix(
        &root,
        "cranix",
        &[&["--store", ssh.as_str()], &args[..]].concat(),
    );
    let err = String::from_utf8(o.stderr).unwrap();
    assert!(!o.status.success());
    assert!(
        err.contains("did not report the path of its output 'out'"),
        "{err}"
    );

    // An output the derivation does not have.
    let args = ["--store", &ng, "instantiate", "x.nix", "-A", "plain"];
    let drv = text(cranix(&root, "cranix", &args)).0;
    let target = format!("{}^nope", drv.trim());
    let args = ["--store", &ng, "build", "--no-link", &target];
    let err = String::from_utf8(cranix(&root, "cranix", &args).stderr).unwrap();
    assert!(err.contains("does not have wanted outputs 'nope'"), "{err}");
    let _ = fs::remove_dir_all(&root);
}
