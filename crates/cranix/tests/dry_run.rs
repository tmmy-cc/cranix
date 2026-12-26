//! `build --dry-run` lists what a build would do and builds nothing.

use std::fs;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn dry_run_builds_nothing() {
    let root = std::env::temp_dir().join(format!("cranix-dry-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("home")).unwrap();
    fs::write(
        root.join("x.nix"),
        r#"let d = a: derivation ({ system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo > $out" ]; } // a);
in { plain = d { name = "plain"; };
  floating = d { name = "floating"; __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; }; }"#,
    )
    .unwrap();
    let run = |arg0: &str, args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg0(arg0)
            .args(args)
            .current_dir(&root)
            .env("HOME", root.join("home"))
            .env("CRANIX_STORE", root.join("store"))
            .env(
                "NIX_CONFIG",
                "substituters =\nbuilders =\nsandbox = false\nextra-experimental-features = ca-derivations",
            )
            .output()
            .unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(o.status.success(), "{err}");
        (String::from_utf8(o.stdout).unwrap(), err)
    };
    let left = || root.join("result").symlink_metadata().is_ok();

    let (out, err) = run("nix-build", &["--dry-run", "x.nix", "-A", "plain"]);
    assert_eq!(out, "");
    assert!(err.contains("this derivation will be built:\n"), "{err}");
    assert!(!err.contains("building '"), "{err}");
    assert!(!left());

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
