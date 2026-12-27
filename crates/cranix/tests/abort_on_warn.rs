//! `abort-on-warn` ends an evaluation at the first `builtins.warn`.

use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

/// Whether the evaluation of `expr` fails, and what it prints to standard
/// error.
fn fails(arg0: &str, var: Option<&str>, args: &[&str], expr: &str) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cranix"));
    cmd.arg0(arg0)
        .args(args)
        .args(["--expr", expr])
        .env("NIX_CONF_DIR", "/var/empty")
        .env("NIX_CONFIG", "substituters =")
        .env(
            "CRANIX_STORE",
            std::env::temp_dir().join("cranix-abort-on-warn"),
        )
        .env_remove("NIX_ABORT_ON_WARN")
        .stdin(Stdio::null());
    if let Some(v) = var {
        cmd.env("NIX_ABORT_ON_WARN", v);
    }
    let o = cmd.output().unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    (!o.status.success(), err)
}

#[test]
fn a_warning_ends_the_evaluation() {
    let on = ["eval", "--abort-on-warn"];
    let caught = "(builtins.tryEval (builtins.warn \"w\" 1)).success";
    for (arg0, args) in [
        ("cranix", &on[..]),
        ("cranix", &["eval", "--option", "abort-on-warn", "yes"]),
        ("nix-instantiate", &["--eval", "--abort-on-warn"]),
    ] {
        let (failed, err) = fails(arg0, None, args, caught);
        assert!(failed, "{arg0} {args:?}");
        assert!(err.contains("evaluation warning: w\n"), "{err}");
        assert!(
            err.contains(
                "error: aborting to reveal stack trace of warning, as abort-on-warn is set"
            ),
            "{err}"
        );
    }
    assert!(!fails("cranix", None, &on, "builtins.trace \"w\" 1").0);
}

#[test]
fn the_environment_sets_the_default() {
    let warn = "builtins.warn \"w\" 1";
    for (value, want) in [
        ("1", true),
        ("true", true),
        ("yes", true),
        ("0", false),
        ("", false),
    ] {
        assert_eq!(
            fails("cranix", Some(value), &["eval"], warn).0,
            want,
            "{value}"
        );
    }
    assert!(!fails("cranix", Some("1"), &["eval", "--no-abort-on-warn"], warn).0);
}

#[test]
fn a_warning_is_not_cached_away() {
    let dir = std::env::temp_dir().join(format!("cranix-warn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("flake")).unwrap();
    std::fs::write(
        dir.join("flake/flake.nix"),
        "{ outputs = _: { v = builtins.warn \"w\" 1; }; }",
    )
    .unwrap();
    let eval = |var: &str| {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .args(["eval", &format!("path:{}#v", dir.join("flake").display())])
            .env("NIX_CONF_DIR", "/var/empty")
            .env("NIX_CONFIG", "substituters =")
            .env("CRANIX_STORE", dir.join("store"))
            .env("HOME", &dir)
            .env_remove("XDG_CACHE_HOME")
            .env("NIX_ABORT_ON_WARN", var)
            .output()
            .unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(err.contains("evaluation warning: w"), "{err}");
        o.status.success()
    };
    assert!(eval("0"));
    assert!(eval("0"));
    assert!(!eval("1"));
    let _ = std::fs::remove_dir_all(&dir);
}
