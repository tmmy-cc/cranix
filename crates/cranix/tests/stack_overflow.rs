//! Running out of native stack is an evaluation error, like Nix's
//! "stack overflow (possible infinite recursion)", not an abort.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn eval(expr: &str) -> std::process::Output {
    let tmp = std::env::temp_dir().join(format!("cranix-stack-{}", std::process::id()));
    Command::new(CRANIX)
        .env("XDG_DATA_HOME", &tmp)
        .args(["eval", "--expr", expr])
        .output()
        .unwrap()
}

/// A chain of a million thunks, each forcing the one before it, without
/// a function call between them (so max-call-depth does not apply).
#[test]
fn deep_thunk_chain_is_an_error() {
    let chain = |n: u32| {
        format!(
            "(builtins.foldl' (acc: x: {{ v = acc.v + 1; }}) {{ v = 0; }} (builtins.genList (i: i) {n})).v"
        )
    };
    let out = eval(&chain(1000));
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "1000");

    let out = eval(&chain(3_000_000));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("error: stack overflow (possible infinite recursion)"),
        "{stderr}"
    );
}
