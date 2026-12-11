//! `eval-profiler = flamegraph` writes the folded stacks of the functions
//! that ran to `eval-profile-file`.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn run(root: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(CRANIX)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("NIX_CONF_DIR", root.join("etc"))
        .env_remove("NIX_CONFIG")
        .env_remove("CRANIX_CONFIG")
        .arg("--store")
        .arg(root.join("store"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn flamegraph_profile_has_one_line_per_stack() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-eval-profiler-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let expr = "let f = n: builtins.foldl' (a: b: a + b) 0 (builtins.genList (i: i) n); in f 10";
    let file = root.join("out.folded");
    let o = run(
        &root,
        &[
            "eval",
            "--eval-profiler",
            "flamegraph",
            "--eval-profile-file",
            file.to_str().unwrap(),
            "--eval-profiler-frequency",
            "0",
            "--expr",
            expr,
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "45");
    let profile = std::fs::read_to_string(&file).unwrap();
    assert!(!profile.is_empty());
    for line in profile.lines() {
        let (stack, n) = line.rsplit_once(' ').expect(line);
        assert!(!stack.is_empty(), "{line}");
        assert!(n.parse::<u64>().unwrap() > 0, "{line}");
    }
    assert!(
        profile
            .lines()
            .any(|l| l.contains(":f;") && l.contains(":primop foldl'")),
        "{profile}"
    );

    // Off by default, and only the two modes are accepted.
    let none = root.join("none.folded");
    let o = run(
        &root,
        &[
            "eval",
            "--eval-profile-file",
            none.to_str().unwrap(),
            "--expr",
            "1",
        ],
    );
    assert!(o.status.success());
    assert!(!none.exists());
    let o = run(&root, &["eval", "--eval-profiler", "bogus", "--expr", "1"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("invalid value 'bogus'"));
    // A flake evaluation is profiled too, and a file that cannot be
    // written is an error before the evaluation starts.
    let flake = root.join("flake");
    std::fs::create_dir_all(&flake).unwrap();
    std::fs::write(
        flake.join("flake.nix"),
        "{ outputs = _: { x = (y: y) 2; }; }",
    )
    .unwrap();
    let fl = root.join("flake.folded");
    let target = format!("path:{}#x", flake.display());
    let o = run(
        &root,
        &[
            "eval",
            "--eval-profiler",
            "flamegraph",
            "--eval-profile-file",
            fl.to_str().unwrap(),
            "--eval-profiler-frequency",
            "0",
            &target,
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!std::fs::read_to_string(&fl).unwrap().is_empty());
    // Again: the evaluation cache must not leave the profile empty.
    let _ = std::fs::remove_file(&fl);
    let o = run(
        &root,
        &[
            "eval",
            "--eval-profiler",
            "flamegraph",
            "--eval-profile-file",
            fl.to_str().unwrap(),
            "--eval-profiler-frequency",
            "0",
            &target,
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!std::fs::read_to_string(&fl).unwrap().is_empty());
    let bad = root.join("missing").join("x");
    let o = run(
        &root,
        &[
            "eval",
            "--eval-profiler",
            "flamegraph",
            "--eval-profile-file",
            bad.to_str().unwrap(),
            "--expr",
            "1",
        ],
    );
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("No such file or directory"));
    let _ = std::fs::remove_dir_all(&root);
}
