//! `store path-info` without `--json`: a bare path, with tab-separated
//! columns for `-s`, `-S`, `-h` and `--sigs`, as Nix 2.35 prints it.
//! What its arguments stand for.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn text_output_has_the_columns_the_flags_ask_for() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-path-info-text-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f"), "hello\n").unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(root.join("store"))
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let path = run(&[
        "store",
        "add",
        "-n",
        "pit",
        root.join("f").to_str().unwrap(),
    ])
    .trim()
    .to_string();
    assert_eq!(run(&["store", "path-info", &path]), format!("{path}\n"));
    assert_eq!(
        run(&["store", "path-info", "-s", &path]),
        format!("{path}\t{:11}\n", 120)
    );
    assert_eq!(
        run(&["store", "path-info", "-sSh", &path]),
        format!("{path}\t   0.1 KiB\t   0.1 KiB\n")
    );
    // A separate `-h` is the flag, not the help; paths are sorted, unique
    // and padded to the longest before the columns.
    assert_eq!(
        run(&["store", "path-info", "-h", "-s", &path, &path]),
        format!("{path}\t   0.1 KiB\n")
    );
    let long = run(&[
        "store",
        "add",
        "-n",
        "pit-longer",
        root.join("f").to_str().unwrap(),
    ])
    .trim()
    .to_string();
    let both = run(&["store", "path-info", "-s", &long, &path]);
    let mut lines: Vec<&str> = both.lines().collect();
    lines.sort();
    assert_eq!(lines.len(), 2, "{both}");
    for l in &lines {
        assert_eq!(l.find('\t'), Some(long.len()), "{both}");
    }
    let sigs = run(&["store", "path-info", "--sigs", &path]);
    assert!(sigs.starts_with(&format!("{path}\t")), "{sigs}");
    assert!(sigs.contains("ca:fixed:r:sha256:"), "{sigs}");
    let mut all: Vec<String> = run(&["store", "path-info", "--all"])
        .lines()
        .map(String::from)
        .collect();
    all.sort();
    let mut want = vec![path.clone(), long.clone()];
    want.sort();
    assert_eq!(all, want);
    let _ = std::fs::remove_dir_all(&root);
}

/// Store paths, derivation outputs, files, expressions and flakes, in a
/// local store and in a binary cache.
#[test]
fn installables_stand_for_their_paths_and_derivations() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-path-info-inst-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("flake")).unwrap();
    let drv = r#"derivation { name = "p"; system = "x"; builder = "/bin/sh"; src = builtins.toFile "s" "hi"; outputs = [ "out" "dev" ]; }"#;
    let packages = ["x86_64-linux", "aarch64-linux", "aarch64-darwin"]
        .map(|s| format!("packages.{s}.default = p;"))
        .concat();
    std::fs::write(
        root.join("flake/flake.nix"),
        format!("{{ outputs = _: let p = {drv}; in {{ {packages} lib.int = 1; }}; }}"),
    )
    .unwrap();
    std::fs::write(root.join("p.nix"), format!("{{ a.b = {drv}; }}")).unwrap();
    let store = root.join("store").display().to_string();
    let cache = format!("file://{}", root.join("cache").display());
    let run = |store: &str, args: &[&str]| {
        let o = Command::new(CRANIX)
            .current_dir(root.join("flake"))
            .env("HOME", &root)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_CACHE_HOME", root.join("cache-home"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env(
                "NIX_CONFIG",
                "extra-experimental-features = nix-command flakes",
            )
            .env_remove("CRANIX_CONFIG")
            .args(["--store", store])
            .args(args)
            .output()
            .unwrap();
        (
            o.status.success(),
            String::from_utf8(o.stdout).unwrap().trim().to_string(),
            String::from_utf8(o.stderr).unwrap(),
        )
    };
    let info = |store: &str, args: &[&str]| run(store, &[&["store", "path-info"], args].concat());
    let file = root.join("p.nix").display().to_string();

    let (ok, drv, err) = info(&store, &["--derivation", "-f", &file, "a.b"]);
    assert!(ok && drv.ends_with("-p.drv"), "{drv}: {err}");
    assert_eq!(info(&store, &["--derivation", "."]).1, drv);
    assert_eq!(info(&store, &["--derivation"]).1, drv);
    let (ok, shown, err) = run(&store, &["derivation", "show"]);
    assert!(ok, "{err}");
    assert_eq!(run(&store, &["derivation", "show", &drv]).1, shown);
    let expr = run(
        &store,
        &[
            "derivation",
            "show",
            "--expr",
            &format!("import {file}"),
            "a.b",
        ],
    );
    assert_eq!(expr.1, shown, "{}", expr.2);

    let (ok, _, err) = info(&store, &[&format!("{drv}^dev")]);
    assert!(!ok);
    assert!(err.contains("will be built:"), "{err}");
    assert!(err.contains("-p-dev' is not valid"), "{err}");
    let (_, _, err) = info(&store, &[&format!("{drv}^lib")]);
    assert!(err.contains("doesn't have an output named 'lib'"), "{err}");
    let (_, _, err) = info(&store, &[&format!("{drv}^")]);
    assert!(err.contains("invalid extended outputs specifier"), "{err}");
    let (_, _, err) = info(&store, &[".#lib.int"]);
    assert!(
        err.contains("to be a derivation or path but found"),
        "{err}"
    );

    let dir = drv.rsplit_once('/').unwrap().0;
    let absent = &format!("{dir}/00000000000000000000000000000000-x");
    let (ok, json, err) = info(&store, &["--json", "--json-format", "1", absent]);
    assert!(ok, "{err}");
    assert_eq!(json, format!("{{\"{absent}\":null}}"));
    assert!(
        err.contains("don't know how to build these paths:"),
        "{err}"
    );

    let (ok, _, err) = run(&store, &["copy", "--to", &cache, &drv]);
    assert!(ok, "{err}");
    let (ok, all, err) = info(&cache, &["--all"]);
    assert!(ok && all.lines().any(|l| l == drv), "{all}: {err}");
    assert_eq!(run(&cache, &["derivation", "show", &drv]).1, shown);
    let (_, _, err) = run(&store, &["derivation", "show", absent]);
    assert!(err.contains("does not have a known deriver"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
}
