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

/// The outputs of content-addressed derivations, and of those that depend
/// on them, are found through what their builds recorded.
#[test]
fn content_addressed_outputs_are_found_in_every_store() {
    // The path of the socket has to be short.
    let root = std::path::PathBuf::from(format!("/tmp/cx-pi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let file = root.join("x.nix");
    std::fs::write(
        &file,
        r#"
        let
          make = name: script: a: derivation ({
            inherit name;
            system = builtins.currentSystem;
            builder = "/bin/sh";
            args = [ "-c" script ];
          } // a);
          floating = { __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; };
        in rec {
          a = make "a" "echo hi > $out" floating;
          b = make "b" "read x < ${a}; echo $x > $out" { };
          c = make "c" "read x < ${b}; echo $x > $out" floating;
          none = a // { meta.outputsToInstall = [ ]; };
          bad = a // { meta.outputsToInstall = [ "nope" ]; };
          inside = "${a}/bin";
        }"#,
    )
    .unwrap();
    let command = |store: &str| {
        let mut c = Command::new(CRANIX);
        c.env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .args(["--option", "substituters", ""])
            .args([
                "--option",
                "experimental-features",
                "nix-command ca-derivations",
            ])
            .args(["--store", store]);
        c
    };
    let run = |store: &str, args: &[&str]| {
        let o = command(store).args(args).output().unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
        match o.status.success() {
            true => Ok(text(&o.stdout)),
            false => Err(text(&o.stderr)),
        }
    };
    let here = root.join("s").to_string_lossy().into_owned();
    let file = file.to_str().unwrap();
    run(&here, &["build", "--no-link", file, "-A", "c"]).unwrap();
    let info = |store: &str, attr: &str| run(store, &["store", "path-info", "-f", file, attr]);
    let found = ["a", "b", "c"].map(|x| info(&here, x).unwrap());
    for (p, name) in found.iter().zip(["-a", "-b", "-c"]) {
        assert!(p.ends_with(name), "{p}");
    }
    assert_eq!(info(&here, "none").unwrap(), found[0]);
    let e = info(&here, "bad").unwrap_err();
    assert!(e.contains("bad 'meta.outputsToInstall'"), "{e}");
    let e = info(&here, "inside").unwrap_err();
    assert!(e.contains("is not the right placeholder"), "{e}");

    // A set that stands for a function is called on the way, and shown as
    // it is.
    let functor = "{ __functor = s: { a ? 5 }: { z = a; }; w = 1; }";
    let eval = |path: &[&str]| {
        run(
            &here,
            &[&["eval", "--json", "--expr", functor][..], path].concat(),
        )
    };
    assert_eq!(eval(&["-A", "z"]).unwrap(), "5");
    assert!(eval(&[]).is_err());

    // A slash after a link is what completion leaves there.
    let link = root.join("link");
    std::os::unix::fs::symlink(&found[0], &link).unwrap();
    let slash = format!("{}/", link.display());
    assert_eq!(
        run(&here, &["store", "path-info", &slash]).as_ref(),
        Ok(&found[0])
    );

    let mut daemon = command(&here)
        .args(["daemon", "--socket", root.join("k").to_str().unwrap()])
        .spawn()
        .unwrap();
    for _ in 0..200 {
        if root.join("k").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let url = format!("unix://{}/k?store={here}/store", root.display());
    let through = ["a", "b", "c"].map(|x| info(&url, x));
    let _ = daemon.kill();
    let _ = daemon.wait();
    assert_eq!(through, found.clone().map(Ok));

    let cache = format!("file://{}/cache", root.display());
    let drvs = ["a", "b", "c"].map(|x| {
        run(
            &here,
            &["store", "path-info", "--derivation", "-f", file, x],
        )
        .unwrap()
    });
    let all: Vec<&str> = found.iter().chain(&drvs).map(String::as_str).collect();
    run(&here, &[&["copy", "--to", &cache][..], &all].concat()).unwrap();
    for (d, p) in drvs.iter().zip(&found) {
        let got = run(&cache, &["store", "path-info", &format!("{d}^out")]);
        assert_eq!(got.as_ref(), Ok(p));
    }

    // A link in the place of a derivation is not followed.
    let link = root.join("evil.drv");
    std::os::unix::fs::symlink(file, &link).unwrap();
    let evil = run(&here, &["store", "add", link.to_str().unwrap()]).unwrap();
    run(&here, &["copy", "--to", &cache, &evil]).unwrap();
    let e = run(&cache, &["derivation", "show", &evil]).unwrap_err();
    assert!(e.contains("is not a regular file"), "{e}");
    let _ = std::fs::remove_dir_all(&root);
}
