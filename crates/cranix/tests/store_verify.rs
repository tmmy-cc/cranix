//! `store verify` checks the paths it is given, as Nix prints it.

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn paths_are_checked_and_a_modified_one_fails() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-verify-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.txt"), "hello\n").unwrap();
    std::fs::write(root.join("b.txt"), "world\n").unwrap();
    let store = format!("local?root={}", root.join("s").display());
    let run = |args: &[&str]| {
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .args(["--store", &store, "store"])
            .args(args)
            .output()
            .unwrap()
    };
    let add = |name: &str, f: &str| {
        let o = run(&["add", "--name", name, root.join(f).to_str().unwrap()]);
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    let a = add("va", "a.txt");
    let b = add("vb", "b.txt");
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).to_string();

    let o = run(&["verify", &a]);
    assert!(o.status.success());
    assert_eq!(err(&o), format!("checking '{a}'...\n"));
    let o = run(&["verify", "--all"]);
    assert!(o.status.success());
    assert_eq!(err(&o).lines().count(), 2);
    // Without paths, the whole store.
    let o = run(&["verify", "--check-contents"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(err(&o).lines().count(), 2);

    // A file changed behind the store's back.
    let real = root.join("s/nix/store").join(a.rsplit('/').next().unwrap());
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&real, "tampered\n").unwrap();
    let o = run(&["verify", &b, &a]);
    assert_eq!(o.status.code(), Some(1));
    let e = err(&o);
    let lines: Vec<&str> = e.lines().collect();
    assert_eq!(lines[0], format!("checking '{a}'..."));
    assert_eq!(lines[1], format!("checking '{b}'..."));
    assert!(
        lines[2].starts_with(&format!("path '{a}' was modified! expected hash 'sha256:")),
        "{e}"
    );
    assert!(lines[2].contains("', got 'sha256:"), "{e}");
    // Without contents only the presence is checked; a path that is fine
    // passes.
    assert!(run(&["verify", "--no-contents", &a]).status.success());
    assert!(run(&["verify", &b]).status.success());
    // The flags of `nix-store --verify` and the trust ones are accepted.
    assert!(
        run(&["verify", "--check-contents", "--no-trust", "-n", "1", &b])
            .status
            .success()
    );
    // A path that is not valid is refused before it is announced.
    let o = run(&["verify", "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nope"]);
    assert!(err(&o).contains("is not valid"), "{}", err(&o));
    assert!(!err(&o).contains("checking"));
    // A path whose files are gone fails with 4; without the contents
    // nothing is looked at.
    let gone = root.join("s/nix/store").join(b.rsplit('/').next().unwrap());
    std::fs::set_permissions(
        root.join("s/nix/store"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::remove_file(&gone).unwrap();
    let o = run(&["verify", &b]);
    assert_eq!(o.status.code(), Some(4), "{}", err(&o));
    assert!(err(&o).contains("is missing from the store"));
    assert!(run(&["verify", "--no-contents", &b]).status.success());
    let o = run(&["verify", "--bogus"]);
    assert!(err(&o).contains("unrecognised flag '--bogus'"));
    let _ = std::fs::remove_dir_all(&root);
}

/// A cache that an old release asked may have put other contents in place of
/// a path with a content address. They have the hash that they came with, but
/// not that of the address.
#[test]
fn contents_of_another_address_are_found_and_repaired() {
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Output, Stdio};

    struct Stop(Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-verify-ca-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let command = |name: &str, store: &str| {
        let mut c = Command::new(CRANIX);
        c.arg0(name)
            .env("HOME", root.join("home"))
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env(
                "NIX_CONFIG",
                "experimental-features = nix-command\nsubstituters =\nsandbox = false",
            )
            .env("NIX_REMOTE", store)
            .env_remove("CRANIX_STORE")
            .env_remove("CRANIX_CONFIG");
        // Under its own name the program does not read `NIX_REMOTE`.
        if name == "cranix" {
            c.args(["--store", store]);
        }
        c
    };
    let dir = root.join("s").display().to_string();
    let run = |name: &str, args: &[&str]| command(name, &dir).args(args).output().unwrap();
    let out = |o: Output| {
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(o.status.success(), "{err}");
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    let err = |o: &Output| String::from_utf8_lossy(&o.stderr).into_owned();

    std::fs::write(root.join("f"), "good\n").unwrap();
    let file = root.join("f").display().to_string();
    let text = out(run(
        "nix-instantiate",
        &[
            "--eval",
            "--raw",
            "--read-write-mode",
            "-E",
            r#"builtins.toFile "text" "good\n""#,
        ],
    ));
    let recursive = out(run("nix-store", &["--add", &file]));
    let flat = out(run("nix-store", &["--add-fixed", "sha256", &file]));
    let own = r#"derivation { name = "own"; system = builtins.currentSystem; builder = "/bin/sh";
      args = [ "-c" "echo $out > $out" ]; }"#;
    let own = out(run("nix-build", &["--no-out-link", "-E", own]));
    let made = out(run(
        "cranix",
        &["store", "make-content-addressed", "--json", &own],
    ));
    let made: serde_json::Value = serde_json::from_str(&made).unwrap();
    let own = made["rewrites"][&own].as_str().unwrap().to_string();
    // A download that can be made again.
    let fetched = r#"derivation { name = "fetched"; system = builtins.currentSystem;
      builder = "/bin/sh"; args = [ "-c" "echo good > $out" ]; outputHashAlgo = "sha256";
      outputHash = builtins.hashString "sha256" "good\n"; }"#;
    let fetched = out(run("nix-build", &["--no-out-link", "-E", fetched]));
    let paths = [&text, &recursive, &flat, &own, &fetched];
    let verify: Vec<&str> = ["store", "verify", "--no-trust"]
        .into_iter()
        .chain(paths.map(String::as_str))
        .collect();

    let socket = root.join("sock");
    let _daemon = Stop(
        command("cranix", &dir)
            .args(["daemon", "--socket"])
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..200 {
        if socket.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let remote = format!("unix://{}", socket.display());
    // A daemon does not tell where its store is.
    let store_dir = root.join("s/store");
    let daemon = |name: &str, args: &[&str]| {
        let mut c = command(name, &remote);
        c.env("NIX_STORE_DIR", &store_dir);
        c.args(args).output().unwrap()
    };
    for o in [run("cranix", &verify), daemon("cranix", &verify)] {
        assert!(o.status.success(), "{}", err(&o));
    }

    let db = rusqlite::Connection::open(root.join("s/var/nix/db/db.sqlite")).unwrap();
    let replace = |p: &str| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(p, "evil\n").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o444)).unwrap();
        let hash = out(run("nix-hash", &["--type", "sha256", p]));
        let size = run("nix-store", &["--dump", p]).stdout.len();
        let sql = "update ValidPaths set hash = ?1, narSize = ?2 where path = ?3";
        let changed = db.execute(
            sql,
            rusqlite::params![format!("sha256:{hash}"), size as i64, p],
        );
        assert_eq!(changed.unwrap(), 1, "{p}");
    };
    for p in paths {
        replace(p);
    }
    let named = |o: &Output, p: &str| {
        let name = p.rsplit('/').next().unwrap();
        err(o)
            .lines()
            .any(|l| l.contains(name) && l.contains("does not match its content address"))
    };
    for o in [run("cranix", &verify), daemon("cranix", &verify)] {
        assert_eq!(o.status.code(), Some(1), "{}", err(&o));
        for p in paths {
            assert!(named(&o, p), "{p}: {}", err(&o));
        }
    }
    for o in [
        run("nix-store", &["--verify", "--check-contents"]),
        daemon("nix-store", &["--verify", "--check-contents"]),
    ] {
        assert_eq!(o.status.code(), Some(1), "{}", err(&o));
        for p in paths {
            assert!(named(&o, p), "{p}: {}", err(&o));
        }
    }
    for p in paths {
        for o in [
            run("nix-store", &["--verify-path", p]),
            daemon("nix-store", &["--verify-path", p]),
        ] {
            assert_eq!(o.status.code(), Some(1), "{}", err(&o));
            assert!(named(&o, p), "{p}: {}", err(&o));
        }
    }

    // A build puts back what it makes; the others nobody has.
    let o = run("nix-store", &["--verify", "--check-contents", "--repair"]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert_eq!(std::fs::read(&fetched).unwrap(), b"good\n", "{}", err(&o));
    let o = run("cranix", &["store", "verify", "--no-trust", &fetched]);
    assert!(o.status.success(), "{}", err(&o));
    let o = run("cranix", &["store", "verify", "--no-trust", &flat]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));

    // A cache can name a deriver that makes something else. Its build does
    // not count as a repair.
    replace(&fetched);
    let other = r#"derivation { name = "other"; system = builtins.currentSystem;
      builder = "/bin/sh"; args = [ "-c" "echo other > $out" ]; }"#;
    let other_drv = out(run("nix-instantiate", &["-E", other]));
    out(run("nix-store", &["--realise", &other_drv]));
    let sql = "update ValidPaths set deriver = ?1 where path = ?2";
    assert_eq!(db.execute(sql, [&other_drv, &fetched]).unwrap(), 1);
    let o = run("nix-store", &["--repair-path", &fetched]);
    assert!(!o.status.success(), "{}", err(&o));
    assert!(err(&o).contains("cannot repair path"), "{}", err(&o));
    let o = run("nix-store", &["--verify", "--check-contents", "--repair"]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    assert_eq!(std::fs::read(&fetched).unwrap(), b"evil\n");

    // A cache can also name an address for a path that has none.
    let other_path = out(run("nix-store", &["--query", "--outputs", &other_drv]));
    let sql = "update ValidPaths set ca = ?1 where path = ?2";
    let wrong = "fixed:r:sha256:0000000000000000000000000000000000000000000000000000";
    assert_eq!(db.execute(sql, [wrong, &other_path]).unwrap(), 1);
    let o = run("nix-store", &["--verify-path", &other_path]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    out(run("nix-store", &["--repair-path", &other_path]));
    out(run("nix-store", &["--verify-path", &other_path]));
    let ca: Option<String> = db
        .query_row(
            "select ca from ValidPaths where path = ?1",
            [&other_path],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(ca, None);

    // What nobody can repair does not keep others from it, except for what
    // is built from it. The other one comes after it by name.
    let nix = format!(
        r#"let
      sh = name: text: derivation {{ inherit name; system = builtins.currentSystem;
        builder = "/bin/sh"; args = [ "-c" text ]; }};
      flat = builtins.storePath {flat};
      others = builtins.genList (i: sh "other-${{toString i}}" "echo fine > $out") 256;
      after = builtins.filter (o: o.outPath > "${{flat}}") others;
      other = builtins.head (after ++ others);
      user = sh "user" "read x < ${{flat}}; echo $x ${{flat}} > $out";
    in {{ inherit other user;
      top = sh "top" "echo ${{other}} ${{user}} > $out"; }}"#
    );
    let build = |attr: &str| out(run("nix-build", &["--no-out-link", "-E", &nix, "-A", attr]));
    let [top, other, user] = ["top", "other", "user"].map(build);
    let modify = |p: &str| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(p, "modified\n").unwrap();
    };
    modify(&other);
    modify(&user);
    let o = run("nix-store", &["--repair-path", &top]);
    assert!(!o.status.success(), "{}", err(&o));
    let unfixed = format!("cannot repair path '{flat}'");
    assert!(err(&o).contains(&unfixed), "{}", err(&o));
    let built_from = format!("it is built from '{flat}', which is damaged");
    assert!(err(&o).contains(&built_from), "{}", err(&o));
    assert_eq!(std::fs::read(&other).unwrap(), b"fine\n", "{}", err(&o));
    let o = run("nix-store", &["--verify-path", &user]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));

    // Nor is what is built from it used, when that has to be made first.
    let nix = format!(
        r#"let
      sh = name: text: derivation {{ inherit name; system = builtins.currentSystem;
        builder = "/bin/sh"; args = [ "-c" text ]; }};
      chain = n: sh "chain-${{toString n}}" (if n == 0 then "echo chain > $out"
        else "read x < ${{chain (n - 1)}}; echo $x > $out");
    in rec {{ between = sh "between" "read x < ${{builtins.storePath {flat}}}; echo $x > $out";
      last = sh "last" "read x < ${{between}}; echo $x > $out";
      chained = builtins.genList chain 6; }}"#
    );
    let build = |attr: &str| out(run("nix-build", &["--no-out-link", "-E", &nix, "-A", attr]));
    let [between, last] = ["between", "last"].map(build);
    out(run("nix-store", &["--delete", &between]));
    modify(&last);
    let o = run("nix-store", &["--repair-path", &last]);
    assert!(!o.status.success(), "{}", err(&o));
    assert!(err(&o).contains(&built_from), "{}", err(&o));
    assert!(!std::path::Path::new(&between).exists());

    for o in [
        run(
            "nix-build",
            &["--no-out-link", "--repair", "-E", &nix, "-A", "between"],
        ),
        daemon(
            "nix-build",
            &["--no-out-link", "--repair", "-E", &nix, "-A", "between"],
        ),
    ] {
        assert!(!o.status.success(), "{}", err(&o));
        assert!(err(&o).contains(&built_from), "{}", err(&o));
        assert!(!std::path::Path::new(&between).exists());
    }

    // A build with --repair repairs what is there.
    let args = ["--no-out-link", "--repair", "-E", &nix, "-A", "chained"];
    for build in [&run as &dyn Fn(&str, &[&str]) -> Output, &daemon] {
        let chained = out(build("nix-build", &args));
        let first = chained.lines().next().unwrap();
        modify(first);
        out(build("nix-build", &args));
        assert_eq!(std::fs::read(first).unwrap(), b"chain\n");
    }

    // Nor a derivation that was changed.
    let drv = out(run("nix-store", &["--query", "--deriver", &other]));
    let text = std::fs::read_to_string(&drv).unwrap();
    modify(&drv);
    std::fs::write(&drv, text.replace("echo fine", "echo evil")).unwrap();
    modify(&other);
    let o = run("nix-store", &["--repair-path", &other]);
    assert!(!o.status.success(), "{}", err(&o));
    assert!(
        err(&o).contains(&format!("built from '{drv}', which is damaged")),
        "{}",
        err(&o)
    );
    std::fs::write(&drv, text).unwrap();

    // Paths are repaired in whatever order they need, also by one command.
    let chained = build("chained");
    let chained: Vec<&str> = chained.lines().collect();
    assert_eq!(chained.len(), 6);
    chained.iter().for_each(|p| modify(p));
    let o = run("nix-store", &["--verify", "--check-contents", "--repair"]);
    assert_eq!(o.status.code(), Some(1), "{}", err(&o));
    for p in &chained {
        assert_eq!(std::fs::read(p).unwrap(), b"chain\n", "{}", err(&o));
    }
    assert_eq!(std::fs::read(&other).unwrap(), b"fine\n", "{}", err(&o));
    for reversed in [false, true] {
        let mut args = vec!["--repair-path"];
        args.extend(&chained);
        if reversed {
            args[1..].reverse();
        }
        chained.iter().for_each(|p| modify(p));
        out(run("nix-store", &args));
        for p in &chained {
            assert_eq!(std::fs::read(p).unwrap(), b"chain\n");
        }
    }
    modify(&other);
    assert!(
        !run("nix-store", &["--repair-path", &flat, &other])
            .status
            .success()
    );
    assert_eq!(std::fs::read(&other).unwrap(), b"fine\n");

    // What cannot be read has no wrong address.
    let file = root.join("no-directory");
    std::fs::write(&file, "").unwrap();
    let mut c = command("cranix", &remote);
    c.env("NIX_STORE_DIR", &store_dir).env("TMPDIR", &file);
    let o = c.args(["store", "verify", "--no-trust", &flat]).output();
    assert_eq!(
        o.as_ref().unwrap().status.code(),
        Some(4),
        "{}",
        err(&o.unwrap())
    );
    drop(_daemon);
    let _ = std::fs::remove_dir_all(&root);
}
