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
