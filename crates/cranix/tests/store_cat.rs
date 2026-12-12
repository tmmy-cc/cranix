//! `store cat`, `store dump-path`, `store path-from-hash-part` and the old
//! names of `store add`.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn cat_dump_and_hash_part_lookups() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-store-cat-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("dir/sub")).unwrap();
    std::fs::write(root.join("f"), "hello\n").unwrap();
    std::fs::write(root.join("dir/sub/g"), "x\n").unwrap();
    let run = |args: &[&str]| {
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(root.join("store"))
            .arg("store")
            .args(args)
            .output()
            .unwrap()
    };
    let text = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).trim().to_string();
    let file = text(&run(&["add", "-n", "hf", root.join("f").to_str().unwrap()]));
    let dir = text(&run(&["add", root.join("dir").to_str().unwrap()]));

    assert_eq!(run(&["cat", &file]).stdout, b"hello\n");
    assert_eq!(run(&["cat", &format!("{dir}/sub/g")]).stdout, b"x\n");
    let o = run(&["cat", &dir]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("path '/' is not a regular file"));

    // `..` stays inside the object, a symlink in the middle of a path is
    // not followed, and a path that is not valid is not served.
    std::fs::write(root.join("outside"), "secret\n").unwrap();
    let o = run(&["cat", &format!("{dir}/../../../outside")]);
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stdout).contains("secret"));
    assert_eq!(run(&["cat", &format!("{dir}/sub/../sub/g")]).stdout, b"x\n");
    let link = std::path::Path::new(&dir).join("etc");
    let _ = std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755));
    std::os::unix::fs::symlink("/etc", &link).unwrap();
    let o = run(&["cat", &format!("{dir}/etc/hosts")]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("is a symlink"));
    let stray = root.join("store/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-x");
    std::fs::create_dir_all(&stray).unwrap();
    let o = run(&["cat", &format!("{}/f", stray.display())]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not a valid store path"));

    let nar = run(&["dump-path", &file]).stdout;
    assert_eq!(&nar[8..8 + 13], b"nix-archive-1");

    let hash = file.rsplit('/').next().unwrap()[..32].to_string();
    assert_eq!(text(&run(&["path-from-hash-part", &hash])), file);
    let o = run(&["path-from-hash-part", &"a".repeat(32)]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("there is no store path corresponding to"));
    let o = run(&["path-from-hash-part", "xyz"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("invalid hash part"));

    // The old names add as `store add` does; `add-file` is flat.
    let a = text(&run(&["add-path", root.join("f").to_str().unwrap()]));
    let b = text(&run(&["add", root.join("f").to_str().unwrap()]));
    assert_eq!(a, b);
    let flat = text(&run(&["add-file", root.join("f").to_str().unwrap()]));
    let flat2 = text(&run(&[
        "add",
        "--mode",
        "flat",
        root.join("f").to_str().unwrap(),
    ]));
    assert_eq!(flat, flat2);
    assert_ne!(flat, a);
    let _ = std::fs::remove_dir_all(&root);
}
