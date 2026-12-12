//! `store optimise` replaces identical files by hard links.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn identical_files_share_an_inode() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-optimise-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("src");
    std::fs::create_dir_all(src.join("sub")).unwrap();
    let big = vec![7u8; 200_000];
    std::fs::write(src.join("big1"), &big).unwrap();
    std::fs::write(src.join("sub/big2"), &big).unwrap();
    std::fs::write(src.join("exe"), &big).unwrap();
    std::fs::set_permissions(src.join("exe"), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(src.join("other"), "different\n").unwrap();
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
    let out = run(&["add", src.to_str().unwrap()]);
    let path = String::from_utf8(out.stdout).unwrap().trim().to_string();
    let p = std::path::Path::new(&path);
    let ino = |f: &str| std::fs::metadata(p.join(f)).unwrap().ino();
    assert_ne!(ino("big1"), ino("sub/big2"));

    let o = run(&["optimise"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        String::from_utf8_lossy(&o.stderr).trim(),
        "195.3 KiB freed by hard-linking 1 files"
    );
    // The same content is one file; an executable one is not mixed in.
    assert_eq!(ino("big1"), ino("sub/big2"));
    assert_ne!(ino("big1"), ino("exe"));
    assert_ne!(ino("big1"), ino("other"));
    // The files and the directories stay as read-only as they were.
    for f in ["big1", "sub/big2"] {
        assert_eq!(std::fs::metadata(p.join(f)).unwrap().mode() & 0o777, 0o444);
    }
    assert_eq!(
        std::fs::metadata(p.join("sub")).unwrap().mode() & 0o777,
        0o555
    );
    assert_eq!(std::fs::read(p.join("sub/big2")).unwrap(), big);

    // Nothing is left to do, and the path still verifies.
    let o = run(&["optimise"]);
    assert_eq!(
        String::from_utf8_lossy(&o.stderr).trim(),
        "0.0 KiB freed by hard-linking 0 files"
    );
    assert!(run(&["verify", &path]).status.success());
    let o = run(&["optimise", "x"]);
    assert!(!o.status.success());

    // A link that is not what its name says is replaced, not trusted.
    let links = root.join("store/store/.links");
    let big_link = std::fs::read_dir(&links)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|l| std::fs::metadata(l).unwrap().len() == big.len() as u64)
        .unwrap();
    std::fs::remove_file(&big_link).unwrap();
    std::fs::write(&big_link, "bad").unwrap();
    let o = run(&["optimise"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("removing corrupted link"));
    assert!(run(&["verify", &path]).status.success());

    // Collecting garbage removes the links nothing uses, and says what
    // the rest save.
    let o = run(&["gc"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("deleting unused links..."), "{err}");
    assert!(
        err.contains("note: hard linking is currently saving"),
        "{err}"
    );
    assert_eq!(std::fs::read_dir(&links).unwrap().count(), 0);
    let _ = std::fs::remove_dir_all(&root);
}
