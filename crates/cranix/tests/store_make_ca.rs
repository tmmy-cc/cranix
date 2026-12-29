//! `store make-content-addressed` rewrites a closure to content-addressed
//! paths, references and self-references included.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn a_path_becomes_content_addressed_and_stays_valid() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-make-ca-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f"), "hello\n").unwrap();
    let store = format!("local?root={}", root.join("s").display());
    let run = |args: &[&str]| {
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .current_dir(&root)
            .args(["--store", &store, "store"])
            .args(args)
            .output()
            .unwrap()
    };
    let o = run(&["add", "--name", "x", root.join("f").to_str().unwrap()]);
    let path = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let o = run(&["make-content-addressed", "--json", &path]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let new = v["rewrites"][&path].as_str().unwrap();
    assert!(new.ends_with("-x"));
    // Content addressing a content-addressed path changes nothing.
    let o = run(&["make-content-addressed", "--json", new]);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["rewrites"][new].as_str().unwrap(), new);
    assert!(run(&["verify", "--all"]).status.success());
    // Without a path it takes the flake of the current directory.
    let o = run(&["make-content-addressed"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("could not find a flake.nix file"));
    let _ = std::fs::remove_dir_all(&root);
}
