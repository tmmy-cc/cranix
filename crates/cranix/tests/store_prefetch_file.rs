//! `store prefetch-file` downloads a file into the store as a fixed output.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn prefetch_file_prints_the_hash_and_the_path() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-prefetch-file-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("pfile.txt"), "hello prefetch\n").unwrap();
    let url = format!("file://{}", root.join("pfile.txt").display());
    let run = |args: &[&str]| {
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(root.join("store"))
            .args(["store", "prefetch-file"])
            .args(args)
            .output()
            .unwrap()
    };
    let hash = "sha256-0M0pRasuDjQWaa/XKanIMFJQdq43r1N8bGujzW7BndU=";
    let o = run(&[&url]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(o.stdout.is_empty());
    let err = String::from_utf8(o.stderr).unwrap();
    let line = err.lines().find(|l| l.starts_with("Downloaded '")).unwrap();
    assert!(
        line.starts_with(&format!("Downloaded '{url}' to '")),
        "{line}"
    );
    assert!(
        line.ends_with(&format!("-pfile.txt' (hash '{hash}').")),
        "{line}"
    );

    let o = run(&["--json", "--name", "zz", &url]);
    let json: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(json["hash"], hash);
    assert!(json["storePath"].as_str().unwrap().ends_with("-zz"));

    // An executable file is a NAR, with the NAR's hash.
    let o = run(&["--json", "--executable", &url]);
    let json: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        json["hash"],
        "sha256-/h3EE1bufVNejyH5DBD0DcDJJMIzju/UyiTRyOxWf2Y="
    );

    let o = run(&["--expected-hash", hash, "--json", &url]);
    assert!(o.status.success());
    let o = run(&[
        "--expected-hash",
        "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        &url,
    ]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("hash mismatch"));
    // With the hash known and the path in the store, nothing is downloaded.
    let gone = format!("file://{}", root.join("gone.txt").display());
    let o = run(&[
        "--expected-hash",
        hash,
        "--name",
        "pfile.txt",
        "--json",
        &gone,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let json: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(json["storePath"].as_str().unwrap().ends_with("-pfile.txt"));
    let o = run(&["file:///"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("cannot figure out file name"));
    let _ = std::fs::remove_dir_all(&root);
}
