//! `store copy-sigs` takes the signatures of binary caches for paths the
//! store has.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn signatures_of_a_cache_are_imported_once() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-copy-sigs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f.txt"), "hi\n").unwrap();
    let run = |store: Option<&str>, args: &[&str]| {
        let mut c = Command::new(CRANIX);
        c.env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG");
        if let Some(s) = store {
            c.arg("--store").arg(s);
        }
        c.args(args).output().unwrap()
    };
    let text = |o: &std::process::Output| String::from_utf8_lossy(&o.stdout).trim().to_string();
    let err = |o: &std::process::Output| String::from_utf8_lossy(&o.stderr).trim().to_string();
    let a = format!("local?root={}", root.join("a").display());
    let b = format!("local?root={}", root.join("b").display());
    let cache = format!("file://{}", root.join("cache-dir").display());

    // A signs a path and copies it to the cache.
    let key = run(None, &["key", "generate-secret", "--key-name", "test-1"]);
    std::fs::write(root.join("key.sec"), &key.stdout).unwrap();
    let file = root.join("f.txt");
    let pa = text(&run(
        Some(&a),
        &["store", "add", "--name", "csf", file.to_str().unwrap()],
    ));
    let o = run(
        Some(&a),
        &[
            "store",
            "sign",
            "-k",
            root.join("key.sec").to_str().unwrap(),
            &pa,
        ],
    );
    assert!(o.status.success(), "{}", err(&o));
    let o = run(Some(&a), &["copy", "--to", &cache, &pa]);
    assert!(o.status.success(), "{}", err(&o));

    // B has the same path without the signature.
    let pb = text(&run(
        Some(&b),
        &["store", "add", "--name", "csf", file.to_str().unwrap()],
    ));
    assert_eq!(pa, pb);
    let sigs = |store: &str| {
        let o = run(
            Some(store),
            &["store", "path-info", "--json", "--json-format", "1", &pb],
        );
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        v[&pb]["signatures"].clone()
    };
    assert_eq!(sigs(&b), serde_json::json!([]));
    let o = run(
        Some(&b),
        &["store", "copy-sigs", "--substituter", &cache, &pb],
    );
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(err(&o), "imported 1 signatures");
    assert!(sigs(&b)[0].as_str().unwrap().starts_with("test-1:"));
    let o = run(Some(&b), &["store", "copy-sigs", "-s", &cache, "--all"]);
    assert_eq!(err(&o), "imported 0 signatures");

    // A narinfo of another size is not what its signature covers, and a
    // cache of another store directory is not used.
    let ni = root.join("cache-dir").join(format!(
        "{}.narinfo",
        pb.rsplit('/').next().unwrap().split('-').next().unwrap()
    ));
    let text_ni = std::fs::read_to_string(&ni).unwrap();
    std::fs::write(&ni, text_ni.replace("NarSize: ", "NarSize: 1")).unwrap();
    let c = format!("local?root={}", root.join("c").display());
    run(
        Some(&c),
        &["store", "add", "--name", "csf", file.to_str().unwrap()],
    );
    let o = run(Some(&c), &["store", "copy-sigs", "-s", &cache, &pb]);
    assert_eq!(err(&o), "imported 0 signatures");
    std::fs::write(
        root.join("cache-dir/nix-cache-info"),
        "StoreDir: /foo/store\nWantMassQuery: 1\n",
    )
    .unwrap();
    let o = run(Some(&c), &["store", "copy-sigs", "-s", &cache, &pb]);
    assert!(!o.status.success());
    assert!(err(&o).contains("is for Nix stores with prefix '/foo/store', not '/nix/store'"));

    let o = run(Some(&b), &["store", "copy-sigs", &pb]);
    assert!(err(&o).contains("you must specify at least one substituter using '-s'"));
    let _ = std::fs::remove_dir_all(&root);
}
