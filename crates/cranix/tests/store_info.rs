//! `store info` and its old name `store ping`, on the local store and on a
//! `file://` binary cache, as the nixpkgs binary-cache NixOS test runs it.

use std::fs;
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn store_info_reaches_local_store_and_binary_cache() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-store-info-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("cache")).unwrap();
    fs::write(root.join("cache/nix-cache-info"), "StoreDir: /nix/store\n").unwrap();
    let run = |store: &str, sub: &str| {
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .args(["--store", store, "store", sub])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let local = root.join("store");
    assert_eq!(run(local.to_str().unwrap(), "info"), "Store URL: local\n");
    let cache = format!("file://{}", root.join("cache").display());
    assert_eq!(run(&cache, "ping"), format!("Store URL: {cache}\n"));
    let _ = fs::remove_dir_all(&root);
}
