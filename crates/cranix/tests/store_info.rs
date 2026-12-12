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
            .args(["--store", store, "store"])
            .args(sub.split(' '))
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let local = root.join("store");
    let local_s = local.to_str().unwrap();
    // As Nix prints it: URL, version and trust.
    let info = run(local_s, "info");
    let lines: Vec<&str> = info.lines().collect();
    assert_eq!(lines.len(), 3, "{info}");
    assert_eq!(lines[0], "Store URL: local");
    assert!(lines[1].starts_with("Version: 2."), "{info}");
    assert_eq!(lines[2], "Trusted: 1");
    let json: serde_json::Value = serde_json::from_str(&run(local_s, "info --json")).unwrap();
    assert_eq!(json["url"], "local");
    assert_eq!(json["trusted"], true);
    assert!(json["version"].as_str().unwrap().starts_with("2."));
    // cranix's own flag names the directories it opened.
    let paths = run(local_s, "info --paths");
    assert!(
        paths.contains(&format!(
            "Store directory: {}",
            local.join("store").display()
        )),
        "{paths}"
    );
    assert!(
        paths.contains(&format!(
            "Nix database directory: {}/var/nix/db",
            local.display()
        )),
        "{paths}"
    );
    // A binary cache has no version; `ping` is the old name.
    let cache = format!("file://{}", root.join("cache").display());
    assert_eq!(
        run(&cache, "ping"),
        format!("Store URL: {cache}\nTrusted: 1\n")
    );
    // `--paths` is for text.
    let o = Command::new(CRANIX)
        .args(["--store", local_s, "store", "info", "--paths", "--json"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    let json: serde_json::Value = serde_json::from_str(&run(&cache, "info --json")).unwrap();
    assert_eq!(json, serde_json::json!({ "url": cache, "trusted": true }));
    let _ = fs::remove_dir_all(&root);
}

/// `store read-log`, which `nix-store --read-log` runs, prints a
/// derivation's build log as it was written, `@nix` lines included.
#[test]
fn store_read_log_prints_the_build_log() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-read-log-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let store = root.join("store");
    let run = |args: &[&str]| {
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(&store)
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["store", "info"]).status.success());
    let drv = "7xj0xc0bbbiy8c40yi3dbsgsmld97a1i-x.drv";
    let log_dir = store.join("var/log");
    assert!(
        log_dir.is_dir(),
        "no log directory at {}",
        log_dir.display()
    );
    let text = "Hello\n@nix {\"action\":\"setPhase\",\"phase\":\"buildPhase\"}\n";
    fs::write(log_dir.join("7xj0xc0bbbiy8c40yi3dbsgsmld97a1i-x.drv"), text).unwrap();
    let o = run(&["store", "read-log", drv]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8(o.stdout).unwrap(), text);
    let _ = fs::remove_dir_all(&root);
}
