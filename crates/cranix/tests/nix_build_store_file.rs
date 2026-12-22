//! `nix-build FILE` evaluates a Nix file that is in the store, even though
//! the path is valid; `nix build PATH` takes a valid store path as built.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn a_registered_nix_file_is_evaluated() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-nbsf-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let store = root.join("store");
    let file = root.join("fails.nix");
    fs::write(
        &file,
        r#"derivation { name = "nbsf"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "exit 1" ]; }"#,
    )
    .unwrap();
    let run = |bin: &str, args: &[&str]| {
        Command::new(bin)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .env_remove("CRANIX_STORE")
            .args(["--store", &format!("local?root={}", store.display())])
            .args(["--option", "substituters", ""])
            .args(args)
            .output()
            .unwrap()
    };
    let added = run(CRANIX, &["store", "add-file", file.to_str().unwrap()]);
    assert!(
        added.status.success(),
        "{}",
        String::from_utf8_lossy(&added.stderr)
    );
    let path = String::from_utf8(added.stdout).unwrap().trim().to_string();

    // As `nix build PATH`: the path is valid, so it is the result.
    let o = run(CRANIX, &["build", "--no-link", &path]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));

    // As `nix-build PATH`: the file is evaluated and its build fails.
    let bin: PathBuf = root.join("nix-build");
    symlink(CRANIX, &bin).unwrap();
    let o = run(bin.to_str().unwrap(), &["--no-out-link", &path]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success(), "{err}");
    assert!(err.contains("nbsf"), "{err}");
    let _ = fs::remove_dir_all(&root);
}
