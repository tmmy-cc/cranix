//! `store load-db` registers a batch of paths in which a reference may come
//! after the path that refers to it, as NixOS's `register-nix-paths` feeds
//! it a `closureInfo` registration on first boot.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn cranix(store: &std::path::Path, args: &[&str], stdin: Option<&str>) -> String {
    use std::io::Write;
    let mut c = Command::new(CRANIX)
        .arg("--store")
        .arg(store)
        .args(["--option", "substituters", ""])
        .args(args)
        .env("XDG_DATA_HOME", store.join("data"))
        .env("XDG_CONFIG_HOME", store.join("config"))
        .env("XDG_CACHE_HOME", store.join("cache"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = c.stdin.take().unwrap();
    input.write_all(stdin.unwrap_or("").as_bytes()).unwrap();
    drop(input);
    let out = c.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "cranix {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn load_db_takes_references_in_any_order() {
    let tmp = std::env::temp_dir().join(format!("cranix-load-db-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let tmp = tmp.canonicalize().unwrap();
    let b = cranix(
        &tmp,
        &[
            "eval",
            "--raw",
            "--expr",
            r#"builtins.toFile "b" "${builtins.toFile "a" "x"}""#,
        ],
        None,
    )
    .trim()
    .to_string();
    let a = cranix(
        &tmp,
        &["eval", "--raw", "--expr", r#"builtins.toFile "a" "x""#],
        None,
    )
    .trim()
    .to_string();
    // The referrer first, then its reference.
    let reg = cranix(&tmp, &["store", "dump-db", &b, &a], None);
    assert!(reg.starts_with(&b), "{reg}");
    std::fs::remove_dir_all(tmp.join("var/nix/db")).unwrap();
    cranix(&tmp, &["store", "load-db"], Some(&reg));
    let closure = cranix(&tmp, &["store", "closure", &b], None);
    assert!(closure.contains(&a) && closure.contains(&b), "{closure}");
    let _ = std::fs::remove_dir_all(&tmp);
}
