//! `store diff-closures` lists the packages and versions that differ.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn versions_and_sizes_differ_as_nix_prints_them() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-diff-closures-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = format!("local?root={}", root.join("s").display());
    let add = |name: &str, bytes: usize| -> String {
        let f = root.join(format!("{name}.src"));
        std::fs::write(&f, vec![name.len() as u8; bytes]).unwrap();
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .args(["--store", &store, "store", "add", "--name", name])
            .arg(&f)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    let diff = |a: &str, b: &str| -> String {
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .args(["--store", &store, "store", "diff-closures", a, b])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let foo1 = add("foo-1.0", 5000);
    let foo2 = add("foo-2.0", 9000);
    let bar = add("bar-1.2", 2000);
    let dev = add("foo-1.0-dev", 5000);
    let bare = add("source", 2000);
    let lib = add("libfoo", 3000);
    let g1 = add("glibc-2.38-27", 30000);
    let g2 = add("glibc-2.39-5", 20000);

    // A version change under the size threshold shows the versions only.
    assert_eq!(diff(&foo1, &foo2), "foo: 1.0 → 2.0\n");
    assert_eq!(diff(&foo1, &bar), "bar: ∅ → 1.2\nfoo: 1.0 → ∅\n");
    assert_eq!(diff(&foo1, &foo1), "");
    // The output name is not part of the version.
    assert_eq!(diff(&foo1, &dev), "");
    // A name without version is shown as ε.
    assert_eq!(diff(&bare, &lib), "libfoo: ∅ → ε\nsource: ε → ∅\n");
    // 8 KiB and more is shown, in colour: green for less, red for more.
    assert_eq!(
        diff(&g1, &g2),
        "glibc: 2.38-27 → 2.39-5, \u{1b}[32;1m-9.8 KiB\u{1b}[0m\n"
    );
    assert_eq!(
        diff(&g2, &g1),
        "glibc: 2.39-5 → 2.38-27, \u{1b}[31;1m9.8 KiB\u{1b}[0m\n"
    );
    // A name with and without version: ε sorts after the versions.
    let foo = add("foo", 3000);
    let foo10 = add("foo-1.0", 3000);
    assert_eq!(diff(&foo, &foo10), "foo: ε → 1.0\n");
    // A path the store lacks is an error.
    let o = Command::new(CRANIX)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("NIX_CONF_DIR", root.join("etc"))
        .env_remove("NIX_CONFIG")
        .env_remove("CRANIX_CONFIG")
        .args([
            "--store",
            &store,
            "store",
            "diff-closures",
            &foo,
            "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-nope",
        ])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("does not exist and cannot be created"),
        "{o:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
