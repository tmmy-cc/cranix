//! `store path-info` without `--json`: a bare path, with tab-separated
//! columns for `-s`, `-S`, `-h` and `--sigs`, as Nix 2.35 prints it.

use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

#[test]
fn text_output_has_the_columns_the_flags_ask_for() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-path-info-text-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("f"), "hello\n").unwrap();
    let run = |args: &[&str]| {
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(root.join("store"))
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let path = run(&[
        "store",
        "add",
        "-n",
        "pit",
        root.join("f").to_str().unwrap(),
    ])
    .trim()
    .to_string();
    assert_eq!(run(&["store", "path-info", &path]), format!("{path}\n"));
    assert_eq!(
        run(&["store", "path-info", "-s", &path]),
        format!("{path}\t{:11}\n", 120)
    );
    assert_eq!(
        run(&["store", "path-info", "-sSh", &path]),
        format!("{path}\t   0.1 KiB\t   0.1 KiB\n")
    );
    // A separate `-h` is the flag, not the help; paths are sorted, unique
    // and padded to the longest before the columns.
    assert_eq!(
        run(&["store", "path-info", "-h", "-s", &path, &path]),
        format!("{path}\t   0.1 KiB\n")
    );
    let long = run(&[
        "store",
        "add",
        "-n",
        "pit-longer",
        root.join("f").to_str().unwrap(),
    ])
    .trim()
    .to_string();
    let both = run(&["store", "path-info", "-s", &long, &path]);
    let mut lines: Vec<&str> = both.lines().collect();
    lines.sort();
    assert_eq!(lines.len(), 2, "{both}");
    for l in &lines {
        assert_eq!(l.find('\t'), Some(long.len()), "{both}");
    }
    let sigs = run(&["store", "path-info", "--sigs", &path]);
    assert!(sigs.starts_with(&format!("{path}\t")), "{sigs}");
    assert!(sigs.contains("ca:fixed:r:sha256:"), "{sigs}");
    let mut all: Vec<String> = run(&["store", "path-info", "--all"])
        .lines()
        .map(String::from)
        .collect();
    all.sort();
    let mut want = vec![path.clone(), long.clone()];
    want.sort();
    assert_eq!(all, want);
    let _ = std::fs::remove_dir_all(&root);
}
