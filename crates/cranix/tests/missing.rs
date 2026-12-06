//! `build` prints Nix's summary of what it will build and fetch before
//! it starts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-missing-{name}-{}", std::process::id()));
    remove(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn remove(d: &Path) {
    if d.exists() {
        let _ = Command::new("chmod").args(["-R", "u+w"]).arg(d).status();
        let _ = fs::remove_dir_all(d);
    }
}

fn cranix(root: &Path, store: &str, substituters: &str) -> Command {
    let mut c = Command::new(CRANIX);
    c.env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("NIX_CONF_DIR", root.join("etc"))
        .env_remove("NIX_CONFIG")
        .env_remove("CRANIX_CONFIG")
        .env_remove("NIX_USER_CONF_FILES")
        .arg("--store")
        .arg(root.join(store))
        .args(["--option", "substituters", substituters])
        .args(["--option", "require-sigs", "false"]);
    c
}

fn run(c: &mut Command) -> Output {
    let o = c.output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    o
}

fn out_path(root: &Path, file: &Path, attr: &str) -> String {
    let o = run(cranix(root, "store", "")
        .args(["eval", "--raw", "-A", &format!("{attr}.outPath")])
        .arg(file));
    String::from_utf8(o.stdout).unwrap().trim_end().to_string()
}

fn drv_path(root: &Path, file: &Path, attr: &str) -> String {
    let o = run(cranix(root, "store", "")
        .args(["eval", "--raw", "-A", &format!("{attr}.drvPath")])
        .arg(file));
    String::from_utf8(o.stdout).unwrap().trim_end().to_string()
}

fn lines(o: &Output) -> Vec<String> {
    String::from_utf8_lossy(&o.stderr)
        .lines()
        .map(String::from)
        .collect()
}

#[test]
fn build_prints_what_it_builds_and_fetches() {
    let root = scratch("summary");
    let file = root.join("chain.nix");
    fs::write(
        &file,
        r#"
let
  sh = name: script: derivation { inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; };
  a = sh "a" "echo a > $out";
  b = sh "b" "echo ${a} > $out";
in { inherit a b; }
"#,
    )
    .unwrap();
    let (da, db) = (drv_path(&root, &file, "a"), drv_path(&root, &file, "b"));
    let (a, b) = (out_path(&root, &file, "a"), out_path(&root, &file, "b"));
    let cache = format!("file://{}", root.join("cache").display());

    let o = run(cranix(&root, "store", "")
        .args(["build", "--no-link", "--upload-to", &cache, "-A", "b"])
        .arg(&file));
    let l = lines(&o);
    assert_eq!(
        l[..3],
        [
            "these 2 derivations will be built:".to_string(),
            format!("  {da}"),
            format!("  {db}"),
        ],
        "{l:?}"
    );

    // Unrooted, the outputs go, and the cache brings them back.
    run(cranix(&root, "store", "").args(["store", "gc"]));
    let o = run(cranix(&root, "store", &cache)
        .args(["build", "--no-link", "-A", "b"])
        .arg(&file));
    let l = lines(&o);
    assert!(
        l[0].starts_with("these 2 paths will be fetched (")
            && l[0].contains(" download, ")
            && l[0].ends_with(" unpacked):"),
        "{l:?}"
    );
    let mut fetched = [format!("  {a}"), format!("  {b}")];
    fetched.sort();
    assert_eq!(l[1..3], fetched, "{l:?}");
    assert!(
        l[3].starts_with("copying path '") && l[3].ends_with(&format!(" from '{cache}'...")),
        "{l:?}"
    );

    // Nothing is left to do, so nothing is printed.
    let o = run(cranix(&root, "store", &cache)
        .args(["build", "--no-link", "-A", "b"])
        .arg(&file));
    assert!(lines(&o).iter().all(|l| !l.contains(" will be ")));
    remove(&root);
}
