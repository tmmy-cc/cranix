//! `cranix compiled-sources`: what a build with `record-sources` keeps of
//! the files that its programs open, rebuilds that record, and signed
//! statements in a binary cache. Builds are recorded on Linux alone;
//! elsewhere they run with a warning.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{Value, json};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

/// The shell stands in for a compiler under the name of one.
const EXPR: &str = r#"
{ result ? "done" }: derivation {
  PATH = builtins.getEnv "PATH" + ":/bin:/usr/bin";
  name = "demo"; system = builtins.currentSystem; builder = "/bin/sh";
  outputs = [ "out" "doc" ];
  args = [ "-ec" ''
    echo ${result} > $out
    [ -e /proc ] || echo doc > $doc
    # macOS runs no copies of its programs.
    [ -e /proc ] || exit 0
    mkdir src; cp "$(readlink -f "$(command -v bash)")" cc1
    for f in used unused filtered copied; do echo "$f" > src/$f.c; done
    cp src/used.c src/same.c
    ln -s used.c src/link.c
    ./cc1 -c 'read x < src/link.c; cd src; read x < ../src/copied.c; read x < missing.c || :'
    read x < src/filtered.c
    # Some packages unpack their source into an output and delete it there.
    mkdir -p tmp/pack $doc; for f in one two three four; do echo "$f" > tmp/pack/$f.c; done
    tar -cf pack.tar -C tmp pack; rm -r tmp; tar -xf pack.tar -C $doc
    ./cc1 -c 'read x < "$doc/pack/one.c"'; read x < $doc/pack/two.c
    # The names and places of files do not matter.
    mv $doc/pack/four.c $doc/pack/four.in; read x < $doc/pack/four.in
    rm -r $doc/pack
  '' ];
}
"#;

struct Env(PathBuf);

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir().canonicalize().unwrap();
        let root = root.join(format!("cranix-compiled-{name}-{}", std::process::id()));
        remove(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("demo.nix"), EXPR).unwrap();
        let key = Command::new(CRANIX)
            .args(["key", "generate-secret", "--key-name", "test-1"])
            .output()
            .unwrap();
        fs::write(root.join("key.sec"), &key.stdout).unwrap();
        Env(root)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }

    fn cmd(&self, args: &[&str]) -> Output {
        Command::new(CRANIX)
            .env("HOME", self.0.join("home"))
            .env("NIX_CONF_DIR", self.0.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("NIX_REMOTE")
            .env_remove("CRANIX_CONFIG")
            .args(["--store", &self.path("store")])
            .args(["--option", "substituters", ""])
            .args(["--option", "sandbox", "false"])
            .args(["--option", "secret-key-files", &self.path("key.sec")])
            .args(args)
            .output()
            .unwrap()
    }

    /// The outputs of a command that succeeds.
    fn run(&self, args: &[&str]) -> (String, String) {
        let o = self.cmd(args);
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        assert!(o.status.success(), "{args:?} failed:\n{}", text(&o.stderr));
        (text(&o.stdout), text(&o.stderr))
    }

    fn fails(&self, args: &[&str]) -> String {
        let o = self.cmd(args);
        assert!(!o.status.success(), "{args:?} succeeded");
        String::from_utf8_lossy(&o.stderr).into_owned()
    }
}

fn remove(p: &std::path::Path) {
    let _ = Command::new("chmod").args(["-R", "u+w"]).arg(p).output();
    let _ = fs::remove_dir_all(p);
}

impl Drop for Env {
    fn drop(&mut self) {
        remove(&self.0);
    }
}

/// The paths of files, those in the output `doc` from `pack` on.
fn paths(v: &Value) -> Vec<&str> {
    let all = v.as_array().unwrap().iter();
    let paths = all.map(|v| v.as_str().or(v["path"].as_str()).unwrap());
    paths
        .map(|p| match p.starts_with('/') {
            true => p.split_once("-demo-doc/").unwrap().1,
            false => p,
        })
        .collect()
}

#[test]
fn a_build_records_what_compilers_read() {
    let e = Env::new("record");
    let nix = e.path("demo.nix");
    let record = ["--option", "record-sources", "true"];
    let (_, err) = e.run(&[&["build", "--no-link", "-f", &nix][..], &record].concat());
    let list = ["compiled-sources", "-f", &nix];
    if cfg!(not(target_os = "linux")) {
        assert!(
            err.contains("not recorded: this needs a build on Linux"),
            "{err}"
        );
        assert!(e.fails(&list).contains("no build of '"));
        let err = e.fails(&["compiled-sources", "-f", &nix, "--rebuild"]);
        assert!(err.contains("needs Linux"), "{err}");
        return;
    }
    assert!(!err.contains("not recorded"), "{err}");
    let (text, _) = e.run(&list);
    let st: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(st["predicateType"], "https://cranix.cc/compiled-sources/v1");
    assert_eq!(st["subject"].as_array().unwrap().len(), 2);
    let p = &st["predicate"];
    assert_eq!(p["evidence"], "opened-files");
    assert_eq!(p["rebuild"], Value::Null);
    assert_eq!(
        paths(&p["compiled"]),
        ["pack/one.c", "src/copied.c", "src/same.c", "src/used.c"]
    );
    assert_eq!(p["compiled"][2]["sameAs"], "src/used.c");
    assert_eq!(p["compiled"][3]["by"], json!(["cc1"]));
    assert_eq!(paths(&p["notCompiled"]), ["pack/three.c", "src/unused.c"]);
    let mut read = paths(&p["readByOthers"]);
    read.retain(|p| !p.starts_with("tmp/"));
    assert_eq!(read, ["pack/four.c", "pack/two.c", "src/filtered.c"]);

    // A cache has the signed statement for the derivation.
    let cache = format!("file://{}", e.path("cache"));
    e.run(&["compiled-sources", "-f", &nix, "--to", &cache]);
    let out = st["subject"][1]["name"].as_str().unwrap();
    e.run(&["copy", "--to", &cache, out]);
    let pk = Command::new("sh")
        .args(["-c", "\"$0\" key convert-secret-to-public < \"$1\""])
        .args([CRANIX, &e.path("key.sec")])
        .output()
        .unwrap();
    let pk = String::from_utf8(pk.stdout).unwrap();
    let verify = ["compiled-sources", "verify", "--public-key", pk.trim()];
    for what in [p["derivation"].as_str().unwrap(), out] {
        let (ok, _) = e.run(&[&verify[..], &["--from", &cache, what]].concat());
        assert!(ok.contains("signed by test-1"), "{ok}");
    }
    let signed = e.path("signed");
    e.run(&["compiled-sources", "-f", &nix, "--sign", "-o", &signed]);
    e.run(&[&verify[..], &[&signed]].concat());
    let err = e.fails(&["provenance", "verify", "--public-key", pk.trim(), &signed]);
    assert!(err.contains("compiled-sources/v1"), "{err}");
}

#[test]
fn a_rebuild_records_and_compares() {
    if cfg!(not(target_os = "linux")) {
        return;
    }
    let e = Env::new("rebuild");
    let nix = e.path("demo.nix");
    e.run(&["build", "--no-link", "-f", &nix]);
    let err = e.fails(&["compiled-sources", "-f", &nix]);
    assert!(err.contains("--rebuild"), "{err}");
    let (text, _) = e.run(&["compiled-sources", "-f", &nix, "--rebuild"]);
    let st: Value = serde_json::from_str(&text).unwrap();
    let want = json!({ "identical": true, "differing": [] });
    assert_eq!(st["predicate"]["rebuild"], want);
    assert_eq!(paths(&st["predicate"]["compiled"]).len(), 4);

    let changing = format!("import {nix} {{ result = \"$$ $(date +%N)\"; }}");
    e.run(&["build", "--no-link", "--impure", "--expr", &changing]);
    let (text, err) = e.run(&[
        "compiled-sources",
        "--expr",
        &changing,
        "--rebuild",
        "--impure",
    ]);
    let st: Value = serde_json::from_str(&text).unwrap();
    let want = json!({ "identical": false, "differing": ["out"] });
    assert_eq!(st["predicate"]["rebuild"], want);
    assert!(err.contains("differs from the store in: out"), "{err}");
}
