//! Which commands evaluate without writing to the store, and where the store
//! is.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PACKAGE: &str = r#"derivation {
  name = "ro-pkg-1"; system = "x86_64-linux"; builder = "/bin/sh";
  src = builtins.toFile "ro-text" "T";
}"#;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("cranix-ro-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("flake")).unwrap();
        let d = Dir(d.canonicalize().unwrap());
        let outputs = ["packages", "checks"].map(|o| format!("{o}.x86_64-linux.p = {PACKAGE};"));
        let flake = format!("{{ outputs = _: {{ {} }}; }}", outputs.concat());
        std::fs::write(d.0.join("flake/flake.nix"), flake).unwrap();
        std::fs::write(d.0.join("p.nix"), format!("{{ p = {PACKAGE}; }}")).unwrap();
        d
    }

    fn command(&self, arg0: &str, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.arg0(arg0).args(args).current_dir(&self.0);
        c.env("HOME", &self.0).stdin(Stdio::null());
        c.env("NIX_CONFIG", "substituters =\nsystem = x86_64-linux");
        c.env("NIX_CONF_DIR", self.0.join("no-conf"));
        for v in ["CRANIX_STORE", "NIX_REMOTE", "NIX_STATE_DIR"] {
            c.env_remove(v);
        }
        c
    }

    /// What the command prints, and the package's files in the store.
    fn run(&self, store: &str, arg0: &str, args: &[&str]) -> (String, Vec<String>) {
        let store = self.0.join(store);
        let mut c = self.command(arg0, args);
        let o = c.env("CRANIX_STORE", &store).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success(), "{arg0} {args:?}: {err}");
        (
            String::from_utf8(o.stdout).unwrap(),
            written(&store.join("store")),
        )
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn written(store: &Path) -> Vec<String> {
    let entries = std::fs::read_dir(store).into_iter().flatten();
    let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
    let mut names: Vec<String> = names
        .filter_map(|n| n.split_once("-ro-").map(|(_, n)| n.to_string()))
        .collect();
    names.sort();
    names
}

#[test]
fn queries_leave_the_store_alone() {
    let d = Dir::new("queries");
    let raw = ["eval", "--raw", "--file", "p.nix", "p.drvPath"];
    let ro = [&raw[..], &["--read-only"]].concat();
    let (path, files) = d.run("s", "cranix", &ro);
    assert!(path.ends_with("-ro-pkg-1.drv"), "{path}");
    assert!(files.is_empty(), "{files:?}");
    let installable = "path:./flake#packages.x86_64-linux.p.drvPath";
    let (_, files) = d.run("s", "cranix", &["eval", "--read-only", installable]);
    assert!(files.is_empty(), "{files:?}");

    let query = ["-f", "p.nix", "-qa", "--drv-path", "--out-path"];
    let (packages, files) = d.run("s", "nix-env", &query);
    assert!(packages.contains(&path), "{packages}");
    assert!(files.is_empty(), "{files:?}");

    let check = ["flake", "check", "--no-build", "path:./flake"];
    for _ in 0..2 {
        let (_, files) = d.run("s", "cranix", &check);
        assert!(files.is_empty(), "{files:?}");
    }

    let (same, files) = d.run("s", "cranix", &raw);
    assert_eq!(same, path);
    assert_eq!(files, ["pkg-1.drv", "text"]);
}

#[test]
fn instantiate_eval_writes_when_asked() {
    let d = Dir::new("instantiate");
    let args = ["--eval", "p.nix", "-A", "p.drvPath"];
    let (path, files) = d.run("s", "nix-instantiate", &args);
    assert!(files.is_empty(), "{files:?}");
    let (same, files) = d.run(
        "s",
        "nix-instantiate",
        &[&args[..], &["--read-write-mode"]].concat(),
    );
    assert_eq!(same, path);
    assert_eq!(files, ["pkg-1.drv", "text"]);
}

/// A path that is not in the store cannot be read in read-only mode.
#[test]
fn files_that_were_not_written_cannot_be_read() {
    let d = Dir::new("read");
    let e = r#"builtins.readFile (builtins.toFile "ro-text" "T")"#;
    let mut c = d.command("nix-instantiate", &["--eval", "-E", e]);
    let o = c.env("CRANIX_STORE", d.0.join("s")).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(err.contains("is not valid"), "{err}");
}

#[test]
fn the_environment_names_the_store_and_its_state() {
    let d = Dir::new("dirs");
    let e = r#"[ builtins.storeDir (builtins.toFile "ro-text" "T") ]"#;
    let args = ["--eval", "--strict", "--read-write-mode", "-E", e];
    let mut c = d.command("nix-instantiate", &args);
    let store = d.0.join("elsewhere");
    let o = c
        .env("NIX_REMOTE", "local")
        .env("NIX_STORE_DIR", &store)
        .env("NIX_STATE_DIR", d.0.join("state"))
        .output()
        .unwrap();
    let out = String::from_utf8(o.stdout).unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    let store_dir = store.to_str().unwrap();
    assert!(out.starts_with(&format!("[ \"{store_dir}\" ")), "{out}");
    assert_eq!(written(&store), ["text"]);
    assert!(d.0.join("state/db/db.sqlite").exists());
}

/// The evaluation cache of a flake keeps no path that was not written.
#[test]
fn a_read_only_result_is_not_cached() {
    let d = Dir::new("cache");
    let flake = r#"{ outputs = _: { text = builtins.toFile "ro-text" "T"; }; }"#;
    std::fs::write(d.0.join("flake/flake.nix"), flake).unwrap();
    let raw = ["eval", "--raw", "path:./flake#text"];
    let (path, files) = d.run("s", "cranix", &[&raw[..], &["--read-only"]].concat());
    assert!(files.is_empty(), "{files:?}");
    let (same, files) = d.run("s", "cranix", &raw);
    assert_eq!(same, path);
    assert_eq!(files, ["text"]);
}
