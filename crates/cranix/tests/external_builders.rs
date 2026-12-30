//! `external-builders`: a program that builds for a system this machine is
//! not gets the description of the build and makes the outputs.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Env {
    root: PathBuf,
    helper: String,
}

impl Env {
    /// A store below a temporary directory and a helper that copies what it
    /// is told next to it and writes the output `out`.
    fn new(name: &str) -> Env {
        let root =
            std::env::temp_dir().join(format!("cranix-external-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        let root = root.canonicalize().unwrap();
        let helper = root.join("helper").display().to_string();
        let script = format!(
            r#"#!/bin/sh
printf '\002 ready\nhelper: %s\n' "$1"
for file; do :; done
/bin/cat "$file" > {root}/seen.json
pwd -P > {root}/seen.pwd
/bin/cp .attr-* {root}/seen.attr
[ "$1" = fail ] && exit 3
out=$(/usr/bin/env sed -n 's/.*"outputs":{{"out":"\([^"]*\)".*/\1/p' "$file")
real=$(/usr/bin/env sed -n 's/.*"realStoreDir":"\([^"]*\)".*/\1/p' "$file")
echo built > "$real/${{out##*/}}"
"#,
            root = root.display()
        );
        fs::write(&helper, script).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        Env { root, helper }
    }

    fn build(&self, arg: &str, config: &str) -> Output {
        self.cranix(&["build", "-L", "--no-link"], arg, config)
    }

    fn cranix(&self, cmd: &[&str], arg: &str, config: &str) -> Output {
        let builders = serde_json::json!([{
            "systems": ["riscv64-linux"], "program": self.helper, "args": [arg],
        }]);
        let expr = r#"derivation {
            name = "guest"; system = "riscv64-linux"; builder = "/guest/sh";
            args = [ "-c" (placeholder "out") ]; text = "hello"; passAsFile = [ "text" ];
        }"#;
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .args(cmd)
            .args(["--expr", expr])
            .env("HOME", self.root.join("home"))
            .env("CRANIX_STORE", self.root.join("store"))
            .env(
                "NIX_CONFIG",
                format!("substituters =\nexternal-builders = {builders}\n{config}"),
            )
            .output()
            .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.root)
            .status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

const FEATURE: &str = "extra-experimental-features = external-builders";

#[test]
fn a_helper_builds_for_another_system() {
    let env = Env::new("ok");
    let out = env.build("one", FEATURE);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("helper: one"), "{err}");
    // The line that announces the helper is not part of the log.
    assert!(!err.contains('\x02'), "{err}");
    let path = String::from_utf8(out.stdout).unwrap().trim().to_string();

    let seen = fs::read_to_string(env.root.join("seen.json")).unwrap();
    let seen: serde_json::Value = serde_json::from_str(&seen).unwrap();
    assert_eq!(seen["version"], 1);
    assert_eq!(seen["builder"], "/guest/sh");
    assert_eq!(seen["args"], serde_json::json!(["-c", path]));
    assert_eq!(seen["system"], "riscv64-linux");
    assert_eq!(seen["outputs"], serde_json::json!({ "out": path }));
    assert_eq!(seen["inputPaths"], serde_json::json!([]));
    // The files of the build are in `tmpDir`, which the guest sees as
    // `/build`.
    let top = seen["topTmpDir"].as_str().unwrap();
    let tmp = format!("{top}/build");
    assert_eq!(seen["tmpDir"], tmp);
    assert_eq!(seen["tmpDirInSandbox"], "/build");
    assert_eq!(seen["env"]["TMPDIR"], "/build");
    let text = seen["env"]["textPath"].as_str().unwrap();
    assert!(text.starts_with("/build/.attr-"), "{text}");
    let read = |f: &str| fs::read_to_string(env.root.join(f)).unwrap();
    assert_eq!(read("seen.pwd").trim(), tmp);
    assert_eq!(read("seen.attr"), "hello");
    let real = seen["realStoreDir"].as_str().unwrap();
    let built = format!("{real}/{}", path.rsplit('/').next().unwrap());
    assert_eq!(fs::read_to_string(built).unwrap(), "built\n");
    // The build directory is gone.
    assert!(!PathBuf::from(top).exists());

    // The provenance names the helper, and claims no sandbox.
    let cmd = ["provenance", "--option", "sandbox", "true"];
    let out = env.cranix(&cmd, "one", FEATURE);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let p = &v["predicate"]["buildDefinition"]["internalParameters"];
    assert_eq!(p["sandbox"]["mode"], "false", "{v}");
    assert_eq!(p["externalBuilder"]["program"], env.helper.as_str());
}

#[test]
fn a_failing_helper_fails_the_build() {
    let env = Env::new("fail");
    let out = env.build("fail", FEATURE);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("builder failed with exit code 3."), "{err}");
}

#[test]
fn helpers_need_the_experimental_feature() {
    let env = Env::new("feature");
    let out = env.build("one", "");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("experimental Nix feature 'external-builders' is disabled"),
        "{err}"
    );
    assert!(!env.root.join("seen.json").exists());
}
