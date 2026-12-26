//! `post-build-hook` runs after each build with `DRV_PATH` and `OUT_PATHS`,
//! its output is logged, and a failing hook fails the build.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-pbh-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Env { root }
    }

    fn hook(&self, body: &str) -> PathBuf {
        let p = self.root.join("hook.sh");
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn build(&self, hook: &std::path::Path, name: &str) -> Output {
        self.build_with(hook, name, &[])
    }

    fn build_with(&self, hook: &std::path::Path, name: &str, extra: &[&str]) -> Output {
        let expr = format!(
            r#"derivation {{ name = "{name}"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo hi > $out" ]; }}"#
        );
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(self.root.join("store"))
            .args(["--option", "substituters", ""])
            .arg("--option")
            .arg("post-build-hook")
            .arg(hook)
            .args(["build", "--no-link", "--expr", &expr])
            .args(extra)
            .output()
            .unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn the_hook_sees_the_paths_and_its_output_is_logged() {
    let env = Env::new("ok");
    let seen = env.root.join("seen");
    let hook = env.hook(&format!(
        "echo \"$DRV_PATH $OUT_PATHS\" > {}\nprintf 'from-the-hook\\r\\n'\necho and-stderr >&2",
        seen.display()
    ));
    let o = env.build(&hook, "pbh-ok");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    let out = String::from_utf8(o.stdout).unwrap().trim().to_string();
    let line = fs::read_to_string(&seen).unwrap();
    let mut parts = line.split_whitespace();
    assert!(parts.next().unwrap().ends_with("-pbh-ok.drv"), "{line}");
    assert_eq!(parts.next().unwrap(), out);
    assert!(
        err.contains("from-the-hook\n") && err.contains("and-stderr"),
        "{err}"
    );
}

#[test]
fn a_failing_hook_fails_the_build() {
    let env = Env::new("fail");
    let hook = env.hook("exit 3");
    let o = env.build(&hook, "pbh-fail");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(err.contains("failed with exit code 3"), "{err}");
}

#[test]
fn a_hook_that_cannot_start_fails_the_build() {
    let env = Env::new("missing");
    let o = env.build(&env.root.join("no-such-hook"), "pbh-missing");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(err.contains("failed with exit code 1"), "{err}");
}

#[test]
fn the_hook_runs_for_a_check_and_not_for_a_valid_output() {
    let env = Env::new("check");
    let count = env.root.join("count");
    let hook = env.hook(&format!("echo x >> {}", count.display()));
    assert!(env.build(&hook, "pbh-check").status.success());
    let runs = || fs::read_to_string(&count).unwrap().lines().count();
    assert_eq!(runs(), 1);
    // Already valid: nothing is built, so the hook does not run again.
    assert!(env.build(&hook, "pbh-check").status.success());
    assert_eq!(runs(), 1);
    let o = env.build_with(&hook, "pbh-check", &["--check"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(runs(), 2);
}
