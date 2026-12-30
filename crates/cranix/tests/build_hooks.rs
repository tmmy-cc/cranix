//! `diff-hook` compares a rebuild that differs, and `pre-build-hook` adds
//! paths to the sandbox.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-hooks-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Env { root }
    }

    fn hook(&self, body: &str) -> String {
        let p = self.root.join("hook.sh");
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// Whether a build of `script` works, with what it says.
    fn build(&self, script: &str, args: &[&str]) -> (bool, String) {
        let expr = format!(
            r#"derivation {{ name = "hooked"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "{script}" ]; }}"#
        );
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .env("HOME", self.root.join("home"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(self.root.join("store"))
            .args(["--option", "substituters", ""])
            .args(["build", "--impure", "--no-link", "--expr", &expr])
            .args(args)
            .output()
            .unwrap();
        (
            o.status.success(),
            String::from_utf8_lossy(&o.stderr).into(),
        )
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+w")
            .arg(&self.root)
            .status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn the_diff_hook_sees_both_builds() {
    let env = Env::new("diff");
    let counter = env.root.join("counter");
    let script = format!("echo x >> {0}; cat {0} > $out", counter.display());
    // The builder reads a file outside of its inputs.
    let open = ["--option", "sandbox", "false"];
    let path = format!("PATH=/bin:/usr/bin; {script}");
    assert!(env.build(&path, &open).0);
    let with = |body: &str| {
        let hook = env.hook(body);
        let args = ["--rebuild", "--option", "run-diff-hook", "true"];
        let args = [&open[..], &args, &["--option", "diff-hook", &hook]].concat();
        env.build(&path, &args)
    };
    let (ok, err) = with("cmp -s $1 $2 || echo \"$3 differs\"; [ -d $4 ] && echo tmp");
    assert!(!ok);
    assert!(err.contains("-hooked.drv differs\ntmp\n"), "{err}");
    assert!(err.contains("-hooked.check"), "{err}");
    let (ok, err) = with("exit 3");
    assert!(!ok);
    assert!(err.contains("diff hook execution failed: "), "{err}");
    assert!(err.contains("exit code 3"), "{err}");
}

#[test]
fn the_pre_build_hook_adds_paths() {
    let env = Env::new("pre");
    let extra = env.root.join("extra");
    fs::write(&extra, "from the host").unwrap();
    let sandbox = ["--option", "sandbox", "true"];
    let sandbox = [&sandbox[..], &["--option", "sandbox-fallback", "false"]].concat();
    let paths = match cfg!(target_os = "macos") {
        true => "/bin/sh /bin/bash",
        false => "/bin /usr /lib /lib64? /lib32?",
    };
    let sandbox = [&sandbox[..], &["--option", "sandbox-paths", paths]].concat();
    let script = format!("read -r x < {} || true; echo $x > $out", extra.display());
    let (ok, err) = env.build("echo > $out", &sandbox);
    // macOS has no sandbox inside of another one.
    let none = ["does not support the kernel features", "sandbox_apply:"];
    if !ok && none.iter().any(|e| err.contains(e)) {
        eprintln!("skipping: this system cannot sandbox builds");
        return;
    }
    assert!(ok, "{err}");
    let with = |body: String| {
        let hook = env.hook(&body);
        env.build(
            &script,
            &[&sandbox[..], &["--option", "pre-build-hook", &hook]].concat(),
        )
    };
    let (ok, err) = with("echo frob".into());
    assert!(
        !ok && err.contains("unknown pre-build hook command 'frob'"),
        "{err}"
    );
    let (ok, err) = with("exit 4".into());
    assert!(!ok && err.contains("exit code 4"), "{err}");
    let (ok, err) = with(format!(
        "[ -n \"$1\" ] && printf 'extra-sandbox-paths\\n{}\\n\\n'",
        extra.display()
    ));
    assert!(ok, "{err}");
}
