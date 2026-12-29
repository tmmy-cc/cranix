//! What a failed build does to the others: without `keep-going` those that
//! run are ended, with it all that do not need the failed one are built.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir().join(format!("cranix-keep-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        let sleep = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|d| d.join("sleep"))
            .find(|p| p.exists())
            .expect("sleep in PATH");
        // `bad` fails once the others had time to start, `slow` takes `secs`
        // seconds, `after` needs `slow` and `needs` needs `bad`.
        fs::write(
            root.join("x.nix"),
            r#"{ secs }:
let d = name: script: derivation {
  inherit name; system = builtins.currentSystem; builder = "/bin/sh";
  args = [ "-c" script ];
}; in rec {
  bad = d "bad" "@sleep@ 1; exit 1";
  slow = d "slow" "@sleep@ ${toString secs}; echo > $out";
  after = d "after" "echo ${slow} > $out";
  needs = d "needs" "echo ${bad} > $out";
}"#
            .replace("@sleep@", &sleep.display().to_string()),
        )
        .unwrap();
        Env { root }
    }

    fn build(&self, arg0: &str, args: &[&str], secs: u32, attrs: &[&str]) -> (Output, Duration) {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.arg0(arg0).args(args).arg(self.root.join("x.nix"));
        for a in attrs {
            c.args(["-A", a]);
        }
        let start = Instant::now();
        let out = c
            .args(["--arg", "secs", &secs.to_string()])
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("CRANIX_STORE", self.root.join("store"))
            .env(
                "NIX_CONFIG",
                "substituters =\nmax-jobs = 4\nsandbox = false",
            )
            .output()
            .unwrap();
        (out, start.elapsed())
    }

    /// The names of the outputs in the store.
    fn built(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.root.join("store/store"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| !n.ends_with(".drv") && !n.ends_with(".lock") && n.len() > 33)
            .map(|n| n[33..].to_string())
            .collect();
        v.sort();
        v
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

#[test]
fn a_failure_ends_the_running_builds() {
    let env = Env::new("stop");
    let (out, took) = env.build("cranix", &["build", "--no-link"], 60, &["bad", "slow"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(took < Duration::from_secs(40), "{took:?}\n{err}");
    // Only the build that failed is reported.
    assert!(err.contains("-bad.drv'.\n"), "{err}");
    assert!(!err.contains("-slow.drv'.\n"), "{err}");
    assert!(!err.contains("cancelled"), "{err}");
    assert!(env.built().is_empty(), "{:?}", env.built());
}

/// The hook that runs is ended too, although a process it leaves behind
/// keeps its output open. What it ran for stays built.
#[test]
fn a_failure_ends_the_running_hooks() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new("hook");
    let hook = env.root.join("hook.sh");
    let (ran, done) = (env.root.join("ran"), env.root.join("done"));
    fs::write(
        &hook,
        format!(
            "#!/bin/sh\necho > {}\nsleep 30\necho > {}\n",
            ran.display(),
            done.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let hook = hook.to_str().unwrap();
    let args = ["build", "--no-link", "--option", "post-build-hook", hook];
    let (out, took) = env.build("cranix", &args, 0, &["bad", "slow"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(took < Duration::from_secs(20), "{took:?}\n{err}");
    assert!(ran.exists() && !done.exists(), "{err}");
    assert!(err.contains("-bad.drv'.\n"), "{err}");
    assert!(
        !err.contains("hook.sh") && !err.contains("cancelled"),
        "{err}"
    );
    assert_eq!(env.built(), ["slow"]);
}

#[test]
fn keep_going_builds_what_does_not_need_the_failure() {
    for (arg0, args) in [
        ("cranix", &["build", "--no-link", "-k"][..]),
        ("nix-build", &["--no-out-link", "--keep-going"]),
        (
            "cranix",
            &["build", "--no-link", "--option", "keep-going", "true"],
        ),
    ] {
        let env = Env::new("go");
        let (out, _) = env.build(arg0, args, 2, &["needs", "after"]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{err}");
        assert_eq!(err.matches("exit code").count(), 1, "{err}");
        assert!(err.contains("Reason: 1 dependency failed."), "{err}");
        assert_eq!(env.built(), ["after", "slow"], "{arg0} {args:?}\n{err}");
    }
}

#[test]
fn realise_keeps_going_over_all_derivations() {
    let env = Env::new("realise");
    let run = |arg0: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg0(arg0)
            .args(args)
            .env("HOME", env.root.join("home"))
            .env("CRANIX_STORE", env.root.join("store"))
            .env("NIX_CONFIG", "substituters =\nsandbox = false")
            .output()
            .unwrap()
    };
    let file = env.root.join("x.nix");
    let mut args = vec![file.to_str().unwrap(), "--argstr", "secs", "0"];
    args.extend(["-A", "bad", "-A", "slow"]);
    let out = String::from_utf8(run("nix-instantiate", &args).stdout).unwrap();
    let drvs: Vec<&str> = out.lines().collect();
    assert_eq!(drvs.len(), 2, "{out}");
    let args = ["-r", "--keep-going", drvs[0], drvs[1]];
    let out = run("nix-store", &args);
    assert!(!out.status.success());
    assert_eq!(env.built(), ["slow"], "{out:?}");
}

/// A process the builder leaves behind may finish the output; the build
/// lasts until it closes the log, or until the timeout.
#[test]
fn a_build_waits_for_a_process_left_behind() {
    let env = Env::new("detached");
    let sleep = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join("sleep"))
        .find(|p| p.exists())
        .unwrap();
    fs::write(
        env.root.join("x.nix"),
        r#"{ secs }: let
  mk = name: script: derivation {
    inherit name; system = builtins.currentSystem; builder = "/bin/sh";
    args = [ "-c" script ];
  };
in {
  late = mk "late" "(@sleep@ 2; echo late words; echo done > $out) & exit 0";
  part = mk "part" "(echo partial > $out; @sleep@ 3; echo full >> $out) & exit 0";
  bad = mk "bad" "@sleep@ 1; exit 1";
}"#
        .replace("@sleep@", &sleep.display().to_string()),
    )
    .unwrap();
    let args = ["build", "--no-link", "--option", "timeout", "1"];
    let (out, _) = env.build("cranix", &args, 0, &["late"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("timed out"), "{err}");
    let (out, _) = env.build("cranix", &["build", "--no-link", "-L"], 0, &["late"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && err.contains("late words"), "{err}");

    // A build that ends while such a process writes leaves no valid output.
    let args = ["build", "--no-link", "-j", "2"];
    let (out, _) = env.build("cranix", &args, 0, &["part", "bad"]);
    assert!(!out.status.success());
    let (out, _) = env.build("cranix", &["build", "--no-link"], 0, &["part"]);
    assert!(out.status.success());
    let path = String::from_utf8(out.stdout).unwrap();
    assert_eq!(fs::read_to_string(path.trim()).unwrap(), "partial\nfull\n");
}
