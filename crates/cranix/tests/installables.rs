//! The installables that `build`, `run`, `shell`, `develop` and `copy` take.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const FILE: &str = r#"
let
  d = name: (derivation {
    inherit name;
    system = builtins.currentSystem;
    builder = "/bin/sh";
    outputs = [ "out" "dev" ];
    PATH = "/bin:/usr/bin:/run/current-system/sw/bin";
    args = [ "-c" ''
      mkdir -p $out/bin
      printf '#!/bin/sh\necho ran ${name} $*\n' > $out/bin/${name}
      chmod +x $out/bin/${name}
      echo dev > $dev
    '' ];
  }) // { meta.outputsToInstall = [ "out" ]; };
in { a = d "a"; b = d "b"; s = "x"; n.c = d "c"; }
"#;

struct Env(PathBuf);

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+w")
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Env {
    fn new(name: &str) -> Env {
        let tmp = std::env::temp_dir().canonicalize().unwrap();
        let root = tmp.join(format!("cranix-inst-{name}-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("f.nix"), FILE).unwrap();
        Env(root)
    }

    /// The standard output, or the standard error of a command that failed.
    fn run(&self, args: &[&str], stdin: &str) -> Result<String, String> {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .args(args)
            .current_dir(&self.0)
            .env("HOME", self.0.join("home"))
            .env("NIX_CONF_DIR", self.0.join("etc"))
            .env("CRANIX_STORE", self.0.join("store"))
            .env("KEPT", "1")
            .env("GONE", "2")
            .env(
                "NIX_CONFIG",
                "substituters =\nsandbox = false\nexperimental-features = nix-command flakes",
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
        let o = c.wait_with_output().unwrap();
        let text = |b| String::from_utf8(b).unwrap();
        match o.status.success() {
            true => Ok(text(o.stdout)),
            false => Err(text(o.stderr)),
        }
    }

    /// The names of the store paths that a command prints.
    fn names(&self, args: &[&str], stdin: &str) -> Vec<String> {
        let out = self.run(args, stdin).unwrap();
        let name = |l: &str| Some(l.rsplit_once('/')?.1.split_once('-')?.1.to_string());
        out.lines().filter_map(name).collect()
    }

    fn link(&self, name: &str) -> String {
        let to = fs::read_link(self.0.join(name)).unwrap();
        let to = to.file_name().unwrap().to_str().unwrap().to_string();
        to.split_once('-').unwrap().1.into()
    }
}

#[test]
fn build_takes_attributes_of_a_file() {
    let e = Env::new("build");
    assert_eq!(
        e.names(&["build", "-f", "f.nix", "a", "n.c^dev"], ""),
        ["a", "c-dev"]
    );
    assert_eq!(e.link("result"), "a");
    assert_eq!(e.link("result-1-dev"), "c-dev");
    let build = ["build", "--no-link", "-f", "f.nix"];
    let stdin = e.names(&[&build[..], &["--stdin"]].concat(), "a\nb\n");
    assert_eq!(stdin, ["a", "b"]);
    let expr = [
        "build",
        "--no-link",
        "--impure",
        "--expr",
        "(import ./f.nix).b",
    ];
    assert_eq!(e.names(&expr, ""), ["b"]);
    let profile = [&build[..], &["--profile", "p"]].concat();
    e.run(&[&profile[..], &["a"]].concat(), "").unwrap();
    assert!(e.0.join("p/bin/a").exists());
    let two = e
        .run(&[&profile[..], &["a", "b"]].concat(), "")
        .unwrap_err();
    assert!(
        two.contains("produce a single store path, but there are 2"),
        "{two}"
    );
    let none = e.run(&[&build[..], &["nope"]].concat(), "").unwrap_err();
    assert!(
        none.contains("attribute 'nope' in selection path 'nope' not found"),
        "{none}"
    );
}

#[test]
fn run_and_shell_change_the_environment() {
    let e = Env::new("shell");
    let run = |args: &[&str]| e.run(args, "");
    assert_eq!(
        run(&["run", "-f", "f.nix", "a", "--", "-x"]).unwrap(),
        "ran a -x\n"
    );
    let echo = ["/bin/sh", "-c", "echo $KEPT,$GONE,$NEW; b"];
    let shell = |flags: &[&str]| {
        let args = [&["shell", "-f", "f.nix", "b"], flags, &["-c"], &echo].concat();
        run(&args)
    };
    assert_eq!(shell(&[]).unwrap(), "1,2,\nran b\n");
    assert_eq!(shell(&["-i", "-k", "KEPT"]).unwrap(), "1,,\nran b\n");
    let set = ["-u", "GONE", "-s", "NEW", "3"];
    assert_eq!(shell(&set).unwrap(), "1,,3\nran b\n");
    let e = shell(&["-k", "KEPT"]).unwrap_err();
    assert!(
        e.contains("does not make sense without --ignore-env"),
        "{e}"
    );
}

#[test]
fn copy_builds_what_it_copies() {
    let e = Env::new("copy");
    let to = format!("file://{}", e.0.join("cache").display());
    e.run(&["copy", "--to", &to, "-f", "f.nix", "a", "b^dev"], "")
        .unwrap();
    let infos = fs::read_dir(e.0.join("cache")).unwrap();
    let infos = infos.filter(|f| {
        let name = f.as_ref().unwrap().file_name();
        name.to_str().unwrap().ends_with(".narinfo")
    });
    assert_eq!(infos.count(), 2);
}

#[test]
fn arguments_come_from_files() {
    let e = Env::new("args");
    fs::write(e.0.join("x"), "one").unwrap();
    let args = [
        "eval",
        "--raw",
        "--impure",
        "--expr",
        "{ x, y }: { v = x + y; }",
        "v",
    ];
    let from = ["--arg-from-file", "x", "x", "--arg-from-stdin", "y"];
    assert_eq!(
        e.run(&[&args[..], &from].concat(), "two").unwrap(),
        "onetwo"
    );
}

#[test]
fn links_and_flags_of_build() {
    let e = Env::new("links");
    let build = |args: &[&str]| e.run(&[&["build", "-f", "f.nix"], args].concat(), "");
    build(&["-o", "x/y", "a"]).unwrap();
    assert_eq!(e.link("x/y"), "a");
    fs::write(e.0.join("file"), "mine").unwrap();
    let taken = build(&["-o", "file", "a"]).unwrap_err();
    assert!(taken.contains("already exists"), "{taken}");
    assert_eq!(fs::read_to_string(e.0.join("file")).unwrap(), "mine");
    let both = build(&["--no-link", "--json", "--print-out-paths", "a"]).unwrap();
    let mut lines = both.lines();
    assert!(lines.next().unwrap().starts_with('['), "{both}");
    assert!(lines.next().unwrap().ends_with("-a"), "{both}");

    // A directory that is named like a store path is still one with a file.
    let dir = e.0.join("00000000000000000000000000000000-proj");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("default.nix"), "(import ../f.nix).b").unwrap();
    for arg in [dir.clone(), dir.join("default.nix")] {
        let args = ["build", "--no-link", arg.to_str().unwrap()];
        assert_eq!(e.names(&args, ""), ["b"], "{}", arg.display());
    }
}

#[test]
fn run_takes_outputs_and_arguments_after_dashes() {
    let e = Env::new("run");
    for args in [
        &["run", "-f", "f.nix", "a^dev"][..],
        &["run", "-f", "f.nix", "a^*"],
        &["run", "-f", "f.nix", "--", "a"],
    ] {
        assert_eq!(e.run(args, "").unwrap(), "ran a\n", "{args:?}");
    }
    let path = ["-s", "PATH", "", "-c", "/bin/sh", "-c", "echo $PATH"];
    let out = e
        .run(&[&["shell", "-f", "f.nix", "a"], &path[..]].concat(), "")
        .unwrap();
    assert!(out.trim_end().ends_with("-a/bin"), "{out}");
}

/// The outputs are in the store of the daemon, which is copied from.
#[test]
fn copy_from_a_daemon() {
    struct Stop(std::process::Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let e = Env::new("dcopy");
    let socket = e.0.join("sock");
    let _daemon = Stop(
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .env("HOME", &e.0)
            .env("NIX_CONF_DIR", e.0.join("etc"))
            .env("NIX_CONFIG", "substituters =\nsandbox = false")
            .env("CRANIX_STORE", e.0.join("daemon"))
            .args(["daemon", "--socket"])
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..500 {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let store = format!(
        "unix://{}?store={}",
        socket.display(),
        e.0.join("daemon/store").display()
    );
    let to = format!("file://{}", e.0.join("cache").display());
    let copy = ["--store", &store, "copy", "--to", &to, "-f", "f.nix", "a"];
    e.run(&copy, "").unwrap();
    let infos = fs::read_dir(e.0.join("cache")).unwrap();
    let is_info = |f: &std::io::Result<fs::DirEntry>| {
        let name = f.as_ref().unwrap().file_name();
        name.to_str().unwrap().ends_with(".narinfo")
    };
    assert_eq!(infos.filter(is_info).count(), 1);
}
