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
    // `darwin-rebuild` ends the options before the installable.
    assert_eq!(e.names(&[&build[..], &["--", "a"]].concat(), ""), ["a"]);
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

struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        // SAFETY: the process is a child that has not been waited for.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

impl Env {
    /// Starts a daemon with a store of its own and returns its URL.
    fn daemon(&self) -> (Daemon, String) {
        let socket = self.0.join("sock");
        let daemon = Daemon(
            Command::new(env!("CARGO_BIN_EXE_cranix"))
                .env("HOME", &self.0)
                .env("NIX_CONF_DIR", self.0.join("etc"))
                .env("NIX_CONFIG", "substituters =\nsandbox = false")
                .env("CRANIX_STORE", self.0.join("daemon"))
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
        let store = self.0.join("daemon/store");
        let url = format!("unix://{}?store={}", socket.display(), store.display());
        (daemon, url)
    }

    fn narinfos(&self, cache: &str) -> usize {
        let is_info = |f: &std::io::Result<fs::DirEntry>| {
            let name = f.as_ref().unwrap().file_name();
            name.to_str().unwrap().ends_with(".narinfo")
        };
        fs::read_dir(self.0.join(cache))
            .unwrap()
            .filter(is_info)
            .count()
    }
}

/// The outputs are in the store of the daemon, which is copied from.
#[test]
fn copy_from_a_daemon() {
    let e = Env::new("dcopy");
    let (_daemon, store) = e.daemon();
    let to = |cache: &str| format!("file://{}", e.0.join(cache).display());
    let copy = [
        "--store",
        &store,
        "copy",
        "--to",
        &to("cache"),
        "-f",
        "f.nix",
    ];
    e.run(&[&copy[..], &["a"]].concat(), "").unwrap();
    assert_eq!(e.narinfos("cache"), 1);
    let drv = ["--store", &store, "instantiate", "f.nix", "-A", "a"];
    let drv = e.run(&drv, "").unwrap();
    let copy = ["--store", &store, "copy", "--to", &to("all")];
    let args = [&copy[..], &["--include-outputs", drv.trim()]].concat();
    e.run(&args, "").unwrap();
    assert_eq!(e.narinfos("all"), 3);
}

/// A derivation of `instantiate` is one of the daemon for later commands.
#[test]
fn a_daemon_gets_evaluated_derivations() {
    let e = Env::new("deval");
    let (_daemon, store) = e.daemon();
    let run = |args: &[&str]| e.run(&[&["--store", &store], args].concat(), "");
    for command in [&["show-derivation"][..], &["store", "path-info"]] {
        let expr = format!(
            "derivation {{ name = \"{}\"; system = \"x\"; builder = ./f.nix; }}",
            command[command.len() - 1]
        );
        let drv = run(&["instantiate", "-E", &expr]).unwrap();
        run(&[command, &[drv.trim()]].concat()).unwrap();
    }
    let expr = r#"(derivation { name = "e"; system = "x"; builder = ./f.nix; }).drvPath"#;
    let drv = run(&["eval", "--impure", "--raw", "--expr", expr]).unwrap();
    run(&["store", "path-info", &drv]).unwrap();
    // The daemon does not get it again from a query.
    run(&["store", "delete", &drv]).unwrap();
    run(&["store", "path-info", &drv]).unwrap_err();
}

/// The derivation names one that names another, whose outputs the
/// evaluation wrote no files for.
#[test]
fn copy_the_outputs_of_dependencies_from_a_daemon() {
    let e = Env::new("deps");
    let (_daemon, store) = e.daemon();
    fs::write(
        e.0.join("deps.nix"),
        r#"let d = name: text: derivation { inherit name; system = builtins.currentSystem;
          builder = "/bin/sh"; args = [ "-c" text ]; };
          low = d "low" "echo 1 > $out"; mid = d "mid" "read x < ${low}; echo $x ${low} > $out";
        in d "top" "read x < ${mid}; echo $x ${mid} > $out""#,
    )
    .unwrap();
    let build = ["--store", &store, "build", "--no-link", "-f", "deps.nix"];
    e.run(&build, "").unwrap();
    let drv = ["--store", &store, "instantiate", "deps.nix"];
    let drv = e.run(&drv, "").unwrap();
    let to = format!("file://{}", e.0.join("deps").display());
    let copy = ["--store", &store, "copy", "--to", &to];
    let args = [&copy[..], &["--include-outputs", drv.trim()]].concat();
    e.run(&args, "").unwrap();
    assert_eq!(e.narinfos("deps"), 6);
}

#[test]
fn a_daemon_compares_a_rebuild() {
    let e = Env::new("dcheck");
    let (_daemon, store) = e.daemon();
    fs::write(e.0.join("n"), "1").unwrap();
    let file = format!(
        r#"let d = name: text: derivation {{ inherit name; system = builtins.currentSystem;
          builder = "/bin/sh"; args = [ "-c" text ]; }};
        in {{ same = d "same" "echo 1 > $out"; other = d "other" "read x < {n}; echo $x > $out"; }}"#,
        n = e.0.join("n").display()
    );
    fs::write(e.0.join("c.nix"), file).unwrap();
    let build = |args: &[&str]| {
        let all = ["--store", &store, "build", "--no-link", "-f", "c.nix"];
        e.run(&[&all[..], args].concat(), "")
    };
    build(&["same", "other"]).unwrap();
    build(&["--rebuild", "same", "other"]).unwrap();
    fs::write(e.0.join("n"), "2").unwrap();
    build(&["--rebuild", "same"]).unwrap();
    let err = build(&["--rebuild", "same", "other"]).unwrap_err();
    assert!(err.contains("differs from its rebuild"), "{err}");

    fs::create_dir(e.0.join("fl")).unwrap();
    fs::write(
        e.0.join("fl/flake.nix"),
        r#"{ outputs = _: { same = (import ./c.nix).same; }; }"#.replace(
            "(import ./c.nix)",
            &format!("(import {}/c.nix)", e.0.display()),
        ),
    )
    .unwrap();
    let flake = format!("path:{}/fl#same", e.0.display());
    let args = ["--store", &store, "build", "--no-link", "--impure"];
    e.run(&[&args[..], &["--rebuild", &flake]].concat(), "")
        .unwrap();
}

/// The lines of a build start with its name, with a daemon and a log or
/// without.
#[test]
fn a_daemon_build_prints_named_lines() {
    let e = Env::new("lines");
    let (_daemon, store) = e.daemon();
    let log = e.0.join("log");
    let set = ["--option", "json-log-path", log.to_str().unwrap()];
    for (name, extra) in [("one", &[][..]), ("two", &set)] {
        let expr = format!(
            r#"derivation {{ name = "{name}"; system = builtins.currentSystem;
              builder = "/bin/sh"; args = [ "-c" "echo hi; echo '@nix {{}}'; exit 1" ]; }}"#
        );
        let args = ["--store", &store, "build", "--no-link", "-L", "--expr"];
        let err = e
            .run(&[&args[..], &[&expr], extra].concat(), "")
            .unwrap_err();
        let lines: Vec<&str> = err.lines().filter(|l| l.contains("> ")).collect();
        assert_eq!(lines[0], format!("{name}> hi"), "{err}");
        assert!(!err.contains(&format!("{name}> @nix")), "{err}");
    }
}

#[test]
fn a_log_file_has_the_events_as_json() {
    let e = Env::new("jsonlog");
    let log = e.0.join("log");
    let set = ["--option", "json-log-path", log.to_str().unwrap()];
    let sync = ["--option", "fsync-store-paths", "true"];
    let build = ["build", "--no-link", "-f", "f.nix", "a"];
    e.run(&[&build[..], &set, &sync].concat(), "").unwrap();
    let text = fs::read_to_string(&log).unwrap();
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let is_build = |v: &&serde_json::Value| v["action"] == "start" && v["type"] == 105;
    assert_eq!(events.iter().filter(is_build).count(), 1, "{text}");

    // Later programs add to it, and errors are messages.
    let throw = ["eval", "--expr", "throw \"gone\""];
    e.run(&[&throw[..], &set].concat(), "").unwrap_err();
    let text = fs::read_to_string(&log).unwrap();
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert!(last["msg"].as_str().unwrap().contains("gone"), "{text}");
    assert_eq!(last["level"], 0);

    let warn = [
        "eval",
        "--expr",
        "builtins.trace \"seen\" (builtins.warn \"old\" 1)",
    ];
    e.run(&[&warn[..], &set].concat(), "").unwrap();
    let text = fs::read_to_string(&log).unwrap();
    let last: Vec<serde_json::Value> = text
        .lines()
        .rev()
        .take(2)
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(last[0]["msg"], "evaluation warning: old");
    assert_eq!(last[0]["level"], 1);
    assert_eq!(last[1]["msg"], "trace: seen");
    assert_eq!(last[1]["level"], 0);
    assert!(text.lines().count() > events.len());

    let nowhere = [
        "eval",
        "--expr",
        "1",
        "--option",
        "json-log-path",
        "/nope/x",
    ];
    assert_eq!(e.run(&nowhere, "").unwrap(), "1\n");
}

#[test]
fn a_reader_that_ends_early_is_an_error() {
    let e = Env::new("pipe");
    let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"))
        .env("HOME", e.0.join("home"))
        .env("NIX_CONF_DIR", e.0.join("etc"))
        .args(["eval", "--json", "--expr", "builtins.genList (x: x) 200000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(c.stdout.take());
    let o = c.wait_with_output().unwrap();
    let err = String::from_utf8(o.stderr).unwrap();
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(
        err.starts_with("error: ") && !err.contains("panicked"),
        "{err}"
    );
}
