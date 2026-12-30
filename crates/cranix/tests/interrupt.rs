//! No builder outlives the program, or the client, that it runs for.

use std::fs;
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

struct Env {
    root: PathBuf,
}

/// Killed when it is dropped.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        // SAFETY: the process is a child that has not been waited for.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cxint-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        let sleep = std::env::split_paths(&std::env::var_os("PATH").unwrap())
            .map(|d| d.join("sleep"))
            .find(|p| p.exists())
            .unwrap();
        // The builder ends at once unless the file `slow` is there.
        let text = r#"derivation { name = "d"; system = builtins.currentSystem; builder = "/bin/sh";
  args = [ "-c" "echo 1 > $out; if [ -e @root@/slow ]; then echo $$ > @root@/pid.new; mv @root@/pid.new @root@/pid; while :; do @sleep@ 1; done; fi" ];
  PATH = "/bin:/usr/bin:@path@"; }"#;
        let text = text
            .replace("@root@", root.to_str().unwrap())
            .replace("@sleep@", sleep.to_str().unwrap())
            .replace("@path@", sleep.parent().unwrap().to_str().unwrap());
        fs::write(root.join("x.nix"), text).unwrap();
        fs::write(root.join("slow"), "").unwrap();
        Env { root }
    }

    fn cranix(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.args(args)
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("TMPDIR", &self.root)
            .env("CRANIX_STORE", self.root.join("s"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env("NIX_CONFIG", "substituters =\nbuilders =\nsandbox = false")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    fn build(&self, args: &[&str]) -> Command {
        let mut c = self.cranix(&["build", "--no-link"]);
        c.args(args).arg("x.nix");
        c
    }

    /// Starts a daemon and returns the URI of it.
    fn daemon(&self) -> (Daemon, String) {
        let socket = self.root.join("sock");
        let d = self
            .cranix(&["daemon", "--socket", socket.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let d = Daemon(d);
        wait_for("the daemon", || UnixStream::connect(&socket).is_ok());
        let uri = format!(
            "unix://{}?store={}",
            socket.display(),
            self.root.join("s/store").display()
        );
        (d, uri)
    }

    /// How many store objects have the name of the output.
    fn outputs(&self) -> usize {
        let entries = fs::read_dir(self.root.join("s/store")).unwrap();
        let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
        names.filter(|n| n.ends_with("-d")).count()
    }

    /// The process of the builder, once it runs.
    fn builder(&self) -> i32 {
        let file = self.root.join("pid");
        wait_for("the builder", || file.exists());
        let pid = fs::read_to_string(&file).unwrap().trim().parse().unwrap();
        fs::remove_file(&file).unwrap();
        pid
    }

    /// Sends `signal` to `child` once its builder runs. Returns its output,
    /// after the builder has ended.
    fn interrupt(&self, child: Child, signal: i32) -> Output {
        let builder = self.builder();
        kill(child.id() as i32, signal);
        let out = child.wait_with_output().unwrap();
        wait_for("the end of the builder", || kill(builder, 0) != 0);
        out
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn kill(pid: i32, signal: i32) -> i32 {
    // SAFETY: kill has no memory-safety preconditions.
    unsafe { libc::kill(pid, signal) }
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("waited too long for {what}");
}

fn assert_interrupted(out: &Output) {
    let err = String::from_utf8_lossy(&out.stderr);
    // A binary that counts its coverage may add a note of its own.
    let own = |l: &&str| !l.starts_with("LLVM Profile Note");
    let err: String = err.split_inclusive('\n').filter(own).collect();
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.ends_with("error: interrupted by the user\n"), "{err}");
    assert_eq!(err.matches("error:").count(), 1, "{err}");
}

#[test]
fn signals_end_the_builder() {
    let e = Env::new("signals");
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        for args in [&[][..], &["--keep-going"]] {
            let child = e.build(args).spawn().unwrap();
            assert_interrupted(&e.interrupt(child, signal));
        }
    }
    let child = e.build(&["--log-format", "internal-json"]).spawn().unwrap();
    let out = e.interrupt(child, libc::SIGINT);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains(r#""msg":"interrupted by the user""#), "{err}");
}

#[test]
fn an_interrupted_check_leaves_the_output() {
    let e = Env::new("check");
    fs::remove_file(e.root.join("slow")).unwrap();
    let out = e.build(&["--print-out-paths"]).output().unwrap();
    let path = String::from_utf8(out.stdout).unwrap();
    assert_eq!(fs::read_to_string(path.trim()).unwrap(), "1\n");
    fs::write(e.root.join("slow"), "").unwrap();
    let child = e.build(&["--rebuild"]).spawn().unwrap();
    assert_interrupted(&e.interrupt(child, libc::SIGINT));
    assert_eq!(fs::read_to_string(path.trim()).unwrap(), "1\n");
}

#[test]
fn the_builder_of_a_client_that_is_gone_ends() {
    let e = Env::new("client");
    let (_daemon, uri) = e.daemon();
    for signal in [libc::SIGKILL, libc::SIGINT] {
        let child = e.build(&["--store", &uri]).spawn().unwrap();
        e.interrupt(child, signal);
    }
}

#[test]
fn a_daemon_ends_with_its_builders() {
    let e = Env::new("daemon");
    let (mut daemon, uri) = e.daemon();
    let mut child = e.build(&["--store", &uri]).spawn().unwrap();
    let builder = e.builder();
    kill(daemon.0.id() as i32, libc::SIGTERM);
    assert_eq!(daemon.0.wait().unwrap().signal(), Some(libc::SIGTERM));
    wait_for("the end of the builder", || kill(builder, 0) != 0);
    assert!(!child.wait().unwrap().success());
}

#[test]
fn a_second_signal_does_not_cut_the_end_short() {
    let e = Env::new("twice");
    fs::remove_file(e.root.join("slow")).unwrap();
    let out = e.build(&["--print-out-paths"]).output().unwrap();
    let path = String::from_utf8(out.stdout).unwrap();
    fs::write(e.root.join("slow"), "").unwrap();
    for pause in [0, 1, 5, 20] {
        let child = e.build(&["--rebuild"]).spawn().unwrap();
        let builder = e.builder();
        kill(child.id() as i32, libc::SIGINT);
        std::thread::sleep(Duration::from_millis(pause));
        kill(child.id() as i32, libc::SIGTERM);
        assert_interrupted(&child.wait_with_output().unwrap());
        wait_for("the end of the builder", || kill(builder, 0) != 0);
        assert_eq!(fs::read_to_string(path.trim()).unwrap(), "1\n");
        assert_eq!(e.outputs(), 1);
    }
}

#[test]
fn a_killed_rebuild_loses_no_output() {
    let e = Env::new("killed");
    fs::remove_file(e.root.join("slow")).unwrap();
    let text = fs::read_to_string(e.root.join("x.nix")).unwrap();
    // The rebuild gets no further than half of its output.
    let text = text.replace(
        "echo 1 > $out; if",
        "if [ -e slow ]; then echo 2 > $out; else echo 1 > $out; fi; if",
    );
    let text = text.replace("[ -e slow ]", &format!("[ -e {}/slow ]", e.root.display()));
    fs::write(e.root.join("x.nix"), text).unwrap();
    let out = e.build(&["--print-out-paths"]).output().unwrap();
    let path = String::from_utf8(out.stdout).unwrap();
    fs::write(e.root.join("slow"), "").unwrap();
    let mut child = e.build(&["--rebuild"]).spawn().unwrap();
    let builder = e.builder();
    // Others use the output while it is rebuilt.
    assert_eq!(fs::read_to_string(path.trim()).unwrap(), "1\n");
    child.kill().unwrap();
    child.wait().unwrap();
    kill(builder, libc::SIGKILL);
    fs::remove_file(e.root.join("slow")).unwrap();
    let out = e.build(&["--rebuild"]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(fs::read_to_string(path.trim()).unwrap(), "1\n");
    assert_eq!(e.outputs(), 1);
}

#[test]
fn a_build_that_waits_for_another_process_ends() {
    let e = Env::new("lock");
    let first = e.build(&[]).spawn().unwrap();
    let builder = e.builder();
    let second = e.build(&[]).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let start = std::time::Instant::now();
    kill(second.id() as i32, libc::SIGTERM);
    assert_interrupted(&second.wait_with_output().unwrap());
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(kill(builder, 0), 0);
    kill(first.id() as i32, libc::SIGTERM);
    assert_interrupted(&first.wait_with_output().unwrap());
    wait_for("the end of the builder", || kill(builder, 0) != 0);
}

#[test]
fn nix_store_ends_with_its_builder() {
    use std::os::unix::process::CommandExt;
    let e = Env::new("realise");
    let out = e.cranix(&["instantiate", "x.nix"]).output().unwrap();
    let drv = String::from_utf8(out.stdout).unwrap();
    let child = e
        .cranix(&["-r", drv.trim()])
        .arg0("nix-store")
        .spawn()
        .unwrap();
    assert_interrupted(&e.interrupt(child, libc::SIGTERM));
}

#[test]
fn a_repl_without_a_terminal_ends() {
    use std::io::Write;
    let e = Env::new("repl");
    let mut child = e.cranix(&["repl"]).stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(b":b import ./x.nix\n1 + 1\n").unwrap();
    let out = e.interrupt(child, libc::SIGINT);
    assert_eq!(out.status.code(), Some(1));
}

/// A directory with an `ssh` that never connects and notes its process.
fn hanging_ssh(e: &Env) -> std::ffi::OsString {
    use std::os::unix::fs::PermissionsExt;
    let dir = e.root.join("bin");
    fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "#!/bin/sh\necho $$ > {0}/pid.new; mv {0}/pid.new {0}/pid\nexec sleep 60\n",
        e.root.display()
    );
    fs::write(dir.join("ssh"), text).unwrap();
    fs::set_permissions(dir.join("ssh"), fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var_os("PATH").unwrap();
    std::env::join_paths([dir].into_iter().chain(std::env::split_paths(&path))).unwrap()
}

#[test]
fn connecting_to_a_machine_ends() {
    let e = Env::new("connect");
    let path = hanging_ssh(&e);
    for scheme in ["ssh", "ssh-ng"] {
        let system = format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS);
        let system = system.replace("macos", "darwin");
        let config = format!(
            "substituters =\nsandbox = false\nmax-jobs = 0\nbuilders = {scheme}://h {system}"
        );
        let child = e
            .build(&[])
            .env("PATH", &path)
            .env("NIX_CONFIG", config)
            .spawn()
            .unwrap();
        let start = std::time::Instant::now();
        assert_interrupted(&e.interrupt(child, libc::SIGTERM));
        assert!(start.elapsed() < Duration::from_secs(3), "{scheme}");
    }
}

#[test]
fn no_copy_starts_after_a_signal() {
    use std::os::unix::process::CommandExt;
    let e = Env::new("copies");
    let path = hanging_ssh(&e);
    let missing = format!("{}/s/store/{}-x", e.root.display(), "0".repeat(32));
    let child = e
        .cranix(&["-r", &missing, "--option", "substituters"])
        .arg("ssh://a ssh://b")
        .arg0("nix-store")
        .env("PATH", &path)
        .spawn()
        .unwrap();
    let ssh = e.builder();
    kill(child.id() as i32, libc::SIGTERM);
    let start = std::time::Instant::now();
    assert_interrupted(&child.wait_with_output().unwrap());
    assert!(start.elapsed() < Duration::from_secs(3));
    kill(ssh, libc::SIGKILL);
    assert!(!e.root.join("pid").exists());
}
