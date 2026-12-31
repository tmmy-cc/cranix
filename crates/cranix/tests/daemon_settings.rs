//! Which settings of the user leave the client for a daemon.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn cranix(root: &Path) -> Command {
    let mut c = Command::new(CRANIX);
    c.env_remove("CRANIX_CONFIG")
        .env("HOME", root)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("NIX_CONF_DIR", root.join("etc"))
        .env("NIX_CONFIG", "substituters =\nsandbox = false");
    c
}

struct Stop(Child);

impl Drop for Stop {
    fn drop(&mut self) {
        // SAFETY: the process is a child that has not been waited for.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

/// A daemon of this machine gets the user's settings. A machine reached
/// with ssh does not, since they may hold passwords.
#[test]
fn only_a_local_daemon_gets_the_settings() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-dset-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("bin")).unwrap();
    let ssh = root.join("bin/ssh");
    let mut f = fs::File::create(&ssh).unwrap();
    write!(
        f,
        "#!/bin/sh\ncase \"$*\" in *'-O check'*) exit 0;; esac\ntee -a {root}/wire | NIX_CONFIG='sandbox = false\nsubstituters =' CRANIX_STORE={root}/s exec {CRANIX} daemon --stdio\n",
        root = root.display()
    )
    .unwrap();
    drop(f);
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let sleep = std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|d| d.join("sleep"))
        .find(|p| p.exists())
        .expect("sleep in PATH");
    fs::write(
        root.join("x.nix"),
        r#"{ t }: derivation { name = "slow-${t}"; system = builtins.currentSystem;
          builder = "/bin/sh"; args = [ "-c" "@sleep@ 4; echo > $out" ]; }"#
            .replace("@sleep@", &sleep.display().to_string()),
    )
    .unwrap();
    let socket = root.join("sock");
    let _daemon = Stop(
        cranix(&root)
            .env("CRANIX_STORE", root.join("s"))
            .args(["daemon", "--socket"])
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..500 {
        if UnixStream::connect(&socket).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let path = format!(
        "{}:{}",
        root.join("bin").display(),
        std::env::var("PATH").unwrap()
    );
    let build = |uri: String, tag: &str, jobs: &str| {
        cranix(&root)
            .env("PATH", &path)
            .env(
                "NIX_CONFIG",
                format!("substituters =\nmax-jobs = {jobs}\ntimeout = 1\nnetrc-file = /secret-netrc\nextra-substituters = file:///secret-cache"),
            )
            .args(["--store", &uri, "build", "--no-link"])
            .arg(root.join("x.nix"))
            .args(["--argstr", "t", tag])
            .output()
            .unwrap()
    };
    let store = root.join("s/store");
    let o = build(
        format!("unix://{}?store={}", socket.display(), store.display()),
        "local",
        "2",
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("timed out"), "{err}");

    // `max-jobs` reaches it as well.
    let o = cranix(&root)
        .args(["--store"])
        .arg(format!(
            "unix://{}?store={}",
            socket.display(),
            store.display()
        ))
        .args(["build", "--no-link", "-j0", "--argstr", "t", "none"])
        .arg(root.join("x.nix"))
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("local builds are disabled"), "{err}");

    // Without jobs of this machine's own the other one still builds.
    let o = build(
        format!("ssh-ng://host?store={}", store.display()),
        "ssh",
        "0",
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    let wire = fs::read(root.join("wire")).unwrap();
    let has = |s: &str| wire.windows(s.len()).any(|w| w == s.as_bytes());
    assert!(has("slow-ssh"));
    for s in ["secret-netrc", "secret-cache", "timeout"] {
        assert!(!has(s), "the other machine got '{s}'");
    }
    let _ = fs::remove_dir_all(&root);
}

/// The daemon plans a build with the caches that the user names.
#[test]
fn a_plan_uses_the_settings() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-dplan-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("x.nix"),
        r#"derivation { name = "planned"; system = builtins.currentSystem;
          builder = "/bin/sh"; args = [ "-c" "echo > $out" ]; }"#,
    )
    .unwrap();
    let text = |c: &mut Command| {
        let o = c.output().unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(o.status.success(), "{err}");
        (String::from_utf8(o.stdout).unwrap(), err)
    };
    // The same store directory, with the path only in the cache.
    let store = root.join("s");
    let cache = format!("file://{}", root.join("cache").display());
    let make = |args: &[&str]| {
        text(
            cranix(&root)
                .env("CRANIX_STORE", &store)
                .args(args)
                .current_dir(&root),
        )
        .0
    };
    let path = make(&["build", "--no-link", "--print-out-paths", "x.nix"]);
    make(&["copy", "--to", &cache, path.trim()]);
    fs::rename(&store, root.join("other")).unwrap();

    let socket = root.join("sock");
    let _daemon = Stop(
        cranix(&root)
            .env("CRANIX_STORE", &store)
            .env("NIX_CONFIG", "substituters =\nrequire-sigs = false")
            .args(["daemon", "--socket"])
            .arg(&socket)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    for _ in 0..500 {
        if UnixStream::connect(&socket).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let uri = format!(
        "unix://{}?store={}",
        socket.display(),
        store.join("store").display()
    );
    let plan = |caches: &str, what: &str| {
        text(
            cranix(&root)
                .current_dir(&root)
                .args(["--store", &uri, "--option", "substituters", caches])
                .args(["build", "--dry-run", what]),
        )
        .1
    };
    let err = plan("", "x.nix");
    assert!(err.contains("will be built"), "{err}");
    for what in ["x.nix", path.trim()] {
        let err = plan(&cache, what);
        assert!(err.contains("will be fetched"), "{err}");
    }
    let x = fs::read_to_string(root.join("x.nix")).unwrap();
    let other_name = |n: &str| x.replace("planned", n);
    // The evaluation has the source, and the daemon does not.
    let shell = other_name("shell").replace("args", "src = ./x.nix; args");
    fs::write(root.join("shell.nix"), shell).unwrap();
    let o = cranix(&root)
        .arg0("nix-shell")
        .env("NIX_PATH", "")
        .env("NIX_BUILD_SHELL", "/bin/sh")
        .current_dir(&root)
        .args(["--store", &uri, "--dry-run", "shell.nix"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(!err.contains("know how to build"), "{err}");
    // A build tells it once.
    fs::write(root.join("y.nix"), other_name("told")).unwrap();
    let o = cranix(&root)
        .current_dir(&root)
        .args(["--store", &uri, "sbom", "y.nix"])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(err.matches("will be built").count(), 1, "{err}");
    assert!(o.status.success(), "{err}");

    // The destination of a copy fetches from the caches of the user.
    let o = cranix(&root)
        .current_dir(&root)
        .args(["--option", "substituters", &cache, "copy", "-s"])
        .args(["--no-check-sigs", "--from", &cache, "--to", &uri])
        .arg(path.trim())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "{err}");
    assert!(err.contains("copying 0 paths"), "{err}");
    let _ = fs::remove_dir_all(&root);
}
