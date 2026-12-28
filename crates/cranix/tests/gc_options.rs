//! The forms of the garbage collection that print, and those that limit it.

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Env {
    root: PathBuf,
}

impl Env {
    /// A store with one rooted path and three others of 10 kB each.
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-gc-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let e = Env { root };
        for name in ["kept", "a", "b", "c"] {
            let file = e.root.join(name);
            std::fs::write(&file, name.repeat(10_000 / name.len())).unwrap();
            let p = e.run("nix-store", &["--add", file.to_str().unwrap()]);
            assert!(p.status.success(), "{}", err(&p));
            if name == "kept" {
                let p = String::from_utf8(p.stdout).unwrap();
                let link = e.root.join("s/nix/var/cranix/gcroots/kept");
                std::os::unix::fs::symlink(p.trim(), link).unwrap();
            }
        }
        e
    }

    fn run(&self, name: &str, args: &[&str]) -> Output {
        self.run_with("", name, args)
    }

    /// [`Env::run`] with more parameters of the store.
    fn run_with(&self, params: &str, name: &str, args: &[&str]) -> Output {
        let store = format!("local?root={}{params}", self.root.join("s").display());
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg0(name)
            .env("HOME", self.root.join("home"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("NIX_STATE_DIR", self.root.join("s/nix/var/nix"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env("NIX_REMOTE", &store)
            .env_remove("CRANIX_STORE")
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .args(args)
            .output()
            .unwrap()
    }

    /// The names of the paths that are left.
    fn left(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.root.join("s/nix/store"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| !n.starts_with('.'))
            .map(|n| n[33..].to_string())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The names of the store paths printed.
fn names(o: &Output) -> Vec<String> {
    let out = String::from_utf8_lossy(&o.stdout);
    let mut names: Vec<String> = out
        .lines()
        .map(|l| l[l.rfind('/').unwrap() + 34..].into())
        .collect();
    names.sort();
    names
}

const ALL: [&str; 4] = ["a", "b", "c", "kept"];

#[test]
fn printing_deletes_nothing() {
    let e = Env::new("print");
    let dead = e.run("nix-store", &["--gc", "--print-dead"]);
    assert_eq!(names(&dead), ["a", "b", "c"], "{}", err(&dead));
    assert_eq!(e.left(), ALL);
    let live = e.run("nix-store", &["--gc", "--print-live"]);
    assert_eq!(names(&live), ["kept"], "{}", err(&live));
    assert_eq!(e.left(), ALL);
    let roots = e.run("nix-store", &["--gc", "--print-roots"]);
    let out = String::from_utf8_lossy(&roots.stdout);
    assert!(out.contains("gcroots/kept\" -> /nix/store/"), "{out}");
    assert_eq!(e.left(), ALL);
    let dry = e.run("nix-collect-garbage", &["--dry-run"]);
    let out = String::from_utf8_lossy(&dry.stdout);
    assert_eq!(out, "3 store paths would be deleted\n");
    assert_eq!(e.left(), ALL);
}

#[test]
fn unknown_options_delete_nothing() {
    let e = Env::new("unknown");
    let profiles = e.root.join("state/nix/profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    for n in ["p-1-link", "p-2-link"] {
        std::os::unix::fs::symlink("/nix/store/x", profiles.join(n)).unwrap();
    }
    std::os::unix::fs::symlink("p-2-link", profiles.join("p")).unwrap();
    for (name, args, error) in [
        (
            "nix-store",
            &["--gc", "--dry-run"][..],
            "bad sub-operation '--dry-run' in GC",
        ),
        (
            "nix-store",
            &["--gc", "--print-dead", "x"],
            "no arguments expected",
        ),
        (
            "nix-store",
            &["--gc", "--max-freed", "1X"],
            "invalid unit specifier 'X'",
        ),
        (
            "nix-store",
            &["--gc", "--max-freed", "1K", "--print-dead"],
            "option --max-freed cannot be combined with --print-live, --print-dead, or --print-roots",
        ),
        (
            "nix-collect-garbage",
            &["-d", "--dryrun"],
            "unrecognised flag '--dryrun'",
        ),
        (
            "nix-collect-garbage",
            &["-d", "x"],
            "unexpected argument 'x'",
        ),
        (
            "cranix",
            &["store", "gc", "--dryrun"],
            "unrecognised flag '--dryrun'",
        ),
        ("cranix", &["store", "gc", "x"], "unexpected argument 'x'"),
        (
            "cranix",
            &["store", "gc", "--dry-run", "--max", "1"],
            "options --max and --dry-run cannot be combined",
        ),
        (
            "nix-collect-garbage",
            &["-d", "--dry-run", "--max-freed", "1"],
            "options --max-freed and --dry-run cannot be combined",
        ),
    ] {
        let o = e.run(name, args);
        assert!(!o.status.success(), "{args:?}");
        assert!(err(&o).contains(error), "{args:?}: {}", err(&o));
    }
    let o = e.run("nix-collect-garbage", &["-d", "--dry-run"]);
    assert!(
        err(&o).contains("would remove profile version 1\n"),
        "{}",
        err(&o)
    );
    assert_eq!(std::fs::read_dir(&profiles).unwrap().count(), 3);
    assert_eq!(e.left(), ALL);
}

#[test]
fn a_collection_stops_at_its_limit() {
    let e = Env::new("max");
    e.run("nix-collect-garbage", &["--max-freed", "0"]);
    assert_eq!(e.left(), ALL);
    let o = e.run("nix-store", &["--gc", "--max-freed", "1"]);
    assert!(
        err(&o).contains("deleted more than 1 bytes; stopping\n"),
        "{}",
        err(&o)
    );
    assert_eq!(e.left().len(), 3);
    e.run("nix", &["store", "gc", "--max", "1M"]);
    assert_eq!(e.left(), ["kept"]);
}

#[test]
fn common_options_are_accepted() {
    for (n, (name, args)) in [
        (
            "nix-collect-garbage",
            &["--option", "cores", "1", "--log-format", "raw", "-dv"][..],
        ),
        (
            "nix-store",
            &["--gc", "-j", "1", "--log-format", "raw", "--show-trace"],
        ),
        (
            "nix",
            &["store", "gc", "-v", "--debug", "--offline", "--refresh"],
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let e = Env::new(&format!("common{n}"));
        let o = e.run(name, args);
        assert!(o.status.success(), "{args:?}: {}", err(&o));
        assert_eq!(e.left(), ["kept"], "{args:?}");
    }
}

#[test]
fn links_are_only_removed_with_the_paths() {
    let e = Env::new("links");
    let roots = e.root.join("s/nix/var/cranix/gcroots");
    let link = |target: &str, name: &str| {
        std::os::unix::fs::symlink(target, roots.join(name)).unwrap();
    };
    link("missing", "stale");
    link("..", "elsewhere");
    // A relative link to a link into the store.
    let named = |end: &str| {
        std::fs::read_dir(e.root.join("s/nix/store"))
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .find(|n| n.ends_with(end))
            .unwrap()
    };
    let (a, b) = (named("-a"), named("-b"));
    std::os::unix::fs::symlink(format!("/nix/store/{a}"), roots.join("../hand")).unwrap();
    link("../hand", "relative");
    link(&format!("../../../store/{b}"), "direct");
    let count = || std::fs::read_dir(&roots).unwrap().count();
    let dead = e.run("nix-store", &["--gc", "--print-dead"]);
    assert_eq!(names(&dead), ["c"], "{}", err(&dead));
    assert_eq!(count(), 5);
    e.run("nix-store", &["--gc"]);
    assert_eq!(e.left(), ["a", "b", "kept"]);
    assert_eq!(count(), 4);
}

/// The database and the roots are where the store URL says.
#[test]
fn the_state_directory_of_the_url_is_used() {
    let e = Env::new("state");
    let (state, other) = (e.root.join("s/nix/var/nix"), e.root.join("o ther"));
    std::fs::rename(&state, &other).unwrap();
    let kept = std::fs::read_link(e.root.join("s/nix/var/cranix/gcroots/kept")).unwrap();
    std::fs::remove_file(e.root.join("s/nix/var/cranix/gcroots/kept")).unwrap();
    std::fs::create_dir_all(other.join("gcroots")).unwrap();
    std::os::unix::fs::symlink(kept, other.join("gcroots/kept")).unwrap();
    let store = format!(
        "local?root={}&state={}",
        e.root.join("s").display(),
        other.display()
    );
    let store = store.replace(' ', "%20");
    let o = e.run("nix-store", &["--store", &store, "--gc", "--print-live"]);
    assert_eq!(names(&o), ["kept"], "{}", err(&o));
    let o = e.run("nix-store", &["--store", &store, "--gc"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.left(), ["kept"]);
}

/// An object that is a link itself is what its root keeps.
#[test]
fn a_rooted_link_is_kept() {
    let e = Env::new("symlink");
    let store = e.root.join("own");
    std::os::unix::fs::symlink("/etc/hosts", e.root.join("link")).unwrap();
    let nix = |args: &[&str]| {
        let args = [&["--store", store.to_str().unwrap()], args].concat();
        let o = e.run("cranix", &args);
        assert!(o.status.success(), "{args:?}: {}", err(&o));
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    let path = nix(&["store", "add", e.root.join("link").to_str().unwrap()]);
    let root = store.join("var/gcroots/link");
    std::os::unix::fs::symlink(&path, &root).unwrap();
    nix(&["store", "gc"]);
    assert!(std::fs::symlink_metadata(&path).is_ok());
    std::fs::remove_file(root).unwrap();
    nix(&["store", "gc"]);
    assert!(std::fs::symlink_metadata(&path).is_err());
}

/// Nix passes over names in `temproots` that start with a dot.
#[test]
fn hidden_temporary_roots_are_no_obstacle() {
    let e = Env::new("hidden");
    let dir = e.root.join("s/nix/var/nix/temproots");
    std::fs::create_dir_all(dir.join(".d")).unwrap();
    std::fs::write(dir.join(".keep"), "").unwrap();
    let o = e.run("nix-store", &["--gc"]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.left(), ["kept"]);
    assert!(dir.join(".keep").exists());
}

/// The path in `local://PATH` is the root, and the paths that a running
/// process holds are not deleted.
#[test]
fn deleting_below_a_root() {
    use std::os::fd::AsRawFd;
    let e = Env::new("delete");
    let root = e.root.join("s");
    let store = format!("local://{}", root.display());
    let o = e.run("nix-store", &["--store", &store, "--gc", "--print-dead"]);
    assert_eq!(names(&o), ["a", "b", "c"], "{}", err(&o));
    let paths = String::from_utf8(o.stdout).unwrap();
    let path = |end: &str| {
        paths
            .lines()
            .find(|p| p.ends_with(end))
            .unwrap()
            .to_string()
    };
    let temproots = root.join("nix/var/nix/temproots");
    std::fs::create_dir_all(&temproots).unwrap();
    let held = temproots.join("1");
    std::fs::write(&held, format!("{}\0", path("-a"))).unwrap();
    let f = std::fs::File::open(&held).unwrap();
    // SAFETY: flock takes an open descriptor.
    assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH) }, 0);
    let delete = |p: &str| e.run("nix", &["--store", &store, "store", "delete", p]);
    let o = delete(&path("-a"));
    assert!(!o.status.success());
    assert!(err(&o).contains("still alive"), "{}", err(&o));
    let o = delete(&path("-c"));
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.left(), ["a", "b", "kept"]);
}

/// A copy is registered where the URL has the state.
#[test]
fn copying_to_a_store_with_its_state_elsewhere() {
    let e = Env::new("copy");
    let kept = std::fs::read_link(e.root.join("s/nix/var/cranix/gcroots/kept")).unwrap();
    let kept = kept.to_str().unwrap();
    let (dst, state) = (e.root.join("dst"), e.root.join("state"));
    let to = format!("local?root={}&state={}", dst.display(), state.display());
    let o = e.run("nix", &["copy", "--no-check-sigs", "--to", &to, kept]);
    assert!(o.status.success(), "{}", err(&o));
    assert!(state.join("db/db.sqlite").exists());
    std::fs::create_dir_all(state.join("gcroots")).unwrap();
    std::os::unix::fs::symlink(kept, state.join("gcroots/kept")).unwrap();
    let o = e.run("nix-store", &["--store", &to, "--gc"]);
    assert!(o.status.success(), "{}", err(&o));
    let name = std::path::Path::new(kept).file_name().unwrap();
    assert!(dst.join("nix/store").join(name).exists());
}

struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        // SAFETY: the process is a child that has not been waited for.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

/// Without `--store`, a user who may not write the state directory sees the
/// garbage of the daemon, whose socket is in that directory.
#[test]
fn a_user_sees_the_garbage_of_the_daemon() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let e = Env::new("daemon");
    // Short, as the path of a socket has to be.
    let state = std::path::PathBuf::from(format!("/tmp/cranix-gcd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state);
    std::fs::create_dir_all(state.join("daemon-socket")).unwrap();
    let sock = state.join("daemon-socket/socket");
    let store = format!("local?root={}", e.root.join("s").display());
    let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
    c.args(["--store", &store, "daemon", "--socket"])
        .arg(&sock)
        .env("HOME", e.root.join("home"))
        .env("NIX_CONF_DIR", e.root.join("etc"))
        .stderr(std::process::Stdio::null());
    let daemon = Daemon(c.spawn().unwrap());
    for _ in 0..500 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(sock.exists());
    let mode = |m| std::fs::set_permissions(&state, PermissionsExt::from_mode(m)).unwrap();
    mode(0o555);
    let print = |what: &str| {
        Command::new(env!("CARGO_BIN_EXE_cranix"))
            .args(["store", "gc", what])
            .env("HOME", e.root.join("home"))
            .env("XDG_STATE_HOME", e.root.join("state"))
            .env("NIX_STATE_DIR", &state)
            .env("NIX_CONF_DIR", e.root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .env_remove("CRANIX_STORE")
            .env_remove("NIX_REMOTE")
            .env_remove("NIX_DAEMON_SOCKET_PATH")
            .output()
            .unwrap()
    };
    let dead = print("--print-dead");
    let live = print("--print-live");
    let roots = print("--print-roots");
    mode(0o755);
    drop(daemon);
    let _ = std::fs::remove_dir_all(&state);
    assert_eq!(names(&dead), ["a", "b", "c"], "{}", err(&dead));
    assert_eq!(names(&live), ["kept"], "{}", err(&live));
    let roots = String::from_utf8(roots.stdout).unwrap();
    assert!(roots.trim_end().ends_with("-kept"), "{roots}");
}

#[test]
fn paths_are_deleted_by_name() {
    let e = Env::new("name");
    let path = |name: &str| {
        let real = std::fs::read_dir(e.root.join("s/nix/store")).unwrap();
        let mut bases = real.map(|e| e.unwrap().file_name().into_string().unwrap());
        let base = bases.find(|n| n.ends_with(&format!("-{name}"))).unwrap();
        format!("/nix/store/{base}")
    };
    let delete = |args: &[&str]| e.run("nix", &[&["store", "delete"], args].concat());
    let o = delete(&[&path("kept")]);
    assert!(err(&o).contains("since it is still alive"), "{}", err(&o));
    let o = delete(&["--also-referrers", &path("a")]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.left(), ["b", "c", "kept"]);
    let o = delete(&["--skip-alive", &path("b"), &path("kept")]);
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.left(), ["c", "kept"]);
}

#[test]
#[cfg(target_os = "macos")]
fn a_path_that_cannot_be_deleted_is_left() {
    let e = Env::new("immutable");
    let dir = std::fs::read_dir(e.root.join("s/nix/store")).unwrap();
    let mut paths = dir.map(|e| e.unwrap().path());
    let a = paths.find(|p| p.to_str().unwrap().ends_with("-a")).unwrap();
    let flags = |f: &str| {
        let s = Command::new("/usr/bin/chflags").arg(f).arg(&a).status();
        assert!(s.unwrap().success());
    };
    flags("uchg");
    let fails = e.run("nix-store", &["--gc"]);
    let ignored = e.run_with("&ignore-gc-delete-failure=true", "nix-store", &["--gc"]);
    let left = e.left();
    flags("nouchg");
    assert!(!fails.status.success());
    assert!(ignored.status.success(), "{}", err(&ignored));
    assert_eq!(left, ["a", "kept"]);
}

/// Not deleting what a path that stays refers to, alone and in a closure.
#[test]
fn a_referenced_path_is_left() {
    let e = Env::new("referenced");
    let expr = r#"
        let d = name: x: derivation { inherit name x; system = "s"; builder = "b"; };
            low = d "low" 1; mid = d "mid" low; in [ (d "top" mid) (d "other" low) ]"#;
    let o = e.run("nix-instantiate", &["-E", expr]);
    assert!(o.status.success(), "{}", err(&o));
    let top = String::from_utf8(o.stdout).unwrap();
    let top = top.lines().next().unwrap();
    let low = format!(
        "/nix/store/{}",
        std::fs::read_dir(e.root.join("s/nix/store"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .find(|n| n.ends_with("-low.drv"))
            .unwrap()
    );
    let delete = ["store", "delete", "--skip-alive"];
    let o = e.run("nix", &[&delete[..], &[&low]].concat());
    assert!(o.status.success(), "{}", err(&o));
    assert_eq!(e.left().iter().filter(|n| n.ends_with(".drv")).count(), 4);
    let o = e.run("nix", &[&delete[..], &["--recursive", top]].concat());
    assert!(o.status.success(), "{}", err(&o));
    let left = e.left();
    let left: Vec<&String> = left.iter().filter(|n| n.ends_with(".drv")).collect();
    assert_eq!(left, ["low.drv", "other.drv"]);
}
