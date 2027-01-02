//! Builds in a cgroup of their own (`use-cgroups`): processes a builder
//! leaves behind, even in a session of their own, are killed when the
//! build ends or times out, the cgroup is removed, and the build's CPU
//! time reaches the client.
//!
//! The tests need write access below their own cgroup v2, such as in
//! `systemd-run --user --scope -p Delegate=yes cargo test --test cgroups`.
//! Without it they are skipped, unless `CRANIX_TEST_CGROUPS` is set.
#![cfg(target_os = "linux")]

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use cranix_core::{Derivation, Output, StorePath};
use cranix_daemon::client::Connection;
use cranix_daemon::proto::{BuildResult, BuildStatus, DerivedPath};
use cranix_daemon::server::{Daemon, DaemonConfig};
use cranix_store::Store;
use cranix_store::build::{BuildOptions, host_system};

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("cranix-cgroup-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

/// This process's cgroup directory, when a child cgroup can be made in it.
fn usable_cgroup() -> Option<PathBuf> {
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let rel = cranix_store::cgroup::unified_path(&own)?;
    let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!("cranix-probe-{}-{n}", std::process::id()));
    std::fs::create_dir(&probe).ok()?;
    std::fs::remove_dir(&probe).ok()?;
    Some(dir)
}

fn skip() -> bool {
    if usable_cgroup().is_some() {
        return false;
    }
    assert!(
        std::env::var_os("CRANIX_TEST_CGROUPS").is_none(),
        "CRANIX_TEST_CGROUPS is set, but no cgroup can be created below this process's"
    );
    eprintln!("skipping: no cgroup v2 can be created below this process's");
    true
}

/// The absolute path of `tool` on `PATH`; builders get no `PATH`.
fn which(tool: &str) -> String {
    std::env::var("PATH")
        .unwrap()
        .split(':')
        .map(|d| Path::new(d).join(tool))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{tool} is not on PATH"))
        .to_string_lossy()
        .into_owned()
}

fn write_drv(store: &Store, name: &str, script: &str) -> StorePath {
    let sd = store.dir.clone();
    let mut d = Derivation {
        name: name.into(),
        platform: host_system(),
        builder: which("sh"),
        args: vec!["-c".into(), script.into()],
        ..Default::default()
    };
    d.outputs.insert("out".into(), Output::default());
    d.env.insert("name".into(), name.into());
    d.env.insert("setsid".into(), which("setsid"));
    d.env.insert("sleep".into(), which("sleep"));
    d.fill_output_paths(&sd, &mut |p| store.drv_hash(p))
        .unwrap();
    store
        .add_text(
            &format!("{name}.drv"),
            d.to_aterm(&sd).as_bytes(),
            &d.references(),
        )
        .unwrap()
}

fn daemon(root: &Path, timeout: u64) -> Arc<Daemon> {
    let store = Store::open_at(&root.join("s")).unwrap();
    let mut build = BuildOptions::default();
    // The builders write next to the store, as the user of the test.
    for (k, v) in [
        ("sandbox", "false"),
        ("use-cgroups", "true"),
        ("build-users-group", ""),
    ] {
        assert!(build.set(k, v).unwrap());
    }
    build.cgroups_feature = true;
    build.timeout = timeout;
    let config = DaemonConfig {
        build,
        ..DaemonConfig::default()
    };
    Arc::new(Daemon::new(store, config))
}

fn build(d: &Arc<Daemon>, drv: &StorePath) -> BuildResult {
    let (a, b) = UnixStream::pair().unwrap();
    let b2 = b.try_clone().unwrap();
    let d2 = Arc::clone(d);
    std::thread::spawn(move || d2.serve(Box::new(b), Box::new(b2), true));
    let a2 = a.try_clone().unwrap();
    let mut c = Connection::from_streams(Box::new(a), Box::new(a2), d.store.dir.clone()).unwrap();
    let target = DerivedPath::Built {
        drv: drv.clone(),
        outputs: None,
    };
    c.build_paths_with_results(&[target]).unwrap().remove(0).1
}

/// Whether the process with `pid` is still a `sleep` with `marker`; a
/// zombie has no command line any more.
fn lives(pid: &str, marker: &str) -> bool {
    std::fs::read(format!("/proc/{pid}/cmdline"))
        .is_ok_and(|c| String::from_utf8_lossy(&c).contains(marker))
}

fn gone(pid: &str, marker: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while lives(pid, marker) {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Starts `sleep MARKER` in a session of its own, so it outlives the
/// builder's process group, and records its pid and the builder's cgroup
/// in `$info`.
fn leave_behind(info: &Path, marker: &str) -> String {
    format!(
        "$setsid $sleep {marker} </dev/null >/dev/null 2>&1 & echo $! > {i}.pid; \
         read c < /proc/self/cgroup; echo \"$c\" > {i}.cgroup; ",
        i = info.display()
    )
}

#[test]
fn leftover_processes_die_with_the_build() {
    if skip() {
        return;
    }
    let root = scratch("leftover");
    let d = daemon(&root, 0);
    let info = root.join("info");
    let marker = format!("{}.5", 7000 + std::process::id() % 1000);
    let script = format!(
        "{} i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done; echo ok > $out",
        leave_behind(&info, &marker)
    );
    let drv = write_drv(&d.store, "leftover", &script);
    let res = build(&d, &drv);
    assert_eq!(res.status, BuildStatus::Built, "{}", res.error_msg);

    let pid = std::fs::read_to_string(info.with_extension("pid")).unwrap();
    let pid = pid.trim();
    assert!(gone(pid, &marker), "process {pid} survived the build");

    let cg = std::fs::read_to_string(info.with_extension("cgroup")).unwrap();
    let rel = cg.trim().strip_prefix("0::").unwrap();
    let name = format!("nix-build-pid-{}-", std::process::id());
    assert!(rel.contains(&name), "the builder ran in {rel}");
    let dir = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    assert!(!dir.exists(), "{} was not removed", dir.display());

    let user = res.cpu_user.expect("no cpuUser");
    let system = res.cpu_system.expect("no cpuSystem");
    assert!(user + system > 0, "cpuUser {user}, cpuSystem {system}");
}

#[test]
fn leftover_processes_die_on_timeout() {
    if skip() {
        return;
    }
    let root = scratch("timeout");
    let d = daemon(&root, 1);
    let info = root.join("info");
    let marker = format!("{}.25", 7000 + std::process::id() % 1000);
    let script = format!("{} $sleep 30; echo ok > $out", leave_behind(&info, &marker));
    let drv = write_drv(&d.store, "timeout", &script);
    let res = build(&d, &drv);
    assert_ne!(res.status, BuildStatus::Built);
    assert!(res.error_msg.contains("timed out"), "{}", res.error_msg);

    let pid = std::fs::read_to_string(info.with_extension("pid")).unwrap();
    let pid = pid.trim();
    assert!(gone(pid, &marker), "process {pid} survived the timeout");
    let cg = std::fs::read_to_string(info.with_extension("cgroup")).unwrap();
    let dir = Path::new("/sys/fs/cgroup").join(cg.trim().trim_start_matches("0::/"));
    assert!(!dir.exists(), "{} was not removed", dir.display());
}
