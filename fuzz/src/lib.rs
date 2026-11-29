//! Shared setup of the fuzz targets.
//!
//! Every target runs with an environment that cannot reach the user's
//! configuration, store, daemon or the network: `HOME`, the XDG
//! directories and `NIX_CONF_DIR` point into a fresh temporary directory,
//! `PATH` holds only an empty directory (so `curl`, `git` and `ssh`
//! cannot be started) and the proxy variables point at a closed port.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static ROOT: OnceLock<PathBuf> = OnceLock::new();

/// Isolates the process (once) and returns its scratch directory.
pub fn init() -> &'static Path {
    ROOT.get_or_init(|| {
        let root = std::env::temp_dir().join(format!("cranix-fuzz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["home", "config", "cache", "data", "state", "conf", "bin"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        let root = root.canonicalize().unwrap();
        // SAFETY: this runs once, before the fuzz target starts any thread.
        let set = |k: &str, v: &Path| unsafe { std::env::set_var(k, v) };
        set("HOME", &root.join("home"));
        set("XDG_CONFIG_HOME", &root.join("config"));
        set("XDG_CACHE_HOME", &root.join("cache"));
        set("XDG_DATA_HOME", &root.join("data"));
        set("XDG_STATE_HOME", &root.join("state"));
        set("XDG_CONFIG_DIRS", &root.join("config"));
        set("NIX_CONF_DIR", &root.join("conf"));
        set("NIX_USER_CONF_FILES", &root.join("conf/none"));
        set("PATH", &root.join("bin"));
        for k in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            // SAFETY: as above.
            unsafe { std::env::set_var(k, "http://127.0.0.1:9") };
        }
        for k in [
            "NIX_REMOTE",
            "NIX_PATH",
            "NIX_STORE_DIR",
            "NIX_DAEMON_SOCKET_PATH",
            "no_proxy",
            "NO_PROXY",
        ] {
            // SAFETY: as above.
            unsafe { std::env::remove_var(k) };
        }
        root
    })
}

/// A fresh, empty directory below the scratch directory.
pub fn fresh_dir(name: &str) -> PathBuf {
    let d = init().join(name);
    remove_tree(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Removes `d` even where unpacking left read-only directories.
pub fn remove_tree(d: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if std::fs::remove_dir_all(d).is_ok() || !d.exists() {
        return;
    }
    fn walk(p: &Path) {
        if let Ok(md) = std::fs::symlink_metadata(p) {
            if md.is_dir() {
                let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
                if let Ok(rd) = std::fs::read_dir(p) {
                    for e in rd.flatten() {
                        walk(&e.path());
                    }
                }
            }
        }
    }
    walk(d);
    let _ = std::fs::remove_dir_all(d);
}

type Job = Box<dyn FnOnce() + Send>;

/// Runs `f` on a long-lived thread with 1 GiB of stack, as cranix runs its
/// main work, and waits for it. Panics there abort the process, so
/// libFuzzer sees them as crashes.
pub fn on_big_stack(f: impl FnOnce() + Send + 'static) {
    use std::sync::Mutex;
    use std::sync::mpsc;
    static WORKER: OnceLock<Mutex<(mpsc::Sender<Job>, mpsc::Receiver<()>)>> = OnceLock::new();
    let w = WORKER.get_or_init(|| {
        let (jobs, rx) = mpsc::channel::<Job>();
        let (done_tx, done) = mpsc::channel();
        std::thread::Builder::new()
            .stack_size(1 << 30)
            .spawn(move || {
                for job in rx {
                    job();
                    let _ = done_tx.send(());
                }
            })
            .unwrap();
        Mutex::new((jobs, done))
    });
    let w = w.lock().unwrap();
    w.0.send(Box::new(f)).unwrap();
    w.1.recv().unwrap();
}
