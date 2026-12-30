//! The operations of the daemon protocol, word by word, as clients of
//! several versions send them.

use std::collections::BTreeSet;
use std::io::{BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;

use cranix_core::wire::{ReadExt, WriteExt};
use cranix_core::{Derivation, Hash, Output, StorePath, nar};
use cranix_daemon::proto::{self, Op};
use cranix_daemon::server::{Daemon, DaemonConfig};
use cranix_store::Store;
use cranix_store::build::host_system;
use cranix_store::settings::Settings;
use cranix_store::substitute::Substituters;

struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Root {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let p = base.join(format!("cranix-protocol-{name}-{}", std::process::id()));
        let r = Root(p);
        r.remove();
        std::fs::create_dir_all(&r.0).unwrap();
        r
    }

    fn remove(&self) {
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .stderr(std::process::Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        self.remove();
    }
}

/// A connection of a client that speaks 1.`minor`.
struct Client {
    r: BufReader<UnixStream>,
    w: UnixStream,
    daemon: Arc<Daemon>,
}

impl Client {
    fn new(daemon: &Arc<Daemon>, minor: u64, trusted: bool) -> Client {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let (d, w) = (daemon.clone(), theirs.try_clone().unwrap());
        std::thread::spawn(move || d.serve(Box::new(theirs), Box::new(w), trusted));
        let mut c = Client {
            r: BufReader::new(ours.try_clone().unwrap()),
            w: ours,
            daemon: daemon.clone(),
        };
        c.w.write_u64(proto::WORKER_MAGIC_1).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), proto::WORKER_MAGIC_2);
        assert_eq!(c.r.read_u64().unwrap(), proto::PROTOCOL_VERSION);
        c.w.write_u64(1 << 8 | minor).unwrap();
        // The CPU to run on, and whether to reserve space.
        c.w.write_u64(0).unwrap();
        c.w.write_u64(0).unwrap();
        if minor >= 33 {
            assert_eq!(c.r.read_string().unwrap(), proto::NIX_VERSION);
        }
        if minor >= 35 {
            assert_eq!(c.r.read_u64().unwrap(), if trusted { 1 } else { 2 });
        }
        assert_eq!(c.r.read_u64().unwrap(), proto::STDERR_LAST);
        c
    }

    /// Sends `op` with what `args` writes, and reads up to its reply.
    fn call(&mut self, op: Op, args: impl FnOnce(&mut UnixStream)) -> Result<(), String> {
        self.w.write_u64(op as u64).unwrap();
        args(&mut self.w);
        loop {
            match self.r.read_u64().unwrap() {
                proto::STDERR_LAST => return Ok(()),
                proto::STDERR_NEXT => drop(self.r.read_string().unwrap()),
                proto::STDERR_ERROR => {
                    // Type, level, name, message, position and traces.
                    self.r.read_string().unwrap();
                    self.r.read_u64().unwrap();
                    self.r.read_string().unwrap();
                    let message = self.r.read_string().unwrap();
                    self.r.read_u64().unwrap();
                    assert_eq!(self.r.read_u64().unwrap(), 0);
                    return Err(message);
                }
                proto::STDERR_START_ACTIVITY => {
                    for _ in 0..3 {
                        self.r.read_u64().unwrap(); // id, level, type
                    }
                    self.r.read_string().unwrap();
                    self.fields();
                    self.r.read_u64().unwrap(); // parent
                }
                proto::STDERR_STOP_ACTIVITY => drop(self.r.read_u64().unwrap()),
                proto::STDERR_RESULT => {
                    self.r.read_u64().unwrap();
                    self.r.read_u64().unwrap();
                    self.fields();
                }
                other => panic!("unexpected message {other:x}"),
            }
        }
    }

    /// Skips the fields of an activity: numbers and strings.
    fn fields(&mut self) {
        for _ in 0..self.r.read_u64().unwrap() {
            match self.r.read_u64().unwrap() {
                0 => drop(self.r.read_u64().unwrap()),
                _ => drop(self.r.read_string().unwrap()),
            }
        }
    }

    fn print(&self, p: &StorePath) -> String {
        self.daemon.store.dir.print(p)
    }

    /// `op` about the path `p`.
    fn ask(&mut self, op: Op, p: &StorePath) -> Result<(), String> {
        let p = self.print(p);
        self.call(op, |w| w.write_str(&p).unwrap())
    }

    fn strings(&mut self) -> Vec<String> {
        self.r.read_strings().unwrap()
    }

    /// Sends `AddToStore` for `data` and returns the path it got.
    fn add(&mut self, name: &str, method: &str, data: &[u8]) -> Result<String, String> {
        self.call(Op::AddToStore, |w| {
            w.write_str(name).unwrap();
            w.write_str(method).unwrap();
            w.write_u64(0).unwrap();
            w.write_u64(0).unwrap();
            framed(w, data);
        })?;
        let path = self.r.read_string().unwrap();
        self.r.read_string().unwrap(); // deriver
        self.r.read_string().unwrap(); // NAR hash
        self.strings(); // references
        self.r.read_u64().unwrap(); // time
        self.r.read_u64().unwrap(); // NAR size
        self.r.read_u64().unwrap(); // ultimate
        self.strings(); // signatures
        let ca = self.r.read_string().unwrap();
        assert!(ca.starts_with(method.rsplit_once(':').unwrap().0), "{ca}");
        Ok(path)
    }
}

fn framed(w: &mut UnixStream, data: &[u8]) {
    for chunk in data.chunks(1000) {
        w.write_u64(chunk.len() as u64).unwrap();
        w.write_all(chunk).unwrap();
    }
    w.write_u64(0).unwrap();
}

/// A daemon whose store holds `a`, `b` that refers to it, and a derivation.
fn daemon(root: &Root) -> (Arc<Daemon>, StorePath, StorePath, StorePath) {
    let store = Store::open_at(&root.0.join("store")).unwrap();
    let a = store.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let text = format!("after {}", store.dir.print(&a));
    let b = store
        .add_text("b", text.as_bytes(), &[a.clone()].into())
        .unwrap();
    let mut drv = Derivation {
        name: "d".into(),
        platform: host_system(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), "echo built > $out".into()],
        ..Default::default()
    };
    drv.outputs.insert("out".into(), Output::default());
    drv.env.insert("out".into(), "".into());
    let dir = store.dir.clone();
    drv.fill_output_paths(&dir, &mut |_| unreachable!())
        .unwrap();
    let text = drv.to_aterm(&dir);
    let drv = store
        .add_text("d.drv", text.as_bytes(), &BTreeSet::new())
        .unwrap();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    (daemon, a, b, drv)
}

#[test]
fn questions_about_paths() {
    let root = Root::new("questions");
    let (daemon, a, b, drv) = daemon(&root);
    for minor in [32, 37] {
        let mut c = Client::new(&daemon, minor, false);
        let (pa, pb) = (c.print(&a), c.print(&b));
        c.ask(Op::IsValidPath, &a).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 1);
        c.ask(Op::QueryPathHash, &a).unwrap();
        let (hash, _) = Store::nar_hash(&daemon.store.real_path(&a)).unwrap();
        assert!(!hash.to_base16().is_empty());
        assert_eq!(c.r.read_string().unwrap().len(), 64);
        c.ask(Op::QueryReferences, &b).unwrap();
        assert_eq!(c.strings(), [pa.as_str()]);
        c.ask(Op::QueryReferrers, &a).unwrap();
        assert_eq!(c.strings(), [pb.as_str()]);
        c.ask(Op::QueryDeriver, &a).unwrap();
        assert_eq!(c.r.read_string().unwrap(), "");
        c.ask(Op::HasSubstitutes, &a).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 0);
        c.ask(Op::QuerySubstitutablePathInfo, &a).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 0);
        c.call(Op::QueryPathFromHashPart, |w| {
            w.write_str(a.hash_part()).unwrap();
        })
        .unwrap();
        assert_eq!(c.r.read_string().unwrap(), pa);
        c.call(Op::QueryAllValidPaths, |_| {}).unwrap();
        assert_eq!(c.strings().len(), 3);
        c.call(Op::SyncWithGC, |_| {}).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 1);

        let missing = StorePath::from_base_name(&format!("{}-none", "0".repeat(32))).unwrap();
        c.ask(Op::QueryPathInfo, &missing).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 0);
        let e = c.ask(Op::QueryPathHash, &missing).unwrap_err();
        assert!(e.contains("is not valid"), "{e}");

        let out = daemon.store.read_derivation(&drv).unwrap().outputs["out"].clone();
        let out = c.print(&out.path.unwrap());
        c.ask(Op::QueryDerivationOutputs, &drv).unwrap();
        assert_eq!(c.strings(), [out.as_str()]);
        c.ask(Op::QueryDerivationOutputNames, &drv).unwrap();
        assert_eq!(c.strings(), ["out"]);
        c.ask(Op::QueryDerivationOutputMap, &drv).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 1);
        assert_eq!(c.r.read_string().unwrap(), "out");
        assert_eq!(c.r.read_string().unwrap(), out);
    }
}

#[test]
fn paths_a_cache_has() {
    let root = Root::new("cache");
    let (source, a, b, _) = daemon(&root);
    let url = format!("file://{}", root.0.join("cache").display());
    let cache = cranix_store::binary_cache::BinaryCache::open(&url).unwrap();
    let from = &source.store;
    cache.init_for_writing(&from.dir).unwrap();
    for p in [&a, &b] {
        let info = from.query_info(p).unwrap().unwrap();
        cache
            .add_path(&from.dir, &from.real_path(p), &info, &[], &[])
            .unwrap();
    }
    let mut store = Store::open(
        from.dir.clone(),
        root.0.join("other/store"),
        root.0.join("other/var"),
    )
    .unwrap();
    let mut settings = Settings::default();
    settings.set("substituters", &url).unwrap();
    store.set_substituters(Substituters::from_settings(&settings).unwrap());
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));

    let mut c = Client::new(&daemon, 37, true);
    let (pa, pb) = (c.print(&a), c.print(&b));
    c.ask(Op::HasSubstitutes, &b).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    c.call(Op::QuerySubstitutablePaths, |w| {
        w.write_strings([pa.as_str(), pb.as_str()]).unwrap();
    })
    .unwrap();
    assert_eq!(c.strings().len(), 2);
    let info = |c: &mut Client| {
        assert_eq!(c.r.read_string().unwrap(), "", "the deriver");
        assert_eq!(c.strings(), [pa.as_str()]);
        c.r.read_u64().unwrap();
        assert!(c.r.read_u64().unwrap() > 100);
    };
    c.ask(Op::QuerySubstitutablePathInfo, &b).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    info(&mut c);
    c.call(Op::QuerySubstitutablePathInfos, |w| {
        w.write_u64(1).unwrap();
        w.write_str(&pb).unwrap();
        w.write_str("").unwrap();
    })
    .unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    assert_eq!(c.r.read_string().unwrap(), pb);
    info(&mut c);
}

#[test]
fn data_is_added_with_each_method() {
    let root = Root::new("add");
    let (daemon, a, ..) = daemon(&root);
    let mut c = Client::new(&daemon, 37, false);
    let tree = root.0.join("tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("file"), "x".repeat(5000)).unwrap();
    let mut packed = Vec::new();
    nar::dump(&tree, &mut packed).unwrap();

    let flat = c.add("flat", "fixed:sha256", b"some text").unwrap();
    assert_eq!(std::fs::read(&flat).unwrap(), b"some text");
    let text = c.add("text", "text:sha256", b"some text").unwrap();
    assert_eq!(std::fs::read(&text).unwrap(), b"some text");
    assert_ne!(flat, text);
    for method in ["fixed:r:sha256", "fixed:r:sha1", "fixed:git:sha1"] {
        let p = c.add("tree", method, &packed).unwrap();
        assert_eq!(
            std::fs::read(PathBuf::from(p).join("file")).unwrap().len(),
            5000
        );
    }
    let wrong = [
        ("fixed:crc", "unknown hash algorithm 'crc'"),
        ("whole:sha256", "unsupported content-address method"),
    ];
    for (method, says) in wrong {
        let e = c.add("bad", method, b"").unwrap_err();
        assert!(e.contains(says), "{e}");
    }
    c.call(Op::AddTextToStore, |w| {
        w.write_str("text").unwrap();
        w.write_bytes(b"some text").unwrap();
        w.write_u64(0).unwrap();
    })
    .unwrap();
    assert_eq!(c.r.read_string().unwrap(), text);

    // A repair takes a trusted client.
    let e = c.call(Op::AddToStore, |w| {
        w.write_str("flat").unwrap();
        w.write_str("fixed:sha256").unwrap();
        w.write_u64(0).unwrap();
        w.write_u64(1).unwrap();
        framed(w, b"some text");
    });
    assert!(e.unwrap_err().contains("not privileged to repair"));
    c.ask(Op::IsValidPath, &a).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
}

#[test]
fn logs_are_added_by_trusted_clients() {
    let root = Root::new("logs");
    let (daemon, .., drv) = daemon(&root);
    for trusted in [false, true] {
        let mut c = Client::new(&daemon, 37, trusted);
        let p = c.print(&drv);
        let added = c.call(Op::AddBuildLog, |w| {
            w.write_str(&p).unwrap();
            framed(w, b"a line\n");
        });
        let log = std::fs::read(daemon.store.log_path(&drv));
        if trusted {
            added.unwrap();
            assert_eq!(c.r.read_u64().unwrap(), 1);
            assert_eq!(log.unwrap(), b"a line\n");
        } else {
            assert_eq!(added.unwrap_err(), "you are not privileged to add logs");
            assert!(log.is_err());
        }
        // The connection goes on.
        c.ask(Op::IsValidPath, &drv).unwrap();
        assert_eq!(c.r.read_u64().unwrap(), 1);
    }
}

#[test]
fn realisations_are_registered() {
    let root = Root::new("realisations");
    let (daemon, a, ..) = daemon(&root);
    let id = |n: &str| format!("sha256:{}!out", Hash::sha256(n.as_bytes()).to_base16());
    let register = |c: &mut Client, id: &str, path: &str| {
        let json = format!(
            "{{\"dependentRealisations\":{{}},\"id\":\"{id}\",\"outPath\":\"{path}\",\"signatures\":[]}}"
        );
        c.call(Op::RegisterDrvOutput, |w| w.write_str(&json).unwrap())
    };
    let mut c = Client::new(&daemon, 37, false);
    let e = register(&mut c, &id("one"), a.base_name());
    // What an old client calls the derivation does not name its path.
    assert!(e.is_err());
    let e = c.call(Op::QueryRealisation, |w| w.write_str("nonsense").unwrap());
    assert!(e.is_err());
}

#[test]
fn a_store_is_verified_and_optimised() {
    let root = Root::new("verify");
    let (daemon, a, ..) = daemon(&root);
    let mut c = Client::new(&daemon, 37, true);
    let verify = |c: &mut Client| {
        c.call(Op::VerifyStore, |w| {
            w.write_u64(1).unwrap();
            w.write_u64(0).unwrap();
        })
        .unwrap();
        c.r.read_u64().unwrap()
    };
    assert_eq!(verify(&mut c), 0);
    c.call(Op::OptimiseStore, |_| {}).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    let real = daemon.store.real_path(&a);
    let mut mode = std::fs::metadata(&real).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o644);
    std::fs::set_permissions(&real, mode).unwrap();
    std::fs::write(&real, "omega").unwrap();
    assert_eq!(verify(&mut c), 1);
    let mut c = Client::new(&daemon, 37, false);
    let e = c.call(Op::OptimiseStore, |_| {}).unwrap_err();
    assert!(e.contains("not privileged"), "{e}");
}

#[test]
fn clients_that_do_not_speak_the_protocol() {
    let root = Root::new("strangers");
    let (daemon, ..) = daemon(&root);
    let send = |words: &[u64]| {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        for w in words {
            ours.write_u64(*w).unwrap();
        }
        ours.shutdown(std::net::Shutdown::Write).unwrap();
        let w = theirs.try_clone().unwrap();
        daemon.serve(Box::new(theirs), Box::new(w), true)
    };
    let e = send(&[1]).unwrap_err();
    assert!(e.contains("protocol mismatch"), "{e}");
    let hello = [proto::WORKER_MAGIC_1, 1 << 8 | 37, 0, 0];
    let e = send(&[hello[0], 2 << 8 | 1]).unwrap_err();
    assert!(e.contains("unsupported client protocol version 2.1"), "{e}");
    let e = send(&[&hello[..], &[999]].concat()).unwrap_err();
    assert!(e.contains("invalid operation 999"), "{e}");
    let e = send(&[&hello[..], &[Op::ExportPath as u64]].concat()).unwrap_err();
    assert!(e.contains("is not supported"), "{e}");
    send(&hello).unwrap();
}

const REPAIR: u64 = 1;
const CHECK: u64 = 2;

/// Sends `op`, a build of `targets` in `mode`.
fn build(c: &mut Client, op: Op, targets: &[&str], mode: u64) -> Result<(), String> {
    c.call(op, |w| {
        w.write_strings(targets.iter().copied()).unwrap();
        w.write_u64(mode).unwrap();
    })
}

/// The results of `BuildPathsWithResults`: targets, statuses and errors.
fn results(c: &mut Client) -> Vec<(String, u64, String)> {
    let n = c.r.read_u64().unwrap();
    (0..n)
        .map(|_| {
            let target = c.r.read_string().unwrap();
            let status = c.r.read_u64().unwrap();
            let error = c.r.read_string().unwrap();
            for _ in 0..4 {
                c.r.read_u64().unwrap(); // times built, deterministic, start, stop
            }
            for _ in 0..2 {
                // The CPU times, if they were counted.
                if c.r.read_u64().unwrap() == 1 {
                    c.r.read_u64().unwrap();
                }
            }
            for _ in 0..c.r.read_u64().unwrap() {
                c.r.read_string().unwrap(); // output
                c.r.read_string().unwrap(); // realisation
            }
            (target, status, error)
        })
        .collect()
}

#[test]
fn builds_are_checked_and_repaired() {
    let root = Root::new("modes");
    let (daemon, a, _, drv) = daemon(&root);
    let mut c = Client::new(&daemon, 37, true);
    let (pa, pd) = (c.print(&a), c.print(&drv));
    let out = daemon.store.read_derivation(&drv).unwrap().outputs["out"].clone();
    let out = out.path.unwrap();
    let missing = format!("{}/{}-none", daemon.store.dir.as_str(), "0".repeat(32));
    let target = format!("{pd}!*");
    let real = daemon.store.real_path(&out);

    let e = build(&mut c, Op::BuildPaths, &[&target], CHECK).unwrap_err();
    assert!(e.contains("not valid"), "{e}");
    build(&mut c, Op::BuildPaths, &[&target, &pa], 0).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    assert_eq!(std::fs::read(&real).unwrap(), b"built\n");
    build(&mut c, Op::BuildPaths, &[&target], CHECK).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    let e = build(&mut c, Op::BuildPaths, &[&missing], 0).unwrap_err();
    assert!(e.contains(&missing), "{e}");

    build(
        &mut c,
        Op::BuildPathsWithResults,
        &[&target, &pa, &missing],
        0,
    )
    .unwrap();
    let r = results(&mut c);
    // Both are there already; nothing offers the last one.
    assert_eq!((r[0].1, r[1].1), (2, 2), "{r:?}");
    assert_eq!(
        (r[1].0.as_str(), r[2].0.as_str()),
        (pa.as_str(), missing.as_str())
    );
    assert!(r[2].1 > 2 && r[2].2.contains(&missing), "{r:?}");
    build(&mut c, Op::BuildPathsWithResults, &[&target, &pa], CHECK).unwrap();
    assert!(results(&mut c).iter().all(|r| r.1 <= 2));

    // What was damaged is built again.
    for op in [Op::BuildPaths, Op::BuildPathsWithResults] {
        let set = |mode| {
            let mode = std::os::unix::fs::PermissionsExt::from_mode(mode);
            std::fs::set_permissions(&real, mode).unwrap();
        };
        set(0o644);
        std::fs::write(&real, "broken").unwrap();
        set(0o444);
        build(&mut c, op, &[&target], REPAIR).unwrap();
        match op {
            Op::BuildPaths => assert_eq!(c.r.read_u64().unwrap(), 1),
            _ => assert!(results(&mut c)[0].1 <= 2),
        }
        assert_eq!(std::fs::read(&real).unwrap(), b"built\n");
    }

    let mut c = Client::new(&daemon, 37, false);
    let e = build(&mut c, Op::BuildPaths, &[&target], REPAIR).unwrap_err();
    assert!(e.contains("not in 'trusted-users'"), "{e}");
}

#[test]
fn a_rebuild_that_differs_is_an_error() {
    let root = Root::new("differs");
    let (daemon, ..) = daemon(&root);
    let count = root.0.join("count");
    let mut drv = Derivation {
        name: "changes".into(),
        platform: host_system(),
        builder: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            format!(
                "echo x >> {0}; while read -r l; do echo $l; done < {0} > $out",
                count.display()
            ),
        ],
        ..Default::default()
    };
    drv.outputs.insert("out".into(), Output::default());
    drv.env.insert("out".into(), "".into());
    let dir = daemon.store.dir.clone();
    drv.fill_output_paths(&dir, &mut |_| unreachable!())
        .unwrap();
    let text = drv.to_aterm(&dir);
    let p = daemon
        .store
        .add_text("changes.drv", text.as_bytes(), &BTreeSet::new());
    let mut c = Client::new(&daemon, 37, true);
    let target = format!("{}!out", c.print(&p.unwrap()));
    build(&mut c, Op::BuildPaths, &[&target], 0).unwrap();
    c.r.read_u64().unwrap();
    let e = build(&mut c, Op::BuildPaths, &[&target], CHECK).unwrap_err();
    assert!(e.contains("differ"), "{e}");
}

/// Sends `CollectGarbage` and returns the paths it names.
fn collect(c: &mut Client, action: u64, paths: &[&str], force: u64) -> Result<Vec<String>, String> {
    c.call(Op::CollectGarbage, |w| {
        w.write_u64(action).unwrap();
        w.write_strings(paths.iter().copied()).unwrap();
        w.write_u64(force).unwrap();
        w.write_u64(u64::MAX).unwrap();
        for _ in 0..3 {
            w.write_u64(0).unwrap();
        }
    })?;
    let mut paths = c.strings();
    c.r.read_u64().unwrap(); // bytes
    c.r.read_u64().unwrap();
    paths.sort();
    Ok(paths)
}

#[test]
fn collections_and_roots() {
    let root = Root::new("collect");
    let (daemon, a, b, drv) = daemon(&root);
    let mut c = Client::new(&daemon, 37, true);
    let (pa, pb, pd) = (c.print(&a), c.print(&b), c.print(&drv));
    let link = root.0.join("root");
    let link = link.to_str().unwrap();
    let add_root = |c: &mut Client, p: &str| {
        c.call(Op::AddPermRoot, |w| {
            w.write_str(p).unwrap();
            w.write_str(link).unwrap();
        })
    };
    // A link is replaced, and a file is not.
    for _ in 0..2 {
        add_root(&mut c, &pa).unwrap();
        assert_eq!(c.r.read_string().unwrap(), link);
    }
    let file = root.0.join("file");
    std::fs::write(&file, "").unwrap();
    let e = c.call(Op::AddPermRoot, |w| {
        w.write_str(&pa).unwrap();
        w.write_str(file.to_str().unwrap()).unwrap();
    });
    assert!(e.unwrap_err().contains("already exists"));

    c.ask(Op::AddTempRoot, &drv).unwrap();
    assert_eq!(c.r.read_u64().unwrap(), 1);
    c.call(Op::FindRoots, |_| {}).unwrap();
    let n = c.r.read_u64().unwrap();
    let roots: Vec<(String, String)> = (0..n)
        .map(|_| (c.r.read_string().unwrap(), c.r.read_string().unwrap()))
        .collect();
    assert!(roots.contains(&(link.into(), pa.clone())), "{roots:?}");
    assert!(
        roots
            .iter()
            .any(|(l, p)| l.starts_with("{temp") && *p == pd)
    );

    let mut live = vec![pa.clone(), pd.clone()];
    live.sort();
    assert_eq!(collect(&mut c, 0, &[], 0).unwrap(), live);
    assert_eq!(collect(&mut c, 1, &[], 0).unwrap(), [pb.as_str()]);
    assert!(collect(&mut c, 3, &[&pa], 0).is_err());
    let e = collect(&mut c, 3, &[&pb], 1).unwrap_err();
    assert!(e.contains("not allowed to ignore liveness"), "{e}");
    let e = collect(&mut c, 9, &[], 0).unwrap_err();
    assert!(e.contains("invalid garbage collector action"), "{e}");
    // Of the paths that are named, those that nothing needs go.
    assert!(collect(&mut c, 2, &[&pa], 0).unwrap().is_empty());
    assert_eq!(collect(&mut c, 2, &[&pa, &pb], 0).unwrap(), [pb.as_str()]);
    assert!(!daemon.store.is_valid(&b) && daemon.store.is_valid(&a));
}

#[test]
fn realisations_of_old_clients() {
    let root = Root::new("old-realisations");
    let (daemon, a, ..) = daemon(&root);
    let mut c = Client::new(&daemon, 30, true);
    let pa = c.print(&a);
    let id = format!("sha256:{}!out", Hash::sha256(b"x").to_base16());
    let e = c.call(Op::RegisterDrvOutput, |w| {
        w.write_str(&id).unwrap();
        w.write_str(&pa).unwrap();
    });
    assert!(e.is_err());
}

/// The daemon looks up who connects, and trusts whom its settings name.
#[test]
fn users_are_trusted_by_name_and_group() {
    let id = |arg: &str| {
        let o = std::process::Command::new("id").arg(arg).output().unwrap();
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };
    let user = id("-un");
    let group = format!("@{}", id("-gn"));
    let root = Root::new("users");
    let cases = [
        (vec![user], true),
        (vec![group], true),
        (vec!["*".into()], true),
        (
            vec!["nobody-of-this-name".into(), "@no-such-group".into()],
            false,
        ),
        (vec!["@daemon".into()], false),
        (vec![], false),
    ];
    for (i, (users, trusted)) in cases.into_iter().enumerate() {
        let store = Store::open_at(&root.0.join("store")).unwrap();
        let config = DaemonConfig {
            trusted_users: users.clone(),
            trust_own_user: false,
            ..Default::default()
        };
        let daemon = Arc::new(Daemon::new(store, config));
        let sock = root.0.join(format!("s{i}"));
        let at = sock.clone();
        std::thread::spawn(move || daemon.serve_socket(&at));
        let url = format!("unix://{}", sock.display());
        let uri = cranix_daemon::client::StoreUri::parse(&url).unwrap();
        let c = (0..500).find_map(|_| {
            std::thread::sleep(std::time::Duration::from_millis(10));
            cranix_daemon::client::Connection::open(&uri).ok()
        });
        assert_eq!(
            c.expect("the daemon answers").trusted,
            Some(trusted),
            "{users:?}"
        );
    }
}

/// The answer of `nix-store --serve` for a client of 2.7 that sends
/// `request`, and how the conversation ended.
fn serve(store: &Arc<Store>, write: bool, request: &[u8]) -> (Vec<u8>, Result<(), String>) {
    let mut sent = Vec::new();
    sent.write_u64(cranix_daemon::serve::SERVE_MAGIC_1).unwrap();
    sent.write_u64(2 << 8 | 7).unwrap();
    sent.extend(request);
    let mut answer = Vec::new();
    let opts = cranix_store::build::BuildOptions::default();
    let end = cranix_daemon::serve::serve(store, &sent[..], &mut answer, write, &opts);
    (answer.split_off(answer.len().min(16)), end)
}

#[test]
fn paths_are_exported_and_imported_by_serve() {
    let root = Root::new("serve-export");
    let (_, a, b, drv) = daemon(&root);
    let source = &Arc::new(Store::open_at(&root.0.join("store")).unwrap());
    let print = |p: &StorePath| source.dir.print(p);
    let to = root.0.join("to");
    let target =
        Arc::new(Store::open(source.dir.clone(), to.join("store"), to.join("var")).unwrap());
    let request = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut v = Vec::new();
        f(&mut v);
        v
    };
    let export = |p: &StorePath| {
        let ask = request(&|w| {
            w.write_u64(5).unwrap();
            w.write_u64(0).unwrap();
            w.write_strings([print(p).as_str()]).unwrap();
        });
        let (stream, end) = serve(source, false, &ask);
        end.unwrap();
        stream
    };
    for p in [&a, &b] {
        let stream = export(p);
        let mut ask = request(&|w| w.write_u64(4).unwrap());
        ask.extend(&stream);
        let (_, end) = serve(&target, false, &ask);
        assert!(end.unwrap_err().contains("not allowed without --write"));
        let (answer, end) = serve(&target, true, &ask);
        end.unwrap();
        assert_eq!(answer, 1u64.to_le_bytes());
        assert_eq!(
            std::fs::read(target.real_path(p)).unwrap(),
            std::fs::read(source.real_path(p)).unwrap()
        );
    }
    assert_eq!(
        target.query_info(&b).unwrap().unwrap().references,
        [a.clone()].into()
    );

    // Streams that are damaged.
    let mut bad = request(&|w| {
        w.write_u64(4).unwrap();
        w.write_u64(7).unwrap();
    });
    let (_, end) = serve(&target, true, &bad);
    assert!(end.unwrap_err().contains("invalid export stream marker 7"));
    bad = request(&|w| w.write_u64(4).unwrap());
    let mut stream = export(&a);
    let magic = 0x4558_494e_u64.to_le_bytes();
    let at = stream.windows(8).position(|w| w == magic).unwrap();
    stream[at] ^= 1;
    bad.extend(stream);
    let (_, end) = serve(&target, true, &bad);
    assert!(end.unwrap_err().contains("lacks its magic number"));

    // What a store that lacks a path says.
    let missing = format!("{}/{}-none", source.dir.as_str(), "0".repeat(32));
    for command in [3, 5] {
        let ask = request(&|w| {
            w.write_u64(command).unwrap();
            if command == 5 {
                w.write_u64(0).unwrap();
                w.write_u64(1).unwrap();
            }
            w.write_str(&missing).unwrap();
        });
        let (_, end) = serve(source, false, &ask);
        assert!(end.unwrap_err().contains("is not valid"));
    }
    let (_, end) = serve(source, true, &99u64.to_le_bytes());
    assert!(end.unwrap_err().contains("unknown serve command 99"));

    // Builds: a path that is missing, then a derivation.
    for (target, status) in [(missing.clone(), 1), (print(&drv), 0)] {
        let ask = request(&|w| {
            w.write_u64(6).unwrap();
            w.write_strings([target.as_str()]).unwrap();
            for _ in 0..6 {
                w.write_u64(0).unwrap();
            }
        });
        let (answer, end) = serve(source, true, &ask);
        end.unwrap();
        assert_eq!(answer[..8], u64::to_le_bytes(status), "{target}");
    }
    // The closure of a derivation with its outputs.
    let ask = request(&|w| {
        w.write_u64(7).unwrap();
        w.write_u64(1).unwrap();
        w.write_strings([print(&drv).as_str()]).unwrap();
    });
    let (answer, end) = serve(source, false, &ask);
    end.unwrap();
    assert_eq!((&answer[..]).read_strings().unwrap().len(), 2);
    let ask = request(&|w| {
        w.write_u64(1).unwrap();
        w.write_u64(0).unwrap();
        w.write_u64(1).unwrap();
        w.write_strings([print(&a).as_str(), &missing]).unwrap();
    });
    let (answer, end) = serve(source, true, &ask);
    end.unwrap();
    assert_eq!((&answer[..]).read_strings().unwrap(), [print(&a)]);
}
