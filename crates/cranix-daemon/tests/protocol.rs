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
                other => panic!("unexpected message {other:x}"),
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
