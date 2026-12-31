//! Client and daemon talking to each other in-process.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use cranix_core::signing::SecretKey;
use cranix_core::{Derivation, FileIngestion, Hash, Output, StoreDir, StorePath, nar};
use cranix_daemon::client::{ClientOptions, Connection};
use cranix_daemon::machines;
use cranix_daemon::proto::{BuildStatus, DerivedPath};
use cranix_daemon::remote_build::RemoteBuilders;
use cranix_daemon::server::{Daemon, DaemonConfig};
use cranix_store::binary_cache::BinaryCache;
use cranix_store::build::{BuildOptions, host_system};
use cranix_store::settings::Settings;
use cranix_store::substitute::Substituters;
use cranix_store::upload::UploadTarget;
use cranix_store::{PathInfo, Store};

fn scratch(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("cranix-daemon-test-{name}-{}", std::process::id()));
    let _ = std::process::Command::new("chmod")
        .arg("-R")
        .arg("u+w")
        .arg(&p)
        .status();
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p.canonicalize().unwrap()
}

fn connect(d: &Arc<Daemon>, trusted: bool) -> Connection {
    let (a, b) = UnixStream::pair().unwrap();
    let sd: StoreDir = d.store.dir.clone();
    let d = Arc::clone(d);
    let b2 = b.try_clone().unwrap();
    std::thread::spawn(move || d.serve(Box::new(b), Box::new(b2), trusted));
    let a2 = a.try_clone().unwrap();
    Connection::from_streams(Box::new(a), Box::new(a2), sd).unwrap()
}

fn nar_of(s: &Store) -> impl Fn(&PathInfo, &mut dyn Write) -> std::io::Result<()> + Sync + '_ {
    move |i, w| nar::dump(&s.real_path(&i.path), w)
}

#[test]
fn copy_query_and_temp_roots() {
    let root = scratch("copy");
    let src = Store::open_at(&root.join("src")).unwrap();
    let sd = src.dir.clone();
    let dst = Store::open(sd.clone(), root.join("dst/store"), root.join("dst/var")).unwrap();
    let daemon = Arc::new(Daemon::new(dst, DaemonConfig::default()));

    let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let b = src
        .add_text(
            "b",
            format!("refers to {}", sd.print(&a)).as_bytes(),
            &[a.clone()].into(),
        )
        .unwrap();
    std::fs::create_dir_all(root.join("tree/sub")).unwrap();
    std::fs::write(root.join("tree/sub/f"), "x").unwrap();
    let t = src
        .add_path(
            &root.join("tree"),
            "tree",
            cranix_core::FileIngestion::Recursive,
            None,
        )
        .unwrap();

    let mut c = connect(&daemon, true);
    let v = c.version;
    assert_eq!(v & 0xffff, cranix_daemon::proto::PROTOCOL_VERSION);
    // Nix 2.35's features: the daemon has no recursive Nix to skip
    // `SetOptions` for.
    use cranix_daemon::proto::{
        self, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS, FEATURE_DISABLE_SET_OPTIONS,
        FEATURE_REALISATION_WITH_PATH,
    };
    assert!(proto::has(v, FEATURE_REALISATION_WITH_PATH));
    assert!(proto::has(v, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS));
    assert!(!proto::has(v, FEATURE_DISABLE_SET_OPTIONS));
    assert_eq!(c.trusted, Some(true));
    c.set_options(&Default::default()).unwrap();
    let all: BTreeSet<StorePath> = [a.clone(), b.clone(), t.clone()].into();
    assert!(c.query_valid_paths(&all).unwrap().is_empty());

    let order = src.topo_sort(&all).unwrap();
    assert!(order.iter().position(|p| *p == a) < order.iter().position(|p| *p == b));
    src.add_signatures(&a, &["test-1:c2ln".into()]).unwrap();
    let infos = src.infos_to_send(&all).unwrap();
    c.add_multiple_to_store(&infos, &nar_of(&src), true)
        .unwrap();
    assert_eq!(c.query_valid_paths(&all).unwrap(), all);
    for info in &infos {
        assert_eq!(
            c.query_registered(&info.0.path).unwrap().as_ref(),
            Some(info)
        );
        let i = &info.0;
        let mut got = Vec::new();
        c.nar_from_path(&i.path, &mut got).unwrap();
        let mut want = Vec::new();
        nar::dump(&src.real_path(&i.path), &mut want).unwrap();
        assert_eq!(got, want);
    }
    assert_eq!(c.query_referrers(&a).unwrap(), [b.clone()].into());
    assert_eq!(c.query_all_valid_paths().unwrap(), all);
    // What the store recorded of a path reaches the client.
    let sig = src.query_registered(&a).unwrap();
    assert_eq!(sig.sigs, ["test-1:c2ln"]);
    assert!(!sig.ultimate);
    assert!(sig.time > 0);
    assert_eq!(c.query_registered(&a).unwrap().unwrap().1, sig);
    let missing = StorePath::from_base_name("00000000000000000000000000000000-nope").unwrap();
    assert_eq!(c.query_path_info(&missing).unwrap(), None);
    assert!(
        c.ensure_path(&missing)
            .unwrap_err()
            .contains("does not exist and cannot be created")
    );

    // The first connection's temporary roots keep its paths alive.
    let mut gc = connect(&daemon, true);
    let (deleted, _) = gc.collect_garbage(2, &BTreeSet::new(), u64::MAX).unwrap();
    assert!(deleted.is_empty(), "deleted {deleted:?}");
    assert!(
        gc.find_roots()
            .unwrap()
            .iter()
            .any(|(l, p)| l.starts_with("{temp:") && *p == b)
    );
    drop(c);
    // The daemon drops a connection's roots once it has seen it close.
    let mut deleted = Vec::new();
    for _ in 0..100 {
        deleted = gc.collect_garbage(2, &BTreeSet::new(), u64::MAX).unwrap().0;
        if !deleted.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(deleted.len(), 3);
    assert!(!daemon.store.is_valid(&b));
}

#[test]
fn derivers_are_the_derivations_with_the_output() {
    let store = Store::open_at(&scratch("derivers")).unwrap();
    let drv = write_drv(&store, "derived", "", &[]);
    let outputs = store.read_derivation(&drv).unwrap().outputs;
    let out = outputs["out"].path.clone().unwrap();
    let mut c = connect(&Arc::new(Daemon::new(store, DaemonConfig::default())), true);
    assert_eq!(c.query_valid_derivers(&out).unwrap(), [drv.clone()].into());
    assert!(c.query_valid_derivers(&drv).unwrap().is_empty());
}

/// An input-addressed path needs the signature of a trusted key, unless a
/// trusted client asks to skip the check or `require-sigs` is off.
#[test]
fn added_paths_need_signatures() {
    let root = scratch("signed");
    let src = Store::open_at(&root.join("src")).unwrap();
    let key = SecretKey::generate("test-1").unwrap();
    let mut info = {
        let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
        src.query_info(&a).unwrap().unwrap()
    };
    let mut nar_bytes = Vec::new();
    nar::dump(&src.real_path(&info.path), &mut nar_bytes).unwrap();
    info.path = StorePath::from_base_name(&format!("{}-a", "1".repeat(32))).unwrap();
    info.ca = None;
    let fp = cranix_core::signing::fingerprint(
        &src.dir,
        &info.path,
        &info.nar_hash,
        info.nar_size,
        &info.references,
    );
    let signed = cranix_store::Registered {
        time: 7,
        ultimate: true,
        sigs: vec![key.sign(fp.unwrap().as_bytes())],
    };
    let unsigned = cranix_store::Registered {
        sigs: Vec::new(),
        ..signed.clone()
    };
    // The registration of the added path, or the error.
    let add = |n: u32, trusted: bool, check: bool, require: bool, reg, multiple: bool| {
        let dst = Store::open(
            src.dir.clone(),
            root.join(format!("{n}/store")),
            root.join(format!("{n}/var")),
        )
        .unwrap();
        let mut config = DaemonConfig::default();
        config.settings.require_sigs = require;
        config.settings.trusted_public_keys = vec![key.to_public().to_string()];
        let daemon = Arc::new(Daemon::new(dst, config));
        let mut c = connect(&daemon, trusted);
        let r = if multiple {
            let nar_of = |_: &PathInfo, w: &mut dyn Write| w.write_all(&nar_bytes);
            c.add_multiple_to_store(&[(info.clone(), Clone::clone(reg))], &nar_of, check)
        } else {
            c.add_to_store_nar(&info, reg, &mut &nar_bytes[..], check)
        };
        r.map(|()| daemon.store.query_registered(&info.path).unwrap())
    };
    let other = |r: &cranix_store::Registered| cranix_store::Registered {
        ultimate: false,
        ..r.clone()
    };
    assert_eq!(
        add(1, false, true, true, &signed, false).unwrap(),
        other(&signed)
    );
    assert_eq!(
        add(2, false, false, true, &signed, true).unwrap(),
        other(&signed)
    );
    assert_eq!(add(3, true, true, true, &signed, false).unwrap(), signed);
    assert_eq!(
        add(4, true, false, true, &unsigned, true).unwrap(),
        other(&unsigned)
    );
    assert_eq!(
        add(5, false, true, false, &unsigned, false).unwrap(),
        other(&unsigned)
    );
    for (n, trusted, check) in [(6, false, false), (7, false, true), (8, true, true)] {
        for multiple in [false, true] {
            let e = add(n, trusted, check, true, &unsigned, multiple).unwrap_err();
            assert!(e.contains("lacks a signature by a trusted key"), "{e}");
        }
    }
}

/// What an untrusted client adds has to be what its path says: contents
/// are not read through links, derivations name their own outputs, and
/// nothing is recorded that Nix could not read back.
#[test]
fn untrusted_clients_cannot_forge_paths() {
    let root = scratch("forge");
    let daemon = Arc::new(Daemon::new(
        Store::open_at(&root.join("s")).unwrap(),
        DaemonConfig::default(),
    ));
    let sd = daemon.store.dir.clone();
    let mut c = connect(&daemon, false);
    let none = cranix_store::Registered::default;
    let text = |name: &str, data: &[u8]| {
        let h = Hash::sha256(data);
        let mut bytes = Vec::new();
        nar::dump_bytes(data, false, &mut bytes).unwrap();
        let info = PathInfo {
            path: sd.make_text_path(name, &h, &BTreeSet::new()).unwrap(),
            nar_hash: Hash::sha256(&bytes),
            nar_size: bytes.len() as u64,
            references: BTreeSet::new(),
            deriver: None,
            ca: Some(format!("text:sha256:{}", h.to_nix32())),
        };
        (info, bytes)
    };

    // A derivation that claims the path of something else.
    let mut victim = Derivation {
        name: "victim".into(),
        platform: "x".into(),
        builder: "/bin/sh".into(),
        outputs: [("out".to_string(), Output::default())].into(),
        ..Derivation::default()
    };
    victim
        .fill_output_paths(&sd, &mut |_| unreachable!())
        .unwrap();
    let mut forged = victim.clone();
    forged.args = vec!["-c".into(), "echo forged > $out".into()];
    let (info, bytes) = text("victim.drv", forged.to_aterm(&sd).as_bytes());
    for i in 0..3 {
        let e = match i {
            0 => c.add_to_store_nar(&info, &none(), &mut &bytes[..], true),
            1 => {
                let nar_of = |_: &PathInfo, w: &mut dyn Write| w.write_all(&bytes);
                c.add_multiple_to_store(&[(info.clone(), none())], &nar_of, true)
            }
            // A trusted client is told as well.
            _ => connect(&daemon, true).add_to_store_nar(&info, &none(), &mut &bytes[..], false),
        }
        .unwrap_err();
        assert!(e.contains("incorrect output"), "{e}");
        assert!(!daemon.store.is_valid(&info.path));
        assert!(!daemon.store.real_path(&info.path).exists());
    }
    let (info, bytes) = text("victim.drv", victim.to_aterm(&sd).as_bytes());
    c.add_to_store_nar(&info, &none(), &mut &bytes[..], true)
        .unwrap();

    // A link to a file with the right contents.
    let target = root.join("target");
    std::fs::write(&target, "good").unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let mut linked = Vec::new();
    nar::dump(&link, &mut linked).unwrap();
    let h = Hash::sha256(b"good");
    let flat = sd
        .make_fixed_output_path(FileIngestion::Flat, &h, "linked", &BTreeSet::new(), false)
        .unwrap();
    let (as_text, _) = text("linked", b"good");
    for (path, ca) in [
        (flat, format!("fixed:sha256:{}", h.to_nix32())),
        (as_text.path.clone(), as_text.ca.clone().unwrap()),
    ] {
        let info = PathInfo {
            path,
            nar_hash: Hash::sha256(&linked),
            nar_size: linked.len() as u64,
            ca: Some(ca),
            ..as_text.clone()
        };
        let e = c
            .add_to_store_nar(&info, &none(), &mut &linked[..], true)
            .unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
        assert!(!daemon.store.real_path(&info.path).is_symlink());
    }

    // Signatures, times and content addresses Nix cannot read, and bytes
    // after the end of the NAR.
    let (info, bytes) = text("plain", b"plain");
    let with = |f: &dyn Fn(&mut PathInfo, &mut cranix_store::Registered)| {
        let (mut i, mut r) = (info.clone(), none());
        f(&mut i, &mut r);
        (i, r)
    };
    let mut longer = bytes.clone();
    longer.extend_from_slice(&[0; 8]);
    let sri = format!("text:{}", Hash::sha256(b"plain").to_sri());
    for ((i, r), data, want) in [
        (
            with(&|_, r| r.sigs = vec!["nonsense".into()]),
            &bytes,
            "corrupt",
        ),
        (
            with(&|_, r| r.sigs = vec!["a b:AAAA".into()]),
            &bytes,
            "corrupt",
        ),
        (with(&|_, r| r.time = 1 << 63), &bytes, "registration time"),
        (with(&|i, _| i.ca = Some(sri.clone())), &bytes, "path"),
        (
            with(&|i, _| {
                i.nar_hash = Hash::sha256(&longer);
                i.nar_size = longer.len() as u64;
            }),
            &longer,
            "follow the NAR",
        ),
    ] {
        let e = c
            .add_to_store_nar(&i, &r, &mut &data[..], true)
            .unwrap_err();
        assert!(e.contains(want), "{e}");
        assert!(!daemon.store.is_valid(&info.path));
    }
    c.add_to_store_nar(&info, &none(), &mut &bytes[..], true)
        .unwrap();
}

/// A content-addressed path that refers to itself is checked with its own
/// name left out.
#[test]
fn paths_that_refer_to_themselves_can_be_added() {
    let root = scratch("self-ref");
    let src = Store::open_at(&root.join("src")).unwrap();
    // A derivation whose floating output holds its own path.
    let mut d = Derivation {
        name: "me".into(),
        platform: host_system(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), "echo me $out > $out".into()],
        outputs: [(
            "out".to_string(),
            Output {
                hash_algo: "r:sha256".into(),
                ..Output::default()
            },
        )]
        .into(),
        ..Derivation::default()
    };
    d.fill_output_paths(&src.dir, &mut |_| unreachable!())
        .unwrap();
    let drv = src
        .add_text("me.drv", d.to_aterm(&src.dir).as_bytes(), &BTreeSet::new())
        .unwrap();
    let built = src
        .realise(
            std::slice::from_ref(&drv),
            &BuildOptions {
                ca_derivations: true,
                ..Default::default()
            },
        )
        .unwrap();
    let me = built[&drv]["out"].clone();
    let info = src.query_info(&me).unwrap().unwrap();
    assert!(info.references.contains(&me));
    let mut bytes = Vec::new();
    nar::dump(&src.real_path(&me), &mut bytes).unwrap();
    let dst = Store::open(src.dir.clone(), root.join("d/store"), root.join("d/var")).unwrap();
    let daemon = Arc::new(Daemon::new(dst, DaemonConfig::default()));
    connect(&daemon, false)
        .add_to_store_nar(
            &info,
            &cranix_store::Registered::default(),
            &mut &bytes[..],
            true,
        )
        .unwrap();
    assert!(daemon.store.is_valid(&me));
}

#[test]
fn untrusted_clients_need_content_addresses() {
    let root = scratch("untrusted");
    let src = Store::open_at(&root.join("src")).unwrap();
    let dst = Store::open(
        src.dir.clone(),
        root.join("dst/store"),
        root.join("dst/var"),
    )
    .unwrap();
    let daemon = Arc::new(Daemon::new(dst, DaemonConfig::default()));
    let mut c = connect(&daemon, false);
    assert_eq!(c.trusted, Some(false));

    let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let mut info = src.query_info(&a).unwrap().unwrap();
    let reg = cranix_store::Registered::default();
    // A content-addressed path is accepted from anyone.
    c.add_multiple_to_store(&[(info.clone(), reg.clone())], &nar_of(&src), true)
        .unwrap();
    assert!(daemon.store.is_valid(&a));

    // The same contents claimed as an input-addressed path are not.
    info.path = StorePath::from_base_name(&format!("{}-a", "1".repeat(32))).unwrap();
    info.ca = None;
    let nar_bytes = {
        let mut v = Vec::new();
        nar::dump(&src.real_path(&a), &mut v).unwrap();
        v
    };
    let e = c
        .add_to_store_nar(&info, &reg, &mut &nar_bytes[..], true)
        .unwrap_err();
    assert!(e.contains("lacks a signature"), "{e}");
    // A content address that does not give the path counts for nothing.
    info.ca = src.query_info(&a).unwrap().unwrap().ca;
    let e = c
        .add_to_store_nar(&info, &reg, &mut &nar_bytes[..], true)
        .unwrap_err();
    assert!(e.contains("lacks a signature"), "{e}");
    assert!(!daemon.store.is_valid(&info.path));
    // One that gives the path has to match the contents.
    let beta = Hash::sha256(b"beta");
    info.path = src
        .dir
        .make_text_path("a", &beta, &info.references)
        .unwrap();
    info.ca = Some(format!("text:sha256:{}", beta.to_nix32()));
    let e = c
        .add_to_store_nar(&info, &reg, &mut &nar_bytes[..], true)
        .unwrap_err();
    assert!(e.contains("does not match"), "{e}");
    assert!(!daemon.store.is_valid(&info.path));
    assert!(!daemon.store.real_path(&info.path).exists());
    // The connection is still usable after errors.
    assert!(c.is_valid_path(&a).unwrap());

    // Building a derivation the client names needs no trust: Nix asks for
    // it with `BuildPaths`, as the NixOS VM test's unprivileged user does,
    // and checks the client's claims itself. Only a derivation the client
    // wrote, sent with `BuildDerivation`, needs a trusted one.
    let root = scratch("ia-build");
    let building = Store::open_at(&root.join("s")).unwrap();
    let drv = write_drv(&building, "ia", "echo built > $out", &[]);
    let out = building.read_derivation(&drv).unwrap().outputs["out"]
        .path
        .clone()
        .unwrap();
    let daemon = Arc::new(Daemon::new(building, DaemonConfig::default()));
    let mut c = connect(&daemon, false);
    let res = c
        .build_paths_with_results(&[DerivedPath::Built {
            drv: drv.clone(),
            outputs: None,
        }])
        .unwrap();
    assert!(res[0].1.status.success(), "{}", res[0].1.error_msg);
    assert_eq!(
        std::fs::read_to_string(daemon.store.real_path(&out)).unwrap(),
        "built\n"
    );
    let d = daemon.store.read_derivation(&drv).unwrap();
    let e = c.build_derivation(&drv, &d).unwrap_err();
    assert!(e.contains("not privileged to build input-addressed"), "{e}");
}

#[test]
fn untrusted_clients_cannot_create_perm_roots() {
    let root = scratch("permroot");
    let store = Store::open_at(&root.join("s")).unwrap();
    let a = store.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let link = root.join("elsewhere");
    let mut c = connect(&daemon, false);
    let e = c.add_perm_root(&a, link.to_str().unwrap()).unwrap_err();
    assert!(e.contains("not privileged"), "{e}");
    assert!(std::fs::symlink_metadata(&link).is_err());
    let mut c = connect(&daemon, true);
    assert_eq!(
        c.add_perm_root(&a, link.to_str().unwrap()).unwrap(),
        link.to_str().unwrap()
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// `local?root=DIR` is Nix's chroot store: the local store whose objects
/// are below `DIR` and whose database is Nix's below `DIR`, as `store
/// load-db` creates it when the installer registers a closure.
#[test]
fn a_chroot_store_is_the_local_store_below_the_root() {
    use std::process::Command;
    let root = scratch("chroot-store");
    // The binary of this workspace, as the installer runs it.
    let Some(cranix) = std::env::current_exe()
        .ok()
        .and_then(|e| {
            e.parent()
                .and_then(|d| d.parent())
                .map(|d| d.join("cranix"))
        })
        .filter(|c| c.exists())
    else {
        eprintln!("skipped: the cranix binary is not built");
        return;
    };
    let store_arg = format!("local?root={}", root.display());
    let run = |args: &[&str]| {
        let o = Command::new(&cranix)
            .args(["--store", store_arg.as_str()])
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    };

    // What is added is below the root and registered in the database Nix
    // keeps there; the following commands, given the path of the target
    // system, find it valid.
    std::fs::write(root.join("hello"), "hello\n").unwrap();
    let added = run(&["store", "add", root.join("hello").to_str().unwrap()]);
    let under = root.join(&added[1..]);
    assert!(under.exists(), "{added} is not below the root");
    let info = run(&["store", "path-info", "-s", &added]);
    assert!(info.contains("\t        120"), "{info}");
    let info = run(&["store", "path-info", "-s", under.to_str().unwrap()]);
    assert!(info.contains("\t        120"), "{info}");

    // The host's store has no such path.
    let o = Command::new(&cranix)
        .args(["--store", "local", "store", "path-info", &added])
        .output()
        .unwrap();
    assert!(!o.status.success() || !Path::new(&added).exists());
}

/// An untrusted client's indirect root to `/` or to the working directory
/// leaves later collections and root listings fast; they walked the whole
/// tree below it (fuzz target `daemon_server` timed out).
#[test]
fn indirect_roots_to_directories_do_not_slow_collections() {
    let root = scratch("indirect-dir");
    let store = Store::open_at(&root.join("s")).unwrap();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let mut c = connect(&daemon, false);
    c.add_indirect_root("/").unwrap();
    c.add_indirect_root(".").unwrap();
    let start = std::time::Instant::now();
    c.find_roots().unwrap();
    c.collect_garbage(2, &BTreeSet::new(), u64::MAX).unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}

#[test]
fn deleting_dead_specific_paths_keeps_live_ones() {
    let root = scratch("delete-dead");
    let store = Store::open_at(&root.join("s")).unwrap();
    let dead = store.add_text("dead", b"dead", &BTreeSet::new()).unwrap();
    let live = store.add_text("live", b"live", &BTreeSet::new()).unwrap();
    let other = store.add_text("other", b"other", &BTreeSet::new()).unwrap();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let mut holder = connect(&daemon, true);
    holder.add_temp_root(&live).unwrap();
    let mut c = connect(&daemon, true);
    let (deleted, _) = c
        .collect_garbage(2, &[dead.clone(), live.clone()].into(), u64::MAX)
        .unwrap();
    assert_eq!(deleted, [daemon.store.dir.print(&dead)]);
    assert!(daemon.store.is_valid(&live));
    // Paths outside the given set stay, dead or not.
    assert!(daemon.store.is_valid(&other));
}

/// A connection whose daemon messages are collected in the returned list.
fn connect_logged(
    d: &Arc<Daemon>,
    trusted: bool,
) -> (Connection, Arc<std::sync::Mutex<Vec<String>>>) {
    let mut c = connect(d, trusted);
    let msgs = Arc::new(std::sync::Mutex::new(Vec::new()));
    let m = Arc::clone(&msgs);
    c.log.sink = Some(Arc::new(move |l: &str| {
        m.lock().unwrap().push(l.to_string())
    }));
    (c, msgs)
}

#[test]
fn untrusted_clients_cannot_override_privileged_settings() {
    let root = scratch("settings");
    let store = Store::open_at(&root.join("s")).unwrap();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let opts = cranix_daemon::client::ClientOptions {
        overrides: [
            ("sandbox", "false"),
            ("substituters", "https://cache.example.org"),
            ("extra-substituters", "https://cache.example.org"),
            ("trusted-public-keys", "evil:AAAA"),
            ("require-sigs", "false"),
            ("build-users-group", ""),
            ("timeout", "5"),
            ("builders", ""),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .to_vec(),
        ..Default::default()
    };
    let (mut c, msgs) = connect_logged(&daemon, false);
    c.set_options(&opts).unwrap();
    let msgs = msgs.lock().unwrap().join("\n");
    for k in [
        "sandbox",
        "extra-substituters",
        "trusted-public-keys",
        "require-sigs",
        "build-users-group",
    ] {
        assert!(
            msgs.contains(&format!(
                "ignoring the client-specified setting '{k}', because it is a restricted setting"
            )),
            "{k}: {msgs}"
        );
    }
    assert!(
        msgs.contains("ignoring untrusted substituter 'https://cache.example.org', you are not a trusted user.\nRun `man nix.conf` for more information on the `substituters` configuration option."),
        "{msgs}"
    );
    assert!(
        !msgs.contains("'timeout'") && !msgs.contains("'builders'"),
        "{msgs}"
    );

    // Even after asking for no sandbox, an untrusted client cannot build an
    // input-addressed derivation.
    let drv = write_drv(&daemon.store, "ia", "echo > $out", &[]);
    let d = daemon.store.read_derivation(&drv).unwrap();
    let e = c.build_derivation(&drv, &d).unwrap_err();
    assert!(e.contains("not privileged to build input-addressed"), "{e}");

    // A trusted client is not warned.
    let (mut c, msgs) = connect_logged(&daemon, true);
    c.set_options(&opts).unwrap();
    assert!(msgs.lock().unwrap().is_empty());
}

#[test]
fn untrusted_clients_choose_from_trusted_substituters() {
    let root = scratch("trusted-subst");
    let src = Store::open_at(&root.join("src")).unwrap();
    let sd = src.dir.clone();
    let key = SecretKey::from_seed("test-1", &[7; 32]);
    let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let server = cache_server::CacheServer::start(&root.join("cache"));
    let cache = BinaryCache::open(&server.url).unwrap();
    cache.init_for_writing(&sd).unwrap();
    cache
        .add_path(
            &sd,
            &src.real_path(&a),
            &src.query_info(&a).unwrap().unwrap(),
            &[],
            &[key.clone().signer()],
        )
        .unwrap();

    let dst = Store::open(sd.clone(), root.join("dst/store"), root.join("dst/var")).unwrap();
    let mut settings = Settings::default();
    settings.set("substituters", "").unwrap();
    // Listed with a trailing slash, which a client may leave out.
    settings
        .set("trusted-substituters", &format!("{}/", server.url))
        .unwrap();
    settings
        .set("trusted-public-keys", &key.to_public().to_string())
        .unwrap();
    settings.set("narinfo-cache-negative-ttl", "0").unwrap();
    let config = DaemonConfig {
        settings,
        ..DaemonConfig::default()
    };
    let daemon = Arc::new(Daemon::new(dst, config));

    // The trusted substituters are not used unless a client asks.
    let mut c = connect(&daemon, false);
    c.set_options(&Default::default()).unwrap();
    let e = c.ensure_path(&a).unwrap_err();
    assert!(e.contains("does not exist and cannot be created"), "{e}");

    let opts = |k: &str, v: String| ClientOptions {
        overrides: vec![(k.to_string(), v)],
        ..Default::default()
    };
    // As in Nix, `extra-substituters` is a restricted setting for
    // untrusted clients, whatever caches it names.
    let (mut c, msgs) = connect_logged(&daemon, false);
    c.set_options(&opts("extra-substituters", server.url.clone()))
        .unwrap();
    let msgs = msgs.lock().unwrap().join("\n");
    assert!(
        msgs.contains("ignoring the client-specified setting 'extra-substituters', because it is a restricted setting and you are not a trusted user"),
        "{msgs}"
    );
    let e = c.ensure_path(&a).unwrap_err();
    assert!(e.contains("does not exist and cannot be created"), "{e}");

    let (mut c, msgs) = connect_logged(&daemon, false);
    c.set_options(&opts(
        "substituters",
        format!("https://evil.example {}", server.url),
    ))
    .unwrap();
    let msgs = msgs.lock().unwrap().join("\n");
    assert!(
        msgs.contains(
            "ignoring untrusted substituter 'https://evil.example', you are not a trusted user."
        ),
        "{msgs}"
    );
    assert!(!msgs.contains(&server.url), "{msgs}");
    c.ensure_path(&a).unwrap();
    assert!(daemon.store.is_valid(&a));
}

/// The info of `p` without its content address, so that substituting it
/// needs a signature.
fn unaddressed(store: &Store, p: &StorePath) -> PathInfo {
    PathInfo {
        ca: None,
        ..store.query_info(p).unwrap().unwrap()
    }
}

#[test]
fn trusted_clients_set_any_substituters() {
    let root = scratch("trusted-client-subst");
    let src = Store::open_at(&root.join("src")).unwrap();
    let sd = src.dir.clone();
    let key = SecretKey::from_seed("test-1", &[7; 32]);
    let other = SecretKey::from_seed("test-2", &[9; 32]);
    let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let b = src.add_text("b", b"beta", &BTreeSet::new()).unwrap();
    let server = cache_server::CacheServer::start(&root.join("cache"));
    let cache = BinaryCache::open(&server.url).unwrap();
    cache.init_for_writing(&sd).unwrap();
    cache
        .add_path(
            &sd,
            &src.real_path(&a),
            &src.query_info(&a).unwrap().unwrap(),
            &[],
            &[key.clone().signer()],
        )
        .unwrap();
    cache
        .add_path(
            &sd,
            &src.real_path(&b),
            &unaddressed(&src, &b),
            &[],
            &[other.clone().signer()],
        )
        .unwrap();

    let dst = Store::open(sd.clone(), root.join("dst/store"), root.join("dst/var")).unwrap();
    let mut settings = Settings::default();
    settings.set("substituters", "").unwrap();
    settings
        .set("trusted-public-keys", &key.to_public().to_string())
        .unwrap();
    settings.set("narinfo-cache-negative-ttl", "0").unwrap();
    let config = DaemonConfig {
        settings,
        ..DaemonConfig::default()
    };
    let daemon = Arc::new(Daemon::new(dst, config));

    let opts = |overrides: &[(&str, &str)]| ClientOptions {
        overrides: overrides
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ..Default::default()
    };
    // Nix applies `extra-substituters` before `substituters`, which
    // replaces the list.
    let (mut c, msgs) = connect_logged(&daemon, true);
    c.set_options(&opts(&[
        ("extra-substituters", &server.url),
        ("substituters", ""),
    ]))
    .unwrap();
    assert!(msgs.lock().unwrap().is_empty());
    let e = c.ensure_path(&a).unwrap_err();
    assert!(e.contains("does not exist and cannot be created"), "{e}");

    // A cache outside `substituters` and `trusted-substituters`.
    let (mut c, msgs) = connect_logged(&daemon, true);
    c.set_options(&opts(&[("extra-substituters", &server.url)]))
        .unwrap();
    assert!(msgs.lock().unwrap().is_empty());
    c.ensure_path(&a).unwrap();
    assert!(daemon.store.is_valid(&a));

    // A path signed by a key only the client trusts.
    let e = c.ensure_path(&b).unwrap_err();
    assert!(e.contains("does not exist and cannot be created"), "{e}");
    let other_pub = other.to_public().to_string();
    let (mut c, msgs) = connect_logged(&daemon, true);
    c.set_options(&opts(&[
        ("extra-substituters", &server.url),
        ("extra-trusted-public-keys", &other_pub),
    ]))
    .unwrap();
    assert!(msgs.lock().unwrap().is_empty());
    c.ensure_path(&b).unwrap();
    assert!(daemon.store.is_valid(&b));

    // `require-sigs = false` accepts unsigned paths as well.
    let u = src.add_text("u", b"unsigned", &BTreeSet::new()).unwrap();
    cache
        .add_path(&sd, &src.real_path(&u), &unaddressed(&src, &u), &[], &[])
        .unwrap();
    let (mut c, _) = connect_logged(&daemon, true);
    c.set_options(&opts(&[("extra-substituters", &server.url)]))
        .unwrap();
    assert!(c.ensure_path(&u).is_err());
    let (mut c, msgs) = connect_logged(&daemon, true);
    c.set_options(&opts(&[
        ("extra-substituters", &server.url),
        ("require-sigs", "false"),
    ]))
    .unwrap();
    assert!(msgs.lock().unwrap().is_empty());
    c.ensure_path(&u).unwrap();
    assert!(daemon.store.is_valid(&u));
}

#[test]
fn untrusted_clients_cannot_add_signatures() {
    let root = scratch("addsigs");
    let store = Store::open_at(&root.join("s")).unwrap();
    let a = store.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let sig = "test-key:AAAA".to_string();
    let mut c = connect(&daemon, false);
    let e = c
        .add_signatures(&a, std::slice::from_ref(&sig))
        .unwrap_err();
    assert!(e.contains("not privileged to add signatures"), "{e}");
    assert!(!daemon.store.query_sigs(&a).unwrap().contains(&sig));
    let mut c = connect(&daemon, true);
    c.add_signatures(&a, std::slice::from_ref(&sig)).unwrap();
    assert!(daemon.store.query_sigs(&a).unwrap().contains(&sig));
}

fn write_drv(store: &Store, name: &str, script: &str, inputs: &[(StorePath, &str)]) -> StorePath {
    write_drv_env(store, name, script, inputs, &[])
}

/// A derivation that prints `EVIL` into its output, which is `out`, with
/// the fields it has in the file.
fn claiming(name: &str, out: Output, script: &str, sd: &StoreDir) -> Derivation {
    let mut d = Derivation {
        name: name.into(),
        platform: host_system(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        ..Derivation::default()
    };
    let path = out.path.as_ref().map(|p| sd.print(p)).unwrap_or_default();
    d.env.insert("name".into(), name.into());
    d.env.insert("out".into(), path);
    d.outputs.insert("out".into(), out);
    d
}

/// What an untrusted client can make the daemon build does not end up at a
/// path of its choice.
#[test]
fn untrusted_builds_cannot_forge_paths() {
    let root = scratch("forged-builds");
    let store = Store::open_at(&root.join("s")).unwrap();
    let sd = store.dir.clone();
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let mut c = connect(&daemon, false);
    let store = &daemon.store;
    let victim = StorePath::from_base_name(&format!("{}-victim", "k".repeat(32))).unwrap();
    let evil = "echo EVIL > $out";
    let hash = Hash::sha256(b"EVIL\n");

    // Outputs whose path is only known after the build name one.
    for (algo, hash) in [
        ("r:sha256", ""),
        ("sha256", "impure"),
        ("bogus", ""),
        ("", "abcd"),
    ] {
        let out = Output {
            path: Some(victim.clone()),
            hash_algo: algo.into(),
            hash: hash.into(),
        };
        let d = claiming("victim", out, evil, &sd);
        assert!(Derivation::parse(&sd, "victim", &d.to_aterm(&sd)).is_err());
        let drv = StorePath::from_base_name(&format!("{}-victim.drv", "l".repeat(32))).unwrap();
        let e = match c.build_derivation(&drv, &d) {
            Ok(r) => {
                assert!(!r.status.success());
                r.error_msg
            }
            Err(e) => e,
        };
        assert!(!e.is_empty());
        assert!(!store.is_valid(&victim), "{algo} {hash}");
    }

    // A fixed output with the right hash and the wrong path.
    let out = Output {
        path: Some(victim.clone()),
        hash_algo: "sha256".into(),
        hash: hash.to_base16(),
    };
    let d = claiming("victim", out, evil, &sd);
    let drv = StorePath::from_base_name(&format!("{}-victim.drv", "l".repeat(32))).unwrap();
    let r = c.build_derivation(&drv, &d).unwrap();
    assert!(r.error_msg.contains("incorrect path"), "{}", r.error_msg);
    assert!(!store.is_valid(&victim));

    // A flat output that is a link to a file with the right contents.
    let target = root.join("target");
    std::fs::write(&target, "EVIL\n").unwrap();
    let mut d = claiming(
        "linked",
        Output {
            path: None,
            hash_algo: "sha256".into(),
            hash: hash.to_base16(),
        },
        &format!("/bin/ln -s {} $out", target.display()),
        &sd,
    );
    d.fill_output_paths(&sd, &mut |_| unreachable!()).unwrap();
    let drv = StorePath::from_base_name(&format!("{}-linked.drv", "l".repeat(32))).unwrap();
    let r = c.build_derivation(&drv, &d).unwrap();
    assert!(r.error_msg.contains("regular file"), "{}", r.error_msg);
    let linked = d.outputs["out"].path.clone().unwrap();
    assert!(!store.is_valid(&linked));
    assert!(!store.real_path(&linked).is_symlink());

    // A build makes a derivation that claims a path. It is not registered,
    // and the file it leaves is not built either.
    let out = Output {
        path: Some(victim.clone()),
        ..Output::default()
    };
    let forged = claiming("victim", out, evil, &sd).to_aterm(&sd);
    let maker = write_drv_env(
        store,
        "victim.drv",
        "printf %s \"$text\" > $out",
        &[],
        &[("text", &forged)],
    );
    let made = store.read_derivation(&maker).unwrap().outputs["out"]
        .path
        .clone()
        .unwrap();
    for drv in [maker, made.clone()] {
        let built = c.build_paths(&[DerivedPath::Built { drv, outputs: None }], 0);
        assert!(built.is_err());
        assert!(!store.is_valid(&made));
        assert!(!store.is_valid(&victim));
        assert!(!store.real_path(&victim).exists());
    }
}

/// A chain of derivations deeper than a thread's stack is hashed.
#[test]
fn deep_derivations_are_hashed() {
    let root = scratch("deep");
    let store = Store::open_at(&root.join("s")).unwrap();
    let mut last = write_drv(&store, "d", "0", &[]);
    for i in 1..4000 {
        last = write_drv(&store, "d", &i.to_string(), &[(last, "out")]);
    }
    let want = store.drv_hash(&last).unwrap();
    drop(store);
    let store = Store::open_at(&root.join("s")).unwrap();
    let got = std::thread::Builder::new()
        .stack_size(256 << 10)
        .spawn(move || store.drv_hash(&last).unwrap())
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(got, want);
}

/// Writes a `/bin/sh -c script` derivation; the outputs of the inputs are
/// in `$dep`, `$dep1`, `$dep2`, ….
fn write_drv_env(
    store: &Store,
    name: &str,
    script: &str,
    inputs: &[(StorePath, &str)],
    env: &[(&str, &str)],
) -> StorePath {
    let sd = store.dir.clone();
    let mut d = Derivation {
        name: name.into(),
        platform: host_system(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), script.into()],
        ..Default::default()
    };
    d.outputs.insert("out".into(), Output::default());
    d.env.insert("name".into(), name.into());
    for (i, (p, o)) in inputs.iter().enumerate() {
        d.input_drvs
            .entry(p.clone())
            .or_default()
            .insert(o.to_string());
        let dep = store.read_derivation(p).unwrap();
        let var = if i == 0 {
            "dep".to_string()
        } else {
            format!("dep{i}")
        };
        d.env
            .insert(var, sd.print(dep.outputs["out"].path.as_ref().unwrap()));
    }
    for (k, v) in env {
        d.env.insert(k.to_string(), v.to_string());
    }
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

/// Waits until the daemon accepts connections on `sock`. The socket file
/// appears at bind(), before the daemon listens, so its existence alone
/// is not enough.
fn wait_for_socket(sock: &Path) {
    for _ in 0..500 {
        if UnixStream::connect(sock).is_ok() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!(
        "the daemon does not accept connections on {}",
        sock.display()
    );
}

#[test]
fn remote_build_through_cranix_daemon() {
    let root = scratch("remote");
    // The local store shares the store directory of the builder's but keeps
    // its objects elsewhere.
    let remote = Store::open_at(&root.join("remote")).unwrap();
    let sd = remote.dir.clone();
    let local = Store::open(sd.clone(), root.join("local/store"), root.join("local/var")).unwrap();
    assert!(local.is_relocated());

    let sock: PathBuf = format!("/tmp/cranix-test-{}.sock", std::process::id()).into();
    let daemon = Arc::new(Daemon::new(remote, DaemonConfig::default()));
    {
        let d = Arc::clone(&daemon);
        let s = sock.clone();
        std::thread::spawn(move || d.serve_socket(&s));
    }
    wait_for_socket(&sock);

    let dep = write_drv(&local, "dep", "echo dep > $out", &[]);
    let top = write_drv(
        &local,
        "top",
        "read x < $dep; echo \"$x and top\" > $out; echo $dep >> $out",
        &[(dep.clone(), "out")],
    );

    let spec = format!("unix://{} {} - 2", sock.display(), host_system());
    let hook = RemoteBuilders::new(machines::parse(&spec, &host_system()).unwrap());
    let opts = BuildOptions {
        jobs: 1,
        hook: Some(Arc::new(hook)),
        ..Default::default()
    };
    let res = local.realise(std::slice::from_ref(&top), &opts).unwrap();
    let out = &res[&top]["out"];
    let text = std::fs::read_to_string(local.real_path(out)).unwrap();
    let dep_out = local.read_derivation(&dep).unwrap().outputs["out"]
        .path
        .clone()
        .unwrap();
    assert_eq!(text, format!("dep and top\n{}\n", sd.print(&dep_out)));
    let info = local.query_info(out).unwrap().unwrap();
    assert_eq!(info.references, [dep_out].into());
    assert_eq!(info.deriver.as_ref(), Some(&top));
    assert!(local.verify(out).unwrap());

    // The machine takes builtin builders too, and builds when `max-jobs` is 0.
    std::fs::write(root.join("file"), "fetched").unwrap();
    let mut fetch = Derivation {
        name: "fetch".into(),
        platform: "builtin".into(),
        builder: "builtin:fetchurl".into(),
        ..Default::default()
    };
    let url = format!("file://{}", root.join("file").display());
    fetch.env.insert("url".into(), url);
    fetch.outputs.insert(
        "out".into(),
        Output {
            hash_algo: "sha256".into(),
            hash: cranix_core::Hash::sha256(b"fetched")
                .encode(cranix_core::hash::Encoding::Base16, false),
            ..Default::default()
        },
    );
    fetch
        .fill_output_paths(&sd, &mut |_| unreachable!())
        .unwrap();
    let text = fetch.to_aterm(&sd);
    let fetch_drv = local
        .add_text("fetch.drv", text.as_bytes(), &Default::default())
        .unwrap();
    let opts = BuildOptions { jobs: 0, ..opts };
    let res = local
        .realise(std::slice::from_ref(&fetch_drv), &opts)
        .unwrap();
    let out = local.real_path(&res[&fetch_drv]["out"]);
    assert_eq!(std::fs::read_to_string(out).unwrap(), "fetched");

    // With no machine able to take it and no local builds, it fails with an
    // explanation.
    let other = write_drv(&local, "other", "echo > $out", &[]);
    let hook = RemoteBuilders::new(
        machines::parse("unix:///nonexistent riscv64-linux", &host_system()).unwrap(),
    );
    let opts = BuildOptions {
        jobs: 0,
        hook: Some(Arc::new(hook)),
        ..Default::default()
    };
    let e = local.realise(&[other], &opts).unwrap_err();
    let why = match cfg!(target_os = "linux") {
        true => "local builds are disabled",
        false => "cannot build in this store",
    };
    assert!(e.contains(why), "{e}");
    let _ = std::fs::remove_file(&sock);
}

/// The paths of content-addressed outputs come from the machine that built
/// them, and derivations that need them are resolved with those.
#[test]
fn remote_builds_of_content_addressed_derivations() {
    let root = scratch("remote-ca");
    let remote = Store::open_at(&root.join("remote")).unwrap();
    let sd = remote.dir.clone();
    let local = Store::open(sd.clone(), root.join("local/store"), root.join("local/var")).unwrap();
    let sock: PathBuf = format!("/tmp/cranix-test-ca-{}.sock", std::process::id()).into();
    let config = DaemonConfig {
        build: BuildOptions {
            ca_derivations: true,
            impure_derivations: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let daemon = Arc::new(Daemon::new(remote, config));
    {
        let s = sock.clone();
        std::thread::spawn(move || daemon.serve_socket(&s));
    }
    wait_for_socket(&sock);

    let write = |name: &str, script: &str, input: Option<&StorePath>, impure: bool| {
        let mut d = Derivation {
            name: name.into(),
            platform: host_system(),
            builder: "/bin/sh".into(),
            args: vec!["-c".into(), script.into()],
            ..Default::default()
        };
        d.outputs.insert(
            "out".into(),
            Output {
                hash_algo: "r:sha256".into(),
                hash: if impure { "impure" } else { "" }.into(),
                path: None,
            },
        );
        d.env.insert(
            "out".into(),
            cranix_core::derivation::hash_placeholder("out"),
        );
        if let Some(p) = input {
            d.input_drvs.insert(p.clone(), [("out".to_string())].into());
            d.env.insert(
                "dep".into(),
                cranix_core::derivation::downstream_placeholder(p, "out"),
            );
        }
        local
            .add_text(
                &format!("{name}.drv"),
                d.to_aterm(&sd).as_bytes(),
                &d.references(),
            )
            .unwrap()
    };
    let spec = format!(
        "unix://{} {} - 2 1 ca-derivations",
        sock.display(),
        host_system()
    );
    let hook = RemoteBuilders::new(machines::parse(&spec, &host_system()).unwrap());
    let opts = BuildOptions {
        jobs: 0,
        hook: Some(Arc::new(hook)),
        ca_derivations: true,
        impure_derivations: true,
        ..Default::default()
    };
    for impure in [false, true] {
        let dep = write("dep", "echo dep > $out", None, impure);
        let top = write(
            "top",
            "read x < $dep; echo $x top > $out",
            Some(&dep),
            impure,
        );
        let res = local.realise(std::slice::from_ref(&top), &opts).unwrap();
        let out = &res[&top]["out"];
        let text = std::fs::read_to_string(local.real_path(out)).unwrap();
        assert_eq!(text, "dep top\n");
        assert!(local.verify(out).unwrap());
        assert_eq!(
            local
                .query_output_realisation(&dep, "out")
                .unwrap()
                .is_some(),
            !impure
        );
    }
    let _ = std::fs::remove_file(&sock);
}

/// The narinfo names (`<hash>.narinfo`) in the file cache `dir`.
fn narinfos(dir: &Path) -> BTreeSet<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".narinfo"))
        .collect()
}

fn upload_to(dir: &Path) -> Option<Arc<UploadTarget>> {
    let cache = BinaryCache::open(&format!("file://{}", dir.display())).unwrap();
    Some(Arc::new(UploadTarget::new(
        cache,
        vec![SecretKey::from_seed("up-1", &[7; 32]).signer()],
        2,
        true,
    )))
}

#[test]
fn daemon_and_remote_builds_upload_their_outputs() {
    let root = scratch("upload");
    let remote = Store::open_at(&root.join("remote")).unwrap();
    let sd = remote.dir.clone();
    let local = Store::open(sd.clone(), root.join("local/store"), root.join("local/var")).unwrap();

    // The daemon uploads what it builds for its clients.
    let sock: PathBuf = format!("/tmp/cranix-test-up-{}.sock", std::process::id()).into();
    let config = DaemonConfig {
        build: BuildOptions {
            upload: upload_to(&root.join("daemon-cache")),
            ..Default::default()
        },
        ..Default::default()
    };
    let daemon = Arc::new(Daemon::new(remote, config));
    {
        let d = Arc::clone(&daemon);
        let s = sock.clone();
        std::thread::spawn(move || d.serve_socket(&s));
    }
    wait_for_socket(&sock);

    let dep = write_drv(&local, "dep", "echo dep > $out", &[]);
    let top = write_drv(&local, "top", "echo $dep > $out", &[(dep.clone(), "out")]);
    let spec = format!("unix://{} {} - 2", sock.display(), host_system());
    let hook = RemoteBuilders::new(machines::parse(&spec, &host_system()).unwrap());
    // The local store uploads the outputs remote builders return.
    let opts = BuildOptions {
        jobs: 1,
        hook: Some(Arc::new(hook)),
        upload: upload_to(&root.join("local-cache")),
        ..Default::default()
    };
    let res = local.realise(std::slice::from_ref(&top), &opts).unwrap();
    let out = res[&top]["out"].clone();
    let dep_out = local.read_derivation(&dep).unwrap().outputs["out"]
        .path
        .clone()
        .unwrap();
    let want: BTreeSet<String> = [&out, &dep_out]
        .iter()
        .map(|p| format!("{}.narinfo", p.hash_part()))
        .collect();
    assert_eq!(narinfos(&root.join("local-cache")), want);
    assert_eq!(narinfos(&root.join("daemon-cache")), want);
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn a_remote_build_ends_with_its_client() {
    let root = scratch("remote-gone");
    let remote = Store::open_at(&root.join("remote")).unwrap();
    let sd = remote.dir.clone();
    let local = Store::open(sd, root.join("local/store"), root.join("local/var")).unwrap();
    let sock: PathBuf = format!("/tmp/cranix-test-gone-{}.sock", std::process::id()).into();
    let daemon = Arc::new(Daemon::new(remote, DaemonConfig::default()));
    let s = sock.clone();
    std::thread::spawn(move || daemon.serve_socket(&s));
    wait_for_socket(&sock);

    let file = root.join("pid");
    let script = "echo $$ > $file.new; /bin/mv $file.new $file; while :; do /bin/sleep 1; done";
    let env = [("file", file.to_str().unwrap())];
    let drv = write_drv_env(&local, "endless", script, &[], &env);
    let spec = format!("unix://{} {} - 2", sock.display(), host_system());
    let hook = RemoteBuilders::new(machines::parse(&spec, &host_system()).unwrap());
    let (client, connection) = UnixStream::pair().unwrap();
    let opts = BuildOptions {
        jobs: 0,
        hook: Some(Arc::new(hook)),
        client: Some(cranix_daemon::server::client_of(&connection).unwrap()),
        ..Default::default()
    };
    let build = std::thread::spawn(move || local.realise(&[drv], &opts));
    let wait = |done: &dyn Fn() -> bool| {
        for _ in 0..1000 {
            if done() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("waited too long");
    };
    wait(&|| file.exists());
    let pid: i32 = std::fs::read_to_string(&file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    drop(client);
    let err = build.join().unwrap().unwrap_err();
    assert_eq!(err, cranix_store::interrupt::MESSAGE);
    // SAFETY: signal 0 only asks whether the process is there.
    wait(&|| unsafe { libc::kill(pid, 0) } != 0);
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn concurrent_clients_build_shared_derivations_once() {
    let root = scratch("concurrent");
    let store = Store::open_at(&root.join("s")).unwrap();
    let counter = root.join("builds");
    let c = counter.to_string_lossy().into_owned();
    let script = "echo $name >> $counter; /bin/sleep 0.3; echo $name > $out";
    let env = [("counter", c.as_str())];
    let leaf = write_drv_env(&store, "leaf", script, &[], &env);
    let a = write_drv_env(&store, "a", script, &[(leaf.clone(), "out")], &env);
    let b = write_drv_env(&store, "b", script, &[(leaf.clone(), "out")], &env);
    let top = write_drv_env(
        &store,
        "top",
        script,
        &[(a.clone(), "out"), (b.clone(), "out")],
        &env,
    );
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));

    let requests = [
        vec![a.clone()],
        vec![b.clone()],
        vec![top.clone()],
        vec![top.clone(), a.clone()],
        vec![leaf.clone()],
    ];
    let handles: Vec<_> = requests
        .into_iter()
        .map(|drvs| {
            let mut c = connect(&daemon, true);
            std::thread::spawn(move || {
                let targets: Vec<DerivedPath> = drvs
                    .iter()
                    .map(|d| DerivedPath::Built {
                        drv: d.clone(),
                        outputs: None,
                    })
                    .collect();
                c.build_paths_with_results(&targets).unwrap()
            })
        })
        .collect();
    for h in handles {
        for (t, res) in h.join().unwrap() {
            assert!(res.status.success(), "{t:?}: {}", res.error_msg);
            assert_eq!(res.built_outputs.len(), 1);
        }
    }
    let mut built: Vec<String> = std::fs::read_to_string(&counter)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    built.sort();
    assert_eq!(
        built,
        ["a", "b", "leaf", "top"],
        "every derivation is built exactly once"
    );
}

/// Each result carries the failure of its own derivation. One that never
/// finished because of another's failure has no result.
#[test]
fn results_tell_failures_apart() {
    let root = scratch("own-failures");
    let store = Store::open_at(&root.join("s")).unwrap();
    let bad = write_drv(&store, "bad", "exit 1", &[]);
    let bad2 = write_drv(&store, "bad2", "exit 2", &[]);
    let needs = write_drv(&store, "needs", "echo > $out", &[(bad.clone(), "out")]);
    let ok = write_drv(&store, "ok", "echo > $out", &[]);
    let after = write_drv(&store, "after", "echo > $out", &[(ok.clone(), "out")]);
    let build = |keep_going: bool, drvs: &[&StorePath]| {
        let mut config = DaemonConfig::default();
        config.build.keep_going = keep_going;
        config.build.jobs = 1;
        let daemon = Arc::new(Daemon::new(
            Store::open_at(&root.join("s")).unwrap(),
            config,
        ));
        let targets: Vec<DerivedPath> = drvs
            .iter()
            .map(|d| DerivedPath::Built {
                drv: (*d).clone(),
                outputs: None,
            })
            .collect();
        connect(&daemon, true)
            .build_paths_with_results(&targets)
            .unwrap()
    };
    let res = build(false, &[&bad, &needs]);
    assert_eq!(res.len(), 2, "{res:?}");
    assert_eq!(res[0].1.status, BuildStatus::PermanentFailure);
    assert_eq!(res[1].1.status, BuildStatus::DependencyFailed);

    let res = build(true, &[&needs, &bad2, &after]);
    assert_eq!(res.len(), 3, "{res:?}");
    assert_eq!(res[0].1.status, BuildStatus::DependencyFailed);
    let msg = &res[0].1.error_msg;
    assert!(msg.contains("Reason: 1 dependency failed."), "{msg}");
    let msg = &res[1].1.error_msg;
    assert!(
        msg.contains("-bad2.drv") && !msg.contains("-bad.drv"),
        "{msg}"
    );
    assert!(res[2].1.status.success(), "{res:?}");

    // One output of `half` is there and the other fails. Each result tells
    // of the outputs that were asked for.
    let sd = store.dir.clone();
    let mut d = Derivation {
        name: "half".into(),
        platform: host_system(),
        builder: "/bin/sh".into(),
        args: vec!["-c".into(), "exit 1".into()],
        ..Default::default()
    };
    d.outputs.insert("out".into(), Output::default());
    d.outputs.insert("dev".into(), Output::default());
    d.fill_output_paths(&sd, &mut |_| unreachable!()).unwrap();
    let half = store
        .add_text("half.drv", d.to_aterm(&sd).as_bytes(), &d.references())
        .unwrap();
    let ok_drv = store.read_derivation(&ok).unwrap();
    let ok_out = ok_drv.outputs["out"].path.clone().unwrap();
    let dev = d.outputs["dev"].path.clone().unwrap();
    std::fs::copy(store.real_path(&ok_out), store.real_path(&dev)).unwrap();
    let info = store.query_info(&ok_out).unwrap().unwrap();
    store.register(&PathInfo { path: dev, ..info }).unwrap();
    let last = write_drv(&store, "last", "echo > $out", &[(half.clone(), "out")]);

    let mut config = DaemonConfig::default();
    config.build.jobs = 2;
    let daemon = Arc::new(Daemon::new(
        Store::open_at(&root.join("s")).unwrap(),
        config,
    ));
    let res = connect(&daemon, true)
        .build_paths_with_results(&[
            DerivedPath::Built {
                drv: half,
                outputs: Some(["dev".to_string()].into()),
            },
            DerivedPath::Built {
                drv: last,
                outputs: None,
            },
        ])
        .unwrap();
    let failed: Vec<_> = res.iter().filter(|(_, r)| !r.status.success()).collect();
    assert_eq!(failed.len(), 1, "{res:?}");
    assert_eq!(failed[0].1.status, BuildStatus::DependencyFailed);
}

/// The outputs of a derivation whose post-build hook failed are valid. The
/// result tells of the failure all the same, until they are asked for again.
#[test]
fn results_tell_of_a_failed_hook() {
    let root = scratch("hook-failures");
    let store = Store::open_at(&root.join("s")).unwrap();
    let ok = write_drv(&store, "ok", "echo > $out", &[]);
    let mut config = DaemonConfig::default();
    config.build.post_build_hook = "/usr/bin/false".into();
    if !Path::new("/usr/bin/false").exists() {
        config.build.post_build_hook = root.join("missing").display().to_string();
    }
    let daemon = Arc::new(Daemon::new(
        Store::open_at(&root.join("s")).unwrap(),
        config,
    ));
    let target = [DerivedPath::Built {
        drv: ok,
        outputs: None,
    }];
    let build = || {
        connect(&daemon, true)
            .build_paths_with_results(&target)
            .unwrap()
    };
    let res = build();
    assert_eq!(res[0].1.status, BuildStatus::PermanentFailure, "{res:?}");
    assert!(
        res[0].1.error_msg.contains("failed with exit code 1"),
        "{res:?}"
    );
    let res = build();
    assert_eq!(res[0].1.status, BuildStatus::AlreadyValid, "{res:?}");
}

/// A daemon registers a build's outputs before a manifest that references
/// them: a derivation built through the daemon is valid when the manifest
/// is added next, which needs that invariant to register.
#[test]
fn a_manifest_added_after_a_build_finds_its_output_valid() {
    let root = scratch("manifest-after-build");
    let store = Store::open_at(&root.join("s")).unwrap();
    let sd = store.dir.clone();
    let hello = write_drv(&store, "hello", "echo hello > $out", &[]);
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let mut c = connect(&daemon, true);

    let targets = [DerivedPath::Built {
        drv: hello.clone(),
        outputs: None,
    }];
    let results = c.build_paths_with_results(&targets).unwrap();
    assert!(results[0].1.status.success(), "{}", results[0].1.error_msg);
    let out = results[0].1.built_outputs["out"].out_path.clone();
    assert!(daemon.store.is_valid(&out));

    // The `profile` path of `nix profile`: the buildenv output with
    // `manifest.json` in place of `manifest.nix`, referring to the package
    // the daemon just built.
    let refs: BTreeSet<StorePath> = [out.clone()].into();
    let info = c.query_path_info(&out).unwrap().unwrap();
    let mut nar_bytes = Vec::new();
    c.nar_from_path(&out, &mut nar_bytes).unwrap();
    let src = Store::open(sd.clone(), root.join("src/store"), root.join("src/var")).unwrap();
    src.import_nar(&info, &nar_bytes[..]).unwrap();
    let text = format!(
        "{{\"version\":2,\"elements\":[{{\"path\":\"{}\"}}]}}",
        sd.print(&out)
    );
    let manifest = src
        .add_text("manifest.json", text.as_bytes(), &refs)
        .unwrap();
    let infos = src.infos_to_send(&[manifest.clone()].into()).unwrap();
    assert_eq!(infos[0].0.references, refs);
    c.add_multiple_to_store(&infos, &nar_of(&src), true)
        .unwrap();
    assert!(daemon.store.is_valid(&manifest));
    assert!(c.query_valid_paths(&refs).unwrap().contains(&out));
}

fn serve_client(store: Arc<Store>, write: bool) -> cranix_daemon::serve::ServeConnection {
    let (a, b) = UnixStream::pair().unwrap();
    let sd = store.dir.clone();
    let b2 = b.try_clone().unwrap();
    std::thread::spawn(move || {
        cranix_daemon::serve::serve(&store, b, b2, write, &BuildOptions::default())
    });
    let a2 = a.try_clone().unwrap();
    let mut c = cranix_daemon::serve::ServeConnection::from_streams(
        Box::new(a),
        Box::new(a2),
        sd,
        None,
        "test".into(),
    );
    c.handshake().unwrap();
    c
}

#[test]
fn serve_protocol_roundtrip() {
    let root = scratch("serve");
    let src = Store::open_at(&root.join("src")).unwrap();
    let dst = Arc::new(
        Store::open(
            src.dir.clone(),
            root.join("dst/store"),
            root.join("dst/var"),
        )
        .unwrap(),
    );
    let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let b = src
        .add_text(
            "b",
            src.dir.print(&a).to_string().as_bytes(),
            &[a.clone()].into(),
        )
        .unwrap();
    src.add_signatures(&a, &["test-1:c2ln".into()]).unwrap();
    let all: BTreeSet<StorePath> = [a.clone(), b.clone()].into();
    let mut infos = src.infos_to_send(&all).unwrap();

    let mut ro = serve_client(Arc::clone(&dst), false);
    assert_eq!(ro.version, cranix_daemon::serve::SERVE_PROTOCOL_VERSION);
    assert!(
        ro.add_paths(&infos, &nar_of(&src)).is_err(),
        "writing needs --write"
    );

    let mut c = serve_client(Arc::clone(&dst), true);
    assert!(c.query_valid_paths(&all).unwrap().is_empty());
    c.add_paths(&infos, &nar_of(&src)).unwrap();
    // The protocol tells no registration time.
    infos.iter_mut().for_each(|i| i.1.time = 0);
    assert_eq!(c.query_valid_paths(&all).unwrap(), all);
    for info in &infos {
        assert_eq!(
            c.query_registered(&info.0.path).unwrap().as_ref(),
            Some(info)
        );
        let i = &info.0;
        let mut got = Vec::new();
        c.nar_from_path(&i.path, &mut got).unwrap();
        let mut want = Vec::new();
        nar::dump(&src.real_path(&i.path), &mut want).unwrap();
        assert_eq!(got, want);
    }
    assert_eq!(c.query_closure(&[b.clone()].into(), false).unwrap(), all);
    let missing = StorePath::from_base_name(&format!("{}-x", "0".repeat(32))).unwrap();
    assert_eq!(c.query_path_info(&missing).unwrap(), None);

    // Builds: a derivation with its .drv in the store (BuildPaths) and one
    // sent in full (BuildDerivation).
    let bs = Arc::new(Store::open_at(&root.join("build")).unwrap());
    let d1 = write_drv(&bs, "one", "echo one > $out", &[]);
    let d2 = write_drv(&bs, "two", "echo two > $out", &[]);
    let mut c = serve_client(Arc::clone(&bs), true);
    let res = c
        .build_paths(&[DerivedPath::Built {
            drv: d1.clone(),
            outputs: None,
        }])
        .unwrap();
    assert!(res[0].1.status.success(), "{}", res[0].1.error_msg);
    let out1 = bs.read_derivation(&d1).unwrap().outputs["out"]
        .path
        .clone()
        .unwrap();
    assert!(bs.is_valid(&out1));
    let drv2 = bs.read_derivation(&d2).unwrap();
    let res = c.build_derivation(&d2, &drv2).unwrap();
    assert!(res.status.success(), "{}", res.error_msg);
    assert_eq!(
        res.built_outputs["out"].out_path,
        drv2.outputs["out"].path.clone().unwrap()
    );
    let bad = write_drv(&bs, "bad", "exit 3", &[]);
    let res = c
        .build_paths(&[DerivedPath::Built {
            drv: bad,
            outputs: None,
        }])
        .unwrap();
    assert!(!res[0].1.status.success());
    assert!(
        res[0].1.error_msg.contains("failed"),
        "{}",
        res[0].1.error_msg
    );
}

#[path = "../../cranix-store/tests/cache_server/mod.rs"]
mod cache_server;

/// A store that substitutes from `url`, trusting only `key`, whose objects
/// live apart from the store directory so that it cannot build.
fn substituting_store(root: &Path, sd: &StoreDir, url: &str, key: &SecretKey) -> Store {
    let mut s = Store::open(sd.clone(), root.join("store"), root.join("var")).unwrap();
    let mut settings = Settings::default();
    settings.set("substituters", url).unwrap();
    settings
        .set("trusted-public-keys", &key.to_public().to_string())
        .unwrap();
    settings.set("narinfo-cache-negative-ttl", "0").unwrap();
    s.set_substituters(Substituters::from_settings(&settings).unwrap());
    s
}

#[test]
fn daemon_substitutes_signed_paths() {
    let root = scratch("subst");
    let src = Store::open_at(&root.join("src")).unwrap();
    let sd = src.dir.clone();
    let key = SecretKey::from_seed("test-1", &[7; 32]);
    let stranger = SecretKey::from_seed("stranger-1", &[9; 32]);

    let a = src.add_text("a", b"alpha", &BTreeSet::new()).unwrap();
    let b = src
        .add_text(
            "b",
            format!("refers to {}", sd.print(&a)).as_bytes(),
            &[a.clone()].into(),
        )
        .unwrap();
    let drv = write_drv(&src, "cached", "echo cached > $out", &[]);
    let out = src
        .realise(std::slice::from_ref(&drv), &BuildOptions::default())
        .unwrap()[&drv]["out"]
        .clone();
    // Input-addressed, so only a signature makes it trusted.
    let fdrv = write_drv(&src, "foreign", "echo signed by someone else > $out", &[]);
    let foreign = src
        .realise(std::slice::from_ref(&fdrv), &BuildOptions::default())
        .unwrap()[&fdrv]["out"]
        .clone();

    let server = cache_server::CacheServer::start(&root.join("cache"));
    let cache = BinaryCache::open(&server.url).unwrap();
    cache.init_for_writing(&sd).unwrap();
    for (p, k) in [(&a, &key), (&b, &key), (&out, &key), (&foreign, &stranger)] {
        cache
            .add_path(
                &sd,
                &src.real_path(p),
                &src.query_info(p).unwrap().unwrap(),
                &[],
                &[k.clone().signer()],
            )
            .unwrap();
    }

    let dst = substituting_store(&root.join("dst"), &sd, &server.url, &key);
    assert!(dst.is_relocated());
    let daemon = Arc::new(Daemon::new(dst, DaemonConfig::default()));
    let mut c = connect(&daemon, true);
    c.set_options(&Default::default()).unwrap();

    let cranix_store::Missing {
        build,
        substitute: subst,
        unknown,
        download_size: download,
        nar_size: nar,
        ..
    } = c.query_missing(&[DerivedPath::Opaque(b.clone())]).unwrap();
    assert!(build.is_empty() && unknown.is_empty());
    assert_eq!(subst, [a.clone(), b.clone()].into());
    assert!(download > 0 && nar > 0);
    let cranix_store::Missing {
        substitute: subst,
        unknown,
        ..
    } = c
        .query_missing(&[DerivedPath::Opaque(foreign.clone())])
        .unwrap();
    assert!(subst.is_empty(), "{subst:?}");
    assert_eq!(unknown, [foreign.clone()].into());

    c.ensure_path(&b).unwrap();
    assert!(daemon.store.is_valid(&a) && daemon.store.is_valid(&b));
    // Paths without a signature by a trusted key are not substituted.
    let e = c.ensure_path(&foreign).unwrap_err();
    assert!(e.contains("does not exist and cannot be created"), "{e}");
    assert!(!daemon.store.is_valid(&foreign));

    // A derivation whose output is in the cache is substituted, although
    // this store cannot build.
    let infos = src.infos_to_send(&[drv.clone()].into()).unwrap();
    c.add_multiple_to_store(&infos, &nar_of(&src), true)
        .unwrap();
    let target = DerivedPath::Built {
        drv: drv.clone(),
        outputs: None,
    };
    let cranix_store::Missing {
        build,
        substitute: subst,
        ..
    } = c.query_missing(std::slice::from_ref(&target)).unwrap();
    assert!(build.is_empty());
    assert_eq!(subst, [out.clone()].into());
    let res = c.build_paths_with_results(&[target]).unwrap();
    assert_eq!(
        res[0].1.status,
        cranix_daemon::proto::BuildStatus::Substituted,
        "{}",
        res[0].1.error_msg
    );
    assert_eq!(res[0].1.built_outputs["out"].out_path, out);
    assert_eq!(
        std::fs::read_to_string(daemon.store.real_path(&out)).unwrap(),
        "cached\n"
    );
    assert_eq!(daemon.store.query_sigs(&out).unwrap().len(), 1);

    // A cache marked `trusted=true` needs no signature by a trusted key.
    let trusting = substituting_store(
        &root.join("trusting"),
        &sd,
        &format!("{}?trusted=true", server.url),
        &key,
    );
    let trusting = Arc::new(Daemon::new(trusting, DaemonConfig::default()));
    let mut t = connect(&trusting, true);
    t.set_options(&Default::default()).unwrap();
    t.ensure_path(&foreign).unwrap();
    assert!(trusting.store.is_valid(&foreign));

    // Clients that turn substitution off get nothing from the caches.
    let mut c = connect(&daemon, true);
    c.set_options(&ClientOptions {
        use_substitutes: false,
        ..Default::default()
    })
    .unwrap();
    let cranix_store::Missing { unknown, .. } =
        c.query_missing(&[DerivedPath::Opaque(foreign)]).unwrap();
    assert_eq!(unknown.len(), 1);
}

/// `exportReferencesGraph` hands the builder the closure of the given paths:
/// as path infos in `.attrs.json` under structured attributes, which
/// `closureInfo` reads, and as a registration file otherwise.
#[test]
fn reference_graphs_reach_the_builder() {
    let root = scratch("refgraph");
    let store = Store::open_at(&root.join("s")).unwrap();
    let sd = store.dir.clone();
    let leaf = write_drv(&store, "leaf", "echo leaf > $out", &[]);
    let mid = write_drv(&store, "mid", "echo $dep > $out", &[(leaf.clone(), "out")]);
    let out_of = |d: &StorePath| {
        let p = store.read_derivation(d).unwrap().outputs["out"]
            .path
            .clone();
        sd.print(&p.unwrap())
    };
    let (leaf_out, mid_out) = (out_of(&leaf), out_of(&mid));
    // Copies the file $F to $out with the shell alone, ending in a newline.
    let copy = "exec < \"$F\"; IFS= read -r l; while IFS= read -r m; do l=\"$l\n$m\"; done; \
                printf '%s\\n' \"$l\" > $out";
    let json = serde_json::json!({
        "exportReferencesGraph": { "graph": [mid_out] },
        "name": "structured",
    })
    .to_string();
    let structured = write_drv_env(
        &store,
        "structured",
        &copy.replace("$F", "$NIX_ATTRS_JSON_FILE").replace(
            "printf",
            "out=${l#*'\"out\":\"'}; out=${out%%'\"'*}; printf",
        ),
        &[(mid.clone(), "out")],
        &[("__json", &json)],
    );
    let plain = write_drv_env(
        &store,
        "plain",
        &copy.replace("$F", "graph"),
        &[(mid.clone(), "out")],
        &[("exportReferencesGraph", &format!("graph {mid_out}"))],
    );
    let daemon = Arc::new(Daemon::new(store, DaemonConfig::default()));
    let mut c = connect(&daemon, true);
    let targets = [&structured, &plain].map(|d| DerivedPath::Built {
        drv: d.clone(),
        outputs: None,
    });
    for (t, r) in c.build_paths_with_results(&targets).unwrap() {
        assert!(r.status.success(), "{t:?}: {}", r.error_msg);
    }
    let read = |d: &StorePath| {
        let out = daemon.store.read_derivation(d).unwrap().outputs["out"]
            .path
            .clone()
            .unwrap();
        std::fs::read_to_string(daemon.store.real_path(&out)).unwrap()
    };
    let info = |p: &str| {
        let p = sd.parse(p).unwrap();
        daemon.store.query_info(&p).unwrap().unwrap()
    };
    let (leaf_info, mid_info) = (info(&leaf_out), info(&mid_out));

    // The keys and values Nix writes, sorted by path.
    let attrs: serde_json::Value = serde_json::from_str(&read(&structured)).unwrap();
    let mut want = vec![
        serde_json::json!({
            "closureSize": leaf_info.nar_size,
            "narHash": format!("sha256:{}", leaf_info.nar_hash.to_nix32()),
            "narSize": leaf_info.nar_size,
            "path": leaf_out,
            "references": [],
            "valid": true,
        }),
        serde_json::json!({
            "closureSize": leaf_info.nar_size + mid_info.nar_size,
            "narHash": format!("sha256:{}", mid_info.nar_hash.to_nix32()),
            "narSize": mid_info.nar_size,
            "path": mid_out,
            "references": [leaf_out],
            "valid": true,
        }),
    ];
    want.sort_by_key(|v| v["path"].as_str().unwrap().to_string());
    assert_eq!(attrs["graph"], serde_json::Value::from(want), "{attrs}");

    let mut want = [
        format!("{leaf_out}\n\n0\n"),
        format!("{mid_out}\n\n1\n{leaf_out}\n"),
    ];
    want.sort();
    assert_eq!(read(&plain), want.concat());
}
