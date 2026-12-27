//! Uploading to and substituting from S3 caches, against the fake S3
//! service in `s3_server`, which checks every signature. Only the
//! example keys of the AWS documentation are used.

mod s3_server;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;

use cranix_core::signing::SecretKey;
use cranix_store::binary_cache::BinaryCache;
use cranix_store::http::HttpClient;
use cranix_store::realisation::{DrvOutput, Realisation};
use cranix_store::substitute::Substituters;
use cranix_store::{PathInfo, Store};
use s3_server::{ACCESS_KEY, S3Server, SECRET_KEY};

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cranix-s3-{name}-{}", std::process::id()));
    remove(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn remove(d: &Path) {
    if d.exists() {
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(d)
            .status();
        let _ = std::fs::remove_dir_all(d);
    }
}

/// A shared credentials file with a profile whose secret is wrong.
fn setup_env() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let f = std::env::temp_dir().join(format!("cranix-s3-credentials-{}", std::process::id()));
        std::fs::write(&f, format!("[default]\naws_access_key_id = {ACCESS_KEY}\naws_secret_access_key = {SECRET_KEY}\n\n[wrong]\naws_access_key_id = {ACCESS_KEY}\naws_secret_access_key = not-the-secret-key\n")).unwrap();
        // SAFETY: every test here calls `setup_env` before it starts a client,
        // and `Once` makes the other tests wait until these writes are done.
        unsafe { std::env::set_var("AWS_SHARED_CREDENTIALS_FILE", &f) };
        // SAFETY: as above.
        unsafe { std::env::set_var("AWS_CONFIG_FILE", "/nonexistent") };
        // SAFETY: as above.
        unsafe { std::env::set_var("AWS_EC2_METADATA_DISABLED", "true") };
    });
}

fn open(url: &str) -> BinaryCache {
    BinaryCache::open(url).unwrap().with_http(
        HttpClient::new()
            .attempts(2)
            .retry_delay(Duration::from_millis(10)),
    )
}

#[test]
fn s3_round_trip() {
    setup_env();
    let root = scratch("round-trip");
    let server = S3Server::start("cache");
    let url = format!(
        "s3://cache?endpoint={}&scheme=http&region=us-east-1",
        server.addr
    );
    let key = SecretKey::from_seed("test-1", &[5; 32]);
    let src = Store::open_chroot(&root.join("src")).unwrap();
    let a = src.add_text("a", b"leaf", &BTreeSet::new()).unwrap();
    let b = src
        .add_text(
            "hello-2.12",
            src.dir.print(&a).as_bytes(),
            &[a.clone()].into(),
        )
        .unwrap();

    let cache = open(&url);
    cache.init_for_writing(&src.dir).unwrap();
    for p in [&a, &b] {
        let info = PathInfo {
            ca: None,
            ..src.query_info(p).unwrap().unwrap()
        };
        cache
            .add_path(
                &src.dir,
                &src.real_path(p),
                &info,
                &[],
                &[key.clone().signer()],
            )
            .unwrap();
    }
    assert!(
        cache
            .file_exists(&format!("{}.narinfo", b.hash_part()))
            .unwrap()
    );
    assert!(
        !cache
            .file_exists("00000000000000000000000000000000.narinfo")
            .unwrap()
    );
    let info = String::from_utf8(cache.get_file("nix-cache-info").unwrap().unwrap()).unwrap();
    assert!(info.contains("StoreDir: /nix/store"), "{info}");

    let drv = src
        .add_text("hello-2.12.drv", b"Derive([],[])", &BTreeSet::new())
        .unwrap();
    let id = DrvOutput::new(drv.clone(), "out");
    let r = Realisation {
        id: id.clone(),
        out_path: b.clone(),
        signatures: BTreeSet::new(),
    };
    cache.add_realisation(&r, &[key.clone().signer()]).unwrap();
    assert_eq!(cache.query_realisation(&id).unwrap().unwrap().out_path, b);

    let mut dst = Store::open_chroot(&root.join("dst")).unwrap();
    dst.set_substituters(Substituters::new(
        vec![open(&url)],
        vec![key.to_public()],
        true,
        4,
    ));
    assert!(
        dst.substitute_paths(std::slice::from_ref(&b))
            .unwrap()
            .is_empty()
    );
    assert!(dst.is_valid(&a) && dst.verify(&b).unwrap());

    let st = server.state.lock().unwrap();
    let keys: Vec<&String> = st.objects.keys().collect();
    assert!(
        st.objects
            .contains_key(&format!("{}.narinfo", b.hash_part())),
        "{keys:?}"
    );
    assert!(
        keys.iter()
            .any(|k| k.starts_with("nar/") && k.ends_with(".nar.xz")),
        "{keys:?}"
    );
    // `build-trace-v2/<drv name>/<output>.doi`, as Nix 2.35 keeps it.
    assert!(
        st.objects.contains_key(&format!(
            "build-trace-v2/{}/{}.doi",
            id.drv_path.base_name(),
            id.output
        )),
        "{keys:?}"
    );
    assert!(
        st.log.iter().all(|l| !l.ends_with(" 403")
            || l.contains(".narinfo")
            || l.contains("nix-cache-info")),
        "{:?}",
        st.log
    );
    drop(st);

    // A profile picks other credentials; S3's refusal reads as missing,
    // and the secret never shows.
    let wrong = open(&format!("{url}&profile=wrong"));
    assert!(wrong.get_file("nix-cache-info").unwrap().is_none());
    let err = wrong.put_bytes("log/x", b"x", "text/plain").unwrap_err();
    assert!(
        err.contains("403") && err.contains("SignatureDoesNotMatch"),
        "{err}"
    );
    assert!(
        !err.contains(SECRET_KEY) && !err.contains("not-the-secret-key"),
        "{err}"
    );
    assert!(
        open(&format!("{url}&profile=default"))
            .get_file("nix-cache-info")
            .unwrap()
            .is_some()
    );
    remove(&root);
}

#[test]
fn s3_multipart_upload() {
    setup_env();
    let root = scratch("multipart");
    let server = S3Server::start("big");
    let url = format!(
        "s3://big/prefix?endpoint=http://{}&compression=none&multipart-upload=true&multipart-threshold=5M&buffer-size=5242880",
        server.addr
    );
    let src = Store::open_chroot(&root.join("src")).unwrap();
    // 12 MiB that compress badly, so the NAR has three parts.
    let mut data = Vec::with_capacity(12 << 20);
    let mut x: u32 = 1;
    while data.len() < 12 << 20 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        data.extend_from_slice(&x.to_le_bytes());
    }
    let p = src.add_text("big", &data, &BTreeSet::new()).unwrap();
    let cache = open(&url);
    cache.init_for_writing(&src.dir).unwrap();
    let info = PathInfo {
        ca: None,
        ..src.query_info(&p).unwrap().unwrap()
    };
    let ni = cache
        .add_path(&src.dir, &src.real_path(&p), &info, &[], &[])
        .unwrap();

    let log = server.log();
    let parts: Vec<&String> = log.iter().filter(|l| l.contains("partNumber=")).collect();
    assert_eq!(parts.len(), 3, "{log:?}");
    assert!(
        log.iter()
            .any(|l| l.starts_with("POST /big/prefix/nar/") && l.contains("?uploads ")),
        "{log:?}"
    );
    let st = server.state.lock().unwrap();
    assert!(
        st.objects.contains_key(&format!("prefix/{}", ni.url)),
        "{:?}",
        st.objects.keys()
    );
    drop(st);

    let mut dst = Store::open_chroot(&root.join("dst")).unwrap();
    dst.set_substituters(Substituters::new(vec![open(&url)], Vec::new(), false, 4));
    assert!(
        dst.substitute_paths(std::slice::from_ref(&p))
            .unwrap()
            .is_empty()
    );
    assert_eq!(std::fs::read(dst.real_path(&p)).unwrap(), data);
    remove(&root);
}

#[test]
fn s3_names_are_checked_before_sending() {
    setup_env();
    let server = S3Server::start("c");
    let cache = open(&format!("s3://c?endpoint={}&scheme=http", server.addr));
    for bad in ["../x", "nar/../../x", "a//b", "x?y", "a b"] {
        assert!(cache.get_file(bad).is_err(), "{bad}");
        assert!(cache.file_exists(bad).is_err(), "{bad}");
    }
    assert!(server.log().is_empty(), "{:?}", server.log());
}

#[test]
fn s3_parameters() {
    setup_env();
    let root = scratch("parameters");
    let server = S3Server::start("c");
    let url = format!(
        "s3://c?endpoint=http://{}&storage-class=STANDARD_IA&write-nar-listing=true&index-debug-info=true\
         &narinfo-compression=xz&ls-compression=br&compression=zstd",
        server.addr
    );
    let src = Store::open_chroot(&root.join("src")).unwrap();
    let id = "0123456789abcdef0123456789abcdef012345";
    let dir = root.join("tree/lib/debug/.build-id/ab");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{id}.debug")), "x").unwrap();
    std::fs::write(dir.join("other.debug"), "x").unwrap();
    let p = src
        .add_path(
            &root.join("tree"),
            "t",
            cranix_core::FileIngestion::Recursive,
            None,
        )
        .unwrap();
    let info = PathInfo {
        ca: None,
        ..src.query_info(&p).unwrap().unwrap()
    };
    let cache = open(&url);
    let ni = cache
        .add_path(&src.dir, &src.real_path(&p), &info, &[], &[])
        .unwrap();
    assert!(ni.url.ends_with(".nar.zst"), "{}", ni.url);

    let read = |rel: &str| String::from_utf8(cache.get_file(rel).unwrap().unwrap()).unwrap();
    let narinfo = format!("{}.narinfo", p.hash_part());
    assert!(read(&narinfo).starts_with("StorePath: "));
    assert!(read(&format!("{}.ls", p.hash_part())).contains("\"narOffset\":"));
    let link: serde_json::Value =
        serde_json::from_str(&read(&format!("debuginfo/ab{id}.debug"))).unwrap();
    assert_eq!(link["archive"], format!("../{}", ni.url));
    assert_eq!(link["member"], format!("lib/debug/.build-id/ab/{id}.debug"));
    let st = server.state.lock().unwrap();
    assert!(!st.objects.contains_key("debuginfo/abother.debug"));
    assert_eq!(st.headers[&narinfo]["content-encoding"], "xz");
    assert!(st.objects[&narinfo].starts_with(b"\xfd7zXZ"));
    for h in st.headers.values() {
        assert_eq!(h["x-amz-storage-class"], "STANDARD_IA");
        assert!(h["authorization"].contains("x-amz-storage-class"));
        assert_eq!(h["content-md5"].len(), 24);
    }
    drop(st);
    remove(&root);

    for (param, error) in [
        (
            "multipart-chunk-size=3",
            "must be at least 5.0 MiB, got 0.0 KiB",
        ),
        (
            "multipart-chunk-size=6G",
            "must be at most 5.0 GiB, got 6.0 GiB",
        ),
        (
            "compression=foo",
            "option 'compression' has invalid value 'foo'",
        ),
        ("write-nar-listing=x", "invalid value 'x'"),
    ] {
        let e = BinaryCache::open(&format!("s3://c?{param}")).unwrap_err();
        assert!(e.contains(error), "{e}");
    }
    let e = BinaryCache::open("s3://a.b.c?addressing-style=virtual").unwrap_err();
    assert!(e.contains("contains a dot"), "{e}");
}

#[test]
fn each_attempt_has_its_own_signature() {
    setup_env();
    let server = S3Server::start("b");
    server.state.lock().unwrap().busy = 2;
    let cache = BinaryCache::open(&format!("s3://b?endpoint=http://{}", server.addr))
        .unwrap()
        .with_http(
            HttpClient::new()
                .attempts(3)
                .retry_delay(Duration::from_millis(1)),
        );
    assert!(cache.get_file("x").unwrap().is_none());
    let dates = server.state.lock().unwrap().busy_dates.clone();
    assert_eq!(dates.len(), 2);
    assert_ne!(dates[0], dates[1]);
}

#[test]
fn others_can_read_the_files_of_a_cache() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("modes");
    let mode = |name: &str| {
        let m = std::fs::metadata(dir.join(name)).unwrap();
        m.permissions().mode() & 0o777
    };
    std::fs::write(dir.join("ordinary"), "").unwrap();
    let cache = BinaryCache::open(&format!("file://{}", dir.display())).unwrap();
    cache.put_bytes("x.narinfo", b"x", "text/plain").unwrap();
    assert_eq!(mode("x.narinfo"), mode("ordinary"));
    remove(&dir);
}
