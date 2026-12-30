//! `cache serve`, and `signer serve` for a build host without keys.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

struct Scratch(PathBuf);

/// A server, which ends with the test.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        // SAFETY: the process is a child that has not been waited for.
        unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) };
        let _ = self.0.wait();
    }
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let s = Scratch(base.join(format!("cranix-sign-{name}-{}", std::process::id())));
        let _ = fs::remove_dir_all(&s.0);
        fs::create_dir_all(&s.0).unwrap();
        fs::write(
            s.0.join("two.nix"),
            "let d = name: text: derivation { inherit name; system = builtins.currentSystem; builder = \"/bin/sh\"; \
             args = [ \"-c\" \"echo ${text} > $out\" ]; }; in d \"two\" \"after ${d \"one\" \"first\"}\"",
        )
        .unwrap();
        s
    }

    fn command(&self, config: &str, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.args(args)
            .current_dir(&self.0)
            .env("HOME", self.0.join("home"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_CACHE_HOME", self.0.join("cache-home"))
            .env("NIX_CONF_DIR", self.0.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_CONFIG", "substituters =\nsandbox = false")
            .env("CRANIX_CONFIG", config);
        c
    }

    fn run(&self, config: &str, args: &[&str]) -> Result<String, String> {
        let o = self.command(config, args).output().unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap()),
            false => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
        }
    }

    /// Makes the key `name` in a file, and returns the public key.
    fn key(&self, name: &str) -> String {
        let secret = self
            .run("", &["key", "generate-secret", "--key-name", name])
            .unwrap();
        fs::write(self.0.join(name), &secret).unwrap();
        let mut c = self.command("", &["key", "convert-secret-to-public"]);
        let mut c = c
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin
            .take()
            .unwrap()
            .write_all(secret.as_bytes())
            .unwrap();
        let out = c.wait_with_output().unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn narinfos(&self, cache: &str) -> Vec<String> {
        let mut all: Vec<String> = fs::read_dir(self.0.join(cache))
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "narinfo"))
            .map(|p| fs::read_to_string(p).unwrap())
            .collect();
        all.sort();
        all
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The head and the body of the answer to `request`.
fn ask(address: &str, request: &str) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(address).unwrap();
    write!(s, "{request} HTTP/1.1\r\nHost: test\r\n\r\n").unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    let end = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(all[..end].to_vec()).unwrap();
    (head, all[end + 4..].to_vec())
}

#[test]
fn a_cache_is_served_with_signatures() {
    let s = Scratch::new("cache");
    let public = s.key("served-1");
    let cache = format!("file://{}/cache", s.0.display());
    let store = s.0.join("a");
    let store = store.to_str().unwrap();
    let build = ["--store", store, "build", "--no-link", "two.nix"];
    s.run("", &[&build[..], &["--print-out-paths"]].concat())
        .unwrap();
    let copy = ["--store", store, "copy", "--to", &cache, "-f", "two.nix"];
    s.run("", &copy).unwrap();
    assert_eq!(s.narinfos("cache").len(), 2);

    let sign = format!("secret-key-files = {}", s.0.join("served-1").display());
    let e = s
        .run("", &["cache", "serve", "--sign", &cache])
        .unwrap_err();
    assert!(e.contains("set secret-key-files or signer"), "{e}");
    let serve = [
        "cache",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--sign",
        &cache,
    ];
    let mut server = s
        .command(&sign, &serve)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut url = String::new();
    BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut url)
        .unwrap();
    let _server = Server(server);
    let url = url.trim();
    let address = url.strip_prefix("http://").unwrap();

    let (head, body) = ask(address, "GET /nix-cache-info");
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    assert!(head.contains("Content-Type: text/x-nix-cache-info"));
    assert!(body.starts_with(b"StoreDir: "));
    let info = &s.narinfos("cache")[0];
    let field = |name: &str| {
        let line = info.lines().find_map(|l| l.strip_prefix(name));
        line.unwrap().trim().to_string()
    };
    let hash = field("StorePath:");
    let hash = &hash.rsplit('/').next().unwrap()[..32];
    // The second answer is the one that was signed for the first.
    for _ in 0..2 {
        let (head, body) = ask(address, &format!("GET /{hash}.narinfo"));
        assert!(head.contains("Content-Type: text/x-nix-narinfo"), "{head}");
        assert!(String::from_utf8(body).unwrap().contains("Sig: served-1:"));
    }
    let nar = field("URL:");
    let (head, body) = ask(address, &format!("GET /{nar}"));
    assert!(
        head.contains("Content-Type: application/x-nix-nar"),
        "{head}"
    );
    assert_eq!(body, fs::read(s.0.join("cache").join(&nar)).unwrap());
    for (request, status) in [
        (format!("HEAD /{hash}.narinfo"), 200),
        (format!("HEAD /{}.narinfo", "0".repeat(32)), 404),
        (format!("GET /{}.narinfo", "0".repeat(32)), 404),
        ("GET /nar/none.nar".into(), 404),
        ("GET /../two.nix".into(), 400),
        ("PUT /nix-cache-info".into(), 405),
    ] {
        let (head, _) = ask(address, &request);
        let want = format!("HTTP/1.1 {status} ");
        assert!(head.starts_with(&want), "{request}: {head}");
    }

    // A store that trusts the key takes the paths from the server.
    fs::rename(store, s.0.join("old")).unwrap();
    let from = |keys: &str| {
        let caches = ["--store", store, "--option", "substituters", url];
        let keys = ["--option", "trusted-public-keys", keys];
        let build = ["build", "--no-link", "--max-jobs", "0", "two.nix"];
        s.run("", &[&caches[..], &keys, &build].concat())
    };
    assert!(from("").is_err());
    from(&public).unwrap();
}

#[test]
fn a_signer_signs_what_it_finds_in_the_cache() {
    let s = Scratch::new("signer");
    let public = s.key("signer-1");
    let (socket, log) = (s.0.join("sock"), s.0.join("audit.jsonl"));
    let config = |more: &str| {
        format!(
            "secret-key-files = {0}/signer-1\nsigner-verify-from = file://{0}/cache\nsigner-audit-log = {1}\n{more}",
            s.0.display(),
            log.display()
        )
    };
    let start = |more: &str| {
        let serve = ["signer", "serve", "--socket", socket.to_str().unwrap()];
        let server = Server(
            s.command(&config(more), &serve)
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
        server
    };
    let signer = format!("unix://{}", socket.display());
    let build = |store: &str, cache: &str| {
        let cache = format!("file://{}", s.0.join(cache).display());
        let store = s.0.join(store);
        let args = ["--store", store.to_str().unwrap(), "--signer", &signer];
        let build = ["build", "--no-link", "--upload-to", &cache, "two.nix"];
        s.run("", &[&args[..], &build].concat())
    };
    let decisions = |decision: &str| {
        let text = fs::read_to_string(&log).unwrap_or_default();
        let want = format!("\"decision\":\"{decision}\"");
        text.lines().filter(|l| l.contains(&want)).count()
    };

    let server = start("");
    build("a", "cache").unwrap();
    let infos = s.narinfos("cache");
    assert_eq!(infos.len(), 2);
    assert!(
        infos.iter().all(|i| i.contains("Sig: signer-1:")),
        "{infos:?}"
    );
    assert_eq!(decisions("signed"), 2);
    let args = ["key", "convert-secret-to-public", "--signer", &signer];
    if let Ok(key) = s.run("", &args) {
        assert_eq!(key.trim(), public);
    }
    // It does not find what goes to another cache.
    let _ = build("b", "elsewhere");
    assert!(decisions("refused") > 0);
    let signed = decisions("signed");
    drop(server);

    // The signatures of the log count for the limit.
    let _server = start("signer-rate-limit = 2");
    let _ = fs::remove_dir_all(s.0.join("cache"));
    let refused = decisions("refused");
    let _ = build("c", "cache");
    assert!(decisions("refused") > refused);
    assert_eq!(decisions("signed"), signed);
}

#[test]
fn a_signer_needs_a_key_and_something_to_check_against() {
    let s = Scratch::new("signer-args");
    s.key("k-1");
    let key = format!("secret-key-files = {}/k-1\n", s.0.display());
    let serve = ["signer", "serve", "--stdio"];
    for (config, args, error) in [
        ("", &serve[..], "no keys"),
        (&key, &serve, "set signer-verify-from or"),
        (
            &format!("{key}signer-verify-from = file:///tmp\nsigner-allow = all"),
            &serve,
            "unknown kind 'all'",
        ),
        ("", &["signer"], "usage: cranix signer"),
        ("", &["signer", "serve"], "usage: cranix signer"),
        ("", &["signer", "serve", "--loud"], "unknown argument"),
        ("", &["signer", "serve", "--socket"], "requires 1 argument(s)"),
    ] {
        let e = s.run(config, args).unwrap_err();
        assert!(e.contains(error), "{args:?}: {e}");
    }
    // What does not speak the protocol is turned away.
    let mut c = s.command(
        &format!("{key}signer-verify-from = file://{}", s.0.display()),
        &serve,
    );
    let mut c = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(b"GET / HTTP/1.1\r\n\r\n");
    let o = c.wait_with_output().unwrap();
    let e = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(e.contains("is not a cranix signer client"), "{e}");
}
