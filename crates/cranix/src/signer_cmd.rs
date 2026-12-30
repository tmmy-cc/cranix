//! `signer serve`: signs store paths for build machines that hold no key.
//!
//! The signer runs on the host with the key (a file, or better a PKCS#11
//! token), over SSH with `--stdio` or on a Unix socket with `--socket`,
//! and speaks the protocol of [`cranix_store::signer::remote`]. It signs a
//! path only when
//!
//! - it found the path's NAR in one of `signer-verify-from` and the NAR
//!   has the hash and size of the fingerprint and contains every
//!   reference the fingerprint claims, or
//! - the request carries a DSSE provenance envelope signed by one of
//!   `signer-trusted-builders` whose subject is the path with that NAR
//!   hash.
//!
//! Other messages (realisations, DSSE envelopes, image signatures) are
//! signed only when `signer-allow` names their kind. At most
//! `signer-rate-limit` signatures go out per minute, counted across
//! processes through the audit log, and every request, signed or refused,
//! is appended to `signer-audit-log`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::signing::{PublicKey, SignerRef};
use cranix_core::wire::{ReadExt, WriteExt, bad};
use cranix_core::{StoreDir, StorePath};
use cranix_sbom::dsse;
use cranix_store::binary_cache::{BinaryCache, Compression, read_signers};
use cranix_store::refs::Scanner;
use cranix_store::settings::Settings;
use cranix_store::signer::remote::{
    OP_PUBLIC_KEY, OP_SIGN_DATA, OP_SIGN_PATHS, PROTOCOL_VERSION, SIGNER_MAGIC_1, SIGNER_MAGIC_2,
};
use cranix_store::substitute::open_cache;

const USAGE: &str = "usage: cranix signer serve (--stdio | --socket PATH) [--key KEY]...";
const KINDS: &[&str] = &["realisation", "dsse", "cosign", "raw"];

pub fn cmd_signer(
    settings: &Settings,
    default_log: PathBuf,
    args: &[String],
) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(USAGE.into());
    };
    if sub != "serve" {
        return Err(USAGE.into());
    }
    let mut stdio = false;
    let mut socket = None;
    let mut keys: Vec<String> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--stdio" => stdio = true,
            "--socket" => socket = Some(it.next().ok_or("--socket requires an argument")?.clone()),
            "--key" | "-k" => keys.push(it.next().ok_or("--key requires an argument")?.clone()),
            f => return Err(format!("signer serve: unknown argument '{f}'\n{USAGE}")),
        }
    }
    if stdio == socket.is_some() {
        return Err(USAGE.into());
    }
    let state = Arc::new(Server::new(settings, default_log, &keys)?);
    if stdio {
        let peer = std::env::var("SSH_CLIENT")
            .ok()
            .and_then(|c| c.split_whitespace().next().map(|h| format!("ssh:{h}")));
        let peer = peer.unwrap_or_else(|| "stdio".into());
        return state.serve(io::stdin().lock(), io::stdout().lock(), &peer);
    }
    let path = socket.unwrap();
    let _ = fs::remove_file(&path);
    let listener = UnixListener::bind(&path).map_err(|e| format!("listening on '{path}': {e}"))?;
    eprintln!(
        "signer listening on '{path}' with keys {}",
        state.key_names().join(", ")
    );
    for conn in listener.incoming() {
        let Ok(conn) = conn else { continue };
        let state = state.clone();
        std::thread::spawn(move || {
            let peer = peer_of(&conn);
            let Ok(w) = conn.try_clone() else { return };
            if let Err(e) = state.serve(&conn, w, &peer) {
                eprintln!("signer: {peer}: {e}");
            }
        });
    }
    Ok(())
}

/// `uid:<n>` of the process at the other end of a Unix socket.
fn peer_of(s: &UnixStream) -> String {
    use std::os::fd::AsRawFd;
    let fd = s.as_raw_fd();
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred and len are valid for the call.
        let r = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        if r == 0 {
            return format!("uid:{} pid:{}", cred.uid, cred.pid);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: uid and gid are valid for the call.
        if unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0 {
            return format!("uid:{uid}");
        }
    }
    "unix".into()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

struct Audit {
    file: fs::File,
    /// When the signatures of the last minute were made.
    recent: VecDeque<u64>,
}

struct Server {
    keys: BTreeMap<String, SignerRef>,
    caches: Vec<BinaryCache>,
    builders: Vec<PublicKey>,
    allow: BTreeSet<String>,
    rate: u64,
    audit: Mutex<Audit>,
    log_path: PathBuf,
}

impl Server {
    fn new(s: &Settings, default_log: PathBuf, keys: &[String]) -> Result<Server, String> {
        let mut s = s.clone();
        // A signer does not forward to another signer.
        s.signer.clear();
        let refs: Vec<&str> = if keys.is_empty() {
            s.secret_key_files.iter().map(String::as_str).collect()
        } else {
            keys.iter().map(String::as_str).collect()
        };
        let signers = read_signers(refs, &s)?;
        if signers.is_empty() {
            return Err("signer serve: no keys; pass --key or set secret-key-files".into());
        }
        let mut map = BTreeMap::new();
        for k in signers {
            // Opening the key now asks for the PIN once, at start, and
            // fails early when the token is missing.
            let name = k.public_key()?.name;
            map.insert(name, k);
        }
        let caches = s
            .signer_verify_from
            .iter()
            .map(|u| open_cache(u, &s))
            .collect::<Result<Vec<_>, _>>()?;
        let builders = s
            .signer_trusted_builders
            .iter()
            .map(|k| PublicKey::parse(k))
            .collect::<Result<Vec<_>, _>>()?;
        if caches.is_empty() && builders.is_empty() {
            return Err("signer serve: set signer-verify-from or signer-trusted-builders, or the signer could not check any path".into());
        }
        for k in &s.signer_allow {
            if !KINDS.contains(&k.as_str()) {
                return Err(format!(
                    "signer-allow: unknown kind '{k}' (known: {})",
                    KINDS.join(", ")
                ));
            }
        }
        let log_path = if s.signer_audit_log.is_empty() {
            default_log
        } else {
            PathBuf::from(&s.signer_audit_log)
        };
        if let Some(d) = log_path.parent() {
            fs::create_dir_all(d).map_err(|e| format!("creating '{}': {e}", d.display()))?;
        }
        let recent = recent_signatures(&log_path);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&log_path)
            .map_err(|e| format!("opening the audit log '{}': {e}", log_path.display()))?;
        Ok(Server {
            keys: map,
            caches,
            builders,
            allow: s.signer_allow.iter().cloned().collect(),
            rate: s.signer_rate_limit,
            audit: Mutex::new(Audit { file, recent }),
            log_path,
        })
    }

    fn key_names(&self) -> Vec<String> {
        self.keys.keys().cloned().collect()
    }

    fn key(&self, name: &str) -> Result<&SignerRef, String> {
        if name.is_empty() {
            return match self.keys.len() {
                1 => Ok(self.keys.values().next().unwrap()),
                _ => Err(format!(
                    "this signer holds several keys ({}); name one with ?key=",
                    self.key_names().join(", ")
                )),
            };
        }
        self.keys
            .get(name)
            .ok_or_else(|| format!("this signer has no key '{name}'"))
    }

    fn serve(&self, r: impl Read, w: impl Write, peer: &str) -> Result<(), String> {
        let mut r = BufReader::new(r);
        let mut w = BufWriter::new(w);
        let io = |e: io::Error| format!("talking to {peer}: {e}");
        if r.read_u64().map_err(io)? != SIGNER_MAGIC_1 {
            return Err(format!("{peer} is not a cranix signer client"));
        }
        let _client_version = r.read_u64().map_err(io)?;
        w.write_u64(SIGNER_MAGIC_2).map_err(io)?;
        w.write_u64(PROTOCOL_VERSION).map_err(io)?;
        w.flush().map_err(io)?;
        loop {
            let op = match r.read_u64() {
                Ok(op) => op,
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(io(e)),
            };
            let reply = match op {
                OP_PUBLIC_KEY => {
                    let key = r.read_string().map_err(io)?;
                    self.key(&key)
                        .and_then(|k| k.public_key())
                        .map(|p| vec![p.to_string()])
                }
                OP_SIGN_PATHS => {
                    let key = r.read_string().map_err(io)?;
                    let n = r.read_u64().map_err(io)?;
                    if n > cranix_store::signer::remote::MAX_BATCH as u64 {
                        return Err(io(bad("batch too large")));
                    }
                    let mut items = Vec::new();
                    for _ in 0..n {
                        let fp = r.read_string().map_err(io)?;
                        let url = r.read_string().map_err(io)?;
                        let prov = r.read_bytes().map_err(io)?;
                        items.push((fp, url, prov));
                    }
                    self.sign_paths(peer, &key, &items)
                }
                OP_SIGN_DATA => {
                    let key = r.read_string().map_err(io)?;
                    let kind = r.read_string().map_err(io)?;
                    let n = r.read_u64().map_err(io)?;
                    if n > cranix_store::signer::remote::MAX_BATCH as u64 {
                        return Err(io(bad("batch too large")));
                    }
                    let data = (0..n)
                        .map(|_| r.read_bytes())
                        .collect::<io::Result<Vec<_>>>()
                        .map_err(io)?;
                    self.sign_data(peer, &key, &kind, &data)
                }
                op => return Err(format!("{peer} sent unknown operation {op}")),
            };
            match reply {
                Ok(v) => {
                    w.write_u64(0).map_err(io)?;
                    w.write_strings(v.iter().map(String::as_str)).map_err(io)?;
                }
                Err(e) => {
                    w.write_u64(1).map_err(io)?;
                    w.write_str(&e).map_err(io)?;
                }
            }
            w.flush().map_err(io)?;
        }
    }

    /// Appends one line per decision and fsyncs, so that a signature never
    /// leaves without its log entry on disk.
    fn log(&self, audit: &mut Audit, entries: &[serde_json::Value]) -> Result<(), String> {
        let mut text = String::new();
        for e in entries {
            text.push_str(&e.to_string());
            text.push('\n');
        }
        audit
            .file
            .write_all(text.as_bytes())
            .and_then(|_| audit.file.sync_data())
            .map_err(|e| format!("writing the audit log '{}': {e}", self.log_path.display()))
    }

    /// Reserves `n` signatures within the rate limit.
    fn reserve(&self, audit: &mut Audit, n: usize) -> Result<(), String> {
        let t = now();
        while audit.recent.front().is_some_and(|&s| s + 60 <= t) {
            audit.recent.pop_front();
        }
        if self.rate > 0 && (audit.recent.len() + n) as u64 > self.rate {
            return Err(format!(
                "rate limit of {} signatures per minute reached",
                self.rate
            ));
        }
        audit.recent.extend(std::iter::repeat_n(t, n));
        Ok(())
    }

    fn sign_paths(
        &self,
        peer: &str,
        key: &str,
        items: &[(String, String, Vec<u8>)],
    ) -> Result<Vec<String>, String> {
        let signer = self.key(key)?.clone();
        // Checking fetches NARs, which can take a while; it runs without
        // holding the log.
        let checks: Vec<Result<String, String>> = items
            .iter()
            .map(|(fp, url, prov)| self.check_path(fp, url, prov))
            .collect();
        let mut audit = self.audit.lock().unwrap();
        let entry = |fp: &str, decision: &str, reason: &str| {
            let path = fp.split(';').nth(1).unwrap_or("");
            serde_json::json!({ "time": now(), "peer": peer, "key": signer.key_name(), "kind": "path", "path": path,
                "fingerprint": fp, "decision": decision, "reason": reason })
        };
        if let Some((i, Err(e))) = checks.iter().enumerate().find(|(_, c)| c.is_err()) {
            let mut entries = Vec::new();
            for ((fp, _, _), c) in items.iter().zip(&checks) {
                entries.push(match c {
                    Ok(_) => entry(fp, "refused", "another path of the batch was refused"),
                    Err(e) => entry(fp, "refused", e),
                });
            }
            self.log(&mut audit, &entries)?;
            let path = items[i].0.split(';').nth(1).unwrap_or("");
            return Err(format!("not signing '{path}': {e}"));
        }
        if let Err(e) = self.reserve(&mut audit, items.len()) {
            let entries: Vec<_> = items
                .iter()
                .map(|(fp, _, _)| entry(fp, "refused", &e))
                .collect();
            self.log(&mut audit, &entries)?;
            return Err(e);
        }
        let fps: Vec<&[u8]> = items.iter().map(|(fp, _, _)| fp.as_bytes()).collect();
        let sigs = signer.sign_batch(&fps)?;
        let entries: Vec<_> = items
            .iter()
            .zip(&checks)
            .map(|((fp, _, _), c)| entry(fp, "signed", c.as_ref().unwrap()))
            .collect();
        self.log(&mut audit, &entries)?;
        Ok(sigs)
    }

    fn sign_data(
        &self,
        peer: &str,
        key: &str,
        kind: &str,
        data: &[Vec<u8>],
    ) -> Result<Vec<String>, String> {
        let signer = self.key(key)?.clone();
        let mut audit = self.audit.lock().unwrap();
        let entry = |d: &[u8], decision: &str, reason: &str| {
            serde_json::json!({ "time": now(), "peer": peer, "key": signer.key_name(), "kind": kind,
                "sha256": Hash::sha256(d).to_base16(), "decision": decision, "reason": reason })
        };
        let refused = if !self.allow.contains(kind) {
            Some(format!(
                "this signer does not sign '{kind}' messages (signer-allow)"
            ))
        } else {
            self.reserve(&mut audit, data.len()).err()
        };
        if let Some(e) = refused {
            let entries: Vec<_> = data.iter().map(|d| entry(d, "refused", &e)).collect();
            self.log(&mut audit, &entries)?;
            return Err(e);
        }
        let refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
        let sigs = signer.sign_batch(&refs)?;
        let entries: Vec<_> = data
            .iter()
            .map(|d| entry(d, "signed", "allowed kind"))
            .collect();
        self.log(&mut audit, &entries)?;
        Ok(sigs)
    }

    /// Why the path of `fp` may be signed, or why not.
    fn check_path(&self, fp: &str, nar_url: &str, provenance: &[u8]) -> Result<String, String> {
        let f = Fingerprint::parse(fp)?;
        let mut why_not = Vec::new();
        if !provenance.is_empty() && !self.builders.is_empty() {
            match self.check_provenance(&f, provenance) {
                Ok(r) => return Ok(r),
                Err(e) => why_not.push(e),
            }
        }
        for c in &self.caches {
            match self.check_nar(&f, c, nar_url) {
                Ok(r) => return Ok(r),
                Err(e) => why_not.push(e),
            }
        }
        if why_not.is_empty() {
            why_not.push("no NAR source and no provenance to check it against".into());
        }
        Err(why_not.join("; "))
    }

    fn check_provenance(&self, f: &Fingerprint, envelope: &[u8]) -> Result<String, String> {
        let v: serde_json::Value =
            serde_json::from_slice(envelope).map_err(|e| format!("provenance is not JSON: {e}"))?;
        let ok = dsse::verify(&v, &self.builders).map_err(|e| format!("provenance: {e}"))?;
        if ok.payload_type != dsse::IN_TOTO_PAYLOAD_TYPE {
            return Err(format!("provenance has payload type '{}'", ok.payload_type));
        }
        let st: serde_json::Value = serde_json::from_slice(&ok.payload)
            .map_err(|e| format!("provenance statement is not JSON: {e}"))?;
        let want = f.nar_hash.to_base16();
        let matches = st["subject"].as_array().is_some_and(|subs| {
            subs.iter().any(|s| {
                s["name"].as_str() == Some(f.path.as_str())
                    && s["digest"]["sha256"].as_str() == Some(want.as_str())
            })
        });
        if !matches {
            return Err("provenance is about another path or NAR".into());
        }
        Ok(format!("provenance signed by {}", ok.keys.join(", ")))
    }

    fn check_nar(
        &self,
        f: &Fingerprint,
        cache: &BinaryCache,
        hint: &str,
    ) -> Result<String, String> {
        let dir = StoreDir::new(f.store_dir.clone());
        let sp = dir
            .parse(&f.path)
            .map_err(|e| format!("bad store path in fingerprint: {e}"))?;
        let url = if !hint.is_empty() {
            cranix_store::registry::validate_rel(hint)?;
            if !hint.starts_with("nar/") {
                return Err(format!("NAR URL '{hint}' is not under nar/"));
            }
            hint.to_string()
        } else {
            match cache.query_narinfo(&dir, sp.hash_part())? {
                Some(ni) => ni.url,
                None => return Err(format!("'{}' has no NAR of the path", cache.shown())),
            }
        };
        let compression = match url.rsplit('.').next() {
            Some("xz") => Compression::Xz,
            Some("zst") => Compression::Zstd,
            Some("bz2") => Compression::Bzip2,
            Some("nar") => Compression::None,
            _ => return Err(format!("cannot tell the compression of '{url}'")),
        };
        let refs: BTreeSet<StorePath> = f
            .refs
            .iter()
            .map(|r| dir.parse(r))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("bad reference in fingerprint: {e}"))?;
        let err = |e: io::Error| format!("reading '{url}' from '{}': {e}", cache.shown());
        let mut dec = compression.decoder(cache.open_file(&url)?).map_err(err)?;
        let mut sink = HashSink::new(HashAlgo::Sha256);
        let mut scanner = Scanner::new(&refs);
        let mut buf = vec![0u8; 1 << 16];
        loop {
            let n = dec.read(&mut buf).map_err(err)?;
            if n == 0 {
                break;
            }
            sink.write_all(&buf[..n]).map_err(err)?;
            scanner.feed(&buf[..n]);
        }
        let (hash, size) = sink.finish();
        if hash != f.nar_hash || size != f.nar_size {
            return Err(format!(
                "the NAR in '{}' does not match the fingerprint",
                cache.shown()
            ));
        }
        let found = scanner.finish();
        if let Some(missing) = refs.difference(&found).next() {
            return Err(format!(
                "the NAR does not refer to '{}', which the fingerprint claims",
                dir.print(missing)
            ));
        }
        Ok(format!("NAR hashed from '{}'", cache.shown()))
    }
}

/// The fields of `1;<path>;<narHash>;<narSize>;<refs>`.
struct Fingerprint {
    store_dir: String,
    path: String,
    nar_hash: Hash,
    nar_size: u64,
    refs: Vec<String>,
}

impl Fingerprint {
    fn parse(fp: &str) -> Result<Fingerprint, String> {
        let parts: Vec<&str> = fp.splitn(5, ';').collect();
        let [version, path, hash, size, refs] = parts[..] else {
            return Err("malformed fingerprint".into());
        };
        if version != "1" {
            return Err(format!("fingerprint version '{version}' is not 1"));
        }
        let nar_hash = Hash::parse(hash, None)?;
        if nar_hash.algo != HashAlgo::Sha256 {
            return Err("fingerprint NAR hash is not SHA-256".into());
        }
        let nar_size = size
            .parse()
            .map_err(|_| "malformed NAR size in fingerprint".to_string())?;
        let store_dir = Path::new(path)
            .parent()
            .and_then(Path::to_str)
            .ok_or("malformed path in fingerprint")?
            .to_string();
        let refs = refs
            .split(',')
            .filter(|r| !r.is_empty())
            .map(str::to_string)
            .collect();
        Ok(Fingerprint {
            store_dir,
            path: path.to_string(),
            nar_hash,
            nar_size,
            refs,
        })
    }
}

/// The times of the signatures logged in the last minute, so the rate
/// limit holds across the processes that `--stdio` starts.
fn recent_signatures(log: &Path) -> VecDeque<u64> {
    let mut out = VecDeque::new();
    let Ok(f) = fs::File::open(log) else {
        return out;
    };
    let t = now();
    // Only the tail matters; a long log is read from its last megabyte.
    let mut f = f;
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let _ = io::Seek::seek(&mut f, io::SeekFrom::Start(len.saturating_sub(1 << 20)));
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if v["decision"] == "signed"
            && let Some(s) = v["time"].as_u64().filter(|&s| s + 60 > t)
        {
            out.push_back(s);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use cranix_core::signing::SecretKey;

    #[test]
    fn parses_fingerprints() {
        let f = Fingerprint::parse(
            "1;/nix/store/9l3rahv16sipckaksiw988lxyfcihql9-hello-2.12.1;\
             sha256:10y15sjp6ql0a5011sgm6pwfk3shaqiawwq4z2ks63amyphwk59n;121208;\
             /nix/store/dka6i6yj8sgws93wc6m0lmqzhk21kq87-libiconv-107",
        )
        .unwrap();
        assert_eq!(f.store_dir, "/nix/store");
        assert_eq!(f.nar_size, 121208);
        assert_eq!(
            f.refs,
            ["/nix/store/dka6i6yj8sgws93wc6m0lmqzhk21kq87-libiconv-107"]
        );
        assert!(Fingerprint::parse("2;a;b;c;d").is_err());
        assert!(Fingerprint::parse("1;/nix/store/x;sha1:abc;1;").is_err());
    }

    /// A signer that trusts the provenance of one builder, with its log.
    fn server(tag: &str, builder: &SecretKey) -> (Server, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("cranix-signer-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let mut files = Vec::new();
        for name in ["one", "two"] {
            let file = tmp.join(name);
            fs::write(&file, SecretKey::generate(name).unwrap().to_string()).unwrap();
            files.push(file.to_str().unwrap().to_string());
        }
        let settings = Settings {
            signer_trusted_builders: vec![builder.to_public().to_string()],
            signer_allow: vec!["raw".into()],
            signer_rate_limit: 4,
            ..Default::default()
        };
        let log = tmp.join("log/audit");
        (Server::new(&settings, log, &files).unwrap(), tmp)
    }

    #[test]
    fn provenance_vouches_for_its_path_alone() {
        let builder = SecretKey::generate("builder").unwrap();
        let (server, tmp) = server("provenance", &builder);
        let path = "/nix/store/9l3rahv16sipckaksiw988lxyfcihql9-hello";
        let hash = Hash::sha256(b"nar");
        let fp = format!("1;{path};{hash};3;");
        let envelope = |key: &SecretKey, ty: &str, name: &str, digest: &str| {
            let statement = serde_json::json!({
                "subject": [{ "name": name, "digest": { "sha256": digest } }],
            });
            let key: SignerRef = Arc::new(key.clone());
            let e = dsse::sign(ty, statement.to_string().as_bytes(), &[key]).unwrap();
            e.to_string().into_bytes()
        };
        let digest = hash.to_base16();
        let in_toto = dsse::IN_TOTO_PAYLOAD_TYPE;
        let check = |e: &[u8]| server.check_path(&fp, "", e);

        let good = envelope(&builder, in_toto, path, &digest);
        assert_eq!(check(&good).unwrap(), "provenance signed by builder");
        let refused = |e: &[u8], why: &str| {
            let got = check(e).unwrap_err();
            assert!(got.contains(why), "{got}");
        };
        let another = SecretKey::generate("builder").unwrap();
        refused(&envelope(&another, in_toto, path, &digest), "provenance: ");
        refused(
            &envelope(&builder, "text/plain", path, &digest),
            "payload type",
        );
        let other = "provenance is about another path or NAR";
        refused(&envelope(&builder, in_toto, "/nix/store/x", &digest), other);
        refused(&envelope(&builder, in_toto, path, &"0".repeat(64)), other);
        refused(b"{", "provenance is not JSON");
        refused(b"", "no NAR source and no provenance");

        // One path that is refused keeps the batch from being signed.
        let item = |e: Vec<u8>| (fp.clone(), String::new(), e);
        let batch = [item(good.clone()), item(Vec::new())];
        assert!(server.sign_paths("peer", "one", &batch).is_err());
        assert_eq!(
            server.sign_paths("peer", "one", &batch[..1]).unwrap().len(),
            1
        );
        let log = fs::read_to_string(tmp.join("log/audit")).unwrap();
        assert!(log.contains("another path of the batch was refused"));
        assert_eq!(log.matches("\"decision\":\"signed\"").count(), 1);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn data_is_signed_by_kind_and_within_the_limit() {
        let (server, tmp) = server("data", &SecretKey::generate("builder").unwrap());
        let sign = |key: &str, kind: &str, n: usize| {
            server.sign_data("peer", key, kind, &vec![b"data".to_vec(); n])
        };
        assert_eq!(sign("two", "raw", 3).unwrap().len(), 3);
        for (key, kind, n, why) in [
            ("one", "dsse", 1, "does not sign 'dsse'"),
            ("one", "raw", 2, "rate limit of 4"),
            ("", "raw", 1, "several keys (one, two)"),
            ("three", "raw", 1, "no key 'three'"),
        ] {
            let e = sign(key, kind, n).unwrap_err();
            assert!(e.contains(why), "{e}");
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_signer_needs_keys_and_something_to_check() {
        let log = std::env::temp_dir().join("cranix-signer-none");
        let new = |s: Settings, keys: &[String]| Server::new(&s, log.clone(), keys).err().unwrap();
        assert!(new(Settings::default(), &[]).contains("no keys"));
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            cmd_signer(&Settings::default(), log.clone(), &args).unwrap_err()
        };
        assert!(run(&[]).starts_with("usage"));
        assert!(run(&["serve"]).starts_with("usage"));
        assert!(run(&["serve", "--stdio", "--socket", "x"]).starts_with("usage"));
        assert!(run(&["serve", "--nope"]).contains("unknown argument '--nope'"));
    }
}
