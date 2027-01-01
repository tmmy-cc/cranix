//! Client for binary caches in Nix's format: a `nix-cache-info` file,
//! one `<hash>.narinfo` per store path and compressed NARs under `nar/`.
//! `file://` caches are directories; `http(s)://` caches are accessed
//! through an [`HttpClient`], which also uploads to caches that accept
//! `PUT`, `s3://` caches through [`crate::s3`]. Another store of this machine
//! answers like a cache. A [`NarinfoCache`] can remember lookups between runs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};

use cranix_core::hash::{HashAlgo, HashSink};
use cranix_core::signing::{SecretKey, SignerRef};
use cranix_core::{NarInfo, StoreDir, nar};

pub use crate::compression::Compression;
use crate::compression::{Effort, Encoder};
use crate::http::HttpClient;
use crate::narinfo_cache::NarinfoCache;
use crate::registry::{Layout, Registry};
use crate::store_source::StoreSource;
use crate::{PathInfo, Result, fsutil};

/// Passes reads through while hashing and counting the bytes.
struct HashingReader<R> {
    inner: R,
    sink: HashSink,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.sink.write_all(&buf[..n])?;
        Ok(n)
    }
}

/// Passes writes through while hashing and counting the bytes.
struct HashingWriter<W> {
    inner: W,
    sink: HashSink,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(b)?;
        self.sink.write_all(&b[..n])?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Feeds the NAR stream to both the NAR hasher and the compressor.
struct Tee<'a, A, B>(&'a mut A, &'a mut B);

impl<A: Write, B: Write> Write for Tee<'_, A, B> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write_all(b)?;
        self.1.write_all(b)?;
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.1.flush()
    }
}

#[derive(Clone, Debug)]
pub struct CacheInfo {
    pub store_dir: String,
    pub priority: u32,
    pub want_mass_query: bool,
}

impl Default for CacheInfo {
    fn default() -> Self {
        CacheInfo {
            store_dir: crate::named_store_dir().as_str().to_string(),
            priority: 50,
            want_mass_query: false,
        }
    }
}

impl CacheInfo {
    /// Parses `nix-cache-info`; missing or malformed fields keep their
    /// defaults.
    pub fn parse(data: &[u8]) -> CacheInfo {
        let mut info = CacheInfo::default();
        for line in String::from_utf8_lossy(data).lines() {
            match line.split_once(':').map(|(k, v)| (k.trim(), v.trim())) {
                Some(("StoreDir", v)) => info.store_dir = v.to_string(),
                Some(("Priority", v)) => info.priority = v.parse().unwrap_or(info.priority),
                Some(("WantMassQuery", v)) => info.want_mass_query = v == "1",
                _ => {}
            }
        }
        info
    }
}

/// Prefixes of access tokens issued by GitLab and GitHub.
const TOKEN_PREFIXES: &[&str] = &[
    "glpat-",
    "glptt-",
    "gldt-",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
];

/// Whether a URL path segment looks like a secret: a known token prefix,
/// or 20 or more characters of `[A-Za-z0-9_.-]` holding a run of 16 or more
/// letters and digits with a digit among them (random strings, unlike
/// names made of words), that are not a store path hash, a NAR file name
/// or a narinfo name.
fn looks_like_token(seg: &str) -> bool {
    if TOKEN_PREFIXES.iter().any(|p| seg.starts_with(p)) {
        return true;
    }
    let charset = seg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    let random_run = seg
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|r| r.len() >= 16 && r.chars().any(|c| c.is_ascii_digit()));
    if seg.len() < 20 || !charset || !random_run {
        return false;
    }
    // `<hash>`, `<hash>-name`, `<hash>.narinfo`, `<filehash>.nar.xz`.
    let head = seg.split(['.', '-']).next().unwrap_or("");
    let nix32 = |s: &str| {
        s.bytes()
            .all(|c| cranix_core::base32::ALPHABET.contains(&c))
    };
    !((head.len() == 32 || head.len() == 52) && nix32(head))
}

/// Whether a query parameter's value is a secret, judged by its name.
fn secret_param(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "token",
        "key",
        "secret",
        "password",
        "passwd",
        "auth",
        "credential",
    ]
    .iter()
    .any(|w| k.contains(w))
}

/// `url` as messages show it: without its user information, which Nix
/// strips since 2.35, and with the secrets hidden: path segments that look
/// like access tokens become `<redacted>`, and so do the values of query
/// parameters named like tokens, keys, secrets, passwords or
/// authentication. The scheme, host, port and the other parameters stay as
/// they are.
pub fn redact_url(url: &str) -> String {
    let (main, query) = match url.split_once('?') {
        Some((m, q)) => (m, Some(q)),
        None => (url, None),
    };
    let (scheme, rest) = match main.split_once("://") {
        Some((s, r)) => (Some(s), r),
        None => (None, main),
    };
    let (authority, path) = match (scheme, rest.split_once('/')) {
        (Some(_), Some((a, p))) => (Some(a), Some(p)),
        (Some(_), None) => (Some(rest), None),
        (None, _) => (None, Some(rest)),
    };
    let mut out = String::new();
    if let Some(s) = scheme {
        out.push_str(s);
        out.push_str("://");
    }
    if let Some(a) = authority {
        // The user information never goes in a message.
        match a.rsplit_once('@') {
            Some((_, host)) => out.push_str(host),
            None => out.push_str(a),
        }
    }
    if let Some(p) = path {
        if authority.is_some() {
            out.push('/');
        }
        let segs: Vec<&str> = p.split('/').collect();
        let shown: Vec<&str> = segs
            .iter()
            .enumerate()
            .map(|(i, s)| {
                if looks_like_token(s) && !(i > 0 && segs[i - 1] == "nar") {
                    "<redacted>"
                } else {
                    s
                }
            })
            .collect();
        out.push_str(&shown.join("/"));
    }
    if let Some(q) = query {
        out.push('?');
        let params: Vec<String> = q
            .split('&')
            .map(|kv| match kv.split_once('=') {
                Some((k, _)) if secret_param(k) => format!("{k}=<redacted>"),
                _ => kv.to_string(),
            })
            .collect();
        out.push_str(&params.join("&"));
    }
    out
}

enum Location {
    File(PathBuf),
    Http,
    Registry(Box<dyn Registry>),
    S3(Box<crate::s3::S3>),
    /// A store of this machine, which is only read.
    Store(Box<StoreSource>),
}

pub struct BinaryCache {
    /// The cache URL without its query parameters.
    pub url: String,
    location: Location,
    params: BTreeMap<String, String>,
    options: Options,
    /// Where uploaded NARs go.
    layout: Layout,
    http: HttpClient,
    disk: Option<NarinfoCache>,
    /// The narinfos that were asked for together, by hash part, until they
    /// are looked at.
    ahead: Mutex<HashMap<String, Option<Vec<u8>>>>,
    info: OnceLock<std::result::Result<CacheInfo, String>>,
}

/// The uploads that pack their contents, one for each processor.
static PACKING: Turns = Turns {
    taken: Mutex::new(0),
    changed: Condvar::new(),
};

struct Turns {
    taken: Mutex<usize>,
    changed: Condvar,
}

/// Gives the turn back once it is dropped.
struct Turn(&'static Turns);

impl Turns {
    fn take(&'static self) -> Turn {
        let turns = std::thread::available_parallelism().map_or(1, usize::from);
        let free = self
            .changed
            .wait_while(self.taken.lock().unwrap(), |n| *n >= turns);
        *free.unwrap() += 1;
        Turn(self)
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        *self.0.taken.lock().unwrap() -= 1;
        self.0.changed.notify_one();
    }
}

/// How files are uploaded, from the parameters of the cache's URL.
#[derive(Default)]
struct Options {
    /// `compression` of NARs.
    nar: Option<Compression>,
    /// `compression-level` and `parallel-compression`.
    effort: Effort,
    /// `narinfo-compression`, `ls-compression` and `log-compression`.
    narinfo: Option<Compression>,
    ls: Option<Compression>,
    log: Option<Compression>,
    /// `write-nar-listing`.
    listing: bool,
    /// `index-debug-info`.
    debug_info: bool,
}

impl Options {
    fn from_params(params: &BTreeMap<String, String>) -> Result<Options> {
        let method = |name: &str| match params.get(name).filter(|v| !v.is_empty()) {
            None => Ok(None),
            Some(v) => Compression::from_name(v)
                .map(Some)
                .ok_or_else(|| format!("option '{name}' has invalid value '{v}'")),
        };
        let flag = |name: &str| match params.get(name) {
            None => Ok(None),
            Some(v) => crate::settings::parse_bool(name, v).map(Some),
        };
        let nar = method("compression")?;
        let level = match params.get("compression-level").map(String::as_str) {
            None | Some("-1") => None,
            Some(v) => Some(crate::settings::parse_int("compression-level", v)?),
        };
        let parallel = flag("parallel-compression")?.unwrap_or(nar == Some(Compression::Zstd));
        Ok(Options {
            nar,
            effort: Effort { level, parallel },
            narinfo: method("narinfo-compression")?,
            ls: method("ls-compression")?,
            log: method("log-compression")?,
            listing: flag("write-nar-listing")?.unwrap_or(false),
            debug_info: flag("index-debug-info")?.unwrap_or(false),
        })
    }

    /// How the small file `rel` is compressed in transfer.
    fn encoding(&self, rel: &str) -> Option<Compression> {
        match rel {
            r if r.ends_with(".narinfo") => self.narinfo,
            r if r.ends_with(".ls") => self.ls,
            r if r.starts_with("log/") => self.log,
            _ => None,
        }
    }
}

/// The URL without its parameters, and these.
fn split_url(url: &str) -> (String, BTreeMap<String, String>) {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let base = match base {
        "local://" => base,
        _ => base.trim_end_matches('/'),
    };
    let params = query.split('&').filter(|s| !s.is_empty()).map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k.to_string(), v.to_string())
    });
    (base.to_string(), params.collect())
}

/// The `scheme://host` of `url`.
fn origin(url: &str) -> &str {
    let host = url.find("://").map_or(0, |i| i + 3);
    let end = url[host..].find('/').map_or(url.len(), |i| host + i);
    &url[..end]
}

/// The listing of a NAR as Nix writes it to `.ls` files.
fn listing_json(l: &nar::Listing) -> serde_json::Value {
    use serde_json::json;
    match l {
        nar::Listing::File {
            executable,
            size,
            offset,
        } => json!({
            "type": "regular", "executable": executable, "size": size, "narOffset": offset,
        }),
        nar::Listing::Symlink(target) => json!({ "type": "symlink", "target": target }),
        nar::Listing::Directory(entries) => {
            let entries: serde_json::Map<_, _> = entries
                .iter()
                .map(|(n, l)| (n.clone(), listing_json(l)))
                .collect();
            json!({ "type": "directory", "entries": entries })
        }
    }
}

/// The debug info files by build ID in a NAR: the ID and the member.
fn debug_files(root: &nar::Listing) -> Vec<(String, String)> {
    const DIR: &str = "lib/debug/.build-id";
    let entries = |l: &nar::Listing| match l {
        nar::Listing::Directory(e) => e.clone(),
        _ => BTreeMap::new(),
    };
    let hex = |s: &str, len: usize| {
        s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    };
    let mut dir = entries(root);
    for name in DIR.split('/') {
        dir = dir.get(name).map(entries).unwrap_or_default();
    }
    let mut out = Vec::new();
    for (start, files) in dir.iter().filter(|(n, _)| hex(n, 2)) {
        for (file, l) in entries(files) {
            let is_file = matches!(l, nar::Listing::File { .. });
            if is_file && file.strip_suffix(".debug").is_some_and(|f| hex(f, 38)) {
                out.push((format!("{start}{file}"), format!("{DIR}/{start}/{file}")));
            }
        }
    }
    out
}

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn tmp_name(what: &str) -> String {
    format!(
        ".tmp-{what}-{}-{}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Has `write` make the file that then becomes `dest`.
fn replace_file(dest: &Path, write: impl FnOnce(&Path) -> std::io::Result<()>) -> Result<()> {
    let dir = dest.parent().unwrap();
    fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    let tmp = dir.join(tmp_name("upload"));
    write(&tmp).map_err(|e| format!("writing '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, dest).map_err(|e| format!("writing '{}': {e}", dest.display()))
}

/// A reader that tells how much was read, a few times a second.
struct Watched<'a, R> {
    inner: R,
    read: u64,
    told: std::time::Instant,
    tell: &'a (dyn Fn(u64) + Sync),
}

impl<'a, R> Watched<'a, R> {
    fn new(inner: R, tell: &'a (dyn Fn(u64) + Sync)) -> Self {
        Watched {
            inner,
            read: 0,
            told: std::time::Instant::now(),
            tell,
        }
    }
}

impl<R: Read> Read for Watched<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read += n as u64;
        if self.told.elapsed() >= std::time::Duration::from_millis(50) {
            self.told = std::time::Instant::now();
            (self.tell)(self.read);
        }
        Ok(n)
    }
}

impl BinaryCache {
    /// Opens the substituter `url`: a cache as [`BinaryCache::open`] does, or
    /// a store of this machine.
    pub fn open_substituter(url: &str) -> Result<BinaryCache> {
        let (base, params) = split_url(url);
        match StoreSource::open(&base, &params)? {
            Some(s) => BinaryCache::at(base, params, Location::Store(Box::new(s))),
            None => BinaryCache::open(url),
        }
    }

    /// Opens `file:///dir`, `http(s)://host/path`, `s3://bucket`, `gitlab://host/group/project`
    /// or `github://owner/repo`, with optional
    /// `?compression=…&secret-key=…&priority=…` parameters.
    pub fn open(url: &str) -> Result<BinaryCache> {
        let (base, params) = split_url(url);
        let location = if let Some(p) = base.strip_prefix("file://") {
            if !p.starts_with('/') {
                return Err(format!(
                    "binary cache URL '{}' must name an absolute path",
                    redact_url(url)
                ));
            }
            Location::File(PathBuf::from(crate::s3::percent_decode(p)))
        } else if base.starts_with("http://") || base.starts_with("https://") {
            Location::Http
        } else if base.starts_with("s3://") {
            Location::S3(Box::new(crate::s3::S3::open(&base, &params)?))
        } else {
            match crate::registry::open(&base, &params)? {
                Some(r) => Location::Registry(r),
                _ => {
                    return Err(format!(
                        "don't know how to open binary cache '{}'; use a file://, https://, s3://, gitlab:// or github:// URL",
                        redact_url(url)
                    ));
                }
            }
        };
        BinaryCache::at(base, params, location)
    }

    fn at(
        base: String,
        params: BTreeMap<String, String>,
        location: Location,
    ) -> Result<BinaryCache> {
        let layout = Layout::from_params(&params)?;
        let options = Options::from_params(&params)?;
        let http = HttpClient::default().retry_params(&params)?;
        Ok(BinaryCache {
            url: base,
            location,
            params,
            options,
            layout,
            http,
            disk: None,
            ahead: Mutex::default(),
            info: OnceLock::new(),
        })
    }

    /// Makes HTTP requests with `http`, which carries for example the
    /// credentials for this cache. The `retry-*` parameters of the cache's
    /// URL stay in force.
    pub fn with_http(mut self, http: HttpClient) -> BinaryCache {
        self.http = http
            .retry_params(&self.params)
            .expect("`open` checked the parameters");
        self
    }

    /// Signs the manifests a registry cache pushes (cosign signatures in
    /// OCI registries) with `signers`.
    pub fn with_image_signers(mut self, signers: Vec<SignerRef>) -> BinaryCache {
        if let Location::Registry(r) = &mut self.location {
            r.set_image_signers(signers);
        }
        self
    }

    /// Takes the token of a registry cache from `tokens` (Nix's
    /// `access-tokens`, by host) where its URL names no token file.
    pub fn with_access_tokens(mut self, tokens: &BTreeMap<String, String>) -> BinaryCache {
        if let Location::Registry(r) = &mut self.location {
            let mut t = crate::registry::Tokens::from_params(&self.params).unwrap_or_default();
            t.or(tokens.get(r.token_host()));
            r.set_tokens(t);
        }
        self
    }

    /// Whether this cache is a package registry.
    pub fn is_registry(&self) -> bool {
        matches!(self.location, Location::Registry(_))
    }

    /// Remembers narinfo lookups in `disk`, and answers from it while
    /// its entries are fresh. A store of this machine is asked itself.
    pub fn with_narinfo_cache(mut self, disk: NarinfoCache) -> BinaryCache {
        if self.store().is_none() {
            self.disk = Some(disk);
        }
        self
    }

    /// The URL for messages, with its secrets hidden.
    pub fn shown(&self) -> String {
        redact_url(&self.url)
    }

    /// The `trusted` parameter: paths and realisations from this cache are
    /// used even without a signature by one of `trusted-public-keys`.
    pub fn is_trusted(&self) -> bool {
        self.param("trusted")
            .is_some_and(|v| crate::settings::parse_bool("trusted", v).unwrap_or(false))
    }

    /// The keys that `secret-key` and `secret-keys` name.
    pub fn secret_keys(&self) -> impl Iterator<Item = &str> {
        let many = self.param("secret-keys").unwrap_or_default().split(',');
        self.param("secret-key")
            .into_iter()
            .chain(many)
            .filter(|k| !k.is_empty())
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name).map(String::as_str)
    }

    fn file_path(&self, rel: &str) -> Option<PathBuf> {
        match &self.location {
            Location::File(d) => Some(d.join(rel)),
            _ => None,
        }
    }

    fn store(&self) -> Option<&StoreSource> {
        match &self.location {
            Location::Store(s) => Some(s),
            _ => None,
        }
    }

    /// What storing something in a store of this machine fails with.
    fn read_only(&self) -> String {
        format!(
            "the store '{}' is no binary cache to write to",
            self.shown()
        )
    }

    fn registry(&self) -> Option<&dyn Registry> {
        match &self.location {
            Location::Registry(r) => Some(r.as_ref()),
            _ => None,
        }
    }

    /// The `nix-cache-info` of a registry, made from the URL parameters.
    fn s3(&self) -> Option<&crate::s3::S3> {
        match &self.location {
            Location::S3(s) => Some(s),
            _ => None,
        }
    }

    fn registry_cache_info(&self) -> Vec<u8> {
        let dir = self.param("store-dir").unwrap_or("/nix/store");
        let prio = self.param("priority").unwrap_or("50");
        format!("StoreDir: {dir}\nWantMassQuery: 1\nPriority: {prio}\n").into_bytes()
    }

    /// The URL of `rel`, which may be a URL of its own, as the `URL` of a
    /// narinfo is in some caches.
    fn http_url(&self, rel: &str) -> String {
        if rel.contains("://") {
            rel.to_string()
        } else if rel.starts_with('/') {
            format!("{}{rel}", origin(&self.url))
        } else {
            format!("{}/{rel}", self.url)
        }
    }

    /// The client for `url`. It has the client certificate of the cache for
    /// URLs of the same host.
    fn http_for(&self, url: &str) -> HttpClient {
        let mut http = self.http.clone();
        if origin(url) == origin(&self.url) {
            let file = |name| {
                self.param(name)
                    .filter(|f| !f.is_empty())
                    .map(PathBuf::from)
            };
            http = http.tls_client(file("tls-certificate"), file("tls-private-key"));
        }
        http
    }

    /// Reads a small file; `None` when the cache does not have it.
    pub fn get_file(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        if let Some(s) = self.store() {
            return s.get(rel);
        }
        if let Some(p) = self.file_path(rel) {
            return match fs::read(&p) {
                Ok(d) => Ok(Some(d)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(format!("reading '{}': {e}", p.display())),
            };
        }
        if let Some(r) = self.registry() {
            if rel == "nix-cache-info" {
                return Ok(Some(self.registry_cache_info()));
            }
            return r.get(&self.http, rel);
        }
        if let Some(s) = self.s3() {
            crate::registry::validate_rel(rel)?;
            return s.get(&self.http, rel);
        }
        let url = self.http_url(rel);
        let resp = self.http_for(&url).get(&url)?;
        match resp.status {
            200 => resp.decoded(&url).map(Some),
            // S3 answers 403 for objects that do not exist.
            404 | 403 | 410 => Ok(None),
            c => Err(format!(
                "downloading '{}': HTTP status {c}",
                redact_url(&url)
            )),
        }
    }

    /// Streams a file that must exist.
    pub fn open_file(&self, rel: &str) -> Result<Box<dyn Read + Send>> {
        if let Some(s) = self.store() {
            return s.open_nar(rel);
        }
        if let Some(p) = self.file_path(rel) {
            let f = fs::File::open(&p).map_err(|e| format!("opening '{}': {e}", p.display()))?;
            return Ok(Box::new(io::BufReader::new(f)));
        }
        if let Some(r) = self.registry() {
            if rel == "nix-cache-info" {
                return Ok(Box::new(io::Cursor::new(self.registry_cache_info())));
            }
            return r.open(&self.http, rel);
        }
        if let Some(s) = self.s3() {
            crate::registry::validate_rel(rel)?;
            return s.open_file(&self.http, rel);
        }
        let url = self.http_url(rel);
        Ok(Box::new(self.http_for(&url).open(&url)?))
    }

    pub fn file_exists(&self, rel: &str) -> Result<bool> {
        if let Some(s) = self.store() {
            return Ok(s.get(rel)?.is_some());
        }
        if let Some(p) = self.file_path(rel) {
            return Ok(p.exists());
        }
        if let Some(r) = self.registry() {
            return if rel == "nix-cache-info" {
                Ok(true)
            } else {
                r.exists(&self.http, rel)
            };
        }
        if let Some(s) = self.s3() {
            crate::registry::validate_rel(rel)?;
            return s.exists(&self.http, rel);
        }
        let url = self.http_url(rel);
        match self.http_for(&url).head(&url)? {
            200..=299 => Ok(true),
            403 | 404 | 410 => Ok(false),
            s => Err(format!("querying '{}': HTTP status {s}", redact_url(&url))),
        }
    }

    /// Stores the file at `src` as `rel`, replacing any previous one.
    pub fn put_file(&self, rel: &str, src: &Path, content_type: &str) -> Result<()> {
        if self.store().is_some() {
            return Err(self.read_only());
        }
        if let Some(dest) = self.file_path(rel) {
            return replace_file(&dest, |tmp| fs::copy(src, tmp).map(|_| ()));
        }
        if let Some(r) = self.registry() {
            return if rel == "nix-cache-info" {
                Ok(())
            } else {
                r.put(&self.http, rel, src, content_type)
            };
        }
        if let Some(s) = self.s3() {
            crate::registry::validate_rel(rel)?;
            return s.put(&self.http, rel, src, content_type, None);
        }
        let url = self.http_url(rel);
        self.http_for(&url).put_file(&url, src, content_type, None)
    }

    /// Stores `src` as `rel`, compressed in transfer where the parameters of
    /// the cache ask for it.
    pub fn put_encoded(&self, rel: &str, src: &Path, content_type: &str) -> Result<()> {
        let http = matches!(self.location, Location::Http | Location::S3(_));
        let Some(method) = self.options.encoding(rel).filter(|_| http) else {
            return self.put_file(rel, src, content_type);
        };
        let data = fs::read(src).map_err(|e| format!("reading '{}': {e}", src.display()))?;
        let packed = method
            .compress(&data)
            .map_err(|e| format!("compressing '{rel}': {e}"))?;
        let packed = crate::fsutil::TempFile::new("encoded", &packed)?;
        if let Some(s) = self.s3() {
            crate::registry::validate_rel(rel)?;
            return s.put(&self.http, rel, packed.path(), content_type, Some(method));
        }
        let url = self.http_url(rel);
        self.http_for(&url)
            .put_file(&url, packed.path(), content_type, Some(method))
    }

    pub fn put_bytes(&self, rel: &str, data: &[u8], content_type: &str) -> Result<()> {
        if let Some(dest) = self.file_path(rel) {
            return replace_file(&dest, |tmp| fs::write(tmp, data));
        }
        let tmp = crate::fsutil::TempFile::new("put", data)?;
        self.put_encoded(rel, tmp.path(), content_type)
    }

    /// The realisation `id` (`/nix/store/<drv>^<output>`) the cache holds
    /// in `build-trace-v2/<drv name>/<output>.doi`.
    pub fn query_realisation(
        &self,
        id: &crate::realisation::DrvOutput,
    ) -> Result<Option<crate::realisation::Realisation>> {
        let rel = format!(
            "build-trace-v2/{}/{}.doi",
            id.drv_path.base_name(),
            id.output
        );
        let Some(data) = self.get_file(&rel)? else {
            return Ok(None);
        };
        // The file holds the value; the key is the path of the file, as in
        // Nix's `queryRealisation`.
        let value: serde_json::Value = serde_json::from_slice(&data)
            .map_err(|e| format!("parsing realisation '{id}' from '{}': {e}", self.shown()))?;
        let unkeyed = crate::realisation::UnkeyedRealisation::from_json(&value)?;
        let mut r = crate::realisation::Realisation::new(id.clone(), unkeyed.out_path);
        r.signatures = unkeyed.signatures;
        Ok(Some(r))
    }

    /// The realisation the cache of cranix before 2.35 holds in
    /// `realisations/<id>.doi`, where `id` is `<hash modulo>!<output>`.
    pub fn query_realisation_legacy(
        &self,
        id: &str,
    ) -> Result<Option<crate::realisation::Realisation>> {
        let Some(data) = self.get_file(&format!("realisations/{id}.doi"))? else {
            return Ok(None);
        };
        let v: serde_json::Value = serde_json::from_slice(&data)
            .map_err(|e| format!("parsing realisation '{id}' from '{}': {e}", self.shown()))?;
        crate::realisation::Realisation::from_json(&v).map(Some)
    }

    /// Uploads a realisation, signed with `keys` in addition to the
    /// signatures it has.
    pub fn add_realisation(
        &self,
        r: &crate::realisation::Realisation,
        keys: &[SignerRef],
    ) -> Result<()> {
        let mut r = r.clone();
        for k in keys {
            r.sign(k.as_ref())?;
        }
        self.put_bytes(
            &format!(
                "build-trace-v2/{}/{}.doi",
                r.id.drv_path.base_name(),
                r.id.output
            ),
            r.value_json().to_string().as_bytes(),
            "application/json",
        )
    }

    /// `nix-cache-info`, fetched once. A cache without one is taken to
    /// hold `/nix/store` paths.
    pub fn info(&self) -> Result<CacheInfo> {
        if let Some(known) = self.info.get() {
            return known.clone();
        }
        let info = self.find_info();
        // An interrupt tells nothing about the cache.
        crate::interrupt::check()?;
        self.info.get_or_init(|| info).clone()
    }

    fn find_info(&self) -> Result<CacheInfo> {
        let mut info = CacheInfo::default();
        let data = match self.disk.as_ref().and_then(NarinfoCache::cache_info) {
            Some(d) => d,
            None => {
                let d = self.get_file("nix-cache-info")?;
                if let Some(disk) = &self.disk {
                    disk.put_cache_info(&d);
                }
                d
            }
        };
        if let Some(data) = data {
            info = CacheInfo::parse(&data);
        }
        if let Some(p) = self.param("priority").and_then(|p| p.parse().ok()) {
            info.priority = p;
        }
        Ok(info)
    }

    /// Creates `nix-cache-info` for a new cache, and checks the store
    /// directory of an existing one.
    pub fn init_for_writing(&self, dir: &StoreDir) -> Result<()> {
        if self.get_file("nix-cache-info")?.is_none() {
            self.put_bytes(
                "nix-cache-info",
                format!("StoreDir: {}\n", dir.as_str()).as_bytes(),
                "text/x-nix-cache-info",
            )?;
        }
        let info = self.info()?;
        if info.store_dir != dir.as_str() {
            return Err(format!(
                "binary cache '{}' is for store directory '{}', not '{}'",
                self.shown(),
                info.store_dir,
                dir.as_str()
            ));
        }
        Ok(())
    }

    pub fn query_narinfo(&self, dir: &StoreDir, hash_part: &str) -> Result<Option<NarInfo>> {
        let rel = format!("{hash_part}.narinfo");
        let data = match self.disk.as_ref().and_then(|d| d.narinfo(hash_part)) {
            Some(d) => d,
            None => {
                let ahead = self.ahead.lock().unwrap().remove(hash_part);
                let d = match ahead {
                    Some(d) => d,
                    None => self.get_file(&rel)?,
                };
                if let Some(disk) = &self.disk {
                    disk.put_narinfo(hash_part, &d);
                }
                d
            }
        };
        match data {
            Some(d) => NarInfo::parse(
                dir,
                &String::from_utf8_lossy(&d),
                &format!("{}/{rel}", self.shown()),
            )
            .map(Some),
            None => Ok(None),
        }
    }

    /// Asks the cache for the narinfos of `hash_parts` together, for
    /// [`Self::query_narinfo`] to find. Returns those the cache lacks. What
    /// does not come this way is asked for on its own later.
    pub(crate) fn ask_ahead<'a>(&self, hash_parts: &[&'a str]) -> Vec<&'a str> {
        match self.location {
            Location::Http => {}
            Location::File(_) => {
                let lacks = |h: &&str| {
                    let file = self.file_path(&format!("{h}.narinfo"));
                    file.is_some_and(|f| !f.exists())
                };
                return hash_parts.iter().copied().filter(lacks).collect();
            }
            _ => return Vec::new(),
        }
        let mut lacks = Vec::new();
        let mut unknown = Vec::new();
        for h in hash_parts {
            match self.disk.as_ref().and_then(|d| d.narinfo(h)) {
                Some(Some(_)) => {}
                Some(None) => lacks.push(*h),
                None => unknown.push(*h),
            }
        }
        if unknown.len() < 2 {
            return lacks;
        }
        let urls: Vec<String> = unknown
            .iter()
            .map(|h| self.http_url(&format!("{h}.narinfo")))
            .collect();
        let Ok(answers) = self.http_for(&urls[0]).get_together(&urls) else {
            return lacks;
        };
        let mut ahead = self.ahead.lock().unwrap();
        for (h, answer) in unknown.into_iter().zip(answers) {
            match answer {
                Some((200, body)) => {
                    ahead.insert(h.to_string(), Some(body));
                }
                Some((403 | 404 | 410, _)) => {
                    ahead.insert(h.to_string(), None);
                    lacks.push(h);
                }
                _ => {}
            }
        }
        lacks
    }

    /// The paths of a cache in a directory; `None` for others, which cannot
    /// list what they hold.
    pub fn all_paths(&self, dir: &StoreDir) -> Result<Option<Vec<cranix_core::StorePath>>> {
        let Some(root) = self.file_path("") else {
            return Ok(None);
        };
        let fail = |e: io::Error| format!("reading '{}': {e}", root.display());
        let mut out = Vec::new();
        for e in fs::read_dir(&root).map_err(fail)? {
            let name = e.map_err(fail)?.file_name();
            let Some(hash) = name.to_str().and_then(|n| n.strip_suffix(".narinfo")) else {
                continue;
            };
            out.extend(self.query_narinfo(dir, hash)?.map(|ni| ni.path));
        }
        Ok(Some(out))
    }

    /// Downloads the NAR of `ni`, unpacks it to `dest` and checks the
    /// hash and the size of the NAR while streaming. The files are read-only as
    /// in a store, except for a directory `dest`. `dest` is removed again
    /// when anything does not match.
    pub fn fetch_nar(&self, dir: &StoreDir, ni: &NarInfo, dest: &Path) -> Result<()> {
        self.fetch_nar_watched(dir, ni, dest, [&|_| {}, &|_| {}])
    }

    /// [`BinaryCache::fetch_nar`], telling `watch` how many bytes of the file
    /// and of the NAR in it were read so far.
    pub fn fetch_nar_watched(
        &self,
        dir: &StoreDir,
        ni: &NarInfo,
        dest: &Path,
        watch: [&(dyn Fn(u64) + Sync); 2],
    ) -> Result<()> {
        let r = self.fetch_nar_inner(dir, ni, dest, watch);
        if r.is_err() {
            let _ = fsutil::remove_all(dest);
        }
        r
    }

    fn fetch_nar_inner(
        &self,
        dir: &StoreDir,
        ni: &NarInfo,
        dest: &Path,
        [of_file, of_nar]: [&(dyn Fn(u64) + Sync); 2],
    ) -> Result<()> {
        let what = dir.print(&ni.path);
        let compression = Compression::parse(&ni.compression)?;
        let mut file_r = Watched::new(self.open_file(&ni.url)?, of_file);
        let err = |e: io::Error| format!("unpacking '{what}' from '{}': {e}", self.shown());
        let (nar_hash, nar_size) = {
            let dec = compression.decoder(&mut file_r).map_err(err)?;
            let mut nar_r = HashingReader {
                inner: Watched::new(dec, of_nar),
                sink: HashSink::new(ni.nar_hash.algo),
            };
            nar::restore_sealed(&mut nar_r, dest).map_err(err)?;
            nar_r.sink.finish()
        };
        io::copy(&mut file_r, &mut io::sink()).map_err(err)?;
        // `FileHash` and `FileSize` are not signed, and cache.nixos.org has
        // entries whose file was compressed anew since. As in Nix, only the
        // NAR has to be the right one.
        if nar_hash != ni.nar_hash || nar_size != ni.nar_size {
            return Err(format!(
                "NAR hash mismatch in '{what}' from '{}':\n  specified: {} ({} bytes)\n  got:       {} ({nar_size} bytes)",
                self.shown(),
                ni.nar_hash.to_sri(),
                ni.nar_size,
                nar_hash.to_sri()
            ));
        }
        Ok(())
    }

    /// Uploads what `write-nar-listing` and `index-debug-info` ask for of
    /// the NAR at `url`.
    fn put_listing(&self, hash_part: &str, url: &str, listing: &nar::Listing) -> Result<()> {
        let json = "application/json";
        if self.options.listing {
            let text = serde_json::json!({ "version": 1, "root": listing_json(listing) });
            self.put_bytes(
                &format!("{hash_part}.ls"),
                text.to_string().as_bytes(),
                json,
            )?;
        }
        if self.options.debug_info {
            for (id, member) in debug_files(listing) {
                let rel = format!("debuginfo/{id}");
                if !self.file_exists(&rel)? {
                    let text =
                        serde_json::json!({ "archive": format!("../{url}"), "member": member });
                    self.put_bytes(&rel, text.to_string().as_bytes(), json)?;
                }
            }
        }
        Ok(())
    }

    /// Uploads `real` (the contents of `info.path`) as a compressed NAR
    /// and writes its narinfo, carrying `sigs` plus a signature by each of
    /// `keys`. The NAR must match `info`'s hash.
    pub fn add_path(
        &self,
        dir: &StoreDir,
        real: &Path,
        info: &PathInfo,
        sigs: &[String],
        keys: &[SignerRef],
    ) -> Result<NarInfo> {
        let compression = self.options.nar.unwrap_or(Compression::Xz);
        let tmp = std::env::temp_dir().join(tmp_name("nar"));
        // Uploads mostly wait for the cache, while packing needs a processor
        // and much memory.
        let mut turn = Some(PACKING.take());
        let r = (|| {
            let what = dir.print(&info.path);
            let err = |e: io::Error| format!("archiving '{what}': {e}");
            let file =
                fs::File::create(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
            let out = HashingWriter {
                inner: io::BufWriter::new(file),
                sink: HashSink::new(HashAlgo::Sha256),
            };
            let mut enc = Encoder::new(compression, self.options.effort, out).map_err(err)?;
            let mut nar_sink = HashSink::new(HashAlgo::Sha256);
            let listing = nar::dump_listed(real, Tee(&mut nar_sink, &mut enc)).map_err(err)?;
            let mut out = enc.finish().map_err(err)?;
            out.flush().map_err(err)?;
            let (nar_hash, nar_size) = nar_sink.finish();
            if nar_hash != info.nar_hash || nar_size != info.nar_size {
                return Err(format!(
                    "path '{what}' was modified: its contents no longer match the NAR hash in the store"
                ));
            }
            turn = None;
            let (file_hash, file_size) = out.sink.finish();
            let url = self.layout.nar_rel(
                &info.path,
                &format!("{}.nar{}", file_hash.to_nix32(), compression.extension()),
            );
            if !self.file_exists(&url)? {
                self.put_file(&url, &tmp, "application/x-nix-nar")?;
            }
            self.put_listing(info.path.hash_part(), &url, &listing)?;
            let mut ni = NarInfo {
                path: info.path.clone(),
                url,
                compression: compression.name().into(),
                file_hash: Some(file_hash),
                file_size: Some(file_size),
                nar_hash,
                nar_size,
                references: info.references.clone(),
                deriver: info.deriver.clone(),
                sigs: Vec::new(),
                ca: info.ca.clone(),
            };
            let fp = ni.fingerprint(dir)?;
            let mut all: BTreeSet<String> = sigs.iter().cloned().collect();
            let mut item = cranix_core::signing::PathToSign::new(fp);
            item.nar_url = Some(ni.url.clone());
            if keys.iter().any(|k| k.wants_evidence()) {
                item.provenance =
                    self.get_file(&format!("{}.provenance.json", info.path.hash_part()))?;
            }
            all.extend(cranix_core::signing::sign_path_all(keys, &item)?);
            ni.sigs = all.into_iter().collect();
            // The narinfo goes up last, so that a cache never offers a
            // path whose NAR is missing.
            let text = ni.to_text(dir);
            self.put_bytes(
                &format!("{}.narinfo", info.path.hash_part()),
                text.as_bytes(),
                "text/x-nix-narinfo",
            )?;
            if let Some(disk) = &self.disk {
                disk.put_narinfo(info.path.hash_part(), &Some(text.into_bytes()));
            }
            Ok(ni)
        })();
        let _ = fs::remove_file(&tmp);
        r
    }
}

impl std::fmt::Debug for BinaryCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BinaryCache({})", self.shown())
    }
}

/// The signers named by `secret-key-files` (or a cache's `secret-key`
/// parameter, or `--key`): key files, and PKCS#11 URIs for keys on a
/// token. The `signer` setting adds a remote signer.
pub fn read_signers<'a>(
    refs: impl IntoIterator<Item = &'a str>,
    s: &crate::settings::Settings,
) -> Result<Vec<SignerRef>> {
    let mut out: Vec<SignerRef> = Vec::new();
    for r in refs {
        out.push(crate::signer::open_key(r, s)?);
    }
    if !s.signer.is_empty() {
        out.push(crate::signer::open_remote(&s.signer, s)?);
    }
    Ok(out)
}

/// Reads key files only, for callers without settings.
pub fn read_secret_keys<'a>(files: impl IntoIterator<Item = &'a str>) -> Result<Vec<SecretKey>> {
    files
        .into_iter()
        .map(|f| {
            let t =
                fs::read_to_string(f).map_err(|e| format!("reading secret key file '{f}': {e}"))?;
            SecretKey::parse(&t)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    use cranix_core::signing::PublicKey;
    use cranix_core::{Hash, StorePath};

    #[test]
    fn redacts_secrets_in_urls() {
        let r = redact_url;
        assert_eq!(
            r("http://host:5080/glpat-TESTTOKEN0123456789/?priority=10&trusted=true"),
            "http://host:5080/<redacted>/?priority=10&trusted=true"
        );
        assert_eq!(
            r("https://user:hunter2@cache.example.org/"),
            "https://cache.example.org/"
        );
        assert_eq!(
            r("https://glpat-TESTTOKEN0123456789@cache.example.org"),
            "https://cache.example.org"
        );
        assert_eq!(
            r("https://user@cache.example.org:5000/nix?trusted=true"),
            "https://cache.example.org:5000/nix?trusted=true"
        );
        assert_eq!(
            r("https://c.example/x?token=abc&compression=zstd&secret-key=/k&priority=40"),
            "https://c.example/x?token=<redacted>&compression=zstd&secret-key=<redacted>&priority=40"
        );
        assert_eq!(
            r("https://h/api/v4/projects/12/packages/AbCdEf0123456789xyzQRS/nix"),
            "https://h/api/v4/projects/12/packages/<redacted>/nix"
        );
        assert_eq!(r("https://h/ghp_short"), "https://h/<redacted>");
        // Store hashes, NAR files, narinfos and plain names stay.
        let plain = [
            "https://cache.nixos.org",
            "https://cache.nixos.org/nix-cache-info",
            "https://cache.nixos.org/0mji3qb7l6i7ywfyqm2xrriavjlxmnfn.narinfo",
            "https://h/nar/1i7bv7ya2j2z5y4y7kzig8b3c20d07hkh07wgiipv0ha9k3rxgh1.nar.xz",
            "https://h/my-company-binary-cache-prod/",
            "file:///var/cache/nix-binary-cache-2024",
            "file:///tmp/c?trusted=true",
        ];
        for u in plain {
            assert_eq!(r(u), u);
        }
    }

    #[test]
    fn file_cache_round_trip() {
        let root = std::env::temp_dir().join(format!("cranix-bc-{}", std::process::id()));
        let _ = fsutil::remove_all(&root);
        let src = root.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("sub/file"), b"contents").unwrap();
        let dir = StoreDir::default();
        let (nar_hash, nar_size) = crate::Store::nar_hash(&src).unwrap();
        let path = StorePath::from_base_name("00000000000000000000000000000000-example").unwrap();
        let info = PathInfo {
            path: path.clone(),
            nar_hash,
            nar_size,
            references: BTreeSet::new(),
            deriver: None,
            ca: None,
        };
        let key = SecretKey::from_seed("test-1", &[3; 32]);
        for comp in ["xz", "zstd", "bzip2", "none"] {
            let cache = BinaryCache::open(&format!(
                "file://{}/cache-{comp}?compression={comp}",
                root.display()
            ))
            .unwrap();
            cache.init_for_writing(&dir).unwrap();
            assert_eq!(cache.info().unwrap().store_dir, "/nix/store");
            let ni = cache
                .add_path(&dir, &src, &info, &[], &[key.clone().signer()])
                .unwrap();
            let back = cache
                .query_narinfo(&dir, path.hash_part())
                .unwrap()
                .unwrap();
            assert_eq!(back, ni);
            assert_eq!(back.compression, comp);
            assert!(back.is_trusted(&dir, &[key.to_public()]));
            assert!(!back.is_trusted(
                &dir,
                &[PublicKey::parse(crate::settings::DEFAULT_CACHE_KEY).unwrap()]
            ));
            let dest = root.join(format!("out-{comp}"));
            cache.fetch_nar(&dir, &back, &dest).unwrap();
            assert_eq!(fs::read(dest.join("sub/file")).unwrap(), b"contents");
            // The file of a cache can be compressed anew, the NAR stays.
            let mut anew = back.clone();
            anew.file_hash = Some(Hash::sha256(b"older file"));
            anew.file_size = Some(1);
            let dest = root.join(format!("anew-{comp}"));
            cache.fetch_nar(&dir, &anew, &dest).unwrap();
            assert_eq!(fs::read(dest.join("sub/file")).unwrap(), b"contents");
            anew.nar_hash = Hash::sha256(b"other contents");
            let dest = root.join(format!("other-{comp}"));
            let e = cache.fetch_nar(&dir, &anew, &dest).unwrap_err();
            assert!(e.contains("NAR hash mismatch"), "{e}");
            assert!(!dest.exists());
            let mut bad = back.clone();
            bad.nar_size += 1;
            let dest2 = root.join(format!("bad-{comp}"));
            assert!(
                cache
                    .fetch_nar(&dir, &bad, &dest2)
                    .unwrap_err()
                    .contains("mismatch")
            );
            assert!(!dest2.exists());
        }
        assert!(BinaryCache::open("ftp://x").is_err());
        assert!(
            BinaryCache::open(&format!("file://{}/none", root.display()))
                .unwrap()
                .query_narinfo(&dir, "x")
                .unwrap()
                .is_none()
        );
        fsutil::remove_all(&root).unwrap();
    }
}
