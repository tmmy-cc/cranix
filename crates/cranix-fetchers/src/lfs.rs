//! Git LFS: replaces the pointer files of an exported commit by the files
//! they stand for, which the server's batch API names.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cranix_store::retry::Retry;
use cranix_store::{Store, http};
use serde_json::{Value, json};

use crate::url::{ParsedUrl, fix_git_url, parse_url};
use crate::{Result, TempDir};

type Headers = BTreeMap<String, String>;

/// Files of this size and more are no pointers.
const POINTER_LIMIT: u64 = 1024;
/// How many files one request asks for.
const BATCH: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pointer {
    oid: String,
    size: u64,
}

/// Reads a pointer file with Unix line ends as <https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md>
/// describes it.
fn parse_pointer(text: &str) -> Option<Pointer> {
    if !text.starts_with("version https://git-lfs.github.com/spec/v1") {
        return None;
    }
    let value = |key: &str| text.split('\n').rev().find_map(|l| l.strip_prefix(key));
    let oid = value("oid sha256:")?;
    let size = value("size ")?;
    let valid = oid.len() == 64
        && oid.bytes().all(|c| c.is_ascii_hexdigit())
        && size.bytes().all(|c| c.is_ascii_digit());
    valid.then_some(Pointer {
        oid: oid.to_ascii_lowercase(),
        size: size.parse().ok()?,
    })
}

/// Where the API is and what its requests have to carry.
struct Api {
    url: String,
    headers: Headers,
}

fn git_config(repo: &Path, key: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["config", "--get", key])
        .output()
        .ok()?;
    let value = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !value.is_empty()).then_some(value)
}

/// The API of the remote `url`, as
/// <https://github.com/git-lfs/git-lfs/blob/main/docs/api/server-discovery.md>
/// derives it.
fn default_endpoint(url: &ParsedUrl) -> String {
    let path = url.path.trim_end_matches('/');
    let path = match path {
        "" => "/.git".to_string(),
        p if p.ends_with(".git") => p.to_string(),
        p => format!("{p}.git"),
    };
    let path = format!("{path}/info/lfs");
    ParsedUrl::new(&url.scheme, url.authority.as_deref(), &path).to_url_string()
}

fn string_map(v: Option<&Value>) -> Headers {
    let entries = v.and_then(Value::as_object).into_iter().flatten();
    entries
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect()
}

fn api(repo: &Path) -> Result<Api> {
    let explicit = git_config(repo, "lfs.url");
    let remote = explicit
        .clone()
        .or_else(|| git_config(repo, "remote.origin.url"))
        .ok_or("the repository has no remote 'origin' to fetch Git LFS files from")?;
    let url = parse_url(&fix_git_url(&remote))?;
    match url.scheme.as_str() {
        "ssh" => authenticate(&url),
        "http" | "https" => Ok(Api {
            url: match explicit {
                Some(_) => remote.trim_end_matches('/').to_string(),
                None => default_endpoint(&url),
            },
            headers: BTreeMap::new(),
        }),
        s => Err(format!(
            "Git LFS files cannot be fetched from a '{s}' remote; set 'lfs.url' in your Git configuration"
        )),
    }
}

/// The user and host for ssh and the port in the authority of an ssh URL.
fn ssh_host(authority: &str) -> (String, Option<&str>) {
    let (user, host) = match authority.rsplit_once('@') {
        // ssh takes no password.
        Some((u, h)) => (Some(u.split(':').next().unwrap_or(u)), h),
        None => (None, authority),
    };
    let (host, port) = match host.rsplit_once(':') {
        // The port can be empty.
        Some((h, p)) if p.bytes().all(|c| c.is_ascii_digit()) => {
            (h, Some(p).filter(|p| !p.is_empty()))
        }
        _ => (host, None),
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let host = match user {
        Some(u) if !host.is_empty() => format!("{u}@{host}"),
        _ => host.to_string(),
    };
    (host, port)
}

/// Asks the ssh server `url` for the API.
fn authenticate(url: &ParsedUrl) -> Result<Api> {
    let authority = url.authority.as_deref().unwrap_or_default();
    let (host, port) = ssh_host(authority);
    if host.is_empty() || host.starts_with('-') {
        return Err(format!("invalid ssh host '{host}'"));
    }
    let mut cmd = Command::new("ssh");
    cmd.args(cranix_store::ssh::options()?);
    if let Some(p) = port {
        cmd.arg(format!("-p{p}"));
    }
    let path = url.path.replace('\'', "'\\''");
    cmd.args([&host, "--", "git-lfs-authenticate"]);
    cmd.args([&format!("'{path}'"), "download"]);
    let out = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("running ssh: {e}"))?;
    let context = format!("git-lfs-authenticate on '{host}'");
    if !out.status.success() || out.stdout.is_empty() {
        return Err(format!("{context}: no answer ({})", out.status));
    }
    let answer: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("{context}: {e}"))?;
    let href = answer["href"].as_str();
    Ok(Api {
        url: href
            .ok_or_else(|| format!("{context}: the answer has no 'href'"))?
            .trim_end_matches('/')
            .to_string(),
        headers: string_map(answer.get("header")),
    })
}

/// `s` for a value in quotes in a configuration of curl.
fn quoted(s: &str) -> Result<String> {
    if s.chars().any(|c| c.is_control() && c != '\t') {
        return Err("a URL or header for Git LFS contains control characters".into());
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Text of the server for a message: escaped, as it could hold control
/// sequences of the terminal, and at most a line or two.
fn escaped(s: &str) -> String {
    let short: String = s.chars().take(200).collect();
    let more = if short.len() < s.len() { "…" } else { "" };
    format!("{short:?}{more}")
}

/// Runs curl for `url`. The headers can carry credentials, so they and the
/// URL are kept off the command line.
fn curl(url: &str, headers: &Headers, body: Option<&Path>, dest: &Path) -> Result<()> {
    let mut config = format!("url = \"{}\"\n", quoted(url)?);
    for (k, v) in headers {
        // The name is a token: curl reads the headers of a file whose name
        // follows an `@`.
        let token = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
        if k.is_empty() || !k.bytes().all(token) {
            return Err(format!(
                "the Git LFS server asks for the invalid header {}",
                escaped(k)
            ));
        }
        // These belong to the connection.
        let own = ["Host", "Content-Length", "Transfer-Encoding", "Connection"];
        if own.iter().any(|o| o.eq_ignore_ascii_case(k)) {
            continue;
        }
        config.push_str(&format!("header = \"{k}: {}\"\n", quoted(v)?));
    }
    if let Some(b) = body {
        config.push_str(&format!(
            "data-binary = \"@{}\"\n",
            quoted(&b.to_string_lossy())?
        ));
    }
    let shown = without_credentials(url);
    Retry::configured().run("download", &shown, || {
        let mut child = Command::new("curl")
            .args(["--silent", "--show-error", "--location", "--fail"])
            .args(["--globoff", "--proto", "=http,https", "--config", "-"])
            .args(cranix_store::transfer::args())
            .args(http::REPORT)
            .arg("--output")
            .arg(dest)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("running curl: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            // A curl that failed early says so below.
            let _ = stdin.write_all(config.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("running curl: {e}"))?;
        Ok(match out.status.success() {
            true => Ok(()),
            false => Err(http::failure(out.status, &out.stderr)),
        })
    })
}

/// `url` for a message: signed URLs have theirs in the query.
fn without_credentials(url: &str) -> String {
    let base = url.split(['?', '#']).next().unwrap_or(url);
    match base.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            let host = authority.rsplit('@').next().unwrap_or(authority);
            format!("{scheme}://{host}{path}")
        }
        None => base.to_string(),
    }
}

/// Asks where to download `pointers` from: URLs and headers by oid.
fn batch(
    api: &Api,
    pointers: &[Pointer],
    tmp: &Path,
) -> Result<BTreeMap<String, (String, Headers)>> {
    let objects: Vec<Value> = pointers
        .iter()
        .map(|p| json!({ "oid": p.oid, "size": p.size }))
        .collect();
    let (request, response) = (tmp.join("request"), tmp.join("response"));
    let body = json!({ "operation": "download", "transfers": ["basic"], "objects": objects });
    fs::write(&request, body.to_string()).map_err(|e| e.to_string())?;
    let mut headers = api.headers.clone();
    for name in ["Accept", "Content-Type"] {
        headers.insert(name.into(), "application/vnd.git-lfs+json".into());
    }
    let url = format!("{}/objects/batch", api.url);
    curl(&url, &headers, Some(&request), &response)?;
    let text = fs::read(&response).map_err(|e| e.to_string())?;
    let context = format!("the answer of '{}'", without_credentials(&url));
    let answer: Value = serde_json::from_slice(&text).map_err(|e| format!("{context}: {e}"))?;
    let objects = answer["objects"]
        .as_array()
        .ok_or_else(|| format!("{context} does not contain 'objects'"))?;
    let mut found = BTreeMap::new();
    for o in objects {
        let oid = o["oid"].as_str().unwrap_or_default().to_ascii_lowercase();
        let Some(p) = pointers.iter().find(|p| p.oid == oid) else {
            continue;
        };
        if let Some(e) = o.get("error") {
            let message = e["message"].as_str().unwrap_or("unknown error");
            return Err(format!("Git LFS object {oid}: {}", escaped(message)));
        }
        if o["size"].as_u64() != Some(p.size) {
            return Err(format!(
                "LFS server returned mismatched oid/size (got oid={oid} size={}, expected oid={oid} size={})",
                o["size"], p.size
            ));
        }
        let download = &o["actions"]["download"];
        if let Some(href) = download["href"].as_str() {
            found.insert(oid, (href.to_string(), string_map(download.get("header"))));
        }
    }
    Ok(found)
}

/// Where a file is kept once it was fetched.
fn cached(store: &Store, p: &Pointer) -> PathBuf {
    let base = cranix_store::dirs::cache().unwrap_or_else(|| store.state_dir().into());
    base.join("git-lfs").join(&p.oid[..2]).join(&p.oid)
}

/// Fetches `p` from `url` into the cache.
fn download(p: &Pointer, url: &str, headers: &Headers, dest: &Path) -> Result<()> {
    let dir = dest.parent().unwrap_or(Path::new("."));
    let tmp = TempDir::new_in(dir, "tmp")?;
    let file = tmp.path().join("file");
    curl(url, headers, None, &file)?;
    let shown = without_credentials(url);
    // curl makes no file for an empty answer.
    if !file.exists() {
        fs::write(&file, "").map_err(|e| e.to_string())?;
    }
    let size = fs::metadata(&file).map_err(|e| e.to_string())?.len();
    if size != p.size {
        return Err(format!(
            "size mismatch while fetching {shown}: expected {} but got {size}",
            p.size
        ));
    }
    let hash = crate::download::hash_file(&file)?.to_base16();
    if hash != p.oid {
        return Err(format!(
            "hash mismatch while fetching {shown}: expected sha256:{} but got sha256:{hash}",
            p.oid
        ));
    }
    fs::rename(&file, dest).map_err(|e| format!("creating '{}': {e}", dest.display()))
}

/// Replaces the pointers among `files`, relative to `tree`, by the files
/// they stand for. `repo` names the server.
pub fn smudge(store: &Store, repo: &Path, tree: &Path, files: &[&str]) -> Result<()> {
    let mut found: Vec<(&str, Pointer)> = Vec::new();
    for name in files {
        let path = tree.join(name);
        let error = |e: std::io::Error| format!("reading '{}': {e}", path.display());
        let warn = |why: &str| {
            crate::warn(format!(
                "encountered file '/{name}' that should have been a git-lfs pointer, but is {why}"
            ));
        };
        let md = fs::symlink_metadata(&path).map_err(error)?;
        // On a file system that ignores case, a link may have taken the
        // place of the file.
        if !md.is_file() {
            warn("not a regular file");
            continue;
        }
        if md.len() >= POINTER_LIMIT {
            warn("too large");
            continue;
        }
        let text = fs::read(&path).map_err(error)?;
        match parse_pointer(&String::from_utf8_lossy(&text)) {
            Some(p) => found.push((name, p)),
            None => warn("invalid"),
        }
    }
    let mut missing: Vec<Pointer> = found
        .iter()
        .map(|(_, p)| p.clone())
        .filter(|p| !cached(store, p).exists())
        .collect();
    missing.sort();
    missing.dedup();
    if !missing.is_empty() {
        let api = api(repo)?;
        let tmp = TempDir::new_in(&store.state_dir().join("tmp"), "lfs")?;
        for some in missing.chunks(BATCH) {
            let urls = batch(&api, some, tmp.path())?;
            for p in some {
                let name = found.iter().find(|(_, q)| q == p).map_or("", |(n, _)| n);
                let context = |e: String| format!("while smudging git-lfs file '/{name}': {e}");
                let (url, headers) = urls
                    .get(&p.oid)
                    .ok_or_else(|| context("the server does not offer it for download".into()))?;
                let dest = cached(store, p);
                download(p, url, headers, &dest).map_err(context)?;
            }
        }
    }
    for (name, p) in &found {
        let path = tree.join(name);
        // Opened as it is, the file keeps its mode.
        let error = |e: std::io::Error| format!("writing '{}': {e}", path.display());
        let mut from = fs::File::open(cached(store, p)).map_err(error)?;
        let mut to = fs::File::create(&path).map_err(error)?;
        std::io::copy(&mut from, &mut to).map_err(error)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointers() {
        let oid = "f5e02aa71e67f41d79023a128ca35bad86cf7b6656967bfe0884b3a3c4325eaf";
        let version = "version https://git-lfs.github.com/spec/v1";
        let good = format!("{version}\noid sha256:{oid}\nsize 10000000\n");
        let p = Pointer {
            oid: oid.into(),
            size: 10_000_000,
        };
        assert_eq!(parse_pointer(&good), Some(p.clone()));
        let extended =
            format!("{version}\next-0-foo sha256:{oid}\noid sha256:{oid}\nsize 10000000");
        assert_eq!(parse_pointer(&extended), Some(p));
        for bad in [
            "hello\n".into(),
            format!("version https://example.org/v2\noid sha256:{oid}\nsize 1\n"),
            format!("{version}\noid sha256:{}\nsize 1\n", &oid[1..]),
            format!("{version}\noid sha256:{oid}\nsize -1\n"),
            format!("{version}\noid sha256:{oid}\nsize \n"),
            format!("{version}\noid sha256:{oid}\n"),
            good.replace('\n', "\r\n"),
        ] {
            assert_eq!(parse_pointer(&bad), None, "{bad}");
        }
    }

    #[test]
    fn endpoints() {
        for (url, want) in [
            ("https://h/o/r", "https://h/o/r.git/info/lfs"),
            ("https://h/o/r/", "https://h/o/r.git/info/lfs"),
            ("https://h:81/o/r.git", "https://h:81/o/r.git/info/lfs"),
            ("https://h/", "https://h/.git/info/lfs"),
            ("https://h", "https://h/.git/info/lfs"),
        ] {
            assert_eq!(default_endpoint(&parse_url(url).unwrap()), want, "{url}");
        }
    }

    #[test]
    fn ssh_hosts() {
        for (authority, host, port) in [
            ("h", "h", None),
            ("git@h:22", "git@h", Some("22")),
            ("git:pw@h", "git@h", None),
            ("git@[::1]:22", "git@::1", Some("22")),
            ("[::1]", "::1", None),
            ("git@h:", "git@h", None),
        ] {
            assert_eq!(ssh_host(authority), (host.into(), port), "{authority}");
        }
    }

    #[test]
    fn servers_name_no_files() {
        let dir = Path::new("/nonexistent");
        let headers = |k: &str, v: &str| Headers::from([(k.into(), v.into())]);
        for (k, v) in [
            ("@/etc/passwd\0", "x"),
            ("@/etc/passwd", "x"),
            ("", "x"),
            ("a b", "x"),
            ("a", "x\0"),
            ("a", "x\"\noutput = \"f"),
        ] {
            let e = curl("http://127.0.0.1:1/", &headers(k, v), None, dir).unwrap_err();
            assert!(e.contains("invalid header") || e.contains("control"), "{e}");
        }
        let e = curl("http://127.0.0.1:1/\0", &Headers::new(), None, dir).unwrap_err();
        assert!(e.contains("control"), "{e}");
    }

    #[test]
    fn messages_have_no_credentials() {
        assert_eq!(
            without_credentials("https://u:p@h/o/f?sig=x"),
            "https://h/o/f"
        );
    }
}
