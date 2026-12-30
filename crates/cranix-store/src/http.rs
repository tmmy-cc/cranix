//! HTTP requests for binary caches, made by running curl.
//!
//! A [`HttpClient`] carries what every request to one cache shares: extra
//! headers (for example `Authorization`), a netrc file and how a request
//! that failed in a transient way is retried. Headers and
//! URLs are passed to curl on its standard input, so tokens never show up in
//! the process list.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use crate::Result;
use crate::binary_cache::redact_url;
use crate::compression::Compression;
use crate::fsutil::{TempDir, TempFile};
use crate::retry::{Failure, Retry};

#[derive(Clone, Debug, Default)]
pub struct HttpClient {
    headers: Vec<(String, String)>,
    netrc_file: Option<PathBuf>,
    /// The certificate and key that identify the client, as PEM files.
    tls_client: [Option<PathBuf>; 2],
    retry: Retry,
    /// How long one request may take in all.
    timeout: Option<Duration>,
    signer: Option<Signer>,
    /// Data to send as the body of a `POST` request.
    form: Option<String>,
    /// Whether redirects are answers for the caller.
    keeps_redirects: bool,
    redirects_with_tls: bool,
}

/// The status and body of a request made with others.
type Answer = (u16, Vec<u8>);

/// The status, headers and body of a finished request.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// The headers of the last response, by lower-case name.
    pub headers: BTreeMap<String, Vec<String>>,
}

impl Response {
    /// The body of `url` without the compression that `Content-Encoding`
    /// names.
    pub fn decoded(self, url: &str) -> Result<Vec<u8>> {
        let mut body = self.body;
        let encodings = self.headers.get("content-encoding").into_iter().flatten();
        let encodings: Vec<&str> = encodings
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .collect();
        for name in encodings.into_iter().rev() {
            let name = name.to_ascii_lowercase();
            if matches!(name.as_str(), "" | "identity") {
                continue;
            }
            let name = name.strip_prefix("x-").unwrap_or(&name);
            body = Compression::parse(name)
                .and_then(|c| c.decompress(&body).map_err(|e| e.to_string()))
                .map_err(|e| format!("decoding '{}': {e}", redact_url(url)))?;
        }
        Ok(body)
    }

    /// The first value of the header `name` (lower case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

/// Separates the body, the headers and the status in curl's output.
const SEP: u8 = 0x1f;

/// Has curl print the status and the headers of the response to standard
/// error after its messages, for [`failure`].
pub const REPORT: [&str; 2] = [
    "--write-out",
    "%{stderr}\u{1f}%{header_json}\u{1f}%{http_code}",
];

/// What went wrong in a run of curl with [`REPORT`] and `--fail`, which
/// ended with `status` and printed `stderr`.
pub fn failure(status: std::process::ExitStatus, stderr: &[u8]) -> Failure {
    crate::interrupt::after(status);
    let mut parts = stderr.rsplitn(3, |&b| b == SEP);
    let code = parts.next().unwrap_or_default();
    let headers = parts.next().unwrap_or_default();
    let error = parts.next().unwrap_or(stderr);
    Failure {
        status: String::from_utf8_lossy(code).trim().parse().unwrap_or(0),
        exit: status.code().unwrap_or(-1),
        error: String::from_utf8_lossy(error).into_owned(),
        retry_after: parse_header_json(headers)
            .get("retry-after")
            .and_then(|v| v.first().cloned()),
        body: Vec::new(),
    }
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            // A line feed would start another option, and curl ends a value
            // at a NUL.
            c if c.is_control() && c != '\t' => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Has `cmd`, a run of curl, download `url` with `headers`. An `s3://` URL
/// stands for a request that is signed where there are credentials; the
/// signature is for now, so each attempt needs a command of its own.
///
/// The URL and the headers can hold secrets. curl reads them from its
/// standard input, as any user can see the arguments of a program.
pub fn download_with<'a>(
    cmd: &mut Command,
    url: &str,
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    let (url, mut config) = match url.starts_with("s3://") {
        true => crate::s3::resolve(url)?,
        false => (url.to_string(), String::new()),
    };
    for (name, value) in headers {
        config.push_str(&format!(
            "header = {}\n",
            quote(&format!("{name}: {value}"))
        ));
    }
    config.push_str(&url_option(&url));
    let config = TempFile::new("curl", config.as_bytes())?.into_reader()?;
    cmd.args(["--config", "-"]).stdin(config);
    Ok(())
}

fn url_option(url: &str) -> String {
    format!("url = {}\n", quote(url))
}

/// Makes the headers that sign a request, for each attempt anew.
#[derive(Clone)]
struct Signer(Arc<dyn Fn() -> Vec<(String, String)> + Send + Sync>);

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Signer")
    }
}

impl HttpClient {
    pub fn new() -> HttpClient {
        HttpClient::default()
    }

    /// Sends `name: value` with every request.
    pub fn header(mut self, name: &str, value: &str) -> HttpClient {
        self.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn bearer_token(self, token: &str) -> HttpClient {
        self.header("Authorization", &format!("Bearer {token}"))
    }

    /// Takes credentials from `path` when it exists, like Nix's
    /// `netrc-file`.
    pub fn netrc_file(mut self, path: Option<PathBuf>) -> HttpClient {
        self.netrc_file = path;
        self
    }

    pub fn tls_client(mut self, cert: Option<PathBuf>, key: Option<PathBuf>) -> HttpClient {
        self.tls_client = [cert, key];
        self
    }

    pub fn retry(mut self, retry: Retry) -> HttpClient {
        self.retry = retry;
        self
    }

    /// Applies the `retry-*` parameters of a cache's URL.
    pub(crate) fn retry_params(mut self, params: &BTreeMap<String, String>) -> Result<HttpClient> {
        self.retry = self.retry.with_params(params)?;
        Ok(self)
    }

    pub fn attempts(mut self, n: u32) -> HttpClient {
        self.retry.attempts = n;
        self
    }

    /// Sets the first delay, whatever the error, for tests.
    pub fn retry_delay(mut self, d: Duration) -> HttpClient {
        let ms = u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
        self.retry.delay = ms;
        self.retry.delay_rate_limited = ms;
        self
    }

    /// Sends the headers that `sign` returns when a request starts.
    pub(crate) fn signed_by(
        mut self,
        sign: impl Fn() -> Vec<(String, String)> + Send + Sync + 'static,
    ) -> HttpClient {
        self.signer = Some(Signer(Arc::new(sign)));
        self
    }

    /// Sends `form` as the body.
    pub(crate) fn form(mut self, form: String) -> HttpClient {
        self.form = Some(form);
        self
    }

    /// Does not follow redirects, which would take secret headers along.
    pub(crate) fn no_redirects(mut self) -> HttpClient {
        self.keeps_redirects = true;
        self
    }

    /// Follows redirects only to addresses with TLS.
    pub fn redirects_with_tls(mut self) -> HttpClient {
        self.redirects_with_tls = true;
        self
    }

    pub fn timeout(mut self, d: Duration) -> HttpClient {
        self.timeout = Some(d);
        self
    }

    /// curl's options for this client, in its config file syntax.
    pub(crate) fn config(&self) -> String {
        let mut c = String::from("silent\nshow-error\n");
        if !self.keeps_redirects {
            c.push_str("location\n");
        }
        if self.redirects_with_tls {
            c.push_str("proto-redir = \"=https\"\n");
        }
        if let Some(t) = self.timeout {
            c.push_str(&format!("max-time = {:.3}\n", t.as_secs_f64()));
        }
        let signed = self.signer.as_ref().map(|s| (s.0)());
        for (n, v) in self.headers.iter().chain(signed.iter().flatten()) {
            c.push_str(&format!("header = {}\n", quote(&format!("{n}: {v}"))));
        }
        if let Some(f) = self.netrc_file.as_deref().filter(|f| f.exists()) {
            c.push_str(&format!(
                "netrc-optional\nnetrc-file = {}\n",
                quote(&f.to_string_lossy())
            ));
        }
        if let Some(form) = &self.form {
            c.push_str(&format!("data-binary = {}\n", quote(form)));
        }
        for (option, file) in ["cert", "key"].iter().zip(&self.tls_client) {
            if let Some(f) = file {
                let f = quote(&f.to_string_lossy());
                c.push_str(&format!("{option}-type = PEM\n{option} = {f}\n"));
            }
        }
        c
    }

    fn command(&self) -> Command {
        let mut c = Command::new("curl");
        c.args(crate::transfer::args());
        c.args(["--config", "-"]).stdin(Stdio::piped());
        c
    }

    fn spawn(&self, cmd: Command, url: &str) -> Result<Child> {
        spawn(cmd, &(self.config() + &url_option(url)))
    }

    /// Runs one request; the body comes back on curl's standard output,
    /// followed by the headers as JSON and the status, each after a `SEP`.
    fn run_once(&self, args: &[&str], url: &str) -> Result<std::result::Result<Response, Failure>> {
        let mut cmd = self.command();
        cmd.args(args)
            .args(["--write-out", "\u{1f}%{header_json}\u{1f}%{http_code}"]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = self
            .spawn(cmd, url)?
            .wait_with_output()
            .map_err(|e| format!("running curl: {e}"))?;
        crate::interrupt::after(out.status);
        let mut body = out.stdout;
        let status_at = body.iter().rposition(|&b| b == SEP).unwrap_or(0);
        let status = String::from_utf8_lossy(&body[status_at..])
            .trim_matches(|c: char| c == SEP as char || c.is_whitespace())
            .parse()
            .unwrap_or(0);
        let headers_at = body[..status_at]
            .iter()
            .rposition(|&b| b == SEP)
            .unwrap_or(status_at);
        let headers = parse_header_json(&body[(headers_at + 1).min(status_at)..status_at]);
        body.truncate(headers_at);
        let resp = Response {
            status,
            body,
            headers,
        };
        let failure = Failure {
            status,
            exit: out.status.code().unwrap_or(-1),
            error: String::from_utf8_lossy(&out.stderr).into_owned(),
            retry_after: resp.header("retry-after").map(str::to_string),
            body: resp.body.clone(),
        };
        // Other statuses are for the caller to judge.
        Ok(
            match !out.status.success() || failure.is_transient_status() {
                true => Err(failure),
                false => Ok(resp),
            },
        )
    }

    /// Runs a request, repeating it while it fails in a transient way.
    fn run(&self, verb: &str, args: &[&str], url: &str) -> Result<Response> {
        self.retry.run(verb, url, || self.run_once(args, url))
    }

    pub fn get(&self, url: &str) -> Result<Response> {
        self.run("download", &[], url)
    }

    /// Asks for all `urls` with one curl, which shares the connections
    /// between them. The answers are the statuses and bodies in the order of
    /// `urls`: `None` for a request that has to be made on its own, since it
    /// failed or its body is compressed.
    pub fn get_together(&self, urls: &[String]) -> Result<Vec<Option<Answer>>> {
        const TOGETHER: &str = "50";
        const STATUS: &str = "%{urlnum} %{http_code} %{exitcode} %header{content-encoding};\n";
        let dir = TempDir::new("requests")?;
        let file = |i: usize| dir.path().join(i.to_string());
        let mut config = self.config();
        for (i, url) in urls.iter().enumerate() {
            let to = quote(&file(i).to_string_lossy());
            config.push_str(&format!("url = {}\noutput = {to}\n", quote(url)));
        }
        let mut cmd = self.command();
        cmd.args([
            "--parallel",
            "--parallel-max",
            TOGETHER,
            "--write-out",
            STATUS,
        ]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        let out = spawn(cmd, &config)?
            .wait_with_output()
            .map_err(|e| format!("running curl: {e}"))?;
        crate::interrupt::after(out.status);
        let mut answers: Vec<_> = urls.iter().map(|_| None).collect();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let mut fields = line.splitn(4, ' ');
            let mut number = || fields.next()?.parse::<usize>().ok();
            let (Some(i), Some(status), Some(0)) = (number(), number(), number()) else {
                continue;
            };
            if i < urls.len() && fields.next() == Some(";") {
                let body = std::fs::read(file(i)).ok();
                answers[i] = body.map(|b| (status as u16, b));
            }
        }
        Ok(answers)
    }

    /// The status a `HEAD` request for `url` gets.
    pub fn head(&self, url: &str) -> Result<u16> {
        Ok(self
            .run("download", &["--head", "--output", "/dev/null"], url)?
            .status)
    }

    /// Uploads the file at `src`, compressed with `encoding`, with `PUT`.
    pub fn put_file(
        &self,
        url: &str,
        src: &Path,
        content_type: &str,
        encoding: Option<Compression>,
    ) -> Result<()> {
        let src = src
            .to_str()
            .ok_or_else(|| format!("cannot upload '{}': its name is not UTF-8", src.display()))?;
        let ct = format!("Content-Type: {content_type}");
        let client = match encoding {
            Some(e) => self.clone().header("Content-Encoding", e.name()),
            None => self.clone(),
        };
        let resp = client.run(
            "upload",
            &[
                "--upload-file",
                src,
                "--header",
                &ct,
                "--output",
                "/dev/null",
            ],
            url,
        )?;
        match resp.status {
            200..=299 => Ok(()),
            s => Err(format!(
                "uploading to '{}': HTTP status {s}",
                redact_url(url)
            )),
        }
    }

    /// Sends a `method` request with `headers` added and, when given, the
    /// file `body` as its body; any status comes back as a response.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&Path>,
    ) -> Result<Response> {
        let mut client = self.clone();
        for (n, v) in headers {
            client = client.header(n, v);
        }
        let src = match body {
            Some(b) => Some(b.to_str().ok_or_else(|| {
                format!("cannot upload '{}': its name is not UTF-8", b.display())
            })?),
            None => None,
        };
        let mut args = match method {
            "HEAD" => vec!["--head", "--output", "/dev/null"],
            m => vec!["--request", m],
        };
        let data = src.map(|s| format!("@{s}")).unwrap_or_default();
        match src {
            // curl adds the name of an uploaded file to such a URL.
            Some(_) if url.ends_with('/') => args.extend(["--data-binary", &data]),
            Some(src) => args.extend(["--upload-file", src]),
            None => {}
        }
        client.run(
            if body.is_some() { "upload" } else { "download" },
            &args,
            url,
        )
    }

    /// Streams the body of `url`, which must exist. Failures before the
    /// body starts are retried.
    pub fn open(&self, url: &str) -> Result<Download> {
        self.retry.run("download", url, || {
            let mut cmd = self.command();
            cmd.arg("--fail").args(REPORT);
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = self.spawn(cmd, url)?;
            let stdout = child.stdout.take().unwrap();
            // The headers in the report may exceed what the pipe holds, and
            // curl keeps the body open until it has written them.
            let mut stderr = child.stderr.take().unwrap();
            let report = std::thread::spawn(move || {
                let mut v = Vec::new();
                let _ = stderr.read_to_end(&mut v);
                v
            });
            let mut d = Download {
                child,
                stdout,
                report: Some(report),
                first: None,
                url: url.to_string(),
            };
            let mut byte = [0];
            let n = d
                .stdout
                .read(&mut byte)
                .map_err(|e| format!("reading from curl: {e}"))?;
            if n == 1 {
                d.first = Some(byte[0]);
                return Ok(Ok(d));
            }
            Ok(
                match d.finish().map_err(|e| format!("running curl: {e}"))? {
                    Some(f) => Err(f),
                    None => Ok(d),
                },
            )
        })
    }
}

/// Starts curl with `config` on its standard input.
fn spawn(mut cmd: Command, config: &str) -> Result<Child> {
    let mut child = cmd.spawn().map_err(|e| format!("running curl: {e}"))?;
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(config.as_bytes())
        .map_err(|e| format!("running curl: {e}"))?;
    Ok(child)
}

/// Parses curl's `%{header_json}`: an object of lower-case names to lists
/// of values.
fn parse_header_json(data: &[u8]) -> BTreeMap<String, Vec<String>> {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice(data) else {
        return BTreeMap::new();
    };
    m.into_iter()
        .map(|(k, v)| {
            let vals = match v {
                serde_json::Value::Array(a) => a
                    .into_iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect(),
                serde_json::Value::String(s) => vec![s],
                _ => Vec::new(),
            };
            (k.to_ascii_lowercase(), vals)
        })
        .collect()
}

/// The body of a download; reports curl's failure once the stream ends.
pub struct Download {
    child: Child,
    stdout: ChildStdout,
    /// Reads curl's standard error.
    report: Option<JoinHandle<Vec<u8>>>,
    /// The first byte of the body, until it is read.
    first: Option<u8>,
    url: String,
}

impl Download {
    /// Waits for curl, whose output has ended.
    fn finish(&mut self) -> io::Result<Option<Failure>> {
        let err = self
            .report
            .take()
            .and_then(|r| r.join().ok())
            .unwrap_or_default();
        let st = self.child.wait()?;
        Ok((!st.success()).then(|| failure(st, &err)))
    }
}

impl Read for Download {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let (Some(to), Some(b)) = (buf.first_mut(), self.first) {
            *to = b;
            self.first = None;
            return Ok(1);
        }
        let n = self.stdout.read(buf)?;
        if n == 0
            && !buf.is_empty()
            && let Some(f) = self.finish()?
        {
            return Err(io::Error::other(f.message("download", &self.url)));
        }
        Ok(n)
    }
}

impl Drop for Download {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_no_arguments() {
        let mut cmd = Command::new("curl");
        let url = "https://user:secret@example.org/x";
        download_with(&mut cmd, url, [("Authorization", "token secret")]).unwrap();
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, ["--config", "-"]);
    }

    #[test]
    fn config_quotes_headers() {
        let c = HttpClient::new()
            .bearer_token("a\"b\\c")
            .header("authorization", "Basic x")
            .config();
        assert!(c.contains("header = \"authorization: Basic x\"\n"));
        assert!(!c.contains("Bearer"));
        let c = HttpClient::new().header("X-Token", "a\"b\\c\nd").config();
        assert!(c.contains(r#"header = "X-Token: a\"b\\cd""#));
    }
}
