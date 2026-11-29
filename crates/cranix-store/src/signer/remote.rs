//! The client of a remote signer (`cranix signer serve`).
//!
//! The `signer` setting names it: `ssh://[user@]host[:port]?key=NAME` runs
//! `cranix signer serve --stdio` on the host over SSH, like a remote
//! builder, and `unix:///path?key=NAME` connects to a signer listening on
//! a Unix socket. Requests use the worker protocol's framing (see
//! [`cranix_core::wire`]) and carry fingerprints, never NARs: a batch of
//! a thousand paths is a few hundred kilobytes.
//!
//! The conversation:
//!
//! - client: `SIGNER_MAGIC_1`, protocol version;
//! - signer: `SIGNER_MAGIC_2`, protocol version;
//! - then requests, each answered by `0` and a list of strings, or `1`
//!   and an error message:
//!   - `OP_PUBLIC_KEY key` → a list holding the public key text;
//!   - `OP_SIGN_PATHS key n (fingerprint narUrl provenance)*n` → `n`
//!     signatures, where `narUrl` and `provenance` may be empty;
//!   - `OP_SIGN_DATA key kind n data*n` → `n` signatures.
//!
//! An empty key name picks the signer's only key.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use cranix_core::signing::{PathToSign, PublicKey, Signer, SignerRef};
use cranix_core::wire::{ReadExt, WriteExt, bad};

use crate::Result;
use crate::settings::Settings;

pub const SIGNER_MAGIC_1: u64 = 0x6372_6e78_7369_676e;
pub const SIGNER_MAGIC_2: u64 = 0x6372_6e78_7369_6772;
pub const PROTOCOL_VERSION: u64 = 1;

pub const OP_PUBLIC_KEY: u64 = 1;
pub const OP_SIGN_PATHS: u64 = 2;
pub const OP_SIGN_DATA: u64 = 3;

/// The most items one request may carry; bigger batches are split.
pub const MAX_BATCH: usize = 4096;

/// Where a `signer` URL points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Ssh {
        host: String,
        port: Option<u16>,
        ssh_key: Option<String>,
        program: String,
    },
    Unix(String),
}

/// A parsed `signer` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerUrl {
    pub endpoint: Endpoint,
    pub key: String,
}

impl SignerUrl {
    pub fn parse(url: &str) -> Result<SignerUrl> {
        let (base, query) = url.split_once('?').unwrap_or((url, ""));
        let mut key = String::new();
        let mut ssh_key = None;
        let mut program = "cranix".to_string();
        for kv in query.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            match k {
                "key" => key = v.to_string(),
                "ssh-key" => ssh_key = Some(v.to_string()),
                "remote-program" => program = v.to_string(),
                _ => return Err(format!("unknown parameter '{k}' in signer URL '{base}'")),
            }
        }
        let endpoint = if let Some(rest) = base.strip_prefix("ssh://") {
            let (host, port) = match rest.rsplit_once(':') {
                Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (
                    h.to_string(),
                    Some(
                        p.parse::<u16>()
                            .map_err(|_| format!("bad port in signer URL '{base}'"))?,
                    ),
                ),
                _ => (rest.to_string(), None),
            };
            if host.is_empty() || host.contains('/') {
                return Err(format!("signer URL '{base}' has no host"));
            }
            Endpoint::Ssh {
                host,
                port,
                ssh_key,
                program,
            }
        } else if let Some(path) = base.strip_prefix("unix://") {
            if !path.starts_with('/') {
                return Err(format!("signer URL '{base}' needs an absolute socket path"));
            }
            Endpoint::Unix(path.to_string())
        } else {
            return Err(format!(
                "signer URL '{base}' must start with ssh:// or unix://"
            ));
        };
        Ok(SignerUrl { endpoint, key })
    }

    /// The URL without its query, for messages.
    pub fn shown(&self) -> String {
        match &self.endpoint {
            Endpoint::Ssh {
                host,
                port: Some(p),
                ..
            } => format!("ssh://{host}:{p}"),
            Endpoint::Ssh { host, .. } => format!("ssh://{host}"),
            Endpoint::Unix(p) => format!("unix://{p}"),
        }
    }
}

struct Conn {
    r: BufReader<Box<dyn Read + Send>>,
    w: BufWriter<Box<dyn Write + Send>>,
    child: Option<Child>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Conn {
    fn open(u: &SignerUrl) -> Result<Conn> {
        let shown = u.shown();
        let (r, w, child): (Box<dyn Read + Send>, Box<dyn Write + Send>, _) = match &u.endpoint {
            Endpoint::Unix(path) => {
                let s = UnixStream::connect(path)
                    .map_err(|e| format!("connecting to signer '{shown}': {e}"))?;
                let w = s
                    .try_clone()
                    .map_err(|e| format!("connecting to signer '{shown}': {e}"))?;
                (Box::new(s), Box::new(w), None)
            }
            Endpoint::Ssh {
                host,
                port,
                ssh_key,
                program,
            } => {
                let mut cmd = Command::new("ssh");
                cmd.args(["-x", "-a", "-o", "BatchMode=yes"]);
                if let Some(p) = port {
                    cmd.arg("-p").arg(p.to_string());
                }
                if let Some(k) = ssh_key {
                    cmd.arg("-i").arg(k);
                }
                cmd.arg(host).arg(format!("{program} signer serve --stdio"));
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit());
                let mut child = cmd
                    .spawn()
                    .map_err(|e| format!("running ssh for signer '{shown}': {e}"))?;
                let w = child.stdin.take().unwrap();
                let r = child.stdout.take().unwrap();
                (Box::new(r), Box::new(w), Some(child))
            }
        };
        let mut c = Conn {
            r: BufReader::new(r),
            w: BufWriter::new(w),
            child,
        };
        let hello = (|| -> io::Result<()> {
            c.w.write_u64(SIGNER_MAGIC_1)?;
            c.w.write_u64(PROTOCOL_VERSION)?;
            c.w.flush()?;
            if c.r.read_u64()? != SIGNER_MAGIC_2 {
                return Err(bad("the other side is not a cranix signer"));
            }
            let v = c.r.read_u64()?;
            if v >> 8 != PROTOCOL_VERSION >> 8 {
                return Err(bad(format!(
                    "signer speaks protocol {v}, cranix speaks {PROTOCOL_VERSION}"
                )));
            }
            Ok(())
        })();
        hello.map_err(|e| format!("talking to signer '{shown}': {e}"))?;
        Ok(c)
    }

    /// Reads `0` and a result, or `1` and an error.
    fn reply<T>(
        &mut self,
        read: impl FnOnce(&mut BufReader<Box<dyn Read + Send>>) -> io::Result<T>,
    ) -> io::Result<std::result::Result<T, String>> {
        match self.r.read_u64()? {
            0 => Ok(Ok(read(&mut self.r)?)),
            1 => Ok(Err(self.r.read_string()?)),
            n => Err(bad(format!("unexpected reply {n} from the signer"))),
        }
    }
}

/// A key held by a remote signer.
pub struct RemoteSigner {
    url: SignerUrl,
    name: String,
    public: PublicKey,
    conn: Mutex<Conn>,
}

impl RemoteSigner {
    pub fn open(url: &str, _s: &Settings) -> Result<SignerRef> {
        let u = SignerUrl::parse(url)?;
        let mut conn = Conn::open(&u)?;
        let shown = u.shown();
        let key = u.key.clone();
        let text = (|| {
            conn.w.write_u64(OP_PUBLIC_KEY)?;
            conn.w.write_str(&key)?;
            conn.w.flush()?;
            conn.reply(|r| r.read_strings())
        })()
        .map_err(|e| format!("talking to signer '{shown}': {e}"))?
        .map_err(|e| format!("signer '{shown}': {e}"))?;
        let text = text
            .into_iter()
            .next()
            .ok_or_else(|| format!("signer '{shown}' sent no public key"))?;
        let public = PublicKey::parse(&text)?;
        Ok(Arc::new(RemoteSigner {
            name: public.name.clone(),
            url: u,
            public,
            conn: Mutex::new(conn),
        }))
    }

    fn request(
        &self,
        write: impl Fn(&mut BufWriter<Box<dyn Write + Send>>) -> io::Result<()>,
        n: usize,
    ) -> Result<Vec<String>> {
        let shown = self.url.shown();
        let mut conn = self.conn.lock().unwrap();
        let r = (|| {
            write(&mut conn.w)?;
            conn.w.flush()?;
            conn.reply(|r| r.read_strings())
        })()
        .map_err(|e| format!("talking to signer '{shown}': {e}"))?
        .map_err(|e| format!("signer '{shown}' refused: {e}"))?;
        if r.len() != n {
            return Err(format!(
                "signer '{shown}' returned {} signatures for {n} requests",
                r.len()
            ));
        }
        // The signer is trusted to sign, not to sign the right thing with
        // the right key; a wrong signature would only surface when a
        // client refuses the path.
        Ok(r)
    }
}

impl Signer for RemoteSigner {
    fn key_name(&self) -> &str {
        &self.name
    }

    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.public.clone())
    }

    fn sign_bytes(&self, data: &[u8]) -> Result<String> {
        Ok(self.sign_data("raw", &[data])?.remove(0))
    }

    fn sign_paths(&self, items: &[PathToSign]) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(items.len());
        for chunk in items.chunks(MAX_BATCH) {
            let sigs = self.request(
                |w| {
                    w.write_u64(OP_SIGN_PATHS)?;
                    w.write_str(&self.url.key)?;
                    w.write_u64(chunk.len() as u64)?;
                    for i in chunk {
                        w.write_str(&i.fingerprint)?;
                        w.write_str(i.nar_url.as_deref().unwrap_or(""))?;
                        w.write_bytes(i.provenance.as_deref().unwrap_or(b""))?;
                    }
                    Ok(())
                },
                chunk.len(),
            )?;
            for (i, s) in chunk.iter().zip(&sigs) {
                if !self.public.verify(i.fingerprint.as_bytes(), s) {
                    return Err(format!(
                        "signer '{}' returned a signature that does not verify",
                        self.url.shown()
                    ));
                }
            }
            out.extend(sigs);
        }
        Ok(out)
    }

    fn sign_data(&self, kind: &str, data: &[&[u8]]) -> Result<Vec<String>> {
        let mut out = Vec::with_capacity(data.len());
        for chunk in data.chunks(MAX_BATCH) {
            let sigs = self.request(
                |w| {
                    w.write_u64(OP_SIGN_DATA)?;
                    w.write_str(&self.url.key)?;
                    w.write_str(kind)?;
                    w.write_u64(chunk.len() as u64)?;
                    for d in chunk {
                        w.write_bytes(d)?;
                    }
                    Ok(())
                },
                chunk.len(),
            )?;
            for (d, s) in chunk.iter().zip(&sigs) {
                if !self.public.verify(d, s) {
                    return Err(format!(
                        "signer '{}' returned a signature that does not verify",
                        self.url.shown()
                    ));
                }
            }
            out.extend(sigs);
        }
        Ok(out)
    }

    fn wants_evidence(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_signer_urls() {
        let u = SignerUrl::parse("ssh://ci@signer.example:2222?key=cache-1&ssh-key=/k").unwrap();
        assert_eq!(u.key, "cache-1");
        assert_eq!(
            u.endpoint,
            Endpoint::Ssh {
                host: "ci@signer.example".into(),
                port: Some(2222),
                ssh_key: Some("/k".into()),
                program: "cranix".into()
            }
        );
        assert_eq!(u.shown(), "ssh://ci@signer.example:2222");
        let u = SignerUrl::parse("unix:///run/cranix-signer.sock").unwrap();
        assert_eq!(u.endpoint, Endpoint::Unix("/run/cranix-signer.sock".into()));
        assert_eq!(u.key, "");
        assert!(SignerUrl::parse("http://x").is_err());
        assert!(SignerUrl::parse("unix://relative").is_err());
        assert!(SignerUrl::parse("ssh://h?colour=red").is_err());
    }
}
