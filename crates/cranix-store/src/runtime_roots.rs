//! Runtime roots: store paths that running processes use without a GC
//! root keeping them alive. As in Nix, the collector finds them in `/proc`
//! (each process's executable, working directory, open files, mapped files
//! and environment, and the kernel's helper programs), or with `lsof` on
//! other systems. With `use-roots-daemon` it asks `nix store
//! roots-daemon` for them instead, since a daemon running as an
//! unprivileged user cannot read other users' `/proc` entries.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;

use cranix_core::{StoreDir, StorePath};

use crate::{Result, Store};

/// The link that stands for runtime roots shown to untrusted clients, and
/// for the roots that the roots daemon returns.
pub const CENSORED: &str = "{censored}";

/// Every store path of `dir` that a running process uses, with the places
/// (`/proc/<pid>/exe`, `{lsof}`, ...) it was found in. The paths need not
/// be valid.
pub fn scan(dir: &StoreDir) -> BTreeMap<StorePath, Vec<String>> {
    let mut found = Found {
        dir,
        roots: BTreeMap::new(),
    };
    #[cfg(target_os = "linux")]
    found.scan_proc();
    #[cfg(not(target_os = "linux"))]
    found.scan_lsof();
    found.roots
}

struct Found<'a> {
    dir: &'a StoreDir,
    roots: BTreeMap<StorePath, Vec<String>>,
}

impl Found<'_> {
    /// Adds `target` when it is in the store, as found at `place`.
    fn add(&mut self, target: &str, place: &str) {
        if let Some((p, _)) = self.dir.to_store_path(target) {
            self.roots.entry(p).or_default().push(place.to_string());
        }
    }

    /// Adds every store path that occurs anywhere in `text`.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn add_mentions(&mut self, text: &[u8], place: &str) {
        let prefix = format!("{}/", self.dir.as_str());
        let prefix = prefix.as_bytes();
        let mut i = 0;
        while let Some(off) = find(&text[i..], prefix) {
            let start = i + off;
            let mut end = start + prefix.len();
            while end < text.len()
                && (text[end].is_ascii_alphanumeric() || b"+-._?=".contains(&text[end]))
            {
                end += 1;
            }
            if let Ok(s) = std::str::from_utf8(&text[start..end]) {
                self.add(s, place);
            }
            i = end.max(start + 1);
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn read_link(&mut self, link: &str) {
        if let Ok(t) = std::fs::read_link(link)
            && t.is_absolute()
        {
            self.add(&t.to_string_lossy(), link);
        }
    }

    #[cfg(target_os = "linux")]
    fn scan_proc(&mut self) {
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return;
        };
        for e in procs.flatten() {
            let name = e.file_name();
            let Some(pid) = name
                .to_str()
                .filter(|n| n.bytes().all(|b| b.is_ascii_digit()))
            else {
                continue;
            };
            // A process may exit, or deny access, at any point: whatever
            // cannot be read is skipped.
            self.read_link(&format!("/proc/{pid}/exe"));
            self.read_link(&format!("/proc/{pid}/cwd"));
            let fds = format!("/proc/{pid}/fd");
            if let Ok(fd) = std::fs::read_dir(&fds) {
                for f in fd.flatten() {
                    self.read_link(&format!("{fds}/{}", f.file_name().to_string_lossy()));
                }
            }
            let maps = format!("/proc/{pid}/maps");
            if let Ok(text) = std::fs::read_to_string(&maps) {
                for line in text.lines() {
                    if let Some(file) = line.split_whitespace().nth(5)
                        && file.starts_with('/')
                    {
                        self.add(file, &maps);
                    }
                }
            }
            let environ = format!("/proc/{pid}/environ");
            if let Ok(env) = std::fs::read(&environ) {
                self.add_mentions(&env, &environ);
            }
        }
        for f in [
            "/proc/sys/kernel/modprobe",
            "/proc/sys/kernel/fbsplash",
            "/proc/sys/kernel/poweroff_cmd",
        ] {
            if let Ok(t) = std::fs::read_to_string(f) {
                self.add(t.trim_end_matches('\n'), f);
            }
        }
    }

    /// The files open in any process, as `lsof -F n` lists them; nothing
    /// when lsof is missing or fails.
    #[cfg(not(target_os = "linux"))]
    fn scan_lsof(&mut self) {
        let Ok(out) = std::process::Command::new("lsof")
            .args(["-n", "-w", "-F", "n"])
            .stderr(std::process::Stdio::null())
            .output()
        else {
            return;
        };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(file) = line.strip_prefix('n')
                && file.starts_with('/')
            {
                self.add(file, "{lsof}");
            }
        }
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Asks the roots daemon listening on `socket` for the runtime roots: it
/// sends each store path NUL-terminated and closes the connection.
pub fn request(dir: &StoreDir, socket: &Path) -> Result<Vec<StorePath>> {
    let mut s = UnixStream::connect(socket)
        .map_err(|e| format!("cannot connect to socket at '{}': {e}", socket.display()))?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf)
        .map_err(|e| format!("reading from '{}': {e}", socket.display()))?;
    let mut out = Vec::new();
    for item in buf.split(|b| *b == 0).filter(|i| !i.is_empty()) {
        let s = String::from_utf8_lossy(item);
        match dir.to_store_path(&s) {
            Some((p, "")) => out.push(p),
            _ => return Err(format!("path '{s}' is not a store path")),
        }
    }
    Ok(out)
}

/// Answers one client of the roots daemon: the runtime roots of `dir`,
/// each NUL-terminated, then the end of the connection.
pub fn answer(dir: &StoreDir, mut client: UnixStream) -> std::io::Result<()> {
    let mut buf = Vec::new();
    for p in scan(dir).keys() {
        buf.extend_from_slice(dir.print(p).as_bytes());
        buf.push(0);
    }
    client.write_all(&buf)
}

impl Store {
    /// The socket of `nix store roots-daemon`:
    /// `<state>/gc-roots-socket/socket` in Nix's state directory.
    pub fn roots_socket(&self) -> std::path::PathBuf {
        self.nix().state().join("gc-roots-socket/socket")
    }

    /// `use-roots-daemon`: ask `nix store roots-daemon` for runtime roots
    /// instead of reading `/proc`. As in Nix, collecting garbage then
    /// needs the `local-overlay-store` experimental feature, which
    /// `feature` tells is enabled.
    pub fn set_use_roots_daemon(&mut self, on: bool, feature: bool) {
        self.use_roots_daemon = on.then_some(feature);
    }

    /// The valid paths that running processes use, with where each was
    /// found; the roots daemon's are [`CENSORED`].
    pub fn runtime_roots(&self) -> Result<Vec<(String, StorePath)>> {
        let found: BTreeMap<StorePath, Vec<String>> = if let Some(feature) = self.use_roots_daemon {
            if !feature {
                return Err("experimental Nix feature 'local-overlay-store' is disabled; add '--extra-experimental-features local-overlay-store' to enable it".into());
            }
            request(&self.dir, &self.roots_socket())?
                .into_iter()
                .map(|p| (p, vec![CENSORED.to_string()]))
                .collect()
        } else {
            scan(&self.dir)
        };
        let mut out = Vec::new();
        for (p, places) in found {
            if self.nix().is_valid(&p)? {
                out.extend(places.into_iter().map(|l| (l, p.clone())));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> StoreDir {
        StoreDir::new("/nix/store".to_string())
    }

    const P: &str = "/nix/store/00bgd045z0d4icpbc2yyz4gx48ak44la-net-tools-1.60_p20170221182432";

    #[test]
    fn mentions_in_the_environment() {
        let mut f = Found {
            dir: &dir(),
            roots: BTreeMap::new(),
        };
        let env = format!("PATH={P}/bin:/usr/bin\0X=/nix/store/short\0Y={P}\0");
        f.add_mentions(env.as_bytes(), "environ");
        let roots: Vec<_> = f.roots.into_iter().collect();
        assert_eq!(roots.len(), 1);
        assert_eq!(dir().print(&roots[0].0), P);
        assert_eq!(roots[0].1, vec!["environ", "environ"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_child_working_in_the_store_is_found() {
        let tmp = std::env::temp_dir().join(format!("cranix-rr-{}", std::process::id()));
        let d = StoreDir::new(tmp.to_string_lossy().into_owned());
        let p = tmp.join("00bgd045z0d4icpbc2yyz4gx48ak44la-x");
        std::fs::create_dir_all(&p).unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .current_dir(&p)
            .spawn()
            .unwrap();
        let roots = scan(&d);
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&tmp).unwrap();
        let place = format!("/proc/{}/cwd", child.id());
        assert!(roots.values().any(|ls| ls.contains(&place)), "{roots:?}");
    }

    #[test]
    fn the_daemon_protocol_is_read() {
        let tmp = std::env::temp_dir().join(format!("cranix-rr-sock-{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let l = std::os::unix::net::UnixListener::bind(&tmp).unwrap();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(format!("{P}\0{P}\0").as_bytes()).unwrap();
        });
        let got = request(&dir(), &tmp).unwrap();
        t.join().unwrap();
        std::fs::remove_file(&tmp).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(dir().print(&got[0]), P);
    }

    #[test]
    fn the_daemon_answers_with_nul_terminated_paths() {
        let (a, b) = UnixStream::pair().unwrap();
        // Read while the daemon writes: the reply holds every root of the
        // host, which outgrows the socket's buffer on a busy machine.
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut b = b;
            b.read_to_end(&mut got).unwrap();
            got
        });
        answer(&dir(), a).unwrap();
        let got = reader.join().unwrap();
        assert!(got.is_empty() || got.ends_with(&[0]));
    }
}
