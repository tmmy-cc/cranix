//! The Nix ARchive format: a canonical, streaming serialisation of a file
//! system object (regular file, executable bit, symlink or directory).
//!
//! Every token is a little-endian u64 length followed by the bytes, padded
//! with zeros to a multiple of 8.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const MAGIC: &str = "nix-archive-1";

/// Follows the name of a file, with a number after it, where a file system
/// may take the name for that of another file. As Nix, whose stores hold
/// such names, macOS always has them.
const CASE_HACK: &[u8] = b"~nix~case~hack~";

static HACKS_CASE: AtomicBool = AtomicBool::new(cfg!(target_os = "macos"));

/// `use-case-hack`: whether files get such names, and are archived under the
/// names they stand for.
pub fn use_case_hack(on: bool) {
    HACKS_CASE.store(on, Ordering::Relaxed);
}

fn hacks_case() -> bool {
    HACKS_CASE.load(Ordering::Relaxed)
}

/// The name in a NAR of the file `name`.
pub fn archived_name(name: &[u8]) -> &[u8] {
    if !hacks_case() || !name.contains(&CASE_HACK[0]) {
        return name;
    }
    let at = name.windows(CASE_HACK.len()).position(|w| w == CASE_HACK);
    &name[..at.unwrap_or(name.len())]
}

/// Chooses the names of the files of a directory from those in a NAR.
#[derive(Default)]
pub struct FileNames(HashMap<Vec<u8>, u32>);

impl FileNames {
    /// The name of the file for `name`, in the order of the NAR.
    pub fn next(&mut self, name: &[u8]) -> Vec<u8> {
        let mut file = name.to_vec();
        if hacks_case() {
            // How often the name came, without regard to case.
            let n = self.0.entry(name.to_ascii_lowercase()).or_default();
            if *n > 0 {
                file.extend(CASE_HACK);
                file.extend(n.to_string().bytes());
            }
            *n += 1;
        }
        file
    }
}

/// Decides whether an entry is included; receives the path and whether it is
/// a directory.
pub type Filter<'a> = &'a mut dyn FnMut(&Path, &fs::Metadata) -> io::Result<bool>;

/// What a NAR holds, with the place of each file's contents in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listing {
    File {
        executable: bool,
        size: u64,
        offset: u64,
    },
    Symlink(String),
    Directory(BTreeMap<String, Listing>),
}

struct Writer<W: Write> {
    out: W,
    /// How many bytes were written.
    at: u64,
    /// Whether to tell the entries of the directories.
    listed: bool,
}

impl<W: Write> Writer<W> {
    fn bytes(&mut self, b: &[u8]) -> io::Result<()> {
        self.out.write_all(&(b.len() as u64).to_le_bytes())?;
        self.out.write_all(b)?;
        self.at += 8 + b.len() as u64;
        self.pad(b.len() as u64)
    }

    fn pad(&mut self, len: u64) -> io::Result<()> {
        let rem = (len % 8) as usize;
        if rem != 0 {
            self.out.write_all(&[0u8; 8][..8 - rem])?;
            self.at += 8 - rem as u64;
        }
        Ok(())
    }

    fn s(&mut self, s: &str) -> io::Result<()> {
        self.bytes(s.as_bytes())
    }

    fn node(&mut self, path: &Path, filter: &mut Option<Filter<'_>>) -> io::Result<Listing> {
        let md = fs::symlink_metadata(path)?;
        self.s("(")?;
        let ft = md.file_type();
        let listing = if ft.is_symlink() {
            self.s("type")?;
            self.s("symlink")?;
            self.s("target")?;
            let t = fs::read_link(path)?;
            self.bytes(t.as_os_str().as_encoded_bytes())?;
            Listing::Symlink(t.to_string_lossy().into_owned())
        } else if ft.is_file() {
            self.s("type")?;
            self.s("regular")?;
            let executable = md.permissions().mode() & 0o100 != 0;
            if executable {
                self.s("executable")?;
                self.s("")?;
            }
            self.s("contents")?;
            let len = md.len();
            self.out.write_all(&len.to_le_bytes())?;
            let offset = self.at + 8;
            self.at = offset + len;
            let mut f = fs::File::open(path)?;
            let copied = io::copy(&mut (&mut f).take(len), &mut self.out)?;
            if copied != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("file '{}' changed while archiving", path.display()),
                ));
            }
            self.pad(len)?;
            Listing::File {
                executable,
                size: len,
                offset,
            }
        } else if ft.is_dir() {
            self.s("type")?;
            self.s("directory")?;
            let entries = sorted_entries(path)?;
            let same =
                |w: &&[OsString]| archived_name(w[0].as_bytes()) == archived_name(w[1].as_bytes());
            if let Some(w) = entries.windows(2).find(same) {
                return Err(io::Error::other(format!(
                    "file name collision between '{}' and '{}'",
                    path.join(&w[0]).display(),
                    path.join(&w[1]).display()
                )));
            }
            let mut listed = BTreeMap::new();
            for e in entries {
                let child = path.join(&e);
                if let Some(f) = filter.as_mut()
                    && !f(&child, &fs::symlink_metadata(&child)?)?
                {
                    continue;
                }
                self.s("entry")?;
                self.s("(")?;
                self.s("name")?;
                self.bytes(archived_name(e.as_bytes()))?;
                self.s("node")?;
                let node = self.node(&child, filter)?;
                if self.listed {
                    let name = String::from_utf8_lossy(archived_name(e.as_bytes()));
                    listed.insert(name.into_owned(), node);
                }
                self.s(")")?;
            }
            Listing::Directory(listed)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("file '{}' has an unsupported type", path.display()),
            ));
        };
        self.s(")")?;
        Ok(listing)
    }
}

/// The names of the files in the directory `path`, in the order of a NAR.
pub fn sorted_entries(path: &Path) -> io::Result<Vec<OsString>> {
    let mut names = fs::read_dir(path)?
        .map(|e| Ok(e?.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort_by(|a, b| archived_name(a.as_bytes()).cmp(archived_name(b.as_bytes())));
    Ok(names)
}

/// Serialises `path` as a NAR into `out`.
pub fn dump(path: &Path, out: impl Write) -> io::Result<()> {
    dump_filtered(path, out, None)
}

pub fn dump_filtered(path: &Path, out: impl Write, filter: Option<Filter<'_>>) -> io::Result<()> {
    dump_node(path, out, filter, false).map(drop)
}

/// [`dump`] that also returns what the NAR holds.
pub fn dump_listed(path: &Path, out: impl Write) -> io::Result<Listing> {
    dump_node(path, out, None, true)
}

fn dump_node(
    path: &Path,
    out: impl Write,
    mut filter: Option<Filter<'_>>,
    listed: bool,
) -> io::Result<Listing> {
    let mut w = Writer {
        out: BufWriter::with_capacity(1 << 16, out),
        at: 0,
        listed,
    };
    w.s(MAGIC)?;
    let listing = w.node(path, &mut filter)?;
    w.out.flush()?;
    Ok(listing)
}

/// NAR of a single regular file held in memory.
pub fn dump_bytes(contents: &[u8], executable: bool, out: impl Write) -> io::Result<()> {
    let mut w = Writer {
        out,
        at: 0,
        listed: false,
    };
    w.s(MAGIC)?;
    w.s("(")?;
    w.s("type")?;
    w.s("regular")?;
    if executable {
        w.s("executable")?;
        w.s("")?;
    }
    w.s("contents")?;
    w.bytes(contents)?;
    w.s(")")
}

struct Reader<R: Read> {
    inp: R,
    /// Whether the files get the form they have in a store.
    sealed: bool,
    /// The token read last.
    token: Vec<u8>,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

impl<R: Read> Reader<R> {
    fn u64(&mut self) -> io::Result<u64> {
        let mut b = [0u8; 8];
        self.inp.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn skip_pad(&mut self, len: u64) -> io::Result<()> {
        let rem = (len % 8) as usize;
        if rem != 0 {
            let mut b = [0u8; 8];
            self.inp.read_exact(&mut b[..8 - rem])?;
            if b[..8 - rem].iter().any(|&x| x != 0) {
                return Err(bad("non-zero padding in NAR"));
            }
        }
        Ok(())
    }

    /// Reads a token of at most `max` bytes.
    fn bytes(&mut self, max: u64) -> io::Result<&[u8]> {
        let len = self.u64()?;
        if len > max {
            return Err(bad("NAR string too long"));
        }
        self.token.resize(len as usize, 0);
        self.inp.read_exact(&mut self.token)?;
        self.skip_pad(len)?;
        Ok(&self.token)
    }

    fn expect(&mut self, s: &str) -> io::Result<()> {
        let got = self.bytes(1024)?;
        if got != s.as_bytes() {
            return Err(bad(format!(
                "expected '{s}' in NAR, got '{}'",
                String::from_utf8_lossy(got)
            )));
        }
        Ok(())
    }

    fn tag(&mut self) -> io::Result<&str> {
        std::str::from_utf8(self.bytes(1024)?).map_err(|_| bad("invalid tag in NAR"))
    }

    /// The name of a directory entry, which comes after `prev`, up to its
    /// node.
    fn entry_name(&mut self, prev: &Option<Vec<u8>>) -> io::Result<Vec<u8>> {
        self.expect("(")?;
        self.expect("name")?;
        let name = self.bytes(255)?.to_vec();
        if name.is_empty()
            || name == b"."
            || name == b".."
            || name.contains(&b'/')
            || name.contains(&0)
        {
            return Err(bad("invalid file name in NAR"));
        }
        if prev.as_ref().is_some_and(|p| *p >= name) {
            return Err(bad("NAR directory entries are not sorted"));
        }
        self.expect("node")?;
        Ok(name)
    }

    /// Unpacks a node; `top` is the one that nothing encloses.
    fn node(&mut self, dest: &Path, top: bool) -> io::Result<()> {
        self.expect("(")?;
        self.expect("type")?;
        match self.tag()? {
            "regular" => {
                let mut t = self.tag()?;
                let mut exec = false;
                if t == "executable" {
                    self.expect("")?;
                    exec = true;
                    t = self.tag()?;
                }
                if t != "contents" {
                    return Err(bad("expected 'contents' in NAR"));
                }
                let len = self.u64()?;
                let mut f = fs::File::create_new(dest)
                    .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dest.display())))?;
                let copied = io::copy(&mut (&mut self.inp).take(len), &mut f)?;
                if copied != len {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated NAR",
                    ));
                }
                self.skip_pad(len)?;
                if self.sealed {
                    crate::seal::file(&f, exec)?;
                } else if exec {
                    fs::set_permissions(dest, fs::Permissions::from_mode(0o755))?;
                }
                self.expect(")")
            }
            "symlink" => {
                self.expect("target")?;
                let t = self.bytes(4096)?;
                symlink(OsStr::from_bytes(t), dest)?;
                if self.sealed {
                    crate::seal::time(dest)?;
                }
                self.expect(")")
            }
            "directory" => {
                fs::create_dir(dest)?;
                let mut prev: Option<Vec<u8>> = None;
                let mut names = FileNames::default();
                loop {
                    match self.tag()? {
                        ")" => {
                            // The top one has to be writable to be moved.
                            if self.sealed && !top {
                                crate::seal::dir(dest)?;
                            }
                            return Ok(());
                        }
                        "entry" => {
                            let name = self.entry_name(&prev)?;
                            let file = names.next(&name);
                            self.node(&dest.join(OsStr::from_bytes(&file)), false)?;
                            self.expect(")")?;
                            prev = Some(name);
                        }
                        t => return Err(bad(format!("unexpected '{t}' in NAR directory"))),
                    }
                }
            }
            t => Err(bad(format!("unknown NAR node type '{t}'"))),
        }
    }
}

/// How deep directories may be nested. Far deeper than any package, and not
/// too deep for the stack of a thread.
const MAX_DEPTH: usize = 512;

/// Counts the bytes read.
struct Counted<R> {
    inp: R,
    at: u64,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inp.read(buf)?;
        self.at += n as u64;
        Ok(n)
    }
}

/// Receives the contents of each file of a NAR with its path below the top.
pub type FileVisitor<'a> = &'a mut dyn FnMut(&[String], &mut dyn Read) -> io::Result<()>;

impl<R: Read> Reader<Counted<R>> {
    fn list(&mut self, at: &mut Vec<String>, file: FileVisitor<'_>) -> io::Result<Listing> {
        if at.len() > MAX_DEPTH {
            return Err(bad("NAR directories are nested too deeply"));
        }
        self.expect("(")?;
        self.expect("type")?;
        match self.tag()? {
            "regular" => {
                let mut t = self.tag()?;
                let mut executable = false;
                if t == "executable" {
                    self.expect("")?;
                    executable = true;
                    t = self.tag()?;
                }
                if t != "contents" {
                    return Err(bad("expected 'contents' in NAR"));
                }
                let size = self.u64()?;
                let offset = self.inp.at;
                let mut contents = (&mut self.inp).take(size);
                file(at, &mut contents)?;
                io::copy(&mut contents, &mut io::sink())?;
                if self.inp.at - offset != size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated NAR",
                    ));
                }
                self.skip_pad(size)?;
                self.expect(")")?;
                Ok(Listing::File {
                    executable,
                    size,
                    offset,
                })
            }
            "symlink" => {
                self.expect("target")?;
                let target = String::from_utf8_lossy(self.bytes(4096)?).into_owned();
                self.expect(")")?;
                Ok(Listing::Symlink(target))
            }
            "directory" => {
                let mut entries = BTreeMap::new();
                let mut prev: Option<Vec<u8>> = None;
                loop {
                    match self.tag()? {
                        ")" => return Ok(Listing::Directory(entries)),
                        "entry" => {
                            let name = self.entry_name(&prev)?;
                            let shown = String::from_utf8_lossy(&name).into_owned();
                            at.push(shown.clone());
                            let node = self.list(at, file)?;
                            at.pop();
                            entries.insert(shown, node);
                            self.expect(")")?;
                            prev = Some(name);
                        }
                        t => return Err(bad(format!("unexpected '{t}' in NAR directory"))),
                    }
                }
            }
            t => Err(bad(format!("unknown NAR node type '{t}'"))),
        }
    }
}

/// Reads one NAR from `inp`, which may go on after it, and returns what it
/// holds. `file` sees the contents of every file and may leave them unread.
pub fn read_listing(inp: impl Read, file: FileVisitor<'_>) -> io::Result<Listing> {
    let mut r = Reader {
        inp: Counted { inp, at: 0 },
        sealed: false,
        token: Vec::new(),
    };
    r.expect(MAGIC)?;
    r.list(&mut Vec::new(), file)
}

/// What a NAR of the file or directory `path` would hold, without the
/// places of the contents.
pub fn list_path(path: &Path) -> io::Result<Listing> {
    let md = fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() {
        let t = fs::read_link(path)?;
        return Ok(Listing::Symlink(t.to_string_lossy().into_owned()));
    }
    if md.is_file() {
        return Ok(Listing::File {
            executable: md.permissions().mode() & 0o100 != 0,
            size: md.len(),
            offset: 0,
        });
    }
    let mut entries = BTreeMap::new();
    for e in sorted_entries(path)? {
        let name = String::from_utf8_lossy(archived_name(e.as_bytes())).into_owned();
        entries.insert(name, list_path(&path.join(&e))?);
    }
    Ok(Listing::Directory(entries))
}

fn restore_node<R: Read>(inp: R, dest: &Path, sealed: bool) -> io::Result<io::BufReader<R>> {
    let mut r = Reader {
        inp: io::BufReader::with_capacity(1 << 16, inp),
        sealed,
        token: Vec::new(),
    };
    r.expect(MAGIC)?;
    r.node(dest, true)?;
    Ok(r.inp)
}

/// Unpacks a NAR read from `inp` to `dest`, which must not exist.
pub fn restore(inp: impl Read, dest: &Path) -> io::Result<()> {
    restore_node(inp, dest, false).map(drop)
}

/// [`restore`] in the form of [`crate::seal`], except for the directory
/// `dest` itself, of an `inp` that ends where the NAR does.
pub fn restore_sealed(inp: impl Read, dest: &Path) -> io::Result<()> {
    let mut rest = restore_node(inp, dest, true)?;
    match io::copy(&mut rest, &mut io::sink())? {
        0 => Ok(()),
        n => Err(bad(format!("{n} bytes follow the NAR"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{HashAlgo, HashSink};

    #[test]
    fn roundtrip_and_hash() {
        let tmp = std::env::temp_dir().join(format!("cranix-nar-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src/sub")).unwrap();
        fs::write(tmp.join("src/a"), "hello\n").unwrap();
        fs::write(tmp.join("src/sub/x.sh"), "#!/bin/sh\n").unwrap();
        fs::set_permissions(tmp.join("src/sub/x.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        symlink("a", tmp.join("src/link")).unwrap();

        let mut nar = Vec::new();
        dump(&tmp.join("src"), &mut nar).unwrap();
        restore(&nar[..], &tmp.join("dst")).unwrap();
        let mut nar2 = Vec::new();
        dump(&tmp.join("dst"), &mut nar2).unwrap();
        assert_eq!(nar, nar2);

        let mut sink = HashSink::new(HashAlgo::Sha256);
        dump_bytes(b"hello\n", false, &mut sink).unwrap();
        let mut sink2 = HashSink::new(HashAlgo::Sha256);
        dump(&tmp.join("src/a"), &mut sink2).unwrap();
        assert_eq!(sink.finish(), sink2.finish());
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn deep_nesting_is_an_error() {
        let mut data = Vec::new();
        let mut w = Writer {
            out: &mut data,
            at: 0,
            listed: false,
        };
        w.s(MAGIC).unwrap();
        for _ in 0..10_000 {
            for t in ["(", "type", "directory", "entry", "(", "name", "a", "node"] {
                w.s(t).unwrap();
            }
        }
        let e = read_listing(&data[..], &mut |_, _| Ok(())).unwrap_err();
        assert!(e.to_string().contains("nested too deeply"), "{e}");
    }

    #[test]
    fn names_that_differ_in_case() {
        let tmp = std::env::temp_dir().join(format!("cranix-nar-case-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let mut data = Vec::new();
        let mut w = Writer {
            out: &mut data,
            at: 0,
            listed: false,
        };
        for t in [MAGIC, "(", "type", "directory"] {
            w.s(t).unwrap();
        }
        for name in ["A", "B", "a"] {
            for t in ["entry", "(", "name", name, "node", "(", "type", "regular"] {
                w.s(t).unwrap();
            }
            for t in ["contents", name, ")", ")"] {
                w.s(t).unwrap();
            }
        }
        w.s(")").unwrap();
        restore(&data[..], &tmp.join("d")).unwrap();
        let mut again = Vec::new();
        dump(&tmp.join("d"), &mut again).unwrap();
        assert!(data == again);
        assert_eq!(fs::read_dir(tmp.join("d")).unwrap().count(), 3);
        let hacked = tmp.join("d/a~nix~case~hack~1").exists();
        assert_eq!(hacked, cfg!(target_os = "macos"));
        fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn a_file_is_not_written_through_a_link() {
        let tmp = std::env::temp_dir().join(format!("cranix-nar-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("file"), "new").unwrap();
        let mut data = Vec::new();
        dump(&tmp.join("file"), &mut data).unwrap();
        symlink("victim", tmp.join("link")).unwrap();
        assert!(restore(&data[..], &tmp.join("link")).is_err());
        assert!(!tmp.join("victim").exists());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
