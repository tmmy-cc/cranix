//! Unpacking tarballs like Nix's `unpackTarfileToSink`: entries keep only
//! their type, contents and owner-executable bit, hard links become
//! copies, and the newest entry mtime is reported as `lastModified`.
//!
//! The archive is decompressed by the matching command line tool and the
//! tar stream (ustar, pax and GNU long names) is parsed here. Zip files
//! are extracted with `bsdtar`/`unzip`.

use std::fs;
use std::io::{self, Read};
use std::ops::RangeInclusive;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use cranix_core::seal;

use crate::Result;

fn decompressor(magic: &[u8]) -> Option<&'static [&'static str]> {
    if magic.starts_with(&[0x1f, 0x8b]) {
        Some(&["gzip", "-dc"])
    } else if magic.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Some(&["xz", "-dc"])
    } else if magic.starts_with(b"BZh") {
        Some(&["bzip2", "-dc"])
    } else if magic.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Some(&["zstd", "-dc"])
    } else {
        None
    }
}

/// Unpacks `archive` into the (empty) directory `dest`. Returns the
/// newest mtime among the entries.
pub fn unpack(archive: &Path, dest: &Path) -> Result<u64> {
    let mut magic = [0u8; 6];
    let n = fs::File::open(archive)
        .and_then(|mut f| f.read(&mut magic))
        .map_err(|e| format!("reading '{}': {e}", archive.display()))?;
    let magic = &magic[..n];
    if magic.starts_with(b"PK") {
        return unpack_zip(archive, dest);
    }
    let r = match decompressor(magic) {
        Some(cmd) => {
            let mut child = Command::new(cmd[0])
                .args(&cmd[1..])
                .arg(archive)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("running {}: {e}", cmd[0]))?;
            let stdout = child.stdout.take().unwrap();
            let mut tar = io::BufReader::with_capacity(1 << 20, stdout);
            let r = unpack_stream(&mut tar, dest);
            // What pads the archive: closing the pipe before its end would
            // stop the command with an error.
            if r.is_ok() {
                let _ = io::copy(&mut tar, &mut io::sink());
            }
            drop(tar);
            let out = child.wait_with_output().map_err(|e| e.to_string())?;
            // With 2 gzip warns of something else after the archive.
            let warned = cmd[0] == "gzip" && out.status.code() == Some(2);
            if r.is_ok() && !out.status.success() && !warned {
                return Err(format!(
                    "decompressing '{}': {}",
                    archive.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            r
        }
        None => {
            let f = fs::File::open(archive).map_err(|e| e.to_string())?;
            unpack_stream(io::BufReader::with_capacity(1 << 20, f), dest)
        }
    };
    r.map_err(|e| e.to_string())
}

fn unpack_zip(archive: &Path, dest: &Path) -> Result<u64> {
    // The `tar` of macOS is bsdtar, which reads zip files.
    let bsdtar = ["/usr/bin/bsdtar", "/usr/bin/tar"]
        .into_iter()
        .take(if cfg!(target_os = "macos") { 2 } else { 1 })
        .find(|t| Path::new(t).exists());
    unpack_zip_with(bsdtar, archive, dest)
}

/// Extracts with `bsdtar`, or with `unzip` if there is none.
fn unpack_zip_with(bsdtar: Option<&str>, archive: &Path, dest: &Path) -> Result<u64> {
    let mut cmd = match bsdtar {
        Some(t) => {
            let mut c = Command::new(t);
            c.arg("-xf").arg(archive).arg("-C").arg(dest);
            c
        }
        None => {
            let mut c = Command::new("unzip");
            // The names are written as they are in the archive: `-^` keeps
            // control characters, and a UTF-8 locale all others.
            c.args(["-q", "-o", "-^"]).arg(archive).arg("-d").arg(dest);
            c.env("LC_ALL", "C.UTF-8");
            c
        }
    };
    let now = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    };
    let start = now();
    let st = cmd
        .stdin(Stdio::null())
        .status()
        .map_err(|e| format!("extracting '{}': {e}", archive.display()))?;
    if !st.success() {
        return Err(format!("extracting '{}' failed", archive.display()));
    }
    let end = now();
    normalise_modes(dest);
    Ok(newest_entry(dest, start..=end).unwrap_or(end))
}

/// The newest modification time below `dir` that is outside of `extraction`,
/// the time the extraction took: directories without an entry in the archive
/// have a time in it.
fn newest_entry(dir: &Path, extraction: RangeInclusive<u64>) -> Option<u64> {
    let mut newest = None;
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if let Ok(md) = fs::symlink_metadata(e.path()) {
            let t = md.mtime().max(0) as u64;
            newest = newest.max((!extraction.contains(&t)).then_some(t));
            if md.is_dir() {
                newest = newest.max(newest_entry(&e.path(), extraction.clone()));
            }
        }
    }
    newest
}

fn normalise_modes(p: &Path) {
    if let Ok(md) = fs::symlink_metadata(p) {
        if md.is_dir() {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
            for e in fs::read_dir(p).into_iter().flatten().flatten() {
                normalise_modes(&e.path());
            }
        } else if md.is_file() {
            let exec = md.permissions().mode() & 0o100 != 0;
            let _ = fs::set_permissions(
                p,
                fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
            );
        }
    }
}

fn octal(field: &[u8]) -> io::Result<u64> {
    // Base-256 (GNU) for large values: high bit of the first byte set.
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            v = (v << 8) | b as u64;
        }
        return Ok(v);
    }
    let s: String = field
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| b as char)
        .collect();
    let s = s.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|_| io::Error::other(format!("invalid number '{s}' in tar header")))
}

fn cstr(field: &[u8]) -> Vec<u8> {
    field.iter().take_while(|&&b| b != 0).copied().collect()
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut got = 0;
    while got < buf.len() {
        let n = r.read(&mut buf[got..])?;
        if n == 0 {
            if got == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated tar archive",
            ));
        }
        got += n;
    }
    Ok(true)
}

fn read_data<R: Read>(r: &mut R, size: u64) -> io::Result<Vec<u8>> {
    // Names and attributes; the size is whatever the archive says.
    if size > 1 << 20 {
        return Err(io::Error::other("tar header too long"));
    }
    let mut v = vec![0u8; size as usize];
    r.read_exact(&mut v)?;
    skip_padding(r, size)?;
    Ok(v)
}

fn skip_padding<R: Read>(r: &mut R, size: u64) -> io::Result<()> {
    skip(r, (512 - size % 512) % 512)
}

/// Passes over the next `n` bytes, which have to be there.
fn skip<R: Read>(r: &mut R, n: u64) -> io::Result<()> {
    match io::copy(&mut r.take(n), &mut io::sink())? == n {
        true => Ok(()),
        false => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated tar archive",
        )),
    }
}

/// Whether the checksum of a header is that of its bytes, which some
/// programs added up as signed ones.
fn checksum_holds(hdr: &[u8; 512]) -> bool {
    let bytes = || {
        let field = 148..156;
        hdr.iter()
            .enumerate()
            .map(move |(i, &b)| if field.contains(&i) { b' ' } else { b })
    };
    octal(&hdr[148..156]).is_ok_and(|sum| {
        sum == bytes().map(u64::from).sum::<u64>()
            || sum as i64 == bytes().map(|b| i64::from(b as i8)).sum::<i64>()
    })
}

/// Turns an archive member name into components below the root,
/// dropping `.` and empty components.
fn components(name: &[u8]) -> io::Result<Vec<String>> {
    let s = String::from_utf8_lossy(name);
    let mut out: Vec<String> = Vec::new();
    for c in s.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                if out.pop().is_none() {
                    return Err(io::Error::other(format!(
                        "tar member '{s}' points outside the archive"
                    )));
                }
            }
            c => out.push(c.to_string()),
        }
    }
    Ok(out)
}

fn target(dest: &Path, comps: &[String]) -> PathBuf {
    let mut p = dest.to_path_buf();
    for c in comps {
        p.push(c);
    }
    p
}

/// The directory an archive is unpacked into.
struct Dest<'a> {
    root: &'a Path,
    /// The components of a path below it that are all known to be
    /// directories, as those of the member before.
    dirs: Vec<String>,
}

impl Dest<'_> {
    /// The path of the directory `comps`, made if it is not there. A member
    /// must not reach another place through a link among its parents.
    fn make_dirs(&mut self, comps: &[String]) -> io::Result<PathBuf> {
        let known = (self.dirs.iter().zip(comps))
            .take_while(|(a, b)| a == b)
            .count();
        let mut p = target(self.root, &comps[..known]);
        self.dirs.truncate(known);
        for c in &comps[known..] {
            p.push(c);
            match fs::symlink_metadata(&p) {
                Ok(md) if md.is_dir() => {}
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "tar member '{}' is below a file that is not a directory",
                        comps.join("/")
                    )));
                }
                Err(_) => fs::create_dir_all(&p)?,
            }
            self.dirs.push(c.clone());
        }
        Ok(p)
    }

    /// The path of the member `comps` with its parents made.
    fn member(&mut self, comps: &[String]) -> io::Result<PathBuf> {
        let Some((name, parents)) = comps.split_last() else {
            return Err(io::Error::other("tar member without a name"));
        };
        Ok(self.make_dirs(parents)?.join(name))
    }

    /// Removes what is at `p`: a later member replaces an earlier one of
    /// the same name.
    fn clear(&mut self, p: &Path) -> io::Result<()> {
        self.dirs.clear();
        match fs::symlink_metadata(p) {
            Ok(md) if md.is_dir() => fs::remove_dir_all(p),
            Ok(_) => fs::remove_file(p),
            Err(_) => Ok(()),
        }
    }

    /// Creates the member `comps` with `make`, which fails where something
    /// is.
    fn create<T>(
        &mut self,
        comps: &[String],
        make: impl Fn(&Path) -> io::Result<T>,
    ) -> io::Result<T> {
        let p = self.member(comps)?;
        match make(&p) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.clear(&p)?;
                make(&p)
            }
            r => r,
        }
    }
}

fn parse_pax(data: &[u8], out: &mut Vec<(String, Vec<u8>)>) {
    let mut rest = data;
    while !rest.is_empty() {
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            break;
        };
        let Ok(len) = std::str::from_utf8(&rest[..sp])
            .unwrap_or("")
            .parse::<usize>()
        else {
            break;
        };
        if len <= sp || len > rest.len() {
            break;
        }
        let rec = &rest[sp + 1..len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            out.push((
                String::from_utf8_lossy(&rec[..eq]).into_owned(),
                rec[eq + 1..].to_vec(),
            ));
        }
        rest = &rest[len..];
    }
}

pub fn unpack_stream<R: Read>(mut r: R, dest: &Path) -> io::Result<u64> {
    let root = dest;
    let mut dest = Dest {
        root,
        dirs: Vec::new(),
    };
    let mut last_modified = 0u64;
    let mut first = true;
    let mut hdr = [0u8; 512];
    let mut long_name: Option<Vec<u8>> = None;
    let mut long_link: Option<Vec<u8>> = None;
    let mut pax: Vec<(String, Vec<u8>)> = Vec::new();
    loop {
        if !read_exact_or_eof(&mut r, &mut hdr)? {
            break;
        }
        if hdr.iter().all(|&b| b == 0) {
            // End-of-archive marker (two zero blocks); trailing data is ignored.
            break;
        }
        if !checksum_holds(&hdr) {
            return Err(io::Error::other(match first {
                true => "Failed to open archive (Unrecognized archive format)",
                false => "damaged tar archive",
            }));
        }
        first = false;
        let mut size = octal(&hdr[124..136])?;
        let mut mtime = octal(&hdr[136..148])?;
        let mode = octal(&hdr[100..108])?;
        let mut ty = hdr[156];
        let mut name = cstr(&hdr[0..100]);
        if &hdr[257..263] == b"ustar\0" && hdr[345] != 0 {
            let mut p = cstr(&hdr[345..500]);
            p.push(b'/');
            p.extend(name);
            name = p;
        }
        let mut link = cstr(&hdr[157..257]);
        match ty {
            b'x' => {
                let data = read_data(&mut r, size)?;
                pax.clear();
                parse_pax(&data, &mut pax);
                continue;
            }
            b'g' => {
                read_data(&mut r, size)?;
                continue;
            }
            b'L' => {
                long_name = Some(cstr(&read_data(&mut r, size)?));
                continue;
            }
            b'K' => {
                long_link = Some(cstr(&read_data(&mut r, size)?));
                continue;
            }
            _ => {}
        }
        if let Some(n) = long_name.take() {
            name = n;
        }
        if let Some(l) = long_link.take() {
            link = l;
        }
        for (k, v) in pax.drain(..) {
            match k.as_str() {
                "path" => name = v,
                "linkpath" => link = v,
                "size" => size = String::from_utf8_lossy(&v).parse().unwrap_or(size),
                "mtime" => {
                    let s = String::from_utf8_lossy(&v);
                    let whole = s.split('.').next().unwrap_or("0");
                    mtime = whole.parse::<i64>().unwrap_or(0).max(0) as u64;
                }
                _ => {}
            }
        }
        last_modified = last_modified.max(mtime);
        let comps = components(&name)?;
        // How archives from before POSIX name a directory.
        if matches!(ty, b'0' | 0) && name.ends_with(b"/") {
            ty = b'5';
        }
        match ty {
            b'5' => {
                if !comps.is_empty() {
                    let path = dest.member(&comps)?;
                    if fs::symlink_metadata(&path).is_ok_and(|m| !m.is_dir()) {
                        dest.clear(&path)?;
                    }
                }
                dest.make_dirs(&comps)?;
                io::copy(&mut (&mut r).take(size), &mut io::sink())?;
                skip_padding(&mut r, size)?;
            }
            b'0' | 0 | b'7' => {
                let mut f = dest.create(&comps, |p| fs::File::create_new(p))?;
                let copied = io::copy(&mut (&mut r).take(size), &mut f)?;
                if copied != size {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated tar archive",
                    ));
                }
                skip_padding(&mut r, size)?;
                // The form it will have in the store.
                seal::file(&f, mode & 0o100 != 0)?;
            }
            b'2' => {
                let link = String::from_utf8_lossy(&link);
                dest.create(&comps, |p| symlink(link.as_ref(), p))?;
                skip_data(&mut r, size)?;
            }
            b'1' => {
                let link_error = |e: io::Error| {
                    io::Error::other(format!(
                        "hard link to '{}': {e}",
                        String::from_utf8_lossy(&link)
                    ))
                };
                let from = components(&link)?;
                let src = target(root, &from);
                dest.make_dirs(&from[..from.len().saturating_sub(1)])
                    .map_err(link_error)?;
                let md = fs::symlink_metadata(&src).map_err(link_error)?;
                // A member linked to itself stays as it is.
                if from != comps {
                    let path = dest.member(&comps)?;
                    dest.clear(&path)?;
                    if md.is_symlink() {
                        symlink(fs::read_link(&src)?, &path)?;
                    } else {
                        fs::copy(&src, &path).map_err(link_error)?;
                    }
                }
                skip_data(&mut r, size)?;
            }
            t => {
                return Err(io::Error::other(format!(
                    "file '{}' in tarball has unsupported file type {}",
                    String::from_utf8_lossy(&name),
                    match t {
                        // As the kinds of files have them in their modes.
                        b'3' => "8192".into(),
                        b'4' => "24576".into(),
                        b'6' => "4096".into(),
                        t => (t as char).to_string(),
                    }
                )));
            }
        }
    }
    Ok(last_modified)
}

fn skip_data<R: Read>(r: &mut R, size: u64) -> io::Result<()> {
    skip(r, size)?;
    skip_padding(r, size)
}

/// The directory a tarball's contents are rooted at: its only member if
/// that is a directory, otherwise the unpack directory itself.
pub fn singleton_root(dest: &Path) -> PathBuf {
    let entries: Vec<_> = fs::read_dir(dest).into_iter().flatten().flatten().collect();
    if entries.len() == 1 {
        let p = entries[0].path();
        if fs::symlink_metadata(&p)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            return p;
        }
    }
    dest.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zip file of `a/run`, which is executable, and `a/text`.
    const ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\xa3 C*\x83\x16\xdc\x8c\x01\
        \x00\x00\x00\x01\x00\x00\x00\x05\x00\x00\x00a/runxPK\x03\x04\x14\
        \x00\x00\x00\x00\x00\xa3 C*\xac*\x93\xd8\x02\x00\x00\x00\x02\x00\
        \x00\x00\x06\x00\x00\x00a/texthiPK\x01\x02\x14\x03\x14\x00\x00\
        \x00\x00\x00\xa3 C*\x83\x16\xdc\x8c\x01\x00\x00\x00\x01\x00\x00\
        \x00\x05\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xed\x81\x00\
        \x00\x00\x00a/runPK\x01\x02\x14\x03\x14\x00\x00\x00\x00\x00\xa3 \
        C*\xac*\x93\xd8\x02\x00\x00\x00\x02\x00\x00\x00\x06\x00\x00\x00\
        \x00\x00\x00\x00\x00\x00\x00\x00\xa4\x81$\x00\x00\x00a/textPK\
        \x05\x06\x00\x00\x00\x00\x02\x00\x02\x00g\x00\x00\x00J\x00\x00\
        \x00\x00\x00";

    fn check(name: &str, unpack: impl Fn(&Path, &Path) -> Result<u64>) {
        let dir = std::env::temp_dir().join(format!("cx-zip-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (archive, dest) = (dir.join("z.zip"), dir.join("out"));
        fs::create_dir_all(&dest).unwrap();
        fs::write(&archive, ZIP).unwrap();
        // The entries are from February 2001 in local time.
        let modified = unpack(&archive, &dest).unwrap();
        assert!((981_000_000..981_300_000).contains(&modified), "{modified}");
        assert_eq!(fs::read(dest.join("a/text")).unwrap(), b"hi");
        let mode = |f| fs::metadata(dest.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode("a/run"), mode("a/text")), (0o755, 0o644));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unpacks_zip() {
        check("found", unpack);
    }

    #[test]
    fn newest_entry_skips_the_extraction() {
        let dir = std::env::temp_dir().join(format!("cx-newest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("d")).unwrap();
        let set = |f: &str, t| {
            let f = fs::File::create(dir.join(f)).unwrap();
            f.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(t))
                .unwrap();
        };
        set("d/a", 100);
        assert_eq!(newest_entry(&dir, 100..=u64::MAX), None);
        assert_eq!(newest_entry(&dir, 101..=u64::MAX), Some(100));
        // An entry with a time in the future counts.
        set("d/b", 9_000_000_000);
        assert_eq!(newest_entry(&dir, 101..=8_000_000_000), Some(9_000_000_000));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unpacks_zip_with_unzip() {
        check("unzip", |a, d| unpack_zip_with(None, a, d));
    }

    /// A tar archive of members with their type, name, link and contents.
    fn archive(members: &[(u8, &str, &str, &str)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (ty, name, link, text) in members {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            h[100..107].copy_from_slice(b"0000644");
            h[124..135].copy_from_slice(format!("{:011o}", text.len()).as_bytes());
            h[136..147].copy_from_slice(b"00000000001");
            h[156] = *ty;
            h[157..157 + link.len()].copy_from_slice(link.as_bytes());
            h[257..263].copy_from_slice(b"ustar\0");
            h[148..156].fill(b' ');
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            out.extend(h);
            out.extend(text.as_bytes());
            out.resize(out.len().next_multiple_of(512), 0);
        }
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn cut_and_damaged_archives_are_errors() {
        let dest = std::env::temp_dir().join(format!("cranix-tar-cut-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        fs::create_dir_all(&dest).unwrap();
        let mut whole = archive(&[(b'0', "a", "", "x"), (b'0', "b", "", "y")]);
        let unpack = |data: &[u8]| {
            unpack_stream(data, &dest)
                .map(|_| ())
                .map_err(|e| e.to_string())
        };
        assert_eq!(unpack(&whole), Ok(()));
        // At the end of a member, whose padding is part of it.
        assert_eq!(unpack(&whole[..1024]), Ok(()));
        for cut in [100, 512, 513, 1023, 1100] {
            assert!(unpack(&whole[..cut]).is_err(), "{cut}");
        }
        whole[1024] ^= 1;
        assert_eq!(unpack(&whole), Err("damaged tar archive".into()));
        whole[0] ^= 1;
        assert!(unpack(&whole).unwrap_err().contains("Unrecognized archive"));
        fs::remove_dir_all(&dest).unwrap();
    }

    #[test]
    fn hostile_headers_are_errors() {
        let dest = std::env::temp_dir().join(format!("cranix-tar-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dest);
        fs::create_dir_all(&dest).unwrap();
        // A record that ends before its own length does.
        for record in ["1 path=x\n", "00002 path=x\n", "0 x", "99 x", " "] {
            let a = archive(&[(b'x', "p", "", record), (b'0', "a", "", "x")]);
            unpack_stream(&a[..], &dest).unwrap();
        }
        for ty in [b'x', b'g', b'L', b'K'] {
            let mut a = archive(&[(ty, "p", "", "")]);
            a[124..135].copy_from_slice(b"77777777777");
            a[148..156].fill(b' ');
            let sum: u32 = a[..512].iter().map(|&b| u32::from(b)).sum();
            a[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            let e = unpack_stream(&a[..], &dest).unwrap_err().to_string();
            assert_eq!(e, "tar header too long");
        }
        fs::remove_dir_all(&dest).unwrap();
    }

    /// The command that decompresses ends well however much padding follows
    /// the end of the archive.
    #[test]
    fn padding_is_read_to_its_end() {
        let dir = std::env::temp_dir().join(format!("cranix-tar-pad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("out")).unwrap();
        fs::write(dir.join("f"), "x").unwrap();
        let sh = "tar -cf a.tar f && head -c 8000000 /dev/zero >> a.tar && gzip a.tar";
        let made = Command::new("sh")
            .args(["-c", sh])
            .current_dir(&dir)
            .status();
        assert!(made.unwrap().success());
        unpack(&dir.join("a.tar.gz"), &dir.join("out")).unwrap();
        assert_eq!(fs::read_to_string(dir.join("out/f")).unwrap(), "x");

        // Something else after the compressed data is passed over.
        let mut f = fs::File::options()
            .append(true)
            .open(dir.join("a.tar.gz"))
            .unwrap();
        io::Write::write_all(&mut f, b"junk\n").unwrap();
        fs::remove_file(dir.join("out/f")).unwrap();
        unpack(&dir.join("a.tar.gz"), &dir.join("out")).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn members_stay_below_the_directory() {
        let tmp = std::env::temp_dir().join(format!("cranix-tar-links-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let (dest, out) = (tmp.join("dest"), tmp.join("out"));
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("secret"), "secret").unwrap();
        let unpack = |members: &[(u8, &str, &str, &str)]| {
            let _ = fs::remove_dir_all(&dest);
            fs::create_dir_all(&dest).unwrap();
            unpack_stream(&archive(members)[..], &dest)
        };
        // Through a link to a directory, or to one that is not there.
        for to in ["../out", "../new"] {
            let link = (b'2', "a", to, "");
            assert!(unpack(&[link, (b'0', "a/x", "", "x")]).is_err());
            assert!(unpack(&[link, (b'5', "a/d", "", "")]).is_err());
            assert!(unpack(&[link, (b'2', "a/l", "x", "")]).is_err());
            assert!(unpack(&[link, (b'1', "h", "a/secret", "")]).is_err());
        }
        // Through a link that replaces a directory a member was put in.
        let (dir, link) = ((b'0', "a/x", "", "x"), (b'2', "a", "../out", ""));
        assert!(unpack(&[dir, link, (b'0', "a/y", "", "y")]).is_err());
        let link = (b'1', "a", "l", "");
        assert!(unpack(&[(b'2', "l", "../out", ""), dir, link, dir]).is_err());
        // A file and a directory replace a link of the same name.
        unpack(&[(b'2', "a", "../out/secret", ""), (b'0', "a", "", "new")]).unwrap();
        assert_eq!(fs::read_to_string(dest.join("a")).unwrap(), "new");
        unpack(&[(b'2', "a", "../out", ""), (b'5', "a", "", "")]).unwrap();
        assert!(fs::symlink_metadata(dest.join("a")).unwrap().is_dir());
        unpack(&[(0, "old/", "", ""), (0, "old/f", "", "x")]).unwrap();
        assert!(dest.join("old/f").is_file());
        // A hard link to a link is that link.
        unpack(&[(b'2', "a", "../out/secret", ""), (b'1', "h", "a", "")]).unwrap();
        assert!(fs::symlink_metadata(dest.join("h")).unwrap().is_symlink());
        assert_eq!(fs::read_to_string(out.join("secret")).unwrap(), "secret");
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        assert!(!tmp.join("new").exists());
        fs::remove_dir_all(&tmp).unwrap();
    }
}
