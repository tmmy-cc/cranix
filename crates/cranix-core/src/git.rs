//! Git object hashing of file system objects, as in Nix's `git` file
//! ingestion method (the `git-hashing` experimental feature): files and
//! symlinks hash as blobs, directories as trees whose entries refer to
//! their children's hashes. Unlike `git write-tree`, empty directories
//! are kept.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use crate::hash::{Hash, HashAlgo, HashSink};

/// The mode of a tree entry, as Git writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Directory,
    Executable,
    Regular,
    Symlink,
}

impl Mode {
    fn octal(self) -> &'static str {
        match self {
            Mode::Directory => "40000",
            Mode::Executable => "100755",
            Mode::Regular => "100644",
            Mode::Symlink => "120000",
        }
    }
}

fn blob(algo: HashAlgo, data: &[u8]) -> Hash {
    let mut s = HashSink::new(algo);
    let _ = write!(s, "blob {}\0", data.len());
    let _ = s.write_all(data);
    s.finish().0
}

/// Hashes `p` with `algo` and returns its mode and hash.
pub fn dump_hash(p: &Path, algo: HashAlgo) -> io::Result<(Mode, Hash)> {
    let md = fs::symlink_metadata(p)?;
    let ft = md.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(p)?;
        return Ok((Mode::Symlink, blob(algo, target.as_os_str().as_bytes())));
    }
    if ft.is_file() {
        let mode = if md.permissions().mode() & 0o100 != 0 {
            Mode::Executable
        } else {
            Mode::Regular
        };
        return Ok((mode, blob(algo, &fs::read(p)?)));
    }
    if !ft.is_dir() {
        return Err(io::Error::other(format!(
            "file '{}' has an unsupported type",
            p.display()
        )));
    }
    // Directory entries sort as if their names ended in '/'.
    let mut entries: BTreeMap<Vec<u8>, (Mode, Hash, usize)> = BTreeMap::new();
    let mut names = HashMap::new();
    for e in fs::read_dir(p)? {
        let e = e?;
        let name = crate::nar::archived_name(e.file_name().as_bytes()).to_vec();
        if let Some(other) = names.insert(name.clone(), e.path()) {
            return Err(io::Error::other(format!(
                "file name collision between '{}' and '{}'",
                other.display(),
                e.path().display()
            )));
        }
        let (mode, h) = dump_hash(&e.path(), algo)?;
        let len = name.len();
        let mut key = name;
        if mode == Mode::Directory {
            key.push(b'/');
        }
        entries.insert(key, (mode, h, len));
    }
    let mut body = Vec::new();
    for (key, (mode, h, len)) in &entries {
        body.extend_from_slice(mode.octal().as_bytes());
        body.push(b' ');
        body.extend_from_slice(&key[..*len]);
        body.push(0);
        body.extend_from_slice(h.as_bytes());
    }
    let mut s = HashSink::new(algo);
    write!(s, "tree {}\0", body.len())?;
    s.write_all(&body)?;
    Ok((Mode::Directory, s.finish().0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_git() {
        // printf 'hi\n' | git hash-object --stdin
        assert_eq!(
            blob(HashAlgo::Sha1, b"hi\n").to_base16(),
            "45b983be36b73c0788dc9cbcb76cbb80fc7bb057"
        );
        let d = std::env::temp_dir().join(format!("cranix-git-hash-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("d")).unwrap();
        fs::write(d.join("f"), "hi\n").unwrap();
        fs::write(d.join("d/x"), "x\n").unwrap();
        fs::write(d.join("d.txt"), "").unwrap();
        std::os::unix::fs::symlink("f", d.join("l")).unwrap();
        // git add -A && git write-tree
        let (m, h) = dump_hash(&d, HashAlgo::Sha1).unwrap();
        // nix hash path --mode git --algo sha256 --base16
        let sha256 = dump_hash(&d, HashAlgo::Sha256).unwrap();
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(m, Mode::Directory);
        assert_eq!(h.to_base16(), "e06e81babdb54fc0387a5b584bf94984cf01ea0e");
        assert_eq!(
            sha256.1.to_base16(),
            "1f74715f41850bfe0248226a2e6fd969db66d6ae24d9181ca688cb59c86e1899",
        );
    }

    /// On macOS `a` beside `A` gets another name on disk, which is not hashed.
    #[cfg(target_os = "macos")]
    #[test]
    fn names_that_differ_in_case_are_hashed_as_they_were() {
        let d = std::env::temp_dir().join(format!("cranix-git-case-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let mut names = crate::nar::FileNames::default();
        for (name, text) in [("A", "upper\n"), ("a", "lower\n")] {
            let file = names.next(name.as_bytes());
            fs::write(d.join(std::ffi::OsStr::from_bytes(&file)), text).unwrap();
        }
        assert_eq!(fs::read_dir(&d).unwrap().count(), 2);
        let (_, h) = dump_hash(&d, HashAlgo::Sha1).unwrap();
        // Two files that stand for the same name.
        fs::write(d.join("b"), "").unwrap();
        fs::create_dir(d.join("b~nix~case~hack~1")).unwrap();
        let e = dump_hash(&d, HashAlgo::Sha1).unwrap_err().to_string();
        fs::remove_dir_all(&d).unwrap();
        assert!(e.contains("file name collision"), "{e}");
        // git mktree of the blobs A and a
        assert_eq!(h.to_base16(), "f17c65fa259044620f9cd94e4162e354a049b093");
    }
}
