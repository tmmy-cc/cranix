//! The source files that a build compiles: which files compilers read,
//! which ones other programs read, and which ones stayed unread.
//!
//! With `record-sources`, [`crate::sandbox`] reports every file that a
//! program of the build opens to a [`Recorder`]. The result is kept per
//! derivation in `sources` below the state directory. The format is
//! described in `docs/compiled-sources.md`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::{Derivation, StorePath};
use serde_json::{Value, json};

use crate::{Result, Store};

/// The version of the format.
pub const VERSION: u64 = 1;

/// Endings of files in languages that reach an output only through a
/// compiler. Files of other languages, such as Python, are installed as
/// they are, so nothing follows from a compiler not having read them.
const COMPILED: &[&str] = &[
    "S", "adb", "ads", "asm", "c", "c++", "cc", "cl", "cp", "cpp", "cppm", "cu", "cxx", "def",
    "dts", "dtsi", "f", "f03", "f08", "f90", "f95", "for", "go", "h", "h++", "hh", "hpp", "hs",
    "hxx", "i", "ii", "inc", "inl", "ipp", "ixx", "java", "kt", "lhs", "m", "ml", "mli", "mm",
    "nim", "pas", "rs", "s", "scala", "swift", "tcc", "vala", "vapi", "zig",
];

/// Programs that translate source files.
const COMPILERS: &[&str] = &[
    "as",
    "cc1",
    "cc1obj",
    "cc1objplus",
    "cc1plus",
    "cgo",
    "clang",
    "clang++",
    "clang-cl",
    "clang-cpp",
    "clippy-driver",
    "crab1",
    "d21",
    "dmd",
    "dtc",
    "f951",
    "flang",
    "flang-new",
    "ghc",
    "gnat1",
    "go1",
    "iasl",
    "ldc2",
    "lto1",
    "nasm",
    "nim",
    "ocamlc",
    "ocamlc.byte",
    "ocamlc.opt",
    "ocamlopt",
    "ocamlopt.byte",
    "ocamlopt.opt",
    "ppca64",
    "ppcx64",
    "rust1",
    "rustc",
    "rustdoc",
    "swift-frontend",
    "swiftc",
    "tcc",
    "valac",
    "yasm",
    "zig",
];

/// Programs that start compilers and give them temporary files.
const DRIVERS: &[&str] = &[
    "c++", "c89", "c99", "cc", "collect2", "cpp", "g++", "gcc", "gccgo", "gdc", "gfortran",
    "gnatbind", "gnatmake", "go",
];

/// Programs that read source files to see whether they changed or what they
/// are, and write none of their contents.
const TOOLS: &[&str] = &[
    "b2sum",
    "cargo",
    "chmod",
    "cksum",
    "cmp",
    "ctags",
    "file",
    "find",
    "ls",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "stat",
    "touch",
    "wc",
];

/// Programs that unpack archives: what they write is original source, which
/// the build may move or delete before it ends.
const UNPACKERS: &[&str] = &["7z", "7za", "7zz", "bsdtar", "cpio", "tar", "unzip"];

/// Whether `role` unpacks the source file `path`.
pub fn unpacks(role: &Role, path: &str) -> bool {
    matches!(role, Role::Other(n) if UNPACKERS.contains(&n.as_str())) && is_compiled_language(path)
}

/// What a program does with the source files it opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    Compiler(String),
    Driver(String),
    Tool,
    /// Any other program: it may hand what it reads to a compiler.
    Other(String),
}

/// Whether the name of the file of `exe` says nothing about the program:
/// one file with many programs, or an emulator that runs one.
pub fn is_multiplexer(exe: &str) -> bool {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    matches!(name, "busybox" | "coreutils" | "toybox" | "rosetta") || name.starts_with("qemu-")
}

/// The role of the program whose file is `exe`, or `comm` for a
/// multiplexer.
pub fn role(exe: &str, comm: &str) -> Role {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    let name = match is_multiplexer(exe) {
        true => comm,
        false => exe.rsplit('/').next().unwrap_or(exe),
    };
    // Wrappers of nixpkgs keep the program as `.NAME-wrapped`.
    let mut name = name.trim_start_matches('.');
    while let Some(n) = name
        .strip_suffix("-wrapped")
        .or_else(|| name.strip_suffix("-wrapped_"))
    {
        name = n;
    }
    // `gcc-14.3.0`, `clang-21`.
    let name = match name.rsplit_once('-') {
        Some((n, v)) if v.starts_with(|c: char| c.is_ascii_digit()) && !n.is_empty() => n,
        _ => name,
    };
    // The compiler and assembler of Go have names that anything may have.
    if matches!(name, "compile" | "asm") {
        return match exe.contains("/pkg/tool/") {
            true => Role::Compiler(format!("go-{name}")),
            false => Role::Other(name.into()),
        };
    }
    // `aarch64-unknown-linux-gnu-as`.
    let last = name.rsplit('-').next().unwrap_or(name);
    for n in [name, last] {
        if COMPILERS.contains(&n) {
            return Role::Compiler(n.into());
        }
        if DRIVERS.contains(&n) {
            return Role::Driver(n.into());
        }
    }
    match TOOLS.contains(&name) {
        true => Role::Tool,
        false => Role::Other(name.into()),
    }
}

/// Whether the program `name` with `args` is a search that prints names or
/// counts, and none of the text it finds.
pub fn only_names(name: &str, args: &[&str]) -> bool {
    if !matches!(name, "grep" | "egrep" | "fgrep") {
        return false;
    }
    let mut it = args.iter().copied();
    while let Some(a) = it.next() {
        match a.strip_prefix('-') {
            Some("-") => return false,
            Some(
                "-files-with-matches" | "-files-without-match" | "-quiet" | "-silent" | "-count",
            ) => return true,
            Some(long) if long.starts_with('-') => {}
            Some(short) => {
                // The rest of an option with a value is its value.
                let flags = short.split(|c| "efmABCdD".contains(c)).next();
                if flags.is_some_and(|f| f.contains(['l', 'L', 'q', 'c'])) {
                    return true;
                }
                if short.ends_with(|c| "efmABCdD".contains(c)) {
                    it.next();
                }
            }
            None => {}
        }
    }
    false
}

/// Whether the name of `path` is one of a language that is compiled.
fn is_compiled_language(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.')
        .is_some_and(|(_, e)| COMPILED.binary_search(&e).is_ok())
}

/// `path` with the random numbers of the directories of Go left out.
fn stable(path: &str) -> String {
    let mut out = path.to_string();
    for dir in ["go-build", "go-link-"] {
        let Some(at) = out.find(dir).map(|at| at + dir.len()) else {
            continue;
        };
        let rest = out[at..].trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.starts_with('/') {
            out = format!("{}{rest}", &out[..at]);
        }
    }
    out
}

/// What tells one state of a file from another: its device, inode, size and
/// modification time. A file keeps them when it is renamed or linked.
type Id = (u64, u64, u64, i64, i64);

fn id_of(m: &fs::Metadata) -> Id {
    (m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec())
}

struct Compiled {
    /// The hashes and sizes of the contents that compilers read, the first
    /// ones first.
    contents: Vec<(Hash, u64)>,
    by: BTreeSet<String>,
}

/// A source file as an archive had it.
#[derive(PartialEq, Eq)]
struct Unpacked {
    /// The path as it was, where the key may leave numbers out.
    path: String,
    inode: (u64, u64),
    hash: Hash,
    size: u64,
    /// When it was made: what programs read before under its inode was
    /// another file, which is gone. Zero if that is not known.
    since: u64,
}

#[derive(Default)]
struct State {
    /// The files that compilers read, by path.
    compiled: BTreeMap<String, Compiled>,
    /// The files that other programs read, with their names.
    read: BTreeMap<String, BTreeSet<String>>,
    /// The files that compilers and their drivers wrote. They come from
    /// files that a compiler read.
    made: HashSet<String>,
    /// The paths under which compilers and other programs read each file.
    compiled_ids: HashMap<Id, String>,
    read_ids: HashMap<Id, String>,
    /// The programs other than compilers that read each file, wherever it
    /// was and whatever its name, by device and inode, then by its size.
    read_inodes: HashMap<(u64, u64), BTreeMap<u64, BTreeSet<String>>>,
    /// Counts the reads, and has the number of the last one of each inode.
    reads: u64,
    last_read: HashMap<(u64, u64), u64>,
    /// The source files from archives, by path.
    unpacked: BTreeMap<String, Vec<Unpacked>>,
    /// Why the record has a gap.
    error: Option<String>,
}

impl State {
    fn count_read(&mut self, inode: (u64, u64)) {
        self.reads += 1;
        self.last_read.insert(inode, self.reads);
    }
}

/// Collects the files that the programs of one build open.
pub struct Recorder {
    /// The build directory as the builder sees it.
    build_dir: String,
    /// The outputs, which can hold source files as well.
    outputs: Vec<String>,
    state: Mutex<State>,
}

impl Recorder {
    pub fn new(build_dir: &str, outputs: Vec<String>) -> Recorder {
        Recorder {
            build_dir: build_dir.trim_end_matches('/').to_string(),
            outputs,
            state: Mutex::default(),
        }
    }

    /// `path` below the build directory, or none for a path elsewhere.
    fn within<'a>(&self, path: &'a str) -> Option<&'a str> {
        path.strip_prefix(&self.build_dir)?.strip_prefix('/')
    }

    /// Whether `path` is below an output.
    fn in_output(&self, path: &str) -> bool {
        let below = |o: &String| path.strip_prefix(o.as_str());
        let mut below = self.outputs.iter().filter_map(below);
        below.any(|rest| rest.starts_with('/'))
    }

    /// Files below the build directory go by their path in it.
    fn key(&self, path: &str) -> String {
        stable(self.within(path).unwrap_or(path))
    }

    /// Notes that something of the build was not seen, which makes the
    /// record useless.
    pub fn gap(&self, why: String) {
        self.state.lock().unwrap().error.get_or_insert(why);
    }

    /// A program opened `path`, a resolved path, for writing.
    pub fn wrote(&self, role: &Role, path: &str) {
        let made = match role {
            Role::Compiler(_) => true,
            // Go also unpacks the source of modules.
            Role::Driver(n) if n == "go" => path.contains("/go-build"),
            Role::Driver(_) => true,
            _ => false,
        };
        if made && self.within(path).is_some() {
            self.state.lock().unwrap().made.insert(path.to_string());
        }
    }

    /// The time for [`Recorder::unpacked`], in reads.
    pub fn now(&self) -> u64 {
        self.state.lock().unwrap().reads
    }

    /// A program unpacked `file` as `path`, a resolved path, and made it
    /// after the time `since`.
    pub fn unpacked(&self, path: &str, file: File, since: u64) -> std::io::Result<()> {
        let m = file.metadata()?;
        if m.is_file()
            && let Some((hash, size)) = read_source(file, true)?
        {
            let mut s = self.state.lock().unwrap();
            let all = s.unpacked.entry(self.key(path)).or_default();
            let new = Unpacked {
                path: path.to_string(),
                inode: (m.dev(), m.ino()),
                hash,
                size,
                since,
            };
            if !all.contains(&new) {
                all.push(new);
            }
        }
        Ok(())
    }

    /// A program opened `path`, a resolved path of a file with `metadata`,
    /// for reading. `open` opens the file.
    pub fn read(
        &self,
        role: &Role,
        path: &str,
        metadata: &fs::Metadata,
        open: impl FnOnce() -> std::io::Result<File>,
    ) -> Result<()> {
        let id = id_of(metadata);
        let mut s = self.state.lock().unwrap();
        match role {
            Role::Tool | Role::Driver(_) => {}
            Role::Other(name) => {
                s.count_read((id.0, id.1));
                let sizes = s.read_inodes.entry((id.0, id.1)).or_default();
                let by = sizes.entry(id.2).or_default();
                if !by.contains(name) {
                    by.insert(name.clone());
                }
                let here = self.within(path).is_some() || self.in_output(path);
                if here && is_compiled_language(path) {
                    let key = self.key(path);
                    s.read_ids.entry(id).or_insert_with(|| key.clone());
                    let by = s.read.entry(key).or_default();
                    if !by.contains(name) {
                        by.insert(name.clone());
                    }
                }
            }
            Role::Compiler(name) => {
                if ["/proc/", "/sys/", "/dev/", "/etc/"]
                    .iter()
                    .any(|d| path.starts_with(d))
                    || s.made.contains(path)
                {
                    // It may have been unpacked there or moved there.
                    s.count_read((id.0, id.1));
                    let sizes = s.read_inodes.entry((id.0, id.1)).or_default();
                    sizes.entry(id.2).or_default().insert(name.clone());
                    return Ok(());
                }
                let key = self.key(path);
                if s.compiled_ids.get(&id) == Some(&key)
                    && let Some(c) = s.compiled.get_mut(&key)
                {
                    if !c.by.contains(name) {
                        c.by.insert(name.clone());
                    }
                    return Ok(());
                }
                drop(s);
                let read = open().and_then(|f| read_source(f, is_compiled_language(path)));
                let read = read.map_err(|e| format!("reading '{path}': {e}"))?;
                if let Some(content) = read {
                    let mut s = self.state.lock().unwrap();
                    s.compiled_ids.insert(id, key.clone());
                    let c = s.compiled.entry(key).or_insert_with(|| Compiled {
                        contents: Vec::new(),
                        by: BTreeSet::new(),
                    });
                    if !c.contents.contains(&content) {
                        c.contents.push(content);
                    }
                    c.by.insert(name.clone());
                }
            }
        }
        Ok(())
    }

    /// The record of a build that ended and left its files in `top`.
    pub fn finish(self, top: &Path) -> Result<Recording> {
        let mut s = self.state.into_inner().unwrap();
        if let Some(e) = s.error {
            return Err(e);
        }
        // What else a compiler reads in the build directory: lists of
        // arguments, which have random names and are gone by now, and its
        // own settings in `$HOME`.
        s.compiled.retain(|path, _| {
            path.starts_with('/')
                || is_compiled_language(path)
                || !path.starts_with('.') && top.join(path).exists()
        });
        // A copy of a compiled file is compiled as well.
        let mut by_size: BTreeMap<u64, BTreeMap<String, &str>> = BTreeMap::new();
        for (path, c) in &s.compiled {
            for (hash, size) in &c.contents {
                by_size
                    .entry(*size)
                    .or_default()
                    .entry(hash.to_base16())
                    .or_insert(path);
            }
        }
        // A file that was renamed may have another time since.
        let still = |ids: &HashMap<Id, String>| -> BTreeMap<_, String> {
            let ids = ids.iter().map(|(id, p)| ((id.0, id.1, id.2), p.clone()));
            let mut sorted: Vec<_> = ids.collect();
            sorted.sort_by(|a, b| b.cmp(a));
            sorted.into_iter().collect()
        };
        let compiled_files = still(&s.compiled_ids);
        let read_files = still(&s.read_ids);
        let mut copies = BTreeMap::new();
        let mut unread = Vec::new();
        let mut left = HashSet::new();
        let mut todo = vec![top.to_path_buf()];
        while let Some(dir) = todo.pop() {
            let err = |e| format!("reading '{}': {e}", dir.display());
            for e in fs::read_dir(&dir).map_err(err)? {
                let e = e.map_err(err)?;
                let kind = e.file_type().map_err(err)?;
                if kind.is_dir() {
                    todo.push(e.path());
                    continue;
                }
                let path = e.path();
                let rel = path.strip_prefix(top).unwrap_or(&path).to_string_lossy();
                if !kind.is_file() || !is_compiled_language(&rel) {
                    continue;
                }
                let full = format!("{}/{rel}", self.build_dir);
                let key = stable(&rel);
                let metadata = e.metadata().map_err(err)?;
                left.insert((metadata.dev(), metadata.ino()));
                if s.compiled.contains_key(&key) || s.made.contains(&full) {
                    continue;
                }
                let id = (metadata.dev(), metadata.ino(), metadata.size());
                let same_file = compiled_files.get(&id);
                let same_size = by_size.get(&metadata.len());
                if same_file.is_some() || same_size.is_some() {
                    let hash = File::open(&path).and_then(|f| read_source(f, true));
                    let hash = hash.map_err(|e| format!("reading '{}': {e}", path.display()))?;
                    let hash = hash.map(|(h, _)| h.to_base16()).unwrap_or_default();
                    let same = same_size.and_then(|s| s.get(&hash).copied());
                    if let Some(other) = same.or(same_file.map(String::as_str)) {
                        copies.insert(key, (hash, other.to_string()));
                        continue;
                    }
                }
                if s.read.contains_key(&key) {
                    continue;
                }
                // It had another name when a program read it.
                match read_files.get(&id).and_then(|p| s.read.get(p)).cloned() {
                    Some(by) => {
                        s.read.insert(key, by);
                    }
                    None => {
                        let names = s.read_inodes.get(&(id.0, id.1));
                        match names.and_then(|sizes| sizes.get(&id.2)).cloned() {
                            Some(by) => drop(s.read.insert(key, by)),
                            None => unread.push(key),
                        }
                    }
                }
            }
        }
        // The other files from archives, which are elsewhere or gone. One is
        // unread only if all that had its path are.
        let compiled_inodes: HashMap<_, &String> = {
            let ids = s.compiled_ids.iter();
            ids.map(|(id, p)| ((id.0, id.1), p)).collect()
        };
        for (key, all) in &s.unpacked {
            if s.compiled.contains_key(key)
                || s.read.contains_key(key)
                || copies.contains_key(key)
                || all.iter().any(|u| s.made.contains(&u.path))
            {
                continue;
            }
            let same = all.iter().find_map(|u| {
                let hash = u.hash.to_base16();
                let same = by_size.get(&u.size).and_then(|s| s.get(&hash).copied());
                let same = same.or(compiled_inodes.get(&u.inode).map(|p| p.as_str()));
                same.map(|other| (hash, other.to_string()))
            });
            if let Some(same) = same {
                copies.insert(key.clone(), same);
                continue;
            }
            let by: BTreeSet<String> = all
                .iter()
                .filter(|u| s.last_read.get(&u.inode).is_some_and(|t| *t > u.since))
                .filter_map(|u| s.read_inodes.get(&u.inode))
                .flat_map(|sizes| sizes.values().flatten().cloned())
                .collect();
            if !by.is_empty() {
                s.read.insert(key.clone(), by);
            } else if !all.iter().any(|u| left.contains(&u.inode)) {
                unread.push(key.clone());
            }
        }
        // Of two files that had one path, one may have been read.
        unread.retain(|p| !copies.contains_key(p) && !s.read.contains_key(p));
        unread.sort();
        unread.dedup();
        let mut compiled: BTreeMap<&str, Value> = BTreeMap::new();
        for (path, c) in &s.compiled {
            let v = json!({ "path": path, "sha256": c.contents[0].0.to_base16(), "by": c.by });
            compiled.insert(path, v);
        }
        for (path, (hash, other)) in &copies {
            let v = json!({ "path": path, "sha256": hash, "sameAs": other });
            compiled.insert(path, v);
        }
        let read: Vec<Value> = s
            .read
            .iter()
            .filter(|(p, _)| !compiled.contains_key(p.as_str()))
            .map(|(p, by)| json!({ "path": p, "by": by }))
            .collect();
        Ok(Recording {
            compiled: compiled.into_values().collect(),
            read,
            unread,
        })
    }
}

/// The hash and size of a source file, or none for a binary file that is
/// not `named` like a source file.
fn read_source(mut f: File, named: bool) -> std::io::Result<Option<(Hash, u64)>> {
    let mut sink = HashSink::new(HashAlgo::Sha256);
    let mut buf = vec![0; (f.metadata()?.size() as usize + 1).clamp(1 << 12, 1 << 17)];
    let (mut size, mut first) = (0, true);
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(Some((sink.finish().0, size)));
        }
        if first && !named && buf[..n.min(8000)].contains(&0) {
            return Ok(None);
        }
        first = false;
        size += n as u64;
        sink.write_all(&buf[..n])?;
    }
}

/// What a build did with source files.
#[derive(Clone, Debug, Default)]
pub struct Recording {
    pub compiled: Vec<Value>,
    pub read: Vec<Value>,
    pub unread: Vec<String>,
}

/// How a record came about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin<'a> {
    /// The build that made the outputs.
    Build,
    /// A rebuild of outputs that were there. It has the names of those
    /// that came out differently.
    Rebuild(&'a [&'a str]),
}

impl Store {
    /// The file with the source files that the build of `drv` compiled.
    pub fn sources_path(&self, drv: &StorePath) -> PathBuf {
        self.sources_dir().join(sources_file(drv))
    }

    /// The directory with the records of builds.
    pub fn sources_dir(&self) -> PathBuf {
        self.state.join("sources")
    }

    /// Keeps `recording` as the one of `drv_path`.
    pub(crate) fn keep_recording(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        outputs: &BTreeMap<String, StorePath>,
        origin: Origin,
        recording: Recording,
    ) -> Result<()> {
        let mut outs = BTreeMap::new();
        for (name, p) in outputs {
            let info = self.query_info(p)?;
            let hash = info.map(|i| i.nar_hash.to_base16());
            let hash = hash.ok_or_else(|| format!("'{}' is not valid", self.dir.print(p)))?;
            outs.insert(
                name,
                json!({ "path": self.dir.print(p), "narSha256": hash }),
            );
        }
        let path = self.sources_path(drv_path);
        // The record of the build that made the outputs says more of them
        // than a rebuild with another result.
        if matches!(origin, Origin::Rebuild(d) if !d.is_empty())
            && let Ok(Some(old)) = load(&path)
            && old["rebuild"].is_null()
            && old["outputs"] == json!(outs)
        {
            return Ok(());
        }
        let mut doc = json!({
            "version": VERSION,
            "derivation": self.dir.print(drv_path),
            "system": drv.platform,
            "outputs": outs,
            "evidence": "opened-files",
            "compiled": recording.compiled,
            "readByOthers": recording.read,
            "notCompiled": recording.unread,
        });
        if let Origin::Rebuild(differ) = origin {
            doc["rebuild"] = json!({ "identical": differ.is_empty(), "differing": differ });
        }
        let err = |e: std::io::Error| format!("writing '{}': {e}", path.display());
        let dir = path.parent().unwrap();
        fs::create_dir_all(dir).map_err(err)?;
        let data = pack(doc.to_string().as_bytes())?;
        let tmp = dir.join(format!(".{}.{}", drv_path.hash_part(), std::process::id()));
        fs::write(&tmp, data)
            .and_then(|()| fs::rename(&tmp, &path))
            .map_err(err)
    }
}

/// The name of the file with the compiled sources of `drv`.
pub fn sources_file(drv: &StorePath) -> String {
    format!("{}.json.zst", drv.base_name())
}

/// `text` as records are stored and uploaded.
pub fn pack(text: &[u8]) -> Result<Vec<u8>> {
    zstd::encode_all(text, 9).map_err(|e| format!("compressing with zstd: {e}"))
}

pub fn unpack(data: &[u8]) -> Result<Vec<u8>> {
    zstd::decode_all(data).map_err(|e| format!("decompressing with zstd: {e}"))
}

/// Reads a file that [`Store::sources_path`] names, or none if it is not
/// there.
pub fn load(path: &Path) -> Result<Option<Value>> {
    let err = |e: std::io::Error| format!("reading '{}': {e}", path.display());
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(err(e)),
    };
    let text = unpack(&data)?;
    serde_json::from_slice(&text)
        .map(Some)
        .map_err(|e| format!("reading '{}': {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_of_endings_is_sorted() {
        assert!(COMPILED.is_sorted());
        assert!(is_compiled_language("a/b.c"));
        assert!(!is_compiled_language("a.c/b"));
        assert!(!is_compiled_language("a.py"));
    }

    #[test]
    fn programs_have_roles() {
        let compiler = |n: &str| Role::Compiler(n.into());
        let other = |n: &str| Role::Other(n.into());
        for (exe, comm, want) in [
            ("/nix/store/x-gcc/libexec/gcc/x/14/cc1", "", compiler("cc1")),
            ("/s/bin/clang-21", "", compiler("clang")),
            ("/s/bin/.rustc-wrapped", "", compiler("rustc")),
            ("/s/bin/aarch64-unknown-linux-gnu-as", "", compiler("as")),
            (
                "/s/go/pkg/tool/linux_arm64/compile",
                "",
                compiler("go-compile"),
            ),
            ("/s/bin/compile", "", other("compile")),
            ("/s/bin/gcc-14.3.0", "", Role::Driver("gcc".into())),
            ("/s/bin/coreutils", "cp", other("cp")),
            ("/s/bin/coreutils", "sha256sum", Role::Tool),
            ("/usr/bin/qemu-aarch64", "cc1plus", compiler("cc1plus")),
            ("/s/bin/python3.13", "python", other("python3.13")),
            ("/s/bin/gnugrep (deleted)", "", other("gnugrep")),
            ("/s/bin/wc (deleted)", "", Role::Tool),
        ] {
            assert_eq!(role(exe, comm), want, "{exe}");
        }
    }

    #[test]
    fn a_recording_tells_read_files_from_unread_ones() {
        let top = std::env::temp_dir().join(format!("cranix-sources-{}", std::process::id()));
        let _ = fs::remove_dir_all(&top);
        fs::create_dir_all(top.join("src/sub")).unwrap();
        fs::create_dir(top.join(".config")).unwrap();
        let files = [
            ("src/a.c", "int a;"),
            ("src/sub/a.c", "int a;"),
            ("src/b.c", "int bb;"),
            ("src/filtered.c", "int filtered;"),
            ("src/searched.c", "int searched;"),
            ("src/a.py", "a = 1"),
            ("src/v1.c", "variant 1"),
            ("src/v2.c", "variant 2"),
            ("src/old.c", "read, then renamed"),
            ("cc12.s", "nop"),
            ("a.o", "\0"),
            (".config/x", "settings"),
            ("src/data", "data"),
        ];
        for (f, text) in files {
            fs::write(top.join(f), text).unwrap();
        }
        let r = Recorder::new("/build", vec!["/store/out".into()]);
        let read = |role: &Role, f: &str| {
            let file = || File::open(top.join(f));
            let m = file().unwrap().metadata().unwrap();
            r.read(role, &format!("/build/{f}"), &m, file).unwrap()
        };
        let cc1 = Role::Compiler("cc1".into());
        read(&Role::Other("bash".into()), "src/a.c");
        read(&cc1, "src/a.c");
        read(&Role::Compiler("clang".into()), "src/a.c");
        read(&Role::Other("sed".into()), "src/filtered.c");
        read(&Role::Tool, "src/searched.c");
        r.wrote(&cc1, "/build/cc12.s");
        let assembler = Role::Compiler("as".into());
        read(&assembler, "cc12.s");
        read(&assembler, "a.o");
        read(&cc1, ".config/x");
        read(&cc1, "src/data");
        fs::write(top.join("params.12"), "-c").unwrap();
        read(&cc1, "params.12");
        fs::remove_file(top.join("params.12")).unwrap();
        // Each variant is compiled under one name.
        for v in ["src/v1.c", "src/v2.c"] {
            let _ = fs::remove_file(top.join("src/impl.c"));
            fs::hard_link(top.join(v), top.join("src/impl.c")).unwrap();
            read(&cc1, "src/impl.c");
        }
        read(&Role::Other("sed".into()), "src/old.c");
        fs::rename(top.join("src/old.c"), top.join("src/new.c")).unwrap();
        let new = File::options().write(true).open(top.join("src/new.c"));
        let epoch = std::time::SystemTime::UNIX_EPOCH;
        new.unwrap().set_modified(epoch).unwrap();
        let rec = r.finish(&top).unwrap();
        let hash = Hash::sha256(b"int a;").to_base16();
        let data = Hash::sha256(b"data").to_base16();
        let variant = |n| Hash::sha256(format!("variant {n}").as_bytes()).to_base16();
        assert_eq!(
            rec.compiled,
            [
                json!({ "path": "src/a.c", "sha256": hash, "by": ["cc1", "clang"] }),
                json!({ "path": "src/data", "sha256": data, "by": ["cc1"] }),
                json!({ "path": "src/impl.c", "sha256": variant(1), "by": ["cc1"] }),
                json!({ "path": "src/sub/a.c", "sha256": hash, "sameAs": "src/a.c" }),
                json!({ "path": "src/v1.c", "sha256": variant(1), "sameAs": "src/impl.c" }),
                json!({ "path": "src/v2.c", "sha256": variant(2), "sameAs": "src/impl.c" }),
            ]
        );
        assert_eq!(
            rec.read,
            [
                json!({ "path": "src/filtered.c", "by": ["sed"] }),
                json!({ "path": "src/new.c", "by": ["sed"] }),
                json!({ "path": "src/old.c", "by": ["sed"] }),
            ]
        );
        assert_eq!(rec.unread, ["src/b.c", "src/searched.c"]);
        fs::remove_dir_all(&top).unwrap();

        let r = Recorder::new("/build", vec![]);
        r.gap("lost".into());
        assert_eq!(r.finish(&top).unwrap_err(), "lost");
    }

    /// Sources can be unpacked into an output and deleted there.
    #[test]
    fn unpacked_files_are_known_when_they_are_gone() {
        let dir = std::env::temp_dir().join(format!("cranix-unpacked-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (top, out) = (dir.join("top"), dir.join("out"));
        fs::create_dir_all(&top).unwrap();
        fs::create_dir_all(&out).unwrap();
        let r = Recorder::new("/build", vec!["/store/out".into()]);
        for f in [
            "used", "twin", "unread", "filtered", "moved", "changed", "kept",
        ] {
            let text = if f == "twin" { "used" } else { f };
            let p = out.join(f).with_extension("c");
            fs::write(&p, text).unwrap();
            let file = File::open(&p).unwrap();
            r.unpacked(&format!("/store/out/src/{f}.c"), file, 0)
                .unwrap();
        }
        fs::write(top.join("local.c"), "local").unwrap();
        let file = File::open(top.join("local.c")).unwrap();
        r.unpacked("/build/old/local.c", file, 0).unwrap();
        let read = |role: &Role, f: &str, path: &str| {
            let file = || File::open(out.join(f));
            let m = file().unwrap().metadata().unwrap();
            r.read(role, path, &m, file).unwrap()
        };
        let cc1 = Role::Compiler("cc1".into());
        read(&cc1, "used.c", "/store/out/src/used.c");
        read(
            &Role::Other("sed".into()),
            "filtered.c",
            "/store/out/src/filtered.c",
        );
        // Under another name, and with another text.
        read(&cc1, "moved.c", "/store/out/src/new.c");
        fs::write(out.join("changed.c"), "another text").unwrap();
        read(&cc1, "changed.c", "/store/out/src/changed-too.c");
        // Unpacked elsewhere, and read there or under a name that says
        // nothing of the language.
        let sed = Role::Other("sed".into());
        for (from, to) in [("a", "/tmp/a.c"), ("b", "/build/b.c.in")] {
            fs::write(out.join(from), from).unwrap();
            let file = File::open(out.join(from)).unwrap();
            r.unpacked(&format!("/tmp/{from}.c"), file, 0).unwrap();
            read(&sed, from, to);
        }
        // Compiled where no record is kept, and in a file's place.
        for (from, to) in [("c", "/dev/shm/c.c"), ("d", "/build/cc12.s")] {
            fs::write(out.join(from), from).unwrap();
            let file = File::open(out.join(from)).unwrap();
            r.unpacked(&format!("/tmp/{from}.c"), file, 0).unwrap();
            r.wrote(&cc1, "/build/cc12.s");
            read(&cc1, from, to);
        }
        // A compiler made the file anew, and reads what it made.
        fs::write(out.join("made"), "made").unwrap();
        let file = File::open(out.join("made")).unwrap();
        r.unpacked("/build/made.c", file, 0).unwrap();
        r.wrote(&Role::Compiler("valac".into()), "/build/made.c");
        // The inode is that of a file which was read and deleted before, and
        // of one that is read afterwards.
        for (f, again) in [("reused", false), ("reused-read", true)] {
            fs::write(out.join(f), f).unwrap();
            read(&sed, f, "/tmp/deleted");
            let file = File::open(out.join(f)).unwrap();
            r.unpacked(&format!("/store/out/src/{f}.c"), file, r.now())
                .unwrap();
            if again {
                read(&sed, f, "/tmp/moved");
            }
        }
        // The first of two files with one path is compiled elsewhere.
        for f in ["first", "second"] {
            fs::write(out.join(f), f).unwrap();
            let file = File::open(out.join(f)).unwrap();
            r.unpacked("/build/twice.c", file, 0).unwrap();
        }
        read(&cc1, "first", "/build/first.c");
        let rec = r.finish(&top).unwrap();
        assert_eq!(
            rec.unread,
            [
                "/store/out/src/kept.c",
                "/store/out/src/reused.c",
                "/store/out/src/unread.c",
                "local.c"
            ]
        );
        let by_sed = |p: &str| json!({ "path": p, "by": ["sed"] });
        let filtered = by_sed("/store/out/src/filtered.c");
        let by_cc1 = |p: &str| json!({ "path": p, "by": ["cc1"] });
        let tmp = [
            by_sed("/tmp/a.c"),
            by_sed("/tmp/b.c"),
            by_cc1("/tmp/c.c"),
            by_cc1("/tmp/d.c"),
        ];
        let again = by_sed("/store/out/src/reused-read.c");
        assert_eq!(rec.read, [&[filtered, again][..], &tmp].concat());
        let same = |p: &str| {
            let p = json!(format!("/store/out/src/{p}.c"));
            let of = rec.compiled.iter().find(|c| c["path"] == p);
            of.map(|c| c["sameAs"].clone())
        };
        assert_eq!(same("used"), Some(Value::Null));
        assert_eq!(same("twin"), Some(json!("/store/out/src/used.c")));
        assert_eq!(same("moved"), Some(json!("/store/out/src/new.c")));
        assert_eq!(same("changed"), Some(json!("/store/out/src/changed-too.c")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn searches_for_names_give_out_no_text() {
        let names = |args: &str| only_names("grep", &args.split(' ').collect::<Vec<_>>());
        for a in ["-rl x .", "-q x f", "-r --count x", "-i -e x -L f"] {
            assert!(names(a), "{a}");
        }
        for a in [
            "x f",
            "-h x f",
            "-el f",
            "-e -l f",
            "-A1 x f",
            "-- -l f",
            "--color x",
        ] {
            assert!(!names(a), "{a}");
        }
        assert!(!only_names("rg", &["-tc", "x"]));
    }

    #[test]
    fn directories_of_go_have_one_name() {
        assert_eq!(
            stable("go-x/go-build123/b001/x.go"),
            "go-x/go-build/b001/x.go"
        );
        assert_eq!(stable("go-link-42/trivial.c"), "go-link-/trivial.c");
        assert_eq!(stable("a/go-builder/x.go"), "a/go-builder/x.go");
    }
}
