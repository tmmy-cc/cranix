//! The files of store objects and NARs: `store ls|cat|dump-path` and
//! `nar pack|ls|cat`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cranix_core::nar::{self, Listing};
use cranix_core::{StoreDir, StorePath};
use cranix_store::binary_cache::BinaryCache;

use crate::{Cli, JsonPretty, open_local_store, remote};

/// The store whose objects are read: a local one, a daemon or a cache.
pub enum Objects {
    Local(Box<cranix_store::Store>),
    Daemon(Box<remote::Session>, StoreDir),
    Cache(Box<BinaryCache>, StoreDir),
}

/// The files of one object, which go away with it when they were unpacked
/// on the side.
pub struct Object {
    pub files: PathBuf,
    unpacked: Option<PathBuf>,
}

impl Drop for Object {
    fn drop(&mut self) {
        if let Some(dir) = &self.unpacked {
            let _ = cranix_store::fsutil::remove_all(dir);
        }
    }
}

impl Objects {
    pub fn open(cli: &Cli) -> Result<Objects, String> {
        if let Some(u) = crate::store_url(cli) {
            let cache = crate::open_cache(&u, &cli.settings)?;
            let dir = StoreDir::new(cache.info()?.store_dir);
            return Ok(Objects::Cache(Box::new(cache), dir));
        }
        if let Some(u) = &cli.remote {
            let mut sess = remote::Session::open(u)?;
            let dir = sess.store_dir()?;
            return Ok(Objects::Daemon(Box::new(sess), dir));
        }
        Ok(Objects::Local(Box::new(open_local_store(cli)?)))
    }

    pub fn dir(&self) -> &StoreDir {
        match self {
            Objects::Local(s) => &s.dir,
            Objects::Daemon(_, dir) | Objects::Cache(_, dir) => dir,
        }
    }

    fn not_valid(&self, p: &StorePath) -> String {
        format!("path '{}' is not a valid store path", self.dir().print(p))
    }

    /// The files of the valid path `p`.
    pub fn object(&mut self, p: &StorePath) -> Result<Object, String> {
        let not_valid = self.not_valid(p);
        if let Objects::Local(store) = self {
            // Only this store's own directory: a path it lacks is not
            // looked for elsewhere.
            return match store.is_valid(p) {
                true => Ok(Object {
                    files: store.real_dir().join(p.to_string()),
                    unpacked: None,
                }),
                false => Err(not_valid),
            };
        }
        let tmp = crate::private_temp_dir("cranix-object")?;
        let object = Object {
            files: tmp.join("obj"),
            unpacked: Some(tmp),
        };
        match self {
            Objects::Local(_) => {}
            Objects::Daemon(sess, dir) => {
                if sess.query_path_info(p)?.is_none() {
                    return Err(not_valid);
                }
                let shown = dir.print(p);
                let unpack = |nar: &mut dyn Read| {
                    nar::restore(nar, &object.files)
                        .map_err(|e| format!("unpacking '{shown}': {e}"))
                };
                cranix_store::pipe::piped(|w| sess.nar_from_path(p, w), unpack)?;
            }
            Objects::Cache(cache, dir) => {
                let ni = cache.query_narinfo(dir, p.hash_part())?;
                let ni = ni.filter(|ni| ni.path == *p).ok_or(not_valid)?;
                cache.fetch_nar(dir, &ni, &object.files)?;
            }
        }
        Ok(object)
    }

    /// What is wrong with the content address, if any, of the valid path of
    /// `info`, whose contents have the recorded NAR hash.
    pub fn wrong_address(
        &mut self,
        info: &cranix_store::PathInfo,
    ) -> Result<Option<String>, String> {
        let dir = self.dir().clone();
        let mut object = None;
        cranix_store::wrong_address(&dir, info, || {
            Ok(object.insert(self.object(&info.path)?).files.clone())
        })
    }

    /// Writes the NAR of the valid path `p`.
    pub fn dump(&mut self, p: &StorePath, out: &mut dyn Write) -> Result<(), String> {
        let not_valid = self.not_valid(p);
        if let Objects::Daemon(sess, _) = self {
            return match sess.query_path_info(p)? {
                Some(_) => sess.nar_from_path(p, out),
                None => Err(not_valid),
            };
        }
        let object = self.object(p)?;
        nar::dump(&object.files, out).map_err(|e| format!("{}: {e}", self.dir().print(p)))
    }
}

/// How `ls` prints.
#[derive(Default)]
struct Ls {
    recursive: bool,
    long: bool,
    directory: bool,
    json: bool,
}

impl Ls {
    /// Splits the options off `args`.
    fn take(args: &[String]) -> Result<(Ls, Vec<String>), String> {
        let mut ls = Ls::default();
        let mut rest = Vec::new();
        for a in args {
            let short = a.strip_prefix('-').filter(|s| !s.is_empty());
            match a.as_str() {
                "--recursive" => ls.recursive = true,
                "--long" => ls.long = true,
                "--directory" => ls.directory = true,
                "--json" => ls.json = true,
                _ if crate::installable::is_verbosity(a) => {}
                _ if short.is_some_and(|s| s.bytes().all(|c| b"Rld".contains(&c))) => {
                    ls.recursive |= a.contains('R');
                    ls.long |= a.contains('l');
                    ls.directory |= a.contains('d');
                }
                _ if short.is_some() => return Err(crate::installable::unknown_flag(a)),
                _ => rest.push(a.clone()),
            }
        }
        Ok((ls, rest))
    }

    /// Prints `node`, the file at `at`. `in_nar` tells whether it has a
    /// place in an archive.
    fn print(
        &self,
        node: &Listing,
        at: &str,
        in_nar: bool,
        out: &mut dyn Write,
    ) -> Result<(), String> {
        if self.json {
            if self.directory {
                return Err("'--directory' is useless with '--json'".into());
            }
            let j = json(node, self.recursive, in_nar);
            return writeln!(out, "{}", JsonPretty(false).render(&j)).map_err(|e| e.to_string());
        }
        let io = |e: std::io::Error| e.to_string();
        match node {
            Listing::Directory(entries) if !self.directory => {
                self.entries(entries, ".", out).map_err(io)
            }
            Listing::Directory(_) => self.file(node, ".", out).map_err(io),
            _ => {
                let name = at.rsplit('/').next().unwrap_or_default();
                self.file(node, name, out).map_err(io)
            }
        }
    }

    fn entries(
        &self,
        entries: &std::collections::BTreeMap<String, Listing>,
        at: &str,
        out: &mut dyn Write,
    ) -> std::io::Result<()> {
        for (name, node) in entries {
            self.file(node, &format!("{at}/{name}"), out)?;
        }
        Ok(())
    }

    fn file(&self, node: &Listing, shown: &str, out: &mut dyn Write) -> std::io::Result<()> {
        if self.long {
            let (mode, size) = match node {
                Listing::File {
                    executable: true,
                    size,
                    ..
                } => ("-r-xr-xr-x", *size),
                Listing::File { size, .. } => ("-r--r--r--", *size),
                Listing::Symlink(_) => ("lrwxrwxrwx", 0),
                Listing::Directory(_) => ("dr-xr-xr-x", 0),
            };
            write!(out, "{mode} {size:20} {shown}")?;
            if let Listing::Symlink(target) = node {
                write!(out, " -> {target}")?;
            }
            writeln!(out)?;
        } else {
            writeln!(out, "{shown}")?;
        }
        match node {
            Listing::Directory(entries) if self.recursive => self.entries(entries, shown, out),
            _ => Ok(()),
        }
    }
}

fn json(node: &Listing, deep: bool, in_nar: bool) -> serde_json::Value {
    use serde_json::json;
    match node {
        Listing::File {
            executable,
            size,
            offset,
        } => {
            let mut j = json!({ "type": "regular", "executable": executable, "size": size });
            if in_nar {
                j["narOffset"] = (*offset).into();
            }
            j
        }
        Listing::Symlink(target) => json!({ "type": "symlink", "target": target }),
        Listing::Directory(entries) => {
            let entry = |l| match deep {
                true => json(l, true, in_nar),
                false => json!({}),
            };
            let entries: serde_json::Map<_, _> =
                entries.iter().map(|(n, l)| (n.clone(), entry(l))).collect();
            json!({ "type": "directory", "entries": entries })
        }
    }
}

/// The parts of a path below an object. `..` does not leave the object.
fn parts(path: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts
}

/// The node of `path` in `top`, whose files are printed below `shown`.
fn find<'a>(top: &'a Listing, path: &str, shown: &str) -> Result<&'a Listing, String> {
    let mut at = top;
    let parts = parts(path);
    let whole = parts.join("/");
    for c in &parts {
        at = match at {
            Listing::Directory(entries) => entries.get(*c),
            _ => None,
        }
        .ok_or_else(|| format!("path '{shown}/{whole}' does not exist"))?;
    }
    Ok(at)
}

fn arguments<const N: usize>(args: &[String]) -> Result<&[String; N], String> {
    match args.get(N) {
        Some(extra) => Err(format!("unexpected argument '{extra}'")),
        None => args
            .try_into()
            .map_err(|_| "more arguments are required".to_string()),
    }
}

/// `store ls PATH`.
pub fn cmd_store_ls(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (ls, rest) = Ls::take(args)?;
    let [path] = arguments(&rest)?;
    let mut objects = Objects::open(cli)?;
    let (sp, below) = split(objects.dir(), path)?;
    let shown = objects.dir().print(&sp);
    let object = objects.object(&sp)?;
    let top = nar::list_path(&object.files).map_err(|e| format!("reading '{shown}': {e}"))?;
    let node = find(&top, &below, &shown)?;
    // An object that is a file has no name here.
    ls.print(node, &below, false, &mut std::io::stdout().lock())
}

/// The store path `path` lies in, and the rest of it.
pub fn split(dir: &StoreDir, path: &str) -> Result<(StorePath, String), String> {
    let (p, rest) = dir
        .to_store_path(path)
        .ok_or_else(|| format!("path '{path}' is not in the Nix store"))?;
    Ok((p, rest.to_string()))
}

/// `nar SUBCOMMAND`.
pub fn cmd_nar(args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let rest = args.get(1..).unwrap_or_default();
    let mut out = std::io::stdout().lock();
    let open = |nar: &String| {
        std::fs::File::open(nar)
            .map(std::io::BufReader::new)
            .map_err(|e| format!("opening NAR file \"{nar}\": {e}"))
    };
    match sub {
        "dump" | "pack" | "dump-path" => {
            if sub == "dump-path" {
                eprintln!("warning: 'nix nar dump-path' is a deprecated alias for 'nix nar pack'");
            }
            let [p] = arguments(rest)?;
            nar::dump(Path::new(p), out).map_err(|e| format!("{p}: {e}"))
        }
        "restore" => {
            let [p] = arguments(rest)?;
            nar::restore(std::io::stdin().lock(), Path::new(p)).map_err(|e| format!("{p}: {e}"))
        }
        "ls" => {
            let (ls, rest) = Ls::take(rest)?;
            let [nar, path] = arguments(&rest)?;
            let top = nar::read_listing(open(nar)?, &mut |_, _| Ok(()))
                .map_err(|e| format!("{nar}: {e}"))?;
            ls.print(find(&top, path, "«unknown»")?, path, true, &mut out)
        }
        "cat" => {
            let [nar, path] = arguments(rest)?;
            let wanted = parts(path);
            let mut found = false;
            // The rest is read too, so that a broken archive is an error.
            nar::read_listing(open(nar)?, &mut |at, contents| {
                if at.iter().eq(&wanted) {
                    found = true;
                    std::io::copy(contents, &mut out)?;
                }
                Ok(())
            })
            .map_err(|e| format!("{nar}: {e}"))?;
            match found {
                true => Ok(()),
                false => Err(format!("NAR does not contain regular file '{path}'")),
            }
        }
        _ => Err("usage: cranix nar pack PATH | restore DEST | ls NAR PATH | cat NAR PATH".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_stay_in_the_object() {
        assert_eq!(parts("/a/./b/../c//"), ["a", "c"]);
        assert_eq!(parts("/../../x"), ["x"]);
        let top = Listing::Directory([("l".to_string(), Listing::Symlink("x".into()))].into());
        assert!(find(&top, "/l", "s").is_ok());
        assert_eq!(
            find(&top, "/l/y", "s").unwrap_err(),
            "path 's/l/y' does not exist"
        );
    }
}
