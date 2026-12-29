//! `store prefetch-file` and `nix-prefetch-url`: downloads into the store as
//! fixed outputs.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cranix_core::hash::{HashAlgo, HashSink};
use cranix_core::store_path::FileIngestion;
use cranix_core::{Hash, StorePath, nar};
use cranix_eval::eval::Eval;
use cranix_eval::{R, value::Value};

use crate::{Cli, JsonPretty, print_json, remote};

/// What to download, and as what.
#[derive(Default)]
struct Prefetch {
    url: String,
    name: Option<String>,
    unpack: bool,
    executable: bool,
    algo: Option<HashAlgo>,
    expected: Option<Hash>,
}

impl Prefetch {
    fn algo(&self) -> HashAlgo {
        self.algo.unwrap_or(HashAlgo::Sha256)
    }

    /// The store path and the hash of what is at the URL. With the hash
    /// known, the path is known, and a valid one is not downloaded again.
    fn run(&self, cli: &Cli) -> Result<(StorePath, Hash), String> {
        let method = match self.unpack || self.executable {
            true => FileIngestion::Recursive,
            false => FileIngestion::Flat,
        };
        let store = crate::open_local_store(cli)?;
        let mut session = match &cli.remote {
            Some(u) => Some(remote::Session::open(u)?),
            None => None,
        };
        let name = match &self.name {
            Some(n) => n.clone(),
            None => file_name(&self.url)?,
        };
        let path_of = |h: &Hash| {
            let dir = &store.dir;
            dir.make_fixed_output_path(method, h, &name, &BTreeSet::new(), false)
        };
        // Refuses a name that no store path has before the download.
        path_of(&Hash::sha256(b""))?;
        if let Some(h) = &self.expected {
            let p = path_of(h)?;
            let valid = match &mut session {
                Some(s) => s.query_path_info(&p)?.is_some(),
                None => store.is_valid(&p),
            };
            if valid {
                return Ok((p, h.clone()));
            }
        }
        let tmp = crate::private_temp_dir("cranix-prefetch")?;
        let done = (|| {
            let at = self.download(&tmp)?;
            let hash = self.hash(&at)?;
            if let Some(want) = self.expected.as_ref().filter(|w| **w != hash) {
                return Err(format!(
                    "hash mismatch for '{}'\n         specified: {}\n            got:    {}",
                    self.url,
                    want.to_sri(),
                    hash.to_sri()
                ));
            }
            let p = store.add_fixed(&at, &name, method, hash.algo)?;
            // With a daemon store the path belongs in the daemon's.
            if let Some(s) = &mut session {
                s.copy_closure(&store, std::slice::from_ref(&p))?;
            }
            Ok((p, hash))
        })();
        let _ = fs::remove_dir_all(&tmp);
        done
    }

    /// Downloads, and unpacks when asked to, into `tmp`.
    fn download(&self, tmp: &Path) -> Result<PathBuf, String> {
        let file = tmp.join("file");
        let io = |e: std::io::Error| format!("downloading '{}': {e}", self.url);
        cranix_fetchers::download::download(&self.url, &Default::default(), None, &file)?;
        if self.executable {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).map_err(io)?;
        }
        if !self.unpack {
            return Ok(file);
        }
        let dir = tmp.join("unpacked");
        fs::create_dir(&dir).map_err(io)?;
        cranix_fetchers::tar::unpack(&file, &dir)?;
        let mut entries = fs::read_dir(&dir).map_err(io)?;
        let first = entries.next();
        let first = first.ok_or_else(|| format!("archive '{}' is empty", self.url))?;
        // The one file or directory of an archive stands for it.
        match entries.next() {
            None => Ok(first.map_err(io)?.path()),
            Some(_) => Ok(dir),
        }
    }

    fn hash(&self, at: &Path) -> Result<Hash, String> {
        let algo = self.expected.as_ref().map_or(self.algo(), |h| h.algo);
        let mut sink = HashSink::new(algo);
        match self.unpack || self.executable {
            true => nar::dump(at, &mut sink).map_err(|e| e.to_string())?,
            false => {
                let mut f = fs::File::open(at).map_err(|e| e.to_string())?;
                std::io::copy(&mut f, &mut sink).map_err(|e| e.to_string())?;
            }
        }
        Ok(sink.finish().0)
    }
}

/// The name for the store path of what `url` names, which is the last
/// component of its path.
fn file_name(url: &str) -> Result<String, String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let path = path.split_once('/').map_or("", |(_, p)| p);
    match path.rsplit('/').find(|c| !c.is_empty()) {
        Some(c) => cranix_fetchers::url::percent_decode(c),
        None => Err(format!("cannot figure out file name for '{url}'")),
    }
}

fn algo_of(name: &str) -> Result<HashAlgo, String> {
    HashAlgo::parse(name).ok_or_else(|| {
        format!(
            "unknown hash algorithm '{name}', expect 'blake3', 'md5', 'sha1', 'sha256', or 'sha512'"
        )
    })
}

/// `store prefetch-file URL`: downloads a file into the store as a fixed
/// output and prints where it is and what it hashes to.
pub fn cmd_prefetch_file(
    cli: &Cli,
    args: &[String],
    json_pretty: &JsonPretty,
) -> Result<(), String> {
    let mut json = false;
    let mut expected = None;
    let mut url = None;
    let mut p = Prefetch::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("flag '{a}' requires an argument"))
        };
        match a.as_str() {
            "--json" => json = true,
            "--executable" => p.executable = true,
            "--unpack" => p.unpack = true,
            "--name" => p.name = Some(value()?),
            "--expected-hash" => expected = Some(value()?),
            "--hash-type" => p.algo = Some(algo_of(&value()?)?),
            f if f.starts_with('-') => return Err(format!("unrecognised flag '{f}'")),
            u if url.is_none() => url = Some(u.to_string()),
            u => return Err(format!("unexpected argument '{u}'")),
        }
    }
    p.url = url.ok_or("more arguments are required")?;
    p.expected = expected
        .map(|h| Hash::parse(&h, Some(p.algo())))
        .transpose()?;
    let (path, hash) = p.run(cli)?;
    let shown = crate::installable::View::open(cli)?.dir().print(&path);
    let hash = hash.to_sri();
    if json {
        let j = serde_json::json!({ "hash": hash, "storePath": shown });
        print_json(json_pretty, &j);
    } else {
        eprintln!("Downloaded '{}' to '{shown}' (hash '{hash}').", p.url);
    }
    Ok(())
}

fn usage(message: impl std::fmt::Display) -> String {
    crate::usage_error("nix-prefetch-url", message)
}

/// `nix-prefetch-url`: prints the hash in the form that expressions of old
/// have it.
pub fn cmd_nix_prefetch_url(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut p = Prefetch::default();
    let mut print_path = std::env::var("PRINT_PATH").as_deref() == Ok("1");
    let mut attr = None;
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("'{a}' requires an argument"))
        };
        match a.as_str() {
            "--type" => p.algo = Some(algo_of(&value()?)?),
            "--print-path" => print_path = true,
            "-A" | "--attr" => attr = Some(value()?),
            "--unpack" => p.unpack = true,
            "--executable" => p.executable = true,
            "--name" => p.name = Some(value()?),
            _ if crate::installable::is_verbosity(a) || crate::multicall::is_unused_here(a) => {}
            _ if a.starts_with('-') => {
                return Err(usage(format!("unrecognised flag '{a}'")));
            }
            _ => rest.push(a.clone()),
        }
    }
    if rest.len() > 2 {
        return Err(usage("too many arguments"));
    }
    let mut rest = rest.into_iter();
    let first = rest.next();
    match &attr {
        Some(attr) => {
            let ev = crate::new_eval(cli)?;
            let file = first.unwrap_or_else(|| ".".into());
            from_expression(cli, &ev, &mut p, &file, attr)
                .and_then(|()| mirror(&ev, &mut p.url))
                .map_err(|e| crate::render_error(&ev, cli, &e))?;
        }
        None => {
            p.url = first.ok_or_else(|| usage("you must specify a URL"))?;
            if p.url.starts_with(MIRROR) {
                let ev = crate::new_eval(cli)?;
                mirror(&ev, &mut p.url).map_err(|e| crate::render_error(&ev, cli, &e))?;
            }
        }
    }
    p.expected = match rest.next() {
        Some(h) => Some(Hash::parse(&h, Some(p.algo()))?),
        None => None,
    };
    let (path, hash) = p.run(cli)?;
    let shown = crate::installable::View::open(cli)?.dir().print(&path);
    if !print_path {
        eprintln!("path is '{shown}'");
    }
    println!(
        "{}",
        match hash.algo {
            HashAlgo::Md5 => hash.to_base16(),
            _ => hash.to_nix32(),
        }
    );
    if print_path {
        println!("{shown}");
    }
    Ok(())
}

/// Takes the URL and the kind of hash from the call of `fetchurl`
/// at `attr` in `file`.
fn from_expression(cli: &Cli, ev: &Eval, p: &mut Prefetch, file: &str, attr: &str) -> R<()> {
    use cranix_eval::eval::err;
    let v = crate::import_file(ev, file)?;
    let v = crate::select_attr(ev, cli, v, attr)?;
    let attrs = ev.force_attrs(&v)?;
    let Some(urls) = attrs.get_str("urls") else {
        return err("attribute 'urls' missing");
    };
    let urls = ev.force_list(&urls)?;
    let Some(url) = urls.first() else {
        return err("'urls' list is empty");
    };
    p.url = ev.force_str(url)?.s.to_string();
    match attrs.get_str("outputHashMode") {
        Some(m) => p.unpack = ev.force_str(&m)?.s.to_string() == "recursive",
        None => eprintln!("warning: this does not look like a fetchurl call"),
    }
    Ok(())
}

const MIRROR: &str = "mirror://";

/// Replaces the name of a mirror in `url` by the first one of that name in
/// nixpkgs.
fn mirror(ev: &Eval, url: &mut String) -> R<()> {
    use cranix_eval::eval::err;
    let Some(rest) = url.strip_prefix(MIRROR) else {
        return Ok(());
    };
    let Some((name, path)) = rest.split_once('/') else {
        return err(format!("invalid mirror URL '{url}'"));
    };
    let all: Value = ev.eval_string(
        "import <nixpkgs/pkgs/build-support/fetchurl/mirrors.nix>",
        "/",
    )?;
    let Some(of_name) = ev.force_attrs(&all)?.get_str(name) else {
        return err(format!("unknown mirror name '{name}'"));
    };
    let of_name = ev.force_list(&of_name)?;
    let Some(first) = of_name.first() else {
        return err(format!("mirror URL '{url}' did not expand to anything"));
    };
    let base = ev.force_str(first)?.s.to_string();
    *url = format!("{}/{path}", base.trim_end_matches('/'));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names() {
        assert_eq!(file_name("file:///tmp/pfile.txt").unwrap(), "pfile.txt");
        assert_eq!(file_name("http://h/a/b.tar.gz?x=1#f").unwrap(), "b.tar.gz");
        assert_eq!(file_name("http://h/sub/").unwrap(), "sub");
        assert_eq!(file_name("http://h/a%2Etxt").unwrap(), "a.txt");
        let none = file_name("http://h/").unwrap_err();
        assert!(none.contains("cannot figure out file name"));
        assert!(file_name("http://127.0.0.1:8765").is_err());
    }
}
