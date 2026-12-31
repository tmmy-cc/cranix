//! A store of this machine that serves as a substituter, as `nixos-install`
//! uses the store of the installer with `auto?trusted=1`.

use std::collections::BTreeMap;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use cranix_core::narinfo::NarInfo;
use cranix_core::{StoreDir, nar};

use crate::nixdb::NixDb;
use crate::s3::percent_decode;
use crate::{Result, nix_state_dir, nix_store_dir};

/// Answers with the files that a binary cache of the store would have. The
/// store is only read.
pub(crate) struct StoreSource {
    dir: StoreDir,
    real: PathBuf,
    db: NixDb,
}

impl StoreSource {
    /// Opens the store that `base`, a store URL without its parameters,
    /// names: `auto`, `daemon`, `local`, `local://ROOT` or a directory.
    /// `None` when it is another kind of URL. The daemon of this machine
    /// serves the store in `/nix`, which every user can read.
    pub fn open(base: &str, params: &BTreeMap<String, String>) -> Result<Option<StoreSource>> {
        let given = |name: &str| params.get(name).map(|v| PathBuf::from(percent_decode(v)));
        let root = match base {
            "auto" | "daemon" | "local" => None,
            _ if base.starts_with('/') => Some(PathBuf::from(base)),
            _ => match base.strip_prefix("local://") {
                Some("") => None,
                Some(root) => Some(PathBuf::from(percent_decode(root))),
                None => return Ok(None),
            },
        };
        let root = root
            .or_else(|| given("root").filter(|_| matches!(base, "auto" | "local" | "local://")));
        let dir = given("store").or_else(nix_store_dir);
        let dir = dir.unwrap_or_else(|| "/nix/store".into());
        let top = root.as_deref().unwrap_or(Path::new("/")).join("nix");
        let real = given("real").unwrap_or_else(|| match root {
            Some(_) => top.join("store"),
            None => dir.clone(),
        });
        let state = given("state")
            .or_else(|| nix_state_dir().filter(|_| root.is_none()))
            .unwrap_or_else(|| top.join("var/nix"));
        if !state.join("db/schema").exists() {
            return Err(format!(
                "there is no store with its state in '{}'",
                state.display()
            ));
        }
        let dir = StoreDir::new(dir.to_string_lossy().into_owned());
        let db = NixDb::open_read_only(&state, &dir)?;
        Ok(Some(StoreSource { dir, real, db }))
    }

    /// The small file `rel` of the cache.
    pub fn get(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        if rel == "nix-cache-info" {
            // Asked before the caches of the network, as in Nix.
            let info = format!(
                "StoreDir: {}\nWantMassQuery: 1\nPriority: 0\n",
                self.dir.as_str()
            );
            return Ok(Some(info.into_bytes()));
        }
        let Some(hash) = rel.strip_suffix(".narinfo") else {
            return Ok(None);
        };
        let Some(p) = self.db.path_from_hash_part(hash)? else {
            return Ok(None);
        };
        let Some(row) = self.db.query(&p)? else {
            return Ok(None);
        };
        let info = NarInfo {
            url: format!("nar/{}.nar", p.base_name()),
            path: p,
            compression: "none".into(),
            file_hash: None,
            file_size: Some(row.info.nar_size),
            nar_hash: row.info.nar_hash,
            nar_size: row.info.nar_size,
            references: row.info.references,
            deriver: row.info.deriver,
            sigs: row.sigs,
            ca: row.info.ca,
        };
        Ok(Some(info.to_text(&self.dir).into_bytes()))
    }

    /// Streams the NAR that a narinfo of [`Self::get`] names.
    pub fn open_nar(&self, rel: &str) -> Result<Box<dyn Read + Send>> {
        let name = rel
            .strip_prefix("nar/")
            .and_then(|r| r.strip_suffix(".nar"))
            .filter(|n| !n.contains('/') && !n.starts_with('.'))
            .ok_or_else(|| format!("a local store has no file '{rel}'"))?;
        let path = self.real.join(name);
        let (from, to) = io::pipe().map_err(|e| format!("creating a pipe: {e}"))?;
        let writer = std::thread::spawn(move || {
            let mut to = BufWriter::with_capacity(1 << 16, to);
            nar::dump(&path, &mut to)?;
            to.flush()
        });
        Ok(Box::new(Packed {
            from,
            writer: Some(writer),
        }))
    }
}

/// A NAR that a thread packs. An error of the thread is one of the reader,
/// where the NAR would seem to end.
struct Packed {
    from: io::PipeReader,
    writer: Option<JoinHandle<io::Result<()>>>,
}

impl Read for Packed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.from.read(buf)?;
        if n == 0
            && !buf.is_empty()
            && let Some(w) = self.writer.take()
        {
            w.join().unwrap_or_else(|p| std::panic::resume_unwind(p))?;
        }
        Ok(n)
    }
}
