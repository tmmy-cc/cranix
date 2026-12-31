//! Store helpers shared by the fetchers.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cranix_core::hash::Hash;
use cranix_core::{FileIngestion, StorePath};
use cranix_store::Store;

use crate::Result;

/// Removes a tree, making directories writable first.
pub fn remove_tree(p: &Path) {
    fn make_writable(p: &Path) {
        if let Ok(md) = fs::symlink_metadata(p)
            && md.is_dir()
        {
            let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o755));
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    make_writable(&e.path());
                }
            }
        }
    }
    make_writable(p);
    match fs::symlink_metadata(p) {
        Ok(md) if md.is_dir() => {
            let _ = fs::remove_dir_all(p);
        }
        Ok(_) => {
            let _ = fs::remove_file(p);
        }
        Err(_) => {}
    }
}

/// Where the host's `/nix/store` holds `p`, when this store's objects
/// live elsewhere but share its logical directory.
pub fn host_path(store: &Store, p: &StorePath) -> Option<PathBuf> {
    if store.dir.as_str() != "/nix/store" || !store.shares_host() {
        return None;
    }
    let host = Path::new("/nix/store").join(p.base_name());
    (host != store.real_path(p) && host.symlink_metadata().is_ok()).then_some(host)
}

/// Whether `p` can be read: valid in this store, or present in the
/// host store at the same logical location.
pub fn is_available(store: &Store, p: &StorePath) -> bool {
    store.hold(p) || host_path(store, p).is_some()
}

/// The real location of an available path.
pub fn real_path(store: &Store, p: &StorePath) -> PathBuf {
    if store.is_valid(p) {
        return store.real_path(p);
    }
    host_path(store, p).unwrap_or_else(|| store.real_path(p))
}

/// NAR hash of an available path; host-store paths are hashed once and
/// remembered in the fetcher cache.
pub fn nar_hash(store: &Store, p: &StorePath) -> Result<Hash> {
    if let Some(info) = store.query_info(p)? {
        return Ok(info.nar_hash);
    }
    let key: crate::Attrs = [("path".to_string(), crate::Attr::Str(store.dir.print(p)))].into();
    if let Some((v, _)) = crate::cache::lookup(store, "hostNarHash", &key)
        && let Ok(Some(h)) = crate::attrs::get_str(&v, "narHash")
        && let Ok(h) = Hash::parse(&h, None)
    {
        return Ok(h);
    }
    let real =
        host_path(store, p).ok_or_else(|| format!("path '{}' is not valid", store.dir.print(p)))?;
    let (h, _) = Store::nar_hash(&real)?;
    crate::cache::upsert(
        store,
        "hostNarHash",
        &key,
        &[("narHash".to_string(), crate::Attr::Str(h.to_sri()))].into(),
    );
    Ok(h)
}

/// Whether the tree at `p` can be read.
fn is_readable(p: &Path) -> bool {
    let real = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    fs::metadata(&real).is_ok()
}

/// Adds `src` recursively under `name`, reusing an existing copy in this
/// store or the host store. Returns the path and its NAR hash. A link to a
/// store path that is only registered (Nix 2.35 hashes fetched sources
/// without copying them) gets a registration of its own, with the hash of
/// the tree it names.
pub fn add_to_store(store: &Store, src: &Path, name: &str) -> Result<(StorePath, Hash)> {
    let hashed = store.compute_path(src, name, None)?;
    let (p, h, size) = hashed.clone();
    if is_available(store, &p) {
        return Ok((p, h));
    }
    // A tree in the store that is registered but not there is copied
    // when it can be read; otherwise the copy is registered as it is.
    if !src
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
        || is_readable(src)
    {
        return Ok((store.add_hashed(src, hashed, None)?, h));
    }
    let p2 = store.register_missing_tree(&p, h.clone(), size)?;
    Ok((p2, h))
}

/// Like `add_to_store` for a directory that was made for this, which may
/// be gone afterwards.
pub fn move_to_store(store: &Store, src: &Path, name: &str) -> Result<StorePath> {
    let hashed = store.compute_path(src, name, None)?;
    if is_available(store, &hashed.0) {
        return Ok(hashed.0);
    }
    store.move_hashed(src, hashed)
}

/// Like `add_to_store`, keeping only entries accepted by `keep`, which
/// receives paths relative to `src`.
pub fn add_filtered(
    store: &Store,
    src: &Path,
    name: &str,
    keep: &dyn Fn(&str) -> bool,
) -> Result<(StorePath, Hash)> {
    let prefix = src.to_string_lossy().len() + 1;
    let mut f = |p: &Path, _: &fs::Metadata| -> std::io::Result<bool> {
        Ok(keep(&p.to_string_lossy()[prefix..]))
    };
    let hashed = store.compute_path(src, name, Some(&mut f))?;
    let (p, h, size) = hashed.clone();
    if is_available(store, &p) {
        return Ok((p, h));
    }
    if !is_readable(src) {
        let p2 = store.register_missing_tree(&p, h.clone(), size)?;
        return Ok((p2, h));
    }
    let mut f = |p: &Path, _: &fs::Metadata| -> std::io::Result<bool> {
        Ok(keep(&p.to_string_lossy()[prefix..]))
    };
    let p2 = store.add_hashed(src, hashed, Some(&mut f))?;
    Ok((p2, h))
}

/// The newest modification time of any entry below `p`, including `p`.
pub fn max_mtime(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    // A link to a tree has the time of the tree it names.
    let target = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let mut newest = 0;
    let mut todo = vec![target];
    while let Some(p) = todo.pop() {
        let Ok(md) = fs::symlink_metadata(&p) else {
            continue;
        };
        newest = newest.max(md.mtime().max(0) as u64);
        if md.is_dir()
            && let Ok(rd) = fs::read_dir(&p)
        {
            todo.extend(rd.flatten().map(|e| e.path()));
        }
    }
    newest
}

/// The path a fixed-output recursive (`narHash`-locked) object gets.
pub fn fixed_path(store: &Store, name: &str, nar_hash: &Hash) -> Result<StorePath> {
    store.dir.make_fixed_output_path(
        FileIngestion::Recursive,
        nar_hash,
        name,
        &Default::default(),
        false,
    )
}

/// Writes the file `rel` of the tree at `dir`, unless a link in the tree
/// leads elsewhere.
pub fn write_below(dir: &Path, rel: &str, contents: &str) -> Result<()> {
    let mut p = dir.to_path_buf();
    for c in Path::new(rel.trim_start_matches('/')).components() {
        p.push(c);
        if p.is_symlink() {
            return Err(format!("path '{}' is a symlink", p.display()));
        }
    }
    std::fs::write(&p, contents).map_err(|e| format!("writing '{}': {e}", p.display()))
}
