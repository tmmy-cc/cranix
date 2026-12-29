//! Build logs: `log` and `store copy-log`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use cranix_core::{StoreDir, StorePath};
use cranix_store::Store;
use cranix_store::binary_cache::{BinaryCache, redact_url};
use cranix_store::compression::Compression;
use cranix_store::substitute::open_cache;

use crate::installable::{self, Item, View};
use crate::{Cli, progress, remote};

/// The log of `drv` below the directory `drvs`, where Nix keeps it: named
/// after the derivation, with its first two characters as a directory.
fn nix_log(drvs: &Path, drv: &StorePath) -> Option<Vec<u8>> {
    let base = drv.base_name();
    for plain in [drvs.join(&base[..2]).join(&base[2..]), drvs.join(base)] {
        if let Ok(text) = std::fs::read(&plain) {
            return Some(text);
        }
        let mut packed = plain.into_os_string();
        packed.push(".bz2");
        if let Ok(data) = std::fs::read(PathBuf::from(packed)) {
            let mut text = Vec::new();
            let r = Compression::Bzip2.decoder(&data[..]);
            if r.and_then(|mut d| d.read_to_end(&mut text)).is_ok() {
                return Some(text);
            }
        }
    }
    None
}

/// The log of `drv` in `store`.
pub fn local_log(store: &Store, drv: &StorePath) -> Option<Vec<u8>> {
    if let Ok(text) = std::fs::read(store.log_path(drv)) {
        return Some(text);
    }
    let var = store.nix_state_dir()?;
    nix_log(&var.parent()?.join("log/nix/drvs"), drv)
}

/// A store that has build logs.
enum Logs {
    Local(Box<Store>),
    /// The daemon of this machine, whose logs are files.
    Daemon(Box<remote::Session>, StoreDir),
    Cache(Box<BinaryCache>, String),
}

impl Logs {
    fn open(cli: &Cli) -> Result<Logs, String> {
        if let Some(u) = crate::store_url(cli) {
            let cache = open_cache(&u, &cli.settings)?;
            return Ok(Logs::Cache(Box::new(cache), redact_url(&u)));
        }
        if let Some(u) = &cli.remote {
            let mut sess = remote::Session::open(u)?;
            let dir = sess.store_dir()?;
            return Ok(Logs::Daemon(Box::new(sess), dir));
        }
        Ok(Logs::Local(Box::new(crate::open_local_store(cli)?)))
    }

    /// The store `--store url` would name.
    fn at(cli: &Cli, url: &str) -> Result<Logs, String> {
        let args = ["--store", url, "store", "info"].map(String::from);
        let mut there = crate::parse_cli(args.to_vec())?;
        there.settings = cli.settings.clone();
        Logs::open(&there)
    }

    fn get(&self, drv: &StorePath) -> Result<Option<Vec<u8>>, String> {
        match self {
            Logs::Local(s) => Ok(local_log(s, drv)),
            Logs::Daemon(sess, _) if !sess.is_local() => {
                Err("this store does not give out build logs".into())
            }
            Logs::Daemon(_, dir) => {
                let Some(top) = Path::new(dir.as_str()).parent() else {
                    return Ok(None);
                };
                // The second is that of a daemon for `local?state=…`.
                let own = ["var/cranix/log", "var/nix/cranix/log"]
                    .map(|d| top.join(d).join(drv.base_name()));
                Ok((own.iter().find_map(|p| std::fs::read(p).ok()))
                    .or_else(|| nix_log(&top.join("var/log/nix/drvs"), drv)))
            }
            Logs::Cache(c, _) => c.get_file(&format!("log/{}", drv.base_name())),
        }
    }

    fn put(&mut self, drv: &StorePath, log: &[u8]) -> Result<(), String> {
        match self {
            Logs::Local(s) => {
                let path = s.log_path(drv);
                std::fs::write(&path, log).map_err(|e| format!("writing '{}': {e}", path.display()))
            }
            Logs::Daemon(sess, _) => sess.add_build_log(drv, log),
            Logs::Cache(c, _) => c.put_bytes(
                &format!("log/{}", drv.base_name()),
                log,
                "text/plain; charset=utf-8",
            ),
        }
    }

    fn shown(&self) -> &str {
        match self {
            Logs::Local(_) => "local",
            Logs::Daemon(..) => "daemon",
            Logs::Cache(_, url) => url,
        }
    }
}

/// `log INSTALLABLE...`: prints the logs of the builds, from this store or
/// else from a cache.
pub fn cmd_log(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let specs = installable::only_specs(args)?;
    let whats: Vec<String> = match specs.is_empty() {
        true => vec![installable::what(cli, &source, ".")],
        false => specs
            .iter()
            .map(|s| installable::what(cli, &source, s))
            .collect(),
    };
    let own = Logs::open(cli)?;
    let mut out = std::io::stdout().lock();
    let specs = if specs.is_empty() {
        vec![".".to_string()]
    } else {
        specs
    };
    let (mut view, _) = (View::open(cli)?, ());
    let mut ev = None;
    let items = installable::items_of(cli, &source, &specs, &view.dir().clone(), &mut ev)?;
    for (what, items) in whats.iter().zip(items) {
        for i in items {
            let log = find_log(cli, &own, &mut view, &i, what)?;
            progress::close();
            out.write_all(&log).map_err(|e| e.to_string())?;
        }
    }
    out.flush().map_err(|e| e.to_string())
}

fn find_log(
    cli: &Cli,
    own: &Logs,
    view: &mut View,
    item: &Item,
    what: &str,
) -> Result<Vec<u8>, String> {
    let missing = || format!("build log of '{what}' is not available");
    // A path stands for the derivation it was built from.
    let mut drv = match item {
        Item::Built(d, _) => Some(d.clone()),
        Item::Path(p, _) if p.is_derivation() => Some(p.clone()),
        Item::Path(p, _) => view.info(p)?.and_then(|e| e.info.deriver.clone()),
    };
    let found = |from: &str| progress::info(&format!("got build log for '{what}' from '{from}'"));
    if let Some(d) = &drv
        && let Some(log) = own.get(d).or_else(|e| {
            progress::info(&format!("Skipped '{}': {e}", own.shown()));
            Ok::<_, String>(None)
        })?
    {
        found(own.shown());
        return Ok(log);
    }
    if !cli.settings.substitute {
        return Err(missing());
    }
    for url in &cli.settings.substituters {
        let shown = redact_url(url);
        let cache = match open_cache(url, &cli.settings) {
            Ok(c) => c,
            Err(_) => {
                progress::info(&format!(
                    "Skipped '{shown}' which does not support retrieving build logs"
                ));
                continue;
            }
        };
        if drv.is_none()
            && let Item::Path(p, _) = item
        {
            let known = cache.query_narinfo(view.dir(), p.hash_part());
            drv = known.ok().flatten().and_then(|ni| ni.deriver);
        }
        let Some(d) = &drv else { continue };
        match cache.get_file(&format!("log/{}", d.base_name())) {
            Ok(Some(log)) => {
                found(&shown);
                return Ok(log);
            }
            Ok(None) => {}
            Err(e) => progress::info(&format!("warning: {e}")),
        }
    }
    Err(missing())
}

/// `store copy-log [--from URL] [--to URL] INSTALLABLE...`.
pub fn cmd_copy_log(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let (mut from, mut to) = (None, None);
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let to = match a.as_str() {
            "--from" => &mut from,
            "--to" => &mut to,
            _ => {
                rest.push(a);
                continue;
            }
        };
        *to = Some(it.next().ok_or_else(|| installable::no_value(&a))?);
    }
    if from.is_none() && to.is_none() {
        return Err(crate::wrong_usage("you must pass '--from' and/or '--to'"));
    }
    let specs = installable::only_specs(rest)?;
    let open = |url: Option<&String>| url.map_or_else(|| Logs::open(cli), |u| Logs::at(cli, u));
    let (src, mut dst) = (open(from.as_ref())?, open(to.as_ref())?);
    let (mut view, items) = installable::resolve(cli, &source, specs)?;
    if let Logs::Cache(c, _) = &dst {
        c.init_for_writing(view.dir())?;
    }
    for drv in view.derivers(&items)? {
        let log = src.get(&drv)?.ok_or_else(|| {
            format!(
                "build log for '{}' is not available",
                view.dir().print(&drv)
            )
        })?;
        dst.put(&drv, &log)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logs_of_nix_are_found_plain_and_packed() {
        let tmp = std::env::temp_dir().join(format!("cranix-nix-log-{}", std::process::id()));
        let name = "00000000000000000000000000000000-x.drv";
        let drv = StorePath::from_base_name(name).unwrap();
        std::fs::create_dir_all(tmp.join("00")).unwrap();
        assert_eq!(nix_log(&tmp, &drv), None);
        let packed = Compression::Bzip2.compress(b"packed").unwrap();
        std::fs::write(tmp.join(format!("00/{}.bz2", &name[2..])), packed).unwrap();
        assert_eq!(nix_log(&tmp, &drv).unwrap(), b"packed");
        std::fs::write(tmp.join("00").join(&name[2..]), "plain").unwrap();
        assert_eq!(nix_log(&tmp, &drv).unwrap(), b"plain");
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
