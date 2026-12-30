//! `compiled-sources`: the source files that the builds of installables
//! compiled, as signed statements, from the records that builds with
//! `record-sources` leave, from a rebuild, or from debug information.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use cranix_core::StorePath;
use cranix_sbom::{compiled, dsse};
use cranix_store::binary_cache::read_signers;
use cranix_store::sources;
use cranix_store::substitute::open_cache;
use serde_json::Value;

use crate::installable::{self, Item, View};
use crate::{Cli, build_cmd, provenance_cmd, remote};

pub const USAGE: &str = "usage: cranix compiled-sources [-f FILE | --expr E] [INSTALLABLE...] [--rebuild] [-o FILE] [--sign] [--to URL]
       cranix compiled-sources --debug-info PATH... [-o FILE] [--sign]
       cranix compiled-sources verify [FILE | --from URL PATH...] [--public-key KEY]...";

pub fn cmd_compiled_sources(cli: &Cli, args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("verify") {
        return provenance_cmd::verify(cli, &args[1..], provenance_cmd::Kind::CompiledSources);
    }
    let (mut file, mut to) = (None, None);
    let (mut sign, mut rebuild, mut debug_info) = (false, false, false);
    let mut rest = Vec::new();
    let mut it = args.iter().cloned();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--output" => file = Some(it.next().ok_or("-o requires an argument")?),
            "--sign" => sign = true,
            "--to" => to = Some(it.next().ok_or("--to requires an argument")?),
            "--rebuild" => rebuild = true,
            "--debug-info" => debug_info = true,
            _ => rest.push(a),
        }
    }
    let keys = match sign || to.is_some() {
        true => read_signers(
            cli.settings.secret_key_files.iter().map(String::as_str),
            &cli.settings,
        )?,
        false => Vec::new(),
    };
    if keys.is_empty() && (sign || to.is_some()) {
        return Err("compiled-sources: signing needs a key in 'secret-key-files'".into());
    }
    let statements = match debug_info {
        true => {
            if rebuild || to.is_some() {
                return Err(format!(
                    "compiled-sources: --debug-info goes with neither --rebuild nor --to\n{USAGE}"
                ));
            }
            if rest.is_empty() || rest.iter().any(|a| a.starts_with('-')) {
                return Err(format!(
                    "compiled-sources --debug-info needs paths\n{USAGE}"
                ));
            }
            let paths: Vec<PathBuf> = rest.iter().map(PathBuf::from).collect();
            vec![(None, compiled::of_debug_info(&paths)?)]
        }
        false => records(cli, rest, rebuild)?,
    };
    let cache = to
        .as_deref()
        .map(|u| open_cache(u, &cli.settings))
        .transpose()?;
    let mut text = String::new();
    for (drv, st) in &statements {
        let payload = st.to_string();
        let line = match keys.is_empty() {
            true => payload,
            false => dsse::sign(dsse::IN_TOTO_PAYLOAD_TYPE, payload.as_bytes(), &keys)?.to_string(),
        };
        if let (Some(c), Some(drv)) = (&cache, drv) {
            let data = sources::pack(line.as_bytes())?;
            c.put_bytes(&compiled::cache_file(drv), &data, "application/zstd")?;
        }
        text.push_str(&line);
        text.push('\n');
    }
    match file {
        Some(f) => std::fs::write(&f, text).map_err(|e| format!("writing '{f}': {e}")),
        // What was uploaded is large, and few want to see it.
        None if cache.is_some() => Ok(()),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

type Statements = Vec<(Option<StorePath>, Value)>;

/// The statement about each derivation that `args` name.
fn records(cli: &Cli, mut args: Vec<String>, rebuild: bool) -> Result<Statements, String> {
    let start = SystemTime::now();
    if rebuild {
        self::rebuild(cli, &args)?;
    }
    let source = installable::take_source(&mut args)?;
    let mut specs = installable::only_specs(args)?;
    if specs.is_empty() {
        specs.push(".".into());
    }
    let mut view = View::open(cli)?;
    let dir = view.dir().clone();
    let mut ev = None;
    let items = installable::items_of(cli, &source, &specs, &dir, &mut ev)?;
    let mut drvs = Vec::new();
    for (spec, items) in specs.iter().zip(items) {
        for i in items {
            // A path stands for the derivation it was built from.
            let drv = match i {
                Item::Built(d, _) => Some(d),
                Item::Path(p, _) if p.is_derivation() => Some(p),
                Item::Path(p, _) => view.info(&p)?.and_then(|e| e.info.deriver.clone()),
            };
            let drv = drv.ok_or_else(|| {
                format!("the store does not know which derivation '{spec}' was built from")
            })?;
            if !drvs.contains(&drv) {
                drvs.push(drv);
            }
        }
    }
    let mut out = Vec::new();
    let mut missing = BTreeSet::new();
    for drv in drvs {
        let found = record(cli, &drv)?;
        // Outputs with other contents, as from a cache, came from another
        // build.
        let mut same = true;
        for o in found
            .iter()
            .flat_map(|(r, _)| r["outputs"].as_object())
            .flatten()
        {
            let p = dir.parse(o.1["path"].as_str().unwrap_or_default())?;
            if let Some(e) = view.info(&p)? {
                same &= o.1["narSha256"] == e.info.nar_hash.to_base16();
            }
        }
        match found.filter(|_| same) {
            // The record of the build that made the outputs stays when a
            // rebuild differs.
            Some((r, time)) if rebuild && !r["rebuild"].is_null() && time < start => {
                return Err(format!(
                    "the rebuild of '{}' was not recorded",
                    dir.print(&drv)
                ));
            }
            Some((r, _)) => {
                if r["rebuild"]["identical"] == false {
                    crate::progress::info(&format!(
                        "warning: the rebuild of '{}' that was recorded differs from the store in: {}",
                        dir.print(&drv),
                        list(&r["rebuild"]["differing"])
                    ));
                }
                out.push((Some(drv), compiled::of_record(r)?));
            }
            None => {
                missing.insert(dir.print(&drv));
            }
        }
    }
    if !missing.is_empty() {
        let missing: Vec<String> = missing.into_iter().map(|d| format!("'{d}'")).collect();
        return Err(format!(
            "no build of {} was recorded on this machine\n\
             Hint: --rebuild builds again and records it; with 'record-sources = true' every build does. Both need Linux.",
            missing.join(", ")
        ));
    }
    Ok(out)
}

fn list(v: &Value) -> String {
    let names = v.as_array().into_iter().flatten();
    let names: Vec<&str> = names.filter_map(Value::as_str).collect();
    names.join(", ")
}

/// A record, and when it was written.
type Record = (Value, SystemTime);

fn load(path: &Path) -> Result<Option<Record>, String> {
    let Some(r) = sources::load(path)? else {
        return Ok(None);
    };
    let time = std::fs::metadata(path).and_then(|m| m.modified());
    Ok(Some((r, time.unwrap_or(SystemTime::UNIX_EPOCH))))
}

/// The directories with the records of builds in the store that `cli` names.
pub fn record_dirs(cli: &Cli) -> Result<Vec<PathBuf>, String> {
    let dirs = match &cli.remote {
        None => vec![crate::open_local_store(cli)?.sources_dir()],
        Some(u) => {
            let mut sess = remote::Session::open(u)?;
            match sess.is_local() {
                true => local_dirs(sess.store_dir()?.as_str()),
                false => Vec::new(),
            }
        }
    };
    Ok(dirs.into_iter().filter(|d| d.is_dir()).collect())
}

/// Whether the store that `cli` names has the outputs that the statement
/// `st` is about, and not others at their paths. A statement without outputs
/// is about files.
pub fn is_about_store(cli: &Cli, st: &Value) -> Result<bool, String> {
    let Some(outputs) = st["predicate"]["outputs"]
        .as_object()
        .filter(|o| !o.is_empty())
    else {
        return Ok(true);
    };
    let mut sess = cli.remote.as_ref().map(remote::Session::open).transpose()?;
    let store = match &sess {
        None => Some(crate::open_local_store(cli)?),
        Some(_) => None,
    };
    let mut same = false;
    for o in outputs.values() {
        let path = o["path"].as_str().unwrap_or_default();
        let hash = match (&store, &mut sess) {
            (Some(s), _) => s.query_info(&s.dir.parse(path)?)?.map(|i| i.nar_hash),
            (_, Some(r)) => {
                let p = r.store_dir()?.parse(path)?;
                r.query_path_info(&p)?.map(|i| i.nar_hash)
            }
            _ => None,
        };
        match hash {
            Some(h) if o["narSha256"] != h.to_base16() => return Ok(false),
            Some(_) => same = true,
            None => {}
        }
    }
    Ok(same)
}

/// Where a daemon for the store at `dir` keeps records. The second is that of
/// a daemon for `local?state=…`.
fn local_dirs(dir: &str) -> Vec<PathBuf> {
    let top = Path::new(dir).parent().unwrap_or(Path::new("/"));
    let dirs = ["var/cranix/sources", "var/nix/cranix/sources"];
    dirs.iter().map(|d| top.join(d)).collect()
}

/// The record of the build of `drv` in the store that `cli` names.
fn record(cli: &Cli, drv: &StorePath) -> Result<Option<Record>, String> {
    let Some(u) = &cli.remote else {
        let store = crate::open_local_store(cli)?;
        if let Some(r) = load(&store.sources_path(drv))? {
            return Ok(Some(r));
        }
        // The one that was built of a derivation with inputs that are
        // addressed by their contents.
        return match store.resolved_derivation(drv) {
            Ok((_, p)) if p != *drv => load(&store.sources_path(&p)),
            _ => Ok(None),
        };
    };
    let mut sess = remote::Session::open(u)?;
    if !sess.is_local() {
        return Err(
            "compiled-sources: the records are on the machine that built, so run the command there"
                .into(),
        );
    }
    let dir = sess.store_dir()?;
    for d in local_dirs(dir.as_str()) {
        if let Some(r) = load(&d.join(sources::sources_file(drv)))? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// Builds what `args` name again, recording the source files. A rebuild
/// with another result has a record too, which says so.
fn rebuild(cli: &Cli, args: &[String]) -> Result<(), String> {
    if !cfg!(target_os = "linux") && cli.remote.is_none() {
        return Err("compiled-sources --rebuild needs Linux".into());
    }
    let mut cli = cli.clone();
    cli.settings.set("record-sources", "true")?;
    let build = |flags: &[&str]| {
        let mut all: Vec<String> = flags.iter().map(|f| f.to_string()).collect();
        all.extend(args.iter().cloned());
        build_cmd::cmd_build(&cli, &all)
    };
    // What is there already was built or fetched without a record.
    build(&["--installables", "--no-link"])?;
    match build(&["--installables", "--no-link", "--rebuild"]) {
        Err(e)
            if e.contains("may not be deterministic") || e.contains("differs from its rebuild") =>
        {
            crate::progress::info(&format!("warning: {e}"));
            Ok(())
        }
        r => r,
    }
}
