//! `store path-info`: what a local store, a daemon or a binary cache knows
//! about store paths.

use std::collections::BTreeSet;
use std::io::Write;

use cranix_core::StorePath;

use crate::installable::{self, Entry, View};
use crate::{Cli, JsonPretty, print_json, signature_json};

struct PathInfoArgs {
    json: bool,
    /// `--json-format`: 1, 2 or 3; without it Nix 2.35 warns and prints 1.
    json_format: Option<u8>,
    recursive: bool,
    closure_size: bool,
    /// `-s`: print the NAR size of each path.
    size: bool,
    /// `-h`: print sizes in KiB, MiB, ...
    human: bool,
    /// `--sigs`: print the signatures.
    sigs: bool,
    /// `--all`: every valid path of the store.
    all: bool,
    /// `--stdin`: read the paths from standard input.
    stdin: bool,
    /// `--derivation`: the derivations of the installables.
    derivation: bool,
    /// Width of the longest path printed, which pads the path before the
    /// columns.
    width: usize,
    paths: Vec<String>,
}

fn parse_path_info_args(args: &[String]) -> Result<PathInfoArgs, String> {
    let mut a = PathInfoArgs {
        json: false,
        json_format: None,
        recursive: false,
        closure_size: false,
        size: false,
        human: false,
        sigs: false,
        all: false,
        stdin: false,
        derivation: false,
        width: 0,
        paths: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(x) = it.next() {
        match x.as_str() {
            "--json" => a.json = true,
            "--json-format" => {
                let v = it.next().ok_or("'--json-format' requires an argument")?;
                a.json_format = Some(match v.as_str() {
                    "1" => 1,
                    "2" => 2,
                    "3" => 3,
                    _ => {
                        return Err(format!(
                            "unsupported path info JSON format version {v}; supported versions are 1, 2 and 3"
                        ));
                    }
                });
            }
            "-r" | "--recursive" => a.recursive = true,
            "-S" | "--closure-size" => a.closure_size = true,
            "-s" | "--size" => a.size = true,
            "-h" | "--human-readable" => a.human = true,
            "--sigs" => a.sigs = true,
            "--all" => a.all = true,
            "--stdin" => a.stdin = true,
            "--derivation" => a.derivation = true,
            // Short flags may be combined, as `-sSh`.
            f if f.len() > 2
                && f.starts_with('-')
                && !f.starts_with("--")
                && f[1..].chars().all(|c| "rsSh".contains(c)) =>
            {
                for c in f[1..].chars() {
                    match c {
                        'r' => a.recursive = true,
                        's' => a.size = true,
                        'S' => a.closure_size = true,
                        _ => a.human = true,
                    }
                }
            }
            f if f.starts_with('-') => return Err(format!("path-info: unknown flag '{f}'")),
            p => a.paths.push(p.to_string()),
        }
    }
    if a.stdin {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
            .map_err(|e| format!("reading standard input: {e}"))?;
        a.paths.extend(text.split_whitespace().map(String::from));
    }
    if a.all && !a.paths.is_empty() {
        return Err("'--all' does not expect arguments".into());
    }
    Ok(a)
}

/// The JSON of `nix path-info --json` in `format` (Nix 2.35's
/// `--json-format`), from the entries of `json` in format 1 without its
/// `version` and `storeDir` fields, keyed by printed store path.
fn path_info_json_format(
    dir: &cranix_core::StoreDir,
    json: serde_json::Map<String, serde_json::Value>,
    format: Option<u8>,
) -> serde_json::Value {
    use serde_json::Value as J;
    let format = format.unwrap_or_else(|| {
        eprintln!(
            "warning: '--json' without '--json-format' is deprecated; please specify '--json-format 1' or '--json-format 2'. This will become an error in a future release."
        );
        1
    });
    let base = |v: &J| match v {
        J::String(s) => J::String(
            dir.to_store_path(s)
                .map_or_else(|| s.clone(), |(p, _)| p.base_name().to_string()),
        ),
        v => v.clone(),
    };
    let mut info = serde_json::Map::new();
    for (k, v) in json {
        let J::Object(mut m) = v else {
            let key = match format {
                1 => k,
                _ => base(&J::String(k.clone())).as_str().unwrap_or(&k).into(),
            };
            info.insert(key, v);
            continue;
        };
        m.insert("storeDir".into(), J::String(dir.as_str().into()));
        m.insert("version".into(), format.into());
        if format == 1 {
            info.insert(k, J::Object(m));
            continue;
        }
        if let Some(J::Array(refs)) = m.get_mut("references") {
            for r in refs.iter_mut() {
                *r = base(r);
            }
        }
        if let Some(d) = m.get_mut("deriver") {
            *d = base(d);
        }
        if let Some(J::String(ca)) = m.get("ca") {
            let ca = ca_json(ca);
            m.insert("ca".into(), ca);
        }
        if format == 3
            && let Some(J::Array(sigs)) = m.get_mut("signatures")
        {
            for sig in sigs.iter_mut() {
                if let J::String(x) = sig {
                    *sig = signature_json(x);
                }
            }
        }
        info.insert(
            base(&J::String(k.clone()))
                .as_str()
                .unwrap_or(&k)
                .to_string(),
            J::Object(m),
        );
    }
    if format == 1 {
        return J::Object(info);
    }
    serde_json::json!({ "info": info, "storeDir": dir.as_str(), "version": format })
}

/// A content address (`fixed:r:sha256:...`) as the JSON object of Nix 2.35:
/// its method and its hash in SRI form.
fn ca_json(ca: &str) -> serde_json::Value {
    let (method, rest) = if let Some(r) = ca.strip_prefix("text:") {
        ("text", r)
    } else if let Some(r) = ca.strip_prefix("fixed:r:") {
        ("nar", r)
    } else if let Some(r) = ca.strip_prefix("fixed:git:") {
        ("git", r)
    } else if let Some(r) = ca.strip_prefix("fixed:") {
        ("flat", r)
    } else {
        return serde_json::Value::String(ca.into());
    };
    match cranix_core::hash::Hash::parse(rest, None) {
        Ok(h) => serde_json::json!({ "hash": h.to_sri(), "method": method }),
        Err(_) => serde_json::Value::String(ca.into()),
    }
}

/// The fields `nix path-info --json` prints for every store.
fn path_info_json(
    dir: &cranix_core::StoreDir,
    info: &cranix_store::PathInfo,
    sigs: &[String],
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value as J;
    let mut m = serde_json::Map::new();
    m.insert("ca".into(), info.ca.clone().map_or(J::Null, J::String));
    m.insert(
        "deriver".into(),
        info.deriver
            .as_ref()
            .map_or(J::Null, |d| J::String(dir.print(d))),
    );
    m.insert("narHash".into(), J::String(info.nar_hash.to_sri()));
    m.insert("narSize".into(), J::from(info.nar_size));
    m.insert(
        "references".into(),
        J::Array(
            info.references
                .iter()
                .map(|r| J::String(dir.print(r)))
                .collect(),
        ),
    );
    m.insert(
        "signatures".into(),
        J::Array(sigs.iter().cloned().map(J::String).collect()),
    );
    m
}

/// A size as Nix prints it with `-h`: in KiB or a larger unit.
fn padded_human_size(bytes: u64) -> String {
    let mut v = bytes as f64 / 1024.0;
    let mut unit = 0;
    while v >= 1024.0 && unit < 7 {
        v /= 1024.0;
        unit += 1;
    }
    format!("{v:6.1} {}iB", "KMGTPEZY".as_bytes()[unit] as char)
}

/// `nix path-info` without `--json`: the path, then the columns the flags
/// ask for, separated by tabs.
fn print_path_info_text(
    out: &mut impl Write,
    a: &PathInfoArgs,
    dir: &cranix_core::StoreDir,
    info: &cranix_store::PathInfo,
    sigs: &[String],
    ultimate: bool,
    closure_size: Option<u64>,
) {
    let size = |n: u64| {
        if a.human {
            padded_human_size(n)
        } else {
            format!("{n:11}")
        }
    };
    let printed = dir.print(&info.path);
    write!(out, "{printed}").ok();
    if a.size || a.closure_size || a.sigs {
        write!(out, "{:1$}", "", a.width.saturating_sub(printed.len())).ok();
    }
    if a.size {
        write!(out, "\t{}", size(info.nar_size)).ok();
    }
    if let Some(n) = closure_size {
        write!(out, "\t{}", size(n)).ok();
    }
    if a.sigs {
        let mut parts = Vec::new();
        if ultimate {
            parts.push("ultimate".to_string());
        }
        if let Some(ca) = &info.ca {
            parts.push(format!("ca:{ca}"));
        }
        parts.extend(sigs.iter().cloned());
        write!(out, "\t{}", parts.join(" ")).ok();
    }
    writeln!(out).ok();
}

/// The members of the JSON of a path in format 1, without `version` and
/// `storeDir`.
fn entry_json(
    dir: &cranix_core::StoreDir,
    e: &Entry,
) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::Value as J;
    let mut m = path_info_json(dir, &e.info, &e.reg.sigs);
    let time = (e.reg.time != 0).then_some(e.reg.time);
    m.insert("registrationTime".into(), time.map_or(J::Null, J::from));
    m.insert("ultimate".into(), e.reg.ultimate.into());
    if let Some(ni) = &e.cached {
        let hash = ni.file_hash.as_ref().map(|h| J::String(h.to_sri()));
        m.insert("compression".into(), J::String(ni.compression.clone()));
        m.insert("downloadHash".into(), hash.unwrap_or(J::Null));
        m.insert("downloadSize".into(), ni.file_size.map_or(J::Null, J::from));
        m.insert("url".into(), J::String(ni.url.clone()));
    }
    m
}

/// The NAR sizes of the closure of `p`, and its download size in a cache;
/// `None` if a path of the closure is not valid. Sums wrap, as in Nix.
fn closure_sizes(store: &mut View, p: &StorePath) -> Result<Option<(u64, Option<u64>)>, String> {
    let Some(closure) = store.whole_closure(p)? else {
        return Ok(None);
    };
    let mut nar = 0u64;
    let mut download = None;
    for e in closure {
        nar = nar.wrapping_add(e.info.nar_size);
        if let Some(ni) = &e.cached {
            let sum = download.get_or_insert(0u64);
            *sum = sum.wrapping_add(ni.file_size.unwrap_or(0));
        }
    }
    Ok(Some((nar, download)))
}

pub fn cmd_path_info(cli: &Cli, args: &[String], pretty: &JsonPretty) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut a = parse_path_info_args(&args)?;
    let (mut store, paths) = if a.all {
        let mut store = View::open(cli)?;
        let all = store.all()?;
        (store, all)
    } else if a.stdin && a.paths.is_empty() {
        (View::open(cli)?, BTreeSet::new())
    } else {
        let (mut store, items) = installable::resolve(cli, &source, std::mem::take(&mut a.paths))?;
        let paths = if a.derivation {
            store.derivers(&items)?
        } else {
            store.show_missing(cli, &items)?;
            store.outputs(&items)?
        };
        (store, paths)
    };
    let paths = if a.recursive {
        store.closure(paths)?
    } else {
        paths
    };
    let paths = match a.all && store.is_cache() {
        true => paths.into_iter().collect(),
        false => store.sorted(&paths)?,
    };
    let dir = store.dir().clone();
    a.width = paths.iter().map(|p| dir.print(p).len()).max().unwrap_or(0);
    let mut out = std::io::stdout().lock();
    let mut json = serde_json::Map::new();
    for p in &paths {
        // A path that is not valid is `null` in the JSON, as in Nix.
        if a.json && store.info(p)?.is_none() {
            json.insert(dir.print(p), serde_json::Value::Null);
            continue;
        }
        let e = store.valid(p)?;
        let sizes = match a.closure_size {
            true => match closure_sizes(&mut store, p)? {
                Some(sizes) => Some(sizes),
                None if a.json => {
                    json.insert(dir.print(p), serde_json::Value::Null);
                    continue;
                }
                None => {
                    // Names the path that is not valid.
                    store.closure([p.clone()])?;
                    None
                }
            },
            false => None,
        };
        if a.json {
            let mut m = entry_json(&dir, &e);
            if let Some((nar, download)) = sizes {
                m.insert("closureSize".into(), nar.into());
                if let Some(d) = download {
                    m.insert("closureDownloadSize".into(), d.into());
                }
            }
            json.insert(dir.print(p), m.into());
        } else {
            print_path_info_text(
                &mut out,
                &a,
                &dir,
                &e.info,
                &e.reg.sigs,
                e.reg.ultimate,
                sizes.map(|s| s.0),
            );
        }
    }
    drop(out);
    if a.json {
        print_json(pretty, &path_info_json_format(&dir, json, a.json_format));
    }
    Ok(())
}
