//! `sbom`: a CycloneDX or SPDX document for the runtime closure of a
//! package or a NixOS system, and documents for lock files. `sbom check`
//! names what a document lacks for a profile, and exits with 2 then.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use cranix_core::StorePath;
use cranix_eval::value::Sym;
use cranix_eval::{Eval, Value};
use cranix_sbom::{
    License, Meta, Options, Sbom, affected, bsi, cyclonedx, lock, spdx, spdx3, vuln,
};

use crate::{Cli, collect_drvs, eval_target, flake_cmd, new_eval, parse_target, render_error};

const USAGE: &str = "usage: cranix sbom [FILE | --expr E | INSTALLABLE] [-A ATTR] [--format cyclonedx|spdx|spdx3] [-o FILE]
                   [--build-time] [--scan-binaries] [--scan-sources] [--no-fetch-deps] [--merge DOC]... [--part FILE|INSTALLABLE]...
                   [--profile bsi --creator EMAIL|URL] [--write-vex FILE] [--sources FILE|DIR]...
       cranix sbom lock Cargo.lock|package-lock.json [--format cyclonedx|spdx|spdx3] [-o FILE]
       cranix sbom check FILE [--profile bsi] [--json]";

#[derive(Clone, Copy, PartialEq)]
enum Format {
    CycloneDx,
    Spdx,
    Spdx3,
}

struct Out {
    format: Format,
    file: Option<PathBuf>,
    /// Records of the source files that the compilers read.
    sources: Vec<PathBuf>,
}

fn write(sbom: &Sbom, out: &Out) -> Result<(), String> {
    let doc = match out.format {
        Format::CycloneDx => cyclonedx::document(sbom),
        Format::Spdx => spdx::document(sbom, source_date_epoch().unwrap_or(0)),
        Format::Spdx3 => return write_cyclonedx(cyclonedx::document(sbom), out),
    };
    write_json(&doc, out)
}

/// Writes a CycloneDX document, or the SPDX 3 one that is made from it.
fn write_cyclonedx(doc: serde_json::Value, out: &Out) -> Result<(), String> {
    if out.format != Format::Spdx3 {
        return write_json(&doc, out);
    }
    let targets = vuln::targets(&doc)?;
    let evidence = crate::vuln_cmd::read_evidence(&out.sources, &targets)?;
    let sources = affected::sources(&targets, &evidence);
    let epoch = source_date_epoch().unwrap_or(0);
    write_json(&spdx3::document(&doc, &sources, epoch)?, out)
}

fn source_date_epoch() -> Option<i64> {
    std::env::var("SOURCE_DATE_EPOCH").ok()?.parse().ok()
}

fn write_json(doc: &serde_json::Value, out: &Out) -> Result<(), String> {
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    match &out.file {
        Some(f) => std::fs::write(f, text).map_err(|e| format!("writing '{}': {e}", f.display())),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

/// The only profile, the guideline TR-03183-2 of the German BSI.
fn profile(name: Option<&str>) -> Result<(), String> {
    match name {
        Some("bsi") => Ok(()),
        _ => Err(format!("--profile takes 'bsi'\n{USAGE}")),
    }
}

/// `sbom check`: one line for the document, each component and its files
/// that lack something.
fn check(args: &[String]) -> Result<(), String> {
    let (mut file, mut as_json) = (None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--profile" => profile(it.next().map(String::as_str))?,
            "--json" => as_json = true,
            _ if !a.starts_with('-') && file.is_none() => file = Some(a),
            _ => return Err(USAGE.into()),
        }
    }
    let file = file.ok_or(USAGE)?;
    let text = std::fs::read_to_string(file).map_err(|e| format!("reading '{file}': {e}"))?;
    let doc = serde_json::from_str(&text).map_err(|e| format!("parsing '{file}': {e}"))?;
    let gaps = bsi::check(&doc).map_err(|e| format!("checking '{file}': {e}"))?;
    if as_json {
        let all: Vec<_> = gaps
            .iter()
            .map(|g| {
                serde_json::json!({
                    "component": g.component, "files": g.files, "missing": g.missing,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&all).unwrap());
    } else {
        for g in &gaps {
            let what = match (&g.component, g.files) {
                (None, _) => "document".to_string(),
                (Some(c), 0) => c.clone(),
                (Some(c), 1) => format!("{c}, 1 file"),
                (Some(c), n) => format!("{c}, {n} files"),
            };
            println!("{what} lacks: {}", g.missing.join(", "));
        }
    }
    if gaps.is_empty() {
        eprintln!("'{file}' has the required fields of BSI TR-03183-2");
        return Ok(());
    }
    crate::vuln_cmd::exit(
        2,
        &format!("'{file}' lacks required fields of BSI TR-03183-2"),
    )
}

pub fn cmd_sbom(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut out = Out {
        format: Format::CycloneDx,
        file: None,
        sources: Vec::new(),
    };
    let mut opts = Options::default();
    let (mut merge, mut parts) = (Vec::new(), Vec::new());
    let mut fetch_deps = true;
    let mut build_time = false;
    let (mut bsi, mut creator, mut vex) = (false, None, None);
    if args.first().map(String::as_str) == Some("check") {
        return check(&args[1..]);
    }
    let mut rest = Vec::new();
    let mut it = std::mem::take(&mut args).into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--format" => {
                out.format = match it.next().as_deref() {
                    Some("cyclonedx") => Format::CycloneDx,
                    Some("spdx") => Format::Spdx,
                    Some("spdx3") => Format::Spdx3,
                    _ => {
                        return Err(format!(
                            "--format takes 'cyclonedx', 'spdx' or 'spdx3'\n{USAGE}"
                        ));
                    }
                }
            }
            "-o" | "--output" => {
                out.file = Some(it.next().ok_or("-o requires an argument")?.into())
            }
            "--profile" => {
                profile(it.next().as_deref())?;
                bsi = true;
            }
            "--part" => parts.push(it.next().ok_or("--part requires an argument")?),
            "--sources" => out
                .sources
                .push(it.next().ok_or("--sources requires an argument")?.into()),
            "--creator" => creator = Some(it.next().ok_or("--creator requires an argument")?),
            "--write-vex" => {
                let f = it.next().ok_or("--write-vex requires an argument")?;
                vex = Some(PathBuf::from(f));
            }
            "--scan-binaries" => opts.scan_binaries = true,
            "--scan-sources" => opts.scan_sources = true,
            "--no-fetch-deps" => fetch_deps = false,
            "--build-time" => build_time = true,
            "--merge" => merge.push(PathBuf::from(
                it.next().ok_or("--merge requires an argument")?,
            )),
            _ => rest.push(a),
        }
    }
    let lock_file = rest.first().map(String::as_str) == Some("lock");
    if bsi && (build_time || lock_file || out.format == Format::Spdx) {
        return Err(
            "sbom: --profile bsi describes the built files of a package, in the format cyclonedx or spdx3"
                .into(),
        );
    }
    if !out.sources.is_empty() && out.format != Format::Spdx3 {
        return Err("sbom: --sources needs --format spdx3".into());
    }
    if creator.is_some() && !bsi {
        return Err("sbom: --creator needs --profile bsi".into());
    }
    let creator = match bsi {
        true => {
            // Statically linked code without a list is a gap that the
            // document has to name.
            opts.scan_binaries = true;
            let c = creator
                .or_else(|| cli.settings.get("sbom-creator"))
                .filter(|c| !c.is_empty())
                .ok_or("sbom: --profile bsi needs --creator, or the setting 'sbom-creator', with an email address or URL")?;
            Some(bsi::Creator::parse(&c).map_err(|e| format!("sbom: {e}"))?)
        }
        false => None,
    };
    if lock_file {
        if vex.is_some() {
            return Err("sbom lock: a lock file names no patches for --write-vex".into());
        }
        let [_, file] = rest.as_slice() else {
            return Err(USAGE.into());
        };
        return write(&lock::from_file(std::path::Path::new(file))?, &out);
    }
    let for_parts = flake_args(&rest)?;
    let Evaluated { ev, drvs, mut meta } = evaluate(cli, "sbom", USAGE, rest)?;
    let mut drv_paths: Vec<StorePath> = drvs.iter().map(|(d, _)| d.clone()).collect();
    if build_time && !parts.is_empty() {
        return Err("sbom: --part adds built files, and --build-time lists none".into());
    }
    for spec in parts {
        let args = [vec![spec], for_parts.clone()].concat();
        let part = evaluate(cli, "sbom", USAGE, args)?;
        drv_paths.extend(part.drvs.iter().map(|(d, _)| d.clone()));
        for p in flake_cmd::realise(&part.ev, cli, &part.drvs)? {
            opts.parts.push(ev.store.dir.parse(&p)?);
        }
        meta.extend(part.meta);
    }
    let mut sbom = if build_time {
        cranix_sbom::collect_build_time(&ev.store, &drv_paths, &meta, &opts)?
    } else {
        let roots: Vec<StorePath> = flake_cmd::realise(&ev, cli, &drvs)?
            .iter()
            .map(|p| ev.store.dir.parse(p))
            .collect::<Result<_, _>>()?;
        cranix_sbom::collect(&ev.store, &drv_paths, &roots, &meta, &opts)?
    };
    // Vendored dependencies name the crates and modules of a package;
    // fetch those that are missing and read them.
    if fetch_deps {
        let vendor = cranix_sbom::missing_vendor_drvs(&ev.store, &sbom);
        if !vendor.is_empty() {
            // One that fails does not keep the others from their lists.
            let mut keep = crate::build_options(cli);
            keep.own_results = true;
            keep.keep_going = true;
            if let Err(e) = flake_cmd::realise_opt(&ev, cli, &vendor, true, keep) {
                if cranix_store::interrupt::is_pending()
                    || e.contains(cranix_store::interrupt::MESSAGE)
                {
                    return Err(e);
                }
                cranix_store::failure::clear();
                cranix_fetchers::warn(format!("cannot fetch all vendored dependencies: {e}"));
            }
            sbom = if build_time {
                cranix_sbom::collect_build_time(&ev.store, &drv_paths, &meta, &opts)?
            } else {
                let roots: Vec<StorePath> = flake_cmd::realise(&ev, cli, &drvs)?
                    .iter()
                    .map(|p| ev.store.dir.parse(p))
                    .collect::<Result<_, _>>()?;
                cranix_sbom::collect(&ev.store, &drv_paths, &roots, &meta, &opts)?
            };
        }
    }
    if let Some(first) = sbom.unresolved.first() {
        cranix_fetchers::warn(format!(
            "the SBOM has no component for what the store has no derivation of, such as '{first}'; paths: {}",
            sbom.unresolved.len()
        ));
    }
    for m in &merge {
        let text =
            std::fs::read_to_string(m).map_err(|e| format!("reading '{}': {e}", m.display()))?;
        let doc: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| format!("parsing '{}': {e}", m.display()))?;
        cyclonedx::merge(&mut sbom, &doc).map_err(|e| format!("merging '{}': {e}", m.display()))?;
    }
    let now = || source_date_epoch().unwrap_or_else(crate::vuln_cmd::now);
    if let Some(f) = vex {
        let vex = Out {
            format: out.format,
            file: Some(f),
            sources: Vec::new(),
        };
        write_json(&bsi::patches_vex(&sbom, now()), &vex)?;
    }
    if creator.is_some() {
        let lost = bsi::lost_cves(&sbom);
        for (partial, hint) in [
            (false, "--write-vex has them"),
            (true, "the patches are partial, so assess them"),
        ] {
            let of = lost.iter().filter(|(_, p)| **p == partial);
            let of: Vec<&str> = of.map(|(c, _)| c.as_str()).collect();
            if !of.is_empty() {
                cranix_fetchers::warn(format!(
                    "the profile leaves out that patches of merged documents fix {}, which scans will report; {hint}",
                    of.join(", ")
                ));
            }
        }
    }
    match creator {
        Some(c) => write_cyclonedx(bsi::document(&ev.store, &sbom, &c, now())?, &out),
        None => write(&sbom, &out),
    }
}

/// The options for flakes among `args`, such as `--impure`, which count for
/// the other installables of a command as well.
pub(crate) fn flake_args(args: &[String]) -> Result<Vec<String>, String> {
    let mut others = args.to_vec();
    flake_cmd::take_flake_flags(&mut others)?;
    let mut others = others.iter().peekable();
    let is_option = |a: &&String| others.next_if_eq(a).is_none();
    Ok(args.iter().filter(is_option).cloned().collect())
}

/// What the arguments of a command that name a package stand for.
pub(crate) struct Evaluated {
    pub ev: std::rc::Rc<Eval>,
    /// The derivations with the output each names.
    pub drvs: Vec<(StorePath, String)>,
    pub meta: HashMap<StorePath, Meta>,
}

/// Evaluates a file, an expression or an installable. A NixOS configuration
/// stands for its system, and its packages carry the metadata.
pub(crate) fn evaluate(
    cli: &Cli,
    command: &str,
    usage: &str,
    mut args: Vec<String>,
) -> Result<Evaluated, String> {
    let flags = flake_cmd::take_flake_flags(&mut args)?;
    let t = parse_target(&args, &[])?;
    if let Some(f) = t.flags.iter().next() {
        return Err(format!("{command}: unknown flag '{f}'\n{usage}"));
    }
    let installable = t
        .file
        .clone()
        .filter(|f| t.expr.is_none() && flake_cmd::is_installable(f));
    let ev = match &installable {
        Some(_) => flake_cmd::new_eval(cli, flags.impure)?,
        None => new_eval(cli)?,
    };
    let value = match &installable {
        Some(spec) => flake_cmd::eval_installable(&ev, cli, &flags, spec, flake_cmd::Kind::Build)
            .map(|s| s.value),
        None => eval_target(&ev, cli, &t),
    }
    .map_err(|e| render_error(&ev, cli, &e))?;
    let system = nixos_parts(&ev, &value).map(|(top, _)| top);
    let mut drvs = Vec::new();
    collect_drvs(&ev, cli, system.as_ref().unwrap_or(&value), &mut drvs)
        .map_err(|e| render_error(&ev, cli, &e))?;
    if drvs.is_empty() {
        return Err(format!("{command}: the expression names no derivation"));
    }
    let meta = package_meta(&ev, &value);
    Ok(Evaluated { ev, drvs, meta })
}

fn attr(ev: &Eval, v: &Value, path: &[&str]) -> Option<Value> {
    let mut v = v.clone();
    for k in path {
        let a = match ev.force(&v).ok()? {
            Value::Attrs(a) => a,
            _ => return None,
        };
        v = a.get(&Sym::new(k))?.clone();
    }
    ev.force(&v).ok()
}

/// For a NixOS configuration (`config.system.build.toplevel`): the
/// toplevel and the package lists whose metadata the toplevel lacks.
pub(crate) fn nixos_parts(ev: &Eval, v: &Value) -> Option<(Value, Vec<Value>)> {
    let top = attr(ev, v, &["config", "system", "build", "toplevel"])?;
    let mut extra = Vec::new();
    for p in [
        &["config", "environment", "systemPackages"][..],
        &["config", "systemd", "packages"],
        &["config", "services", "udev", "packages"],
        &["config", "boot", "kernelPackages", "kernel"],
        &["config", "hardware", "firmware"],
    ] {
        if let Some(x) = attr(ev, v, p) {
            extra.push(x);
        }
    }
    Some((top, extra))
}

/// Collects `meta` of the derivations reachable from a value through the
/// attributes that hold build inputs. Evaluation errors only end the walk
/// of the value that raised them.
struct Walker<'a> {
    ev: &'a Eval,
    meta: &'a mut HashMap<StorePath, Meta>,
    seen: BTreeSet<StorePath>,
}

const INPUT_ATTRS: &[&str] = &[
    "buildInputs",
    "nativeBuildInputs",
    "propagatedBuildInputs",
    "propagatedNativeBuildInputs",
    "depsBuildBuild",
    "depsBuildTarget",
    "depsHostHost",
    "depsTargetTarget",
    "dependencies",
    "build-system",
    "paths",
    "pkgs",
    "all",
];

impl Walker<'_> {
    fn walk(&mut self, v: &Value, depth: usize) {
        if depth > 48 {
            return;
        }
        let Ok(v) = self.ev.force(v) else { return };
        match &v {
            Value::List(l) => {
                for x in l.iter() {
                    self.walk(&x.get(), depth + 1);
                }
            }
            Value::Attrs(a) => {
                if !matches!(self.ev.is_derivation(a), Ok(true)) {
                    return;
                }
                let Some(drv) = a
                    .get_str("drvPath")
                    .and_then(|d| self.ev.force_str(&d).ok())
                else {
                    return;
                };
                let Ok(drv) = self.ev.store.dir.parse(&drv.s) else {
                    return;
                };
                if !self.seen.insert(drv.clone()) {
                    return;
                }
                if let Some(m) = a.get_str("meta") {
                    let m = self.meta_of(&m);
                    self.meta.insert(drv, m);
                }
                for k in INPUT_ATTRS {
                    if let Some(x) = a.get_str(k) {
                        self.walk(&x, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    fn str_of(&self, v: &Value) -> Option<String> {
        match self.ev.force(v).ok()? {
            Value::Str(s) => Some(s.s.to_string()),
            _ => None,
        }
    }

    fn license(&self, v: &Value) -> Option<License> {
        match self.ev.force(v).ok()? {
            Value::Str(s) => Some(License::Name(s.s.to_string())),
            Value::Attrs(a) => match a.get_str("spdxId").and_then(|x| self.str_of(&x)) {
                Some(id) => Some(License::Id(id)),
                None => a
                    .get_str("fullName")
                    .or(a.get_str("shortName"))
                    .and_then(|x| self.str_of(&x))
                    .map(License::Name),
            },
            _ => None,
        }
    }

    fn meta_of(&self, m: &Value) -> Meta {
        let mut out = Meta::default();
        let Ok(Value::Attrs(m)) = self.ev.force(m) else {
            return out;
        };
        if let Some(l) = m.get_str("license") {
            match self.ev.force(&l) {
                Ok(Value::List(ls)) => {
                    out.licenses = ls.iter().filter_map(|x| self.license(&x.get())).collect()
                }
                Ok(_) => out.licenses = self.license(&l).into_iter().collect(),
                Err(_) => {}
            }
        }
        out.licenses.sort();
        out.licenses.dedup();
        out.description = m.get_str("description").and_then(|x| self.str_of(&x));
        out.homepage = m
            .get_str("homepage")
            .and_then(|x| match self.ev.force(&x).ok()? {
                Value::List(l) => l.first().and_then(|y| self.str_of(&y.get())),
                _ => self.str_of(&x),
            });
        out.cpe = m
            .get_str("identifiers")
            .and_then(|i| match self.ev.force(&i).ok()? {
                Value::Attrs(a) => a.get_str("cpe").and_then(|x| self.str_of(&x)),
                _ => None,
            });
        out
    }
}

/// The `meta` of the packages reachable from `value`, a NixOS
/// configuration included, by derivation path.
pub fn package_meta(ev: &Eval, value: &Value) -> HashMap<StorePath, Meta> {
    let (target, extra) = nixos_parts(ev, value).unwrap_or((value.clone(), Vec::new()));
    let mut meta = HashMap::new();
    let mut walker = Walker {
        ev,
        meta: &mut meta,
        seen: BTreeSet::new(),
    };
    walker.walk(&target, 0);
    for v in &extra {
        walker.walk(v, 0);
    }
    meta
}
