//! `cra`: keeps the evidence of a release for the technical documentation
//! that the EU Cyber Resilience Act asks for, watches the kept releases for
//! new vulnerabilities, and drafts the notifications about one that is
//! actively exploited.
//!
//! `release` and `watch` exit with 2 when there is a finding that
//! `--fail-on` names, and all with 3 when the vulnerability database is
//! missing, broken or older than `--max-db-age`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use cranix_core::StorePath;
use cranix_core::signing::{PublicKey, SignerRef};
use cranix_sbom::advisory;
use cranix_sbom::affected::{self, Evidence};
use cranix_sbom::artifact::{self, Artifact, Digest, Objects, unlisted_boot_parts};
use cranix_sbom::cra::{self, Case, Effect, News, Release, parts};
use cranix_sbom::diff::{Diff, Side};
use cranix_sbom::dsse;
use cranix_sbom::record::{self, Event, Log, Named, Record};
use cranix_sbom::spdx::rfc3339;
use cranix_sbom::vuln::{self, Db, Finding, Statement, Target, Threshold};
use cranix_store::binary_cache::read_signers;
use cranix_store::substitute::trusted_keys;
use serde_json::{Value, json};

use crate::sbom_cmd::Evaluated;
use crate::vuln_cmd::{self, Outcome, Scanner, describe, exit, now};
use crate::{Cli, compiled_cmd, flake_cmd, provenance_cmd, sbom_cmd, source_archive_cmd};

const USAGE: &str = "usage: cranix cra release [FILE | --expr E | INSTALLABLE] [-A ATTR] -o DIR [--product NAME] [--product-version V]
                          [--support-until DATE] [--vex FILE]... [--sources FILE|DIR]... [--source-archive] [--sign]
                          [--artifact FILE|INSTALLABLE]... [--part FILE|INSTALLABLE]... [--merge DOC]...
                          [--scan-binaries] [--scan-sources] [--profile bsi --creator EMAIL|URL]
                          [--db DIR] [--fail-on LEVEL] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra watch DIR [--vex FILE]... [--all] [--dry-run] [--report FILE]
                          [--db DIR] [--fail-on LEVEL] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra report CVE DIR [--aware TIME] [--fix-available TIME] [--vex FILE]... [--json] [-o FILE]
                          [--db DIR] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra diff OLD-RELEASE-DIR NEW-RELEASE-DIR [--vex FILE]... [--json] [-o FILE]
                          [--db DIR] [--fail-on LEVEL] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra advisory CVE... DIR --publisher FILE [--revise FILE] [--final] [--id ID] [--summary TEXT] [-o FILE|DIR]
                          [--vex FILE]... [--db DIR] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra find FILE DIR
       cranix cra record CVE DIR aware|fix-available [--at TIME] [--note TEXT] [--release DIR]...
       cranix cra record CVE DIR decided --notify yes|no --by NAME --reason TEXT [--at TIME] [--note TEXT] [--release DIR]...
       cranix cra record CVE DIR submitted --notification early-warning|notification|final-report --reference TEXT
                          [--file FILE]... [--at TIME] [--note TEXT] [--release DIR]...
       cranix cra verify RELEASE-DIR|DIR... [--artifact FILE]... [--public-key KEY]...";

/// The file in the directory of the releases with what `watch` has seen.
const STATE: &str = "watch.json";

pub fn cmd_cra(cli: &Cli, args: &[String]) -> Result<(), String> {
    match args.split_first() {
        Some((c, rest)) if c == "release" => release(cli, rest),
        Some((c, rest)) if c == "watch" => watch(cli, rest),
        Some((c, rest)) if c == "report" => report(cli, rest),
        Some((c, rest)) if c == "diff" => diff(cli, rest),
        Some((c, rest)) if c == "find" => find(rest),
        Some((c, rest)) if c == "advisory" => advisory(cli, rest),
        Some((c, rest)) if c == "record" => record(cli, rest),
        Some((c, rest)) if c == "verify" => verify(cli, rest),
        _ => Err(USAGE.into()),
    }
}

/// The options that the scans have in common.
struct Common {
    db_dir: PathBuf,
    vex: Vec<PathBuf>,
    fail_on: Threshold,
    max_age: Option<i64>,
    fetch_fixes: bool,
}

impl Common {
    /// Takes the common options out of `args`.
    fn take(args: &[String]) -> Result<(Common, Vec<String>), String> {
        let mut c = Common {
            db_dir: vuln_cmd::default_db(),
            vex: Vec::new(),
            fail_on: Threshold::parse("any")?,
            max_age: None,
            fetch_fixes: false,
        };
        let mut rest = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--db" => c.db_dir = value(&mut it, a)?.into(),
                "--vex" => c.vex.push(value(&mut it, a)?.into()),
                "--fail-on" => c.fail_on = Threshold::parse(&value(&mut it, a)?)?,
                "--max-db-age" => {
                    let v = value(&mut it, a)?;
                    let age = vuln_cmd::parse_duration(&v);
                    c.max_age = Some(age.ok_or_else(|| {
                        format!("invalid --max-db-age '{v}'; use for example 7d or 12h")
                    })?);
                }
                "--fetch-fixes" => c.fetch_fixes = true,
                _ => rest.push(a.clone()),
            }
        }
        Ok((c, rest))
    }

    fn open(&self) -> Db {
        let db = vuln_cmd::open_db(&self.db_dir, self.max_age, self.fail_on.exploited)
            .unwrap_or_else(|e| exit(3, &e));
        if !db.has_kev {
            eprintln!(
                "warning: the vulnerability database does not know which vulnerabilities are exploited; run 'cranix vuln-db update'"
            );
        }
        db
    }

    fn scanner<'a>(&'a self, cli: &Cli, db: &'a Db) -> Scanner<'a> {
        Scanner {
            db,
            dir: &self.db_dir,
            http: self.fetch_fixes.then(|| vuln_cmd::fixes_client(cli)),
        }
    }

    fn statements(&self) -> Result<Vec<Statement>, String> {
        let mut out = Vec::new();
        for f in &self.vex {
            out.extend(read_vex(&read(f)?, f)?);
        }
        Ok(out)
    }

    fn fails(&self, f: &Finding) -> bool {
        f.status.is_none() && self.fail_on.fails(f.severity, f.exploited.is_some())
    }
}

fn value<'a>(it: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, String> {
    let v = it.next().cloned();
    v.ok_or_else(|| format!("{flag} requires an argument\n{USAGE}"))
}

fn time(flag: &str, v: &str) -> Result<i64, String> {
    cra::parse_time(v).ok_or_else(|| {
        format!("{flag}: '{v}' is no time; use for example 2026-12-30 or 2026-12-30T14:05:00+01:00")
    })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("reading '{}': {e}", path.display()))
}

fn write(path: &Path, data: &str) -> Result<(), String> {
    std::fs::write(path, data).map_err(|e| format!("writing '{}': {e}", path.display()))
}

fn parse(data: &[u8], path: &Path) -> Result<Value, String> {
    serde_json::from_slice(data).map_err(|e| format!("parsing '{}': {e}", path.display()))
}

fn read_vex(data: &[u8], path: &Path) -> Result<Vec<Statement>, String> {
    vuln::read_vex(&parse(data, path)?).map_err(|e| format!("'{}': {e}", path.display()))
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

// ---- release ----

/// What `release` was asked for besides the scan.
#[derive(Default)]
struct Wanted {
    product: Option<String>,
    version: Option<String>,
    support_until: Option<String>,
    sources: Vec<PathBuf>,
    source_archive: bool,
    /// The arguments that name the package.
    package: Vec<String>,
    /// The options of `sbom`.
    scans: Vec<String>,
    /// What is shipped: files, and installables that make some.
    artifacts: Vec<String>,
    /// Parts of the product that the package does not refer to.
    parts: Vec<String>,
}

/// The start of the names of directories that are not complete yet.
const UNFINISHED: &str = ".release-";

/// Removes a directory that was not completed. It is locked meanwhile.
struct Unfinished(PathBuf, #[allow(dead_code)] std::fs::File);

impl Unfinished {
    fn new(top: &Path) -> std::io::Result<Unfinished> {
        let dir = top.join(format!("{UNFINISHED}{}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let file = std::fs::File::open(&dir)?;
        // Some network file systems have no locks.
        let _ = file.try_lock();
        Ok(Unfinished(dir, file))
    }

    /// Removes the directories in `top` of releases that were killed: they
    /// are a day old, and nobody has them locked.
    fn remove_leftovers(top: &Path) {
        for e in std::fs::read_dir(top).into_iter().flatten().flatten() {
            let name = e.file_name();
            let pid = name.to_str().and_then(|n| n.strip_prefix(UNFINISHED));
            let is_ours = pid.is_some_and(|p| p.parse::<u32>().is_ok());
            if !is_ours || !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            // Another release may complete or remove it meanwhile.
            let Ok(file) = std::fs::File::open(e.path()) else {
                continue;
            };
            let age = file.metadata().and_then(|m| m.modified()).ok();
            let age = age.and_then(|t| t.elapsed().ok()).unwrap_or_default();
            if age > std::time::Duration::from_secs(86400)
                && file.try_lock().is_ok()
                && let Err(err) = std::fs::remove_dir_all(e.path())
                && err.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("warning: removing '{}': {err}", e.path().display());
            }
        }
    }
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Writes what is at or below `path` to the disk.
fn sync(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        for e in std::fs::read_dir(path)? {
            sync(&e?.path())?;
        }
    }
    std::fs::File::open(path)?.sync_all()
}

fn release(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (common, args) = Common::take(args)?;
    let mut w = Wanted::default();
    let (mut top, mut sign) = (None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--output" => top = Some(PathBuf::from(value(&mut it, a)?)),
            "--product" => w.product = Some(value(&mut it, a)?),
            "--product-version" => w.version = Some(value(&mut it, a)?),
            "--support-until" => {
                let v = value(&mut it, a)?;
                w.support_until = Some(rfc3339(time(a, &v)?)[..10].to_string());
            }
            "--sources" => w.sources.push(value(&mut it, a)?.into()),
            "--source-archive" => w.source_archive = true,
            "--sign" => sign = true,
            "--scan-binaries" | "--scan-sources" => w.scans.push(a.clone()),
            "--artifact" => w.artifacts.push(value(&mut it, a)?),
            "--part" => w.parts.push(value(&mut it, a)?),
            "--merge" | "--profile" | "--creator" => {
                w.scans.extend([a.clone(), value(&mut it, a)?])
            }
            _ => w.package.push(a.clone()),
        }
    }
    let top = top.ok_or_else(|| format!("cra release needs -o\n{USAGE}"))?;
    let keys = match sign {
        true => signers(cli, "cra release")?,
        false => Vec::new(),
    };
    let db = common.open();
    let err = |p: &Path, e: std::io::Error| format!("creating '{}': {e}", p.display());
    std::fs::create_dir_all(&top).map_err(|e| err(&top, e))?;
    Unfinished::remove_leftovers(&top);
    let tmp = Unfinished::new(&top).map_err(|e| err(&top, e))?;
    let (predicate, outcome) = collect(cli, &common, &db, &w, &tmp.0)?;
    let failing: Vec<&Finding> = outcome
        .findings
        .iter()
        .filter(|f| common.fails(f))
        .collect();
    if !failing.is_empty() {
        for f in &failing {
            println!("{}", describe(f));
        }
        let n = failing.len();
        drop(tmp);
        exit(
            2,
            &format!(
                "nothing was released: {n} findings need an assessment; give it with --vex, or change --fail-on"
            ),
        );
    }
    let text = |k: &str| predicate[k].as_str().unwrap_or_default().to_string();
    let (product, version) = (text("product"), text("productVersion"));
    let name = format!("{product}-{version}");
    if product.is_empty()
        || version.is_empty()
        || name.starts_with('.')
        || name.contains(['/', '\0'])
    {
        return Err(format!(
            "cra release: '{name}' cannot name a release; give --product and --product-version"
        ));
    }
    let manifest = cra::manifest(&tmp.0, predicate)?;
    write(&tmp.0.join(cra::MANIFEST), &pretty(&manifest))?;
    if !keys.is_empty() {
        let payload = manifest.to_string();
        let e = dsse::sign(dsse::IN_TOTO_PAYLOAD_TYPE, payload.as_bytes(), &keys)?;
        write(&tmp.0.join(cra::ENVELOPE), &format!("{e}\n"))?;
    }
    // A directory that is there has at least a manifest, so that the rename
    // fails.
    let dir = top.join(&name);
    if dir.exists() {
        return Err(format!(
            "'{}' is there already; a release is kept as it was",
            dir.display()
        ));
    }
    // The release has to be whole when its name is there.
    sync(&tmp.0).map_err(|e| err(&tmp.0, e))?;
    std::fs::rename(&tmp.0, &dir).map_err(|e| err(&dir, e))?;
    std::fs::File::open(&top)
        .and_then(|d| d.sync_all())
        .map_err(|e| err(&top, e))?;
    if keys.is_empty() {
        eprintln!("warning: the release is not signed; --sign does it");
    }
    eprintln!(
        "kept {product} {version} in '{}': {} open findings, {} dismissed since their code was not compiled, {} about other products",
        dir.display(),
        outcome.findings.len(),
        outcome.dismissed_ids(),
        outcome.scan.others.len()
    );
    Ok(())
}

/// Writes the evidence of a release to `dir`, and returns what its manifest
/// says and what the scan found.
fn collect(
    cli: &Cli,
    common: &Common,
    db: &Db,
    w: &Wanted,
    dir: &Path,
) -> Result<(Value, Outcome), String> {
    let to = |flag: &str, file: &str, more: &[String]| {
        let mut args = w.package.clone();
        args.extend([
            flag.to_string(),
            dir.join(file).to_string_lossy().into_owned(),
        ]);
        args.extend_from_slice(more);
        args
    };
    let mut scans = w.scans.clone();
    for i in &w.parts {
        scans.extend(["--part".to_string(), i.clone()]);
    }
    sbom_cmd::cmd_sbom(cli, &to("-o", cra::SBOM, &scans))?;
    provenance_cmd::cmd_provenance(cli, &to("-o", cra::PROVENANCE, &[]))?;
    if w.source_archive {
        source_archive_cmd::cmd_source_archive(cli, &to("--tarball", cra::SOURCES, &[]))?;
    }
    let for_parts = sbom_cmd::flake_args(&w.package)?;
    let mut of_parts = Vec::new();
    for (i, spec) in w.parts.iter().enumerate() {
        let of = |flag: &str, file: String| {
            let to = dir.join(file).to_string_lossy().into_owned();
            [vec![spec.clone(), flag.to_string(), to], for_parts.clone()].concat()
        };
        let parts = dir.join(cra::PARTS);
        std::fs::create_dir_all(&parts)
            .map_err(|e| format!("creating '{}': {e}", parts.display()))?;
        let name = format!("{}/{:02}", cra::PARTS, i + 1);
        provenance_cmd::cmd_provenance(cli, &of("-o", format!("{name}.{}", cra::PROVENANCE)))?;
        of_parts.push(dir.join(format!("{name}.{}", cra::PROVENANCE)));
        if w.source_archive {
            let args = of("--tarball", format!("{name}.{}", cra::SOURCES));
            source_archive_cmd::cmd_source_archive(cli, &args)?;
        }
    }
    let path = dir.join(cra::SBOM);
    let sbom = parse(&read(&path)?, &path)?;
    let targets = vuln::targets(&sbom)?;

    // The documents come from evaluations of their own, and the source may
    // have changed between them.
    let root = &sbom["metadata"]["component"];
    let (mut built, mut derivations) = (BTreeSet::new(), BTreeSet::new());
    let whole = dir.join(cra::PROVENANCE);
    for path in std::iter::once(&whole).chain(&of_parts) {
        for st in serde_json::Deserializer::from_slice(&read(path)?).into_iter::<Value>() {
            let st = st.map_err(|e| format!("parsing '{}': {e}", path.display()))?;
            let drv = &st["predicate"]["buildDefinition"]["externalParameters"]["derivation"];
            let out = st["subject"][0]["name"].as_str().unwrap_or_default();
            // The store may know another derivation of the same output, and the
            // SBOM has no component for a package without a version.
            let listed =
                |t: &Target| *drv == t.bom_ref.as_str() || t.paths.iter().any(|p| p == out);
            let has_component = match *path == whole {
                true => root["bom-ref"] != "root",
                false => {
                    let name = out.as_bytes();
                    name.windows(2)
                        .any(|w| w[0] == b'-' && w[1].is_ascii_digit())
                }
            };
            if has_component && !targets.iter().any(listed) {
                return Err(format!(
                    "cra release: '{out}' changed while its documents were made"
                ));
            }
            if *path == whole {
                built.insert(out.to_string());
                derivations.extend(drv.as_str().map(str::to_string));
            }
        }
    }

    let sources = match w.sources.is_empty() {
        true => compiled_cmd::record_dirs(cli)?,
        false => w.sources.clone(),
    };
    let (mut evidence, mut lines) = (Vec::new(), String::new());
    for (e, st) in vuln_cmd::read_evidence(&sources, &targets)? {
        // The output may have come from a cache after a build here gave
        // another one.
        if !compiled_cmd::is_about_store(cli, &st)? {
            eprintln!(
                "warning: the store has other outputs than the build of {} that was recorded, which is left out",
                st["predicate"]["derivation"]
            );
            continue;
        }
        lines.push_str(&format!("{st}\n"));
        evidence.push(e);
    }
    if !lines.is_empty() {
        write(&dir.join(cra::COMPILED), &lines)?;
    }

    let mut statements = Vec::new();
    for (i, f) in common.vex.iter().enumerate() {
        let data = read(f)?;
        statements.extend(read_vex(&data, f)?);
        let vex = dir.join(cra::VEX);
        let to = vex.join(format!("{:02}.json", i + 1));
        std::fs::create_dir_all(&vex)
            .and_then(|()| std::fs::write(&to, data))
            .map_err(|e| format!("writing '{}': {e}", to.display()))?;
    }
    let listed = |drv: &str| {
        let of = targets.iter().find(|t| t.bom_ref == drv);
        derivations.contains(drv) || of.is_some()
    };
    let assessed = |name: &str| {
        let products = statements.iter().flat_map(|s| &s.products);
        products
            .filter_map(|p| vuln::parse_purl(p))
            .any(|p| p.1 == name)
    };
    let mut artifacts = Vec::new();
    for a in &w.artifacts {
        artifacts.extend(shipped(
            cli,
            a,
            &for_parts,
            &derivations,
            &listed,
            &assessed,
        )?);
    }
    let scanner = common.scanner(cli, db);
    let o = scanner
        .run(&targets, &statements, &evidence)
        .unwrap_or_else(|e| {
            let _ = std::fs::remove_dir_all(dir);
            exit(3, &e)
        });
    write(&dir.join(cra::SCAN), &scanner.report(&o))?;
    if !o.dismissed.is_empty() {
        let vex = affected::vex(&o.dismissed, &targets, now());
        write(&dir.join(cra::NOT_COMPILED), &pretty(&vex))?;
    }

    let name = |given: &Option<String>, k: &str| {
        let given = given.clone();
        given
            .or_else(|| root[k].as_str().map(str::to_string))
            .unwrap_or_default()
    };
    let predicate = json!({
        "version": cra::VERSION,
        "product": name(&w.product, "name"),
        "productVersion": name(&w.version, "version"),
        "released": rfc3339(now()),
        "supportUntil": w.support_until,
        "component": root["bom-ref"],
        "outputs": built,
        "artifacts": artifacts.iter().map(Artifact::json).collect::<Vec<_>>(),
        "recordedBuilds": evidence.len(),
        "components": targets.len(),
        "database": rfc3339(db.updated),
        "findings": o.findings.iter().map(|f| json!({
            "id": f.id,
            "severity": f.severity.name(),
            "exploited": f.exploited.is_some(),
            "status": f.status.as_deref().unwrap_or("unassessed"),
            "components": parts(f),
        })).collect::<Vec<_>>(),
    });
    Ok((predicate, o))
}

/// The files that `spec` names: itself, or those of the outputs of an
/// installable, which has to be built from one of the `released`
/// derivations.
fn shipped(
    cli: &Cli,
    spec: &str,
    flake_args: &[String],
    released: &BTreeSet<String>,
    listed: &dyn Fn(&str) -> bool,
    assessed: &dyn Fn(&str) -> bool,
) -> Result<Vec<Artifact>, String> {
    let path = Path::new(spec);
    if !flake_cmd::is_installable(spec) && path.is_file() && !spec.ends_with(".nix") {
        let name = path.file_name().unwrap_or_default();
        return Ok(vec![Artifact {
            name: name.to_string_lossy().into_owned(),
            digest: Digest::of(path)?,
            derivation: None,
        }]);
    }
    let args = [vec![spec.to_string()], flake_args.to_vec()].concat();
    let Evaluated { ev, drvs, .. } = sbom_cmd::evaluate(cli, "cra release", USAGE, args)?;
    let store = &ev.store;
    let mut out = Vec::new();
    for (drv, output) in drvs {
        let key = store.dir.print(&drv);
        let graph = cranix_sbom::release::graph(store, std::slice::from_ref(&drv))?;
        if !graph.keys().any(|d| released.contains(&store.dir.print(d))) {
            return Err(format!(
                "cra release: '{spec}' is not built from what is released: {key} does not need it"
            ));
        }
        let is_listed = |d: &StorePath| listed(&store.dir.print(d));
        for d in unlisted_boot_parts(&graph, std::slice::from_ref(&drv), &is_listed) {
            let (name, version) = cranix_sbom::name_version(&graph[&d]);
            if !assessed(&name) {
                eprintln!(
                    "warning: '{spec}' takes in {name} {}, which is not in the SBOM; --part adds it",
                    version.unwrap_or_default()
                );
            }
        }
        for made in flake_cmd::realise(&ev, cli, &[(drv.clone(), output)])? {
            let path = store.dir.parse(&made)?;
            let objects = Objects {
                dir: Path::new(store.dir.as_str()),
                find: &|name| object(store, cli.remote.is_some(), name),
            };
            let mut files = artifact::files(&objects, &made)?;
            if files.is_empty() {
                return Err(format!("cra release: '{made}' has no files to ship"));
            }
            for (name, file) in files.drain(..) {
                let name = match name.is_empty() {
                    true => path.name().to_string(),
                    false => name,
                };
                out.push(Artifact {
                    name,
                    digest: Digest::of(&file)?,
                    derivation: Some(key.clone()),
                });
            }
        }
    }
    Ok(out)
}

/// Where the store object `name` can be read. With a daemon, which made the
/// outputs and tells of their builds, its copy counts before one in `store`.
/// What a failed build left is not registered, and does not count.
fn object(store: &cranix_store::Store, has_daemon: bool, name: &str) -> Option<PathBuf> {
    let path = StorePath::from_base_name(name).ok()?;
    let own = || store.is_valid(&path).then(|| store.real_path(&path));
    let host = || {
        let there = Path::new(store.dir.as_str()).join(name);
        (store.shares_host() && there.symlink_metadata().is_ok()).then_some(there)
    };
    match has_daemon {
        true => host().or_else(own),
        false => own().or_else(host),
    }
}

// ---- kept releases ----

/// The releases in `top`, the oldest first.
fn releases(top: &Path) -> Result<Vec<Release>, String> {
    let err = |e: std::io::Error| format!("reading '{}': {e}", top.display());
    let mut out = Vec::new();
    for e in std::fs::read_dir(top).map_err(err)? {
        let name = e.map_err(err)?.file_name().to_string_lossy().into_owned();
        let file = top.join(&name).join(cra::MANIFEST);
        // Such a name has one that is being made.
        if name.starts_with('.') || name == record::DIR || !top.join(&name).is_dir() {
            continue;
        }
        if !file.exists() {
            eprintln!(
                "warning: '{}' has no {} and is left out",
                top.join(&name).display(),
                cra::MANIFEST
            );
            continue;
        }
        let data = read(&file)?;
        out.push(Release::parse(&name, &data).map_err(|e| format!("'{}': {e}", file.display()))?);
    }
    if out.is_empty() {
        return Err(format!("'{}' has no releases", top.display()));
    }
    out.sort_by(|a, b| (a.released, &a.dir).cmp(&(b.released, &b.dir)));
    Ok(out)
}

/// A kept release after its scan.
struct Scanned {
    /// The `bom-ref` of the product.
    root: String,
    targets: Vec<Target>,
    statements: Vec<Statement>,
    outcome: Outcome,
}

impl Scanned {
    fn side(self, release: &Release) -> Side<'_> {
        Side {
            release,
            root: self.root,
            targets: self.targets,
            statements: self.statements,
            findings: self.outcome.findings,
            found: self.outcome.found,
            assessed: self.outcome.assessed,
            dismissed: self.outcome.dismissed,
            scan: self.outcome.scan,
        }
    }
}

/// Scans a kept release with the evidence and assessments that it has, and
/// with `more` assessments, which count more.
fn scan(scanner: &Scanner, top: &Path, r: &Release, more: &[Statement]) -> Result<Scanned, String> {
    let dir = top.join(&r.dir);
    let path = dir.join(cra::SBOM);
    let sbom = parse(&r.read(&dir, cra::SBOM)?, &path)?;
    let targets = vuln::targets(&sbom)?;
    let mut statements = Vec::new();
    for f in r.below(&format!("{}/", cra::VEX)) {
        statements.extend(read_vex(&r.read(&dir, f)?, &dir.join(f))?);
    }
    statements.extend_from_slice(more);
    let mut evidence = Vec::new();
    if r.has(cra::COMPILED) {
        let text = r.read(&dir, cra::COMPILED)?;
        for st in serde_json::Deserializer::from_slice(&text).into_iter::<Value>() {
            let st =
                st.map_err(|e| format!("parsing '{}': {e}", dir.join(cra::COMPILED).display()))?;
            evidence.push(Evidence::read(&st)?);
        }
    }
    let o = scanner
        .run(&targets, &statements, &evidence)
        .unwrap_or_else(|e| exit(3, &e));
    let root = &sbom["metadata"]["component"]["bom-ref"];
    Ok(Scanned {
        root: root.as_str().unwrap_or_default().to_string(),
        targets,
        statements,
        outcome: o,
    })
}

fn watch(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (common, args) = Common::take(args)?;
    let (mut top, mut report) = (None, None);
    let (mut all, mut dry) = (false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--all" => all = true,
            "--dry-run" => dry = true,
            "--report" => report = Some(PathBuf::from(value(&mut it, a)?)),
            f if f.starts_with('-') => {
                return Err(format!("cra watch: unknown flag '{f}'\n{USAGE}"));
            }
            _ if top.is_none() => top = Some(PathBuf::from(a)),
            _ => return Err(format!("cra watch takes one directory\n{USAGE}")),
        }
    }
    let top =
        top.ok_or_else(|| format!("cra watch needs the directory of the releases\n{USAGE}"))?;
    let releases = releases(&top)?;
    let file = top.join(STATE);
    let mut state = match file.exists() {
        true => cra::read_state(&parse(&read(&file)?, &file)?)
            .map_err(|e| format!("'{}': {e}", file.display()))?,
        false => cra::State::new(),
    };
    let db = common.open();
    let scanner = common.scanner(cli, &db);
    let more = common.statements()?;
    let mut out: BTreeMap<(News, String), Vec<(&Release, Finding)>> = BTreeMap::new();
    let (mut open, mut skipped) = (0, Vec::new());
    for r in &releases {
        let mut o = scan(&scanner, &top, r, &more)?.outcome;
        cra::note_closed(&mut state, r, &o.findings);
        // The duty to report an exploited vulnerability does not name the
        // support period.
        if !all && !r.supported(now()) {
            skipped.push(format!("{} {}", r.product, r.version));
            o.findings.retain(|f| f.exploited.is_some());
        }
        open += o.findings.len();
        for f in o.findings {
            if let Some(n) = cra::news(&mut state, r, &f, now()) {
                out.entry((n, f.id.clone())).or_default().push((r, f));
            }
        }
    }
    let mut failing = 0;
    for ((news, id), hits) in &out {
        let f = &hits[0].1;
        println!("{}: {}", news.name(), describe(f));
        for (r, f) in hits {
            let parts: BTreeSet<String> = parts(f);
            println!(
                "  {} {}: {}",
                r.product,
                r.version,
                parts.into_iter().collect::<Vec<_>>().join(", ")
            );
        }
        if f.exploited.is_some() {
            println!(
                "  'cranix cra report {id} {}' drafts the notifications",
                top.display()
            );
        }
        // An assessment as affected does not answer an exploitation.
        let fails = |(_, f): &(&Release, Finding)| f.exploited.is_some() || common.fails(f);
        failing += usize::from(hits.iter().any(fails));
    }
    if !skipped.is_empty() {
        eprintln!(
            "no longer supported, so that only exploited vulnerabilities count: {}",
            skipped.join(", ")
        );
    }
    eprintln!(
        "{} releases, {open} open findings, {} of them news, {failing} failing",
        releases.len(),
        out.len()
    );
    if let Some(p) = report {
        let news: Vec<Value> = out
            .iter()
            .map(|((news, id), hits)| {
                let f = &hits[0].1;
                json!({
                    "id": id,
                    "news": news.id(),
                    "aliases": f.aliases,
                    "summary": f.summary,
                    "severity": f.severity.name(),
                    "score": f.score,
                    "exploited": f.exploited,
                    "releases": hits.iter().map(|(r, f)| json!({
                        "product": r.product,
                        "version": r.version,
                        "components": parts(f),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let doc = json!({ "time": rfc3339(now()), "database": rfc3339(db.updated), "news": news, "notSupported": skipped });
        write(&p, &pretty(&doc))?;
    }
    if !dry {
        let tmp = top.join(format!(".{STATE}.{}", std::process::id()));
        write(&tmp, &pretty(&cra::write_state(&state)))?;
        std::fs::rename(&tmp, &file).map_err(|e| format!("writing '{}': {e}", file.display()))?;
    }
    if failing > 0 {
        exit(2, "");
    }
    Ok(())
}

/// The names of the vulnerability `id`, in upper case. An advisory names the
/// CVEs that it is about, and what is found for them counts as well.
fn names<'a>(id: &str, outcomes: impl Iterator<Item = &'a Outcome>) -> BTreeSet<String> {
    let id = id.to_uppercase();
    let mut out = BTreeSet::from([id.clone()]);
    if id.starts_with("CVE-") {
        return out;
    }
    let mut add = |i: &str, aliases: &[String]| {
        let all: Vec<String> = std::iter::once(i)
            .chain(aliases.iter().map(String::as_str))
            .map(str::to_uppercase)
            .collect();
        if all.contains(&id) {
            out.extend(all);
        }
    };
    for o in outcomes {
        o.findings.iter().for_each(|f| add(&f.id, &f.aliases));
        o.dismissed.iter().for_each(|d| add(&d.id, &d.aliases));
        o.scan.patched.iter().for_each(|p| add(&p.id, &p.aliases));
        o.assessed.iter().for_each(|(i, a)| add(i, a));
    }
    out
}

/// How a vulnerability affects the kept releases.
struct About<'a> {
    /// Its names, in upper case.
    ids: BTreeSet<String>,
    /// The finding in one of the affected releases.
    finding: Option<&'a Finding>,
    effects: Vec<(&'a Release, Effect)>,
}

impl<'a> About<'a> {
    fn new(id: &str, outcomes: &'a [(&'a Release, Outcome)]) -> About<'a> {
        let ids = names(id, outcomes.iter().map(|(_, o)| o));
        let is = |i: &str, aliases: &[String]| is_named(&ids, i, aliases);
        let mut finding: Option<&Finding> = None;
        let mut effects = Vec::new();
        for (r, o) in outcomes {
            let mut components = BTreeSet::new();
            for f in o.findings.iter().filter(|f| is(&f.id, &f.aliases)) {
                components.extend(parts(f));
                // Several advisories can be about it. The CVE itself has more
                // than those that name it as an alias.
                let is_cve = |f: &Finding| f.id.starts_with("CVE-");
                if finding.is_none_or(|k| !is_cve(k) && is_cve(f)) {
                    finding = Some(f);
                }
            }
            let patched = o.scan.patched.iter().find(|p| is(&p.id, &p.aliases));
            let effect = if !components.is_empty() {
                Effect::Affected(components)
            } else if let Some(d) = o.dismissed.iter().find(|d| is(&d.id, &d.aliases)) {
                let files: Vec<&str> = d.not_compiled.iter().map(String::as_str).collect();
                Effect::NotAffected(format!("no compiler read {}", files.join(", ")))
            } else if let Some(p) = patched {
                Effect::NotAffected(format!("{} has the patch {}", p.name, p.patches.join(", ")))
            } else if let Some(c) = o.scan.cleared.iter().find(|c| is(&c.id, &[])) {
                Effect::NotAffected(format!("Linux {} has the fix of {}", c.version, c.fixed))
            } else if o.assessed.iter().any(|(i, a)| is(i, a)) {
                Effect::NotAffected("a person assessed it as not affected or fixed".into())
            } else if let Some(p) = o.scan.others.iter().find(|p| is(&p.id, &[])) {
                Effect::NotAffected(format!(
                    "the scan took it for another product than {} {} ({}); check it",
                    p.name, p.version, p.reason
                ))
            } else {
                Effect::NotFound
            };
            effects.push((*r, effect));
        }
        About {
            ids,
            finding,
            effects,
        }
    }

    fn is(&self, id: &str, aliases: &[String]) -> bool {
        is_named(&self.ids, id, aliases)
    }
}

fn is_named(ids: &BTreeSet<String>, id: &str, aliases: &[String]) -> bool {
    ids.contains(&id.to_uppercase()) || aliases.iter().any(|a| ids.contains(&a.to_uppercase()))
}

/// Records an event about a vulnerability.
fn record(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (common, args) = Common::take(args)?;
    let (mut at, mut note, mut by, mut reason) = (None, None, None, None);
    let (mut notify, mut notification, mut reference) = (None, None, None);
    let (mut files, mut dirs, mut rest) = (Vec::new(), Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--at" => at = Some(time(a, &value(&mut it, a)?)?),
            "--note" => note = Some(value(&mut it, a)?),
            "--by" => by = Some(value(&mut it, a)?),
            "--reason" => reason = Some(value(&mut it, a)?),
            "--notify" => {
                notify = Some(match value(&mut it, a)?.as_str() {
                    "yes" => true,
                    "no" => false,
                    _ => return Err("--notify needs yes or no".into()),
                })
            }
            "--notification" => {
                let n = value(&mut it, a)?;
                if !record::NOTIFICATIONS.contains(&n.as_str()) {
                    let all = record::NOTIFICATIONS.join(", ");
                    return Err(format!("--notification needs one of {all}"));
                }
                notification = Some(n);
            }
            "--reference" => reference = Some(value(&mut it, a)?),
            "--file" => files.push(value(&mut it, a)?),
            "--release" => dirs.push(value(&mut it, a)?),
            f if f.starts_with('-') => {
                return Err(format!("cra record: unknown flag '{f}'\n{USAGE}"));
            }
            _ => rest.push(a),
        }
    }
    let [id, top, event] = rest[..] else {
        return Err(format!(
            "cra record needs a vulnerability, the directory of the releases and an event\n{USAGE}"
        ));
    };
    let needs = |flag: &str| format!("cra record: '{event}' needs {flag}");
    let given: BTreeSet<&str> = [
        ("--by", by.is_some()),
        ("--reason", reason.is_some()),
        ("--notify", notify.is_some()),
        ("--notification", notification.is_some()),
        ("--reference", reference.is_some()),
        ("--file", !files.is_empty()),
    ]
    .into_iter()
    .filter_map(|(f, is)| is.then_some(f))
    .collect();
    let (event, takes) = match event.as_str() {
        "aware" => (Event::Aware, &[][..]),
        "fix-available" => (Event::FixAvailable, &[][..]),
        "decided" => {
            let e = Event::Decided {
                notify: notify.ok_or_else(|| needs("--notify yes|no"))?,
                by: by.ok_or_else(|| needs("--by"))?,
                reason: reason.ok_or_else(|| needs("--reason"))?,
            };
            (e, &["--by", "--reason", "--notify"][..])
        }
        "submitted" => {
            let e = Event::Submitted {
                notification: notification.ok_or_else(|| needs("--notification"))?,
                reference: reference.ok_or_else(|| needs("--reference"))?,
            };
            (e, &["--notification", "--reference", "--file"][..])
        }
        e => {
            return Err(format!(
                "cra record: unknown event '{e}'; use aware, decided, submitted or fix-available"
            ));
        }
    };
    if let Some(f) = given.iter().find(|f| !takes.contains(*f)) {
        return Err(format!("cra record: '{}' takes no {f}", event.name()));
    }
    let (now, top) = (now(), Path::new(top));
    if at.is_some_and(|t| t > now) {
        return Err("cra record: --at is in the future".into());
    }
    let keys = signers(cli, "cra record")?;
    let kept = releases(top)?;
    let named: Vec<&Release> = match dirs.is_empty() {
        false => {
            let mut out = Vec::new();
            for d in &dirs {
                let name = Path::new(d).file_name().unwrap_or_default();
                let r = kept.iter().find(|r| *r.dir == *name);
                out.push(r.ok_or_else(|| format!("'{}' has no release '{d}'", top.display()))?);
            }
            out
        }
        true => {
            let db = common.open();
            let scanner = common.scanner(cli, &db);
            let more = common.statements()?;
            let mut outcomes = Vec::new();
            for r in &kept {
                outcomes.push((r, scan(&scanner, top, r, &more)?.outcome));
            }
            let effects = About::new(id, &outcomes).effects;
            let affected = |(r, e): (&Release, Effect)| {
                matches!(e, Effect::Affected(_)).then_some(r.dir.clone())
            };
            let affected: Vec<String> = effects.into_iter().filter_map(affected).collect();
            if affected.is_empty() {
                return Err(format!(
                    "cra record: the scan finds {id} in none of the releases; name the affected ones with --release"
                ));
            }
            kept.iter().filter(|r| affected.contains(&r.dir)).collect()
        }
    };
    let digest = |f: &String| -> Result<Named, String> {
        let name = Path::new(f).file_name().unwrap_or_default();
        Ok(Named {
            name: name.to_string_lossy().into_owned(),
            sha256: Digest::of(Path::new(f))?.sha256,
        })
    };
    let record = Record {
        number: 0,
        vulnerability: id.to_string(),
        event,
        at: at.unwrap_or(now),
        recorded: now,
        note,
        releases: named
            .iter()
            .map(|r| Named {
                name: format!("{} {}", r.product, r.version),
                sha256: r.digest.clone(),
            })
            .collect(),
        files: files.iter().map(digest).collect::<Result<_, _>>()?,
        previous: None,
    };
    let about: Vec<&str> = record.releases.iter().map(|r| r.name.as_str()).collect();
    let about = about.join(", ");
    let path = Log::add(top, record, &keys)?;
    println!("recorded in '{}' about {about}", path.display());
    Ok(())
}

/// The keys that sign what `command` writes.
fn signers(cli: &Cli, command: &str) -> Result<Vec<SignerRef>, String> {
    let keys = read_signers(
        cli.settings.secret_key_files.iter().map(String::as_str),
        &cli.settings,
    )?;
    match keys.is_empty() {
        true => Err(format!(
            "{command}: signing needs a key in 'secret-key-files'"
        )),
        false => Ok(keys),
    }
}

/// Checks the records in the directory of the releases, and that the
/// releases they name are there.
fn verify_records(
    top: &Path,
    keys: &[PublicKey],
    files: &[(Digest, String)],
) -> Result<(), String> {
    let log = Log::read(top, Some(keys))?;
    if log.records.is_empty() {
        return Err("it has no records".into());
    }
    let kept = releases(top)?;
    for f in files {
        let has = |r: &&Release| r.artifacts.iter().any(|a| a.digest == f.0);
        let of: Vec<&Release> = kept.iter().filter(has).collect();
        if of.is_empty() {
            return Err(format!("'{}' is no file of these releases", f.1));
        }
        // One counts only with its signature.
        let (mut signed, mut failed) = (false, Vec::new());
        for r in of {
            match verify_one(&top.join(&r.dir), keys, std::slice::from_ref(f)) {
                Ok(line) => {
                    signed = true;
                    println!("'{}' is a file of {line}", f.1);
                }
                Err(e) => failed.push(format!("{}, which has '{}': {e}", r.dir, f.1)),
            }
        }
        if !signed {
            return Err(failed.join("\n"));
        }
        for e in failed {
            eprintln!("warning: {e}");
        }
    }
    let named = log.records.iter().flat_map(|r| &r.releases);
    let named: BTreeSet<&str> = named.map(|n| n.sha256.as_str()).collect();
    for k in kept.iter().filter(|k| named.contains(k.digest.as_str())) {
        k.check(&top.join(&k.dir))
            .map_err(|e| format!("{}: {e}", k.dir))?;
    }
    for (r, by) in log.records.iter().zip(&log.signed_by) {
        for n in &r.releases {
            if !kept.iter().any(|k| k.digest == n.sha256) {
                return Err(format!(
                    "record {} is about {}, whose release.json is gone or has changed",
                    r.number, n.name
                ));
            }
        }
        println!(
            "record {} about {}, {}: {} (recorded {}, signed by {})",
            r.number,
            r.vulnerability,
            rfc3339(r.at),
            r.event.text(),
            rfc3339(r.recorded),
            by.join(", ")
        );
    }
    println!(
        "{} records, the last with the SHA-256 digest {}",
        log.records.len(),
        log.last.unwrap_or_default()
    );
    Ok(())
}

fn report(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (common, args) = Common::take(args)?;
    let (mut aware, mut fix_available, mut file, mut as_json) = (None, None, None, false);
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--aware" => aware = Some(time(a, &value(&mut it, a)?)?),
            "--fix-available" => fix_available = Some(time(a, &value(&mut it, a)?)?),
            "--json" => as_json = true,
            "-o" | "--output" => file = Some(PathBuf::from(value(&mut it, a)?)),
            f if f.starts_with('-') => {
                return Err(format!("cra report: unknown flag '{f}'\n{USAGE}"));
            }
            _ => rest.push(a),
        }
    }
    let [id, top] = rest[..] else {
        return Err(format!(
            "cra report needs a vulnerability and the directory of the releases\n{USAGE}"
        ));
    };
    let top = Path::new(top);
    let releases = releases(top)?;
    let db = common.open();
    let scanner = common.scanner(cli, &db);
    let more = common.statements()?;
    let mut outcomes = Vec::new();
    for r in &releases {
        outcomes.push((r, scan(&scanner, top, r, &more)?.outcome));
    }
    let about = About::new(id, &outcomes);
    let log = Log::read(top, None)?;
    let records: Vec<&Record> = log
        .records
        .iter()
        // It may go by the name of an advisory in one and by its CVE here.
        .filter(|r| {
            let of = names(&r.vulnerability, outcomes.iter().map(|(_, o)| o));
            !of.is_disjoint(&about.ids)
        })
        .collect();
    // A later record corrects an earlier one.
    let recorded = |e: Event| records.iter().rev().find(|r| r.event == e).map(|r| r.at);
    for (flag, given, e) in [
        ("--aware", aware, Event::Aware),
        ("--fix-available", fix_available, Event::FixAvailable),
    ] {
        if let (Some(g), Some(r)) = (given, recorded(e))
            && g != r
        {
            eprintln!(
                "warning: {flag} gives another time than the record of {}",
                rfc3339(r)
            );
        }
    }
    let aware = aware.or(recorded(Event::Aware));
    let fix_available = fix_available.or(recorded(Event::FixAvailable));
    // An earlier command may have noted the exploitation.
    let file_seen = top.join(STATE);
    let state = match file_seen.exists() {
        true => cra::read_state(&parse(&read(&file_seen)?, &file_seen)?)
            .map_err(|e| format!("'{}': {e}", file_seen.display()))?,
        false => cra::State::new(),
    };
    let guess = || {
        let noted = state.values().chain(releases.iter().map(|r| &r.findings));
        let noted = noted.flatten().filter(|(i, _)| about.is(i, &[]));
        noted
            .flat_map(|(_, p)| p.values())
            .filter_map(|s| s.exploited)
            .min()
    };
    let guessed = aware.is_none().then(guess).flatten();
    let mut case = Case {
        id: id.as_str(),
        finding: about.finding,
        releases: about.effects,
        records,
        aware: aware.or(guessed),
        fix_available,
        aware_guessed: guessed.is_some(),
        fix_guessed: false,
        knows_exploited: db.has_kev,
        now: now(),
    };
    if case.fix_available.is_none() {
        case.fix_available = case.later().values().flatten().map(|r| r.released).min();
        case.fix_guessed = case.fix_available.is_some();
    }
    let text = match as_json {
        true => pretty(&case.json()),
        false => case.markdown(),
    };
    match &file {
        Some(f) => write(f, &text)?,
        None => print!("{text}"),
    }
    let affected = |(_, e): &&(&Release, Effect)| matches!(e, Effect::Affected(_));
    eprintln!(
        "{id} affects {} of {} kept releases; a person has to check and submit the drafts",
        case.releases.iter().filter(affected).count(),
        case.releases.len()
    );
    Ok(())
}

/// Tells what changed between two releases, by scans of both with the
/// current database.
fn diff(cli: &Cli, args: &[String]) -> Result<(), String> {
    let gate = args.iter().any(|a| a == "--fail-on");
    let (common, args) = Common::take(args)?;
    let (mut as_json, mut file, mut dirs) = (false, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => as_json = true,
            "-o" | "--output" => file = Some(PathBuf::from(value(&mut it, a)?)),
            f if f.starts_with('-') => {
                return Err(format!("cra diff: unknown flag '{f}'\n{USAGE}"));
            }
            _ => dirs.push(Path::new(a)),
        }
    }
    let [old, new] = dirs[..] else {
        return Err(format!(
            "cra diff needs the directories of two releases\n{USAGE}"
        ));
    };
    let kept = |dir: &Path| {
        let file = dir.join(cra::MANIFEST);
        Release::parse("", &read(&file)?).map_err(|e| format!("'{}': {e}", file.display()))
    };
    let (before, after) = (kept(old)?, kept(new)?);
    let db = common.open();
    let scanner = common.scanner(cli, &db);
    let more = common.statements()?;
    let side = |dir: &Path, r| Ok::<_, String>(scan(&scanner, dir, r, &more)?.side(r));
    let (a, b) = (side(old, &before)?, side(new, &after)?);
    let d = Diff::new(&a, &b);
    let text = match as_json {
        true => pretty(&d.json(db.updated)),
        false => d.markdown(db.updated),
    };
    match &file {
        Some(f) => write(f, &text)?,
        None => print!("{text}"),
    }
    let fixed = |e: &&cranix_sbom::diff::Entry| e.why.as_ref().is_some_and(|w| w.is_fixed());
    eprintln!(
        "{} vulnerabilities fixed, {} gone for another reason, {} new, {} open in both",
        d.gone.iter().filter(fixed).count(),
        d.gone.iter().filter(|e| !fixed(e)).count(),
        d.added.len(),
        d.remaining
    );
    if gate && d.added.iter().any(|e| common.fails(e.finding)) {
        exit(2, "");
    }
    Ok(())
}

/// Writes a security advisory for users from the kept releases.
fn advisory(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (common, args) = Common::take(args)?;
    let (mut publisher, mut earlier, mut file) = (None, None, None);
    let (mut id, mut summary, mut last, mut rest) = (None, None, false, Vec::new());
    let object = |f: String| -> Result<Value, String> {
        let path = Path::new(&f);
        parse(&read(path)?, path)
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--publisher" => {
                let f = value(&mut it, a)?;
                let v = advisory::read_publisher(&object(f.clone())?);
                publisher = Some(v.map_err(|e| format!("'{f}': {e}"))?);
            }
            "--revise" => earlier = Some(object(value(&mut it, a)?)?),
            "--id" => id = Some(value(&mut it, a)?),
            "--summary" => summary = Some(value(&mut it, a)?),
            "--final" => last = true,
            "-o" | "--output" => file = Some(PathBuf::from(value(&mut it, a)?)),
            f if f.starts_with('-') => {
                return Err(format!("cra advisory: unknown flag '{f}'\n{USAGE}"));
            }
            _ => rest.push(a),
        }
    }
    let Some((top, ids)) = rest.split_last().filter(|(_, ids)| !ids.is_empty()) else {
        return Err(format!(
            "cra advisory needs a vulnerability and the directory of the releases\n{USAGE}"
        ));
    };
    if publisher.is_none() && earlier.is_none() {
        return Err(format!(
            "cra advisory needs --publisher or --revise\n{USAGE}"
        ));
    }
    let mut names: Vec<String> = Vec::new();
    for i in ids {
        // The identifiers of GitHub have small letters.
        let i = match i.to_uppercase() {
            u if u.starts_with("CVE-") => u,
            _ => i.to_string(),
        };
        if !names.contains(&i) {
            names.push(i);
        }
    }
    let top = Path::new(top);
    let releases = releases(top)?;
    let db = common.open();
    let scanner = common.scanner(cli, &db);
    let more = common.statements()?;
    let mut sides = Vec::new();
    for r in &releases {
        sides.push(scan(&scanner, top, r, &more)?.side(r));
    }
    let (doc, differs) = advisory::document(&advisory::Request {
        ids: &names,
        sides: &sides,
        publisher,
        id,
        summary,
        last,
        earlier,
        now: now(),
    })
    .map_err(|e| format!("cra advisory: {e}"))?;
    for d in &differs {
        eprintln!("warning: unlike the earlier document: {d}");
    }
    for s in &sides {
        let open = s.findings.iter().filter(|f| f.status.is_none());
        for f in open.filter(|f| is_named(&names.iter().cloned().collect(), &f.id, &f.aliases)) {
            eprintln!(
                "warning: nobody assessed {} in {} {}; the advisory has it as affected",
                f.id, s.release.product, s.release.version
            );
        }
    }
    let marks = advisory::marks(&doc);
    if last && !marks.is_empty() {
        return Err(format!(
            "cra advisory: --final needs the texts that a person has to write, at {}",
            marks.join(", ")
        ));
    }
    let text = pretty(&doc);
    let Some(file) = file else {
        print!("{text}");
        return Ok(());
    };
    let file = match file.is_dir() {
        true => file.join(advisory::file_name(&doc)),
        false => file,
    };
    write(&file, &text)?;
    match last {
        true => eprintln!("wrote '{}'", file.display()),
        false => eprintln!(
            "wrote the draft '{}', in which {} texts are for a person to write",
            file.display(),
            marks.len()
        ),
    }
    Ok(())
}

/// Names the releases that have a file.
fn find(args: &[String]) -> Result<(), String> {
    let [file, top] = args else {
        return Err(format!(
            "cra find needs a file and the directory of the releases\n{USAGE}"
        ));
    };
    let want = Digest::of(Path::new(file))?;
    let mut found = 0;
    for r in releases(Path::new(top))? {
        for a in r.artifacts.iter().filter(|a| a.digest == want) {
            println!(
                "{} {}: {} ({})",
                r.product,
                r.version,
                a.name,
                Path::new(top).join(&r.dir).display()
            );
            found += 1;
        }
    }
    match found {
        0 => Err(format!(
            "no release in '{top}' has '{file}', with the SHA-256 digest {}",
            want.sha256
        )),
        _ => Ok(()),
    }
}

fn verify(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut keys: Vec<PublicKey> = trusted_keys(&cli.settings.trusted_public_keys);
    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--artifact" => {
                let f = value(&mut it, a)?;
                files.push((Digest::of(Path::new(&f))?, f));
            }
            "--public-key" => keys.push(provenance_cmd::read_key(&value(&mut it, a)?)?),
            f if f.starts_with('-') => {
                return Err(format!("cra verify: unknown flag '{f}'\n{USAGE}"));
            }
            _ => dirs.push(Path::new(a)),
        }
    }
    if dirs.is_empty() {
        return Err(format!(
            "cra verify needs the directory of a release\n{USAGE}"
        ));
    }
    let mut failed = 0;
    for d in &dirs {
        if !d.join(cra::MANIFEST).exists() && d.join(record::DIR).is_dir() {
            if let Err(e) = verify_records(d, &keys, &files) {
                eprintln!("error: '{}': {e}", d.display());
                failed += 1;
            }
            continue;
        }
        match verify_one(d, &keys, &files) {
            Ok(line) => println!("{line}"),
            Err(e) => {
                eprintln!("error: '{}': {e}", d.display());
                failed += 1;
            }
        }
    }
    match failed {
        0 => Ok(()),
        n => Err(format!(
            "{n} of {} directories failed verification",
            dirs.len()
        )),
    }
}

fn verify_one(
    dir: &Path,
    keys: &[PublicKey],
    files: &[(Digest, String)],
) -> Result<String, String> {
    let (plain, signed) = (dir.join(cra::MANIFEST), dir.join(cra::ENVELOPE));
    let data = read(&plain)?;
    let st = parse(&data, &plain)?;
    if !signed.exists() {
        return Err("it is not signed".into());
    }
    let v = dsse::verify(&parse(&read(&signed)?, &signed)?, keys)?;
    if v.payload_type != dsse::IN_TOTO_PAYLOAD_TYPE || parse(&v.payload, &signed)? != st {
        return Err(format!("{} and {} differ", cra::MANIFEST, cra::ENVELOPE));
    }
    let r = Release::parse("", &data)?;
    r.check(dir)?;
    for (digest, name) in files {
        if !r.artifacts.iter().any(|a| a.digest == *digest) {
            return Err(format!("'{name}' is no file of this release"));
        }
    }
    Ok(format!(
        "{} {} of {}: signed by {}",
        r.product,
        r.version,
        rfc3339(r.released),
        v.keys.join(", ")
    ))
}
