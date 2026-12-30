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

use cranix_core::signing::PublicKey;
use cranix_sbom::affected::{self, Evidence};
use cranix_sbom::cra::{self, Case, Effect, News, Release};
use cranix_sbom::dsse;
use cranix_sbom::spdx::rfc3339;
use cranix_sbom::vuln::{self, Db, Finding, Statement, Target, Threshold};
use cranix_store::binary_cache::read_signers;
use cranix_store::substitute::trusted_keys;
use serde_json::{Value, json};

use crate::vuln_cmd::{self, Outcome, Scanner, describe, exit, now};
use crate::{Cli, compiled_cmd, provenance_cmd, sbom_cmd, source_archive_cmd};

const USAGE: &str = "usage: cranix cra release [FILE | --expr E | INSTALLABLE] [-A ATTR] -o DIR [--product NAME] [--product-version V]
                          [--support-until DATE] [--vex FILE]... [--sources FILE|DIR]... [--source-archive] [--sign]
                          [--scan-binaries] [--scan-sources] [--db DIR] [--fail-on LEVEL] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra watch DIR [--vex FILE]... [--all] [--dry-run] [--report FILE]
                          [--db DIR] [--fail-on LEVEL] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra report CVE DIR [--aware TIME] [--fix-available TIME] [--vex FILE]... [--json] [-o FILE]
                          [--db DIR] [--max-db-age DURATION] [--fetch-fixes]
       cranix cra verify RELEASE-DIR... [--public-key KEY]...";

/// The file in the directory of the releases with what `watch` has seen.
const STATE: &str = "watch.json";

pub fn cmd_cra(cli: &Cli, args: &[String]) -> Result<(), String> {
    match args.split_first() {
        Some((c, rest)) if c == "release" => release(cli, rest),
        Some((c, rest)) if c == "watch" => watch(cli, rest),
        Some((c, rest)) if c == "report" => report(cli, rest),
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
}

/// Removes a directory that was not completed.
struct Unfinished(PathBuf);

impl Drop for Unfinished {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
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
            _ => w.package.push(a.clone()),
        }
    }
    let top = top.ok_or_else(|| format!("cra release needs -o\n{USAGE}"))?;
    let keys = match sign {
        true => read_signers(
            cli.settings.secret_key_files.iter().map(String::as_str),
            &cli.settings,
        )?,
        false => Vec::new(),
    };
    if sign && keys.is_empty() {
        return Err("cra release: signing needs a key in 'secret-key-files'".into());
    }
    let db = common.open();
    let err = |p: &Path, e: std::io::Error| format!("creating '{}': {e}", p.display());
    std::fs::create_dir_all(&top).map_err(|e| err(&top, e))?;
    let tmp = Unfinished(top.join(format!(".release-{}", std::process::id())));
    std::fs::create_dir(&tmp.0).map_err(|e| err(&tmp.0, e))?;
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
    std::fs::rename(&tmp.0, &dir).map_err(|e| err(&dir, e))?;
    if keys.is_empty() {
        eprintln!("warning: the release is not signed; --sign does it");
    }
    eprintln!(
        "kept {product} {version} in '{}': {} open findings, {} dismissed since their code was not compiled",
        dir.display(),
        outcome.findings.len(),
        outcome.dismissed.len()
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
    sbom_cmd::cmd_sbom(cli, &to("-o", cra::SBOM, &w.scans))?;
    provenance_cmd::cmd_provenance(cli, &to("-o", cra::PROVENANCE, &[]))?;
    if w.source_archive {
        source_archive_cmd::cmd_source_archive(cli, &to("--tarball", cra::SOURCES, &[]))?;
    }
    let path = dir.join(cra::SBOM);
    let sbom = parse(&read(&path)?, &path)?;
    let targets = vuln::targets(&sbom)?;

    // The documents come from evaluations of their own, and the source may
    // have changed between them.
    let root = &sbom["metadata"]["component"];
    let paths = targets
        .iter()
        .find(|t| root["bom-ref"] == t.bom_ref.as_str());
    let path = dir.join(cra::PROVENANCE);
    let mut built = BTreeSet::new();
    for st in serde_json::Deserializer::from_slice(&read(&path)?).into_iter::<Value>() {
        let st = st.map_err(|e| format!("parsing '{}': {e}", path.display()))?;
        built.extend(st["subject"][0]["name"].as_str().map(str::to_string));
    }
    if paths.is_some_and(|t| t.paths.iter().any(|p| !built.contains(p))) {
        return Err("cra release: the package changed while its documents were made".into());
    }

    let sources = match w.sources.is_empty() {
        true => compiled_cmd::record_dirs(cli)?,
        false => w.sources.clone(),
    };
    let (mut evidence, mut lines) = (Vec::new(), String::new());
    for (e, st) in vuln_cmd::read_evidence(&sources, &targets)? {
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
    let scanner = common.scanner(cli, db);
    let o = scanner
        .run(&targets, &statements, &evidence)
        .unwrap_or_else(|e| {
            let _ = std::fs::remove_dir_all(dir);
            exit(3, &e)
        });
    write(&dir.join(cra::SCAN), &scanner.report(&o))?;
    if !o.dismissed.is_empty() {
        let vex = affected::vex(&o.dismissed, now());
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
        "outputs": paths.map(|t| &t.paths),
        "recordedBuilds": evidence.len(),
        "components": targets.len(),
        "database": rfc3339(db.updated),
        "findings": o.findings.iter().map(|f| json!({
            "id": f.id,
            "severity": f.severity.name(),
            "exploited": f.exploited.is_some(),
            "status": f.status.as_deref().unwrap_or("unassessed"),
        })).collect::<Vec<_>>(),
    });
    Ok((predicate, o))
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
        if name.starts_with('.') || !file.exists() {
            continue;
        }
        let st = parse(&read(&file)?, &file)?;
        out.push(Release::parse(&name, &st).map_err(|e| format!("'{}': {e}", file.display()))?);
    }
    if out.is_empty() {
        return Err(format!("'{}' has no releases", top.display()));
    }
    out.sort_by(|a, b| (a.released, &a.dir).cmp(&(b.released, &b.dir)));
    Ok(out)
}

/// Scans a kept release with the evidence and assessments that it has, and
/// with `more` assessments, which count more.
fn scan(
    scanner: &Scanner,
    top: &Path,
    r: &Release,
    more: &[Statement],
) -> Result<(Vec<Target>, Outcome), String> {
    let dir = top.join(&r.dir);
    let path = dir.join(cra::SBOM);
    let targets = vuln::targets(&parse(&r.read(&dir, cra::SBOM)?, &path)?)?;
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
    Ok((targets, o))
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
        if !all && !r.supported(now()) {
            skipped.push(format!("{} {}", r.product, r.version));
            continue;
        }
        let (_, o) = scan(&scanner, &top, r, &more)?;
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
        failing += usize::from(hits.iter().any(|(_, f)| common.fails(f)));
    }
    if !skipped.is_empty() {
        eprintln!("no longer supported, and left out: {}", skipped.join(", "));
    }
    eprintln!(
        "{} releases, {open} open findings, {} of them news, {failing} failing",
        releases.len() - skipped.len(),
        out.len()
    );
    if let Some(p) = report {
        let news: Vec<Value> = out
            .iter()
            .map(|((news, id), hits)| {
                let f = &hits[0].1;
                json!({
                    "id": id,
                    "news": match news { News::New => "new", News::Exploited => "exploited" },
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

/// The components that have a finding, with their version.
fn parts(f: &Finding) -> BTreeSet<String> {
    let names = f
        .components
        .iter()
        .map(|c| format!("{} {}", c.1, f.version));
    names.collect()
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
    let is = |i: &str, aliases: &[String]| i == id || aliases.iter().any(|a| a == id);
    let mut finding: Option<Finding> = None;
    let mut effects = Vec::new();
    for r in &releases {
        let (_, o) = scan(&scanner, top, r, &more)?;
        let mut components = BTreeSet::new();
        for f in o.findings.iter().filter(|f| is(&f.id, &f.aliases)) {
            components.extend(parts(f));
            // Several advisories can be about it. The CVE itself has more
            // than those that name it as an alias.
            if finding.as_ref().is_none_or(|k| k.id != *id && f.id == *id) {
                finding = Some(f.clone());
            }
        }
        let effect = if !components.is_empty() {
            Effect::Affected(components)
        } else if let Some(d) = o.dismissed.iter().find(|d| is(&d.id, &d.aliases)) {
            let files: Vec<&str> = d.not_compiled.iter().map(String::as_str).collect();
            Effect::NotAffected(format!("no compiler read {}", files.join(", ")))
        } else if let Some(p) = o.scan.patched.iter().find(|p| p.id == *id) {
            Effect::NotAffected(format!("{} has the patch {}", p.name, p.patches.join(", ")))
        } else if let Some(c) = o.scan.cleared.iter().find(|c| c.id == *id) {
            Effect::NotAffected(format!("Linux {} has the fix of {}", c.version, c.fixed))
        } else if o.assessed.contains(id.as_str()) {
            Effect::NotAffected("a person assessed it as not affected or fixed".into())
        } else {
            Effect::NotFound
        };
        effects.push((r, effect));
    }
    // `watch` may have seen the exploitation first.
    let state = top.join(STATE);
    let guess = || -> Option<i64> {
        let state = cra::read_state(&parse(&read(&state).ok()?, &state).ok()?).ok()?;
        let ids: BTreeSet<&String> = finding
            .iter()
            .flat_map(|f| std::iter::once(&f.id).chain(&f.aliases))
            .collect();
        let seen = state
            .values()
            .flatten()
            .filter(|(i, _)| *i == id || ids.contains(i));
        seen.filter_map(|(_, s)| s.exploited).min()
    };
    let guessed = aware.is_none().then(guess).flatten();
    let mut case = Case {
        id: id.as_str(),
        finding: finding.as_ref(),
        releases: effects,
        aware: aware.or(guessed),
        fix_available,
        aware_guessed: guessed.is_some(),
        fix_guessed: false,
        now: now(),
    };
    if case.fix_available.is_none() {
        case.fix_available = case.fixed().iter().map(|r| r.released).min();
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

fn verify(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut keys: Vec<PublicKey> = trusted_keys(&cli.settings.trusted_public_keys);
    let mut dirs = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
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
        match verify_one(d, &keys) {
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
            "{n} of {} releases failed verification",
            dirs.len()
        )),
    }
}

fn verify_one(dir: &Path, keys: &[PublicKey]) -> Result<String, String> {
    let (plain, signed) = (dir.join(cra::MANIFEST), dir.join(cra::ENVELOPE));
    let st = parse(&read(&plain)?, &plain)?;
    if !signed.exists() {
        return Err("it is not signed".into());
    }
    let v = dsse::verify(&parse(&read(&signed)?, &signed)?, keys)?;
    if v.payload_type != dsse::IN_TOTO_PAYLOAD_TYPE || parse(&v.payload, &signed)? != st {
        return Err(format!("{} and {} differ", cra::MANIFEST, cra::ENVELOPE));
    }
    let r = Release::parse("", &st)?;
    r.check(dir)?;
    Ok(format!(
        "{} {} of {}: signed by {}",
        r.product,
        r.version,
        rfc3339(r.released),
        v.keys.join(", ")
    ))
}
