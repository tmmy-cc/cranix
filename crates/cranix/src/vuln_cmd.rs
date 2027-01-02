//! `vuln-db` keeps the vulnerability database up to date; `vuln-scan`
//! checks a CycloneDX SBOM against it, with OpenVEX assessments.
//!
//! `vuln-scan` exits with 0 when no unassessed finding that `--fail-on`
//! names remains, 2 when one does, 3 when the database is
//! missing, broken or older than `--max-db-age`, and 64 for wrong arguments.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufReader;
use std::path::{Path, PathBuf};

use cranix_sbom::affected::{self, Dismissed, Evidence};
use cranix_sbom::compiled;
use cranix_sbom::vuln::{self, Db, DbWriter, Finding, Scan, Statement, Target, Threshold};
use cranix_store::http::HttpClient;
use cranix_store::sources;
use serde_json::Value;

use crate::Cli;

const DB_USAGE: &str = "usage: cranix vuln-db update [--db DIR] [--ecosystems PyPI,crates.io,npm,Go,NuGet,Maven,Packagist,Hex,Linux] [--nvd-years FIRST-LAST | --no-nvd] [--no-kev] [--no-epss] [--cve-list]
       cranix vuln-db import [--db DIR] [--osv FILE|DIR]... [--nvd FEED.json[.gz]]... [--kev FILE.json] [--epss FILE.csv[.gz]] [--cve-list FILE]";
const SCAN_USAGE: &str = "usage: cranix vuln-scan SBOM [--db DIR] [--vex FILE]... [--fail-on any|low|medium|high|critical|exploited]
                        [--max-db-age DURATION] [--report FILE]
                        [--sources FILE|DIR]... [--fetch-fixes] [--write-vex FILE]";

/// Ends the process with `code` after printing `msg`.
pub(crate) fn exit(code: i32, msg: &str) -> ! {
    if !msg.is_empty() {
        eprintln!("{msg}");
    }
    std::process::exit(code)
}

pub(crate) fn default_db() -> PathBuf {
    let base = cranix_store::dirs::cache().unwrap_or_else(|| ".cache/cranix".into());
    base.join("vulndb")
}

pub(crate) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Seconds of `30d`, `12h`, `45m` or a plain number of seconds.
pub(crate) fn parse_duration(s: &str) -> Option<i64> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: i64 = n.parse().ok()?;
    Some(
        n * match unit {
            "" | "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            "w" => 7 * 86400,
            _ => return None,
        },
    )
}

/// Adds the OSV records of a JSON file, a directory of them, or a zip
/// archive.
fn add_osv(db: &DbWriter, path: &Path) -> Result<(), String> {
    if path.extension().is_none_or(|e| e != "zip") {
        return add_osv_files(db, path);
    }
    let tmp = std::env::temp_dir().join(format!("cranix-osv-{}-{}", std::process::id(), now()));
    let r = std::process::Command::new("unzip")
        .args(["-q", "-o"])
        .arg(path)
        .arg("-d")
        .arg(&tmp)
        .status()
        .map_err(|e| format!("running unzip: {e}"))
        .and_then(|st| match st.success() {
            true => add_osv_files(db, &tmp),
            false => Err(format!("unpacking '{}' failed", path.display())),
        });
    let _ = std::fs::remove_dir_all(&tmp);
    r
}

fn add_osv_files(db: &DbWriter, path: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    if path.is_dir() {
        for e in std::fs::read_dir(path)
            .map_err(|e| format!("reading '{}': {e}", path.display()))?
            .flatten()
        {
            if e.path().extension().is_some_and(|x| x == "json") {
                files.push(e.path());
            }
        }
    } else {
        files.push(path.to_path_buf());
    }
    files.sort();
    for f in files {
        let t =
            std::fs::read_to_string(&f).map_err(|e| format!("reading '{}': {e}", f.display()))?;
        match serde_json::from_str::<Value>(&t)
            .map_err(|e| format!("parsing '{}': {e}", f.display()))?
        {
            Value::Array(a) => a.iter().try_for_each(|r| db.add_osv(r))?,
            v => db.add_osv(&v)?,
        }
    }
    Ok(())
}

/// Opens a file, gzip-compressed or not.
fn open(path: &Path) -> Result<Box<dyn std::io::BufRead>, String> {
    let f = std::fs::File::open(path).map_err(|e| format!("reading '{}': {e}", path.display()))?;
    Ok(match path.extension().is_some_and(|e| e == "gz") {
        true => Box::new(BufReader::new(flate2::read::GzDecoder::new(f))),
        false => Box::new(BufReader::new(f)),
    })
}

/// Adds an NVD 2.0 feed.
fn add_nvd(db: &DbWriter, path: &Path) -> Result<(), String> {
    db.add_nvd(open(path)?)
        .map_err(|e| format!("parsing '{}': {e}", path.display()))
}

/// Adds the catalogue of known exploited vulnerabilities.
fn add_kev(db: &DbWriter, path: &Path) -> Result<(), String> {
    serde_json::from_reader(open(path)?)
        .map_err(|e| e.to_string())
        .and_then(|v: Value| db.add_kev(&v))
        .map_err(|e| format!("parsing '{}': {e}", path.display()))
}

/// Adds EPSS scores.
fn add_epss(db: &DbWriter, path: &Path) -> Result<(), String> {
    db.add_epss(open(path)?)
        .map_err(|e| format!("parsing '{}': {e}", path.display()))
}

/// Runs unzip with `args` and gives what it prints to `read`.
fn unzip<T>(
    path: &Path,
    args: &[&str],
    read: impl FnOnce(BufReader<std::process::ChildStdout>) -> Result<T, String>,
) -> Result<T, String> {
    let mut child = std::process::Command::new("unzip")
        .arg("-p")
        .arg(path)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("running unzip: {e}"))?;
    let r = read(BufReader::new(child.stdout.take().unwrap()));
    let status = child.wait().map_err(|e| format!("running unzip: {e}"))?;
    let r = r.map_err(|e| format!("reading '{}': {e}", path.display()))?;
    match status.success() {
        true => Ok(r),
        false => Err(format!("unpacking '{}' failed", path.display())),
    }
}

/// Adds the files that the records of the CVE List name, from its archive,
/// which has another archive in it, or from a file with records.
fn add_cve_list(db: &DbWriter, path: &Path, tmp: &Path) -> Result<(), String> {
    if path.extension().is_none_or(|e| e != "zip") {
        return db
            .add_cve_list(open(path)?)
            .map(|_| ())
            .map_err(|e| format!("parsing '{}': {e}", path.display()));
    }
    std::fs::create_dir_all(tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    let inner = tmp.join("cves.zip");
    let r = unzip(path, &["cves.zip"], |mut out| {
        let mut f = std::fs::File::create(&inner).map_err(|e| e.to_string())?;
        std::io::copy(&mut out, &mut f).map_err(|e| e.to_string())
    })
    .and_then(|_| unzip(&inner, &["*/CVE-*.json"], |out| db.add_cve_list(out)));
    let _ = std::fs::remove_file(&inner);
    match r? {
        0 => Err(format!("'{}' has no CVE records", path.display())),
        _ => Ok(()),
    }
}

const CVE_LIST_URL: &str = "https://api.github.com/repos/CVEProject/cvelistV5/releases/latest";

/// The body of `url`, which must exist.
fn fetch(http: &HttpClient, url: &str) -> Result<Vec<u8>, String> {
    let r = http.get(url)?;
    match r.status {
        200 => r.decoded(url),
        s => Err(format!("downloading '{url}': HTTP status {s}")),
    }
}

/// The address of the last archive with the whole CVE List.
fn cve_list_url(http: &HttpClient) -> Result<String, String> {
    let release: Value = serde_json::from_slice(&fetch(http, CVE_LIST_URL)?)
        .map_err(|e| format!("parsing the answer of '{CVE_LIST_URL}': {e}"))?;
    release["assets"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a["browser_download_url"].as_str())
        .find(|u| u.ends_with("_all_CVEs_at_midnight.zip.zip"))
        .map(str::to_string)
        .ok_or_else(|| format!("'{CVE_LIST_URL}' names no archive with all CVEs"))
}

/// What the statements and records in `paths` tell of builds of `targets`.
/// A directory is one with the records of builds. The statements come along.
pub(crate) fn read_evidence(
    paths: &[PathBuf],
    targets: &[Target],
) -> Result<Vec<(Evidence, Value)>, String> {
    let mut out = Vec::new();
    let read = |st: Result<Value, String>| st.and_then(|s| Ok((Evidence::read(&s)?, s)));
    let mut add = |path: &Path, st: Result<Value, String>| match read(st) {
        Ok(e) if targets.iter().any(|t| e.0.is_about(t)) => out.push(e),
        Ok(_) => {}
        Err(e) => eprintln!("warning: '{}' dismisses no findings: {e}", path.display()),
    };
    for p in paths {
        let err = |e: std::io::Error| format!("reading '{}': {e}", p.display());
        if !p.is_dir() {
            let text = std::fs::read_to_string(p).map_err(err)?;
            for st in serde_json::Deserializer::from_str(&text).into_iter::<Value>() {
                add(
                    p,
                    Ok(st.map_err(|e| format!("parsing '{}': {e}", p.display()))?),
                );
            }
            continue;
        }
        let mut files = Vec::new();
        for e in std::fs::read_dir(p).map_err(err)? {
            files.push(e.map_err(err)?.path());
        }
        files.retain(|f| f.to_string_lossy().ends_with(".drv.json.zst"));
        files.sort();
        for f in files {
            if let Some(record) = sources::load(&f)? {
                add(&f, compiled::of_record(record));
            }
        }
    }
    Ok(out)
}

/// The files that the commits in `fixes` change, by the address of their
/// patches. `dir` keeps the names, since a commit never changes.
fn fixed_files(
    http: &HttpClient,
    dir: &Path,
    fixes: &BTreeMap<String, Option<String>>,
) -> Option<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    if fixes.values().any(Option::is_none) {
        return None;
    }
    for (commit, url) in fixes {
        // More commits may come to a pull request.
        let is_commit = commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit());
        let kept = dir.join(format!("{commit}.json"));
        let known = is_commit.then(|| std::fs::read(&kept).ok()).flatten();
        if let Some(names) = known.and_then(|t| serde_json::from_slice::<Vec<String>>(&t).ok()) {
            files.extend(names);
            continue;
        }
        let url = url.as_deref()?;
        let patch = match fetch(http, url) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("warning: {e}");
                return None;
            }
        };
        let names = affected::patched_files(&String::from_utf8_lossy(&patch))?;
        if !is_commit {
            files.extend(names);
            continue;
        }
        // Without the file the next scan downloads the patch again.
        let tmp = dir.join(format!(".{commit}.{}", std::process::id()));
        let _ = std::fs::create_dir_all(dir)
            .and_then(|()| std::fs::write(&tmp, serde_json::json!(names).to_string()))
            .and_then(|()| std::fs::rename(&tmp, &kept));
        files.extend(names);
    }
    affected::code_files(files.iter().map(String::as_str))
}

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";

fn download(http: &HttpClient, url: &str, dest: &Path) -> Result<(), String> {
    eprintln!("downloading '{url}'...");
    let mut r = http.open(url)?;
    let mut f =
        std::fs::File::create(dest).map_err(|e| format!("creating '{}': {e}", dest.display()))?;
    std::io::copy(&mut r, &mut f).map_err(|e| format!("downloading '{url}': {e}"))?;
    Ok(())
}

pub fn cmd_vuln_db(cli: &Cli, args: &[String]) -> Result<(), String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(DB_USAGE.into());
    };
    let mut db = default_db();
    let mut ecosystems: Vec<String> = cranix_sbom::vuln::OSV_ECOSYSTEMS
        .iter()
        .chain(&["Linux"])
        .map(|e| e.to_string())
        .collect();
    let this_year = 1970 + now() / 31_556_952;
    let mut years = Some((2002, this_year));
    let mut osv_in = Vec::new();
    let mut nvd_in = Vec::new();
    let (mut kev, mut epss) = (true, true);
    let (mut kev_in, mut epss_in) = (None, None);
    let (mut cve_list, mut cve_list_in) = (false, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = |f: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{f} requires an argument\n{DB_USAGE}"))
        };
        match a.as_str() {
            "--db" => db = value("--db")?.into(),
            "--ecosystems" => {
                ecosystems = value("--ecosystems")?
                    .split(',')
                    .map(str::to_string)
                    .collect()
            }
            "--nvd-years" => {
                let v = value("--nvd-years")?;
                let (a, b) = v.split_once('-').unwrap_or((&v, &v));
                years = Some((
                    a.parse().map_err(|_| "invalid --nvd-years")?,
                    b.parse().map_err(|_| "invalid --nvd-years")?,
                ));
            }
            "--no-nvd" => years = None,
            "--no-kev" => kev = false,
            "--no-epss" => epss = false,
            "--cve-list" if sub == "update" => cve_list = true,
            "--cve-list" => cve_list_in = Some(PathBuf::from(value("--cve-list")?)),
            "--kev" => kev_in = Some(PathBuf::from(value("--kev")?)),
            "--epss" => epss_in = Some(PathBuf::from(value("--epss")?)),
            "--osv" => osv_in.push(PathBuf::from(value("--osv")?)),
            "--nvd" => nvd_in.push(PathBuf::from(value("--nvd")?)),
            f => return Err(format!("vuln-db: unknown argument '{f}'\n{DB_USAGE}")),
        }
    }
    if !matches!(sub.as_str(), "update" | "import") {
        return Err(DB_USAGE.into());
    }
    let out = DbWriter::create(&db)?;
    let mut sources = Vec::new();
    match sub.as_str() {
        "update" => {
            let http = cranix_store::substitute::http_client(&cli.settings);
            let tmp = std::env::temp_dir().join(format!("cranix-vulndb-{}", std::process::id()));
            std::fs::create_dir_all(&tmp)
                .map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
            let r = (|| {
                for eco in &ecosystems {
                    let url =
                        format!("https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip");
                    let f = tmp.join(format!("{eco}.zip"));
                    download(&http, &url, &f)?;
                    add_osv(&out, &f)?;
                    let _ = std::fs::remove_file(&f);
                    sources.push(format!("osv:{eco}"));
                }
                if let Some((a, b)) = years {
                    for y in a..=b {
                        let url = format!(
                            "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{y}.json.gz"
                        );
                        let f = tmp.join(format!("nvd-{y}.json.gz"));
                        download(&http, &url, &f)?;
                        add_nvd(&out, &f)?;
                        let _ = std::fs::remove_file(&f);
                    }
                    sources.push(format!("nvd:{a}-{b}"));
                }
                if kev {
                    let f = tmp.join("kev.json");
                    download(&http, KEV_URL, &f)?;
                    add_kev(&out, &f)?;
                    sources.push("kev".into());
                }
                if epss {
                    let f = tmp.join("epss.csv.gz");
                    download(&http, EPSS_URL, &f)?;
                    add_epss(&out, &f)?;
                    sources.push("epss".into());
                }
                if cve_list {
                    let f = tmp.join("cves.zip.zip");
                    download(&http, &cve_list_url(&http)?, &f)?;
                    add_cve_list(&out, &f, &tmp)?;
                    sources.push("cve-list".into());
                }
                Ok::<(), String>(())
            })();
            let _ = std::fs::remove_dir_all(&tmp);
            r?;
        }
        _ => {
            for p in &osv_in {
                add_osv(&out, p)?;
                sources.push(format!("osv:{}", p.display()));
            }
            for p in &nvd_in {
                add_nvd(&out, p)?;
                sources.push(format!("nvd:{}", p.display()));
            }
            if let Some(p) = &kev_in {
                add_kev(&out, p)?;
                sources.push(format!("kev:{}", p.display()));
            }
            if let Some(p) = &epss_in {
                add_epss(&out, p)?;
                sources.push(format!("epss:{}", p.display()));
            }
            if let Some(p) = &cve_list_in {
                // Others can write to the directory for temporary files.
                let tmp = db.join(format!(".cves-{}", std::process::id()));
                let r = add_cve_list(&out, p, &tmp);
                let _ = std::fs::remove_dir_all(&tmp);
                r?;
                sources.push(format!("cve-list:{}", p.display()));
            }
        }
    }
    let (osv, nvd) = out.finish(&sources, now())?;
    eprintln!(
        "wrote '{}': {} OSV packages, {} NVD products",
        db.display(),
        osv,
        nvd
    );
    Ok(())
}

/// Opens the database in `dir`, which must not be older than `max_age`, and
/// must know the exploited vulnerabilities if `exploited`.
pub(crate) fn open_db(dir: &Path, max_age: Option<i64>, exploited: bool) -> Result<Db, String> {
    let db = Db::open(dir)?;
    let age = now() - db.updated;
    if max_age.is_none() && age > 7 * 86400 {
        eprintln!(
            "warning: the vulnerability database is {} days old; run 'cranix vuln-db update'",
            age / 86400
        );
    }
    if max_age.is_some_and(|max| age > max) {
        return Err(format!(
            "the vulnerability database '{}' is {} hours old, more than --max-db-age allows; run 'cranix vuln-db update'",
            dir.display(),
            age / 3600
        ));
    }
    if exploited && !db.has_kev {
        return Err(
            "the vulnerability database lacks the known exploited vulnerabilities, which --fail-on exploited needs; run 'cranix vuln-db update'".into(),
        );
    }
    Ok(db)
}

/// What a scan leaves open, and what it clears.
pub(crate) struct Outcome {
    pub findings: Vec<Finding>,
    /// The findings that people assessed as not affected or fixed, with
    /// their aliases.
    pub assessed: BTreeMap<String, Vec<String>>,
    pub suppressed: usize,
    /// All that was found, also what was assessed or dismissed.
    pub found: Vec<Finding>,
    pub dismissed: Vec<Dismissed>,
    pub scan: Scan,
}

impl Outcome {
    /// How many vulnerabilities were dismissed for at least one package.
    pub fn dismissed_ids(&self) -> usize {
        BTreeSet::from_iter(self.dismissed.iter().map(|d| &d.id)).len()
    }
}

/// Scans with a database, and downloads fixes with `http`.
pub(crate) struct Scanner<'a> {
    pub db: &'a Db,
    pub dir: &'a Path,
    pub http: Option<HttpClient>,
}

impl Scanner<'_> {
    pub fn run(
        &self,
        targets: &[Target],
        statements: &[Statement],
        evidence: &[Evidence],
    ) -> Result<Outcome, String> {
        if vuln::lacks_kernel_records(self.db, targets)? {
            eprintln!(
                "warning: the vulnerability database lacks the records of the kernel developers; run 'cranix vuln-db update'"
            );
        }
        let lacking = vuln::lacking_ecosystems(self.db, targets)?;
        if !lacking.is_empty() {
            eprintln!(
                "warning: the vulnerability database has no advisories for {}; run 'cranix vuln-db update'",
                lacking.join(", ")
            );
        }
        let mut scan = vuln::scan(self.db, targets, statements)?;
        let found = std::mem::take(&mut scan.findings);
        let known = found.iter().map(|f| (f.id.clone(), f.aliases.clone()));
        let mut assessed: BTreeMap<String, Vec<String>> = known.collect();
        let (mut findings, suppressed) = vuln::apply_vex(found.clone(), statements);
        for f in &findings {
            assessed.remove(&f.id);
        }
        let fixes_dir = self.dir.join("fixes");
        let dismissed = affected::dismiss(&mut findings, targets, statements, evidence, |fixes| {
            fixed_files(self.http.as_ref()?, &fixes_dir, fixes)
        });
        // Some of their components may be gone.
        for f in &mut findings {
            vuln::restate(f, statements);
        }
        Ok(Outcome {
            findings,
            assessed,
            suppressed,
            found,
            dismissed,
            scan,
        })
    }

    pub fn report(&self, o: &Outcome) -> String {
        let v = vuln::report(self.db, &o.findings, &o.scan, o.suppressed, &o.dismissed);
        serde_json::to_string_pretty(&v).unwrap() + "\n"
    }
}

/// The client for the patches of `--fetch-fixes`. A patch that somebody
/// changed on the way could hide a vulnerability.
pub(crate) fn fixes_client(cli: &Cli) -> HttpClient {
    cranix_store::substitute::http_client(&cli.settings).redirects_with_tls()
}

/// A finding on one line.
pub(crate) fn describe(f: &Finding) -> String {
    let names: Vec<&str> = f.components.iter().map(|c| c.1.as_str()).collect();
    let status = f.status.as_deref().unwrap_or("unassessed");
    let score = f.score.map(|s| format!(" {s:.1}")).unwrap_or_default();
    let exploited = match f.exploited.as_ref().map(|e| e["dateAdded"].as_str()) {
        Some(Some(date)) => format!(", known to be exploited since {date}"),
        Some(None) => ", known to be exploited".to_string(),
        None => String::new(),
    };
    let epss = f
        .epss
        .map(|(s, _)| format!(", EPSS {:.1} %", s * 100.0))
        .unwrap_or_default();
    format!(
        "{} {}{score} {} {} ({status}, {}{exploited}{epss})",
        f.id,
        f.severity.name(),
        names.join(", "),
        f.version,
        f.matched
    )
}

pub fn cmd_vuln_scan(cli: &Cli, args: &[String]) -> Result<(), String> {
    let usage = |m: String| -> ! { exit(64, &format!("{m}\n{SCAN_USAGE}")) };
    let mut db_dir = default_db();
    let mut vex = Vec::new();
    let mut fail_on = Threshold::parse("any").unwrap();
    let mut max_age: Option<i64> = None;
    let mut report_file: Option<PathBuf> = None;
    let mut sbom: Option<PathBuf> = None;
    let mut source_files = Vec::new();
    let mut fetch_fixes = false;
    let mut write_vex: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |f: &str| {
            it.next()
                .cloned()
                .unwrap_or_else(|| usage(format!("{f} requires an argument")))
        };
        match a.as_str() {
            "--db" => db_dir = value("--db").into(),
            "--vex" => vex.push(PathBuf::from(value("--vex"))),
            "--fail-on" => {
                fail_on = Threshold::parse(&value("--fail-on")).unwrap_or_else(|e| usage(e))
            }
            "--max-db-age" => {
                let v = value("--max-db-age");
                max_age = Some(parse_duration(&v).unwrap_or_else(|| {
                    usage(format!(
                        "invalid --max-db-age '{v}'; use for example 7d or 12h"
                    ))
                }));
            }
            "--report" => report_file = Some(value("--report").into()),
            "--sources" => source_files.push(PathBuf::from(value("--sources"))),
            "--fetch-fixes" => fetch_fixes = true,
            "--write-vex" => write_vex = Some(value("--write-vex").into()),
            f if f.starts_with('-') => usage(format!("vuln-scan: unknown flag '{f}'")),
            p if sbom.is_none() => sbom = Some(p.into()),
            _ => usage("vuln-scan takes one SBOM".into()),
        }
    }
    let Some(sbom) = sbom else {
        usage("vuln-scan needs an SBOM".into())
    };
    if source_files.is_empty() && (fetch_fixes || write_vex.is_some()) {
        usage("--fetch-fixes and --write-vex need --sources".into());
    }
    let read_json = |p: &Path| -> Value {
        let t = std::fs::read_to_string(p)
            .unwrap_or_else(|e| usage(format!("reading '{}': {e}", p.display())));
        serde_json::from_str(&t)
            .unwrap_or_else(|e| usage(format!("parsing '{}': {e}", p.display())))
    };
    let doc = read_json(&sbom);
    let targets =
        vuln::targets(&doc).unwrap_or_else(|e| usage(format!("'{}': {e}", sbom.display())));
    let mut statements = Vec::new();
    for v in &vex {
        statements.extend(
            vuln::read_vex(&read_json(v))
                .unwrap_or_else(|e| usage(format!("'{}': {e}", v.display()))),
        );
    }
    let db = open_db(&db_dir, max_age, fail_on.exploited).unwrap_or_else(|e| exit(3, &e));
    let evidence = read_evidence(&source_files, &targets).unwrap_or_else(|e| usage(e));
    let evidence: Vec<Evidence> = evidence.into_iter().map(|e| e.0).collect();
    if !source_files.is_empty() && evidence.is_empty() {
        eprintln!("warning: --sources has no evidence about a package in the SBOM");
    }
    if !source_files.is_empty() && !db.has_files && !fetch_fixes {
        eprintln!(
            "warning: the vulnerability database lacks the files that CVE records name; run 'cranix vuln-db update --cve-list'"
        );
    }
    let scanner = Scanner {
        db: &db,
        dir: &db_dir,
        http: fetch_fixes.then(|| fixes_client(cli)),
    };
    let o = scanner
        .run(&targets, &statements, &evidence)
        .unwrap_or_else(|e| exit(3, &e));
    if let Some(f) = &write_vex {
        let text = serde_json::to_string_pretty(&affected::vex(&o.dismissed, &targets, now()))
            .unwrap()
            + "\n";
        std::fs::write(f, text).map_err(|e| format!("writing '{}': {e}", f.display()))?;
    }
    if let Some(f) = &report_file {
        let text = scanner.report(&o);
        std::fs::write(f, text).map_err(|e| format!("writing '{}': {e}", f.display()))?;
    }
    let mut failing = 0;
    for f in &o.findings {
        println!("{}", describe(f));
        if f.status.is_none() && fail_on.fails(f.severity, f.exploited.is_some()) {
            failing += 1;
        }
    }
    eprintln!(
        "{} components, {} findings, {} assessed as not affected or fixed, {} fixed by a patch, {} fixed in the stable series of the kernel, {} about other products, {failing} failing",
        targets.len(),
        o.findings.len(),
        o.suppressed,
        o.scan.patched.len(),
        o.scan.cleared.len(),
        o.scan.others.len()
    );
    if !source_files.is_empty() {
        eprintln!(
            "{} dismissed, since no compiler read their code; the affected files of {} findings are not known",
            o.dismissed_ids(),
            o.findings.iter().filter(|f| f.affected.is_none()).count()
        );
    }
    if failing > 0 {
        exit(2, "");
    }
    Ok(())
}
