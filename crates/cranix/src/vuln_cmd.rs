//! `vuln-db` keeps the vulnerability database up to date; `vuln-scan`
//! checks a CycloneDX SBOM against it, with OpenVEX assessments.
//!
//! `vuln-scan` exits with 0 when no unassessed finding of at least
//! `--fail-on` severity remains, 2 when one does, 3 when the database is
//! missing, broken or older than `--max-db-age`, and 64 for wrong arguments.

use std::io::BufReader;
use std::path::{Path, PathBuf};

use cranix_sbom::vuln::{self, Db, DbWriter, Threshold};
use cranix_store::http::HttpClient;
use serde_json::Value;

use crate::Cli;

const DB_USAGE: &str = "usage: cranix vuln-db update [--db DIR] [--ecosystems PyPI,crates.io,npm,Go,Linux] [--nvd-years FIRST-LAST | --no-nvd]
       cranix vuln-db import [--db DIR] [--osv FILE|DIR]... [--nvd FEED.json[.gz]]...";
const SCAN_USAGE: &str = "usage: cranix vuln-scan SBOM [--db DIR] [--vex FILE]... [--fail-on any|low|medium|high|critical]
                        [--max-db-age DURATION] [--report FILE]";

/// Ends the process with `code` after printing `msg`.
fn exit(code: i32, msg: &str) -> ! {
    if !msg.is_empty() {
        eprintln!("{msg}");
    }
    std::process::exit(code)
}

fn default_db() -> PathBuf {
    let base = cranix_store::dirs::cache().unwrap_or_else(|| ".cache/cranix".into());
    base.join("vulndb")
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Seconds of `30d`, `12h`, `45m` or a plain number of seconds.
fn parse_duration(s: &str) -> Option<i64> {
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

/// Adds an NVD 2.0 feed, gzip-compressed or not.
fn add_nvd(db: &DbWriter, path: &Path) -> Result<(), String> {
    let f = std::fs::File::open(path).map_err(|e| format!("reading '{}': {e}", path.display()))?;
    if path.extension().is_some_and(|e| e == "gz") {
        db.add_nvd(BufReader::new(flate2::read::GzDecoder::new(f)))
    } else {
        db.add_nvd(BufReader::new(f))
    }
    .map_err(|e| format!("parsing '{}': {e}", path.display()))
}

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
    let mut ecosystems: Vec<String> = ["PyPI", "crates.io", "npm", "Go", "Linux"]
        .map(String::from)
        .to_vec();
    let this_year = 1970 + now() / 31_556_952;
    let mut years = Some((2002, this_year));
    let mut osv_in = Vec::new();
    let mut nvd_in = Vec::new();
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

pub fn cmd_vuln_scan(args: &[String]) -> Result<(), String> {
    let usage = |m: String| -> ! { exit(64, &format!("{m}\n{SCAN_USAGE}")) };
    let mut db_dir = default_db();
    let mut vex = Vec::new();
    let mut fail_on = Threshold::parse("any").unwrap();
    let mut max_age: Option<i64> = None;
    let mut report_file: Option<PathBuf> = None;
    let mut sbom: Option<PathBuf> = None;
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
            f if f.starts_with('-') => usage(format!("vuln-scan: unknown flag '{f}'")),
            p if sbom.is_none() => sbom = Some(p.into()),
            _ => usage("vuln-scan takes one SBOM".into()),
        }
    }
    let Some(sbom) = sbom else {
        usage("vuln-scan needs an SBOM".into())
    };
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
    let db = Db::open(&db_dir).unwrap_or_else(|e| exit(3, &e));
    let age = now() - db.updated;
    if max_age.is_none() && age > 7 * 86400 {
        eprintln!(
            "warning: the vulnerability database is {} days old; run 'cranix vuln-db update'",
            age / 86400
        );
    }
    if let Some(max) = max_age
        && age > max
    {
        exit(
            3,
            &format!(
                "the vulnerability database '{}' is {} hours old, more than --max-db-age allows; run 'cranix vuln-db update'",
                db_dir.display(),
                age / 3600
            ),
        );
    }
    if vuln::lacks_kernel_records(&db, &targets).unwrap_or_else(|e| exit(3, &e)) {
        eprintln!(
            "warning: the vulnerability database lacks the records of the kernel developers; run 'cranix vuln-db update'"
        );
    }
    let (found, cleared) = vuln::scan(&db, &targets).unwrap_or_else(|e| exit(3, &e));
    let (findings, suppressed) = vuln::apply_vex(found, &statements);
    if let Some(f) = &report_file {
        let text =
            serde_json::to_string_pretty(&vuln::report(&db, &findings, &cleared, suppressed))
                .unwrap()
                + "\n";
        std::fs::write(f, text).map_err(|e| format!("writing '{}': {e}", f.display()))?;
    }
    let mut failing = 0;
    for f in &findings {
        let names: Vec<&str> = f.components.iter().map(|c| c.1.as_str()).collect();
        let status = f.status.as_deref().unwrap_or("unassessed");
        let score = f.score.map(|s| format!(" {s:.1}")).unwrap_or_default();
        println!(
            "{} {}{score} {} {} ({status}, {})",
            f.id,
            f.severity.name(),
            names.join(", "),
            f.version,
            f.matched
        );
        if f.status.is_none() && fail_on.fails(f.severity) {
            failing += 1;
        }
    }
    eprintln!(
        "{} components, {} findings, {} assessed as not affected or fixed, {} fixed in the stable series of the kernel, {failing} failing",
        targets.len(),
        findings.len(),
        suppressed,
        cleared.len()
    );
    if failing > 0 {
        exit(2, "");
    }
    Ok(())
}
