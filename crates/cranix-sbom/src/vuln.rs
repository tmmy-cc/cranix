//! Vulnerability scanning of CycloneDX SBOMs against OSV and the NVD.
//!
//! The database is a directory with the SQLite file `db.sqlite`. It is
//! built from the published data one record at a time ([`DbWriter`]), and a
//! scan reads only the advisories of the packages it looks for:
//!
//! - `advisories`: the parts of an advisory that its packages share, as JSON;
//! - `affected`: the affected versions by `osv:<ecosystem>/<package>` or
//!   `nvd:<CPE product>`, as JSON;
//! - `kev`: the entries of CISA's catalogue of known exploited
//!   vulnerabilities by CVE, as JSON;
//! - `epss`: the probability by CVE that it is exploited in the next 30
//!   days, and its percentile;
//! - `meta`: the time of the update in seconds and the sources, as JSON.
//!
//! Ecosystem packages (`pkg:pypi`, `pkg:cargo`, `pkg:npm`, `pkg:golang`)
//! are matched against the advisories of their ecosystem. Other
//! components are matched against the NVD by CPE product (any vendor, or
//! the vendor of a CPE the SBOM gives) and the release part of their
//! version. For the Linux kernel, whose developers assign its CVEs, OSV has
//! their records: these add the CVEs that the NVD has not analysed, and
//! clear those that the stable series fixed after the NVD looked. Findings of one vulnerability for components that map to the
//! same product and version are one finding. A patch of the component that
//! fixes a vulnerability clears it. OpenVEX statements assess
//! findings: `not_affected` and `fixed` remove them.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};

use crate::Result;
use crate::affected::{Affected, Code, Dismissed, Source};
use crate::cyclonedx::{GENERATED, REPACKAGES, property};
use crate::patches::Patch;

/// Compares versions: runs of digits numerically, other runs as text, a
/// leading `v` ignored. A version that continues with letters after
/// another ends (`1.0rc1` after `1.0`) is a pre-release and sorts first.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    fn tokens(s: &str) -> Vec<(bool, String)> {
        let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
        let mut out: Vec<(bool, String)> = Vec::new();
        for c in s.chars() {
            if !c.is_ascii_alphanumeric() {
                out.push((false, String::new()));
                continue;
            }
            let digit = c.is_ascii_digit();
            match out.last_mut() {
                Some((d, t)) if !t.is_empty() && *d == digit => t.push(c),
                _ => out.push((digit, c.to_string())),
            }
        }
        out.retain(|(_, t)| !t.is_empty());
        out
    }
    let (ta, tb) = (tokens(a), tokens(b));
    for i in 0..ta.len().max(tb.len()) {
        match (ta.get(i), tb.get(i)) {
            (Some((true, x)), Some((true, y))) => {
                let (x, y) = (x.trim_start_matches('0'), y.trim_start_matches('0'));
                match x.len().cmp(&y.len()).then_with(|| x.cmp(y)) {
                    Ordering::Equal => {}
                    o => return o,
                }
            }
            (Some((false, x)), Some((false, y))) => match x.to_lowercase().cmp(&y.to_lowercase()) {
                Ordering::Equal => {}
                o => return o,
            },
            (Some((true, _)), Some((false, _))) => return Ordering::Greater,
            (Some((false, _)), Some((true, _))) => return Ordering::Less,
            (Some((digit, _)), None) => {
                return if *digit {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (None, Some((digit, _))) => {
                return if *digit {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (None, None) => break,
        }
    }
    Ordering::Equal
}

/// The release part of a version: its leading digits and dots.
pub fn release_part(v: &str) -> &str {
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let end = v
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(v.len());
    v[..end].trim_end_matches('.')
}

/// What a version adds to its release part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Suffix {
    Alpha,
    Beta,
    Candidate,
    /// `p2` of `1.9.17p2`, as sudo, OpenSSH and NTP number them.
    Patch,
    /// `u302` of `8u302`.
    Update,
}

/// The first part of `s` when it is a numbered suffix, as versions and the
/// update field of a CPE spell it: `rc1`, `-rc.1`, `a2` or `alpha2`.
fn suffix(s: &str) -> Option<(Suffix, u32)> {
    let s = s.trim_start_matches(['-', '_', '.']).to_lowercase();
    let end = s.find(|c: char| !c.is_ascii_alphabetic())?;
    let kind = match &s[..end] {
        "a" | "alpha" => Suffix::Alpha,
        "b" | "beta" => Suffix::Beta,
        "rc" => Suffix::Candidate,
        "p" | "patch" => Suffix::Patch,
        "u" | "update" => Suffix::Update,
        _ => return None,
    };
    let s = s[end..].trim_start_matches(['-', '_', '.']);
    let end = s
        .find(|c: char| !c.is_ascii_alphanumeric())
        .unwrap_or(s.len());
    Some((kind, s[..end].parse().ok()?))
}

/// What follows the release part of a version.
fn after_release(v: &str) -> &str {
    &v.strip_prefix(['v', 'V']).unwrap_or(v)[release_part(v).len()..]
}

/// The number of the patch release that `v` is.
fn patch(v: &str) -> Option<u32> {
    match suffix(after_release(v))? {
        (Suffix::Patch, n) => Some(n),
        _ => None,
    }
}

/// Whether the update field of a CPE for the release of `version` rules
/// `version` out. Spellings that are not understood do not.
fn other_update(version: &str, update: &str) -> bool {
    let rest = after_release(version);
    match (update, suffix(update), suffix(rest)) {
        // The release itself.
        ("-", _, own) => own.is_some_and(|(k, _)| k == Suffix::Patch),
        (_, Some(theirs), Some(own)) => theirs != own,
        (_, Some((kind, _)), None) => rest.is_empty() && kind != Suffix::Update,
        _ => false,
    }
}

/// Severity levels, as `--fail-on` names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// No score is known.
    Unknown,
    None,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_score(s: f64) -> Severity {
        match s {
            s if s >= 9.0 => Severity::Critical,
            s if s >= 7.0 => Severity::High,
            s if s >= 4.0 => Severity::Medium,
            s if s > 0.0 => Severity::Low,
            _ => Severity::None,
        }
    }

    pub fn from_name(s: &str) -> Severity {
        match s.to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" | "moderate" => Severity::Medium,
            "low" => Severity::Low,
            "none" => Severity::None,
            _ => Severity::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Severity::Unknown => "unknown",
            Severity::None => "none",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// The `--fail-on` threshold: findings at or above its severity fail the
/// scan, and with `exploited` those that are known to be exploited. Findings
/// without a score fail at every severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Threshold {
    severity: Option<Severity>,
    pub exploited: bool,
}

impl Threshold {
    pub fn parse(s: &str) -> Result<Threshold> {
        let mut out = Threshold {
            severity: None,
            exploited: false,
        };
        for word in s.split(',') {
            let severity = match word {
                "exploited" => {
                    out.exploited = true;
                    continue;
                }
                "any" => Severity::None,
                "low" | "medium" | "high" | "critical" => Severity::from_name(word),
                _ => {
                    return Err(format!(
                        "--fail-on takes any, low, medium, high, critical or exploited, not '{word}'"
                    ));
                }
            };
            if out.severity.is_some() {
                return Err("--fail-on takes one severity".into());
            }
            out.severity = Some(severity);
        }
        Ok(out)
    }

    pub fn fails(self, s: Severity, exploited: bool) -> bool {
        self.exploited && exploited
            || self
                .severity
                .is_some_and(|t| s == Severity::Unknown || s >= t)
    }
}

/// The base score of a CVSS 3.0 or 3.1 vector.
pub fn cvss3_score(vector: &str) -> Option<f64> {
    let m: BTreeMap<&str, &str> = vector
        .split('/')
        .filter_map(|p| p.split_once(':'))
        .collect();
    if !m.get("CVSS").is_some_and(|v| v.starts_with('3')) {
        return None;
    }
    let av = match *m.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *m.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let changed = match *m.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let pr = match (*m.get("PR")?, changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *m.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |k: &str| -> Option<f64> {
        Some(match *m.get(k)? {
            "H" => 0.56,
            "L" => 0.22,
            "N" => 0.0,
            _ => return None,
        })
    };
    let iss = 1.0 - (1.0 - cia("C")?) * (1.0 - cia("I")?) * (1.0 - cia("A")?);
    let impact = if changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let expl = 8.22 * av * ac * pr * ui;
    if impact <= 0.0 {
        return Some(0.0);
    }
    let roundup = |x: f64| {
        let i = (x * 100_000.0).round() as i64;
        if i % 10_000 == 0 {
            i as f64 / 100_000.0
        } else {
            ((i / 10_000) + 1) as f64 / 10.0
        }
    };
    Some(if changed {
        roundup((1.08 * (impact + expl)).min(10.0))
    } else {
        roundup((impact + expl).min(10.0))
    })
}

/// The ecosystems whose advisories OSV has and the scan knows, apart from
/// the kernel (`Linux`).
pub const OSV_ECOSYSTEMS: [&str; 8] = [
    "PyPI",
    "crates.io",
    "npm",
    "Go",
    "NuGet",
    "Maven",
    "Packagist",
    "Hex",
];

/// The OSV ecosystem of a purl type.
fn osv_ecosystem(purl_type: &str) -> Option<&'static str> {
    Some(match purl_type {
        "pypi" => "PyPI",
        "cargo" => "crates.io",
        "npm" => "npm",
        "golang" => "Go",
        "nuget" => "NuGet",
        "maven" => "Maven",
        "composer" => "Packagist",
        "hex" => "Hex",
        _ => return None,
    })
}

/// The name of a package as the database has it, of one in a purl or in an
/// advisory.
fn osv_name(eco: &str, name: &str) -> String {
    match eco {
        "PyPI" => pypi_normalize(name),
        "NuGet" | "Packagist" => name.to_lowercase(),
        "Maven" => name.replacen('/', ":", 1),
        _ => name.to_string(),
    }
}

/// A version of a package for a comparison with [`compare_versions`]:
/// `1.0` and `1.0.0` are the same in these ecosystems, and only the words
/// for a pre-release come before the release. `31.1-jre` is 31.1, and
/// `2.4.6-p3` follows 2.4.6.
fn osv_version(eco: &str, v: &str) -> String {
    let before: &[&str] = match eco {
        "Maven" => &["alpha", "beta", "milestone", "rc", "cr", "snapshot"],
        "Packagist" => &["alpha", "beta", "rc", "dev"],
        "NuGet" => &[],
        _ => return v.to_string(),
    };
    let release = release_part(v);
    if release.is_empty() {
        return v.to_string();
    }
    let v = v.strip_prefix(['v', 'V']).unwrap_or(v);
    let rest = v[release.len()..].split('+').next().unwrap_or("");
    // All have five numbers, so that what follows them compares last.
    let mut release = release.to_string();
    for _ in release.split('.').count()..5 {
        release.push_str(".0");
    }
    let word = rest.trim_start_matches(|c: char| !c.is_ascii_alphabetic());
    let end = word.find(|c: char| !c.is_ascii_alphabetic());
    let (word, after) = word.split_at(end.unwrap_or(word.len()));
    let word = word.to_lowercase();
    // `b2` is a beta, and `1.0a` is not.
    let short = matches!(word.as_str(), "a" | "b" | "m");
    let short = short && after.starts_with(|c: char| c.is_ascii_digit());
    if eco == "NuGet" || word.is_empty() || short || before.contains(&word.as_str()) {
        return format!("{release}{rest}");
    }
    let numbers = rest.split(|c: char| !c.is_ascii_digit());
    for n in numbers.filter(|n| !n.is_empty()) {
        release.push('.');
        release.push_str(n);
    }
    release
}

fn pypi_normalize(n: &str) -> String {
    n.to_lowercase().replace(['_', '.'], "-")
}

/// `(type, name, version)` of a purl, with percent-escapes decoded and
/// qualifiers and subpaths dropped.
pub fn parse_purl(p: &str) -> Option<(String, String, Option<String>)> {
    let rest = p.strip_prefix("pkg:")?;
    let rest = rest.split(['?', '#']).next()?;
    let (ty, rest) = rest.split_once('/')?;
    let (name, version) = match rest.rsplit_once('@') {
        Some((n, v)) if !n.is_empty() => (n, Some(v)),
        _ => (rest, None),
    };
    let dec = |s: &str| {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%'
                && i + 2 < b.len()
                && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
            out.push(b[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    Some((ty.to_lowercase(), dec(name), version.map(dec)))
}

// ---- The database ----

const DB_FILE: &str = "db.sqlite";
/// The files of a database before it was in SQLite.
const OLD_FILES: &[&str] = &["osv.json", "nvd.json", "meta.json"];

fn sql(e: rusqlite::Error) -> String {
    format!("vulnerability database: {e}")
}

/// Removes the incomplete databases that interrupted updates left a day ago
/// or earlier.
fn remove_stale(dir: &Path) {
    let day = std::time::Duration::from_secs(24 * 60 * 60);
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let incomplete = e
            .file_name()
            .to_str()
            .and_then(|n| {
                n.strip_prefix('.')?
                    .strip_prefix(DB_FILE)?
                    .strip_prefix('.')
            })
            .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit() || c == b'-'));
        let age = e.metadata().and_then(|m| m.modified()).map(|t| t.elapsed());
        if incomplete && matches!(age, Ok(Ok(age)) if age > day) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn unusable(path: &Path, e: impl std::fmt::Display) -> String {
    format!(
        "reading '{}': {e}; run 'cranix vuln-db update'",
        path.display()
    )
}

/// Builds a database, which takes the place of the one in the directory
/// when it is complete.
pub struct DbWriter {
    dir: PathBuf,
    tmp: PathBuf,
    db: rusqlite::Connection,
}

impl DbWriter {
    pub fn create(dir: &Path) -> Result<DbWriter> {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
        remove_stale(dir);
        // Another host or container that shares the directory may have a
        // process with the same id.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let tmp = dir.join(format!(".{DB_FILE}.{}-{nanos}", std::process::id()));
        std::fs::File::create_new(&tmp)
            .map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
        let db = rusqlite::Connection::open(&tmp)
            .map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
        let w = DbWriter {
            dir: dir.to_path_buf(),
            tmp,
            db,
        };
        // An incomplete file is thrown away, so it needs no journal.
        w.db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             CREATE TABLE meta (updated INTEGER NOT NULL, sources TEXT NOT NULL);
             CREATE TABLE advisories (id INTEGER PRIMARY KEY, data TEXT NOT NULL);
             CREATE TABLE kev (cve TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE epss (cve TEXT PRIMARY KEY, score REAL NOT NULL, percentile REAL NOT NULL) WITHOUT ROWID;
             CREATE TABLE files (cve TEXT PRIMARY KEY, data TEXT NOT NULL) WITHOUT ROWID;
             CREATE TABLE affected (key TEXT NOT NULL, advisory INTEGER NOT NULL, data TEXT NOT NULL);
             BEGIN;",
        )
        .map_err(sql)?;
        Ok(w)
    }

    /// Adds an advisory with what it affects, by key.
    fn add(&self, advisory: &Value, affected: &[(String, Value)]) -> Result<()> {
        if affected.is_empty() {
            return Ok(());
        }
        self.db
            .prepare_cached("INSERT INTO advisories (data) VALUES (?)")
            .and_then(|mut q| q.execute([advisory.to_string()]))
            .map_err(sql)?;
        let id = self.db.last_insert_rowid();
        let mut q = self
            .db
            .prepare_cached("INSERT INTO affected VALUES (?, ?, ?)")
            .map_err(sql)?;
        for (key, data) in affected {
            q.execute((key, id, data.to_string())).map_err(sql)?;
        }
        Ok(())
    }

    /// Puts the database, updated at `now`, in place. Returns the numbers of
    /// OSV packages and NVD products.
    pub fn finish(self, sources: &[String], now: i64) -> Result<(u64, u64)> {
        self.db
            .execute(
                "INSERT INTO meta VALUES (?, ?)",
                (now, json!(sources).to_string()),
            )
            .map_err(sql)?;
        self.db
            .execute_batch("COMMIT; CREATE INDEX affected_key ON affected (key);")
            .map_err(sql)?;
        let count = |prefix: &str| -> Result<u64> {
            self.db
                .query_row(
                    "SELECT count(DISTINCT key) FROM affected WHERE key >= ?1 || ':' AND key < ?1 || ';'",
                    [prefix],
                    |r| r.get::<_, i64>(0),
                )
                .map(|n| n as u64)
                .map_err(sql)
        };
        let counts = (count("osv")?, count("nvd")?);
        let dest = self.dir.join(DB_FILE);
        std::fs::rename(&self.tmp, &dest)
            .map_err(|e| format!("writing '{}': {e}", dest.display()))?;
        for f in OLD_FILES {
            let _ = std::fs::remove_file(self.dir.join(f));
        }
        Ok(counts)
    }
}

impl Drop for DbWriter {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.tmp);
    }
}

/// The addresses of patches, by commit or by the reference that led there. A
/// reference that leads to no patch has none.
type Patches = BTreeMap<String, Option<String>>;

/// The commits that `urls` show, and the patches of all of `urls`.
fn commits<'a>(urls: impl Iterator<Item = &'a str>) -> (BTreeSet<String>, Patches) {
    let mut commits = BTreeSet::new();
    let mut patches = Patches::new();
    for u in urls {
        let Some(c) = crate::patches::commit(u) else {
            patches.insert(u.to_string(), crate::patches::pull_request(u));
            continue;
        };
        let patch = patches.entry(c.clone()).or_default();
        *patch = patch.take().or_else(|| crate::patches::patch_url(u));
        commits.insert(c);
    }
    (commits, patches)
}

/// The affected functions that a crates.io or Go advisory names, and the
/// affected packages of Go.
fn code(a: &Value) -> (Option<BTreeSet<&str>>, BTreeSet<String>) {
    let list = |v: &Value| -> Vec<String> {
        let names = v.as_array().into_iter().flatten();
        names
            .filter_map(|n| n.as_str().map(str::to_string))
            .collect()
    };
    let specific = &a["ecosystem_specific"];
    let mut routines: BTreeSet<String> = list(&specific["affects"]["functions"])
        .into_iter()
        .collect();
    let Some(imports) = specific["imports"].as_array().filter(|i| !i.is_empty()) else {
        return (None, routines);
    };
    for i in imports {
        let path = i["path"].as_str().unwrap_or("?");
        routines.extend(list(&i["symbols"]).iter().map(|s| format!("{path}.{s}")));
    }
    let paths: Option<BTreeSet<&str>> = imports.iter().map(|i| i["path"].as_str()).collect();
    (paths, routines)
}

/// The severity of an OSV record: the highest CVSS 3 base score among its
/// `severity` entries, else `database_specific.severity`.
fn osv_severity(r: &Value) -> (Severity, Option<f64>, Option<&str>) {
    let vectors = r["severity"].as_array().into_iter().flatten();
    let vectors = vectors.filter_map(|s| s["score"].as_str());
    let scores = vectors.filter_map(|v| Some((cvss3_score(v)?, v)));
    match scores.max_by(|a, b| a.0.total_cmp(&b.0)) {
        Some((s, v)) => (Severity::from_score(s), Some(s), Some(v)),
        None => (
            r["database_specific"]["severity"]
                .as_str()
                .map_or(Severity::Unknown, Severity::from_name),
            None,
            None,
        ),
    }
}

impl DbWriter {
    /// Adds an OSV record.
    pub fn add_osv(&self, r: &Value) -> Result<()> {
        // A withdrawn record stays in OSV's data.
        if !r["withdrawn"].is_null() {
            return Ok(());
        }
        let (sev, score, vector) = osv_severity(r);
        let mut affected = Vec::new();
        for a in r["affected"].as_array().into_iter().flatten() {
            let (Some(eco), Some(name)) = (
                a["package"]["ecosystem"].as_str(),
                a["package"]["name"].as_str(),
            ) else {
                continue;
            };
            // `Go`, `PyPI`, also `Debian:12`-like ecosystems with versions.
            let eco = eco.split(':').next().unwrap_or(eco);
            if eco != "Linux" && !OSV_ECOSYSTEMS.contains(&eco) {
                continue;
            }
            let name = osv_name(eco, name);
            let ranges: Vec<Value> = a["ranges"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|g| g["type"] != "GIT")
                .map(|g| g["events"].clone())
                .collect();
            let mut data = json!({ "ranges": ranges, "versions": a["versions"] });
            let (packages, routines) = code(a);
            if let Some(p) = packages {
                data["packages"] = json!(p);
            }
            if !routines.is_empty() {
                data["routines"] = json!(routines);
            }
            affected.push((format!("osv:{eco}/{name}"), data));
        }
        let (mut fixes, mut patches) = commits(
            r["references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|l| l["type"] == "FIX")
                .filter_map(|l| l["url"].as_str()),
        );
        let ranges = r["affected"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|a| a["ranges"].as_array().into_iter().flatten());
        for g in ranges.filter(|g| g["type"] == "GIT") {
            let repo = g["repo"].as_str().unwrap_or_default();
            for e in g["events"].as_array().into_iter().flatten() {
                let Some(c) = e["fixed"].as_str().map(str::to_lowercase) else {
                    continue;
                };
                let url = crate::patches::commit_url(repo, &c);
                let patch = patches.entry(c.clone()).or_default();
                *patch = patch.take().or_else(|| crate::patches::patch_url(&url?));
                fixes.insert(c);
            }
        }
        let advisory = json!({
            "fixes": fixes,
            "patches": patches,
            "id": r["id"],
            "aliases": r["aliases"],
            "summary": r["summary"],
            "severity": sev.name(),
            "score": score,
            "vector": vector,
        });
        self.add(&advisory, &affected)
    }

    /// Adds the records of an NVD 2.0 feed (`vulnerabilities[].cve`).
    pub fn add_nvd(&self, feed: impl Read) -> Result<()> {
        let mut json = serde_json::Deserializer::from_reader(feed);
        let feed = Feed(&|v: &Value| self.add_cve(&v["cve"]));
        feed.deserialize(&mut json).map_err(|e| e.to_string())?;
        json.end().map_err(|e| e.to_string())
    }

    fn add_cve(&self, cve: &Value) -> Result<()> {
        let Some(id) = cve["id"].as_str() else {
            return Ok(());
        };
        let metrics = &cve["metrics"];
        let data = ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]
            .iter()
            .map(|k| &metrics[*k][0]["cvssData"])
            .find(|d| d["baseScore"].is_number());
        let score = data.and_then(|d| d["baseScore"].as_f64());
        let vector = data.and_then(|d| d["vectorString"].as_str());
        let vector = vector.filter(|v| cvss3_score(v) == score);
        let sev = score.map_or(Severity::Unknown, Severity::from_score);
        let summary = cve["descriptions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|d| d["lang"] == "en")
            .and_then(|d| d["value"].as_str())
            .map(|s| s.chars().take(300).collect::<String>());
        let mut affected = Vec::new();
        let nodes = cve["configurations"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|c| c["nodes"].as_array().into_iter().flatten());
        for m in nodes.flat_map(|n| n["cpeMatch"].as_array().into_iter().flatten()) {
            if m["vulnerable"].as_bool() != Some(true) {
                continue;
            }
            let Some(crit) = m["criteria"].as_str() else {
                continue;
            };
            let f: Vec<&str> = crit.split(':').collect();
            if f.len() < 6 || f[2] != "a" && f[2] != "o" {
                continue;
            }
            affected.push((
                format!("nvd:{}", f[4].to_lowercase()),
                json!({
                    "vendor": f[3],
                    "version": f[5],
                    "update": f.get(6),
                    "targetSw": f.get(10).filter(|s| !matches!(**s, "*" | "-")),
                    "startIncluding": m["versionStartIncluding"],
                    "startExcluding": m["versionStartExcluding"],
                    "endIncluding": m["versionEndIncluding"],
                    "endExcluding": m["versionEndExcluding"],
                }),
            ));
        }
        let is_patch = |l: &Value| {
            let tags = l["tags"].as_array().into_iter().flatten();
            tags.into_iter().any(|t| t == "Patch")
        };
        let (fixes, patches) = commits(
            cve["references"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|l| is_patch(l))
                .filter_map(|l| l["url"].as_str()),
        );
        let advisory = json!({
            "fixes": fixes,
            "patches": patches,
            "id": id,
            "severity": sev.name(),
            "score": score,
            "vector": vector,
            "summary": summary,
        });
        self.add(&advisory, &affected)
    }
}

impl DbWriter {
    /// Adds the files that a record of the CVE List (`CVE_RECORD`) names. A
    /// record with a product whose files it does not name says nothing.
    pub fn add_cve_record(&self, r: &Value) -> Result<()> {
        let Some(id) = r["cveMetadata"]["cveId"].as_str() else {
            return Ok(());
        };
        let affected = r["containers"]["cna"]["affected"].as_array();
        let mut files = Vec::new();
        let mut routines = BTreeSet::new();
        for a in affected.into_iter().flatten() {
            match a["programFiles"].as_array().filter(|f| !f.is_empty()) {
                Some(f) => files.extend(f.iter().map(|f| f.as_str().unwrap_or("?"))),
                None => return Ok(()),
            }
            let names = a["programRoutines"].as_array().into_iter().flatten();
            routines.extend(names.filter_map(|n| n["name"].as_str()));
        }
        let Some(files) = crate::affected::code_files(files.into_iter()) else {
            return Ok(());
        };
        let data = json!({ "files": files, "routines": routines }).to_string();
        self.db
            .prepare_cached("INSERT OR REPLACE INTO files VALUES (?, ?)")
            .and_then(|mut q| q.execute([id, &data]))
            .map(|_| ())
            .map_err(sql)
    }

    /// Adds the records in `records`, JSON documents one after another.
    /// Returns how many there were.
    pub fn add_cve_list(&self, records: impl Read) -> Result<u64> {
        let mut n = 0;
        for r in serde_json::Deserializer::from_reader(records).into_iter::<Value>() {
            let r = r.map_err(|e| e.to_string())?;
            self.add_cve_record(&r)?;
            n += 1;
        }
        Ok(n)
    }

    /// Adds CISA's catalogue of known exploited vulnerabilities.
    pub fn add_kev(&self, catalogue: &Value) -> Result<()> {
        let list = catalogue["vulnerabilities"]
            .as_array()
            .filter(|l| !l.is_empty())
            .ok_or("not a catalogue of known exploited vulnerabilities")?;
        let mut q = self
            .db
            .prepare_cached("INSERT OR REPLACE INTO kev VALUES (?, ?)")
            .map_err(sql)?;
        for v in list {
            let Some(cve) = v["cveID"].as_str() else {
                continue;
            };
            let data = json!({
                "dateAdded": v["dateAdded"],
                "dueDate": v["dueDate"],
                "ransomware": v["knownRansomwareCampaignUse"] == "Known",
            });
            q.execute((cve, data.to_string())).map_err(sql)?;
        }
        Ok(())
    }

    /// Adds the EPSS scores of a CSV file with the columns `cve`, `epss`
    /// and `percentile`.
    pub fn add_epss(&self, csv: impl std::io::BufRead) -> Result<()> {
        let mut q = self
            .db
            .prepare_cached("INSERT OR REPLACE INTO epss VALUES (?, ?, ?)")
            .map_err(sql)?;
        let mut any = false;
        for l in csv.lines() {
            let l = l.map_err(|e| e.to_string())?;
            if l.starts_with('#') || l.starts_with("cve,") || l.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = l.trim().split(',').collect();
            let row = match f[..] {
                [cve, score, percentile] => score
                    .parse::<f64>()
                    .ok()
                    .zip(percentile.parse::<f64>().ok())
                    .map(|(s, p)| (cve, s, p)),
                _ => None,
            };
            let row = row.ok_or_else(|| format!("not a line of EPSS scores: '{l}'"))?;
            q.execute(row).map_err(sql)?;
            any = true;
        }
        match any {
            true => Ok(()),
            false => Err("no EPSS scores".into()),
        }
    }
}

/// Reads a feed, giving each element of `vulnerabilities` to a function.
struct Feed<'a>(&'a dyn Fn(&Value) -> Result<()>);

impl<'de> DeserializeSeed<'de> for Feed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Feed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("an NVD 2.0 feed")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> std::result::Result<(), A::Error> {
        while let Some(k) = m.next_key::<String>()? {
            if k == "vulnerabilities" {
                m.next_value_seed(Records(self.0))?;
            } else {
                m.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

struct Records<'a>(&'a dyn Fn(&Value) -> Result<()>);

impl<'de> DeserializeSeed<'de> for Records<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> std::result::Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Records<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a list of vulnerabilities")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> std::result::Result<(), A::Error> {
        while let Some(v) = s.next_element::<Value>()? {
            (self.0)(&v).map_err(serde::de::Error::custom)?;
        }
        Ok(())
    }
}

pub struct Db {
    pub updated: i64,
    /// Whether it has the catalogue of known exploited vulnerabilities.
    pub has_kev: bool,
    has_epss: bool,
    /// Whether it has files that records of the CVE List name.
    pub has_files: bool,
    path: PathBuf,
    db: rusqlite::Connection,
}

impl Db {
    pub fn open(dir: &Path) -> Result<Db> {
        // An update may put a smaller file in place between the opening and
        // the look at the size.
        for _ in 0..2 {
            if let Ok(db) = Db::open_once(dir) {
                return Ok(db);
            }
        }
        Db::open_once(dir)
    }

    fn open_once(dir: &Path) -> Result<Db> {
        let path = dir.join(DB_FILE);
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .map_err(|e| unusable(&path, e))?;
        let mut db = Db {
            updated: 0,
            has_kev: false,
            has_epss: false,
            has_files: false,
            path,
            db,
        };
        let number = |q: &str| -> Result<i64> {
            db.db
                .query_row(q, [], |r| r.get(0))
                .map_err(|e| unusable(&db.path, e))
        };
        // SQLite reads the pages it needs, so a file that was cut off would
        // show only once a lookup needs what is gone.
        let size = number("PRAGMA page_count")? * number("PRAGMA page_size")?;
        let len = std::fs::metadata(&db.path).map_or(0, |m| m.len());
        if len < size as u64 {
            return Err(unusable(&db.path, "the file is incomplete"));
        }
        number("SELECT count(*) FROM (SELECT 1 FROM advisories LIMIT 1)")?;
        number("SELECT count(*) FROM (SELECT 1 FROM affected LIMIT 1)")?;
        let updated = number("SELECT updated FROM meta")?;
        // A database of an earlier version lacks some tables.
        let has = |t: &str| {
            let n = number(&format!(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '{t}'"
            ))?;
            Ok::<bool, String>(
                n == 1 && number(&format!("SELECT count(*) FROM (SELECT 1 FROM {t} LIMIT 1)"))? > 0,
            )
        };
        let (has_kev, has_epss, has_files) = (has("kev")?, has("epss")?, has("files")?);
        db.has_files = has_files;
        (db.updated, db.has_kev, db.has_epss) = (updated, has_kev, has_epss);
        Ok(db)
    }

    /// Adds what is known of the exploitation of a finding, by the CVEs it
    /// goes by.
    fn exploitation(&self, f: &mut Finding) -> Result<()> {
        use rusqlite::OptionalExtension;
        for cve in std::iter::once(&f.id).chain(&f.aliases) {
            if self.has_kev && f.exploited.is_none() {
                let data: Option<String> = self
                    .db
                    .prepare_cached("SELECT data FROM kev WHERE cve = ?")
                    .and_then(|mut q| q.query_row([cve], |r| r.get(0)).optional())
                    .map_err(|e| unusable(&self.path, e))?;
                f.exploited = data
                    .map(|d| serde_json::from_str(&d))
                    .transpose()
                    .map_err(|e| unusable(&self.path, e))?;
            }
            if self.has_epss {
                let epss: Option<(f64, f64)> = self
                    .db
                    .prepare_cached("SELECT score, percentile FROM epss WHERE cve = ?")
                    .and_then(|mut q| {
                        q.query_row([cve], |r| Ok((r.get(0)?, r.get(1)?)))
                            .optional()
                    })
                    .map_err(|e| unusable(&self.path, e))?;
                if epss.is_some_and(|(s, _)| f.epss.is_none_or(|(t, _)| s > t)) {
                    f.epss = epss;
                }
            }
        }
        Ok(())
    }

    /// Adds the files that the CVE records of a finding name. Each of its
    /// CVEs must have such a record.
    fn files(&self, f: &mut Finding) -> Result<()> {
        use rusqlite::OptionalExtension;
        if !self.has_files || f.affected.is_some() {
            return Ok(());
        }
        let mut files = BTreeSet::new();
        let names: BTreeSet<&String> = std::iter::once(&f.id).chain(&f.aliases).collect();
        for cve in names.into_iter().filter(|i| i.starts_with("CVE-")) {
            let data: Option<String> = self
                .db
                .prepare_cached("SELECT data FROM files WHERE cve = ?")
                .and_then(|mut q| q.query_row([cve], |r| r.get(0)).optional())
                .map_err(|e| unusable(&self.path, e))?;
            let Some(data) = data else { return Ok(()) };
            let data: Value = serde_json::from_str(&data).map_err(|e| unusable(&self.path, e))?;
            let list = |k: &str| {
                let names = data[k].as_array().into_iter().flatten();
                names
                    .filter_map(|n| n.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            };
            files.extend(list("files"));
            f.routines.extend(list("routines"));
        }
        if !files.is_empty() {
            f.affected = Some(Affected {
                code: Code::Files(files),
                source: Source::CveRecord,
            });
        }
        Ok(())
    }

    /// What is known of `key`, in the order of the published data. Each
    /// entry has the fields of the advisory and of what it affects.
    /// Whether it has advisories for the packages of an ecosystem.
    fn has_ecosystem(&self, eco: &str) -> Result<bool> {
        // `0` comes after `/`.
        let (from, to) = (format!("osv:{eco}/"), format!("osv:{eco}0"));
        self.db
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM affected WHERE key >= ? AND key < ?)",
                [from, to],
                |r| r.get(0),
            )
            .map_err(|e| unusable(&self.path, e))
    }

    fn entries(&self, key: &str) -> Result<Vec<Value>> {
        let mut q = self
            .db
            .prepare_cached(
                "SELECT v.data, a.data FROM affected a JOIN advisories v ON v.id = a.advisory
                 WHERE a.key = ? ORDER BY a.rowid",
            )
            .map_err(|e| unusable(&self.path, e))?;
        let rows = q
            .query_map([key], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| unusable(&self.path, e))?;
        let mut out = Vec::new();
        for r in rows {
            let (advisory, affected) = r.map_err(|e| unusable(&self.path, e))?;
            let parse = |t: &str| {
                serde_json::from_str::<Value>(t)
                    .map_err(|e| unusable(&self.path, format!("'{key}': {e}")))
            };
            let mut v = parse(&advisory)?;
            if let (Some(v), Value::Object(a)) = (v.as_object_mut(), parse(&affected)?) {
                v.extend(a);
            }
            out.push(v);
        }
        Ok(out)
    }
}

// ---- Matching ----

/// Whether `v` lies in one OSV range (`introduced`/`fixed`/`last_affected`
/// events in order).
fn in_osv_range(events: &Value, v: &str) -> bool {
    let mut affected = false;
    for e in events.as_array().into_iter().flatten() {
        if let Some(i) = e["introduced"].as_str() {
            if i == "0" || compare_versions(v, i) != Ordering::Less {
                affected = true;
            }
        } else if let Some(f) = e["fixed"].as_str() {
            if compare_versions(v, f) != Ordering::Less {
                affected = false;
            }
        } else if let Some(l) = e["last_affected"].as_str()
            && compare_versions(v, l) == Ordering::Greater
        {
            affected = false;
        }
    }
    affected
}

/// [`osv_matches`] for a package of the ecosystem `eco`, by its rules for
/// versions.
fn osv_matches_in(eco: &str, entry: &Value, version: &str) -> bool {
    if !matches!(eco, "NuGet" | "Maven" | "Packagist") {
        return osv_matches(entry, version);
    }
    let listed = json!({ "versions": entry["versions"] });
    if osv_matches(&listed, version) {
        return true;
    }
    // `dev-main` is at no place among the releases.
    if release_part(version).is_empty() {
        return false;
    }
    let mut ranges = json!({ "ranges": entry["ranges"] });
    for range in ranges["ranges"].as_array_mut().into_iter().flatten() {
        // Each event has one version, by what happened in it.
        for event in range.as_array_mut().into_iter().flatten() {
            for (_, v) in event.as_object_mut().into_iter().flatten() {
                if let Some(s) = v.as_str() {
                    *v = osv_version(eco, s).into();
                }
            }
        }
    }
    osv_matches(&ranges, &osv_version(eco, version))
}

fn osv_matches(entry: &Value, version: &str) -> bool {
    if entry["versions"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|x| x.as_str() == Some(version))
    {
        return true;
    }
    entry["ranges"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| in_osv_range(r, version))
}

fn nvd_matches(e: &Value, version: &str) -> bool {
    let rel = release_part(version);
    if rel.is_empty() {
        return false;
    }
    // `1.9.17p1` follows `1.9.17`, so the patch releases of one release are
    // compared by number.
    let cmp = |k: &str| {
        e[k].as_str().filter(|s| !s.is_empty()).map(|b| {
            let Some(n) = patch(b) else {
                return compare_versions(rel, b);
            };
            compare_versions(rel, release_part(b)).then(patch(version).unwrap_or(0).cmp(&n))
        })
    };
    match e["version"].as_str() {
        Some("*") | Some("-") | None => {}
        Some(v) => {
            let v = v.replace('\\', "");
            let update = e["update"].as_str().unwrap_or("*").replace('\\', "");
            // An entry that names more than the release has no other update.
            return match compare_versions(rel, &v) {
                Ordering::Equal => !other_update(version, &update),
                _ => compare_versions(version, &v) == Ordering::Equal,
            };
        }
    }
    let bounded = [
        "startIncluding",
        "startExcluding",
        "endIncluding",
        "endExcluding",
    ]
    .iter()
    .any(|k| e[*k].is_string());
    bounded
        && cmp("startIncluding").is_none_or(|o| o != Ordering::Less)
        && cmp("startExcluding").is_none_or(|o| o == Ordering::Greater)
        && cmp("endIncluding").is_none_or(|o| o != Ordering::Greater)
        && cmp("endExcluding").is_none_or(|o| o == Ordering::Less)
}

/// A component of the SBOM, as scanning sees it.
#[derive(Clone, Debug, Default)]
pub struct Target {
    pub bom_ref: String,
    pub name: String,
    pub version: String,
    pub purls: Vec<String>,
    pub cpe: Option<String>,
    pub patches: Vec<Patch>,
    /// The store paths of its outputs.
    pub paths: Vec<String>,
    /// Whether its name and version are only words in the name of a
    /// derivation without a source.
    pub generated: bool,
    /// The derivation whose outputs it only arranges anew.
    pub repackages: Option<String>,
}

impl Target {
    /// The patches that fix the vulnerability of `entry`, which goes by
    /// `ids`: they name each of its CVEs, or are all the commits that the
    /// advisory gives. An advisory gives several commits for a fix in parts
    /// and for one fix on several branches, and does not say which.
    fn fix(&self, entry: &Value, ids: &BTreeSet<String>) -> Vec<&Patch> {
        let cves: BTreeSet<&String> = ids.iter().filter(|i| i.starts_with("CVE-")).collect();
        let named = |c: &&String| self.patches.iter().any(|p| p.cves.contains(*c));
        if !cves.is_empty() && cves.iter().all(named) {
            let names = |p: &&Patch| p.cves.iter().any(|c| cves.contains(c));
            return self.patches.iter().filter(names).collect();
        }
        let commit = |p: &Patch| {
            let url = p.url.as_deref().filter(|_| !p.partial)?;
            crate::patches::commit(url)
        };
        let fixes: BTreeSet<&str> = entry["fixes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let applied: BTreeSet<String> = self.patches.iter().filter_map(commit).collect();
        if fixes.is_empty() || !fixes.iter().all(|f| applied.contains(*f)) {
            return Vec::new();
        }
        let is_fix = |p: &&Patch| commit(p).is_some_and(|c| fixes.contains(c.as_str()));
        self.patches.iter().filter(is_fix).collect()
    }
}

/// The components of a CycloneDX document, nested ones included, with the
/// purls of their `cranix:purl` properties. A file without a purl or CPE is
/// part of the component around it.
pub fn targets(doc: &Value) -> Result<Vec<Target>> {
    if doc["bomFormat"] != "CycloneDX" {
        return Err("the SBOM is not a CycloneDX document".into());
    }
    let mut out = Vec::new();
    fn visit(c: &Value, out: &mut Vec<Target>) {
        let part = c["type"] == "file" && !c["purl"].is_string() && !c["cpe"].is_string();
        if !part
            && let (Some(name), Some(r)) = (
                c["name"].as_str(),
                c["bom-ref"]
                    .as_str()
                    .or(c["purl"].as_str())
                    .or(c["name"].as_str()),
            )
        {
            let mut purls: Vec<String> =
                c["purl"].as_str().map(str::to_string).into_iter().collect();
            purls.extend(
                c["properties"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|p| p["name"] == "cranix:purl")
                    .filter_map(|p| p["value"].as_str().map(str::to_string)),
            );
            out.push(Target {
                bom_ref: r.to_string(),
                name: name.to_string(),
                version: c["version"].as_str().unwrap_or("").to_string(),
                purls,
                cpe: c["cpe"].as_str().map(str::to_string),
                patches: crate::cyclonedx::read_patches(c),
                generated: property(c, GENERATED).is_some(),
                repackages: property(c, REPACKAGES).map(str::to_string),
                paths: c["properties"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|p| p["name"] == "nix:store_path")
                    .filter_map(|p| p["value"].as_str().map(str::to_string))
                    .collect(),
            });
        }
        for n in c["components"].as_array().into_iter().flatten() {
            visit(n, out);
        }
    }
    if doc["metadata"]["component"].is_object() {
        visit(&doc["metadata"]["component"], &mut out);
    }
    for c in doc["components"].as_array().into_iter().flatten() {
        visit(c, &mut out);
    }
    Ok(out)
}

/// One vulnerability of one product and version.
#[derive(Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    pub severity: Severity,
    pub score: Option<f64>,
    /// The CVSS 3 vector that the score is from.
    pub vector: Option<String>,
    /// `osv:<ecosystem>/<package>` or `nvd:<product>`.
    pub matched: String,
    pub version: String,
    /// The components, by `bom-ref`, with the purl a statement can name.
    pub components: Vec<(String, String, Option<String>)>,
    /// The VEX status, or `None` while nobody assessed it.
    pub status: Option<String>,
    pub justification: Option<String>,
    /// The entry in CISA's catalogue of known exploited vulnerabilities.
    pub exploited: Option<Value>,
    /// The EPSS score and its percentile.
    pub epss: Option<(f64, f64)>,
    /// The code that the vulnerability is in, where that is known.
    pub affected: Option<Affected>,
    /// The functions that an advisory names.
    pub routines: BTreeSet<String>,
    /// The commits that fix it, with the addresses of their patches.
    pub fixes: BTreeMap<String, Option<String>>,
}

/// A vulnerability that a patch of a component fixes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Patched {
    pub id: String,
    pub aliases: Vec<String>,
    pub name: String,
    pub version: String,
    /// The addresses or the file names of the patches.
    pub patches: Vec<String>,
}

/// What a scan finds, and what it clears.
#[derive(Clone, Debug, Default)]
pub struct Scan {
    pub findings: Vec<Finding>,
    pub cleared: Vec<Cleared>,
    pub patched: Vec<Patched>,
    pub others: Vec<Other>,
}

/// A CVE of the NVD for the name and version of a component, that is about
/// something else.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Other {
    pub id: String,
    pub bom_ref: String,
    pub name: String,
    pub version: String,
    pub reason: String,
}

/// A CVE that the NVD has for the version, and that the kernel developers
/// say its stable series has fixed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cleared {
    pub id: String,
    /// The name of the component that is the kernel.
    pub name: String,
    pub version: String,
    /// The version of the series that has the fix.
    pub fixed: String,
}

/// The key of the kernel's records in OSV.
const KERNEL: &str = "osv:Linux/Kernel";

/// The stable series of a kernel version: `6.18` of `6.18.70`, `2.6.32` of
/// `2.6.32.71`.
fn series(v: &str) -> Vec<u32> {
    let parts = release_part(v).split('.').map(|p| p.parse().unwrap_or(0));
    let mut parts: Vec<u32> = parts.collect();
    let n = match parts.starts_with(&[2, 6]) {
        true => 3,
        false => 2,
    };
    parts.resize(n, 0);
    parts
}

/// A kernel version with the zero that OSV writes in some places only: it
/// ends one range with `6.18` and starts the next with `6.18.0`.
fn kernel_version(v: &str) -> String {
    let release = release_part(v);
    match release.split('.').count() == series(v).len() {
        true => format!("{release}.0"),
        false => release.to_string(),
    }
}

/// The records of the kernel, by CVE, with versions as [`kernel_version`]
/// writes them.
fn kernel_records(db: &Db) -> Result<BTreeMap<String, Vec<Value>>> {
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for mut e in db.entries(KERNEL)? {
        let Some(id) = e["id"].as_str().map(str::to_string) else {
            continue;
        };
        let ranges = e["ranges"].as_array_mut().into_iter().flatten();
        for event in ranges.flat_map(|r| r.as_array_mut().into_iter().flatten()) {
            for v in event
                .as_object_mut()
                .into_iter()
                .flat_map(|o| o.values_mut())
            {
                if let Some(padded) = v.as_str().filter(|v| *v != "0").map(kernel_version) {
                    *v = padded.into();
                }
            }
        }
        out.entry(id).or_default().push(e);
    }
    Ok(out)
}

/// The last version in the series of `version` that fixed a CVE with `records`,
/// if `version` has it. A series that they do not name is not known to be
/// fixed: OSV leaves out the ranges that end with a release of the mainline.
/// A fix in `X.Y.0` ends the range of the series before. A release candidate
/// may come before the fix.
fn fixed_in_series(records: &[Value], version: &str) -> Option<String> {
    let release = kernel_version(version);
    let candidate = matches!(suffix(after_release(version)), Some((Suffix::Candidate, _)));
    if candidate || records.iter().any(|e| osv_matches(e, &release)) {
        return None;
    }
    let first = series(version).len();
    records
        .iter()
        .flat_map(|e| e["ranges"].as_array().into_iter().flatten())
        .flat_map(|r| r.as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .filter(|f| {
            series(f) == series(version)
                && f.split('.').nth(first) != Some("0")
                && compare_versions(&release, f) != Ordering::Less
        })
        .max_by(|a, b| compare_versions(a, b))
        .map(str::to_string)
}

/// Packages whose vulnerabilities the NVD has, some or all, under another name:
/// the package, and that vendor and product.
const OTHER_NAMES: &[(&str, &str, &str)] = &[
    ("curl", "haxx", "libcurl"),
    ("expat", "libexpat_project", "libexpat"),
    ("nodejs", "nodejs", "node.js"),
    ("nodejs-slim", "nodejs", "node.js"),
    ("python2", "python", "python"),
    ("python3", "python", "python"),
    ("python3-minimal", "python", "python"),
];

/// The vendor, if one is known, and the product by which the NVD knows a
/// component.
fn cpe_product(t: &Target) -> (Option<String>, String) {
    let (vendor, product) = match t.cpe.as_deref().map(|c| c.split(':').collect::<Vec<_>>()) {
        Some(f) if f.len() > 4 => (
            Some(f[3].to_string()).filter(|v| v != "*"),
            f[4].replace('\\', "").to_lowercase(),
        ),
        _ => (None, t.name.to_lowercase()),
    };
    // The modules of a kernel are named `linux` and have no vendor. The
    // products of that name in the NVD are distributions.
    match (vendor, product.as_str()) {
        (None, "linux") => (Some("linux".to_string()), "linux_kernel".to_string()),
        (vendor, _) => (vendor, product),
    }
}

/// The systems whose extensions the NVD lists by their own names, as the
/// `target_sw` of a CPE.
const HOSTS: &[&str] = &[
    "wordpress",
    "drupal",
    "joomla!",
    "typo3",
    "magento",
    "prestashop",
    "opencart",
    "shopify",
    "moodle",
    "mediawiki",
    "jenkins",
    "jira",
    "confluence",
];

/// The languages in `target_sw`, with the type of the purls of their
/// packages.
const LANGUAGES: &[(&str, &str)] = &[
    ("perl", "cpan"),
    ("python", "pypi"),
    ("node.js", "npm"),
    ("ruby", "gem"),
    ("rust", "cargo"),
];

/// What the product of the entry `e` of the NVD is for, if `t` only has
/// its name. `hosts` are the systems that the SBOM has, whose extensions
/// may be in it.
fn for_another_platform(e: &Value, t: &Target, hosts: &BTreeSet<&str>) -> Option<String> {
    let sw = e["targetSw"].as_str()?.replace('\\', "").to_lowercase();
    if HOSTS.contains(&sw.as_str()) {
        return (!hosts.contains(sw.as_str())).then_some(sw);
    }
    let is = |ty: &str| t.purls.iter().any(|p| p.starts_with(&format!("pkg:{ty}/")));
    let (_, ty) = LANGUAGES.iter().find(|(l, _)| *l == sw)?;
    (!is(ty) && LANGUAGES.iter().any(|(_, ty)| is(ty))).then_some(sw)
}

/// Whether the advisories of an ecosystem are asked about `t`, and not the
/// NVD.
fn in_ecosystem(t: &Target) -> bool {
    t.purls.iter().any(|p| {
        parse_purl(p).is_some_and(|(ty, _, v)| v.is_some() && osv_ecosystem(&ty).is_some())
    })
}

/// The ecosystems of packages in `targets` for which `db` has no advisory.
pub fn lacking_ecosystems(db: &Db, targets: &[Target]) -> Result<Vec<&'static str>> {
    let purls = targets.iter().flat_map(|t| &t.purls);
    let named = purls.filter_map(|p| osv_ecosystem(&parse_purl(p)?.0));
    let mut out = Vec::new();
    for eco in named.collect::<BTreeSet<_>>() {
        if !db.has_ecosystem(eco)? {
            out.push(eco);
        }
    }
    Ok(out)
}

/// Whether `targets` have a kernel and `db` has no records of its
/// developers.
pub fn lacks_kernel_records(db: &Db, targets: &[Target]) -> Result<bool> {
    let kernel = |t: &Target| !t.version.is_empty() && cpe_product(t).1 == "linux_kernel";
    Ok(targets.iter().any(kernel) && db.entries(KERNEL)?.is_empty())
}

/// The packages of a Go module that an entry of an advisory names.
fn packages(e: &Value) -> Option<Affected> {
    let names = e["packages"].as_array()?.iter();
    Some(Affected {
        code: Code::Packages {
            module: e["module"].as_str()?.to_string(),
            packages: names
                .map(|p| p.as_str().map(str::to_string))
                .collect::<Option<_>>()?,
        },
        source: Source::Advisory,
    })
}

/// Gives the advisories of a Go module that name no packages, as those of
/// GitHub, the packages that Go's own advisory on the same vulnerability
/// names.
fn share_packages(entries: &mut [Value], module: &str) {
    let ids = |e: &Value| -> Vec<String> {
        let aliases = e["aliases"].as_array().into_iter().flatten();
        std::iter::once(&e["id"])
            .chain(aliases)
            .filter_map(|i| i.as_str().map(str::to_string))
            .collect()
    };
    let mut known: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // Such an advisory without packages is about the whole module.
    let whole = |e: &&Value| {
        e["packages"].is_null() && e["id"].as_str().is_some_and(|i| i.starts_with("GO-"))
    };
    let whole: BTreeSet<String> = entries.iter().filter(whole).flat_map(ids).collect();
    for e in entries.iter() {
        let Some(p) = e["packages"].as_array() else {
            continue;
        };
        for id in ids(e) {
            let p = p.iter().filter_map(|p| p.as_str().map(str::to_string));
            known.entry(id).or_default().extend(p);
        }
    }
    for e in entries {
        e["module"] = module.into();
        let own = e["id"].as_str().is_some_and(|i| i.starts_with("GO-"));
        if own || !e["packages"].is_null() {
            continue;
        }
        let ids = ids(e);
        let unknown = |i: &String| i.starts_with("CVE-") && !known.contains_key(i);
        let shared: BTreeSet<&String> = ids.iter().filter_map(|i| known.get(i)).flatten().collect();
        let whole = ids.iter().any(|i| whole.contains(i));
        if !shared.is_empty() && !whole && !ids.iter().any(unknown) {
            e["packages"] = json!(shared);
        }
    }
}

/// Matches `targets` against `db`. The findings that are known to be
/// exploited come first, then those with the highest EPSS and CVSS scores.
/// A vulnerability that `statements` have as affected or under investigation
/// is a finding, whatever the patches and the kernel developers say.
pub fn scan(db: &Db, targets: &[Target], statements: &[Statement]) -> Result<Scan> {
    let kept = |ids: &BTreeSet<String>, t: &Target, purl: Option<&str>| {
        assessment(statements, ids, &t.bom_ref, purl)
            .is_some_and(|s| s.status == "affected" || s.status == "under_investigation")
    };
    let mut patched = BTreeSet::new();
    let mut kernel: Option<BTreeMap<String, Vec<Value>>> = None;
    let none = BTreeMap::new();
    let mut cleared = BTreeSet::new();
    let mut by_key: BTreeMap<(String, String, String), Finding> = BTreeMap::new();
    let mut add = |id: String,
                   e: &Value,
                   matched: String,
                   version: &str,
                   t: &Target,
                   purl: Option<String>| {
        let mut ids: BTreeSet<String> = BTreeSet::from([id.clone()]);
        ids.extend(
            e["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_string)),
        );
        let fix = t.fix(e, &ids);
        if !fix.is_empty() && !kept(&ids, t, purl.as_deref()) {
            patched.insert(Patched {
                aliases: ids.iter().filter(|i| **i != id).cloned().collect(),
                id,
                name: t.name.clone(),
                version: version.to_string(),
                patches: fix
                    .iter()
                    .map(|p| p.url.clone().unwrap_or_else(|| p.name.clone()))
                    .collect(),
            });
            return;
        }
        let key = (id.clone(), matched.clone(), version.to_string());
        // An advisory can have several entries for a module, each with some
        // of the packages.
        if let Some(f) = by_key.get_mut(&key) {
            f.affected = match (f.affected.take(), packages(e)) {
                (Some(mut a), Some(b)) => {
                    if let (
                        Code::Packages { packages, .. },
                        Code::Packages { packages: more, .. },
                    ) = (&mut a.code, b.code)
                    {
                        packages.extend(more);
                    }
                    Some(a)
                }
                _ => None,
            };
        }
        let f = by_key.entry(key).or_insert_with(|| Finding {
            id,
            aliases: e["aliases"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect(),
            summary: e["summary"].as_str().map(str::to_string),
            severity: e["severity"]
                .as_str()
                .map_or(Severity::Unknown, Severity::from_name),
            score: e["score"].as_f64(),
            vector: e["vector"].as_str().map(str::to_string),
            matched,
            version: version.to_string(),
            components: Vec::new(),
            status: None,
            justification: None,
            exploited: None,
            epss: None,
            affected: packages(e),
            routines: e["routines"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| r.as_str().map(str::to_string))
                .collect(),
            fixes: crate::affected::fixes(e),
        });
        if !f.components.iter().any(|(r, _, _)| *r == t.bom_ref) {
            f.components.push((t.bom_ref.clone(), t.name.clone(), purl));
        }
    };
    // The packages that are matched with the NVD.
    let packages: BTreeSet<(String, &str)> = targets
        .iter()
        .filter(|t| !t.generated && !in_ecosystem(t))
        .map(|t| (cpe_product(t).1, t.version.as_str()))
        .collect();
    let has = |h: &str| targets.iter().any(|t| t.name.to_lowercase().contains(h));
    let hosts: BTreeSet<&str> = HOSTS
        .iter()
        .copied()
        .filter(|h| has(h.trim_end_matches('!')))
        .collect();
    let mut others = BTreeSet::new();
    for t in targets {
        let mut ecosystem_matched = false;
        for p in &t.purls {
            let Some((ty, name, Some(version))) = parse_purl(p) else {
                continue;
            };
            let Some(eco) = osv_ecosystem(&ty) else {
                continue;
            };
            ecosystem_matched = true;
            let name = osv_name(eco, &name);
            let key = format!("{eco}/{name}");
            let mut entries = db.entries(&format!("osv:{key}"))?;
            if eco == "Go" {
                share_packages(&mut entries, &name);
            }
            for e in &entries {
                if osv_matches_in(eco, e, &version) {
                    add(
                        e["id"].as_str().unwrap_or("?").to_string(),
                        e,
                        format!("osv:{key}"),
                        &version,
                        t,
                        Some(p.clone()),
                    );
                }
            }
        }
        // Packages of an ecosystem have their advisories; the rest goes
        // by CPE product.
        if ecosystem_matched || t.version.is_empty() {
            continue;
        }
        let (vendor, product) = cpe_product(t);
        let release = release_part(&t.version);
        // `dbus-1` is named after D-Bus 1.16.4, which is scanned itself. With
        // a dot it is a release of its own.
        let major = t.version.bytes().all(|b| b.is_ascii_digit());
        let named_after = packages
            .iter()
            .filter(|_| t.generated && product != "linux_kernel" && !release.is_empty())
            .find(|(p, v)| {
                let rest = v.strip_prefix(t.version.as_str());
                let same = |r: &str| r.is_empty() || major && r.starts_with('.');
                // `python3-3.13.1-env` has the packages of an environment.
                let more = t.version.strip_prefix(*v);
                let more = more.is_some_and(|r| r.starts_with('-'));
                *p == product && (more || rest.is_some_and(same))
            })
            .map(|(p, v)| format!("generated, and named after {p} {v}"));
        let own = match product == "linux_kernel" && !release.is_empty() {
            true => match &mut kernel {
                Some(k) => &*k,
                empty => &*empty.insert(kernel_records(db)?),
            },
            false => &none,
        };
        let mut found = BTreeSet::new();
        let purl = t
            .purls
            .iter()
            .find(|p| p.starts_with("pkg:nix/"))
            .or(t.purls.first())
            .cloned();
        let mut seen = BTreeSet::new();
        let names = [
            product.clone(),
            product.replace('-', "_"),
            product.replace('_', "-"),
        ]
        .map(|p| (vendor.clone(), p));
        let other_names = OTHER_NAMES
            .iter()
            .filter(|(p, v, _)| *p == product && vendor.as_deref().is_none_or(|own| own == *v));
        let other_names = other_names.map(|(_, v, p)| (Some(v.to_string()), p.to_string()));
        for (vendor, prod) in names.into_iter().chain(other_names) {
            if !seen.insert(prod.clone()) {
                continue;
            }
            for e in &db.entries(&format!("nvd:{prod}"))? {
                if vendor
                    .as_deref()
                    .is_some_and(|v| e["vendor"].as_str() != Some(v))
                {
                    continue;
                }
                if nvd_matches(e, &t.version) {
                    let id = e["id"].as_str().unwrap_or("?");
                    let ids = BTreeSet::from([id.to_string()]);
                    if let Some(fixed) = own
                        .get(id)
                        .and_then(|o| fixed_in_series(o, &t.version))
                        .filter(|_| !kept(&ids, t, purl.as_deref()))
                    {
                        cleared.insert(Cleared {
                            id: id.to_string(),
                            name: t.name.clone(),
                            version: release.to_string(),
                            fixed,
                        });
                        continue;
                    }
                    let platform = || {
                        let sw = for_another_platform(e, t, &hosts)?;
                        Some(format!("the product is for {sw}"))
                    };
                    if let Some(reason) = named_after
                        .clone()
                        .or_else(platform)
                        .filter(|_| !kept(&ids, t, purl.as_deref()))
                    {
                        others.insert(Other {
                            id: id.to_string(),
                            bom_ref: t.bom_ref.clone(),
                            name: t.name.clone(),
                            version: t.version.clone(),
                            reason,
                        });
                        continue;
                    }
                    found.insert(id.to_string());
                    add(
                        id.to_string(),
                        e,
                        format!("nvd:{product}"),
                        release_part(&t.version),
                        t,
                        purl.clone(),
                    );
                }
            }
        }
        let version = kernel_version(&t.version);
        for (id, records) in own {
            let e = records.iter().find(|e| osv_matches(e, &version));
            if let Some(e) = e.filter(|_| !found.contains(id)) {
                add(id.clone(), e, KERNEL.to_string(), release, t, purl.clone());
            }
        }
    }
    let mut out: Vec<Finding> = by_key.into_values().collect();
    for f in &mut out {
        f.components.sort();
        db.exploitation(f)?;
        db.files(f)?;
    }
    out.sort_by(|a, b| {
        let epss = |f: &Finding| f.epss.map_or(-1.0, |e| e.0);
        b.exploited
            .is_some()
            .cmp(&a.exploited.is_some())
            .then(epss(b).total_cmp(&epss(a)))
            .then(b.score.unwrap_or(-1.0).total_cmp(&a.score.unwrap_or(-1.0)))
            .then_with(|| a.id.cmp(&b.id))
    });
    // Another entry of the CVE can be about the component.
    let is_found = |o: &Other| {
        let of = |f: &Finding| f.components.iter().any(|(r, _, _)| *r == o.bom_ref);
        out.iter().any(|f| f.id == o.id && of(f))
    };
    let others = others.into_iter().filter(|o| !is_found(o)).collect();
    Ok(Scan {
        findings: out,
        others,
        cleared: cleared.into_iter().collect(),
        patched: patched.into_iter().collect(),
    })
}

// ---- OpenVEX ----

/// One statement of an OpenVEX document.
#[derive(Clone, Debug)]
pub struct Statement {
    /// The vulnerability name and its aliases.
    pub vulnerability: Vec<String>,
    /// Product identifiers: purls, or `bom-ref`s of the SBOM.
    pub products: Vec<String>,
    pub status: String,
    pub justification: Option<String>,
    pub timestamp: Option<String>,
}

const STATUSES: &[&str] = &["not_affected", "affected", "fixed", "under_investigation"];

/// Reads the statements of an OpenVEX document (`@context` of
/// `openvex.dev`), versions 0.0.1 and 0.2.0, or of a CSAF 2.0 document.
pub fn read_vex(doc: &Value) -> Result<Vec<Statement>> {
    if doc["document"]["csaf_version"].is_string() {
        return crate::advisory::read(doc);
    }
    if !doc["@context"]
        .as_str()
        .is_some_and(|c| c.contains("openvex.dev"))
    {
        return Err("neither an OpenVEX nor a CSAF document".into());
    }
    let mut out = Vec::new();
    for (i, s) in doc["statements"]
        .as_array()
        .ok_or("OpenVEX document without statements")?
        .iter()
        .enumerate()
    {
        let mut vulnerability = Vec::new();
        match &s["vulnerability"] {
            Value::String(v) => vulnerability.push(v.clone()),
            v => {
                vulnerability.extend(v["name"].as_str().or(v["@id"].as_str()).map(str::to_string));
                vulnerability.extend(
                    v["aliases"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|a| a.as_str().map(str::to_string)),
                );
            }
        }
        let products: Vec<String> = s["products"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|p| match p {
                Value::String(x) => Some(x.clone()),
                p => p["@id"]
                    .as_str()
                    .or(p["identifiers"]["purl"].as_str())
                    .map(str::to_string),
            })
            .collect();
        let status = s["status"].as_str().unwrap_or("").to_string();
        if !STATUSES.contains(&status.as_str()) {
            return Err(format!(
                "statement {} has status '{status}'; use {}",
                i + 1,
                STATUSES.join(", ")
            ));
        }
        let justification = s["justification"]
            .as_str()
            .or(s["impact_statement"].as_str())
            .map(str::to_string);
        if status == "not_affected" && justification.is_none() {
            return Err(format!(
                "statement {} is not_affected without a justification or impact_statement",
                i + 1
            ));
        }
        if vulnerability.is_empty() || products.is_empty() {
            return Err(format!(
                "statement {} names no vulnerability or no product",
                i + 1
            ));
        }
        out.push(Statement {
            vulnerability,
            products,
            status,
            justification,
            timestamp: s["timestamp"].as_str().map(str::to_string),
        });
    }
    Ok(out)
}

/// Whether the product identifier `id` names the component `(bom_ref,
/// purl)`: the same `bom-ref`, or the same purl, where a purl without a
/// version names every version.
fn names(id: &str, bom_ref: &str, purl: Option<&str>) -> bool {
    if id == bom_ref {
        return true;
    }
    let (Some(a), Some(b)) = (parse_purl(id), purl.and_then(parse_purl)) else {
        return false;
    };
    a.0 == b.0
        && a.1.eq_ignore_ascii_case(&b.1)
        && a.2.as_ref().is_none_or(|v| Some(v) == b.2.as_ref())
}

/// The last statement on a vulnerability that goes by `ids`, for a component.
pub(crate) fn assessment<'a>(
    statements: &'a [Statement],
    ids: &BTreeSet<String>,
    bom_ref: &str,
    purl: Option<&str>,
) -> Option<&'a Statement> {
    statements
        .iter()
        .filter(|s| s.vulnerability.iter().any(|v| ids.contains(v)))
        .rfind(|s| s.products.iter().any(|p| names(p, bom_ref, purl)))
}

/// Gives `f` the status of its components. One that nobody assessed leaves
/// the finding unassessed, and `affected` counts more.
pub fn restate(f: &mut Finding, statements: &[Statement]) {
    let ids: BTreeSet<String> = std::iter::once(&f.id).chain(&f.aliases).cloned().collect();
    let of = f.components.iter();
    let said: Option<Vec<&Statement>> = of
        .map(|c| assessment(statements, &ids, &c.0, c.2.as_deref()))
        .collect();
    let worst = said
        .into_iter()
        .flatten()
        .max_by_key(|s| s.status == "affected");
    f.status = worst.map(|s| s.status.clone());
    f.justification = worst.and_then(|s| s.justification.clone());
}

/// Applies `statements` to `findings`; later statements win. Returns the
/// findings that remain: those not assessed `not_affected` or `fixed` for
/// every one of their components.
pub fn apply_vex(findings: Vec<Finding>, statements: &[Statement]) -> (Vec<Finding>, usize) {
    let mut remaining = Vec::new();
    let mut suppressed = 0;
    for mut f in findings {
        let ids: BTreeSet<String> = std::iter::once(&f.id).chain(&f.aliases).cloned().collect();
        let mut open = Vec::new();
        for c in &f.components {
            let st = assessment(statements, &ids, &c.0, c.2.as_deref());
            match st {
                Some(s) if s.status == "not_affected" || s.status == "fixed" => {}
                _ => open.push(c.clone()),
            }
        }
        if open.is_empty() {
            suppressed += 1;
            continue;
        }
        f.components = open;
        restate(&mut f, statements);
        remaining.push(f);
    }
    (remaining, suppressed)
}

/// The report of the remaining findings.
pub fn report(
    db: &Db,
    findings: &[Finding],
    scan: &Scan,
    suppressed: usize,
    dismissed: &[Dismissed],
) -> Value {
    json!({
        "withoutFiles": findings.iter().filter(|f| f.affected.is_none()).count(),
        "notCompiled": dismissed.iter().map(|d| json!({
            "id": d.id,
            "aliases": d.aliases,
            "bom-ref": d.bom_ref,
            "name": d.name,
            "version": d.version,
            "affected": d.affected.json(),
            "notCompiled": d.not_compiled,
            "derivation": d.derivation,
        })).collect::<Vec<_>>(),
        "database": { "updated": db.updated },
        "suppressed": suppressed,
        "fixedInSeries": scan.cleared.iter().map(|c| json!({
            "id": c.id,
            "name": c.name,
            "version": c.version,
            "fixed": c.fixed,
            "source": KERNEL,
        })).collect::<Vec<_>>(),
        "otherProducts": scan.others.iter().map(|o| json!({
            "id": o.id,
            "component": o.bom_ref,
            "name": o.name,
            "version": o.version,
            "reason": o.reason,
        })).collect::<Vec<_>>(),
        "fixedByPatch": scan.patched.iter().map(|p| json!({
            "id": p.id,
            "name": p.name,
            "version": p.version,
            "patches": p.patches,
        })).collect::<Vec<_>>(),
        "findings": findings.iter().map(|f| json!({
            "id": f.id,
            "aliases": f.aliases,
            "summary": f.summary,
            "severity": f.severity.name(),
            "score": f.score,
            "exploited": f.exploited,
            "epss": f.epss.map(|(score, percentile)| json!({ "score": score, "percentile": percentile })),
            "matchedBy": f.matched,
            "version": f.version,
            "status": f.status.clone().unwrap_or_else(|| "unassessed".into()),
            "justification": f.justification,
            "affected": f.affected.as_ref().map(Affected::json),
            "routines": f.routines,
            "components": f.components.iter().map(|(r, n, p)| json!({ "bom-ref": r, "name": n, "purl": p })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        use Ordering::*;
        assert_eq!(compare_versions("1.10", "1.9"), Greater);
        assert_eq!(compare_versions("v1.2.0", "1.2"), Greater);
        assert_eq!(compare_versions("1.0rc1", "1.0"), Less);
        assert_eq!(compare_versions("1.0.0-beta.2", "1.0.0-beta.10"), Less);
        assert_eq!(compare_versions("3.0.13", "3.0.13"), Equal);
        assert_eq!(compare_versions("2.0.1", "2.0.01"), Equal);
        // A package manager can have rules of its own.
        let order = |eco, a, b| compare_versions(&osv_version(eco, a), &osv_version(eco, b));
        assert_eq!(order("Maven", "31.1-jre", "31.1"), Equal);
        assert_eq!(order("Maven", "4.1.100.Final", "4.1.100"), Equal);
        assert_eq!(order("Maven", "9.4.51.v20230217", "9.4.52.v20230823"), Less);
        assert_eq!(order("Maven", "9.0.0.v20130308", "9.0.7"), Less);
        assert_eq!(order("Maven", "7.0.0.jre8", "7.0.1"), Less);
        assert_eq!(order("Packagist", "2.0.0-p5", "2.0.3"), Less);
        assert_eq!(order("Maven", "0.17.0-incubating", "0.17.0"), Equal);
        assert_eq!(order("Maven", "2.0-beta9", "2.0"), Less);
        assert_eq!(order("Maven", "2.0-b9", "2.0"), Less);
        assert_eq!(order("Maven", "1.0", "1.0.0"), Equal);
        assert_eq!(order("NuGet", "8.0.0-ci.1", "8.0"), Less);
        assert_eq!(order("NuGet", "8.0.1+abc", "8.0.1"), Equal);
        assert_eq!(order("Packagist", "2.4.6-p3", "2.4.6-p5"), Less);
        assert_eq!(order("Packagist", "v2.4.6-p3", "2.4.6"), Greater);
        assert_eq!(order("Packagist", "2.4.6-p3", "2.4.7"), Less);
        assert_eq!(order("Hex", "1.0.0-rc.1", "1.0.0"), Less);
        assert_eq!(release_part("5.2p37"), "5.2");
        assert_eq!(release_part("1.2.3-unstable-2024"), "1.2.3");
        assert_eq!(release_part("unstable"), "");
    }

    #[test]
    fn cvss() {
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(
            cvss3_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:L"),
            Some(1.8)
        );
        assert_eq!(cvss3_score("CVSS:2.0/AV:N"), None);
        assert!(
            Threshold::parse("high")
                .unwrap()
                .fails(Severity::Critical, false)
        );
        assert!(
            !Threshold::parse("high")
                .unwrap()
                .fails(Severity::Medium, false)
        );
        assert!(
            Threshold::parse("critical")
                .unwrap()
                .fails(Severity::Unknown, false)
        );
        assert!(Threshold::parse("any").unwrap().fails(Severity::Low, false));
        assert!(Threshold::parse("nope").is_err());
        assert!(Threshold::parse("low,high").is_err());
        let t = Threshold::parse("exploited").unwrap();
        assert!(t.fails(Severity::Low, true) && !t.fails(Severity::Critical, false));
        let t = Threshold::parse("high,exploited").unwrap();
        assert!(t.fails(Severity::Low, true) && t.fails(Severity::High, false));
        assert!(!t.fails(Severity::Medium, false));
    }

    #[test]
    fn patch_releases() {
        assert_eq!(patch("1.9.17p2"), Some(2));
        assert_eq!(patch("10.6-p2-doc"), Some(2));
        for v in ["1.9.17", "1.0pre1", "1.0-patched", "2.0p", "1.0p1a"] {
            assert_eq!(patch(v), None, "{v}");
        }
        let e = |version: &str, update: &str| json!({ "version": version, "update": update });
        for (entry, version, matches) in [
            (e("1.9.17", "-"), "1.9.17", true),
            (e("1.9.17", "-"), "1.9.17p2", false),
            (e("1.9.17", "p1"), "1.9.17p2", false),
            (e("1.9.17", "p2"), "1.9.17p2", true),
            (e("1.9.17", "p2"), "1.9.17", false),
            (e("1.9.17", "*"), "1.9.17p2", true),
            (e("3.0", "rc1"), "3.0-rc1", true),
            (e("3.0", "rc1"), "3.0", false),
            (e("3.0", "-"), "3.0-modules", true),
            (e("9.3p1", "-"), "9.3p1", true),
            (e("7.0.7.7", "*"), "7.0.7-7", true),
            (e("7.0.7.7", "-"), "7.0.7-7", true),
            (e("7.0.7.7", "*"), "7.0.7-8", false),
            (e("3.15.0", "alpha2"), "3.15.0a2", true),
            (e("3.15.0", "alpha3"), "3.15.0a2", false),
            (e("3.15.0", "beta1"), "3.15.0b1", true),
            (e("8", "update302"), "8u302-b08", true),
            (e("8", "update_302"), "8u302", true),
            (e("8", "update301"), "8u302", false),
            (e("2.0.0", "rc1"), "2.0.0-rc.1", true),
            (e("2.0.0", "beta2"), "2.0.0-beta.2", true),
            (e("2.4", "sp1"), "2.4", true),
            (json!({ "version": "1.9.17" }), "1.9.17p2", true),
            (
                json!({ "version": "*", "endExcluding": "1.9.17p1" }),
                "1.9.17p2",
                false,
            ),
            (
                json!({ "version": "*", "endExcluding": "1.9.17p1" }),
                "1.9.17",
                true,
            ),
            (
                json!({ "version": "*", "endIncluding": "5.2" }),
                "5.2p37",
                true,
            ),
        ] {
            assert_eq!(nvd_matches(&entry, version), matches, "{entry} {version}");
        }
    }

    #[test]
    fn kernel_series() {
        assert_eq!(series("6.18.70"), series("6.18"));
        assert_ne!(series("6.18.70"), series("6.1.70"));
        assert_ne!(series("2.6.32.5"), series("2.6.33"));
        assert_eq!(kernel_version("6.18"), "6.18.0");
        assert_eq!(kernel_version("6.18-rc3"), "6.18.0");
        assert_eq!(kernel_version("6.18.70-modules"), "6.18.70");
        assert_eq!(kernel_version("2.6.32"), "2.6.32.0");
        // CVE-2025-71299, padded as `kernel_records` does.
        let e = [json!({ "ranges": [
            [{ "introduced": "6.17.11" }, { "fixed": "6.18.0" }],
            [{ "introduced": "6.18.0" }, { "fixed": "6.18.16" }],
            [{ "introduced": "6.19.0" }, { "fixed": "6.19.6" }],
        ]})];
        let fixed = |v: &str| fixed_in_series(&e, v);
        assert_eq!(fixed("6.18.70").as_deref(), Some("6.18.16"));
        assert_eq!(fixed("6.18.16").as_deref(), Some("6.18.16"));
        for v in ["6.18", "6.18-rc3", "6.18.15", "6.12.90", "7.0.1"] {
            assert_eq!(fixed(v), None, "{v}");
        }
        // CVE-2024-27005 came back in a later release.
        let e = [json!({ "ranges": [
            [{ "introduced": "5.15.0" }, { "fixed": "6.1.81" }],
            [{ "introduced": "6.1.191" }, { "fixed": "6.1.193" }],
        ]})];
        assert_eq!(fixed_in_series(&e, "6.1.200").as_deref(), Some("6.1.193"));
        assert_eq!(fixed_in_series(&e, "6.1.192"), None);
        // The end of the range before says nothing of the series itself.
        let e = [json!({ "ranges": [[{ "introduced": "6.17.11" }, { "fixed": "6.18.0" }]] })];
        assert_eq!(fixed_in_series(&e, "6.18.5"), None);
    }

    #[test]
    fn purls_and_ranges() {
        assert_eq!(
            parse_purl("pkg:npm/%40scope/a@1.2.0?x=y"),
            Some(("npm".into(), "@scope/a".into(), Some("1.2.0".into())))
        );
        assert_eq!(
            parse_purl("pkg:golang/golang.org/x/sys@v0.1.0").unwrap().1,
            "golang.org/x/sys"
        );
        assert_eq!(parse_purl("pkg:pypi/requests").unwrap().2, None);
        let ev = json!([{ "introduced": "0" }, { "fixed": "2.31.0" }]);
        assert!(in_osv_range(&ev, "2.30.9") && !in_osv_range(&ev, "2.31.0"));
        let ev = json!([{ "introduced": "1.0" }, { "last_affected": "1.4" }]);
        assert!(in_osv_range(&ev, "1.4") && !in_osv_range(&ev, "1.5") && !in_osv_range(&ev, "0.9"));
        let e = json!({ "version": "*", "startIncluding": "3.0.0", "endExcluding": "3.0.14" });
        assert!(
            nvd_matches(&e, "3.0.13") && !nvd_matches(&e, "3.0.14") && !nvd_matches(&e, "1.1.1")
        );
        assert!(nvd_matches(&json!({ "version": "5.2" }), "5.2p37"));
        assert!(!nvd_matches(&json!({ "version": "*" }), "5.2"));
    }
}
