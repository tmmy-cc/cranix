//! Kept releases of a product, for the duties that the EU Cyber Resilience
//! Act (Regulation (EU) 2024/2847) gives to manufacturers: the statement
//! about the files of a release, what is new since an earlier look, and
//! drafts of the notifications of Article 14. The files are described in
//! `docs/cra.md`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use serde_json::{Value, json};

use crate::Result;
use crate::provenance::STATEMENT_TYPE;
use crate::spdx::rfc3339;
use crate::vuln::Finding;

pub const PREDICATE_TYPE: &str = "https://cranix.cc/release/v1";
pub const VERSION: u64 = 1;

/// The names of the files in the directory of a release.
pub const MANIFEST: &str = "release.json";
pub const ENVELOPE: &str = "release.dsse.json";
pub const SBOM: &str = "sbom.cdx.json";
pub const PROVENANCE: &str = "provenance.json";
pub const COMPILED: &str = "compiled-sources.json";
pub const SCAN: &str = "scan.json";
pub const NOT_COMPILED: &str = "not-compiled.vex.json";
pub const SOURCES: &str = "sources.tar.gz";
/// The directory with the assessments of people.
pub const VEX: &str = "vex";

const HOUR: i64 = 3600;
const DAY: i64 = 24 * HOUR;

/// Seconds since the epoch of `2026-12-30`, `2026-12-30T14:05Z` or
/// `2026-12-30T14:05:00+01:00`. A time needs its zone.
pub fn parse_time(s: &str) -> Option<i64> {
    let number = |s: &str, len: usize| -> Option<i64> {
        (s.len() == len && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
    };
    let (date, time) = match s.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    let parts: Vec<&str> = date.split('-').collect();
    let [y, m, d] = parts[..] else { return None };
    let (y, m, d) = (number(y, 4)?, number(m, 2)?, number(d, 2)?);
    if !(1..=12).contains(&m) || d < 1 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let midnight = (era * 146097 + doe - 719468) * DAY;
    // The 31st of a shorter month is a day of the next one.
    if !rfc3339(midnight).starts_with(date) {
        return None;
    }
    let Some(time) = time else {
        return Some(midnight);
    };
    let at = time.find(['Z', '+', '-'])?;
    let (clock, zone) = time.split_at(at);
    let offset = match zone {
        "Z" => 0,
        z => {
            let (h, m) = z[1..].split_once(':')?;
            let o = number(h, 2)? * HOUR + number(m, 2)? * 60;
            if z.starts_with('-') { -o } else { o }
        }
    };
    let clock: Vec<&str> = clock.split(':').collect();
    let (h, min, sec) = match clock[..] {
        [h, m] => (number(h, 2)?, number(m, 2)?, 0),
        [h, m, s] => (number(h, 2)?, number(m, 2)?, number(s, 2)?),
        _ => return None,
    };
    if h > 23 || min > 59 || sec > 59 {
        return None;
    }
    Some(midnight + h * HOUR + min * 60 + sec - offset)
}

/// The files at or below `dir`, by their path in it, without the manifest.
fn files(dir: &Path) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut todo = vec![String::new()];
    while let Some(sub) = todo.pop() {
        let d = dir.join(&sub);
        let err = |e: std::io::Error| format!("reading '{}': {e}", d.display());
        for e in std::fs::read_dir(&d).map_err(err)? {
            let e = e.map_err(err)?;
            let name = e.file_name();
            let name = name.to_str().ok_or("a file name is not UTF-8")?;
            let path = match sub.is_empty() {
                true => name.to_string(),
                false => format!("{sub}/{name}"),
            };
            if e.file_type().map_err(err)?.is_dir() {
                todo.push(path);
            } else if path != MANIFEST && path != ENVELOPE {
                out.insert(path);
            }
        }
    }
    Ok(out)
}

fn hash_file(path: &Path) -> Result<String> {
    let err = |e: std::io::Error| format!("reading '{}': {e}", path.display());
    if !std::fs::symlink_metadata(path).map_err(err)?.is_file() {
        return Err(format!("'{}' is no regular file", path.display()));
    }
    let mut file = std::fs::File::open(path).map_err(err)?;
    let mut h = HashSink::new(HashAlgo::Sha256);
    std::io::copy(&mut file, &mut h).map_err(err)?;
    Ok(h.finish().0.to_base16())
}

/// The statement about the files in `dir`.
pub fn manifest(dir: &Path, predicate: Value) -> Result<Value> {
    let mut subject = Vec::new();
    for f in files(dir)? {
        let sha = hash_file(&dir.join(&f))?;
        subject.push(json!({ "name": f, "digest": { "sha256": sha } }));
    }
    Ok(json!({
        "_type": STATEMENT_TYPE,
        "subject": subject,
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }))
}

/// A release that was kept.
#[derive(Clone, Debug)]
pub struct Release {
    /// The name of its directory.
    pub dir: String,
    pub product: String,
    pub version: String,
    pub released: i64,
    pub support_until: Option<i64>,
    /// The identifiers of the findings that were open, and whether each was
    /// known to be exploited.
    pub findings: BTreeMap<String, bool>,
    subject: Vec<(String, String)>,
}

impl Release {
    pub fn parse(dir: &str, st: &Value) -> Result<Release> {
        if st["predicateType"] != PREDICATE_TYPE || st["predicate"]["version"] != VERSION {
            return Err(format!(
                "it is no statement '{PREDICATE_TYPE}' of version {VERSION}"
            ));
        }
        let p = &st["predicate"];
        let text = |v: &Value, k: &str| -> Result<String> {
            let t = v[k].as_str().map(str::to_string);
            t.ok_or_else(|| format!("it has no '{k}'"))
        };
        let time = |k: &str| -> Result<Option<i64>> {
            let Some(t) = p[k].as_str() else {
                return Ok(None);
            };
            let parsed = parse_time(t).map(Some);
            parsed.ok_or_else(|| format!("'{k}' is no time: '{t}'"))
        };
        let mut subject = Vec::new();
        for s in st["subject"].as_array().ok_or("it names no files")? {
            let name = text(s, "name")?;
            if name.starts_with('/') || name.split('/').any(|c| c == "..") {
                return Err(format!("the file '{name}' is not in the release"));
            }
            subject.push((name, text(&s["digest"], "sha256")?));
        }
        let findings = p["findings"].as_array().into_iter().flatten();
        Ok(Release {
            dir: dir.to_string(),
            product: text(p, "product")?,
            version: text(p, "productVersion")?,
            released: time("released")?.ok_or("it has no 'released'")?,
            support_until: time("supportUntil")?,
            findings: findings
                .filter_map(|f| Some((f["id"].as_str()?.to_string(), f["exploited"] == true)))
                .collect(),
            subject,
        })
    }

    pub fn has(&self, file: &str) -> bool {
        self.subject.iter().any(|(n, _)| n == file)
    }

    /// The files whose path starts with `prefix`.
    pub fn below<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a str> {
        let names = self.subject.iter().map(|(n, _)| n.as_str());
        names.filter(move |n| n.starts_with(prefix))
    }

    /// Reads a file of the release in `top`, if it is as it was.
    pub fn read(&self, top: &Path, file: &str) -> Result<Vec<u8>> {
        let path = top.join(file);
        let want = self.subject.iter().find(|(n, _)| n == file);
        let (_, want) = want.ok_or_else(|| format!("the release has no '{file}'"))?;
        let data =
            std::fs::read(&path).map_err(|e| format!("reading '{}': {e}", path.display()))?;
        match Hash::sha256(&data).to_base16() == *want {
            true => Ok(data),
            false => Err(format!(
                "'{}' has changed since the release",
                path.display()
            )),
        }
    }

    /// Checks that `top` has the files of the release and no others.
    pub fn check(&self, top: &Path) -> Result<()> {
        let mut there = files(top)?;
        for (name, want) in &self.subject {
            if !there.remove(name) {
                return Err(format!("'{name}' is missing"));
            }
            if hash_file(&top.join(name))? != *want {
                return Err(format!("'{name}' has changed since the release"));
            }
        }
        match there.first() {
            Some(n) => Err(format!("'{n}' is not a file of the release")),
            None => Ok(()),
        }
    }

    pub fn supported(&self, now: i64) -> bool {
        // The day itself counts.
        self.support_until.is_none_or(|t| now < t + DAY)
    }
}

/// When `cra watch` first saw a finding of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub first: i64,
    pub exploited: Option<i64>,
}

/// What was seen, by the directory of the release and the identifier.
pub type State = BTreeMap<String, BTreeMap<String, Seen>>;

pub fn read_state(v: &Value) -> Result<State> {
    if v["version"] != VERSION {
        return Err(format!("it has the unknown version {}", v["version"]));
    }
    let mut out = State::new();
    for (dir, seen) in v["seen"].as_object().into_iter().flatten() {
        let of = out.entry(dir.clone()).or_default();
        for (id, s) in seen.as_object().into_iter().flatten() {
            let time = |k: &str| s[k].as_str().and_then(parse_time);
            let first = time("first").ok_or_else(|| format!("'{id}' has no time"))?;
            let exploited = time("exploited");
            of.insert(id.clone(), Seen { first, exploited });
        }
    }
    Ok(out)
}

pub fn write_state(state: &State) -> Value {
    let of = |s: &Seen| json!({ "first": rfc3339(s.first), "exploited": s.exploited.map(rfc3339) });
    let seen: BTreeMap<&String, BTreeMap<&String, Value>> = state
        .iter()
        .map(|(dir, seen)| (dir, seen.iter().map(|(id, s)| (id, of(s))).collect()))
        .collect();
    json!({ "version": VERSION, "seen": seen })
}

/// Why `cra watch` names a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum News {
    /// It was known before, and now is known to be exploited.
    Exploited,
    New,
}

impl News {
    pub fn name(self) -> &'static str {
        match self {
            News::Exploited => "now known to be exploited",
            News::New => "new",
        }
    }
}

/// What a finding of `release` is news of, and notes it in `state`.
pub fn news(state: &mut State, release: &Release, f: &Finding, now: i64) -> Option<News> {
    let at_release = release.findings.get(&f.id);
    let seen = state.entry(release.dir.clone()).or_default();
    let before = seen.get(&f.id).cloned();
    let s = seen.entry(f.id.clone()).or_insert_with(|| Seen {
        first: if at_release.is_some() {
            release.released
        } else {
            now
        },
        exploited: at_release.filter(|e| **e).map(|_| release.released),
    });
    let newly = f.exploited.is_some() && s.exploited.is_none();
    if newly {
        s.exploited = Some(now);
    }
    if before.is_none() && at_release.is_none() {
        Some(News::New)
    } else {
        newly.then_some(News::Exploited)
    }
}

/// How a vulnerability affects a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// With the components that have it.
    Affected(BTreeSet<String>),
    /// With the reason.
    NotAffected(String),
    /// The scan has no finding about it.
    NotFound,
}

/// What a draft is made from.
#[derive(Debug)]
pub struct Case<'a> {
    pub id: &'a str,
    /// The finding in one of the affected releases.
    pub finding: Option<&'a Finding>,
    pub releases: Vec<(&'a Release, Effect)>,
    /// When the manufacturer became aware of the exploitation, and when a
    /// fix was available.
    pub aware: Option<i64>,
    pub fix_available: Option<i64>,
    /// Whether these times are guesses from the kept releases.
    pub aware_guessed: bool,
    pub fix_guessed: bool,
    pub now: i64,
}

impl Case<'_> {
    /// The first release of each affected product that came after an
    /// affected one and is not affected.
    pub fn fixed(&self) -> Vec<&Release> {
        let mut out: BTreeMap<&str, &Release> = BTreeMap::new();
        for (r, e) in &self.releases {
            let after = |(o, oe): &(&Release, Effect)| {
                o.product == r.product
                    && o.released < r.released
                    && matches!(oe, Effect::Affected(_))
            };
            let not = !matches!(e, Effect::Affected(_));
            // A later release may bring the vulnerability back.
            let last = self
                .releases
                .iter()
                .filter(|(o, oe)| o.product == r.product && matches!(oe, Effect::Affected(_)))
                .map(|(o, _)| o.released)
                .max();
            if not && self.releases.iter().any(after) && last.is_some_and(|l| l < r.released) {
                let first = out.entry(&r.product).or_insert(r);
                if r.released < first.released {
                    *first = r;
                }
            }
        }
        out.into_values().collect()
    }

    /// Each deadline of Article 14(2), where the time it counts from is
    /// known.
    fn deadline(&self, from: Option<i64>, after: i64) -> String {
        let Some(t) = from.map(|t| t + after) else {
            return "not known".into();
        };
        let left = t - self.now;
        let ago = |s: i64| match s / HOUR {
            h if h < 72 => format!("{h} hours"),
            h => format!("{} days", h / 24),
        };
        match left < 0 {
            true => format!("{} (passed {} ago)", rfc3339(t), ago(-left)),
            false => format!("{} ({} left)", rfc3339(t), ago(left)),
        }
    }

    pub fn json(&self) -> Value {
        let after = |from: Option<i64>, s: i64| from.map(|t| rfc3339(t + s));
        let f = self.finding;
        json!({
            "vulnerability": self.id,
            "aliases": f.map(|f| &f.aliases),
            "summary": f.and_then(|f| f.summary.as_ref()),
            "severity": f.map(|f| f.severity.name()),
            "score": f.and_then(|f| f.score),
            "exploited": f.and_then(|f| f.exploited.as_ref()),
            "aware": self.aware.map(rfc3339),
            "awareGuessed": self.aware_guessed,
            "fixGuessed": self.fix_guessed,
            "fixAvailable": self.fix_available.map(rfc3339),
            "deadlines": {
                "earlyWarning": after(self.aware, DAY),
                "notification": after(self.aware, 3 * DAY),
                "finalReport": after(self.fix_available, 14 * DAY),
            },
            "releases": self.releases.iter().map(|(r, e)| {
                let mut v = json!({
                    "product": r.product,
                    "version": r.version,
                    "released": rfc3339(r.released),
                    "supportUntil": r.support_until.map(rfc3339),
                });
                match e {
                    Effect::Affected(c) => {
                        v["status"] = "affected".into();
                        v["components"] = json!(c);
                    }
                    Effect::NotAffected(why) => {
                        v["status"] = "not_affected".into();
                        v["reason"] = why.as_str().into();
                    }
                    Effect::NotFound => v["status"] = "not_found".into(),
                }
                v
            }).collect::<Vec<_>>(),
            "fixedBy": self.fixed().iter().map(|r| json!({
                "product": r.product, "version": r.version, "released": rfc3339(r.released),
            })).collect::<Vec<_>>(),
        })
    }

    /// The drafts, as Markdown.
    pub fn markdown(&self) -> String {
        fn todo(what: &str) -> String {
            format!("**[TO FILL IN: {what}]**")
        }
        /// Text of an advisory on one line, with nothing that Markdown or
        /// HTML would act on.
        fn plain(s: &str) -> String {
            let mut out = String::new();
            for w in s.split_whitespace() {
                if !out.is_empty() {
                    out.push(' ');
                }
                for c in w.chars() {
                    if "\\`*_[]<>|#".contains(c) {
                        out.push('\\');
                    }
                    out.push(c);
                }
            }
            out
        }
        let mut out = String::new();
        let mut line = |s: &str| {
            out.push_str(s);
            out.push('\n');
        };
        let f = self.finding;
        let severity = f.map_or_else(
            || todo("severity"),
            |f| match f.score {
                Some(s) => format!("{} (CVSS {s:.1})", f.severity.name()),
                None => f.severity.name().to_string(),
            },
        );
        let about = f.and_then(|f| f.summary.as_deref()).map(plain);
        let about = about.unwrap_or_else(|| todo("description of the vulnerability"));
        let exploited = f.and_then(|f| f.exploited.as_ref());
        let known = match exploited {
            Some(e) => format!(
                "CISA lists it as exploited since {}.",
                plain(e["dateAdded"].as_str().unwrap_or("an unknown date"))
            ),
            None => "The database does not list it as exploited.".to_string(),
        };
        line(&format!(
            "# {}: drafts for Article 14 of Regulation (EU) 2024/2847",
            plain(self.id)
        ));
        line("");
        line(&format!(
            "Drafted {} by `cranix cra report` from the kept releases.",
            rfc3339(self.now)
        ));
        line("A person has to check, complete and submit the notifications, and to decide");
        line("whether the duty to notify exists: it does for a vulnerability of the product");
        line("that is actively exploited. They go to the CSIRT designated as coordinator and");
        line("to ENISA, through the single reporting platform.");
        line("");
        line("| Notification | Due | Counts from |");
        line("|---|---|---|");
        let aware = match (self.aware, self.aware_guessed) {
            (Some(t), true) => format!(
                "{} (when `cra watch` first saw the exploitation; check it)",
                rfc3339(t)
            ),
            (Some(t), false) => format!("{} (aware of the exploitation)", rfc3339(t)),
            (None, _) => "becoming aware of the exploitation; give it with `--aware`".into(),
        };
        let fix = match self.fix_available {
            Some(t) if self.fix_guessed => format!(
                "{} (the first release that is not affected; check it)",
                rfc3339(t)
            ),
            Some(t) => format!("{} (a fix or mitigation is available)", rfc3339(t)),
            None => "a fix or mitigation being available; give it with `--fix-available`".into(),
        };
        line(&format!(
            "| Early warning, 24 hours | {} | {aware} |",
            self.deadline(self.aware, DAY)
        ));
        line(&format!(
            "| Notification, 72 hours | {} | {aware} |",
            self.deadline(self.aware, 3 * DAY)
        ));
        line(&format!(
            "| Final report, 14 days | {} | {fix} |",
            self.deadline(self.fix_available, 14 * DAY)
        ));
        line("");
        line("These are the latest times: each is due without undue delay.");
        line("");
        line("## Releases");
        line("");
        line("| Product | Version | Released | Support until | Status |");
        line("|---|---|---|---|---|");
        for (r, e) in &self.releases {
            let status = match e {
                Effect::Affected(c) => {
                    let c: Vec<String> = c.iter().map(|c| plain(c)).collect();
                    format!("**affected** ({})", c.join(", "))
                }
                Effect::NotAffected(why) => format!("not affected: {}", plain(why)),
                Effect::NotFound => "not found by the scan".into(),
            };
            let date = |t: i64| rfc3339(t)[..10].to_string();
            line(&format!(
                "| {} | {} | {} | {} | {status} |",
                plain(&r.product),
                plain(&r.version),
                date(r.released),
                r.support_until.map_or("not given".into(), date)
            ));
        }
        line("");
        let affected: Vec<String> = self
            .releases
            .iter()
            .filter(|(_, e)| matches!(e, Effect::Affected(_)))
            .map(|(r, _)| format!("{} {}", plain(&r.product), plain(&r.version)))
            .collect();
        let affected = match affected.is_empty() {
            true => "None of the kept releases is affected.".to_string(),
            false => affected.join(", "),
        };
        let fixed: Vec<String> = self
            .fixed()
            .iter()
            .map(|r| {
                format!(
                    "{} {} of {}",
                    plain(&r.product),
                    plain(&r.version),
                    &rfc3339(r.released)[..10]
                )
            })
            .collect();
        let update = match fixed.is_empty() {
            true => todo("security update or other measures"),
            false => format!(
                "Fixed in {}. {}",
                fixed.join(", "),
                todo("other measures, if any")
            ),
        };
        line("## Early warning (Article 14(2)(a))");
        line("");
        line(&format!("- Manufacturer: {}", todo("name, contact")));
        line(&format!(
            "- Actively exploited vulnerability: {}",
            plain(self.id)
        ));
        line(&format!("- Products: {affected}"));
        line(&format!(
            "- Member States where the product is known to be available: {}",
            todo("Member States")
        ));
        line("");
        line("## Vulnerability notification (Article 14(2)(b))");
        line("");
        line(&format!("- Products: {affected}"));
        line(&format!("- Vulnerability: {about}"));
        line(&format!("- Severity: {severity}"));
        line(&format!(
            "- General nature of the exploit: {known} {}",
            todo("what is known of the exploit")
        ));
        line(&format!(
            "- Corrective or mitigating measures taken: {update}"
        ));
        line(&format!(
            "- Measures that users can take: {}",
            todo("measures for users")
        ));
        line(&format!(
            "- Sensitivity of this information: {}",
            todo("how sensitive it is")
        ));
        line("");
        line("## Final report (Article 14(2)(c))");
        line("");
        line(&format!(
            "- Description, severity and impact: {about} Severity: {severity}. {}",
            todo("impact on the product")
        ));
        line(&format!(
            "- Malicious actors that exploit it: {}",
            todo("what is known, where available")
        ));
        line(&format!(
            "- Security update or other corrective measures: {update}"
        ));
        line("");
        line("## Notice to users (Article 14(8))");
        line("");
        line(&format!("- Affected: {affected}"));
        line(&format!(
            "- What to do: {}",
            todo("update or mitigation, with its address")
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vuln::Severity;

    #[test]
    fn times() {
        for (s, want) in [
            ("1970-01-02", Some("1970-01-02T00:00:00Z")),
            ("2024-02-29T23:59Z", Some("2024-02-29T23:59:00Z")),
            ("2026-12-30T01:05:09+02:00", Some("2026-12-29T23:05:09Z")),
            ("2026-12-30T23:30-01:00", Some("2026-12-31T00:30:00Z")),
            ("2025-02-29", None),
            ("2026-12-30T10:00", None),
            ("2026-12-30T24:00Z", None),
            ("30.12.2026", None),
            ("2026-1-2", None),
        ] {
            assert_eq!(parse_time(s).map(rfc3339).as_deref(), want, "{s}");
        }
    }

    fn release(version: &str, released: &str, findings: Value) -> Release {
        let st = json!({ "predicateType": PREDICATE_TYPE, "subject": [], "predicate": {
            "version": VERSION, "product": "p", "productVersion": version,
            "released": released, "supportUntil": "2030-01-01", "findings": findings,
        }});
        Release::parse(&format!("p-{version}"), &st).unwrap()
    }

    fn finding(exploited: bool) -> Finding {
        Finding {
            id: "CVE-1".into(),
            aliases: Vec::new(),
            summary: Some("a <b>bad</b>\n| bug".into()),
            severity: Severity::High,
            score: Some(8.0),
            matched: "nvd:x".into(),
            version: "1".into(),
            components: Vec::new(),
            status: None,
            justification: None,
            exploited: exploited.then(|| json!({ "dateAdded": "2026-10-01" })),
            epss: None,
            affected: None,
            routines: BTreeSet::new(),
            fixes: BTreeMap::new(),
        }
    }

    #[test]
    fn findings_are_news_once() {
        let mut state = State::new();
        let new = release("1", "2026-01-01", json!([]));
        let old = release(
            "2",
            "2026-01-01",
            json!([{ "id": "CVE-1", "exploited": false }]),
        );
        assert_eq!(news(&mut state, &new, &finding(false), 5), Some(News::New));
        assert_eq!(news(&mut state, &new, &finding(false), 6), None);
        assert_eq!(news(&mut state, &old, &finding(false), 5), None);
        let mut state = read_state(&write_state(&state)).unwrap();
        for r in [&new, &old] {
            assert_eq!(
                news(&mut state, r, &finding(true), 7),
                Some(News::Exploited)
            );
            assert_eq!(news(&mut state, r, &finding(true), 8), None);
        }
        let seen = Seen {
            first: 5,
            exploited: Some(7),
        };
        assert_eq!(state["p-1"]["CVE-1"], seen);
        assert!(read_state(&json!({ "version": 9 })).is_err());
    }

    #[test]
    fn support_ends_after_the_last_day() {
        let r = release("1", "2026-01-01", json!([]));
        assert!(r.supported(parse_time("2030-01-01T23:59Z").unwrap()));
        assert!(!r.supported(parse_time("2030-01-02").unwrap()));
    }

    #[test]
    fn drafts_have_deadlines_and_gaps() {
        let day = |s: &str| parse_time(s).unwrap();
        let rs = [
            release("0", "2025-01-01", json!([])),
            release("1", "2026-01-01", json!([])),
            release("2", "2026-10-03", json!([])),
            release("3", "2026-11-01", json!([])),
        ];
        let affected = || Effect::Affected(["x 1".to_string()].into());
        let not = || Effect::NotAffected("it has no such component".into());
        let f = finding(true);
        let mut case = Case {
            id: "CVE-1",
            finding: Some(&f),
            releases: rs.iter().zip([not(), affected(), not(), not()]).collect(),
            aware: Some(day("2026-10-01T12:00Z")),
            fix_available: Some(day("2026-10-03")),
            aware_guessed: false,
            fix_guessed: false,
            now: day("2026-10-02T00:00Z"),
        };
        let fixed = |c: &Case| {
            c.fixed()
                .iter()
                .map(|r| r.version.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(fixed(&case), ["2"]);
        let j = case.json();
        assert_eq!(j["deadlines"]["earlyWarning"], "2026-10-02T12:00:00Z");
        assert_eq!(j["deadlines"]["notification"], "2026-10-04T12:00:00Z");
        assert_eq!(j["deadlines"]["finalReport"], "2026-10-17T00:00:00Z");
        assert_eq!(j["releases"][1]["status"], "affected");
        let m = case.markdown();
        for want in [
            "2026-10-02T12:00:00Z (12 hours left)",
            "a \\<b\\>bad\\</b\\> \\| bug",
            "Fixed in p 2 of 2026-10-03.",
            "exploited since 2026-10-01",
            "[TO FILL IN: Member States]",
        ] {
            assert!(m.contains(want), "{want}\n{m}");
        }
        case.now = day("2026-10-02T13:00Z");
        assert!(case.markdown().contains("(passed 1 hours ago)"));
        // The last release has it again.
        case.releases[3].1 = affected();
        assert_eq!(fixed(&case), Vec::<String>::new());
    }

    #[test]
    fn a_changed_release_is_noticed() {
        let dir = std::env::temp_dir().join(format!("cranix-cra-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("vex")).unwrap();
        std::fs::write(dir.join("a"), "a").unwrap();
        std::fs::write(dir.join("vex/b"), "b").unwrap();
        let p = json!({ "version": VERSION, "product": "p", "productVersion": "1", "released": "2026-01-01" });
        let st = manifest(&dir, p).unwrap();
        std::fs::write(dir.join(MANIFEST), st.to_string()).unwrap();
        let r = Release::parse("d", &st).unwrap();
        r.check(&dir).unwrap();
        assert_eq!(r.below("vex/").collect::<Vec<_>>(), ["vex/b"]);
        assert_eq!(r.read(&dir, "a").unwrap(), b"a");
        std::fs::write(dir.join("c"), "").unwrap();
        assert!(r.check(&dir).unwrap_err().contains("'c' is not a file"));
        std::fs::remove_file(dir.join("c")).unwrap();
        std::fs::write(dir.join("a"), "x").unwrap();
        assert!(r.check(&dir).unwrap_err().contains("changed"));
        assert!(r.read(&dir, "a").unwrap_err().contains("changed"));
        let mut bad = st;
        bad["subject"][0]["name"] = "../x".into();
        assert!(Release::parse("d", &bad).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
