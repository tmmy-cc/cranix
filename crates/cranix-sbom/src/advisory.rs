//! Security advisories in the Common Security Advisory Framework (CSAF) 2.0,
//! from scans of kept releases, and the assessments in advisories of others.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::Result;
use crate::diff::{Side, Why};
use crate::spdx::rfc3339;
use crate::vuln::{Finding, Severity, Statement, compare_versions, cvss3_score, parse_purl};

/// How text starts that a person has to replace.
const MARK: &str = "[TO FILL IN: ";

fn mark(what: &str) -> String {
    format!("{MARK}{what}]")
}

/// The justifications of OpenVEX, which CSAF has as flags with the same names.
const FLAGS: &[&str] = &[
    "component_not_present",
    "inline_mitigations_already_exist",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_not_present",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Status {
    NotAffected,
    Fixed,
    UnderInvestigation,
    Affected,
}

impl Status {
    const ALL: [Status; 4] = [
        Status::Affected,
        Status::Fixed,
        Status::NotAffected,
        Status::UnderInvestigation,
    ];

    fn name(self) -> &'static str {
        match self {
            Status::Affected => "known_affected",
            Status::Fixed => "fixed",
            Status::NotAffected => "known_not_affected",
            Status::UnderInvestigation => "under_investigation",
        }
    }
}

/// What the scan of a release tells of a vulnerability.
struct Judged {
    status: Status,
    /// The label of a CSAF flag.
    flag: Option<&'static str>,
    text: Option<String>,
}

fn label(justification: &str) -> Option<&'static str> {
    FLAGS.iter().find(|f| **f == justification).copied()
}

/// The names of the vulnerability `id`. An advisory names the CVEs that it
/// is about, and what is found for them counts as well.
fn names(id: &str, sides: &[Side]) -> BTreeSet<String> {
    let mut out = BTreeSet::from([id.to_string()]);
    if id.starts_with("CVE-") {
        return out;
    }
    let mut add = |i: &String, aliases: &[String]| {
        if i == id || aliases.iter().any(|a| a == id) {
            out.insert(i.clone());
            out.extend(aliases.iter().cloned());
        }
    };
    for s in sides {
        s.findings.iter().for_each(|f| add(&f.id, &f.aliases));
        s.dismissed.iter().for_each(|d| add(&d.id, &d.aliases));
        s.scan.patched.iter().for_each(|p| add(&p.id, &p.aliases));
        s.assessed.iter().for_each(|(i, a)| add(i, a));
    }
    out
}

/// A vulnerability in the releases.
struct Case<'a> {
    ids: BTreeSet<String>,
    /// The components that have it in some release, with the versions that do.
    components: BTreeMap<&'a str, BTreeSet<&'a str>>,
    finding: Option<&'a Finding>,
}

impl<'a> Case<'a> {
    fn new(id: &str, sides: &'a [Side<'a>]) -> Case<'a> {
        let ids = names(id, sides);
        let is = |i: &String, aliases: &[String]| {
            ids.contains(i) || aliases.iter().any(|a| ids.contains(a))
        };
        let mut components: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut finding: Option<&Finding> = None;
        for s in sides {
            for f in s.findings.iter().filter(|f| is(&f.id, &f.aliases)) {
                for c in &f.components {
                    components.entry(&c.1).or_default().insert(&f.version);
                }
            }
            for f in s.found.iter().filter(|f| is(&f.id, &f.aliases)) {
                // The CVE itself has more than an advisory that names it.
                let is_cve = |f: &Finding| f.id.starts_with("CVE-");
                if finding.is_none_or(|k| !is_cve(k) && is_cve(f)) {
                    finding = Some(f);
                }
            }
            for d in s.dismissed.iter().filter(|d| is(&d.id, &d.aliases)) {
                components.entry(&d.name).or_default().insert(&d.version);
            }
            for p in s.scan.patched.iter().filter(|p| is(&p.id, &p.aliases)) {
                components.entry(&p.name).or_default();
            }
            if s.scan.cleared.iter().any(|c| ids.contains(&c.id)) {
                components.entry("linux").or_default();
            }
            if s.assessed.iter().any(|(i, a)| is(i, a)) {
                for t in &s.targets {
                    if s.statement(&ids, &t.name).is_some() {
                        components.entry(&t.name).or_default().insert(&t.version);
                    }
                }
            }
        }
        Case {
            ids,
            components,
            finding,
        }
    }

    fn judge_component(&self, side: &Side, name: &str, bad: &BTreeSet<&str>) -> Judged {
        let judged = |status, flag, text: String| Judged {
            status,
            flag,
            text: Some(text),
        };
        let mut open = side.findings.iter().filter(|f| {
            let is = self.ids.contains(&f.id) || f.aliases.iter().any(|a| self.ids.contains(a));
            is && f.components.iter().any(|c| c.1 == name)
        });
        if let Some(f) = open.next() {
            // Users are better off with an update than without a word.
            let status = match f.status.as_deref() {
                Some("under_investigation") => Status::UnderInvestigation,
                _ => Status::Affected,
            };
            return Judged {
                status,
                flag: None,
                text: None,
            };
        }
        let versions = side.versions(name);
        if versions.is_empty() {
            return Judged {
                status: Status::NotAffected,
                flag: Some("component_not_present"),
                text: None,
            };
        }
        match side.closed(&self.ids, name) {
            Some(Why::Assessed(s, j)) if s == "fixed" => Judged {
                status: Status::Fixed,
                flag: None,
                text: j,
            },
            Some(Why::Assessed(_, j)) => {
                let j = j.unwrap_or_default();
                match label(&j) {
                    Some(l) => Judged {
                        status: Status::NotAffected,
                        flag: Some(l),
                        text: None,
                    },
                    None => judged(Status::NotAffected, None, j),
                }
            }
            Some(Why::NotCompiled(f)) => judged(
                Status::NotAffected,
                Some("vulnerable_code_not_present"),
                format!("{name} was built without {}.", f.join(", ")),
            ),
            Some(Why::OtherProduct(r)) => judged(
                Status::NotAffected,
                None,
                format!("The vulnerability is in another product than {name}: {r}."),
            ),
            Some(w) => judged(Status::Fixed, None, w.text()),
            None => {
                let all = |want: Ordering| {
                    !bad.is_empty()
                        && versions
                            .iter()
                            .all(|v| bad.iter().all(|b| compare_versions(v, b) == want))
                };
                let list = Vec::from_iter(versions.iter().copied()).join(", ");
                match () {
                    _ if all(Ordering::Greater) => {
                        judged(Status::Fixed, None, format!("It has {name} {list}."))
                    }
                    _ if all(Ordering::Less) => judged(
                        Status::NotAffected,
                        Some("vulnerable_code_not_present"),
                        format!("{name} {list} is older than the vulnerable code."),
                    ),
                    _ => Judged {
                        status: Status::UnderInvestigation,
                        flag: None,
                        text: None,
                    },
                }
            }
        }
    }

    /// What holds for the whole release: the worst of its components.
    fn judge(&self, side: &Side) -> Judged {
        let mut all: Vec<Judged> = self
            .components
            .iter()
            .map(|(name, bad)| self.judge_component(side, name, bad))
            .collect();
        let status = all.iter().map(|j| j.status).max();
        let status = status.unwrap_or(Status::UnderInvestigation);
        all.retain(|j| j.status == status);
        // One that says more than that there is no such component.
        let flags = || all.iter().filter_map(|j| j.flag);
        let flag = flags().find(|f| *f != FLAGS[0]).or(flags().next());
        let texts: BTreeSet<String> = all.iter().filter_map(|j| j.text.clone()).collect();
        Judged {
            status,
            flag,
            text: (!texts.is_empty()).then(|| Vec::from_iter(texts).join(" ")),
        }
    }
}

/// What an advisory is made from.
pub struct Request<'a> {
    pub ids: &'a [String],
    /// The releases, the oldest first.
    pub sides: &'a [Side<'a>],
    /// The `publisher` object of CSAF.
    pub publisher: Option<Value>,
    /// The identifier of the document.
    pub id: Option<String>,
    /// What changed in this revision.
    pub summary: Option<String>,
    pub last: bool,
    /// The document that this one replaces.
    pub earlier: Option<Value>,
    pub now: i64,
}

/// Checks the `publisher` object in the file of `--publisher`.
pub fn read_publisher(v: &Value) -> Result<Value> {
    let keys = [
        "category",
        "contact_details",
        "issuing_authority",
        "name",
        "namespace",
    ];
    let o = v.as_object().ok_or("it is no object")?;
    if let Some(k) = o.keys().find(|k| !keys.contains(&k.as_str())) {
        return Err(format!("unknown field '{k}'; use {}", keys.join(", ")));
    }
    let text = |k: &str| o.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
    for k in ["name", "namespace", "contact_details"] {
        text(k).ok_or_else(|| format!("it has no '{k}'"))?;
    }
    if !text("namespace").is_some_and(|n| n.contains("://")) {
        return Err("'namespace' is no URL".into());
    }
    let mut out = v.clone();
    if o.get("category").is_none() {
        out["category"] = "vendor".into();
    }
    Ok(out)
}

/// The file name that CSAF asks for.
pub fn file_name(doc: &Value) -> String {
    let id = doc["document"]["tracking"]["id"].as_str();
    let id = id.unwrap_or_default().to_lowercase();
    let mut out = String::new();
    for c in id.chars() {
        match c {
            'a'..='z' | '0'..='9' | '+' | '-' => out.push(c),
            _ if out.ends_with('_') => {}
            _ => out.push('_'),
        }
    }
    out + ".json"
}

/// The texts in `v` that a person still has to write, by their path.
pub fn marks(v: &Value) -> Vec<String> {
    fn visit(v: &Value, path: &str, out: &mut Vec<String>) {
        match v {
            Value::String(s) if s.contains(MARK) => out.push(path.to_string()),
            Value::Array(a) => {
                for (i, v) in a.iter().enumerate() {
                    visit(v, &format!("{path}/{i}"), out);
                }
            }
            Value::Object(o) => {
                for (k, v) in o {
                    visit(v, &format!("{path}/{k}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    visit(v, "", &mut out);
    out
}

fn items(v: &Value) -> impl Iterator<Item = &Value> + Clone {
    v.as_array().into_iter().flatten()
}

fn texts(v: &Value) -> BTreeSet<&str> {
    items(v).filter_map(Value::as_str).collect()
}

/// The name of a vulnerability in a CSAF document.
fn id_of(v: &Value) -> Option<&str> {
    let other = || items(&v["ids"]).find_map(|i| i["text"].as_str());
    v["cve"].as_str().or_else(other)
}

fn product_id<'a>(s: &'a Side) -> &'a str {
    &s.release.dir
}

/// The products by vendor, name and version, each with its package URL and
/// the digests of its `release.json` and of the files that are shipped.
fn product_tree(sides: &[Side], vendor: &Value) -> Value {
    let mut by_name: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for s in sides {
        let r = s.release;
        let hash = |algorithm: &str, value: &str| json!({ "algorithm": algorithm, "value": value });
        let mut hashes = vec![json!({
            "filename": crate::cra::MANIFEST,
            "file_hashes": [hash("sha256", &r.digest)],
        })];
        for a in &r.artifacts {
            hashes.push(json!({
                "filename": a.name,
                "file_hashes": [hash("sha256", &a.digest.sha256), hash("sha512", &a.digest.sha512)],
            }));
        }
        let mut helper = json!({ "hashes": hashes });
        let root = s.targets.iter().find(|t| t.bom_ref == s.root);
        if let Some(p) = root.and_then(|t| t.purls.first()) {
            helper["purl"] = p.as_str().into();
        }
        by_name.entry(&r.product).or_default().push(json!({
            "category": "product_version",
            "name": r.version,
            "product": {
                "name": format!("{} {}", r.product, r.version),
                "product_id": product_id(s),
                "product_identification_helper": helper,
            },
        }));
    }
    let products: Vec<Value> = by_name
        .into_iter()
        .map(|(name, versions)| {
            json!({ "category": "product_name", "name": name, "branches": versions })
        })
        .collect();
    json!({ "branches": [{ "category": "vendor", "name": vendor, "branches": products }] })
}

/// The first later release of the same product that is not affected.
fn update<'a>(sides: &'a [Side<'a>], judged: &[Judged], i: usize) -> Option<&'a Side<'a>> {
    let same = |j: &usize| sides[*j].release.product == sides[i].release.product;
    let last = (0..sides.len())
        .filter(same)
        .filter(|j| {
            matches!(
                judged[*j].status,
                Status::Affected | Status::UnderInvestigation
            )
        })
        .max()?;
    (last + 1..sides.len()).find(same).map(|j| &sides[j])
}

fn vulnerability(id: &str, sides: &[Side]) -> Result<Value> {
    let case = Case::new(id, sides);
    if case.components.is_empty() {
        return Err(format!(
            "the scans find {id} in none of the releases, and nobody assessed it there"
        ));
    }
    let judged: Vec<Judged> = sides.iter().map(|s| case.judge(s)).collect();
    let mut v = json!({});
    match id.starts_with("CVE-") {
        true => v["cve"] = id.into(),
        false => {
            let system = match id.split_once('-') {
                Some(("GHSA", _)) => "GitHub Advisory Database",
                _ => "OSV",
            };
            v["ids"] = json!([{ "system_name": system, "text": id }]);
        }
    }
    let about = case.finding.and_then(|f| f.summary.as_deref());
    let about = about.map_or_else(
        || mark("description of the vulnerability"),
        // The database has no more of it.
        |s| match s.chars().count() {
            300 => format!("{s}…"),
            _ => s.to_string(),
        },
    );
    v["notes"] = json!([{ "category": "description", "title": "Description", "text": about }]);
    let mut status = json!({});
    for s in Status::ALL {
        let of = sides.iter().zip(&judged).filter(|(_, j)| j.status == s);
        let of: Vec<&str> = of.map(|(s, _)| product_id(s)).collect();
        if !of.is_empty() {
            status[s.name()] = json!(of);
        }
    }
    v["product_status"] = status;

    let mut flags: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut impact: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut fixes: BTreeMap<&str, (&Side, Vec<&str>)> = BTreeMap::new();
    let mut without = Vec::new();
    for (i, (s, j)) in sides.iter().zip(&judged).enumerate() {
        match j.status {
            Status::NotAffected => {
                if let Some(f) = j.flag {
                    flags.entry(f).or_default().push(product_id(s));
                }
                if let Some(t) = &j.text {
                    impact.entry(t).or_default().push(product_id(s));
                }
            }
            Status::Affected => match update(sides, &judged, i) {
                Some(to) => {
                    let of = fixes.entry(product_id(to)).or_insert((to, Vec::new()));
                    of.1.push(product_id(s));
                }
                None => without.push(product_id(s)),
            },
            _ => {}
        }
    }
    if !flags.is_empty() {
        let flags = flags.iter();
        let flags = flags.map(|(l, p)| json!({ "label": l, "product_ids": p }));
        v["flags"] = flags.collect();
    }
    let mut remediations = Vec::new();
    for (to, of) in fixes.values() {
        remediations.push(json!({
            "category": "vendor_fix",
            "date": rfc3339(to.release.released),
            "details": format!("Update to {} {}.", to.release.product, to.release.version),
            "product_ids": of,
        }));
    }
    if !without.is_empty() {
        remediations.push(json!({
            "category": "mitigation",
            "details": mark("what users can do until there is an update, or another category such as none_available"),
            "product_ids": without,
        }));
    }
    if !remediations.is_empty() {
        v["remediations"] = remediations.into();
    }
    let mut threats: Vec<Value> = impact
        .iter()
        .map(|(t, p)| json!({ "category": "impact", "details": t, "product_ids": p }))
        .collect();
    if let Some(e) = case.finding.and_then(|f| f.exploited.as_ref()) {
        let since = e["dateAdded"].as_str().unwrap_or("an unknown date");
        threats.push(json!({
            "category": "exploit_status",
            "details": format!("CISA lists it as exploited since {since}."),
        }));
    }
    if !threats.is_empty() {
        v["threats"] = threats.into();
    }
    let affected = v["product_status"][Status::Affected.name()].clone();
    if let Some(vector) = case.finding.and_then(|f| f.vector.as_deref())
        && let Some(score) = cvss3_score(vector)
        && affected.is_array()
    {
        let version = match vector.starts_with("CVSS:3.0") {
            true => "3.0",
            false => "3.1",
        };
        let severity = Severity::from_score(score).name().to_uppercase();
        v["scores"] = json!([{
            "products": affected,
            "cvss_v3": {
                "version": version,
                "vectorString": vector,
                "baseScore": score,
                "baseSeverity": severity,
            },
        }]);
    }
    Ok(v)
}

/// Takes over from `old` what people wrote about a vulnerability.
fn keep_vulnerability(new: &mut Value, old: &Value) {
    for (k, v) in old.as_object().into_iter().flatten() {
        let written = matches!(
            k.as_str(),
            "acknowledgments"
                | "cwe"
                | "discovery_date"
                | "involvements"
                | "notes"
                | "references"
                | "release_date"
                | "title"
        );
        if written || (k == "scores" && new[k].is_null()) {
            new[k] = v.clone();
        }
    }
    let affected = new["product_status"][Status::Affected.name()].clone();
    let affected = texts(&affected);
    let mut remediations: Vec<Value> = Vec::new();
    let mut answered: BTreeSet<&str> = BTreeSet::new();
    for r in items(&old["remediations"]).filter(|r| r["category"] != "vendor_fix") {
        let of: Vec<&str> = texts(&r["product_ids"])
            .intersection(&affected)
            .copied()
            .collect();
        if r["details"].as_str().is_some_and(|d| d.contains(MARK)) || of.is_empty() {
            continue;
        }
        let mut r = r.clone();
        r["product_ids"] = json!(of);
        answered.extend(of);
        remediations.push(r);
    }
    for r in items(&new["remediations"]) {
        let mut r = r.clone();
        if r["category"] != "vendor_fix" {
            let of = texts(&r["product_ids"]);
            let of: Vec<String> = of.difference(&answered).map(|s| s.to_string()).collect();
            if of.is_empty() {
                continue;
            }
            r["product_ids"] = json!(of);
        }
        remediations.push(r);
    }
    if !remediations.is_empty() {
        new["remediations"] = remediations.into();
    }
    let mut threats: Vec<Value> = Vec::new();
    let same = |a: &Value, b: &Value| {
        a["category"] == b["category"] && texts(&a["product_ids"]) == texts(&b["product_ids"])
    };
    for t in items(&new["threats"]) {
        let kept = items(&old["threats"]).find(|o| same(o, t));
        threats.push(kept.unwrap_or(t).clone());
    }
    // What the scan does not tell, such as who is attacked.
    for o in items(&old["threats"]) {
        if o["category"] != "impact" && !threats.iter().any(|t| same(o, t)) {
            threats.push(o.clone());
        }
    }
    if !threats.is_empty() {
        new["threats"] = threats.into();
    }
}

/// Whether users have to compare the document with their products again, as
/// CSAF has it for a new major version.
fn is_major(old: &Value, new: &Value) -> bool {
    if old["product_tree"] != new["product_tree"] {
        return true;
    }
    let by_id = |d: &Value| -> BTreeMap<String, Value> {
        let all = items(&d["vulnerabilities"]);
        all.filter_map(|v| Some((id_of(v)?.to_string(), v["product_status"].clone())))
            .collect()
    };
    let (a, b) = (by_id(old), by_id(new));
    !a.keys().eq(b.keys())
        || a.iter().any(|(id, old)| {
            let new = &b[id];
            let changed = |k: &str| texts(&old[k]) != texts(&new[k]);
            let removed = |k: &str| !texts(&old[k]).is_subset(&texts(&new[k]));
            ["first_affected", "known_affected", "last_affected"]
                .into_iter()
                .any(changed)
                || ["first_fixed", "fixed", "known_not_affected"]
                    .into_iter()
                    .any(removed)
        })
}

/// The next version of a document and its history without this revision.
fn next_version(r: &Request, doc: &Value) -> Result<(String, Vec<Value>)> {
    let first = match r.last {
        true => "1.0.0",
        false => "0.1.0",
    };
    let Some(old) = &r.earlier else {
        return Ok((first.into(), Vec::new()));
    };
    let tracking = &old["document"]["tracking"];
    let date = |v: &Value| v["date"].as_str().and_then(crate::cra::parse_time);
    let mut history: Vec<Value> = items(&tracking["revision_history"]).cloned().collect();
    history.sort_by_key(|v| date(v));
    let draft = match tracking["status"] == "draft" {
        true => history.pop(),
        false => None,
    };
    let Some(base) = history.last() else {
        return Ok((first.into(), Vec::new()));
    };
    let number = |v: &Value| -> Result<(u64, u64, u64)> {
        let n = v["number"].as_str().unwrap_or_default();
        let parts: Vec<Option<u64>> = n.split('.').map(|p| p.parse().ok()).collect();
        match parts[..] {
            [Some(a), Some(b), Some(c)] => Ok((a, b, c)),
            _ => Err(format!("the revision '{n}' is no version such as 1.0.0")),
        }
    };
    let (major, minor, _) = number(base)?;
    let mut next = match is_major(old, doc) {
        true => (major + 1, 0, 0),
        false => (major, minor + 1, 0),
    };
    // What the draft changed in the last final one counts as well.
    if let Some(d) = draft {
        next = next.max(number(&d)?);
    }
    Ok((format!("{}.{}.{}", next.0, next.1, next.2), history))
}

/// The advisory.
pub fn document(r: &Request) -> Result<Value> {
    let earlier = r.earlier.as_ref();
    let old = earlier.map(|d| &d["document"]);
    let publisher = r.publisher.clone();
    let publisher = publisher.or_else(|| old.map(|d| d["publisher"].clone()));
    let publisher = publisher.ok_or("it needs the publisher")?;
    let about = earlier
        .into_iter()
        .flat_map(|d| items(&d["vulnerabilities"]));
    for id in about.clone().filter_map(id_of) {
        if !r.ids.iter().any(|i| i == id) {
            return Err(format!(
                "the earlier document is also about {id}; name it too"
            ));
        }
    }
    let mut vulnerabilities = Vec::new();
    for id in r.ids {
        let mut v = vulnerability(id, r.sides)?;
        if let Some(old) = about.clone().find(|v| id_of(v) == Some(id)) {
            keep_vulnerability(&mut v, old);
        }
        vulnerabilities.push(v);
    }
    let products: BTreeSet<&str> = r.sides.iter().map(|s| &*s.release.product).collect();
    let title = format!(
        "{} in {}",
        r.ids.join(", "),
        Vec::from_iter(products).join(", ")
    );
    let mut document = json!({
        "category": "csaf_security_advisory",
        "csaf_version": "2.0",
        "lang": "en",
        "notes": [{
            "category": "summary",
            "title": "Summary",
            "text": mark("what the vulnerabilities mean for users of the products"),
        }],
        "title": title,
    });
    let written = [
        "acknowledgments",
        "aggregate_severity",
        "distribution",
        "lang",
        "notes",
        "references",
        "source_lang",
        "title",
    ];
    for k in written {
        if let Some(v) = old.map(|d| &d[k]).filter(|v| !v.is_null()) {
            document[k] = v.clone();
        }
    }
    let mut doc = json!({
        "product_tree": product_tree(r.sides, &publisher["name"]),
        "vulnerabilities": vulnerabilities,
    });
    document["publisher"] = publisher;
    let (number, mut history) = next_version(r, &doc)?;
    let now = rfc3339(r.now);
    let tracking = old.map(|d| &d["tracking"]);
    let initial = match history.is_empty() {
        true => None,
        false => tracking.and_then(|t| t["initial_release_date"].as_str()),
    };
    // The summary of a draft is for the revision that it becomes.
    let drafted = tracking.filter(|t| t["status"] == "draft");
    let drafted = drafted.and_then(|t| items(&t["revision_history"]).last());
    let summary = match (&r.summary, drafted, history.is_empty()) {
        (Some(s), _, _) => s.clone(),
        (_, Some(d), _) => d["summary"].as_str().unwrap_or_default().to_string(),
        (_, _, true) => "Initial version.".into(),
        _ => mark("what changed in this revision"),
    };
    history.push(json!({ "date": now, "number": number, "summary": summary }));
    let id = tracking.and_then(|t| t["id"].as_str()).map(str::to_string);
    let id = r.id.clone().or(id).unwrap_or_else(|| r.ids[0].clone());
    document["tracking"] = json!({
        "current_release_date": now,
        "generator": {
            "date": now,
            "engine": { "name": "cranix", "version": env!("CARGO_PKG_VERSION") },
        },
        "id": id,
        "initial_release_date": initial.unwrap_or(&now),
        "revision_history": history,
        "status": if r.last { "final" } else { "draft" },
        "version": match r.last || number.starts_with("0.") {
            true => number,
            false => format!("{number}-draft"),
        },
    });
    if let Some(a) = tracking.map(|t| &t["aliases"]).filter(|a| !a.is_null()) {
        document["tracking"]["aliases"] = a.clone();
    }
    doc["document"] = document;
    Ok(doc)
}

/// The products in `v` by their identifier, with their package URLs.
fn purls(v: &Value, out: &mut BTreeMap<String, Option<String>>) {
    match v {
        Value::Array(a) => a.iter().for_each(|v| purls(v, out)),
        Value::Object(o) => {
            if let (Some(id), Some(_)) = (v["product_id"].as_str(), v["name"].as_str()) {
                let purl = v["product_identification_helper"]["purl"].as_str();
                out.insert(id.to_string(), purl.map(str::to_string));
            }
            o.values().for_each(|v| purls(v, out));
        }
        _ => {}
    }
}

/// Reads the assessments in a CSAF 2.0 document, such as a VEX document of a
/// supplier. They count for the components with the package URLs that it gives
/// its products. A component in another product has no package URL of its own.
pub fn read(doc: &Value) -> Result<Vec<Statement>> {
    let d = &doc["document"];
    if d["csaf_version"] != "2.0" {
        return Err(format!("CSAF version {} is not 2.0", d["csaf_version"]));
    }
    if d["tracking"]["status"] == "draft" {
        return Err("the CSAF document is a draft".into());
    }
    let tree = &doc["product_tree"];
    let mut products = BTreeMap::new();
    purls(tree, &mut products);
    let groups: BTreeMap<&str, BTreeSet<&str>> = items(&tree["product_groups"])
        .filter_map(|g| Some((g["group_id"].as_str()?, texts(&g["product_ids"]))))
        .collect();
    let time = d["tracking"]["current_release_date"].as_str();
    let publisher = d["publisher"]["name"].as_str().unwrap_or("the publisher");
    let mut out = Vec::new();
    let mut named = false;
    for v in items(&doc["vulnerabilities"]) {
        let ids = items(&v["ids"]).filter_map(|i| i["text"].as_str());
        let ids = v["cve"].as_str().into_iter().chain(ids);
        let ids: Vec<String> = ids.map(str::to_string).collect();
        if ids.is_empty() {
            return Err("a vulnerability has neither 'cve' nor 'ids'".into());
        }
        let is_about = |x: &Value, product: &str| {
            let of = texts(&x["group_ids"]);
            let mut of = of.iter().filter_map(|g| groups.get(g));
            texts(&x["product_ids"]).contains(product) || of.any(|g| g.contains(product))
        };
        let why = |product: &str| {
            let flag = items(&v["flags"]).find(|f| is_about(f, product));
            let mut threats = items(&v["threats"]);
            let threat = threats.find(|t| t["category"] == "impact" && is_about(t, product));
            let label = flag.and_then(|f| f["label"].as_str());
            let text = label.or(threat.and_then(|t| t["details"].as_str()));
            text.map_or_else(|| format!("stated by {publisher}"), str::to_string)
        };
        for (group, status) in [
            ("under_investigation", "under_investigation"),
            ("fixed", "fixed"),
            ("first_fixed", "fixed"),
            ("known_not_affected", "not_affected"),
            ("known_affected", "affected"),
            ("first_affected", "affected"),
            ("last_affected", "affected"),
        ] {
            for product in texts(&v["product_status"][group]) {
                named = true;
                let purl = products.get(product).cloned().flatten();
                let Some(purl) = purl.filter(|p| parse_purl(p).is_some()) else {
                    continue;
                };
                out.push(Statement {
                    vulnerability: ids.clone(),
                    products: vec![purl],
                    status: status.into(),
                    justification: (status == "not_affected").then(|| why(product)),
                    timestamp: time.map(str::to_string),
                });
            }
        }
    }
    if named && out.is_empty() {
        return Err("none of its products has a package URL, by which cranix finds them".into());
    }
    Ok(out)
}
