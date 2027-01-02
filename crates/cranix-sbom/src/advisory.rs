//! Security advisories in the Common Security Advisory Framework (CSAF) 2.0,
//! from scans of kept releases, and the assessments in advisories of others.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::Result;
use crate::diff::{Side, Why};
use crate::spdx::rfc3339;
use crate::vuln::{
    Finding, Severity, Statement, Target, compare_versions, cvss3_score, parse_purl,
};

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

/// The names of the components that an advisory for `id` judges.
#[cfg(test)]
pub(crate) fn named(id: &str, sides: &[Side]) -> Vec<String> {
    let case = Case::new(id, sides);
    case.components.keys().map(|n| n.to_string()).collect()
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
            for c in s.scan.cleared.iter().filter(|c| ids.contains(&c.id)) {
                components.entry(&c.name).or_default();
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

    /// What a person said of a component counts more than the scan.
    fn judge_target(&self, side: &Side, t: &Target, bad: &BTreeSet<&str>) -> Judged {
        let bare = |status| Judged {
            status,
            flag: None,
            text: None,
        };
        let judged = |status, flag, text: String| Judged {
            status,
            flag,
            text: Some(text),
        };
        let said = |status: &str, why: Option<&str>| match status {
            "affected" => bare(Status::Affected),
            "fixed" => Judged {
                text: why.map(str::to_string),
                ..bare(Status::Fixed)
            },
            "not_affected" => {
                let why = why.unwrap_or_default();
                match label(why) {
                    None if !why.is_empty() => judged(Status::NotAffected, None, why.into()),
                    flag => Judged {
                        flag,
                        ..bare(Status::NotAffected)
                    },
                }
            }
            _ => bare(Status::UnderInvestigation),
        };
        if let Some(s) = side.said(&self.ids, t) {
            return said(&s.status, s.justification.as_deref());
        }
        let open = side.findings.iter().filter(|f| {
            let is = self.ids.contains(&f.id) || f.aliases.iter().any(|a| self.ids.contains(a));
            is && f.components.iter().any(|c| c.0 == t.bom_ref)
        });
        // Users are better off with an update than without a word.
        let open = open.map(|f| said(f.status.as_deref().unwrap_or("affected"), None));
        if let Some(j) = open.max_by_key(|j| j.status) {
            return j;
        }
        let (name, version) = (&t.name, &t.version);
        match side.closed_by_scan(&self.ids, name) {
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
                        && !version.is_empty()
                        && bad.iter().all(|b| compare_versions(version, b) == want)
                };
                match () {
                    _ if all(Ordering::Greater) => {
                        judged(Status::Fixed, None, format!("It has {name} {version}."))
                    }
                    _ if all(Ordering::Less) => judged(
                        Status::NotAffected,
                        Some("vulnerable_code_not_present"),
                        format!("{name} {version} is older than the vulnerable code."),
                    ),
                    _ => bare(Status::UnderInvestigation),
                }
            }
        }
    }

    /// What holds for the whole release: the worst of its components.
    fn judge(&self, side: &Side) -> Judged {
        let mut all: Vec<Judged> = Vec::new();
        for (name, bad) in &self.components {
            let of = side.targets.iter().filter(|t| t.name == **name);
            let of: Vec<Judged> = of.map(|t| self.judge_target(side, t, bad)).collect();
            if of.is_empty() {
                all.push(Judged {
                    status: Status::NotAffected,
                    flag: Some("component_not_present"),
                    text: None,
                });
            }
            all.extend(of);
        }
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
        let mut r = vendor_fix(to);
        r["product_ids"] = json!(of);
        remediations.push(r);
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

/// The entries of `first` and then those of `second`, each for the products
/// under `key` that are in `scope` and have none yet.
fn by_product(first: &Value, second: &Value, key: &str, scope: &BTreeSet<&str>) -> Vec<Value> {
    let mut left = scope.clone();
    let mut out = Vec::new();
    for list in [first, second] {
        let mut taken: BTreeSet<&str> = BTreeSet::new();
        for e in items(list) {
            let of = texts(&e[key]);
            let of: Vec<&str> = of.intersection(&left).copied().collect();
            if of.is_empty() {
                continue;
            }
            let mut e = e.clone();
            e[key] = json!(of);
            taken.extend(of);
            out.push(e);
        }
        left.retain(|p| !taken.contains(p));
    }
    out
}

/// Names the products of the entries in `v` one by one in place of their
/// groups, without those that are in none of the `releases`.
fn resolve_groups(
    v: &mut Value,
    groups: &BTreeMap<&str, BTreeSet<&str>>,
    releases: &BTreeSet<&str>,
) {
    for k in ["flags", "remediations", "threats"] {
        let Some(list) = v.get_mut(k).and_then(Value::as_array_mut) else {
            continue;
        };
        list.retain_mut(|e| {
            let of = texts(&e["group_ids"]);
            let of = of.iter().filter_map(|g| groups.get(g)).flatten().copied();
            let of: BTreeSet<&str> = of.chain(texts(&e["product_ids"])).collect();
            let of: Vec<String> = (&of & releases).iter().map(|p| p.to_string()).collect();
            let Some(o) = e.as_object_mut() else {
                return false;
            };
            // One without products is about the vulnerability itself.
            let is_general = !o.contains_key("group_ids") && !o.contains_key("product_ids");
            o.remove("group_ids");
            if !is_general {
                o.insert("product_ids".into(), json!(of));
            }
            is_general || !of.is_empty()
        });
    }
}

/// The remediation that tells to update to a release.
fn vendor_fix(to: &Side) -> Value {
    json!({
        "category": "vendor_fix",
        "date": rfc3339(to.release.released),
        "details": format!("Update to {} {}.", to.release.product, to.release.version),
    })
}

/// The product in the text of [`vendor_fix`].
fn update_to(details: &str) -> Option<&str> {
    details.strip_prefix("Update to ")?.strip_suffix('.')
}

/// The names of the products in a tree of [`product_tree`].
fn product_names(tree: &Value, out: &mut BTreeSet<String>) {
    for b in items(&tree["branches"]) {
        out.extend(b["product"]["name"].as_str().map(str::to_string));
        product_names(b, out);
    }
}

/// Takes over from `old` what people wrote about a vulnerability. Which
/// products have it follows from the releases and the assessments. Returns
/// where that is something else than in `old`, or than its text says.
fn keep_vulnerability(
    new: &mut Value,
    old: &Value,
    groups: &BTreeMap<&str, BTreeSet<&str>>,
    named: &BTreeSet<String>,
    sides: &[Side],
) -> Vec<String> {
    let releases: BTreeSet<&str> = sides.iter().map(product_id).collect();
    let mut old = old.clone();
    resolve_groups(&mut old, groups, &releases);
    let old = &old;
    let id = id_of(new).unwrap_or_default().to_string();
    let mut differs = Vec::new();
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
        if written {
            new[k] = v.clone();
        }
    }
    let status = new["product_status"].clone();
    let of = |s: Status| texts(&status[s.name()]);
    let (affected, unaffected) = (of(Status::Affected), of(Status::NotAffected));
    for s in Status::ALL {
        for p in of(s) {
            let mut before = Status::ALL.into_iter().filter(|b| *b != s);
            let was = before.find(|b| texts(&old["product_status"][b.name()]).contains(p));
            if let Some(was) = was {
                let (was, is) = (was.name(), s.name());
                differs.push(format!("{id} in {p} was {was} and is now {is}"));
            }
        }
    }
    // What only a person can add, as far as it fits.
    for (k, within) in [
        ("first_affected", Some(Status::Affected)),
        ("last_affected", Some(Status::Affected)),
        ("first_fixed", Some(Status::Fixed)),
        ("recommended", None),
    ] {
        let was = texts(&old["product_status"][k]);
        let fits = |p: &&str| within.map_or(releases.contains(p), |s| of(s).contains(p));
        let kept = was.into_iter().filter(fits);
        let kept: Vec<&str> = kept.collect();
        if !kept.is_empty() {
            new["product_status"][k] = json!(kept);
        }
    }

    let mut remediations: Vec<Value> = Vec::new();
    let (mut answered, mut updated) = (BTreeSet::new(), BTreeSet::new());
    // The release may be gone since, or have been made again.
    let is_ours = |r: &Value| {
        let known = ["category", "date", "details", "product_ids"];
        let plain = r.as_object();
        let plain = plain.is_some_and(|o| o.keys().all(|k| known.contains(&k.as_str())));
        let of = r["details"].as_str().and_then(update_to);
        plain && r["category"] == "vendor_fix" && of.is_some_and(|p| named.contains(p))
    };
    for r in items(&old["remediations"]).filter(|r| !is_ours(r)) {
        let all = texts(&r["product_ids"]);
        let still: BTreeSet<&str> = all.intersection(&affected).copied().collect();
        let is_open = r["details"].as_str().is_some_and(|d| d.contains(MARK));
        if is_open || (still.is_empty() && !all.is_empty()) {
            continue;
        }
        let mut r = r.clone();
        if !still.is_empty() {
            r["product_ids"] = json!(still);
        }
        match r["category"] == "vendor_fix" {
            true => updated.extend(still),
            false => answered.extend(still),
        }
        remediations.push(r);
    }
    for r in items(&new["remediations"]) {
        let done = match r["category"] == "vendor_fix" {
            true => &updated,
            false => &answered,
        };
        let of = texts(&r["product_ids"]);
        let of: Vec<&str> = of.difference(done).copied().collect();
        if !of.is_empty() {
            let of = json!(of);
            let mut r = r.clone();
            r["product_ids"] = of;
            remediations.push(r);
        }
    }

    let is_impact = |t: &&Value| t["category"] == "impact";
    let impacts =
        |v: &Value| -> Value { items(&v["threats"]).filter(is_impact).cloned().collect() };
    let (was, is) = (impacts(old), impacts(new));
    for p in &unaffected {
        let of = |l: &Value| -> Option<String> {
            let t = items(l).find(|t| texts(&t["product_ids"]).contains(p))?;
            t["details"].as_str().map(str::to_string)
        };
        if let (Some(a), Some(b)) = (of(&was), of(&is))
            && a != b
        {
            differs.push(format!(
                "{id} in {p} keeps the reason '{a}', for which there is now '{b}'"
            ));
        }
    }
    let mut threats = by_product(&was, &is, "product_ids", &unaffected);
    // What the scan does not tell, such as who is attacked.
    let others = |v: &Value| -> Vec<Value> {
        let all = items(&v["threats"]).filter(|t| !is_impact(t));
        all.cloned().collect()
    };
    let same = |a: &Value, b: &Value| {
        a["category"] == b["category"] && texts(&a["product_ids"]) == texts(&b["product_ids"])
    };
    threats.extend(others(old));
    for t in others(new) {
        if !threats.iter().any(|o| same(o, &t)) {
            threats.push(t);
        }
    }

    // The flags come from the assessments, and the scores can be adapted to
    // the product.
    let mut flags: Vec<Value> = items(&new["flags"]).cloned().collect();
    let reasons = items(&new["flags"]).chain(items(&is));
    let explained: BTreeSet<&str> = reasons.flat_map(|e| texts(&e["product_ids"])).collect();
    let bare = &unaffected - &explained;
    flags.extend(by_product(
        &old["flags"],
        &Value::Null,
        "product_ids",
        &bare,
    ));
    let scores = by_product(&old["scores"], &new["scores"], "products", &affected);
    for (k, v) in [
        ("flags", flags),
        ("remediations", remediations),
        ("scores", scores),
        ("threats", threats),
    ] {
        match v.is_empty() {
            true => drop(new.as_object_mut().and_then(|o| o.remove(k))),
            false => new[k] = v.into(),
        }
    }
    differs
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

/// The entry of a draft in its own history, by the version of the draft.
fn draft_entry(tracking: &Value) -> Result<Option<usize>> {
    if tracking["status"] != "draft" {
        return Ok(None);
    }
    let version = tracking["version"].as_str().unwrap_or_default();
    let number = version.split(['-', '+']).next().unwrap_or_default();
    let is = |n: &str| n == version || n == number;
    let found =
        items(&tracking["revision_history"]).position(|h| h["number"].as_str().is_some_and(is));
    found.map(Some).ok_or_else(|| {
        format!("the history of the earlier document has no entry for its version '{version}'")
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
    let mut history: Vec<Value> = items(&tracking["revision_history"]).cloned().collect();
    let draft = draft_entry(tracking)?.map(|i| history.remove(i));
    let number = |v: &Value| -> Result<(u64, u64, u64)> {
        let n = v["number"].as_str().unwrap_or_default();
        let parts: Vec<Option<u64>> = n.split('.').map(|p| p.parse().ok()).collect();
        match parts[..] {
            [Some(a), Some(b), Some(c)] => Ok((a, b, c)),
            _ => Err(format!("the revision '{n}' is no version such as 1.0.0")),
        }
    };
    let mut dated = Vec::new();
    for h in history {
        let date = h["date"].as_str().unwrap_or_default();
        let at = crate::cra::parse_time(date).ok_or_else(|| {
            format!("the revision of '{date}' has no date such as 2026-12-31T12:00:00Z")
        })?;
        dated.push(((at, number(&h)?), h));
    }
    dated.sort_by_key(|(k, _)| *k);
    let Some(((_, (major, minor, _)), _)) = dated.last() else {
        return Ok((first.into(), Vec::new()));
    };
    let mut next = match is_major(old, doc) {
        true => (major + 1, 0, 0),
        false => (*major, minor + 1, 0),
    };
    let history = dated.into_iter().map(|(_, h)| h).collect();
    // What the draft changed in the last final one counts as well.
    if let Some(d) = draft {
        next = next.max(number(&d)?);
    }
    Ok((format!("{}.{}.{}", next.0, next.1, next.2), history))
}

/// The advisory, and where it says something else than the earlier one.
pub fn document(r: &Request) -> Result<(Value, Vec<String>)> {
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
    let releases: BTreeSet<&str> = r.sides.iter().map(product_id).collect();
    let groups: BTreeMap<&str, BTreeSet<&str>> = earlier
        .into_iter()
        .flat_map(|d| items(&d["product_tree"]["product_groups"]))
        .filter_map(|g| {
            let of = texts(&g["product_ids"]);
            Some((g["group_id"].as_str()?, &of & &releases))
        })
        .collect();
    let mut named = BTreeSet::new();
    if let Some(d) = earlier {
        product_names(&d["product_tree"], &mut named);
    }
    let mut differs = Vec::new();
    let mut vulnerabilities = Vec::new();
    for id in r.ids {
        let mut v = vulnerability(id, r.sides)?;
        if let Some(old) = about.clone().find(|v| id_of(v) == Some(id)) {
            differs.extend(keep_vulnerability(&mut v, old, &groups, &named, r.sides));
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
    // CSAF wants two products in a group.
    let mut kept = Vec::new();
    for g in earlier
        .into_iter()
        .flat_map(|d| items(&d["product_tree"]["product_groups"]))
    {
        let of = g["group_id"].as_str().and_then(|i| groups.get(i));
        if let Some(of) = of.filter(|of| of.len() > 1) {
            let mut g = g.clone();
            g["product_ids"] = json!(of);
            kept.push(g);
        }
    }
    if !kept.is_empty() {
        doc["product_tree"]["product_groups"] = kept.into();
    }
    document["publisher"] = publisher;
    let (number, mut history) = next_version(r, &doc)?;
    let now = rfc3339(r.now);
    let tracking = old.map(|d| &d["tracking"]);
    let initial = match history.is_empty() {
        true => None,
        false => tracking.and_then(|t| t["initial_release_date"].as_str()),
    };
    // The summary of a draft is for the revision that it becomes.
    let drafted = match tracking {
        Some(t) => draft_entry(t)?.map(|i| &t["revision_history"][i]),
        None => None,
    };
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
    Ok((doc, differs))
}

/// The products in `v` by their identifier, with their package URLs. One
/// without a version gets that of its branch, if it is below one, and none at
/// all below a range of versions, which a package URL cannot have.
fn purls<'a>(v: &'a Value, version: Option<&'a Value>, out: &mut BTreeMap<String, Option<String>>) {
    match v {
        Value::Array(a) => a.iter().for_each(|v| purls(v, version, out)),
        Value::Object(o) => {
            let version = match v["category"].as_str() {
                Some("product_version" | "product_version_range") => Some(v),
                _ => version,
            };
            if let (Some(id), Some(_)) = (v["product_id"].as_str(), v["name"].as_str()) {
                let purl = v["product_identification_helper"]["purl"].as_str();
                let has_version = purl
                    .and_then(parse_purl)
                    .is_some_and(|(_, _, v)| v.is_some());
                let purl = match (purl, version) {
                    (Some(p), Some(b)) if !has_version => {
                        let name = b["name"]
                            .as_str()
                            .filter(|_| b["category"] == "product_version");
                        let at = p.find(['?', '#']).unwrap_or(p.len());
                        let (p, more) = p.split_at(at);
                        name.map(|n| format!("{p}@{}{more}", crate::purl_escape(n)))
                    }
                    (p, _) => p.map(str::to_string),
                };
                out.insert(id.to_string(), purl);
            }
            o.values().for_each(|v| purls(v, version, out));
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
    purls(tree, None, &mut products);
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
        return Err(
            "none of its products has a package URL for a version, by which cranix finds them"
                .into(),
        );
    }
    Ok(out)
}
