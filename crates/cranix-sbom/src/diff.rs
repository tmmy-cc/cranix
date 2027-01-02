//! What changed between two kept releases: their components and, by scans
//! of both with the same database, their vulnerabilities.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::affected::Dismissed;
use crate::cra::{Release, plain};
use crate::spdx::rfc3339;
use crate::vuln::{Finding, Scan, Statement, Target, assessment, compare_versions, parse_purl};

/// A release with its scan.
pub struct Side<'a> {
    pub release: &'a Release,
    /// The `bom-ref` of the product itself.
    pub root: String,
    pub targets: Vec<Target>,
    pub statements: Vec<Statement>,
    /// What remains open.
    pub findings: Vec<Finding>,
    /// All that was found, also what was assessed or dismissed.
    pub found: Vec<Finding>,
    /// What people assessed as not affected or fixed, with the aliases.
    pub assessed: BTreeMap<String, Vec<String>>,
    pub dismissed: Vec<Dismissed>,
    pub scan: Scan,
}

/// Why a vulnerability is not open in a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Why {
    /// The component has another version.
    Version,
    /// The stable series of the kernel has the fix in this version.
    Stable(String),
    Patch(Vec<String>),
    /// The component is gone.
    Removed,
    /// What a person said, and the reason.
    Assessed(String, Option<String>),
    /// These files are not compiled.
    NotCompiled(Vec<String>),
    /// The scan takes it for another product.
    OtherProduct(String),
    /// The same version, and the scan does not find it.
    Unknown,
}

impl Why {
    pub fn id(&self) -> &'static str {
        match self {
            Why::Version | Why::Stable(_) => "new_version",
            Why::Patch(_) => "patch",
            Why::Removed => "component_removed",
            Why::Assessed(..) => "assessment",
            Why::NotCompiled(_) => "not_compiled",
            Why::OtherProduct(_) => "other_product",
            Why::Unknown => "unknown",
        }
    }

    /// Whether the product no longer has the vulnerable code.
    pub fn is_fixed(&self) -> bool {
        matches!(
            self,
            Why::Version | Why::Stable(_) | Why::Patch(_) | Why::Removed
        )
    }

    pub(crate) fn text(&self) -> String {
        match self {
            Why::Version => "the new version is not affected".into(),
            Why::Stable(v) => format!("Linux {v} has the fix"),
            Why::Patch(p) => format!("fixed by the patch {}", p.join(", ")),
            Why::Removed => "the component was removed".into(),
            Why::Assessed(s, Some(j)) => format!("assessed as {s}: {j}"),
            Why::Assessed(s, None) => format!("assessed as {s}"),
            Why::NotCompiled(f) => format!("not compiled: {}", f.join(", ")),
            Why::OtherProduct(r) => format!("about another product: {r}"),
            Why::Unknown => "the scan does not find it; check why".into(),
        }
    }

    fn json(&self) -> Value {
        json!({ "reason": self.id(), "fixed": self.is_fixed(), "detail": self.text() })
    }
}

impl Side<'_> {
    /// The versions of the components called `name`.
    pub(crate) fn versions(&self, name: &str) -> BTreeSet<&str> {
        let of = self.targets.iter().filter(|t| t.name == name);
        of.map(|t| t.version.as_str()).collect()
    }

    /// The last statement on a vulnerability in a component.
    pub(crate) fn said(&self, ids: &BTreeSet<String>, t: &Target) -> Option<&Statement> {
        let purls = t.purls.iter().map(|p| Some(p.as_str()));
        purls
            .chain([None])
            .find_map(|p| assessment(&self.statements, ids, &t.bom_ref, p))
    }

    /// One on the components called `name`.
    pub(crate) fn statement(&self, ids: &BTreeSet<String>, name: &str) -> Option<&Statement> {
        let mut of = self.targets.iter().filter(|t| t.name == name);
        of.find_map(|t| self.said(ids, t))
    }

    /// Why a vulnerability in the component called `name` is not open.
    fn closed(&self, ids: &BTreeSet<String>, name: &str) -> Option<Why> {
        let by_scan = self.closed_by_scan(ids, name);
        if matches!(by_scan, Some(Why::Patch(_) | Why::NotCompiled(_))) {
            return by_scan;
        }
        let is =
            |(i, a): (&String, &Vec<String>)| ids.contains(i) || a.iter().any(|a| ids.contains(a));
        let of = self.assessed.iter().any(is);
        let said = of.then(|| self.statement(ids, name)).flatten();
        said.map(|s| Why::Assessed(s.status.clone(), s.justification.clone()))
            .or(by_scan)
    }

    /// Why the scan closed a vulnerability in the component called `name`.
    pub(crate) fn closed_by_scan(&self, ids: &BTreeSet<String>, name: &str) -> Option<Why> {
        let is = |id: &String, aliases: &[String]| {
            ids.contains(id) || aliases.iter().any(|a| ids.contains(a))
        };
        let patched = self.scan.patched.iter();
        let mut patched = patched.filter(|p| p.name == name && is(&p.id, &p.aliases));
        if let Some(p) = patched.next() {
            return Some(Why::Patch(p.patches.clone()));
        }
        let mut dismissed = self.dismissed.iter();
        if let Some(d) = dismissed.find(|d| d.name == name && is(&d.id, &d.aliases)) {
            return Some(Why::NotCompiled(d.not_compiled.iter().cloned().collect()));
        }
        let mut cleared = self.scan.cleared.iter();
        if let Some(c) = cleared.find(|c| c.name == name && is(&c.id, &[])) {
            return Some(Why::Stable(c.fixed.clone()));
        }
        let mut others = self.scan.others.iter();
        let other = others.find(|o| o.name == name && is(&o.id, &[]));
        other.map(|o| Why::OtherProduct(o.reason.clone()))
    }

    /// The open finding of a vulnerability in the component called `name`. The
    /// same one can have another name when an advisory is added.
    fn open_as(&self, of: &Finding, name: &str) -> Option<&Finding> {
        let ids = ids(of);
        let is = |f: &&Finding| {
            f.components.iter().any(|c| c.1 == name)
                && (ids.contains(&f.id) || f.aliases.iter().any(|a| ids.contains(a)))
        };
        self.findings.iter().find(is)
    }

    /// The open findings by vulnerability and name of the component.
    fn open(&self) -> BTreeMap<(&str, &str), &Finding> {
        let mut out = BTreeMap::new();
        for f in &self.findings {
            for c in &f.components {
                out.entry((f.id.as_str(), c.1.as_str())).or_insert(f);
            }
        }
        out
    }

    /// Whether all components called `name` are generated, so that their
    /// names and versions are only words in the name of a derivation.
    fn is_generated(&self, name: &str) -> bool {
        let mut of = self.targets.iter().filter(|t| t.name == name);
        of.all(|t| t.generated)
    }

    /// The versions of each component with their patches, but for the
    /// product itself.
    fn components(&self) -> BTreeMap<(String, &str), BTreeMap<&str, BTreeSet<String>>> {
        let mut out: BTreeMap<_, BTreeMap<_, BTreeSet<String>>> = BTreeMap::new();
        for t in &self.targets {
            if t.bom_ref == self.root {
                continue;
            }
            let kind = t.purls.first().and_then(|p| parse_purl(p));
            let kind = kind.map_or(String::new(), |p| p.0);
            let of = out.entry((kind, t.name.as_str())).or_default();
            let of = of.entry(t.version.as_str()).or_default();
            of.extend(t.patches.iter().map(|p| p.name.clone()));
        }
        out
    }
}

/// How a component changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Added,
    Removed,
    Upgraded,
    Downgraded,
    /// The same version with other patches.
    Patched,
}

impl Kind {
    pub fn id(self) -> &'static str {
        match self {
            Kind::Added => "added",
            Kind::Removed => "removed",
            Kind::Upgraded => "upgraded",
            Kind::Downgraded => "downgraded",
            Kind::Patched => "patched",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub kind: Kind,
    /// The type of its package URL.
    pub ecosystem: String,
    pub name: String,
    pub old: Vec<String>,
    pub new: Vec<String>,
    pub patches_added: Vec<String>,
    pub patches_removed: Vec<String>,
    /// Whether it is a generated file, which is no package.
    pub generated: bool,
}

/// A vulnerability in a component, which one of the releases has open or
/// that they judge differently.
#[derive(Debug)]
pub struct Entry<'a> {
    pub finding: &'a Finding,
    pub component: &'a str,
    /// The versions of the component in both releases.
    pub old: Vec<&'a str>,
    pub new: Vec<&'a str>,
    /// For one that is gone, why the new release does not have it. For a new
    /// one, why the old release did not.
    pub why: Option<Why>,
}

type Assessment = (String, Option<String>);

/// A vulnerability with two assessments.
#[derive(Debug, PartialEq, Eq)]
pub struct Reassessed {
    pub id: String,
    pub component: String,
    pub old: Option<Assessment>,
    pub new: Option<Assessment>,
}

pub struct Diff<'a> {
    old: &'a Side<'a>,
    new: &'a Side<'a>,
    pub changes: Vec<Change>,
    pub gone: Vec<Entry<'a>>,
    pub added: Vec<Entry<'a>>,
    pub reassessed: Vec<Reassessed>,
    /// How many are open in both, by vulnerability and component.
    pub remaining: usize,
}

fn ids(f: &Finding) -> BTreeSet<String> {
    std::iter::once(&f.id).chain(&f.aliases).cloned().collect()
}

/// The exploited ones first, then by severity.
fn urgency(a: &Entry, b: &Entry) -> Ordering {
    let key = |e: &Entry| (e.finding.exploited.is_some(), e.finding.severity);
    let score = |e: &Entry| e.finding.score.unwrap_or_default();
    key(b)
        .cmp(&key(a))
        .then_with(|| score(b).total_cmp(&score(a)))
        .then_with(|| (&a.finding.id, a.component).cmp(&(&b.finding.id, b.component)))
}

/// The versions in `x` that `y` lacks, in their order.
fn only<'a, P>(x: &BTreeMap<&'a str, P>, y: &BTreeMap<&str, P>) -> Vec<&'a str> {
    let mut v: Vec<&str> = x.keys().filter(|k| !y.contains_key(*k)).copied().collect();
    v.sort_by(|a, b| compare_versions(a, b));
    v
}

fn changes(old_side: &Side, new_side: &Side) -> Vec<Change> {
    let (a, b) = (old_side.components(), new_side.components());
    let names: BTreeSet<_> = a.keys().chain(b.keys()).collect();
    let mut out = Vec::new();
    for key in names {
        let none = BTreeMap::new();
        let (a, b) = (a.get(key).unwrap_or(&none), b.get(key).unwrap_or(&none));
        let change = |kind, old: Vec<&str>, new: Vec<&str>| Change {
            kind,
            ecosystem: key.0.clone(),
            name: key.1.to_string(),
            old: old.into_iter().map(str::to_string).collect(),
            new: new.into_iter().map(str::to_string).collect(),
            patches_added: Vec::new(),
            patches_removed: Vec::new(),
            generated: old_side.is_generated(key.1) && new_side.is_generated(key.1),
        };
        for (version, patches) in a {
            let Some(now) = b.get(version).filter(|now| *now != patches) else {
                continue;
            };
            out.push(Change {
                patches_added: now.difference(patches).cloned().collect(),
                patches_removed: patches.difference(now).cloned().collect(),
                ..change(Kind::Patched, vec![version], vec![version])
            });
        }
        let (gone, came) = (only(a, b), only(b, a));
        let kind = match (gone.last(), came.last()) {
            (None, None) => continue,
            (Some(_), None) => Kind::Removed,
            (None, Some(_)) => Kind::Added,
            (Some(g), Some(c)) if compare_versions(c, g) == Ordering::Less => Kind::Downgraded,
            _ => Kind::Upgraded,
        };
        out.push(change(kind, gone, came));
    }
    out.sort_by(|a, b| (a.kind, &a.name).cmp(&(b.kind, &b.name)));
    out
}

fn reassessed(old: &Side, new: &Side) -> Vec<Reassessed> {
    let mut out = Vec::new();
    let of = |f: &Finding| f.status.clone().map(|s| (s, f.justification.clone()));
    for (key, f) in old.open() {
        let Some(g) = new.open_as(f, key.1).filter(|g| of(g) != of(f)) else {
            continue;
        };
        out.push(Reassessed {
            id: key.0.to_string(),
            component: key.1.to_string(),
            old: of(f),
            new: of(g),
        });
    }
    for (id, aliases) in &old.assessed {
        if !new.assessed.contains_key(id) {
            continue;
        }
        let ids: BTreeSet<String> = std::iter::once(id).chain(aliases).cloned().collect();
        let names: BTreeSet<&str> = old.targets.iter().map(|t| t.name.as_str()).collect();
        for name in names {
            let of = |s: &Side| {
                let s = s.statement(&ids, name)?;
                Some((s.status.clone(), s.justification.clone()))
            };
            if let (Some(x), Some(y)) = (of(old), of(new))
                && x != y
            {
                out.push(Reassessed {
                    id: id.clone(),
                    component: name.to_string(),
                    old: Some(x),
                    new: Some(y),
                });
            }
        }
    }
    out
}

impl<'a> Diff<'a> {
    pub fn new(old: &'a Side<'a>, new: &'a Side<'a>) -> Diff<'a> {
        let (before, after) = (old.open(), new.open());
        let entry = |f: &'a Finding, name: &'a str, why| Entry {
            finding: f,
            component: name,
            old: old.versions(name).into_iter().collect(),
            new: new.versions(name).into_iter().collect(),
            why,
        };
        let mut gone = Vec::new();
        let mut remaining = 0;
        for ((_, name), f) in &before {
            if new.open_as(f, name).is_some() {
                remaining += 1;
                continue;
            }
            let versions = new.versions(name);
            let why = match new.closed(&ids(f), name) {
                _ if versions.is_empty() => Why::Removed,
                Some(w) => w,
                // Without a version there is nothing to compare.
                None if versions.contains("") => Why::Unknown,
                None if !versions.contains(f.version.as_str()) => Why::Version,
                None => Why::Unknown,
            };
            gone.push(entry(f, name, Some(why)));
        }
        let mut added = Vec::new();
        let is_new = |(k, f): &(&(&str, &str), &&Finding)| old.open_as(f, k.1).is_none();
        for ((_, name), f) in after.iter().filter(is_new) {
            added.push(entry(f, name, old.closed(&ids(f), name)));
        }
        gone.sort_by(urgency);
        added.sort_by(urgency);
        Diff {
            remaining,
            changes: changes(old, new),
            reassessed: reassessed(old, new),
            old,
            new,
            gone,
            added,
        }
    }

    pub fn json(&self, database: i64) -> Value {
        let release = |s: &Side| {
            json!({
                "product": s.release.product,
                "version": s.release.version,
                "released": rfc3339(s.release.released),
                "manifestSha256": s.release.digest,
            })
        };
        let entry = |e: &Entry| {
            let f = e.finding;
            json!({
                "id": f.id,
                "aliases": f.aliases,
                "summary": f.summary,
                "severity": f.severity.name(),
                "score": f.score,
                "exploited": f.exploited,
                "status": f.status.as_deref().unwrap_or("unassessed"),
                "component": e.component,
                "oldVersions": e.old,
                "newVersions": e.new,
            })
        };
        let gone = |e: &Entry| {
            let mut v = entry(e);
            v["gone"] = e.why.as_ref().map(Why::json).into();
            v
        };
        let added = |e: &Entry| {
            let mut v = entry(e);
            v["componentIsNew"] = e.old.is_empty().into();
            v["before"] = e.why.as_ref().map(Why::json).into();
            v
        };
        let said = |a: &Option<Assessment>| {
            a.as_ref()
                .map(|(s, j)| json!({ "status": s, "justification": j }))
        };
        json!({
            "old": release(self.old),
            "new": release(self.new),
            "database": rfc3339(database),
            "components": self.changes.iter().map(|c| json!({
                "change": c.kind.id(),
                "ecosystem": c.ecosystem,
                "name": c.name,
                "oldVersions": c.old,
                "newVersions": c.new,
                "patchesAdded": c.patches_added,
                "patchesRemoved": c.patches_removed,
                "generated": c.generated,
            })).collect::<Vec<_>>(),
            "gone": self.gone.iter().map(gone).collect::<Vec<_>>(),
            "added": self.added.iter().map(added).collect::<Vec<_>>(),
            "reassessed": self.reassessed.iter().map(|r| json!({
                "id": r.id,
                "component": r.component,
                "old": said(&r.old),
                "new": said(&r.new),
            })).collect::<Vec<_>>(),
            "openInBoth": self.remaining,
        })
    }

    pub fn markdown(&self, database: i64) -> String {
        let (old, new) = (self.old.release, self.new.release);
        let title = match old.product == new.product {
            true => format!("{} {} to {}", old.product, old.version, new.version),
            false => format!(
                "{} {} to {} {}",
                old.product, old.version, new.product, new.version
            ),
        };
        let mut out = format!("# {}\n\n", plain(&title));
        out += &format!(
            "Both releases were scanned with the vulnerability database of {}, each with its own evidence and assessments.\n",
            rfc3339(database)
        );
        let list = |v: &[&str]| match v.is_empty() {
            true => "none".to_string(),
            false => plain(&v.join(", ")),
        };
        let line = |e: &Entry| {
            let f = e.finding;
            let score = f.score.map(|s| format!(" {s:.1}")).unwrap_or_default();
            let exploited = match f.exploited {
                Some(_) => ", **known to be exploited**",
                None => "",
            };
            let summary = f.summary.as_deref().map(|s| {
                let s: String = plain(s).chars().take(200).collect();
                format!(". {}", s.trim_end_matches('\\'))
            });
            format!(
                "- {} ({}{score}{exploited}) in {} {} → {}",
                plain(&f.id),
                f.severity.name(),
                plain(e.component),
                list(&e.old),
                list(&e.new)
            ) + "{why}"
                + &summary.unwrap_or_default()
                + "\n"
        };
        let mut section = |title: &str, lines: Vec<String>| {
            out += &format!("\n## {title}\n\n");
            match lines.is_empty() {
                true => out += "None.\n",
                false => lines.iter().for_each(|l| out += l),
            }
        };
        let with = |e: &Entry, why: String| line(e).replacen("{why}", &format!(": {why}"), 1);
        let gone = |fixed: bool| -> Vec<String> {
            let of = self.gone.iter();
            of.filter_map(|e| {
                let why = e.why.as_ref().filter(|w| w.is_fixed() == fixed)?;
                Some(with(e, plain(&why.text())))
            })
            .collect()
        };
        section("Fixed vulnerabilities", gone(true));
        let added = self.added.iter().map(|e| {
            let why = match (&e.why, e.old.is_empty()) {
                (_, true) => "the component is new".to_string(),
                (Some(w), _) => format!("before, {}", w.text()),
                (None, _) => "the old release has the component without it".to_string(),
            };
            with(e, plain(&why))
        });
        section("New vulnerabilities", added.collect());
        section("No longer open, and not fixed", gone(false));
        let said = |a: &Option<Assessment>| match a {
            None => "not assessed".to_string(),
            Some((s, None)) => plain(s),
            Some((s, Some(j))) => plain(&format!("{s} ({j})")),
        };
        let reassessed = self.reassessed.iter().map(|r| {
            let (id, c) = (plain(&r.id), plain(&r.component));
            format!("- {id} in {c}: {} → {}\n", said(&r.old), said(&r.new))
        });
        section("Assessed differently", reassessed.collect());
        for (title, kinds) in [
            ("Added components", &[Kind::Added][..]),
            ("Removed components", &[Kind::Removed]),
            ("Changed components", &[Kind::Upgraded, Kind::Downgraded]),
            ("Components with other patches", &[Kind::Patched]),
        ] {
            let of = self.changes.iter();
            let of = of.filter(|c| !c.generated && kinds.contains(&c.kind));
            let lines = of.map(|c| {
                let versions = match c.kind {
                    Kind::Added => c.new.join(", "),
                    Kind::Removed | Kind::Patched => c.old.join(", "),
                    _ => format!("{} → {}", c.old.join(", "), c.new.join(", ")),
                };
                let mut l = format!("- {} {}", plain(&c.name), plain(&versions));
                if c.kind == Kind::Downgraded {
                    l += " (older)";
                }
                for (what, p) in [
                    ("with", &c.patches_added),
                    ("no longer with", &c.patches_removed),
                ] {
                    if !p.is_empty() {
                        l += &format!(", {what} {}", plain(&p.join(", ")));
                    }
                }
                l + "\n"
            });
            section(title, lines.collect());
        }
        out += &format!(
            "\n{} vulnerabilities are open in both, counted once for each component.\n",
            self.remaining
        );
        let generated = self.changes.iter().filter(|c| c.generated).count();
        if generated > 0 {
            out += &format!(
                "The JSON report also has {generated} changes of generated files, such as scripts.\n"
            );
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patches::Patch;
    use crate::vuln::{Patched, Severity};

    fn target(name: &str, version: &str, patches: &[&str]) -> Target {
        let patch = |n: &&str| Patch {
            name: n.to_string(),
            url: None,
            hash: None,
            cves: Vec::new(),
            partial: false,
        };
        Target {
            bom_ref: format!("{name}-{version}"),
            name: name.into(),
            version: version.into(),
            purls: vec![format!("pkg:nix/{name}@{version}")],
            cpe: None,
            patches: patches.iter().map(patch).collect(),
            paths: Vec::new(),
            generated: false,
            repackages: None,
        }
    }

    fn finding(id: &str, name: &str, version: &str) -> Finding {
        Finding {
            id: id.into(),
            aliases: Vec::new(),
            summary: Some("a | b".into()),
            severity: Severity::High,
            score: None,
            vector: None,
            matched: String::new(),
            version: version.into(),
            components: vec![(format!("{name}-{version}"), name.into(), None)],
            status: None,
            justification: None,
            exploited: None,
            epss: None,
            affected: None,
            routines: Default::default(),
            fixes: Default::default(),
        }
    }

    #[test]
    fn a_kernel_of_another_name_has_the_fix_of_its_series() {
        let manifest = json!({
            "predicateType": crate::cra::PREDICATE_TYPE,
            "subject": [],
            "predicate": {
                "version": 1, "product": "p", "productVersion": "1",
                "released": "2026-12-30T00:00:00Z",
            },
        });
        let release = Release::parse("", manifest.to_string().as_bytes()).unwrap();
        let side = Side {
            release: &release,
            root: String::new(),
            targets: vec![target("linux-rpi", "6.12.50", &[])],
            statements: Vec::new(),
            findings: Vec::new(),
            found: Vec::new(),
            assessed: BTreeMap::new(),
            dismissed: Vec::new(),
            scan: Scan {
                cleared: vec![crate::vuln::Cleared {
                    id: "CVE-1".into(),
                    name: "linux-rpi".into(),
                    version: "6.12.50".into(),
                    fixed: "6.12.40".into(),
                }],
                ..Default::default()
            },
        };
        let ids = BTreeSet::from(["CVE-1".to_string()]);
        let why = side.closed_by_scan(&ids, "linux-rpi");
        assert!(matches!(why, Some(Why::Stable(v)) if v == "6.12.40"));
        assert!(side.closed_by_scan(&ids, "linux-firmware").is_none());
        assert_eq!(crate::advisory::named("CVE-1", &[side]), ["linux-rpi"]);
    }

    #[test]
    fn reasons() {
        let manifest = json!({
            "predicateType": crate::cra::PREDICATE_TYPE,
            "subject": [],
            "predicate": {
                "version": 1, "product": "p", "productVersion": "1",
                "released": "2026-12-30T00:00:00Z",
            },
        });
        let release = Release::parse("", manifest.to_string().as_bytes()).unwrap();
        let side = |targets, findings, patched| Side {
            release: &release,
            root: String::new(),
            targets,
            statements: Vec::new(),
            findings,
            found: Vec::new(),
            assessed: BTreeMap::new(),
            dismissed: Vec::new(),
            scan: Scan {
                patched,
                ..Default::default()
            },
        };
        let old = side(
            vec![
                target("bash", "5.3", &[]),
                target("curl", "8.9", &[]),
                target("lua", "5.1", &[]),
                target("lua", "5.4", &[]),
                target("zlib", "1.3", &[]),
            ],
            vec![
                finding("CVE-1", "bash", "5.3"),
                finding("CVE-2", "curl", "8.9"),
                finding("CVE-3", "zlib", "1.3"),
                finding("CVE-4", "lua", "5.1"),
            ],
            vec![],
        );
        let new = side(
            vec![
                target("bash", "5.3", &["fix.patch"]),
                target("lua", "5.4", &[]),
                target("zlib", "1.3", &[]),
                target("zstd", "1.5", &[]),
            ],
            vec![
                finding("CVE-5", "zstd", "1.5"),
                finding("CVE-6", "zlib", "1.3"),
            ],
            vec![Patched {
                id: "CVE-1".into(),
                aliases: Vec::new(),
                name: "bash".into(),
                version: "5.3".into(),
                patches: vec!["fix.patch".into()],
            }],
        );
        let d = Diff::new(&old, &new);
        let why: Vec<(&str, &str)> = d
            .gone
            .iter()
            .map(|e| (e.finding.id.as_str(), e.why.as_ref().unwrap().id()))
            .collect();
        assert_eq!(
            why,
            [
                ("CVE-1", "patch"),
                ("CVE-2", "component_removed"),
                ("CVE-3", "unknown"),
                ("CVE-4", "new_version"),
            ]
        );
        let changes: Vec<(&str, &str)> = d
            .changes
            .iter()
            .map(|c| (c.kind.id(), c.name.as_str()))
            .collect();
        assert_eq!(
            changes,
            [
                ("added", "zstd"),
                ("removed", "curl"),
                ("removed", "lua"),
                ("patched", "bash"),
            ]
        );
        let v = d.json(0);
        assert_eq!(v["added"][0]["id"], "CVE-5");
        assert_eq!(v["added"][0]["componentIsNew"], true);
        assert_eq!(v["added"][1]["componentIsNew"], false);
        let text = d.markdown(0);
        assert!(text.contains("- bash 5.3, with fix.patch\n"), "{text}");
        assert!(
            text.contains("→ none: the component was removed. a \\| b"),
            "{text}"
        );
    }
}
