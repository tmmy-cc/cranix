//! The code that a vulnerability is in, and whether a build compiled it.
//!
//! CVE records of some authorities name the affected files, and Go
//! advisories name packages. For the rest, the commits that fix the
//! vulnerability tell the files. A finding is dismissed only when each of
//! these files is known to the evidence and no compiler read any of them.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{Value, json};

use crate::Result;
use crate::compiled::PREDICATE_TYPE;
use crate::spdx::rfc3339;
use crate::vuln::{Finding, Statement, Target, assessment};

/// Where the names of the affected code come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    CveRecord,
    Advisory,
    FixingCommits,
}

impl Source {
    pub fn name(self) -> &'static str {
        match self {
            Source::CveRecord => "cve-record",
            Source::Advisory => "advisory",
            Source::FixingCommits => "fixing-commits",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Code {
    /// Files, relative to the top of the source tree.
    Files(BTreeSet<String>),
    /// Packages of a Go module, by import path.
    Packages {
        module: String,
        packages: BTreeSet<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Affected {
    pub code: Code,
    pub source: Source,
}

impl Affected {
    pub fn json(&self) -> Value {
        let mut v = json!({ "source": self.source.name() });
        match &self.code {
            Code::Files(f) => v["files"] = json!(f),
            Code::Packages { packages, .. } => v["packages"] = json!(packages),
        }
        v
    }
}

/// Whether a file is documentation, which no compiler reads.
fn is_text(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ends = |l: &[&str]| l.iter().any(|e| name.ends_with(e));
    let log = |s: &str| {
        let rest = name.strip_prefix(s);
        rest.is_some_and(|r| !r.contains(char::is_alphabetic) || r == ".txt")
    };
    ends(&[".md", ".rst", ".adoc"])
        || path.starts_with("Documentation/") && ends(&[".yaml", ".txt"])
        || ["CHANGES", "ChangeLog", "Changelog", "CHANGELOG", "NEWS"]
            .into_iter()
            .any(log)
}

/// Whether a file that a fix changes is beside the product, as tests are.
fn is_beside(path: &str) -> bool {
    let dirs = path.rsplit_once('/').map_or("", |(d, _)| d);
    dirs.split('/').any(|d| {
        matches!(
            d,
            "doc" | "docs" | "test" | "tests" | "testsuite" | "selftests"
        )
    })
}

/// The files in which the vulnerability is, of those that a record or a fix
/// names. None if there is a name that cannot be the path of a file.
pub fn code_files<'a>(names: impl Iterator<Item = &'a str>) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for n in names {
        let n = n.trim();
        // Some records have the address of the file in a repository.
        let n = match n.starts_with("https://") {
            true => n.split_once("/blob/")?.1.split_once('/')?.1,
            false => n.trim_start_matches("./").trim_start_matches('/'),
        };
        if n.is_empty() || n.contains(['\\', '?', '#', '*']) || n.split('/').any(|c| c == "..") {
            return None;
        }
        out.insert(n.to_string());
    }
    out.retain(|n| !is_text(n));
    Some(out).filter(|o| !o.is_empty())
}

/// The files that a patch changes, or none if it has no names that can be
/// read.
pub fn patched_files(patch: &str) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for l in patch.lines() {
        if let Some(names) = l.strip_prefix("diff --git ") {
            let (a, b) = names.strip_prefix("a/")?.split_once(" b/")?;
            out.extend([a.to_string(), b.to_string()]);
        }
    }
    Some(out).filter(|o| !o.is_empty())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// A compiler or another program read it.
    Read,
    NotCompiled,
}

/// What a build compiled, from a statement of `cranix compiled-sources`.
#[derive(Debug)]
pub struct Evidence {
    pub derivation: String,
    outputs: BTreeSet<String>,
    /// The files by the last part of their path.
    files: HashMap<String, Vec<(String, State)>>,
    /// The directories of the Go files that were read, without versions.
    go_dirs: BTreeSet<String>,
}

impl Evidence {
    /// Reads a statement. The error says why it cannot dismiss findings.
    pub fn read(st: &Value) -> Result<Evidence> {
        if st["payload"].is_string() {
            return Err("it is signed; 'cranix compiled-sources verify' checks it, and its payload is the statement".into());
        }
        if st["predicateType"] != PREDICATE_TYPE {
            return Err("it is no statement of 'cranix compiled-sources'".into());
        }
        let p = &st["predicate"];
        if p["version"] != cranix_store::sources::VERSION {
            return Err(format!("it has the unknown version {}", p["version"]));
        }
        if p["evidence"] != "opened-files" {
            return Err("debug information does not tell which files were not compiled".into());
        }
        if p["rebuild"]["identical"] == false {
            return Err("it is about a rebuild with other outputs".into());
        }
        let field = |k: &str| {
            p[k].as_array()
                .ok_or_else(|| format!("it has no list '{k}'"))
        };
        let mut files: HashMap<String, Vec<(String, State)>> = HashMap::new();
        let mut go_dirs = BTreeSet::new();
        let mut add = |path: &Value, state| -> Result<()> {
            let path = path.as_str().ok_or("it has a file without a path")?;
            let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
            if state == State::Read && name.ends_with(".go") {
                go_dirs.insert(go_dir(dir));
            }
            let entry = (path.to_string(), state);
            files.entry(name.to_string()).or_default().push(entry);
            Ok(())
        };
        for f in field("compiled")?.iter().chain(field("readByOthers")?) {
            add(&f["path"], State::Read)?;
        }
        for f in field("notCompiled")? {
            add(f, State::NotCompiled)?;
        }
        let derivation = p["derivation"].as_str().ok_or("it names no derivation")?;
        let outputs = p["outputs"].as_object().into_iter().flatten();
        Ok(Evidence {
            derivation: derivation.to_string(),
            outputs: outputs
                .filter_map(|(_, o)| o["path"].as_str().map(str::to_string))
                .collect(),
            files,
            go_dirs,
        })
    }

    /// Whether it is about the build of a component, or of the package that
    /// the component is in, or whose outputs it arranges anew.
    pub fn is_about(&self, t: &Target) -> bool {
        if t.repackages.as_ref() == Some(&self.derivation) {
            return true;
        }
        let of = t.bom_ref.split('#').next().unwrap_or(&t.bom_ref);
        of == self.derivation || self.outputs.contains(of) || {
            t.paths.iter().any(|p| self.outputs.contains(p))
        }
    }

    /// The files or packages that show that no compiler read the code, or
    /// none if one did or if it cannot be told.
    fn not_compiled(&self, affected: &Affected) -> Option<BTreeSet<String>> {
        match &affected.code {
            Code::Files(files) => {
                let mut out = BTreeSet::new();
                for f in files {
                    let name = f.rsplit('/').next().unwrap_or(f);
                    let below = format!("/{f}");
                    let mut known = false;
                    for (path, state) in self.files.get(name).into_iter().flatten() {
                        if path == f || path.ends_with(&below) {
                            if *state == State::Read {
                                return None;
                            }
                            known = true;
                            out.insert(path.clone());
                        }
                    }
                    // A fix comes with tests, which a release may lack.
                    let test = affected.source == Source::FixingCommits && is_beside(f);
                    if !known && !test {
                        return None;
                    }
                }
                Some(out).filter(|o| !o.is_empty())
            }
            Code::Packages { module, packages } => {
                let roots: Vec<&str> = self
                    .go_dirs
                    .iter()
                    .filter(|d| d.ends_with("/src/runtime"))
                    .filter_map(|d| d.strip_suffix("runtime"))
                    // A project can have a package `src/runtime` as well.
                    .filter(|r| self.go_dirs.contains(&format!("{r}internal/cpu")))
                    .collect();
                let std = |d: &&String| roots.iter().any(|r| d.starts_with(r));
                if roots.is_empty() || packages.is_empty() {
                    return None;
                }
                let read = |p: &String| {
                    if matches!(module.as_str(), "stdlib" | "toolchain") {
                        let below = format!("/{p}");
                        return self.go_dirs.iter().filter(std).any(|d| d.ends_with(&below));
                    }
                    // A module in a directory of the source tree, or one that
                    // replaces another, has its packages by their path in the
                    // module.
                    let inner = p.strip_prefix(module.as_str());
                    let Some(inner) = inner.filter(|i| i.is_empty() || i.starts_with('/')) else {
                        return true;
                    };
                    self.go_dirs
                        .iter()
                        .filter(|d| !std(d))
                        .any(|d| d.ends_with(&format!("/{p}")) || d.ends_with(inner))
                };
                // A package counts as absent only where the module is seen
                // under its name.
                let seen = matches!(module.as_str(), "stdlib" | "toolchain")
                    || self
                        .go_dirs
                        .iter()
                        .filter(|d| !std(d))
                        .any(|d| format!("{d}/").contains(&format!("/{module}/")));
                (seen && !packages.iter().any(read)).then(|| packages.clone())
            }
        }
    }
}

/// The files that the builds of the components of a CycloneDX document
/// read, by `bom-ref`. Modules that are linked in have those of the package.
pub fn sources(targets: &[Target], evidence: &[(Evidence, Value)]) -> crate::spdx3::Sources {
    let mut out = crate::spdx3::Sources::new();
    for t in targets.iter().filter(|t| !t.bom_ref.contains('#')) {
        for (_, st) in evidence.iter().filter(|(e, _)| e.is_about(t)) {
            let read = ["compiled", "readByOthers"].iter();
            let read = read.flat_map(|k| st["predicate"][k].as_array().into_iter().flatten());
            let read = read.filter_map(|f| f["path"].as_str().map(str::to_string));
            out.entry(t.bom_ref.clone()).or_default().extend(read);
        }
    }
    out
}

/// A directory of the module cache or of `vendor` by the import path: the
/// cache writes `golang.org/x/net@v0.1.0` and `github.com/!azure`.
fn go_dir(dir: &str) -> String {
    let mut out = String::from("/");
    for part in dir.trim_start_matches('/').split('/') {
        let mut chars = part.split('@').next().unwrap_or(part).chars();
        while let Some(c) = chars.next() {
            match c {
                '!' => out.extend(chars.next().map(|c| c.to_ascii_uppercase())),
                c => out.push(c),
            }
        }
        out.push('/');
    }
    out.truncate(out.trim_end_matches('/').len());
    out
}

/// A finding that was dismissed for one component.
#[derive(Clone, Debug)]
pub struct Dismissed {
    pub id: String,
    pub aliases: Vec<String>,
    pub bom_ref: String,
    pub name: String,
    pub version: String,
    pub affected: Affected,
    /// What the evidence has as not compiled.
    pub not_compiled: BTreeSet<String>,
    pub derivation: String,
}

/// Takes the findings out of `findings` whose code no compiler read, by
/// `evidence`. What a person said of a finding in `statements` counts more.
/// `fixed` gives the files that the commits of an advisory change.
pub fn dismiss(
    findings: &mut Vec<Finding>,
    targets: &[Target],
    statements: &[Statement],
    evidence: &[Evidence],
    mut fixed: impl FnMut(&BTreeMap<String, Option<String>>) -> Option<BTreeSet<String>>,
) -> Vec<Dismissed> {
    let by_ref: HashMap<&str, &Target> = targets.iter().map(|t| (t.bom_ref.as_str(), t)).collect();
    let about: HashMap<&str, Vec<&Evidence>> = by_ref
        .iter()
        .map(|(r, t)| (*r, evidence.iter().filter(|e| e.is_about(t)).collect()))
        .collect();
    let mut out: BTreeMap<(usize, String), Dismissed> = BTreeMap::new();
    for (i, f) in findings.iter_mut().enumerate() {
        let ids = ids(f);
        for (bom_ref, name, purl) in f.components.clone() {
            let Some(known) = about.get(bom_ref.as_str()).filter(|e| !e.is_empty()) else {
                continue;
            };
            if assessment(statements, &ids, &bom_ref, purl.as_deref()).is_some() {
                continue;
            }
            // The files of a crate or module in a package have names that
            // others in the package may have as well.
            let nested = bom_ref.contains('#');
            if f.affected.is_none() && !nested {
                let files = fixed(&f.fixes).filter(|f| !f.is_empty());
                f.affected = files.map(|files| Affected {
                    code: Code::Files(files),
                    source: Source::FixingCommits,
                });
            }
            let Some(a) = &f.affected else { continue };
            if nested && matches!(a.code, Code::Files(_)) {
                continue;
            }
            let shown: Option<Vec<_>> = known.iter().map(|e| e.not_compiled(a)).collect();
            let Some(shown) = shown else { continue };
            let d = Dismissed {
                id: f.id.clone(),
                aliases: f.aliases.clone(),
                bom_ref: bom_ref.clone(),
                name,
                version: f.version.clone(),
                affected: a.clone(),
                not_compiled: shown.into_iter().flatten().collect(),
                derivation: known[0].derivation.clone(),
            };
            out.insert((i, bom_ref), d);
        }
    }
    // Several advisories can be about one vulnerability. One that stays keeps
    // the others, whose dismissal would cover it by the shared name.
    loop {
        let mut kept: BTreeSet<(String, String)> = BTreeSet::new();
        for (i, f) in findings.iter().enumerate() {
            for (bom_ref, ..) in &f.components {
                if !out.contains_key(&(i, bom_ref.clone())) {
                    kept.extend(ids(f).into_iter().map(|id| (bom_ref.clone(), id)));
                }
            }
        }
        let before = out.len();
        out.retain(|(i, bom_ref), _| {
            let mut ids = ids(&findings[*i]).into_iter();
            !ids.any(|id| kept.contains(&(bom_ref.clone(), id)))
        });
        if out.len() == before {
            break;
        }
    }
    let mut i = 0;
    findings.retain_mut(|f| {
        f.components
            .retain(|(bom_ref, ..)| !out.contains_key(&(i, bom_ref.clone())));
        i += 1;
        !f.components.is_empty()
    });
    out.into_values().collect()
}

/// The names that a vulnerability goes by.
fn ids(f: &Finding) -> BTreeSet<String> {
    std::iter::once(&f.id).chain(&f.aliases).cloned().collect()
}

/// The assessments as an OpenVEX document. The products are components by
/// their `bom-ref`: another build of the same version may compile more. Other
/// tools find products by their package URL alone, so one is given as well if
/// the statement holds for every component of `targets` that has it.
pub fn vex(dismissed: &[Dismissed], targets: &[Target], now: i64) -> Value {
    let purl = |t: &Target| t.purls.first().cloned();
    let product = |d: &Dismissed| {
        let mut out = json!({ "@id": d.bom_ref });
        let of = targets.iter().find(|t| t.bom_ref == d.bom_ref);
        let holds = |t: &Target| {
            let same = |o: &Dismissed| o.id == d.id && o.bom_ref == t.bom_ref;
            dismissed.iter().any(same)
        };
        if let Some(p) = of.and_then(purl)
            && targets
                .iter()
                .filter(|t| purl(t).as_ref() == Some(&p))
                .all(holds)
        {
            out["identifiers"] = json!({ "purl": p });
        }
        out
    };
    let statements: Vec<Value> = dismissed
        .iter()
        .map(|d| {
            let source = match d.affected.source {
                Source::CveRecord => "The CVE record names the affected files.",
                Source::Advisory => "The advisory names the affected packages.",
                Source::FixingCommits => {
                    "The affected files are derived from the changes that fix the vulnerability."
                }
            };
            let files: Vec<&str> = d.not_compiled.iter().map(String::as_str).collect();
            json!({
                "vulnerability": { "name": d.id, "aliases": d.aliases },
                "products": [product(d)],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
                "impact_statement": format!(
                    "No compiler read {} in the build of {}. {source}",
                    files.join(", "),
                    d.derivation
                ),
            })
        })
        .collect();
    let hash = cranix_core::hash::Hash::sha256(json!(statements).to_string().as_bytes());
    json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": format!("https://openvex.dev/docs/public/vex-{}", hash.to_base16()),
        "author": "cranix vuln-scan",
        "role": "automated assessment",
        "timestamp": rfc3339(now),
        "version": 1,
        "statements": statements,
    })
}

/// The commits and other references that fix a vulnerability, with the
/// addresses of their patches where these are known.
pub fn fixes(entry: &Value) -> BTreeMap<String, Option<String>> {
    let urls = &entry["patches"];
    let commits = entry["fixes"].as_array().into_iter().flatten();
    let mut out: BTreeMap<String, Option<String>> = commits
        .filter_map(Value::as_str)
        .map(|c| (c.to_string(), None))
        .collect();
    for (c, url) in urls.as_object().into_iter().flatten() {
        out.insert(c.clone(), url.as_str().map(str::to_string));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_purl_speaks_for_every_component_that_has_it() {
        let target = |bom_ref: &str, purl: &str| Target {
            bom_ref: bom_ref.into(),
            purls: vec![purl.into()],
            ..Default::default()
        };
        let dismissed = |bom_ref: &str| Dismissed {
            id: "CVE-2026-0001".into(),
            aliases: Vec::new(),
            bom_ref: bom_ref.into(),
            name: "a".into(),
            version: "1".into(),
            affected: Affected {
                code: Code::Files(set(&["a.c"])),
                source: Source::CveRecord,
            },
            not_compiled: set(&["a.c"]),
            derivation: bom_ref.into(),
        };
        let targets = [
            target("a.drv", "pkg:nix/a@1"),
            target("b.drv", "pkg:nix/a@1"),
        ];
        let product = |d: &[Dismissed]| vex(d, &targets, 0)["statements"][0]["products"][0].clone();
        assert_eq!(product(&[dismissed("a.drv")]), json!({ "@id": "a.drv" }));
        assert_eq!(
            product(&[dismissed("a.drv"), dismissed("b.drv")]),
            json!({ "@id": "a.drv", "identifiers": { "purl": "pkg:nix/a@1" } })
        );
    }

    #[test]
    fn names_of_files() {
        let code = |n: &[&str]| code_files(n.iter().copied());
        assert_eq!(
            code(&[
                "Documentation/x.yaml",
                "./src/a.c",
                "/b.c",
                "docs/a.md",
                "NEWS.txt",
                "CHANGES.md",
                "ChangeLog-3"
            ]),
            Some(set(&["src/a.c", "b.c"]))
        );
        assert_eq!(
            code(&["https://github.com/o/r/blob/main/web/a.py"]),
            Some(set(&["web/a.py"]))
        );
        for bad in ["src\\a.c", "../a.c", "a.c?x", "https://example.org/a.c", ""] {
            assert_eq!(code(&[bad]), None, "{bad}");
        }
        assert_eq!(
            code(&["CMakeLists.txt", "NEWS.c"]),
            Some(set(&["CMakeLists.txt", "NEWS.c"]))
        );
        let patch = "Subject: x\n\ndiff --git a/old.c b/new.c\n--- a/old.c\n";
        assert_eq!(patched_files(patch), Some(set(&["old.c", "new.c"])));
        assert_eq!(patched_files("diff --git \"a/\\303.c\" \"b/x.c\""), None);
        assert_eq!(patched_files("<html>"), None);
    }

    fn evidence(compiled: &[&str], others: &[&str], not: &[&str]) -> Value {
        let paths = |l: &[&str]| l.iter().map(|p| json!({ "path": p })).collect::<Vec<_>>();
        json!({ "predicateType": PREDICATE_TYPE, "predicate": {
            "version": 1, "evidence": "opened-files", "derivation": "/nix/store/x-p.drv",
            "outputs": { "out": { "path": "/nix/store/y-p" } },
            "compiled": paths(compiled), "readByOthers": paths(others), "notCompiled": not,
        }})
    }

    #[test]
    fn files_must_be_known_and_unread() {
        let e = Evidence::read(&evidence(
            &["p-1/lib/a.c", "p-1/x/two.c", "p-1/tests/read.c"],
            &["p-1/lib/gen.c"],
            &[
                "p-1/lib/b.c",
                "p-1/drivers/c.c",
                "p-1/y/two.c",
                "p-1/mylib/z.c",
            ],
        ))
        .unwrap();
        let by = |source, f: &[&str]| {
            let code = Code::Files(set(f));
            e.not_compiled(&Affected { code, source })
        };
        let not = |f: &[&str]| by(Source::CveRecord, f);
        // Only the tests of a fix may be missing, and none may be read.
        let fix = |f: &[&str]| by(Source::FixingCommits, f).is_some();
        assert!(fix(&["lib/b.c", "tests/new.c"]));
        assert!(!fix(&["lib/b.c", "tests/read.c"]));
        assert!(!fix(&["tests/new.c"]));
        assert_eq!(not(&["lib/b.c", "tests/new.c"]), None);
        assert_eq!(not(&["lib/b.c"]), Some(set(&["p-1/lib/b.c"])));
        assert_eq!(
            not(&["lib/b.c", "drivers/c.c"]),
            Some(set(&["p-1/lib/b.c", "p-1/drivers/c.c"]))
        );
        assert_eq!(not(&["y/two.c"]), Some(set(&["p-1/y/two.c"])));
        for keeps in [
            &["lib/a.c"][..],
            &["lib/b.c", "lib/a.c"],
            &["lib/b.c", "gone.c"],
            &["lib/gen.c"],
            &["two.c"],
            &["lib/z.c"],
            &["lib/run.py"],
        ] {
            assert_eq!(not(keeps), None, "{keeps:?}");
        }
    }

    #[test]
    fn evidence_of_repackaged_outputs() {
        let e = Evidence::read(&evidence(&[], &[], &["p-1/lib/b.c"])).unwrap();
        let about = |repackages: Option<&str>| {
            let mut c = json!({ "bom-ref": "/nix/store/z-p-modules.drv", "name": "p" });
            if let Some(d) = repackages {
                c["properties"] = json!([{ "name": "cranix:repackages", "value": d }]);
            }
            let doc = json!({ "bomFormat": "CycloneDX", "components": [c] });
            e.is_about(&crate::vuln::targets(&doc).unwrap()[0])
        };
        assert!(about(Some("/nix/store/x-p.drv")));
        assert!(!about(Some("/nix/store/w-p.drv")) && !about(None));
    }

    #[test]
    fn packages_of_go() {
        let e = Evidence::read(&evidence(
            &[
                "/nix/store/g-go/share/go/src/runtime/proc.go",
                "/nix/store/g-go/share/go/src/internal/cpu/cpu.go",
                "/nix/store/g-go/share/go/src/net/http/server.go",
                "source/src/runtime/own.go",
                "source/src/tool/a.go",
                "source/vendor/example.org/replaced/pkg/a.go",
                "source/vendor/example.org/fork/api/a.go",
                "/nix/store/g-go/share/go/src/vendor/golang.org/x/crypto/chacha20/a.go",
                "source/vendor/golang.org/x/net/html/token.go",
                "source/agent/a.go",
                "source/vendor/example.org/own/api/a.go",
                "go/pkg/mod/github.com/!azure/sdk@v1.2.3/core/a.go",
            ],
            &[],
            &[],
        ))
        .unwrap();
        let not = |module: &str, p: &[&str]| {
            let (module, packages) = (module.to_string(), set(p));
            let code = Code::Packages { module, packages };
            let source = Source::Advisory;
            e.not_compiled(&Affected { code, source }).is_some()
        };
        assert!(not("stdlib", &["net/mail"]));
        assert!(!not("stdlib", &["net/mail", "net/http"]));
        assert!(not("golang.org/x/net", &["golang.org/x/net/http2"]));
        assert!(!not("golang.org/x/net", &["golang.org/x/net/html"]));
        assert!(!not("github.com/Azure/sdk", &["github.com/Azure/sdk/core"]));
        assert!(not("github.com/Azure/sdk", &["github.com/Azure/sdk/blob"]));
        // The copy in the standard library is none of the module.
        assert!(!not("golang.org/x/crypto", &["golang.org/x/crypto/ssh"]));
        assert!(!not("example.org/other", &["example.org/other/a"]));
        // Only `api` of the module in the source tree is a module on its own.
        assert!(!not("example.org/own", &["example.org/own/agent"]));
        assert!(!not("example.org/own", &["example.org/own"]));
        assert!(!not("example.org/own", &["example.org/own/src/tool"]));
        assert!(!not("example.org/fork", &["example.org/fork/pkg"]));
        assert!(not("example.org/own", &["example.org/own/absent"]));
    }

    #[test]
    fn evidence_that_dismisses_nothing() {
        let ok = evidence(&[], &[], &[]);
        assert!(Evidence::read(&ok).is_ok());
        for (path, v, want) in [
            (
                "/predicate/evidence",
                json!("debug-information"),
                "debug information",
            ),
            ("/predicate/version", json!(2), "version 2"),
            ("/predicateType", json!("x"), "no statement"),
            ("/predicate/notCompiled", json!(null), "'notCompiled'"),
        ] {
            let mut st = ok.clone();
            *st.pointer_mut(path).unwrap() = v;
            assert!(Evidence::read(&st).unwrap_err().contains(want));
        }
        let mut st = ok;
        st["predicate"]["rebuild"] = json!({ "identical": false });
        assert!(Evidence::read(&st).unwrap_err().contains("other outputs"));
    }
}
