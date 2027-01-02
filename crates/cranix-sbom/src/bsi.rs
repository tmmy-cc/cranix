//! The profile of BSI TR-03183-2, version 2.1.0, for CycloneDX documents:
//! [`document`] writes an SBOM with the data fields of its section 5.2, and
//! [`check`] names the ones that a document lacks.
//!
//! A package is a logical component. The executable files and archives of
//! its outputs are components inside it, each with its file name, SHA-512
//! and the properties of BSI's taxonomy for CycloneDX.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use cranix_core::hash::{HashAlgo, HashSink};
use cranix_store::Store;
use serde_json::{Map, Value, json};

use crate::cyclonedx::{CVES_LEFT_OUT, FIXES_NONE, INCOMPLETE, PATCH_NAME, patch_url, property};
use crate::patches::{Patch, cves};
use crate::spdx::rfc3339;
use crate::{Component, License, Result, Sbom, binaries, content_uuid, walk_files};

pub(crate) const FILENAME: &str = "bsi:component:filename";
const EXECUTABLE: &str = "bsi:component:executable";
const ARCHIVE: &str = "bsi:component:archive";
const STRUCTURED: &str = "bsi:component:structured";

/// The properties of a file with the values that each can have.
pub(crate) const FLAGS: [(&str, [&str; 2]); 3] = [
    (EXECUTABLE, ["executable", "non-executable"]),
    (ARCHIVE, ["archive", "no archive"]),
    (STRUCTURED, ["structured", "unstructured"]),
];

/// Who wrote an SBOM or a component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Creator {
    Email(String),
    Url(String),
}

impl Creator {
    /// An email address, or the URL of a web page.
    pub fn parse(s: &str) -> Result<Creator> {
        if is_url(s) {
            return Ok(Creator::Url(s.into()));
        }
        if is_email(s) {
            return Ok(Creator::Email(s.into()));
        }
        Err(format!("'{s}' is neither an email address nor a URL"))
    }

    fn json(&self) -> Value {
        match self {
            Creator::Email(e) => json!({ "contact": [{ "email": e }] }),
            Creator::Url(u) => json!({ "url": [u] }),
        }
    }
}

fn is_url(s: &str) -> bool {
    let host = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    host.is_some_and(|h| !h.is_empty() && !h.starts_with('/'))
        && !s.contains(|c: char| c.is_whitespace() || c.is_control())
}

fn is_email(s: &str) -> bool {
    !s.contains(|c: char| c.is_whitespace() || c.is_control() || c == ':' || c == '/')
        && s.split_once('@')
            .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
}

/// The page of a project on a forge, by the address of a download.
fn forge_page(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://")?;
    let mut parts = rest.split('/');
    let (host, owner, repo) = (parts.next()?, parts.next()?, parts.next()?);
    let known = ["github.com", "gitlab.com", "codeberg.org"].contains(&host);
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    (known && !owner.is_empty() && !repo.is_empty())
        .then(|| format!("https://{host}/{owner}/{repo}"))
}

/// Who wrote a package: its homepage, else its page on a forge. The
/// creator of the SBOM wrote what has no source of its own.
fn creator(c: &Component, root: bool, own: &Creator) -> Option<Creator> {
    let page = c.meta.homepage.clone().filter(|h| is_url(h));
    let urls = c.sources.iter().filter_map(|s| s.url.as_deref());
    page.or_else(|| urls.into_iter().find_map(forge_page))
        .map(Creator::Url)
        .or_else(|| (c.generated || (root && c.sources.is_empty())).then(|| own.clone()))
}

/// The page of a module at the registry of its ecosystem.
fn registry_page(purl: &str) -> Option<Creator> {
    let (kind, rest) = purl.strip_prefix("pkg:")?.split_once('/')?;
    let name = rest.rsplit_once('@').map_or(rest, |(n, _)| n);
    let at = match kind {
        "cargo" => "https://crates.io/crates/",
        "golang" => "https://pkg.go.dev/",
        "npm" => "https://www.npmjs.com/package/",
        "nuget" => "https://www.nuget.org/packages/",
        "composer" => "https://packagist.org/packages/",
        "hex" => "https://hex.pm/packages/",
        "maven" => "https://central.sonatype.com/artifact/",
        _ => return None,
    };
    Some(Creator::Url(format!("{at}{name}")))
}

/// A licence reference for what has no identifier in SPDX's list.
fn license_ref(name: &str) -> String {
    let mut id = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || c == '.' {
            id.push(c);
        } else if !id.ends_with('-') {
            id.push('-');
        }
    }
    format!("LicenseRef-nixpkgs-{}", id.trim_matches('-'))
}

/// The licence references in an SPDX expression.
pub(crate) fn license_refs(expression: &str) -> impl Iterator<Item = &str> {
    let words = expression.split(|c: char| c.is_whitespace() || "()".contains(c));
    words.filter(|w| w.starts_with("LicenseRef-"))
}

/// The SPDX expression for the licences of a package. nixpkgs does not say
/// whether several apply together or as a choice, so that all are
/// required. An exception belongs to the licence where there is only one.
fn expression(licenses: &[License]) -> Option<String> {
    let mut ids = BTreeSet::new();
    let mut exceptions = BTreeSet::new();
    let mut expressions = BTreeSet::new();
    for l in licenses {
        match l {
            // `GPL-2.0-with-classpath-exception` and its like are licences.
            License::Id(id) if id.ends_with("-exception") && !id.contains("-with-") => {
                exceptions.insert(id.clone());
            }
            License::Id(id) if crate::known_license(id) => {
                ids.insert(id.clone());
            }
            License::Expression(e) => {
                expressions.insert(e.clone());
            }
            License::Id(n) | License::Name(n) if n.chars().any(|c| c.is_ascii_alphanumeric()) => {
                ids.insert(license_ref(n));
            }
            _ => {}
        }
    }
    if ids.is_empty() && exceptions.is_empty() && expressions.len() == 1 {
        return expressions.pop_first();
    }
    if ids.len() == 1 && exceptions.len() == 1 && expressions.is_empty() {
        let (id, e) = (ids.first()?, exceptions.first()?);
        return Some(format!("{id} WITH {e}"));
    }
    ids.extend(exceptions.iter().map(|e| license_ref(e)));
    ids.extend(expressions.iter().map(|e| format!("({e})")));
    (!ids.is_empty()).then(|| ids.into_iter().collect::<Vec<_>>().join(" AND "))
}

fn concluded(expression: &str) -> Value {
    json!([{ "expression": expression, "acknowledgement": "concluded" }])
}

/// What a file is, in the terms of sections 8.1.4 to 8.1.6.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Kind {
    executable: bool,
    archive: bool,
    structured: bool,
}

/// The endings of source files that an interpreter runs, and of bytecode.
const SCRIPTS: [&str; 16] = [
    "bash", "cjs", "class", "js", "lua", "mjs", "php", "pl", "pm", "py", "pyc", "rb", "sh", "tcl",
    "wasm", "zsh",
];

/// The endings of archives whose compression hides what they are.
const ARCHIVES: [&str; 12] = [
    ".cpio.gz",
    ".cpio.xz",
    ".cpio.zst",
    ".tar.bz2",
    ".tar.gz",
    ".tar.lz",
    ".tar.xz",
    ".tar.zst",
    ".tbz2",
    ".tgz",
    ".txz",
    ".tzst",
];

/// What the file at `path` is by its first bytes, name and mode. `None` for
/// other files, such as data and documentation.
fn kind(path: &Path, executable_bit: bool) -> Option<Kind> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let mut head = Vec::new();
    let f = std::fs::File::open(path).ok()?;
    f.take(264).read_to_end(&mut head).ok()?;
    let starts = |m: &[u8]| head.starts_with(m);
    let mut k = Kind::default();
    if starts(b"PK\x03\x04") {
        // Zip files, and those with classes of Java.
        let java = [".jar", ".war", ".ear"].iter().any(|e| name.ends_with(e));
        k = Kind {
            executable: java,
            archive: true,
            structured: true,
        };
    } else if starts(b"!<arch>\n")
        || starts(b"!<thin>\n")
        || starts(b"7z\xbc\xaf\x27\x1c")
        || starts(b"\xed\xab\xee\xdb")
        || starts(b"hsqs")
        || starts(b"070701")
        || head.get(257..262) == Some(b"ustar")
        || ARCHIVES.iter().any(|e| name.ends_with(e))
        // The initial RAM disk of NixOS is a compressed cpio archive.
        || name == "initrd"
    {
        k = Kind {
            archive: true,
            structured: true,
            ..k
        };
    }
    let binary = starts(b"\x7fELF")
        || starts(b"MZ")
        || [0xfeed_facf_u32, 0xfeed_face, 0xbeba_feca]
            .iter()
            .any(|m| starts(&m.to_le_bytes()));
    let script = SCRIPTS
        .iter()
        .any(|e| name.rsplit_once('.').is_some_and(|(_, x)| x == *e));
    let firmware = path
        .to_string_lossy()
        .split_once("/lib/firmware/")
        .is_some();
    k.executable |=
        binary || script || starts(b"#!") || name.contains(".ko.") || firmware || executable_bit;
    if starts(b"\x7fELF") || starts(&0xfeed_facf_u32.to_le_bytes()) {
        // A binary that lists the modules linked into it.
        let info = binaries::inspect(path);
        k.structured |= info.is_some_and(|i| i.go_main.is_some() || !i.embedded.is_empty());
    }
    (k.executable || k.archive).then_some(k)
}

/// A file of an output.
struct File {
    /// Its path in the store of the document.
    path: String,
    kind: Kind,
    sha512: String,
}

/// The executable files and archives below the store paths `paths`.
fn files(store: &Store, paths: &[String]) -> Result<Vec<Vec<File>>> {
    let mut found = Vec::new();
    for (i, p) in paths.iter().enumerate() {
        let real = store.resolve(p);
        if real.symlink_metadata().is_err() {
            return Err(format!(
                "'{p}' is not in the store, so its files cannot be listed"
            ));
        }
        walk_files(&real, &mut |f| {
            let below = f.strip_prefix(&real).unwrap_or(Path::new(""));
            let name = match below.as_os_str().is_empty() {
                true => p.clone(),
                false => format!("{p}/{}", below.to_string_lossy()),
            };
            found.push((i, name, f.to_path_buf()));
        });
    }
    let next = AtomicUsize::new(0);
    let work = || -> Result<Vec<(usize, File)>> {
        let mut out = Vec::new();
        while let Some((i, path, real)) = found.get(next.fetch_add(1, Ordering::Relaxed)) {
            let err = |e: std::io::Error| format!("reading '{}': {e}", real.display());
            use std::os::unix::fs::PermissionsExt;
            let mode = real.metadata().map_err(err)?.permissions().mode();
            let Some(kind) = kind(real, mode & 0o111 != 0) else {
                continue;
            };
            let mut sink = HashSink::new(HashAlgo::Sha512);
            let mut f = std::fs::File::open(real).map_err(err)?;
            std::io::copy(&mut f, &mut sink).map_err(err)?;
            out.push((
                *i,
                File {
                    path: path.clone(),
                    kind,
                    sha512: sink.finish().0.to_base16(),
                },
            ));
        }
        Ok(out)
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get().min(8));
    let done: Vec<Result<Vec<(usize, File)>>> = std::thread::scope(|s| {
        let all: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let mut out: Vec<Vec<File>> = paths.iter().map(|_| Vec::new()).collect();
    for r in done {
        for (i, f) in r? {
            out[i].push(f);
        }
    }
    for l in &mut out {
        l.sort_by(|a, b| a.path.cmp(&b.path));
    }
    Ok(out)
}

fn prop(name: &str, value: &str) -> Value {
    json!({ "name": name, "value": value })
}

/// The component for a file, with the version, creator and licence of the
/// package that it is part of.
fn file_component(f: &File, package: &Map<String, Value>) -> Value {
    let name = f.path.rsplit('/').next().unwrap_or(&f.path);
    let flag = |on: bool, of: (&str, [&str; 2])| prop(of.0, of.1[usize::from(!on)]);
    let mut m = Map::new();
    m.insert("type".into(), "file".into());
    m.insert("bom-ref".into(), f.path.clone().into());
    m.insert("name".into(), name.into());
    for k in ["version", "manufacturer", "licenses"] {
        if let Some(v) = package.get(k) {
            m.insert(k.into(), v.clone());
        }
    }
    m.insert(
        "externalReferences".into(),
        json!([{
            "type": "distribution",
            "url": format!("file://{}", crate::purl_escape_path(&f.path)),
            "hashes": [{ "alg": "SHA-512", "content": f.sha512 }],
        }]),
    );
    m.insert(
        "properties".into(),
        json!([
            prop(FILENAME, name),
            flag(f.kind.executable, FLAGS[0]),
            flag(f.kind.archive, FLAGS[1]),
            flag(f.kind.structured, FLAGS[2]),
        ]),
    );
    Value::Object(m)
}

/// Takes the CVEs out of the patches of a component. The names of the
/// patches stay, from which [`crate::cyclonedx::read_patches`] has them.
fn leave_out_cves(m: &mut Map<String, Value>, patches: &[Patch]) {
    let all = m
        .get_mut("pedigree")
        .and_then(|p| p.get_mut("patches"))
        .and_then(Value::as_array_mut);
    for p in all.into_iter().flatten().filter_map(Value::as_object_mut) {
        p.remove("resolves");
    }
    if patches.iter().all(|p| p.cves.is_empty()) {
        return;
    }
    let props = m.entry("properties").or_insert_with(|| json!([]));
    let Some(props) = props.as_array_mut() else {
        return;
    };
    props.push(prop(CVES_LEFT_OUT, "true"));
    // Two patches can have one address, so their places tell them apart.
    for (i, p) in patches.iter().enumerate() {
        if names_too_many(p) {
            props.push(prop(FIXES_NONE, &i.to_string()));
        } else if p.url.is_some() && !p.cves.is_empty() {
            props.push(prop(PATCH_NAME, &format!("{i} {}", p.name)));
        }
    }
}

/// The CVEs in the name and address of a patch.
fn named_cves(p: &Patch) -> Vec<String> {
    cves(&format!("{} {}", p.name, p.url.as_deref().unwrap_or("")))
}

/// Whether the name or address of a patch has a CVE that it does not fix, so
/// that neither can stand for the CVEs that it does.
fn names_too_many(p: &Patch) -> bool {
    named_cves(p).iter().any(|c| !p.cves.contains(c))
}

/// The CVEs that merged documents say patches fix and that the profile
/// loses, as the names of the patches do not tell them. [`patches_vex`] has
/// those with `false`, and none where only a partial patch fixes them.
pub fn lost_cves(sbom: &Sbom) -> BTreeMap<String, bool> {
    let raw = sbom.merged.iter().filter_map(|c| c.raw.as_ref());
    let inside: Vec<Component> = raw.flat_map(crate::cyclonedx::inner).collect();
    let all = sbom.merged.iter().chain(&inside);
    let mut lost = BTreeMap::new();
    for p in all.flat_map(|c| &c.patches) {
        let (named, none) = (named_cves(p), names_too_many(p));
        for c in p.cves.iter().filter(|c| none || !named.contains(c)) {
            *lost.entry(c.clone()).or_insert(false) |= p.partial;
        }
    }
    lost
}

/// Gives a component of a merged document, and those inside it, the fields
/// that follow from its other ones.
fn fill_merged(v: &mut Value) {
    if !has_creator(v)
        && let Some(page) = crate::cyclonedx::website(v).filter(|p| is_url(p))
    {
        v["manufacturer"] = Creator::Url(page.into()).json();
    }
    if !has_license(v)
        && let Some(e) = expression(&crate::cyclonedx::read_licenses(v))
    {
        v["licenses"] = concluded(&e);
    }
    if property(v, CVES_LEFT_OUT).is_none() {
        let patches = crate::cyclonedx::read_patches(v);
        if let Some(m) = v.as_object_mut() {
            leave_out_cves(m, &patches);
        }
    }
    for n in v
        .get_mut("components")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        fill_merged(n);
    }
}

/// Takes the components in `list`, and inside them, with the references
/// `own` out.
fn drop_refs(list: Option<&mut Value>, own: &BTreeSet<String>) {
    let Some(list) = list.and_then(Value::as_array_mut) else {
        return;
    };
    list.retain(|c| c["bom-ref"].as_str().is_none_or(|r| !own.contains(r)));
    for c in list {
        drop_refs(c.get_mut("components"), own);
    }
}

/// The CycloneDX document for `sbom` with the data fields of the
/// guideline, made by `own` at `epoch` seconds.
pub fn document(store: &Store, sbom: &Sbom, own: &Creator, epoch: i64) -> Result<Value> {
    let mut doc = crate::cyclonedx::document(sbom);
    // The files of every package, and those of no package, which are part
    // of the product itself.
    let mut paths: Vec<(&str, &String)> = Vec::new();
    for c in sbom.components.values() {
        paths.extend(c.paths.iter().map(|p| (c.key.as_str(), p)));
    }
    paths.extend(sbom.loose.iter().map(|p| (sbom.root.key.as_str(), p)));
    let list: Vec<String> = paths.iter().map(|(_, p)| p.to_string()).collect();
    let mut by_key: BTreeMap<&str, Vec<File>> = BTreeMap::new();
    for ((key, _), f) in paths.iter().zip(files(store, &list)?) {
        by_key.entry(key).or_default().extend(f);
    }

    // A merged document can have files of the same store.
    let own_files = by_key.values().flatten().map(|f| f.path.clone()).collect();
    drop_refs(doc.get_mut("components"), &own_files);

    let (mut complete, mut incomplete) = (Vec::new(), Vec::new());
    let (mut unknown, mut inner) = (Vec::new(), Vec::new());
    let mut fill = |v: &mut Value| {
        let m = v.as_object_mut().unwrap();
        let key = m["bom-ref"].as_str().unwrap().to_string();
        let root = key == sbom.root.key;
        let own_component = sbom
            .components
            .get(&key)
            .or_else(|| root.then_some(&sbom.root));
        let Some(c) = own_component else {
            // A component of a merged document, which keeps its data.
            unknown.push(key);
            crate::cyclonedx::nested_refs(&Value::Object(m.clone()), &mut |r| {
                unknown.push(r.to_string())
            });
            fill_merged(v);
            return;
        };
        let mut gaps = crate::gaps(store, c);
        if root {
            gaps.extend(sbom.loose_gaps.iter().cloned());
            let of = sbom.unresolved.iter();
            gaps.extend(of.map(|p| format!("the store has no derivation of {p}")));
        }
        match gaps.is_empty() {
            true => complete.push(key.clone()),
            false => incomplete.push(key.clone()),
        }
        if !gaps.is_empty() {
            let props = m.entry("properties").or_insert_with(|| json!([]));
            let props = props.as_array_mut().unwrap();
            props.extend(gaps.iter().map(|g| prop(INCOMPLETE, g)));
        }
        if let Some(by) = creator(c, root, own) {
            m.insert("manufacturer".into(), by.json());
        }
        match expression(&c.meta.licenses) {
            Some(e) => m.insert("licenses".into(), concluded(&e)),
            None => m.remove("licenses"),
        };
        leave_out_cves(m, &c.patches);
        // `distribution` is the deployed form, which the files have.
        let refs = m
            .get_mut("externalReferences")
            .and_then(Value::as_array_mut);
        for r in refs.into_iter().flatten() {
            if r["type"] == "distribution" {
                r["type"] = "source-distribution".into();
            }
        }
        let mut parts = match m.remove("components") {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        };
        for p in &mut parts {
            if let Some(by) = p["purl"].as_str().and_then(registry_page) {
                p["manufacturer"] = by.json();
            }
        }
        let files = by_key.remove(key.as_str()).unwrap_or_default();
        parts.extend(files.iter().map(|f| file_component(f, m)));
        inner.extend(
            parts
                .iter()
                .filter_map(|p| p["bom-ref"].as_str().map(str::to_string)),
        );
        if !parts.is_empty() {
            m.insert("components".into(), parts.into());
        }
    };
    fill(&mut doc["metadata"]["component"]);
    for c in doc["components"].as_array_mut().into_iter().flatten() {
        fill(c);
    }

    let deps = doc["dependencies"].as_array_mut().unwrap();
    let known: BTreeSet<String> = deps
        .iter()
        .filter_map(|d| d["ref"].as_str().map(str::to_string))
        .collect();
    let without = inner.iter().chain(&unknown);
    deps.extend(
        without
            .filter(|r| !known.contains(*r))
            .map(|r| json!({ "ref": r, "dependsOn": [] })),
    );
    let mut compositions = Vec::new();
    for (aggregate, refs) in [("complete", complete), ("incomplete", incomplete)] {
        if !refs.is_empty() {
            compositions
                .push(json!({ "aggregate": aggregate, "assemblies": refs, "dependencies": refs }));
        }
    }
    unknown.extend(inner);
    if !unknown.is_empty() {
        compositions.push(json!({ "aggregate": "unknown", "dependencies": unknown }));
    }
    doc["compositions"] = compositions.into();
    doc["metadata"]["timestamp"] = rfc3339(epoch).into();
    doc["metadata"]["manufacturer"] = own.json();
    let m = doc.as_object_mut().unwrap();
    m.remove("serialNumber");
    let serial = content_uuid(Value::Object(m.clone()).to_string().as_bytes());
    m.insert("serialNumber".into(), format!("urn:uuid:{serial}").into());
    Ok(doc)
}

/// An OpenVEX document that says `fixed` for the CVEs that the patches of
/// the components fix by their names, those of merged documents as well.
pub fn patches_vex(sbom: &Sbom, now: i64) -> Value {
    let mut statements = Vec::new();
    let has = |c: &crate::Component, cve: &String| {
        c.patches.iter().any(|p| !p.partial && p.cves.contains(cve))
    };
    let inside = sbom.merged.iter().filter_map(|c| c.raw.as_ref());
    let inside: Vec<Component> = inside.flat_map(crate::cyclonedx::inner).collect();
    let all: Vec<&Component> = sbom
        .components
        .values()
        .chain(&sbom.merged)
        .chain(&inside)
        .collect();
    let embedded: BTreeSet<String> = all
        .iter()
        .flat_map(|c| c.embedded.iter().map(|e| e.purl()))
        .collect();
    for c in &all {
        let mut by_cve: BTreeMap<&String, Vec<String>> = BTreeMap::new();
        for p in c.patches.iter().filter(|p| !p.partial) {
            for cve in &p.cves {
                by_cve.entry(cve).or_default().push(patch_url(p));
            }
        }
        for (cve, patches) in by_cve {
            let mut product = json!({ "@id": c.key });
            // Other tools find products by their package URL alone.
            if let Some(p) = crate::cyclonedx::main_purl(c) {
                let has_it = |o: &&Component| o.purls.iter().any(|q| q == p);
                let mut same = all.iter().copied().filter(has_it);
                if !embedded.contains(p) && same.all(|o| has(o, cve)) {
                    product["identifiers"] = json!({ "purl": p });
                }
            }
            statements.push(json!({
                "vulnerability": { "name": cve },
                "products": [product],
                "status": "fixed",
                "status_notes": format!("Fixed by {}", patches.join(", ")),
            }));
        }
    }
    let hash = cranix_core::hash::Hash::sha256(json!(statements).to_string().as_bytes());
    json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": format!("https://openvex.dev/docs/public/vex-{}", hash.to_base16()),
        "author": "cranix sbom",
        "role": "automated assessment",
        "timestamp": rfc3339(now),
        "version": 1,
        "statements": statements,
    })
}

/// What a component, or the document itself, lacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gap {
    /// The name and version of the component; `None` for the document.
    pub component: Option<String>,
    /// How many files of the component lack the fields; 0 when it is the
    /// component itself.
    pub files: usize,
    pub missing: Vec<String>,
}

fn has_creator(v: &Value) -> bool {
    let m = &v["manufacturer"];
    let any =
        |l: &Value, ok: &dyn Fn(&Value) -> bool| l.as_array().is_some_and(|l| l.iter().any(ok));
    any(&m["url"], &|u| u.as_str().is_some_and(is_url))
        || any(&m["contact"], &|c| {
            c["email"].as_str().is_some_and(is_email)
        })
}

fn has_license(c: &Value) -> bool {
    let all = c["licenses"].as_array().filter(|l| !l.is_empty());
    all.is_some_and(|l| {
        l.iter().all(|l| {
            let of = if l["license"].is_object() {
                &l["license"]
            } else {
                l
            };
            (of["id"].is_string() || of["expression"].is_string())
                && of["acknowledgement"] == "concluded"
        })
    })
}

/// The checks of one document.
struct Checker<'a> {
    refs: BTreeSet<&'a str>,
    twice: BTreeSet<&'a str>,
    deps: BTreeSet<&'a str>,
    judged: BTreeSet<&'a str>,
    files: usize,
    fixes: bool,
    gaps: Vec<Gap>,
}

impl<'a> Checker<'a> {
    /// Notes what `c` lacks. Returns the fields if it is a file, which its
    /// package reports together with its others.
    fn component(&mut self, c: &'a Value) -> Option<Vec<String>> {
        let mut missing: Vec<String> = Vec::new();
        let mut want = |ok: bool, what: &str| {
            if !ok {
                missing.push(what.into());
            }
        };
        let text = |k: &str| c[k].as_str().is_some_and(|s| !s.is_empty());
        want(has_creator(c), "creator");
        want(text("name"), "name");
        want(text("version"), "version");
        want(has_license(c), "licence");
        let r = c["bom-ref"].as_str();
        want(r.is_some_and(|r| self.deps.contains(r)), "dependencies");
        want(
            r.is_some_and(|r| self.judged.contains(r)),
            "completeness of the dependencies",
        );
        if let Some(r) = r
            && !self.refs.insert(r)
        {
            self.twice.insert(r);
        }
        let is_file = c["type"] == "file"
            || property(c, FILENAME).is_some()
            || FLAGS.iter().any(|(k, _)| property(c, k).is_some());
        if is_file {
            self.files += 1;
            want(
                property(c, FILENAME).is_some_and(|f| !f.is_empty()),
                "filename",
            );
            let refs = c["externalReferences"].as_array().into_iter().flatten();
            let sha512 = refs
                .filter(|r| r["type"] == "distribution")
                .flat_map(|r| r["hashes"].as_array().into_iter().flatten())
                .any(|h| {
                    h["alg"] == "SHA-512" && h["content"].as_str().is_some_and(|c| c.len() == 128)
                });
            want(sha512, "SHA-512 of the file");
            for (k, values) in FLAGS {
                let ok = property(c, k).is_some_and(|v| values.contains(&v));
                want(ok, &format!("property {k}"));
            }
        }
        let patches = c["pedigree"]["patches"].as_array().into_iter().flatten();
        self.fixes |= patches
            .flat_map(|p| p["resolves"].as_array().into_iter().flatten())
            .any(|r| r["type"] == "security");

        let name = [&c["name"], &c["version"]]
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let add = |gaps: &mut Vec<Gap>, files: usize, missing: Vec<String>| {
            gaps.push(Gap {
                component: Some(name.clone()),
                files,
                missing,
            })
        };
        if !is_file && !missing.is_empty() {
            add(&mut self.gaps, 0, std::mem::take(&mut missing));
        }
        let mut of_files: BTreeMap<Vec<String>, usize> = BTreeMap::new();
        for p in c["components"].as_array().into_iter().flatten() {
            if let Some(m) = self.component(p) {
                *of_files.entry(m).or_default() += 1;
            }
        }
        for (missing, n) in of_files {
            add(&mut self.gaps, n, missing);
        }
        (is_file && !missing.is_empty()).then_some(missing)
    }
}

/// Whether the `major.minor` version `v` is at least `min`.
fn at_least(v: &str, min: (u32, u32)) -> bool {
    let mut parts = v.split('.').map(|p| p.parse().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= min
}

/// The required data fields that the document `doc` lacks.
pub fn check(doc: &Value) -> Result<Vec<Gap>> {
    if let Some(v) = doc["spdxVersion"].as_str() {
        return Ok(vec![Gap {
            component: None,
            files: 0,
            missing: vec![format!("SPDX 3.0.1 or higher; this is {v}")],
        }]);
    }
    if crate::spdx3::is_spdx3(doc) {
        return check(&crate::spdx3::read(doc)?);
    }
    if doc["bomFormat"] != "CycloneDX" {
        return Err("neither a CycloneDX nor an SPDX document".into());
    }
    let list = |v: &'_ Value| v.as_array().cloned().unwrap_or_default();
    let mut missing: Vec<String> = Vec::new();
    let version = doc["specVersion"].as_str().unwrap_or("unknown");
    if !at_least(version, (1, 6)) {
        missing.push(format!(
            "CycloneDX 1.6, SPDX 3.0.1 or higher; this is {version}"
        ));
    }
    let meta = &doc["metadata"];
    if !has_creator(meta) {
        missing.push("creator of the SBOM".into());
    }
    if meta["timestamp"].as_str().is_none_or(str::is_empty) {
        missing.push("timestamp".into());
    }
    if !meta["component"].is_object() {
        missing.push("primary component".into());
    }

    let dependencies = doc["dependencies"].as_array().into_iter().flatten();
    let compositions = doc["compositions"].as_array().into_iter().flatten();
    let mut c = Checker {
        refs: BTreeSet::new(),
        twice: BTreeSet::new(),
        deps: dependencies
            .clone()
            .filter_map(|d| d["ref"].as_str())
            .collect(),
        judged: compositions
            .filter(|c| {
                let of = ["complete", "unknown"].iter().any(|a| c["aggregate"] == *a);
                of || c["aggregate"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("incomplete"))
            })
            .flat_map(|c| c["dependencies"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
            .collect(),
        files: 0,
        fixes: false,
        gaps: Vec::new(),
    };
    let root = meta["component"].is_object().then_some(&meta["component"]);
    let others = doc["components"].as_array().into_iter().flatten();
    for v in root.into_iter().chain(others) {
        // A file outside a package is reported under its own name.
        if let Some(m) = c.component(v) {
            c.gaps.push(Gap {
                component: Some(v["name"].as_str().unwrap_or("").to_string()),
                files: 0,
                missing: m,
            });
        }
    }
    if c.files == 0 {
        missing.push("executable files and archives as components".into());
    }
    let named = dependencies.flat_map(|d| d["dependsOn"].as_array().into_iter().flatten());
    let lost: BTreeSet<&str> = named
        .filter_map(Value::as_str)
        .filter(|r| !c.refs.contains(r))
        .collect();
    missing.extend(
        lost.iter()
            .map(|r| format!("component '{r}', which others depend on")),
    );
    missing.extend(
        c.twice
            .iter()
            .map(|r| format!("unique bom-ref; '{r}' is used twice")),
    );
    if !list(&doc["vulnerabilities"]).is_empty() || c.fixes {
        missing.push("separation from vulnerability information, which the document has".into());
    }
    let mut gaps = c.gaps;
    if !missing.is_empty() {
        gaps.insert(
            0,
            Gap {
                component: None,
                files: 0,
                missing,
            },
        );
    }
    Ok(gaps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Source;

    #[test]
    fn creators() {
        assert!(Creator::parse("sbom@example.org").is_ok());
        assert!(Creator::parse("https://example.org/").is_ok());
        for bad in [
            "",
            "example.org",
            "a@b@c",
            "@b",
            "a b@c",
            "https://",
            "ftp://x",
        ] {
            assert!(Creator::parse(bad).is_err(), "{bad}");
        }
        let own = Creator::Email("sbom@example.org".into());
        let mut c = Component::default();
        assert_eq!(creator(&c, false, &own), None);
        assert_eq!(creator(&c, true, &own), Some(own.clone()));
        c.sources.push(Source {
            url: Some("https://github.com/o/r/archive/v1.tar.gz".into()),
            hash: None,
        });
        let url = |u: &str| Some(Creator::Url(u.into()));
        assert_eq!(creator(&c, true, &own), url("https://github.com/o/r"));
        c.meta.homepage = Some("https://example.org".into());
        assert_eq!(creator(&c, true, &own), url("https://example.org"));
        assert_eq!(forge_page("https://example.org/a/b"), None);
        assert_eq!(
            registry_page("pkg:golang/golang.org/x/sys@v0.1.0"),
            url("https://pkg.go.dev/golang.org/x/sys")
        );
        assert_eq!(registry_page("pkg:nix/a@1"), None);
    }

    #[test]
    fn licence_expressions() {
        let id = |s: &str| License::Id(s.into());
        let name = |s: &str| License::Name(s.into());
        assert_eq!(expression(&[]), None);
        assert_eq!(expression(&[name("()")]), None);
        for (all, want) in [
            (vec![id("MIT"), id("Apache-2.0")], "Apache-2.0 AND MIT"),
            (
                vec![id("Apache-2.0"), id("LLVM-exception")],
                "Apache-2.0 WITH LLVM-exception",
            ),
            (
                vec![id("MIT"), id("Apache-2.0"), id("LLVM-exception")],
                "Apache-2.0 AND LicenseRef-nixpkgs-LLVM-exception AND MIT",
            ),
            (
                vec![name("Unfree (custom) licence")],
                "LicenseRef-nixpkgs-Unfree-custom-licence",
            ),
        ] {
            assert_eq!(expression(&all).as_deref(), Some(want));
        }
    }

    #[test]
    fn kinds_of_files() {
        let dir = std::env::temp_dir().join(format!("cranix-bsi-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("lib/firmware")).unwrap();
        let of = |name: &str, data: &[u8], x: bool| {
            let f = dir.join(name);
            std::fs::write(&f, data).unwrap();
            kind(&f, x).map(|k| (k.executable, k.archive, k.structured))
        };
        let mut tar = vec![0; 257];
        tar.extend(b"ustar");
        for (name, data, x, want) in [
            ("README", &b"text"[..], false, None),
            ("empty", b"", false, None),
            ("man.1.gz", b"\x1f\x8b", false, None),
            ("tool", b"text", true, Some((true, false, false))),
            ("script", b"#!/bin/sh\n", false, Some((true, false, false))),
            ("a.py", b"import os", false, Some((true, false, false))),
            ("lib.so", b"\x7fELF", false, Some((true, false, false))),
            ("x.ko.xz", b"\xfd7zXZ", false, Some((true, false, false))),
            (
                "lib/firmware/a.bin",
                b"a",
                false,
                Some((true, false, false)),
            ),
            ("a.jar", b"PK\x03\x04", false, Some((true, true, true))),
            ("a.zip", b"PK\x03\x04", false, Some((false, true, true))),
            ("a.a", b"!<arch>\n", false, Some((false, true, true))),
            ("plain", &tar, false, Some((false, true, true))),
            ("a.tar.gz", b"\x1f\x8b", false, Some((false, true, true))),
        ] {
            assert_eq!(of(name, data, x), want, "{name}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A document with one package and a file, which lacks nothing.
    fn complete() -> Value {
        let by = json!({ "url": ["https://example.org"] });
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "timestamp": "2026-12-30T12:00:00Z",
                "manufacturer": { "contact": [{ "email": "sbom@example.org" }] },
                "component": {
                    "type": "application", "bom-ref": "app", "name": "app", "version": "1",
                    "manufacturer": by, "licenses": concluded("MIT"),
                    "components": [{
                        "type": "file", "bom-ref": "f", "name": "tool", "version": "1",
                        "manufacturer": by, "licenses": concluded("MIT"),
                        "externalReferences": [{
                            "type": "distribution", "url": "file:///tool",
                            "hashes": [{ "alg": "SHA-512", "content": "ab".repeat(64) }],
                        }],
                        "properties": [
                            prop(FILENAME, "tool"), prop(EXECUTABLE, "executable"),
                            prop(ARCHIVE, "no archive"), prop(STRUCTURED, "unstructured"),
                        ],
                    }],
                },
            },
            "dependencies": [{ "ref": "app", "dependsOn": [] }, { "ref": "f" }],
            "compositions": [
                { "aggregate": "complete", "dependencies": ["app"] },
                { "aggregate": "unknown", "dependencies": ["f"] },
            ],
        })
    }

    #[test]
    fn each_missing_field_is_named() {
        assert_eq!(check(&complete()).unwrap(), []);
        let app = "/metadata/component";
        let file = "/metadata/component/components/0";
        for (at, key, value, files, want) in [
            ("", "specVersion", json!("1.5"), None, "CycloneDX 1.6"),
            ("/metadata", "timestamp", Value::Null, None, "timestamp"),
            (
                "/metadata",
                "manufacturer",
                json!({ "name": "x" }),
                None,
                "creator of the SBOM",
            ),
            (
                "",
                "vulnerabilities",
                json!([{ "id": "CVE-2026-1" }]),
                None,
                "separation",
            ),
            (
                "",
                "components",
                json!([{ "bom-ref": "app" }]),
                None,
                "'app' is used twice",
            ),
            (app, "manufacturer", Value::Null, Some(0), "creator"),
            (app, "version", json!(""), Some(0), "version"),
            (
                app,
                "licenses",
                json!([{ "license": { "name": "x" } }]),
                Some(0),
                "licence",
            ),
            (app, "bom-ref", json!("other"), Some(0), "dependencies"),
            (app, "components", json!([]), None, "executable files"),
            (
                app,
                "pedigree",
                json!({ "patches": [{ "resolves": [{ "type": "security" }] }] }),
                None,
                "separation",
            ),
            (file, "externalReferences", json!([]), Some(1), "SHA-512"),
            (
                file,
                "properties",
                json!([prop(FILENAME, "tool")]),
                Some(1),
                ARCHIVE,
            ),
        ] {
            let mut doc = complete();
            doc.pointer_mut(at).unwrap()[key] = value;
            let gaps = check(&doc).unwrap();
            let found = gaps.iter().any(|g| {
                g.component.as_ref().map(|_| g.files) == files
                    && g.missing.iter().any(|m| m.contains(want))
            });
            assert!(found, "{at}/{key}: {gaps:?}");
        }
        let mut doc = complete();
        doc["dependencies"][0]["dependsOn"] = json!(["lost"]);
        assert!(check(&doc).unwrap()[0].missing[0].contains("'lost'"));
        let spdx = check(&json!({ "spdxVersion": "SPDX-2.3" })).unwrap();
        assert!(spdx[0].missing[0].contains("3.0.1"));
        assert!(check(&json!({ "@context": "https://spdx.org/rdf/3.0.1/x" })).is_err());
        assert!(check(&json!({})).is_err());
    }

    /// An SPDX 3 document has the same gaps as the one it is made from.
    #[test]
    fn the_fields_in_spdx3() {
        let gaps = |doc: &Value| {
            let spdx = crate::spdx3::document(doc, &Default::default(), 0).unwrap();
            check(&spdx).unwrap()
        };
        assert_eq!(gaps(&complete()), []);
        let app = "/metadata/component";
        let file = "/metadata/component/components/0";
        for (at, key, value) in [
            ("/metadata", "manufacturer", Value::Null),
            (app, "manufacturer", Value::Null),
            (app, "version", Value::Null),
            (app, "licenses", json!([{ "license": { "id": "MIT" } }])),
            (app, "components", json!([])),
            (file, "externalReferences", json!([])),
            ("", "compositions", json!([])),
        ] {
            let mut doc = complete();
            doc.pointer_mut(at).unwrap()[key] = value;
            assert!(!gaps(&doc).is_empty(), "{at}/{key}");
        }
    }

    #[test]
    fn patches_without_their_cves() {
        let patch = |name: &str, url: Option<&str>, cves: &[&str], partial| Patch {
            name: name.into(),
            url: url.map(str::to_string),
            cves: cves.iter().map(|c| c.to_string()).collect(),
            partial,
            hash: None,
        };
        let c = Component {
            key: "a".into(),
            name: "a".into(),
            patches: vec![
                patch("CVE-2026-0001.patch", None, &["CVE-2026-0001"], false),
                patch(
                    "CVE-2026-0002.patch",
                    Some("https://x.org/2"),
                    &["CVE-2026-0002"],
                    false,
                ),
                // Turned around, so that it fixes nothing.
                patch("CVE-2026-0003.patch", None, &[], false),
                patch("CVE-2026-0004-test.patch", None, &[], true),
                // Without a part of its commit, such as the changelog.
                patch(
                    "CVE-2026-0005.patch",
                    Some("https://x.org/5"),
                    &["CVE-2026-0005"],
                    true,
                ),
                // The commit of another patch, under other names.
                patch(
                    "CVE-2026-0006.patch",
                    Some("https://x.org/5"),
                    &["CVE-2026-0006"],
                    true,
                ),
                patch(
                    "revert-CVE-2026-0005.patch",
                    Some("https://x.org/5"),
                    &[],
                    true,
                ),
                // Its commit counts, as it is complete.
                patch("fix.patch", Some("https://x.org/6"), &[], false),
            ],
            ..Default::default()
        };
        let sbom = Sbom {
            root: c.clone(),
            components: BTreeMap::from([("a".to_string(), c.clone())]),
            ..Default::default()
        };
        let mut doc = crate::cyclonedx::document(&sbom);
        let v = &mut doc["metadata"]["component"];
        let fixes = |v: &Value| -> Vec<(Vec<String>, bool)> {
            let all = crate::cyclonedx::read_patches(v).into_iter();
            all.map(|p| (p.cves, p.partial)).collect()
        };
        let before = fixes(v);
        assert!(v.to_string().contains("resolves"));
        leave_out_cves(v.as_object_mut().unwrap(), &c.patches);
        assert!(!v.to_string().contains("resolves"));
        assert_eq!(fixes(v), before);
        assert!(before[4].1 && !before[7].1);

        // A merged component has the patch too, and a second one of the same
        // package does not.
        let mut with = sbom.clone();
        let mut raw = crate::cyclonedx::document(&sbom)["metadata"]["component"].clone();
        raw["bom-ref"] = "m".into();
        raw["name"] = "m".into();
        raw["purl"] = "pkg:generic/m@1".into();
        let other =
            json!({ "type": "library", "bom-ref": "n", "name": "m", "purl": "pkg:generic/m@1" });
        let doc = json!({ "bomFormat": "CycloneDX", "components": [raw, other] });
        crate::cyclonedx::merge(&mut with, &doc).unwrap();
        let vex = patches_vex(&with, 0);
        let of = vex["statements"].as_array().unwrap().iter();
        let of: Vec<&Value> = of.filter(|s| s["products"][0]["@id"] == "m").collect();
        assert_eq!(of.len(), 2);
        assert!(of[0]["products"][0]["identifiers"].is_null(), "{vex}");

        // CVEs that only `resolves` of the document has are lost with it: the
        // addresses of these two patches do not name them.
        let lost = |sbom| Vec::from_iter(lost_cves(sbom));
        assert_eq!(
            lost(&with),
            [
                ("CVE-2026-0002".to_string(), false),
                ("CVE-2026-0005".into(), true),
                ("CVE-2026-0006".into(), true)
            ]
        );
        let other = json!({ "type": "library", "bom-ref": "o", "name": "o", "components": [{
            "type": "library", "bom-ref": "p", "name": "p", "pedigree": { "patches": [{
                "type": "backport", "diff": { "url": "https://x.org/CVE-2026-0007.patch" },
                "resolves": [
                    { "type": "security", "id": "CVE-2026-0007" },
                    { "type": "security", "id": "CVE-2026-0008" },
                ],
            }] },
        }] });
        let doc = json!({ "bomFormat": "CycloneDX", "components": [other] });
        let mut lossy = sbom.clone();
        crate::cyclonedx::merge(&mut lossy, &doc).unwrap();
        assert_eq!(lost(&lossy), [("CVE-2026-0008".to_string(), false)]);

        // A name with more CVEs than the document says are fixed fixes none.
        let mut v = json!({ "name": "p", "pedigree": { "patches": [{
            "type": "backport",
            "diff": { "url": "https://x.org/CVE-2026-0007-CVE-2026-0008.patch" },
            "resolves": [{ "type": "security", "id": "CVE-2026-0007" }],
        }] } });
        fill_merged(&mut v);
        assert_eq!(fixes(&v), [(vec![], false)]);

        // A document of another tool can have anything there.
        for odd in [
            json!({}),
            json!({ "patches": 1 }),
            json!({ "patches": ["x"] }),
        ] {
            let mut v = json!({ "name": "x", "pedigree": odd });
            fill_merged(&mut v);
            assert_eq!(v["pedigree"], odd);
        }

        let vex = crate::vuln::read_vex(&patches_vex(&sbom, 0)).unwrap();
        assert_eq!(vex.len(), 2);
        assert!(
            vex.iter()
                .all(|s| s.status == "fixed" && s.products == ["a"])
        );
    }
}
