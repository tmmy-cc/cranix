//! CycloneDX 1.6 JSON. The document has no timestamp, and its serial
//! number is a UUID made from the rest of its content.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use crate::binaries::Embedded;
use crate::patches::Patch;
use crate::{Component, License, Meta, Sbom, content_uuid};

fn prop(name: &str, value: &str) -> Value {
    json!({ "name": name, "value": value })
}

/// The purl scanners should use: the ecosystem one when there is one with
/// advisories, else `pkg:nix`; the others become properties.
pub(crate) fn main_purl(c: &Component) -> Option<&str> {
    c.purls
        .iter()
        .find(|p| !p.starts_with("pkg:nix/") && !p.starts_with("pkg:cpan/"))
        .or(c.purls.first())
        .map(String::as_str)
}

fn licenses(ls: &[License]) -> Value {
    Value::Array(
        ls.iter()
            .map(|l| match l {
                License::Id(id) if crate::known_license(id) => json!({ "license": { "id": id } }),
                License::Id(n) => json!({ "license": { "name": n } }),
                License::Name(n) => json!({ "license": { "name": n } }),
                License::Expression(e) => json!({ "expression": e }),
            })
            .collect(),
    )
}

fn embedded(parent: &str, e: &Embedded) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), "library".into());
    m.insert("bom-ref".into(), format!("{parent}#{}", e.purl()).into());
    m.insert("name".into(), e.name.clone().into());
    m.insert("version".into(), e.version.clone().into());
    m.insert("purl".into(), e.purl().into());
    let mut props = vec![prop("cranix:found-in", e.found_in)];
    match &e.checksum {
        Some(c) if c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()) => {
            m.insert(
                "hashes".into(),
                json!([{ "alg": "SHA-256", "content": c.to_lowercase() }]),
            );
        }
        Some(c) => props.push(prop("cranix:checksum", c)),
        None => {}
    }
    m.insert("properties".into(), props.into());
    Value::Object(m)
}

/// The property that names a patch with a part of a fix.
pub(crate) const PARTIAL: &str = "cranix:partial-patch";

/// The property of a component whose patches are listed without the CVEs
/// that they fix.
pub(crate) const CVES_LEFT_OUT: &str = "cranix:patch-cves-left-out";

/// The property that tells why the dependencies of a component are
/// incomplete, once for each reason.
pub(crate) const INCOMPLETE: &str = "cranix:incomplete";

/// The property with the place and the name of a downloaded patch.
pub(crate) const PATCH_NAME: &str = "cranix:patch-name";

/// The property with the place of a patch whose name does not tell the CVEs
/// that it fixes, where [`CVES_LEFT_OUT`] is set.
pub(crate) const FIXES_NONE: &str = "cranix:patch-fixes-none";

/// Where a patch is from. One of nixpkgs itself has no address but its file
/// name.
pub(crate) fn patch_url(p: &Patch) -> String {
    p.url.clone().unwrap_or_else(|| crate::purl_escape(&p.name))
}

/// A patch, as the `pedigree` of a component has them.
fn patch(p: &Patch) -> Value {
    let url = patch_url(p);
    let mut m = json!({
        "type": if p.url.is_some() { "backport" } else { "unofficial" },
        "diff": { "url": url },
    });
    if !p.cves.is_empty() {
        m["resolves"] = p
            .cves
            .iter()
            .map(|c| {
                json!({
                    "type": "security",
                    "id": c,
                    "source": { "name": "NVD", "url": format!("https://nvd.nist.gov/vuln/detail/{c}") },
                })
            })
            .collect();
    }
    m
}

/// The patches in the `pedigree` of a component. Where their CVEs were left
/// out, the names of the patches have them.
pub(crate) fn read_patches(c: &Value) -> Vec<Patch> {
    let values = |property: &str| -> Vec<&str> {
        let all = c["properties"].as_array().into_iter().flatten();
        all.filter(|p| p["name"] == property)
            .filter_map(|p| p["value"].as_str())
            .collect()
    };
    let (partial, fixes_none) = (values(PARTIAL), values(FIXES_NONE));
    let left_out = property(c, CVES_LEFT_OUT).is_some();
    let names: BTreeMap<&str, &str> = c["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["name"] == PATCH_NAME)
        .filter_map(|p| p["value"].as_str()?.split_once(' '))
        .collect();
    c["pedigree"]["patches"]
        .as_array()
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, p)| {
            let i = i.to_string();
            let at = p["diff"]["url"].as_str().unwrap_or("").to_string();
            let name = match names.get(i.as_str()) {
                Some(n) => n.to_string(),
                None => at.rsplit('/').next().unwrap_or("").to_string(),
            };
            if left_out {
                return Patch {
                    cves: match fixes_none.contains(&i.as_str()) {
                        true => Vec::new(),
                        false => crate::patches::cves(&format!("{name} {at}")),
                    },
                    partial: partial.contains(&at.as_str()),
                    name,
                    url: at.contains("://").then_some(at),
                    hash: None,
                };
            }
            Patch {
                partial: partial.contains(&at.as_str()),
                name,
                url: at.contains("://").then_some(at),
                hash: None,
                cves: p["resolves"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|r| r["type"] == "security")
                    .filter_map(|r| r["id"].as_str().map(str::to_string))
                    .collect(),
            }
        })
        .collect()
}

/// The property of a component that is [`Component::generated`].
pub const GENERATED: &str = "cranix:generated";

/// The property for [`Component::repackages`].
pub const REPACKAGES: &str = "cranix:repackages";

/// The value of a property of a component.
pub fn property<'a>(c: &'a Value, name: &str) -> Option<&'a str> {
    let all = c["properties"].as_array()?;
    all.iter().find(|p| p["name"] == name)?["value"].as_str()
}

fn component(c: &Component, kind: &str) -> Value {
    if let Some(raw) = &c.raw {
        let mut v = raw.clone();
        v["bom-ref"] = c.key.clone().into();
        return v;
    }
    let mut m = Map::new();
    m.insert("type".into(), kind.into());
    m.insert("bom-ref".into(), c.key.clone().into());
    m.insert("name".into(), c.name.clone().into());
    if !c.version.is_empty() {
        m.insert("version".into(), c.version.clone().into());
    }
    if let Some(d) = &c.meta.description {
        m.insert("description".into(), d.clone().into());
    }
    if !c.meta.licenses.is_empty() {
        m.insert("licenses".into(), licenses(&c.meta.licenses));
    }
    if !c.cpe.is_empty() && !c.version.is_empty() {
        m.insert("cpe".into(), c.cpe.clone().into());
    }
    let main = main_purl(c);
    if let Some(p) = main {
        m.insert("purl".into(), p.into());
    }
    let mut refs = Vec::new();
    if let Some(h) = &c.meta.homepage {
        refs.push(json!({ "type": "website", "url": h }));
    }
    for s in &c.sources {
        let Some(url) = &s.url else { continue };
        let mut r = Map::new();
        r.insert("type".into(), "distribution".into());
        r.insert("url".into(), url.clone().into());
        if let Some((alg, hex)) = &s.hash
            && matches!(alg.as_str(), "SHA-256" | "SHA-512" | "SHA-1" | "MD5")
        {
            r.insert("hashes".into(), json!([{ "alg": alg, "content": hex }]));
        }
        refs.push(Value::Object(r));
    }
    if !refs.is_empty() {
        m.insert("externalReferences".into(), refs.into());
    }
    if !c.patches.is_empty() {
        let patches: Vec<Value> = c.patches.iter().map(patch).collect();
        m.insert("pedigree".into(), json!({ "patches": patches }));
    }
    let mut props: Vec<Value> = c.paths.iter().map(|p| prop("nix:store_path", p)).collect();
    props.extend(
        c.purls
            .iter()
            .filter(|p| Some(p.as_str()) != main)
            .map(|p| prop("cranix:purl", p)),
    );
    props.extend(c.patches.iter().filter_map(|p| {
        let (algo, hash) = p.hash.as_ref()?;
        Some(prop("cranix:patch", &format!("{algo}:{hash} {}", p.name)))
    }));
    props.extend(
        c.patches
            .iter()
            .filter(|p| p.partial)
            .map(|p| prop(PARTIAL, &patch_url(p))),
    );
    props.extend(c.generated.then(|| prop(GENERATED, "true")));
    props.extend(c.repackages.iter().map(|k| prop(REPACKAGES, k)));
    props.extend(c.unlisted.iter().map(|u| prop("cranix:unlisted-binary", u)));
    if !props.is_empty() {
        m.insert("properties".into(), props.into());
    }
    if !c.embedded.is_empty() {
        m.insert(
            "components".into(),
            c.embedded
                .iter()
                .map(|e| embedded(&c.key, e))
                .collect::<Vec<_>>()
                .into(),
        );
    }
    Value::Object(m)
}

/// The document for `sbom`.
pub fn document(sbom: &Sbom) -> Value {
    let mut comps: Vec<Value> = sbom
        .components
        .values()
        .filter(|c| c.key != sbom.root.key)
        .map(|c| component(c, "library"))
        .collect();
    comps.extend(sbom.merged.iter().map(|c| component(c, "library")));
    let mut deps: Vec<Value> = Vec::new();
    let mut keys: Vec<&String> = sbom.components.keys().collect();
    if !sbom.components.contains_key(&sbom.root.key) {
        keys.push(&sbom.root.key);
    }
    keys.extend(sbom.merged.iter().map(|c| &c.key));
    let mut inner = BTreeSet::new();
    for raw in sbom.merged.iter().filter_map(|c| c.raw.as_ref()) {
        nested_refs(raw, &mut |r| {
            inner.insert(r.to_string());
        });
    }
    keys.extend(sbom.deps.keys().filter(|k| inner.contains(*k)));
    keys.sort();
    keys.dedup();
    for k in keys {
        let mut d: Vec<&String> = sbom.deps.get(k).into_iter().flatten().collect();
        if *k == sbom.root.key {
            d.extend(sbom.merged.iter().map(|c| &c.key));
        }
        d.sort();
        d.dedup();
        deps.push(json!({ "ref": k, "dependsOn": d }));
    }
    let mut doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": { "components": [{ "type": "application", "name": "cranix", "version": env!("CARGO_PKG_VERSION") }] },
            "component": component(&sbom.root, "application"),
        },
        "components": comps,
        "dependencies": deps,
    });
    let serial = format!("urn:uuid:{}", content_uuid(doc.to_string().as_bytes()));
    doc.as_object_mut()
        .unwrap()
        .insert("serialNumber".into(), serial.into());
    doc
}

/// The values of the properties `name` of a component.
fn properties(c: &Value, name: &str) -> Vec<String> {
    let all = c["properties"].as_array().into_iter().flatten();
    all.filter(|p| p["name"] == name)
        .filter_map(|p| p["value"].as_str().map(str::to_string))
        .collect()
}

/// The homepage of a component.
pub(crate) fn website(c: &Value) -> Option<&str> {
    let refs = c["externalReferences"].as_array()?;
    refs.iter().find(|r| r["type"] == "website")?["url"].as_str()
}

/// The licences of a component of any tool.
pub(crate) fn read_licenses(c: &Value) -> Vec<License> {
    let all = c["licenses"].as_array().into_iter().flatten();
    all.filter_map(|l| {
        let of = |k: &str| l[k].as_str().or(l["license"][k].as_str());
        let of = |k: &str| of(k).map(str::to_string);
        of("expression")
            .map(License::Expression)
            .or_else(|| of("id").map(License::Id))
            .or_else(|| of("name").map(License::Name))
    })
    .collect()
}

/// Calls `f` with the references of the components inside `c`.
pub(crate) fn nested_refs(c: &Value, f: &mut dyn FnMut(&str)) {
    for n in c["components"].as_array().into_iter().flatten() {
        if let Some(r) = n["bom-ref"].as_str() {
            f(r);
        }
        nested_refs(n, f);
    }
}

/// What a reference stands for: the name and the version, and the package URL,
/// the group and the components inside if it is only a word of its document, as `1` is. A store path or a
/// package URL stands for the same everywhere.
type What = (String, String, Vec<String>);
type Known = BTreeMap<String, What>;

fn what(c: &Component) -> What {
    let is_word = !c.key.contains(['/', ':']);
    let of = c.raw.as_ref().filter(|_| is_word).map(inner);
    // Of several with the same reference, the first stays.
    let mut keys = BTreeSet::from([c.key.clone()]);
    let of = of.unwrap_or_default().into_iter();
    let of = of.filter(|c| keys.insert(c.key.clone()));
    let text = |c: &Component| {
        let group = c.raw.as_ref().and_then(|r| r["group"].as_str());
        let (group, purl) = (group.unwrap_or_default(), main_purl(c).unwrap_or_default());
        format!("{group} {} {} {purl}", c.name, c.version)
    };
    let own = is_word.then(|| text(c)).into_iter();
    let of = own.chain(of.map(|c| text(&c))).collect();
    (c.name.clone(), c.version.clone(), of)
}

/// Gives the components inside `c` the references of `renamed`, takes out
/// those that are in `seen`, and adds the others to it.
fn take_in(c: &mut Value, renamed: &BTreeMap<String, String>, seen: &mut Known) {
    let Some(inner) = c.get_mut("components").and_then(Value::as_array_mut) else {
        return;
    };
    inner.retain_mut(|n| {
        let is = read_component(n).map_or_else(What::default, |c| what(&c));
        if let Some(r) = n["bom-ref"].as_str() {
            let r = renamed.get(r).map_or(r, |r| r).to_string();
            if seen.contains_key(&r) {
                return false;
            }
            seen.insert(r.clone(), is);
            n["bom-ref"] = r.into();
        }
        take_in(n, renamed, seen);
        true
    });
}

/// Adds the components of the CycloneDX document `doc` to `sbom`. Of several
/// with the same reference, name and version, the first stays. References
/// count only inside a document, so that one which stands for something else
/// in `sbom` gets a name of its own.
pub fn merge(sbom: &mut Sbom, doc: &Value) -> crate::Result<()> {
    let (components, deps) = read(doc)?;
    let mut seen = Known::from([(sbom.root.key.clone(), what(&sbom.root))]);
    for c in sbom.components.values() {
        seen.insert(c.key.clone(), what(c));
        let inner = c.embedded.iter();
        let inner = inner.map(|e| (e, format!("{}#{}", c.key, e.purl())));
        seen.extend(inner.map(|(e, k)| (k, (e.name.clone(), e.version.clone(), Vec::new()))));
    }
    for c in &sbom.merged {
        seen.insert(c.key.clone(), what(c));
        let of = c.raw.as_ref().map(inner).unwrap_or_default();
        seen.extend(of.iter().map(|c| (c.key.clone(), what(c))));
    }
    let id = content_uuid(doc.to_string().as_bytes());
    let (mut renamed, mut read) = (BTreeMap::new(), BTreeSet::new());
    for c in &components {
        let of = c.raw.as_ref().map(inner).unwrap_or_default();
        for c in std::iter::once(c).chain(&of) {
            let first = read.insert(c.key.clone());
            if first && seen.get(&c.key).is_some_and(|k| *k != what(c)) {
                renamed.insert(c.key.clone(), format!("{id}#{}", c.key));
            }
        }
    }
    let name = |k: String| renamed.get(&k).cloned().unwrap_or(k);
    for mut c in components {
        c.key = name(c.key);
        if seen.contains_key(&c.key) {
            continue;
        }
        seen.insert(c.key.clone(), what(&c));
        if let Some(raw) = &mut c.raw {
            raw["bom-ref"] = c.key.clone().into();
            take_in(raw, &renamed, &mut seen);
        }
        sbom.merged.push(c);
    }
    sbom.merged.sort_by(|a, b| a.key.cmp(&b.key));
    for (k, on) in deps {
        let k = name(k);
        if seen.contains_key(&k) {
            let on = on.into_iter().map(name).filter(|r| seen.contains_key(r));
            sbom.deps.entry(k).or_default().extend(on);
        }
    }
    Ok(())
}

/// Each component's reference with the references it depends on.
pub type Dependencies = Vec<(String, Vec<String>)>;

/// A component of a document of any tool.
fn read_component(v: &Value) -> Option<Component> {
    Some(Component {
        key: v["bom-ref"]
            .as_str()
            .or(v["purl"].as_str())
            .map(str::to_string)
            .or_else(|| match (v["name"].as_str()?, v["version"].as_str()) {
                (n, Some(v)) => Some(format!("{n}@{v}")),
                (n, None) => Some(n.to_string()),
            })?,
        name: v["name"].as_str()?.to_string(),
        version: v["version"].as_str().unwrap_or("").to_string(),
        purls: v["purl"]
            .as_str()
            .map(|p| vec![p.to_string()])
            .unwrap_or_default(),
        cpe: v["cpe"].as_str().unwrap_or("").to_string(),
        meta: Meta {
            licenses: read_licenses(v),
            description: v["description"].as_str().map(str::to_string),
            homepage: website(v).map(str::to_string),
            cpe: None,
        },
        paths: properties(v, "nix:store_path"),
        patches: read_patches(v),
        unlisted: properties(v, "cranix:unlisted-binary"),
        generated: property(v, GENERATED).is_some(),
        repackages: property(v, REPACKAGES).map(str::to_string),
        raw: v["type"].is_string().then(|| v.clone()),
        ..Default::default()
    })
}

/// The components inside `c`, at any depth.
pub(crate) fn inner(c: &Value) -> Vec<Component> {
    let mut out = Vec::new();
    for n in c["components"].as_array().into_iter().flatten() {
        out.extend(read_component(n));
        out.extend(inner(n));
    }
    out
}

/// Reads the components of a CycloneDX document, to merge it into another:
/// its root and components, with their dependencies.
pub fn read(doc: &Value) -> crate::Result<(Vec<Component>, Dependencies)> {
    if doc["bomFormat"].as_str() != Some("CycloneDX") {
        return Err("not a CycloneDX document".into());
    }
    let mut out: Vec<Component> = doc["metadata"]["component"]
        .as_object()
        .and_then(|_| read_component(&doc["metadata"]["component"]))
        .into_iter()
        .collect();
    out.extend(
        doc["components"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(read_component),
    );
    let deps = doc["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|d| {
            Some((
                d["ref"].as_str()?.to_string(),
                d["dependsOn"]
                    .as_array()?
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect(),
            ))
        })
        .collect();
    Ok((out, deps))
}
