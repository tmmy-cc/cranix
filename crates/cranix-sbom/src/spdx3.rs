//! SPDX 3.0.1 as JSON-LD, made from a CycloneDX document, so that it has
//! the same content, with a profile and merged components too. The fields of
//! BSI TR-03183-2 are where its section 8.2 puts them. [`read`] goes the
//! other way, for the check of the required fields.
//!
//! A component with a derivation has a `build_Build` whose inputs are the
//! source files that the compilers read, if they are given. It is the form
//! of the documents of Yocto, which `sbom-cve-check` reads.

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::hash::Hash;
use serde_json::{Map, Value, json};

use crate::bsi;
use crate::cyclonedx::{patch_url, property, read_patches, website};
use crate::provenance::BUILD_TYPE;
use crate::spdx::{license_ref, rfc3339};
use crate::{Result, content_uuid, known_license};

const CONTEXT: &str = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld";
const CREATION: &str = "_:creationinfo";

/// The note that the guideline asks for at the purposes of a file.
const PURPOSES: &str =
    "software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2";

/// The elements of a document, by their `spdxId`.
struct Graph {
    namespace: String,
    elements: BTreeMap<String, Value>,
    profiles: BTreeSet<&'static str>,
}

impl Graph {
    /// The identifier of the element of a kind that `key` names.
    fn id(&self, kind: &str, key: &str) -> String {
        let hash = Hash::sha256(key.as_bytes()).to_base16();
        format!("{}#{kind}-{}", self.namespace, &hash[..24])
    }

    /// Adds an element, unless it is there, and returns its identifier.
    fn add(&mut self, kind: &str, key: &str, class: &str, fields: Value) -> String {
        let id = self.id(kind, key);
        if !self.elements.contains_key(&id) {
            let mut v = json!({ "type": class, "spdxId": id, "creationInfo": CREATION });
            let fields = fields.as_object().cloned().unwrap_or_default();
            v.as_object_mut()
                .unwrap()
                .extend(fields.into_iter().filter(|(_, v)| !v.is_null()));
            self.elements.insert(id.clone(), v);
        }
        id
    }

    /// Adds a relationship. One of the time of the build has that scope.
    fn relate(&mut self, from: &str, kind: &str, to: Vec<String>, more: Value) {
        if to.is_empty() {
            return;
        }
        let class = match more["scope"].is_string() {
            true => "LifecycleScopedRelationship",
            false => "Relationship",
        };
        let key = format!("{from} {kind} {}", to.join(" "));
        let mut fields = json!({ "from": from, "relationshipType": kind, "to": to });
        let more = more.as_object().cloned().unwrap_or_default();
        fields.as_object_mut().unwrap().extend(more);
        self.add("relationship", &key, class, fields);
    }

    /// The agent for a CycloneDX `manufacturer`. The guideline has a page as
    /// `urlScheme` for who made the document, and as `other` for the creator
    /// of a component.
    fn agent(&mut self, by: &Value, url_type: &str) -> Option<String> {
        let email = by["contact"].as_array().into_iter().flatten();
        let email = email.filter_map(|c| c["email"].as_str()).next();
        let url = by["url"].as_array().into_iter().flatten();
        let url = url.filter_map(Value::as_str).next();
        let (kind, at) = match (email, url) {
            (Some(e), _) => ("email", e),
            (None, Some(u)) => (url_type, u),
            _ => return None,
        };
        let name = by["name"].as_str().unwrap_or(at);
        Some(self.add(
            "agent",
            &format!("{kind} {at}"),
            "Organization",
            json!({
                "name": name,
                "externalIdentifier": [{
                    "type": "ExternalIdentifier",
                    "externalIdentifierType": kind,
                    "identifier": at,
                }],
            }),
        ))
    }
}

/// The name of a hash algorithm in SPDX.
fn hashes(of: &Value) -> Value {
    let all = of["hashes"].as_array().into_iter().flatten();
    let all: Vec<Value> = all
        .filter_map(|h| {
            let algorithm = match h["alg"].as_str()? {
                "MD5" => "md5",
                "SHA-1" => "sha1",
                "SHA-256" => "sha256",
                "SHA-384" => "sha384",
                "SHA-512" => "sha512",
                "SHA3-256" => "sha3_256",
                "SHA3-384" => "sha3_384",
                "SHA3-512" => "sha3_512",
                "BLAKE2b-256" => "blake2b256",
                "BLAKE2b-384" => "blake2b384",
                "BLAKE2b-512" => "blake2b512",
                "BLAKE3" => "blake3",
                _ => return None,
            };
            Some(json!({ "type": "Hash", "algorithm": algorithm, "hashValue": h["content"] }))
        })
        .collect();
    match all.is_empty() {
        true => Value::Null,
        false => all.into(),
    }
}

/// The SPDX expression for the licences of a component, with the text of
/// those without an identifier, and whether somebody concluded it.
fn licenses(c: &Value) -> Option<(String, BTreeMap<String, String>, bool)> {
    let mut texts = BTreeMap::new();
    let (mut parts, mut concluded) = (Vec::new(), true);
    let all = c["licenses"].as_array()?;
    for l in all {
        let of = if l["license"].is_object() {
            &l["license"]
        } else {
            l
        };
        concluded &= of["acknowledgement"] == "concluded";
        let (id, name) = (of["id"].as_str(), of["name"].as_str());
        if let Some(e) = of["expression"].as_str() {
            parts.push(match all.len() {
                1 => e.to_string(),
                _ => format!("({e})"),
            });
        } else if let Some(id) = id.filter(|i| known_license(i)) {
            parts.push(id.to_string());
        } else if let Some(n) = id.or(name) {
            let r = license_ref(n);
            texts.insert(r.clone(), n.to_string());
            parts.push(r);
        }
    }
    (!parts.is_empty()).then(|| (parts.join(" AND "), texts, concluded))
}

/// What the CycloneDX fields without a place in SPDX say, one on each line.
fn comment(c: &Value) -> Value {
    let mut lines = Vec::new();
    for p in c["properties"].as_array().into_iter().flatten() {
        let (Some(name), Some(v)) = (p["name"].as_str(), p["value"].as_str()) else {
            continue;
        };
        match name {
            "nix:store_path" => lines.push(format!("store path: {v}")),
            "cranix:unlisted-binary" => {
                lines.push(format!("binary without a list of its linked code: {v}"))
            }
            crate::cyclonedx::INCOMPLETE => lines.push(format!("incomplete: {v}")),
            "cranix:found-in" => lines.push(format!("found in: {v}")),
            _ => {}
        }
    }
    let fixes = c["pedigree"]["patches"].as_array().into_iter().flatten();
    for (p, raw) in read_patches(c).iter().zip(fixes) {
        let mut line = format!("patch: {}", patch_url(p));
        // The BSI profile leaves them out.
        if !p.cves.is_empty() && raw["resolves"].is_array() {
            line += &format!(", fixes {}", p.cves.join(", "));
        }
        lines.push(line);
    }
    match lines.is_empty() {
        true => Value::Null,
        false => lines.join("\n").into(),
    }
}

/// Adds a component and those inside it, and returns its identifier.
fn component(g: &mut Graph, c: &Value, purpose: &str) -> Option<String> {
    let key = c["bom-ref"].as_str().or(c["name"].as_str())?;
    let id = g.id("package", key);
    let refs = || c["externalReferences"].as_array().into_iter().flatten();
    // Without the profile, `distribution` is where the source is from.
    let sources: Vec<&Value> = refs()
        .filter(|r| r["type"] == "source-distribution" || r["type"] == "distribution")
        .filter(|r| r["url"].as_str().is_some_and(|u| !u.starts_with("file:")))
        .collect();
    let mut identifiers = Vec::new();
    let mut identifier = |kind: &str, v: &str| {
        identifiers.push(json!({
            "type": "ExternalIdentifier", "externalIdentifierType": kind, "identifier": v,
        }))
    };
    if let Some(cpe) = c["cpe"].as_str() {
        identifier("cpe23", cpe);
    }
    for p in c["properties"].as_array().into_iter().flatten() {
        if p["name"] == "cranix:purl" {
            identifier("packageUrl", p["value"].as_str().unwrap_or_default());
        }
    }
    let by = g.agent(&c["manufacturer"], "other");
    let fields = json!({
        "name": c["name"],
        "description": c["description"],
        "comment": comment(c),
        "originatedBy": by.map(|b| [b]),
        "externalIdentifier": Some(identifiers).filter(|i| !i.is_empty()),
        "verifiedUsing": hashes(c),
        "software_primaryPurpose": purpose,
        "software_packageVersion": c["version"],
        "software_packageUrl": c["purl"],
        "software_homePage": website(c),
        "software_downloadLocation": sources.first().map(|s| &s["url"]),
    });
    g.add("package", key, "software_Package", fields);

    for s in sources {
        let url = s["url"].as_str().unwrap_or_default();
        let fields = json!({
            "name": url.rsplit('/').find(|p| !p.is_empty()).unwrap_or(url),
            "software_primaryPurpose": "source",
            "verifiedUsing": hashes(s),
            "externalRef": [{
                "type": "ExternalRef", "externalRefType": "sourceArtifact", "locator": [url],
            }],
        });
        let from = g.add("source", &s.to_string(), "software_File", fields);
        g.relate(&from, "generates", vec![id.clone()], Value::Null);
    }
    if let Some((expression, texts, concluded)) = licenses(c) {
        let custom: Vec<Value> = texts
            .iter()
            .map(|(r, text)| {
                let fields = json!({ "name": text, "simplelicensing_licenseText": text });
                let class = "simplelicensing_SimpleLicensingText";
                let id = g.add("licence-text", r, class, fields);
                json!({ "type": "DictionaryEntry", "key": r, "value": id })
            })
            .collect();
        let fields = json!({
            "simplelicensing_licenseExpression": expression,
            "simplelicensing_customIdToUri": Some(custom).filter(|c| !c.is_empty()),
        });
        let class = "simplelicensing_LicenseExpression";
        let to = g.add("licence", &expression, class, fields);
        g.profiles.insert("simpleLicensing");
        let (kind, more) = match concluded {
            true => ("hasConcludedLicense", json!({ "completeness": "complete" })),
            false => ("hasDeclaredLicense", Value::Null),
        };
        g.relate(&id, kind, vec![to], more);
    }

    let (mut inner, mut files) = (Vec::new(), Vec::new());
    for n in c["components"].as_array().into_iter().flatten() {
        if property(n, bsi::FILENAME).is_some() {
            files.extend(file(g, n));
        } else {
            inner.extend(component(g, n, "library"));
        }
    }
    g.relate(&id, "contains", inner, Value::Null);
    let complete = json!({ "completeness": "complete" });
    g.relate(&id, "hasDistributionArtifact", files, complete);
    Some(id)
}

/// Adds an executable file or archive of the BSI profile.
fn file(g: &mut Graph, c: &Value) -> Option<String> {
    let key = c["bom-ref"].as_str()?;
    let is = |flag: (&str, [&str; 2])| property(c, flag.0) == Some(flag.1[0]);
    let [executable, archive, structured] = bsi::FLAGS.map(is);
    let mut purposes = Vec::new();
    purposes.extend(executable.then_some("executable"));
    purposes.extend(archive.then_some("archive"));
    purposes.push(if structured { "container" } else { "firmware" });
    let refs = c["externalReferences"].as_array().into_iter().flatten();
    let deployed = refs.into_iter().find(|r| r["type"] == "distribution");
    let deployed = deployed.unwrap_or(&Value::Null);
    let fields = json!({
        "name": property(c, bsi::FILENAME),
        "comment": PURPOSES,
        "software_additionalPurpose": purposes,
        "verifiedUsing": hashes(deployed),
        "externalRef": deployed["url"].as_str().map(|u| [json!({
            "type": "ExternalRef", "externalRefType": "binaryArtifact", "locator": [u],
        })]),
    });
    Some(g.add("file", key, "software_File", fields))
}

/// The source files of each component, by its `bom-ref`.
pub type Sources = BTreeMap<String, BTreeSet<String>>;

/// The document for the CycloneDX document `cdx`, created at `epoch`
/// seconds unless that has a time.
pub fn document(cdx: &Value, sources: &Sources, epoch: i64) -> Result<Value> {
    if cdx["bomFormat"] != "CycloneDX" {
        return Err("not a CycloneDX document".into());
    }
    let meta = &cdx["metadata"];
    let time = rfc3339(epoch);
    let time = meta["timestamp"].as_str().unwrap_or(&time);
    let content = json!([cdx, sources, time]).to_string();
    let mut g = Graph {
        namespace: format!(
            "https://cranix.cc/spdx3/{}",
            content_uuid(content.as_bytes())
        ),
        elements: BTreeMap::new(),
        profiles: BTreeSet::from(["core", "software"]),
    };
    let name = format!("cranix {}", env!("CARGO_PKG_VERSION"));
    let tool = g.add("tool", "cranix", "Tool", json!({ "name": name }));
    let by = match g.agent(&meta["manufacturer"], "urlScheme") {
        Some(by) => by,
        None => g.add("agent", "cranix", "SoftwareAgent", json!({ "name": name })),
    };

    let root = component(&mut g, &meta["component"], "install")
        .ok_or("the document has no component that it describes")?;
    let all = cdx["components"].as_array().into_iter().flatten();
    for c in all.clone() {
        component(&mut g, c, "install");
    }

    // An aggregate other than these says that something is missing.
    let mut judged: BTreeMap<&str, &str> = BTreeMap::new();
    for c in cdx["compositions"].as_array().into_iter().flatten() {
        let completeness = match c["aggregate"].as_str() {
            Some("complete") => "complete",
            Some("unknown" | "not_specified") | None => "noAssertion",
            Some(_) => "incomplete",
        };
        let of = c["dependencies"].as_array().into_iter().flatten();
        judged.extend(of.filter_map(Value::as_str).map(|r| (r, completeness)));
    }
    for d in cdx["dependencies"].as_array().into_iter().flatten() {
        let Some(r) = d["ref"].as_str() else {
            continue;
        };
        let from = g.id("package", r);
        if !g.elements.contains_key(&from) {
            continue;
        }
        let on = d["dependsOn"].as_array().into_iter().flatten();
        let on = on.filter_map(Value::as_str).map(|r| g.id("package", r));
        let mut on: Vec<String> = on.filter(|i| g.elements.contains_key(i)).collect();
        let more = match judged.get(r) {
            Some(c) => json!({ "completeness": c }),
            None => Value::Null,
        };
        if on.is_empty() && !more.is_null() {
            on.push(match judged.get(r) {
                Some(&"complete") => "NoneElement".into(),
                _ => "NoAssertionElement".into(),
            });
        }
        g.relate(&from, "dependsOn", on, more);
    }

    for c in std::iter::once(&meta["component"]).chain(all) {
        let Some(key) = c["bom-ref"].as_str().filter(|k| k.ends_with(".drv")) else {
            continue;
        };
        let scope = json!({ "scope": "build" });
        let fields = json!({
            "name": c["name"], "build_buildType": BUILD_TYPE, "build_buildId": key,
        });
        let build = g.add("build", key, "build_Build", fields);
        g.profiles.insert("build");
        let output = vec![g.id("package", key)];
        g.relate(&build, "hasOutput", output, scope.clone());
        let mut inputs = Vec::new();
        for path in sources.get(key).into_iter().flatten() {
            let fields = json!({ "name": path, "software_primaryPurpose": "source" });
            let of = format!("{key} {path}");
            inputs.push(g.add("compiled", &of, "software_File", fields));
        }
        g.relate(&build, "hasInput", inputs, scope);
    }

    let conforms: Vec<&str> = g.profiles.iter().copied().collect();
    let elements: Vec<String> = g.elements.keys().cloned().collect();
    let sbom = g.add(
        "sbom",
        "",
        "software_Sbom",
        json!({
            "profileConformance": conforms,
            "rootElement": [root],
            "element": elements,
            "software_sbomType": ["build"],
        }),
    );
    let name = [&meta["component"]["name"], &meta["component"]["version"]];
    let name: Vec<&str> = name.iter().filter_map(|v| v.as_str()).collect();
    g.add(
        "document",
        "",
        "SpdxDocument",
        json!({
            "name": name.join("-"),
            "profileConformance": conforms,
            "rootElement": [sbom],
            "element": [sbom],
        }),
    );
    let mut graph = vec![json!({
        "type": "CreationInfo",
        "@id": CREATION,
        "specVersion": "3.0.1",
        "created": time,
        "createdBy": [by],
        "createdUsing": [tool],
    })];
    graph.extend(g.elements.into_values());
    Ok(json!({ "@context": CONTEXT, "@graph": graph }))
}

/// Whether `doc` is an SPDX 3 document.
pub fn is_spdx3(doc: &Value) -> bool {
    doc["@context"].to_string().contains("spdx.org/rdf/3")
}

/// The fields of the SPDX 3 document `doc` that the guideline requires, as a
/// CycloneDX document.
pub fn read(doc: &Value) -> Result<Value> {
    let graph = doc["@graph"].as_array();
    let graph = graph.ok_or("the SPDX 3 document has no '@graph'")?;
    let id = |v: &Value| {
        v["spdxId"]
            .as_str()
            .or(v["@id"].as_str())
            .map(str::to_string)
    };
    let by_id: BTreeMap<String, &Value> = graph.iter().filter_map(|v| Some((id(v)?, v))).collect();
    let list = |v: &Value| -> Vec<String> {
        let all = v
            .as_array()
            .into_iter()
            .flatten()
            .chain(v.is_string().then_some(v));
        all.filter_map(|x| x.as_str().map(str::to_string).or_else(|| id(x)))
            .collect()
    };
    let mut related: BTreeMap<(String, &str), Vec<&Value>> = BTreeMap::new();
    for r in graph.iter().filter(|v| v["relationshipType"].is_string()) {
        let from = list(&r["from"]).pop().unwrap_or_default();
        let kind = r["relationshipType"].as_str().unwrap_or_default();
        related.entry((from, kind)).or_default().push(r);
    }
    let targets = |from: &str, kind: &str| -> Vec<String> {
        let all = related.get(&(from.to_string(), kind));
        all.into_iter()
            .flatten()
            .flat_map(|r| list(&r["to"]))
            .collect()
    };
    let agent = |ids: &Value| -> Value {
        for a in list(ids).iter().filter_map(|i| by_id.get(i)) {
            for e in a["externalIdentifier"].as_array().into_iter().flatten() {
                let at = &e["identifier"];
                match e["externalIdentifierType"].as_str() {
                    Some("email") => return json!({ "contact": [{ "email": at }] }),
                    Some("urlScheme" | "other") => return json!({ "url": [at] }),
                    _ => {}
                }
            }
        }
        Value::Null
    };

    let is = |v: &Value, class: &str| v["type"] == class;
    let document = graph.iter().find(|v| is(v, "SpdxDocument"));
    let document = document.ok_or("the SPDX 3 document has no 'SpdxDocument'")?;
    // The root of the document is its SBOM, whose root is the product.
    let mut root = list(&document["rootElement"]).pop();
    let mut seen = BTreeSet::new();
    while let Some(e) = root.as_ref().and_then(|r| by_id.get(r))
        && e["rootElement"].is_array()
    {
        if !seen.insert(root.clone()) {
            return Err("the root elements of the SPDX 3 document lead in a circle".into());
        }
        root = list(&e["rootElement"]).pop();
    }

    let (mut components, mut product) = (Vec::new(), Value::Null);
    let mut dependencies = Vec::new();
    let mut judged: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for p in graph.iter().filter(|v| is(v, "software_Package")) {
        let Some(key) = id(p) else { continue };
        let mut c = Map::new();
        c.insert("type".into(), "library".into());
        c.insert("bom-ref".into(), key.clone().into());
        for (to, from) in [("name", "name"), ("version", "software_packageVersion")] {
            if p[from].is_string() {
                c.insert(to.into(), p[from].clone());
            }
        }
        let by = agent(&p["originatedBy"]);
        c.insert("manufacturer".into(), by.clone());
        let licence = targets(&key, "hasConcludedLicense");
        let licence = licence.iter().filter_map(|i| by_id.get(i));
        let licences: Vec<Value> = licence
            .map(|l| {
                json!({
                    "expression": l["simplelicensing_licenseExpression"],
                    "acknowledgement": "concluded",
                })
            })
            .collect();
        c.insert("licenses".into(), licences.clone().into());

        let mut inner = Vec::new();
        for f in targets(&key, "hasDistributionArtifact") {
            let Some(v) = by_id.get(&f) else { continue };
            let purposes = list(&v["software_additionalPurpose"]);
            let has = |p: &str| purposes.iter().any(|x| x == p);
            let sha512 = v["verifiedUsing"].as_array().into_iter().flatten();
            let sha512 = sha512.filter(|h| h["algorithm"] == "sha512");
            let sha512: Vec<Value> = sha512
                .map(|h| json!({ "alg": "SHA-512", "content": h["hashValue"] }))
                .collect();
            let mut properties = vec![json!({ "name": bsi::FILENAME, "value": v["name"] })];
            let [executable, archive, structured] = bsi::FLAGS;
            let mut flag = |of: (&str, [&str; 2]), on: bool| {
                properties.push(json!({ "name": of.0, "value": of.1[usize::from(!on)] }))
            };
            flag(executable, has("executable"));
            flag(archive, has("archive"));
            if has("container") || has("firmware") {
                flag(structured, has("container"));
            }
            let at = format!("{key} {f}");
            dependencies.push(json!({ "ref": at, "dependsOn": [] }));
            judged.entry("unknown").or_default().push(at.clone());
            inner.push(json!({
                "type": "file", "bom-ref": at, "name": v["name"], "version": c.get("version"),
                "manufacturer": by, "licenses": licences, "properties": properties,
                "externalReferences": [{ "type": "distribution", "hashes": sha512 }],
            }));
        }
        c.insert("components".into(), inner.into());

        let mut on = targets(&key, "contains");
        on.extend(targets(&key, "dependsOn"));
        let individual =
            |i: &String| !i.ends_with("NoneElement") && !i.ends_with("NoAssertionElement");
        on.retain(individual);
        let of = ["contains", "dependsOn"].map(|k| related.get(&(key.clone(), k)));
        let of: Vec<&&Value> = of.into_iter().flatten().flatten().collect();
        if !of.is_empty() {
            dependencies.push(json!({ "ref": key, "dependsOn": on }));
        }
        let said: Vec<&str> = of
            .iter()
            .filter_map(|r| r["completeness"].as_str())
            .collect();
        if !said.is_empty() {
            let aggregate = match said {
                s if s.contains(&"incomplete") => "incomplete",
                s if s.contains(&"noAssertion") => "unknown",
                _ => "complete",
            };
            judged.entry(aggregate).or_default().push(key.clone());
        }
        match root.as_ref() == Some(&key) {
            true => product = Value::Object(c),
            false => components.push(Value::Object(c)),
        }
    }
    let creation = list(&document["creationInfo"]);
    let creation = creation.iter().find_map(|i| by_id.get(i).copied());
    let creation = creation.unwrap_or(&document["creationInfo"]);
    let compositions: Vec<Value> = judged
        .into_iter()
        .map(|(aggregate, refs)| json!({ "aggregate": aggregate, "dependencies": refs }))
        .collect();
    // The first version that the guideline allows.
    let version = creation["specVersion"].as_str().unwrap_or("unknown");
    let version = match version {
        "unknown" | "3.0.0" => format!("SPDX {version}"),
        _ => "1.6".into(),
    };
    // Assessments and the vulnerabilities themselves.
    let vulnerabilities = graph.iter().filter(|v| {
        let class = v["type"].as_str().unwrap_or_default();
        class.starts_with("security_")
    });
    Ok(json!({
        "bomFormat": "CycloneDX",
        "specVersion": version,
        "metadata": {
            "timestamp": creation["created"],
            "manufacturer": agent(&creation["createdBy"]),
            "component": product,
        },
        "components": components,
        "dependencies": dependencies,
        "compositions": compositions,
        "vulnerabilities": vulnerabilities.map(|v| &v["name"]).collect::<Vec<_>>(),
    }))
}
