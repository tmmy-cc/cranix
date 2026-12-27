//! The limits a derivation sets on its outputs: what they may refer to and
//! how large they may be.

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::derivation::Derivation;
use cranix_core::store_path::StorePath;
use serde_json::Value;

use crate::{PathInfo, Result, Store};

/// The limits of one output. The references are store paths or names of
/// outputs.
#[derive(Default)]
struct Limits {
    max_size: Option<u64>,
    max_closure_size: Option<u64>,
    allowed_references: Option<BTreeSet<String>>,
    disallowed_references: BTreeSet<String>,
    allowed_requisites: Option<BTreeSet<String>>,
    disallowed_requisites: BTreeSet<String>,
    /// Whether an output is left out of its own closure.
    ignore_self: bool,
}

/// What a derivation says about its outputs.
#[derive(Default)]
pub(crate) struct OutputChecks {
    /// The limits of every output, from the environment.
    all: Option<Limits>,
    /// The limits by output, from the structured attribute `outputChecks`.
    by_output: BTreeMap<String, Limits>,
    /// The outputs whose references are dropped.
    discard_references: BTreeSet<String>,
}

/// The attributes that limit the outputs only without structured attributes.
pub(crate) const PLAIN_LIMITS: [&str; 6] = [
    "allowedReferences",
    "allowedRequisites",
    "disallowedRequisites",
    "disallowedReferences",
    "maxSize",
    "maxClosureSize",
];

fn kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// The error of Nix about a structured attribute that has not the type `want`.
pub(crate) fn wrong_type(v: &Value, want: &str) -> Option<String> {
    let got = kind(v);
    (got != want).then(|| {
        format!("Expected JSON value to be of type '{want}' but it is of type '{got}': {v}")
    })
}

/// The entries of an object, in the order in which Nix visits them.
fn entries(v: &Value) -> Result<BTreeMap<&str, &Value>> {
    match v.as_object() {
        Some(o) => Ok(o.iter().map(|(k, v)| (k.as_str(), v)).collect()),
        None => Err(wrong_type(v, "object").unwrap_or_default()),
    }
}

fn strings(v: &Value) -> Result<BTreeSet<String>> {
    if let Some(e) = wrong_type(v, "array") {
        return Err(e);
    }
    let items = v.as_array().into_iter().flatten();
    items
        .map(|i| match i.as_str() {
            Some(s) => Ok(s.to_string()),
            None => Err(wrong_type(i, "string").unwrap_or_default()),
        })
        .collect()
}

/// A size as Nix converts it: a fraction is cut off and a negative number
/// wraps around.
fn size(v: &Value) -> Result<u64> {
    v.as_u64()
        .or_else(|| v.as_i64().map(|n| n as u64))
        .or_else(|| v.as_f64().map(|n| n as u64))
        .ok_or_else(|| {
            format!(
                "[json.exception.type_error.302] type must be number, but is {}",
                kind(v)
            )
        })
}

impl OutputChecks {
    /// The checks of `drv`, or the error of Nix about a value of the wrong
    /// type.
    pub(crate) fn of(drv_path: &str, drv: &Derivation) -> Result<OutputChecks> {
        let Some(json) = drv.env.get("__json") else {
            let words = |name: &str| -> Option<BTreeSet<String>> {
                let value = drv.env.get(name)?;
                Some(value.split_whitespace().map(String::from).collect())
            };
            return Ok(OutputChecks {
                all: Some(Limits {
                    allowed_references: words("allowedReferences"),
                    disallowed_references: words("disallowedReferences").unwrap_or_default(),
                    allowed_requisites: words("allowedRequisites"),
                    disallowed_requisites: words("disallowedRequisites").unwrap_or_default(),
                    ignore_self: true,
                    ..Default::default()
                }),
                ..Default::default()
            });
        };
        let Ok(attrs) = serde_json::from_str::<Value>(json) else {
            return Ok(OutputChecks::default());
        };
        let context =
            |e: String| format!("… while parsing derivation '{drv_path}'\n\n       error: {e}");
        let context_of = |attr: &str, e: String| {
            format!(
                "… while parsing derivation '{drv_path}'\n\n       … while parsing attribute '{attr}'\n\n       error: {e}"
            )
        };
        let mut checks = OutputChecks::default();
        if let Some(v) = attrs.get("outputChecks") {
            for (output, v) in entries(v).map_err(context)? {
                let of = entries(v).map_err(context)?;
                let get = |name: &str| of.get(name).copied();
                let refs = |name: &str| {
                    let set = get(name).map(strings).transpose();
                    set.map_err(|e| context_of(&format!("outputChecks.\"{output}\".{name}"), e))
                };
                let limits = Limits {
                    max_size: get("maxSize").map(size).transpose()?,
                    max_closure_size: get("maxClosureSize").map(size).transpose()?,
                    allowed_references: refs("allowedReferences")?,
                    disallowed_references: refs("disallowedReferences")?.unwrap_or_default(),
                    allowed_requisites: refs("allowedRequisites")?,
                    disallowed_requisites: refs("disallowedRequisites")?.unwrap_or_default(),
                    ignore_self: false,
                };
                checks.by_output.insert(output.into(), limits);
            }
        }
        if let Some(v) = attrs.get("unsafeDiscardReferences") {
            let wrong = |e| context_of("unsafeDiscardReferences", e);
            for (output, v) in entries(v).map_err(wrong)? {
                match v {
                    Value::Bool(true) => {
                        checks.discard_references.insert(output.into());
                    }
                    Value::Bool(false) => {}
                    _ => return Err(wrong(wrong_type(v, "boolean").unwrap_or_default())),
                }
            }
        }
        for v in attrs
            .get("exportReferencesGraph")
            .and_then(|v| v.as_object())
            .into_iter()
            .flat_map(|o| o.values())
        {
            exported_paths(v).map_err(context)?;
        }
        Ok(checks)
    }

    /// Whether the references of `output` are dropped.
    pub(crate) fn discards(&self, output: &str) -> bool {
        self.discard_references.contains(output)
    }

    fn limits(&self, output: &str) -> Option<&Limits> {
        self.all.as_ref().or_else(|| self.by_output.get(output))
    }
}

/// The paths that an entry of `exportReferencesGraph` names: a string or
/// nested lists of them.
pub(crate) fn exported_paths(v: &Value) -> Result<BTreeSet<&str>> {
    match v {
        Value::String(s) => Ok([s.as_str()].into()),
        Value::Array(items) => {
            let mut all = BTreeSet::new();
            for i in items {
                all.extend(exported_paths(i)?);
            }
            Ok(all)
        }
        _ => Err("'exportReferencesGraph' value is not an array or a string".into()),
    }
}

impl Store {
    /// Fails if `output` exceeds what `checks` allow it. `infos` are the
    /// outputs that may not be registered yet, `paths` those whose paths are
    /// known.
    pub(crate) fn check_output(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        checks: &OutputChecks,
        output: &str,
        infos: &BTreeMap<&str, &PathInfo>,
        paths: &BTreeMap<&str, &StorePath>,
    ) -> Result<()> {
        let (Some(limits), Some(info)) = (checks.limits(output), infos.get(output)) else {
            return Ok(());
        };
        let path = self.dir.print(&info.path);
        if let Some(max) = limits.max_size
            && info.nar_size > max
        {
            return Err(format!(
                "path '{path}' is too large at {} bytes; limit is {max} bytes",
                info.nar_size
            ));
        }
        let closure = || -> Result<(BTreeSet<StorePath>, u64)> {
            let mut size = 0;
            let mut seen = BTreeSet::new();
            let mut left = vec![info.path.clone()];
            while let Some(p) = left.pop() {
                if !seen.insert(p.clone()) {
                    continue;
                }
                let registered;
                let info = match infos.values().find(|i| i.path == p) {
                    Some(i) => *i,
                    None => {
                        registered = self
                            .query_info(&p)?
                            .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(&p)))?;
                        &registered
                    }
                };
                size += info.nar_size;
                left.extend(info.references.iter().cloned());
            }
            Ok((seen, size))
        };
        if let Some(max) = limits.max_closure_size {
            let size = closure()?.1;
            if size > max {
                return Err(format!(
                    "closure of path '{path}' is too large at {size} bytes; limit is {max} bytes"
                ));
            }
        }
        let check = |named: &BTreeSet<String>, allowed: bool, recursive: bool| -> Result<()> {
            let mut spec = BTreeSet::new();
            for name in named {
                if let Ok(p) = self.dir.parse(name) {
                    spec.insert(p);
                } else if let Some(p) = paths.get(name.as_str()) {
                    spec.insert((*p).clone());
                } else if !drv.outputs.contains_key(name) {
                    let outputs: Vec<&str> = drv.outputs.keys().map(String::as_str).collect();
                    return Err(format!(
                        "derivation '{}' output check for '{output}' contains output name '{name}', but this is not a valid output of this derivation. (Valid outputs are [{}].)",
                        self.dir.print(drv_path),
                        outputs.join(", ")
                    ));
                }
            }
            let mut used = match recursive {
                true => closure()?.0,
                false => info.references.clone(),
            };
            if recursive && limits.ignore_self {
                used.remove(&info.path);
            }
            used.retain(|p| spec.contains(p) != allowed);
            if used.is_empty() {
                return Ok(());
            }
            let bad: String = used
                .iter()
                .map(|p| format!("\n  {}", self.dir.print(p)))
                .collect();
            Err(format!(
                "output '{path}' is not allowed to refer to the following paths:{bad}"
            ))
        };
        if let Some(refs) = &limits.allowed_references {
            check(refs, true, false)?;
        }
        if let Some(refs) = &limits.allowed_requisites {
            check(refs, true, true)?;
        }
        if !limits.disallowed_references.is_empty() {
            check(&limits.disallowed_references, false, false)?;
        }
        if !limits.disallowed_requisites.is_empty() {
            check(&limits.disallowed_requisites, false, true)?;
        }
        Ok(())
    }
}
