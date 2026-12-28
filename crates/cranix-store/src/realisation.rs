//! Realisations: the recorded mapping from a derivation output to the store
//! path a build produced for it. Content-addressed derivations need them to
//! find their outputs; each is kept in the `BuildTraceV3` table of Nix's
//! database, and travels as the JSON of Nix's `.doi` build trace files.
//!
//! As in Nix 2.35, the key of a realisation is the derivation, by its
//! resolved store path, plus the output name: `/nix/store/abc…-foo.drv^out`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use cranix_core::signing::{PublicKey, Signer, SignerRef};
use cranix_core::{Derivation, DrvHash, StoreDir, StorePath};
use serde_json::{Value, json};

use crate::{Result, Store};

/// One output of a derivation: the derivation's store path and the output
/// name. Printed as `<drv path>^<output>`, or as `<base name>^<output>`
/// without the store directory.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DrvOutput {
    pub drv_path: StorePath,
    pub output: String,
}

impl DrvOutput {
    pub fn new(drv_path: StorePath, output: impl Into<String>) -> DrvOutput {
        DrvOutput {
            drv_path,
            output: output.into(),
        }
    }

    /// Parses `<drv path>^<output>`, the store directory of the path being
    /// optional as in Nix's `DrvOutput::from_string`.
    pub fn parse(s: &str) -> Result<DrvOutput> {
        let (drv, output) = s
            .rsplit_once('^')
            .ok_or_else(|| format!("Invalid derivation output id '{s}': missing '^'"))?;
        let drv_path = match drv.rfind('/') {
            Some(i) => StorePath::from_base_name(&drv[i + 1..]),
            None => StorePath::from_base_name(drv),
        }
        .map_err(|_| format!("Invalid derivation output id '{s}'"))?;
        Ok(DrvOutput {
            drv_path,
            output: output.to_string(),
        })
    }
}

impl std::fmt::Display for DrvOutput {
    /// The form without the store directory, as Nix's `DrvOutput::to_string`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}^{}", self.drv_path.base_name(), self.output)
    }
}

/// The output path and the signatures of one realisation; the key is
/// elsewhere. Nix's `UnkeyedRealisation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnkeyedRealisation {
    pub out_path: StorePath,
    pub signatures: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Realisation {
    pub id: DrvOutput,
    pub out_path: StorePath,
    pub signatures: BTreeSet<String>,
}

impl Realisation {
    pub fn new(id: DrvOutput, out_path: StorePath) -> Realisation {
        Realisation {
            id,
            out_path,
            signatures: BTreeSet::new(),
        }
    }

    pub fn unkeyed(&self) -> UnkeyedRealisation {
        UnkeyedRealisation {
            out_path: self.out_path.clone(),
            signatures: self.signatures.clone(),
        }
    }

    /// The `value` of the JSON a build trace holds, with keys in Nix's
    /// order.
    pub fn value_json(&self) -> Value {
        json!({
            "outPath": self.out_path.base_name(),
            "signatures": self.signatures.iter().map(|s| signature_json(s)).collect::<Vec<_>>(),
        })
    }

    /// The JSON of Nix 2.35's `Realisation`: the key and the value.
    pub fn to_json(&self) -> Value {
        json!({ "key": self.id.json(), "value": self.value_json() })
    }

    /// Reads the JSON Nix writes, and the `{"id": …, "outPath": …}` of
    /// Nix 2.24 and 2.3x, whose dependent realisations no longer exist.
    pub fn from_json(v: &Value) -> Result<Realisation> {
        let field = |v: &Value, k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("realisation lacks '{k}'"))
                .map(String::from)
        };
        let (key, value) = match (v.get("key"), v.get("value")) {
            (Some(key), Some(value)) => (key.clone(), value.clone()),
            _ => (v.clone(), v.clone()),
        };
        let id = match key.get("drvPath") {
            Some(_) => DrvOutput::new(
                StorePath::from_base_name(&field(&key, "drvPath")?)?,
                field(&key, "outputName")?,
            ),
            // The old form: the hash modulo and the output name.
            None => DrvOutput::from_legacy(&field(&key, "id")?)?,
        };
        let mut r = Realisation::new(id, StorePath::from_base_name(&field(&value, "outPath")?)?);
        for s in value
            .get("signatures")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            r.signatures.extend(signature_from_json(s)?);
        }
        Ok(r)
    }

    /// The text a signature of this realisation signs, as Nix's
    /// `Realisation::fingerprint`: the `value` of its JSON without the
    /// signatures, under its key.
    pub fn fingerprint(&self) -> String {
        let mut value = self.value_json();
        value.as_object_mut().unwrap().remove("signatures");
        json!({ "key": self.id.json(), "value": value }).to_string()
    }

    pub fn sign(&mut self, key: &dyn Signer) -> Result<()> {
        let sig = key.sign_data("realisation", &[self.fingerprint().as_bytes()])?;
        self.signatures.extend(sig);
        Ok(())
    }

    /// Whether one of the signatures is by one of `keys`.
    pub fn is_signed_by(&self, keys: &[PublicKey]) -> bool {
        cranix_core::signing::verify_any(keys, self.fingerprint().as_bytes(), &self.signatures)
    }
}

impl DrvOutput {
    /// The key of Nix 2.35's JSON.
    pub fn json(&self) -> Value {
        json!({ "drvPath": self.drv_path.base_name(), "outputName": self.output })
    }

    /// The key Nix before 2.35 wrote, `sha256:<base16>!<output>`: a
    /// realisation of a derivation that was not resolved yet.
    fn from_legacy(s: &str) -> Result<DrvOutput> {
        let output = s
            .rsplit_once('!')
            .map(|(_, o)| o.to_string())
            .ok_or_else(|| format!("invalid derivation output id '{s}'"))?;
        Ok(DrvOutput {
            drv_path: StorePath::from_base_name("00000000000000000000000000000000-unknown.drv")
                .map_err(|e| e.to_string())?,
            output,
        })
    }
}

impl UnkeyedRealisation {
    /// The JSON of Nix 2.35's `UnkeyedRealisation`.
    pub fn to_json(&self) -> Value {
        json!({
            "outPath": self.out_path.base_name(),
            "signatures": self.signatures.iter().map(|s| signature_json(s)).collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Result<UnkeyedRealisation> {
        let out = v
            .get("outPath")
            .and_then(Value::as_str)
            .ok_or("realisation lacks 'outPath'")?;
        let mut r = UnkeyedRealisation {
            out_path: StorePath::from_base_name(out)?,
            signatures: BTreeSet::new(),
        };
        for s in v
            .get("signatures")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            r.signatures.extend(signature_from_json(s)?);
        }
        Ok(r)
    }
}

/// A signature as Nix 2.35 prints it in JSON: its key name and the base64
/// of its bytes.
fn signature_json(sig: &str) -> Value {
    match sig.split_once(':') {
        Some((key, sig)) => json!({ "keyName": key, "sig": sig }),
        None => Value::String(sig.into()),
    }
}

/// A signature in either JSON form: the object of Nix 2.35, or the string
/// `<key name>:<base64>` of the versions before it.
fn signature_from_json(v: &Value) -> Result<Option<String>> {
    if let Some(s) = v.as_str() {
        return Ok(Some(s.to_string()));
    }
    let (Some(k), Some(s)) = (
        v.get("keyName").and_then(Value::as_str),
        v.get("sig").and_then(Value::as_str),
    ) else {
        return Ok(None);
    };
    Ok(Some(format!("{k}:{s}")))
}

impl Store {
    /// Whether `r` carries a signature by one of the store's
    /// `trusted-public-keys`.
    pub fn realisation_is_trusted(&self, r: &Realisation) -> bool {
        r.is_signed_by(self.substituters().keys())
    }

    /// Signs realisations registered from now on with `keys`.
    pub fn set_signing_keys(&mut self, keys: Vec<SignerRef>) {
        self.signing_keys = crate::SigningKeys(keys);
    }

    /// Records `r`, signed with the store's signing keys.
    pub fn register_realisation(&self, r: &Realisation) -> Result<()> {
        let mut r = r.clone();
        for k in &self.signing_keys.0 {
            r.sign(k.as_ref())?;
        }
        self.nix().register_realisation(&r)
    }

    /// The recorded realisations whose output is one of `paths`.
    pub fn realisations_of(&self, paths: &BTreeSet<StorePath>) -> Result<Vec<Realisation>> {
        self.nix().realisations_of(paths)
    }

    /// The realisation of `id`, if one is recorded.
    pub fn query_realisation(&self, id: &DrvOutput) -> Result<Option<Realisation>> {
        self.nix().query_realisation(id)
    }

    /// `hashDerivationModulo(drv, maskOutputs = false)` of the `.drv` file
    /// at `p`, the hash by which derivations refer to their inputs. The
    /// inputs are walked without recursion: a client chooses how deep they
    /// go.
    pub fn drv_hash(&self, p: &StorePath) -> Result<DrvHash> {
        if let Some(h) = self.cached_drv_hash(p) {
            return Ok(h);
        }
        let mut done: HashMap<StorePath, DrvHash> = HashMap::new();
        // Derivations whose inputs are being hashed, all of them on the
        // stack.
        let mut open: HashMap<StorePath, Derivation> = HashMap::new();
        let mut stack = vec![p.clone()];
        while let Some(q) = stack.last().cloned() {
            if done.contains_key(&q) {
                stack.pop();
                continue;
            }
            if let Some(h) = self.cached_drv_hash(&q) {
                done.insert(q, h);
                continue;
            }
            if !open.contains_key(&q) {
                open.insert(q.clone(), self.read_derivation(&q)?);
            }
            let d = &open[&q];
            // The hash of these does not depend on their inputs.
            if !d.is_fixed_output() && !d.is_impure() {
                let before = stack.len();
                for i in d.input_drvs.keys().filter(|i| !done.contains_key(i)) {
                    if open.contains_key(i) {
                        return Err(format!(
                            "derivation '{}' depends on itself",
                            self.dir.print(i)
                        ));
                    }
                    stack.push(i.clone());
                }
                if stack.len() > before {
                    continue;
                }
            }
            let h = d.hash_modulo(&self.dir, false, &mut |i| {
                done.get(i)
                    .cloned()
                    .ok_or_else(|| format!("derivation '{}' has no hash", self.dir.print(i)))
            })?;
            let mut cache = self.drv_hashes.lock().unwrap();
            // Bounded: a long-running daemon sees new derivations forever.
            if cache.len() >= DRV_HASH_CACHE {
                cache.clear();
            }
            cache.insert((self.dir.clone(), q.clone()), h.clone());
            drop(cache);
            open.remove(&q);
            done.insert(q, h);
        }
        done.remove(p)
            .ok_or_else(|| format!("derivation '{}' has no hash", self.dir.print(p)))
    }

    fn cached_drv_hash(&self, p: &StorePath) -> Option<DrvHash> {
        let key = (self.dir.clone(), p.clone());
        self.drv_hashes.lock().unwrap().get(&key).cloned()
    }

    /// The hash that named the realisations of `drv`'s outputs before Nix
    /// 2.35: its hash modulo with output paths masked.
    pub fn static_output_hash(&self, drv: &Derivation) -> Result<cranix_core::Hash> {
        Ok(drv
            .hash_modulo(&self.dir, true, &mut |q| self.drv_hash(q))?
            .hash)
    }

    /// The hash modulo of the derivation at `drv_path`, by which build
    /// trace entries of Nix before 2.35 key its outputs.
    pub fn input_output_hash(&self, drv_path: &StorePath) -> Result<cranix_core::Hash> {
        Ok(self.drv_hash(drv_path)?.hash.clone())
    }

    /// The key of the realisation of output `output` of the derivation at
    /// `drv_path`.
    pub fn output_id(drv_path: &StorePath, output: &str) -> DrvOutput {
        DrvOutput::new(drv_path.clone(), output)
    }

    /// The realisation of output `output` of the derivation at `drv_path`.
    pub fn query_output_realisation(
        &self,
        drv_path: &StorePath,
        output: &str,
    ) -> Result<Option<Realisation>> {
        self.query_realisation(&DrvOutput::new(drv_path.clone(), output))
    }

    /// The path of output `output` of a derivation: its static path, or
    /// the one its realisation records.
    pub fn output_path(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        output: &str,
    ) -> Result<Option<StorePath>> {
        if let Some(p) = drv.outputs.get(output).and_then(|o| o.path.clone()) {
            return Ok(Some(p));
        }
        Ok(self
            .query_output_realisation(drv_path, output)?
            .map(|r| r.out_path))
    }

    /// The realisations of the given outputs of `drvs`, among those that
    /// hold a build trace entry: what `nix store build-trace info` prints.
    pub fn build_trace(
        &self,
        drvs: &BTreeMap<StorePath, BTreeSet<String>>,
    ) -> Result<Vec<Realisation>> {
        let mut out = BTreeMap::new();
        for (drv_path, outputs) in drvs {
            for output in outputs {
                if let Some(r) = self.query_output_realisation(drv_path, output)? {
                    out.insert(r.id.clone(), r);
                }
            }
        }
        Ok(out.into_values().collect())
    }

    /// The derivation at `drv_path` with its inputs resolved to the
    /// outputs they realise, which keys its build trace entries: Nix's
    /// `deepQueryPartialDerivationOutput` and `tryResolve`.
    pub fn resolved_derivation(&self, drv_path: &StorePath) -> Result<(Derivation, StorePath)> {
        if let Some(h) = self.resolved.lock().unwrap().get(drv_path) {
            return Ok(h.clone());
        }
        let drv = self.read_derivation(drv_path)?;
        let mut resolved = drv.clone();
        if !drv.input_drvs.is_empty() {
            let mut inputs = BTreeMap::new();
            for (d, outs) in &drv.input_drvs {
                let (rd, rd_path) = self.resolved_derivation(d)?;
                for o in outs {
                    let p = self.output_path(&rd_path, &rd, o)?.ok_or_else(|| {
                        format!(
                            "cannot operate on output '{o}' of the unbuilt derivation '{}'",
                            self.dir.print(d)
                        )
                    })?;
                    inputs.insert((d.clone(), o.clone()), p);
                }
            }
            resolved = drv.resolve(&self.dir, &inputs)?;
        }
        let text = resolved.to_aterm(&self.dir);
        let p = self.dir.make_text_path(
            &format!("{}.drv", resolved.name),
            &cranix_core::Hash::sha256(text.as_bytes()),
            &resolved.references(),
        )?;
        let mut cache = self.resolved.lock().unwrap();
        if cache.len() >= DRV_HASH_CACHE {
            cache.clear();
        }
        cache.insert(drv_path.clone(), (resolved.clone(), p.clone()));
        Ok((resolved, p))
    }

    /// The store path of derivation `drv_path` once its inputs are
    /// resolved to the outputs they realise.
    pub fn resolved_path(&self, drv_path: &StorePath) -> Result<StorePath> {
        self.resolved_derivation(drv_path).map(|(_, p)| p)
    }

    /// Records the resolved form of derivation `drv_path` in the store, as
    /// Nix does while it builds: the build trace entries name that path.
    /// Returns its path; a derivation that cannot be resolved stays itself,
    /// and so does one whose output paths follow from its inputs: the
    /// resolved form would have other ones than it says. `fixed` is whether
    /// fixed-output derivations are resolved, with `ca-derivations`.
    pub fn register_resolved(&self, drv_path: &StorePath, fixed: bool) -> Result<StorePath> {
        let drv = self.read_derivation(drv_path)?;
        self.register_resolved_of(drv_path, &drv, fixed)
    }

    /// [`Store::register_resolved`] for `drvs` and all derivations they are
    /// built from, as far as these are in the store. What cannot be resolved
    /// is left out.
    pub fn register_resolved_graph(&self, drvs: impl IntoIterator<Item = StorePath>, fixed: bool) {
        let mut todo: Vec<StorePath> = drvs.into_iter().collect();
        let mut seen: HashSet<StorePath> = todo.iter().cloned().collect();
        while let Some(p) = todo.pop() {
            let Ok(drv) = self.read_derivation(&p) else {
                continue;
            };
            let _ = self.register_resolved_of(&p, &drv, fixed);
            for i in drv.input_drvs.keys() {
                if !seen.contains(i) {
                    seen.insert(i.clone());
                    todo.push(i.clone());
                }
            }
        }
    }

    fn register_resolved_of(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        fixed: bool,
    ) -> Result<StorePath> {
        if !(drv.has_unknown_outputs() || fixed && drv.is_fixed_output()) {
            return Ok(drv_path.clone());
        }
        let (resolved, p) = match self.resolved_derivation(drv_path) {
            Ok(r) => r,
            Err(_) => return Ok(drv_path.clone()),
        };
        if self.is_valid(&p) && self.real_path(&p).exists() {
            return Ok(p);
        }
        let text = resolved.to_aterm(&self.dir);
        self.add_text(
            &format!("{}.drv", resolved.name),
            text.as_bytes(),
            &resolved.references(),
        )
    }
}

/// The most `.drv` hashes a store keeps cached; enough for the closure of
/// a large build.
const DRV_HASH_CACHE: usize = 8192;

/// `<drv path>^<output>`, with the store directory as `dir` prints it.
pub fn render(dir: &StoreDir, id: &DrvOutput) -> String {
    format!("{}^{}", dir.print(&id.drv_path), id.output)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRV: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv";
    const OUT: &str = "g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo";

    fn signature() -> String {
        format!("asdf:{}", "A".repeat(86) + "==")
    }

    fn r() -> Realisation {
        let mut r = Realisation::new(
            DrvOutput::new(StorePath::from_base_name(DRV).unwrap(), "baz"),
            StorePath::from_base_name(OUT).unwrap(),
        );
        r.signatures.insert(signature());
        r
    }

    #[test]
    fn json_matches_nix_2_35() {
        // The characterisation data of Nix's own worker protocol tests.
        let text = format!(
            r#"{{"key":{{"drvPath":"{DRV}","outputName":"baz"}},"value":{{"outPath":"{OUT}","signatures":[{{"keyName":"asdf","sig":"{}"}}]}}}}"#,
            "A".repeat(86) + "=="
        );
        let v: Value = serde_json::from_str(&text).unwrap();
        let r = Realisation::from_json(&v).unwrap();
        assert_eq!(
            r.id,
            DrvOutput::new(StorePath::from_base_name(DRV).unwrap(), "baz")
        );
        assert_eq!(r.to_json(), v);
        // Nix hashes the JSON with its keys in this order.
        assert_eq!(
            r.fingerprint(),
            format!(
                r#"{{"key":{{"drvPath":"{DRV}","outputName":"baz"}},"value":{{"outPath":"{OUT}"}}}}"#
            )
        );
    }

    #[test]
    fn old_json_is_read() {
        // What Nix 2.24 wrote, dependent realisations and string signatures.
        let text = r#"{"dependentRealisations":{"sha256:3599f5ed4204c38c7ed1172c8bdc0469fa1a968be65bd320c928aaae6dfcfcba!dev":"z8nj2n09pc9qy4nyhnznxvwjfmacbhsd-a"},"id":"sha256:15e3c560894cbb27085cf65b5a2ecb18488c999497f4531b6907a7581ce6d527!baz","outPath":"g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo","signatures":["asdf:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="]}"#;
        let v: Value = serde_json::from_str(text).unwrap();
        let r = Realisation::from_json(&v).unwrap();
        assert_eq!(r.id.output, "baz");
        assert_eq!(r.out_path.base_name(), OUT);
        // Rewritten in the 2.35 form, which wraps the same strings.
        assert_eq!(r.signatures, [signature()].into());
        assert_eq!(r.value_json()["signatures"][0]["keyName"], "asdf");
    }

    #[test]
    fn ids_print_with_and_without_the_store_dir() {
        let id = DrvOutput::parse(&format!("/nix/store/{DRV}^out")).unwrap();
        assert_eq!(id.to_string(), format!("{DRV}^out"));
        let dir = StoreDir::new("/private/store");
        assert_eq!(render(&dir, &id), format!("/private/store/{DRV}^out"));
        assert!(DrvOutput::parse("sha256:15e3!out").is_err());
        assert!(DrvOutput::parse("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo.drv").is_err());
    }

    #[test]
    fn value_json_is_the_unkeyed_form() {
        let r = r();
        assert_eq!(r.value_json(), r.unkeyed().to_json());
        assert_eq!(
            UnkeyedRealisation::from_json(&r.value_json()).unwrap(),
            r.unkeyed()
        );
    }
}
