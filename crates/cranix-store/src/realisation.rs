//! Realisations: the recorded mapping from a derivation output, named by
//! the derivation's hash modulo its outputs, to the store path a build
//! produced for it. Content-addressed derivations need them to find their
//! outputs; each is kept as a JSON file in `state/realisations` in the
//! format of Nix's `.doi` files, or in the `Realisations` table of Nix's
//! database for a store that has one.

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::signing::{PublicKey, Signer, SignerRef};
use cranix_core::{Derivation, DrvHash, Hash, StorePath};
use serde_json::{Map, Value, json};

use crate::{Result, Store};

/// One output of a derivation, keyed by the derivation's static output
/// hash: printed as `sha256:<base16>!<output>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DrvOutput {
    pub drv_hash: Hash,
    pub output: String,
}

impl DrvOutput {
    pub fn parse(s: &str) -> Result<DrvOutput> {
        let (h, output) = s
            .rsplit_once('!')
            .ok_or_else(|| format!("invalid derivation output id '{s}'"))?;
        let (algo, hex) = h
            .split_once(':')
            .ok_or_else(|| format!("invalid derivation output id '{s}'"))?;
        let algo = cranix_core::HashAlgo::parse(algo)
            .ok_or_else(|| format!("unknown hash algorithm in '{s}'"))?;
        Ok(DrvOutput {
            drv_hash: Hash::parse_bare(hex, algo)?,
            output: output.to_string(),
        })
    }
}

impl std::fmt::Display for DrvOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}!{}",
            self.drv_hash.algo,
            self.drv_hash.to_base16(),
            self.output
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Realisation {
    pub id: DrvOutput,
    pub out_path: StorePath,
    pub signatures: BTreeSet<String>,
    /// Realisations of inputs whose output paths `out_path` references.
    pub dependent_realisations: BTreeMap<DrvOutput, StorePath>,
}

impl Realisation {
    pub fn new(id: DrvOutput, out_path: StorePath) -> Realisation {
        Realisation {
            id,
            out_path,
            signatures: BTreeSet::new(),
            dependent_realisations: BTreeMap::new(),
        }
    }

    /// The JSON object Nix prints, with keys in its order.
    pub fn to_json(&self) -> Value {
        let deps: Map<String, Value> = self
            .dependent_realisations
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v.base_name())))
            .collect();
        json!({
            "dependentRealisations": deps,
            "id": self.id.to_string(),
            "outPath": self.out_path.base_name(),
            "signatures": self.signatures.iter().collect::<Vec<_>>(),
        })
    }

    pub fn from_json(v: &Value) -> Result<Realisation> {
        let field = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("realisation lacks '{k}'"))
        };
        let mut r = Realisation::new(
            DrvOutput::parse(field("id")?)?,
            StorePath::from_base_name(field("outPath")?)?,
        );
        for s in v
            .get("signatures")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            r.signatures.extend(s.as_str().map(String::from));
        }
        for (k, p) in v
            .get("dependentRealisations")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let p = p.as_str().ok_or("invalid dependent realisation")?;
            r.dependent_realisations
                .insert(DrvOutput::parse(k)?, StorePath::from_base_name(p)?);
        }
        Ok(r)
    }
}

impl Realisation {
    /// The text a signature of this realisation signs: its JSON without
    /// the signatures, as Nix's `Realisation::fingerprint`.
    pub fn fingerprint(&self) -> String {
        let mut v = self.to_json();
        v.as_object_mut().unwrap().remove("signatures");
        v.to_string()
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
        self.nix.register_realisation(&r)
    }

    /// The recorded realisations whose output is one of `paths`.
    pub fn realisations_of(&self, paths: &BTreeSet<StorePath>) -> Result<Vec<Realisation>> {
        self.nix.realisations_of(paths)
    }

    /// The realisation of `id`, if one is recorded and its path is valid.
    pub fn query_realisation(&self, id: &DrvOutput) -> Result<Option<Realisation>> {
        self.nix.query_realisation(id)
    }

    /// `hashDerivationModulo(drv, maskOutputs = false)` of the `.drv` file
    /// at `p`, the hash by which derivations refer to their inputs.
    pub fn drv_hash(&self, p: &StorePath) -> Result<DrvHash> {
        if let Some(h) = self.drv_hashes.lock().unwrap().get(p) {
            return Ok(h.clone());
        }
        let d = self.read_derivation(p)?;
        let h = d.hash_modulo(&self.dir, false, &mut |q| self.drv_hash(q))?;
        let mut cache = self.drv_hashes.lock().unwrap();
        // Bounded: a long-running daemon sees new derivations forever.
        if cache.len() >= DRV_HASH_CACHE {
            cache.clear();
        }
        cache.insert(p.clone(), h.clone());
        Ok(h)
    }

    /// The hash that names the realisations of `drv`'s outputs: its hash
    /// modulo with output paths masked.
    pub fn static_output_hash(&self, drv: &Derivation) -> Result<Hash> {
        Ok(drv
            .hash_modulo(&self.dir, true, &mut |q| self.drv_hash(q))?
            .hash)
    }

    /// The realisation of output `output` of the derivation at `drv_path`.
    pub fn query_output_realisation(
        &self,
        drv: &Derivation,
        output: &str,
    ) -> Result<Option<Realisation>> {
        let id = DrvOutput {
            drv_hash: self.static_output_hash(drv)?,
            output: output.to_string(),
        };
        self.query_realisation(&id)
    }

    /// The realisations of `roots` and, transitively, of their dependent
    /// realisations.
    pub fn realisation_closure(
        &self,
        roots: Vec<Realisation>,
    ) -> Result<BTreeMap<DrvOutput, StorePath>> {
        let mut seen = BTreeMap::new();
        let mut todo = roots;
        while let Some(r) = todo.pop() {
            if seen.insert(r.id.clone(), r.out_path.clone()).is_some() {
                continue;
            }
            for id in r.dependent_realisations.keys() {
                if !seen.contains_key(id)
                    && let Some(d) = self.query_realisation(id)?
                {
                    todo.push(d);
                }
            }
        }
        Ok(seen)
    }
}

/// The most `.drv` hashes a store keeps cached; enough for the closure of
/// a large build.
const DRV_HASH_CACHE: usize = 8192;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_matches_nix() {
        // As printed by `nix realisation info --json` for a CA derivation.
        let text = r#"{"dependentRealisations":{"sha256:3599f5ed4204c38c7ed1172c8bdc0469fa1a968be65bd320c928aaae6dfcfcba!out":"z8nj2n09pc9qy4nyhnznxvwjfmacbhsd-a"},"id":"sha256:06eafaed3d2c93f934e8008bc8f1fa6c7da31ce47a134f34950de6cc2c69dcf8!out","outPath":"i8kmnqh12ywrs4h8hh66lq954klihyqn-b","signatures":[]}"#;
        let r = Realisation::from_json(&serde_json::from_str(text).unwrap()).unwrap();
        assert_eq!(r.id.output, "out");
        assert_eq!(r.to_json().to_string(), text);
    }
}
