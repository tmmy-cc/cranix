//! The outputs a caller wants of derivations.

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::{Derivation, StoreDir, StorePath};

use crate::{Result, Store};

/// Derivations with the outputs wanted of them. `None` wants every output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted(BTreeMap<StorePath, Option<BTreeSet<String>>>);

impl Wanted {
    /// Every output of each of `drvs`.
    pub fn all(drvs: &[StorePath]) -> Wanted {
        Wanted(drvs.iter().map(|d| (d.clone(), None)).collect())
    }

    /// Wants `outputs` of `drv` too. Returns whether that is more than was
    /// wanted before.
    pub fn add(&mut self, drv: &StorePath, outputs: Option<&BTreeSet<String>>) -> bool {
        match (self.0.get_mut(drv), outputs) {
            (None, _) => {
                self.0.insert(drv.clone(), outputs.cloned());
                true
            }
            (Some(None), _) => false,
            (Some(all), None) => {
                *all = None;
                true
            }
            (Some(Some(had)), Some(new)) => {
                let n = had.len();
                had.extend(new.iter().cloned());
                had.len() > n
            }
        }
    }

    pub fn drvs(&self) -> impl Iterator<Item = &StorePath> {
        self.0.keys()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&StorePath, Option<&BTreeSet<String>>)> {
        self.0.iter().map(|(d, o)| (d, o.as_ref()))
    }

    pub fn wants(&self, drv: &StorePath, output: &str) -> bool {
        self.0
            .get(drv)
            .is_some_and(|o| o.as_ref().is_none_or(|o| o.contains(output)))
    }

    /// `drv` with the wanted outputs, as Nix writes it.
    pub fn show(&self, dir: &StoreDir, drv: &StorePath) -> String {
        let outputs = match self.0.get(drv) {
            Some(Some(names)) => names.iter().cloned().collect::<Vec<_>>().join(","),
            _ => "*".into(),
        };
        format!("{}^{outputs}", dir.print(drv))
    }

    /// The names of the outputs of `d`, at `drv`, that are wanted.
    pub(crate) fn of<'a>(
        &'a self,
        drv: &'a StorePath,
        d: &'a Derivation,
    ) -> impl Iterator<Item = &'a String> {
        d.outputs.keys().filter(move |n| self.wants(drv, n))
    }
}

/// Pairs of a derivation and the name of an output.
impl<'a> FromIterator<&'a (StorePath, String)> for Wanted {
    fn from_iter<I: IntoIterator<Item = &'a (StorePath, String)>>(i: I) -> Wanted {
        let mut w = Wanted::default();
        for (d, o) in i {
            w.add(d, Some(&BTreeSet::from([o.clone()])));
        }
        w
    }
}

impl Store {
    /// Fails if `d`, at `drv`, lacks an output that is wanted.
    pub fn check_wanted(&self, wanted: &Wanted, drv: &StorePath, d: &Derivation) -> Result<()> {
        let names = wanted.0.get(drv).and_then(|o| o.as_ref());
        match names
            .into_iter()
            .flatten()
            .find(|n| !d.outputs.contains_key(*n))
        {
            None => Ok(()),
            Some(n) => Err(format!(
                "derivation '{}' does not have wanted outputs '{n}'",
                self.dir.print(drv)
            )),
        }
    }
}
