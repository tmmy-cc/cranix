//! What realising a set of paths would do: which derivations it builds,
//! which paths it fetches from substituters and which it cannot obtain,
//! and Nix's summary of that (`printMissing`).

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::{NarInfo, StoreDir, StorePath};

use crate::Store;
use crate::build::{Substitution, malformed_attribute};
use crate::substitute::Closures;
use crate::wanted::Wanted;

/// The answer to a missing-paths query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Missing {
    pub build: BTreeSet<StorePath>,
    pub substitute: BTreeSet<StorePath>,
    pub unknown: BTreeSet<StorePath>,
    pub download_size: u64,
    pub nar_size: u64,
    /// The input derivations of those to build that were read for this.
    pub inputs: BTreeMap<StorePath, Vec<StorePath>>,
}

impl Missing {
    /// Adds the paths of a substitution plan and their sizes.
    pub fn add_plan(&mut self, plan: impl IntoIterator<Item = (StorePath, NarInfo)>) {
        for (p, ni) in plan {
            if self.substitute.insert(p) {
                self.download_size += ni.file_size.unwrap_or(0);
                self.nar_size += ni.nar_size;
            }
        }
    }

    /// Nix's summary, one entry per line. `build_order` lists the
    /// derivations to build with each after the ones it depends on.
    pub fn summary(&self, sd: &StoreDir, build_order: &[StorePath]) -> Vec<String> {
        let mut out = Vec::new();
        if !self.build.is_empty() {
            out.push(match self.build.len() {
                1 => "this derivation will be built:".to_string(),
                n => format!("these {n} derivations will be built:"),
            });
            out.extend(build_order.iter().map(|p| format!("  {}", sd.print(p))));
        }
        if !self.substitute.is_empty() {
            // The unit of each size follows the size (Nix 2.33).
            let sizes = format!(
                "({} download, {} unpacked)",
                cranix_core::units::human_size(self.download_size),
                cranix_core::units::human_size(self.nar_size)
            );
            out.push(match self.substitute.len() {
                1 => format!("this path will be fetched {sizes}:"),
                n => format!("these {n} paths will be fetched {sizes}:"),
            });
            let mut paths: Vec<String> = self.substitute.iter().map(|p| sd.print(p)).collect();
            paths.sort();
            out.extend(paths.into_iter().map(|p| format!("  {p}")));
        }
        if !self.unknown.is_empty() {
            out.push("don't know how to build these paths:".to_string());
            out.extend(self.unknown.iter().map(|p| format!("  {}", sd.print(p))));
        }
        out
    }
}

impl Store {
    /// What realising the outputs `wanted` and the paths `opaque` would do,
    /// substituting only when `substitute` is set.
    pub fn query_missing(
        &self,
        wanted: &Wanted,
        opaque: &[StorePath],
        substitute: Substitution,
    ) -> crate::Result<Missing> {
        let mut m = Missing::default();
        let mut closures = Closures::default();
        // Each request is looked at on its own, as in Nix: what one needs
        // may be in a cache while another needs a build of the derivation.
        let mut todo: Vec<(StorePath, Option<BTreeSet<String>>)> = wanted
            .iter()
            .map(|(d, outs)| (d.clone(), outs.cloned()))
            .collect();
        let mut seen: BTreeSet<_> = todo.iter().cloned().collect();
        let mut want_subst: Vec<StorePath> = opaque
            .iter()
            .filter(|p| !self.is_valid(p))
            .cloned()
            .collect();
        while let Some((p, outs)) = todo.pop() {
            let mut wanted = Wanted::default();
            wanted.add(&p, outs.as_ref());
            let Ok(d) = self.read_derivation(&p) else {
                // A missing derivation may itself come from a cache.
                want_subst.push(p);
                continue;
            };
            if !self.missing_wanted(&p, &d, &wanted).unwrap_or(true) {
                continue;
            }
            let static_outs: Option<Vec<StorePath>> = wanted
                .of(&p, &d)
                .map(|n| d.outputs[n].path.clone())
                .collect();
            if let Some(outs) = static_outs.filter(|_| substitute.of(&d))
                && let Some(plan) = self.extend_plan(&mut closures, &outs)
            {
                m.add_plan(plan);
                continue;
            }
            if !m.build.insert(p.clone()) {
                continue;
            }
            // Nix refuses these before it says what it will build.
            if let Some(e) = malformed_attribute(&self.dir, &self.dir.print(&p), &d) {
                return Err(e);
            }
            m.inputs.insert(p, d.input_drvs.keys().cloned().collect());
            for (i, outs) in &d.input_drvs {
                let request = (i.clone(), Some(outs.clone()));
                if seen.insert(request.clone()) {
                    todo.push(request);
                }
            }
            want_subst.extend(d.input_srcs.iter().filter(|q| !self.is_valid(q)).cloned());
        }
        for p in want_subst {
            let plan = (substitute != Substitution::Never)
                .then(|| self.extend_plan(&mut closures, std::slice::from_ref(&p)))
                .flatten();
            match plan {
                Some(plan) => m.add_plan(plan),
                None => {
                    m.unknown.insert(p);
                }
            }
        }
        Ok(m)
    }

    /// The derivations `m` builds, each after those among them it depends on.
    pub fn build_order(&self, m: &Missing) -> Vec<StorePath> {
        fn visit(
            s: &Store,
            p: &StorePath,
            m: &Missing,
            done: &mut BTreeSet<StorePath>,
            out: &mut Vec<StorePath>,
        ) {
            if !done.insert(p.clone()) {
                return;
            }
            // The answer of a daemon does not tell the inputs.
            let read: Vec<StorePath>;
            let inputs = match m.inputs.get(p) {
                Some(i) => i,
                None => {
                    read = (s.read_derivation(p))
                        .map(|d| d.input_drvs.into_keys().collect())
                        .unwrap_or_default();
                    &read
                }
            };
            for i in inputs.iter().filter(|i| m.build.contains(*i)) {
                visit(s, i, m, done, out);
            }
            out.push(p.clone());
        }
        let mut done = BTreeSet::new();
        let mut out = Vec::new();
        for p in &m.build {
            visit(self, p, m, &mut done, &mut out);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(sd: &StoreDir, s: &str) -> StorePath {
        sd.parse(&format!("/nix/store/{s}")).unwrap()
    }

    #[test]
    fn summary_matches_nix() {
        let sd = StoreDir::new("/nix/store");
        let a = sp(&sd, "00000000000000000000000000000000-a");
        let b = sp(&sd, "11111111111111111111111111111111-b.drv");
        let c = sp(&sd, "22222222222222222222222222222222-c.drv");
        let mut m = Missing::default();
        m.substitute.insert(a.clone());
        m.download_size = 5 * 1024 * 1024 / 2;
        m.nar_size = 10 * 1024 * 1024;
        assert_eq!(
            m.summary(&sd, &[]),
            [
                "this path will be fetched (2.5 MiB download, 10.0 MiB unpacked):",
                "  /nix/store/00000000000000000000000000000000-a",
            ]
        );
        m.build.extend([b.clone(), c.clone()]);
        m.unknown.insert(a.clone());
        assert_eq!(
            m.summary(&sd, &[c.clone(), b.clone()]),
            [
                "these 2 derivations will be built:",
                "  /nix/store/22222222222222222222222222222222-c.drv",
                "  /nix/store/11111111111111111111111111111111-b.drv",
                "this path will be fetched (2.5 MiB download, 10.0 MiB unpacked):",
                "  /nix/store/00000000000000000000000000000000-a",
                "don't know how to build these paths:",
                "  /nix/store/00000000000000000000000000000000-a",
            ]
        );
        m.build.remove(&b);
        m.substitute
            .insert(sp(&sd, "33333333333333333333333333333333-d"));
        let s = m.summary(&sd, &[c]);
        assert_eq!(s[0], "this derivation will be built:");
        assert_eq!(
            s[2],
            "these 2 paths will be fetched (2.5 MiB download, 10.0 MiB unpacked):"
        );
    }
}
