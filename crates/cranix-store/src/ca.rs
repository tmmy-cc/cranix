//! Building content-addressed floating, impure and deferred derivations:
//! resolving their inputs, moving outputs from scratch paths to their
//! content-addressed paths, and recording realisations.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::store_path::output_path_name;
use cranix_core::{Derivation, FileIngestion, StorePath, nar};

use crate::activity::{Act, act};
use crate::build::{BuildOptions, Built};
use crate::output_checks::OutputChecks;
use crate::realisation::{DrvOutput, Realisation};
use crate::wanted::Wanted;
use crate::{PathInfo, Result, Store, canonicalise, fsutil, refs};

/// Fails unless the output at `real`, whose contents are hashed as those of
/// a single file, is one. What a link names can change after the hash is
/// taken.
pub(crate) fn check_flat_output(real: &Path, path: &str) -> Result<()> {
    let md = fs::symlink_metadata(real).map_err(|e| e.to_string())?;
    if !md.is_file() || md.permissions().mode() & 0o100 != 0 {
        return Err(format!(
            "output path '{path}' should be a non-executable regular file since recursive hashing is not enabled (one of outputHashMode={{flat,text}} is true)"
        ));
    }
    Ok(())
}

impl Store {
    /// The path an output with an unknown final path is built at, the same
    /// as Nix's so that builds see identical strings.
    pub(crate) fn scratch_path(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        output: &str,
    ) -> Result<StorePath> {
        let ty = format!("rewrite:{}:name:{output}", drv_path.base_name());
        self.dir.make_store_path(
            &ty,
            &Hash::from_bytes(HashAlgo::Sha256, &[0; 32]),
            &output_path_name(&drv.name, output),
        )
    }

    /// The path a build uses in place of the valid output `path`, the same
    /// as Nix's.
    pub(crate) fn fallback_path(
        &self,
        drv_path: &StorePath,
        path: &StorePath,
    ) -> Result<StorePath> {
        self.dir.make_store_path(
            &format!("rewrite:{}:{}", drv_path.base_name(), path.base_name()),
            &Hash::from_bytes(HashAlgo::Sha256, &[0; 32]),
            path.name(),
        )
    }

    /// The output paths of `drv`: static ones, or those of its realisations.
    pub fn output_paths(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
    ) -> Result<BTreeMap<String, StorePath>> {
        self.wanted_paths(drv_path, drv, &Wanted::all(std::slice::from_ref(drv_path)))
    }

    /// The paths of the outputs `wanted` of `drv`.
    pub(crate) fn wanted_paths(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        wanted: &Wanted,
    ) -> Result<BTreeMap<String, StorePath>> {
        let mut out = BTreeMap::new();
        for name in wanted.of(drv_path, drv) {
            let p = match &drv.outputs[name].path {
                Some(p) => p.clone(),
                None => match self.query_output_realisation(drv_path, name)? {
                    Some(r) => r.out_path,
                    None => {
                        return Err(format!(
                            "output '{name}' of '{}' is not realised",
                            self.dir.print(drv_path)
                        ));
                    }
                },
            };
            out.insert(name.clone(), p);
        }
        Ok(out)
    }

    /// Builds the resolved form of `drv` (unless its outputs are already
    /// known) and records realisations of `drv`'s own outputs. Reports the
    /// resolution like Nix, and the build only if a builder runs.
    pub(crate) fn build_resolved(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        all: &HashMap<StorePath, Derivation>,
        opts: &BuildOptions,
        built: &Built,
    ) -> Result<BTreeMap<String, StorePath>> {
        let mut input_paths = BTreeMap::new();
        for (d, outs) in &drv.input_drvs {
            let dd = match all.get(d) {
                Some(dd) => dd.clone(),
                None => self.read_derivation(d)?,
            };
            if dd.is_impure() && !drv.is_impure() {
                return Err(self.depends_on_impure(drv_path, d));
            }
            let done = built.lock().unwrap().get(d).cloned();
            for o in outs {
                let p = match (
                    done.as_ref().and_then(|m| m.get(o)),
                    &dd.outputs.get(o).and_then(|x| x.path.clone()),
                ) {
                    (Some(p), _) | (None, Some(p)) => p.clone(),
                    (None, None) => match self.query_output_realisation(d, o)? {
                        Some(r) => r.out_path,
                        None => {
                            return Err(format!(
                                "output '{o}' of input '{}' is not realised",
                                self.dir.print(d)
                            ));
                        }
                    },
                };
                input_paths.insert((d.clone(), o.clone()), p);
            }
        }

        let resolved = drv.resolve(&self.dir, &input_paths)?;
        let text = resolved.to_aterm(&self.dir);
        let resolved_path = self.add_text(
            &format!("{}.drv", drv.name),
            text.as_bytes(),
            &resolved.references(),
        )?;
        let (from, to) = (self.dir.print(drv_path), self.dir.print(&resolved_path));
        let _waiting = Act::start(
            opts.logger.as_ref(),
            act::BUILD_WAITING,
            &format!("resolved derivation: '{from}' -> '{to}'"),
            &[from.as_str().into(), to.as_str().into()],
            0,
        );
        // The resolved derivation is valid before the build registers its
        // outputs, as in Nix.
        if !drv.is_impure() && !self.is_valid(&resolved_path) {
            self.add_text(
                &format!("{}.drv", resolved.name),
                text.as_bytes(),
                &resolved.references(),
            )?;
        }
        let outputs = if self.missing_outputs(&resolved_path, &resolved)? {
            self.build_derivation(&resolved_path, &resolved, all, opts)?
        } else {
            self.output_paths(&resolved_path, &resolved)?
        };

        // As Nix's `tryResolve`, which this is the goal of: the derivation
        // is registered with its outputs, and its realisations key by the
        // path of its resolved form.
        if !drv.is_impure() {
            if !self.is_valid(&resolved_path) {
                self.add_text(
                    &format!("{}.drv", resolved.name),
                    text.as_bytes(),
                    &resolved.references(),
                )?;
            }
            for (name, p) in &outputs {
                let r = Realisation::new(
                    DrvOutput::new(resolved_path.clone(), name.clone()),
                    p.clone(),
                );
                self.register_realisation(&r)?;
            }
        }
        Ok(outputs)
    }

    /// Registers outputs built at scratch paths under their
    /// content-addressed paths. References to the scratch paths of this
    /// derivation's outputs are rewritten to the final paths, in dependency
    /// order so each output's hash already covers the final paths of the
    /// outputs it refers to; self-references are hashed as zeros.
    pub(crate) fn register_floating(
        &self,
        drv_path: &StorePath,
        drv: &Derivation,
        outputs: &[(&String, StorePath)],
        candidates: &BTreeSet<StorePath>,
    ) -> Result<BTreeMap<String, StorePath>> {
        let checks = OutputChecks::of(&self.dir.print(drv_path), drv)?;
        let mut refs_of: BTreeMap<String, BTreeSet<StorePath>> = BTreeMap::new();
        for (name, scratch) in outputs {
            let real = self.real_path(scratch);
            if real.symlink_metadata().is_err() {
                return Err(format!(
                    "builder for '{}' failed to produce output path for output '{name}' at \"{}\"",
                    self.dir.print(drv_path),
                    self.dir.print(scratch)
                ));
            }
            canonicalise(&real)?;
            let found = match checks.discards(name) {
                true => BTreeSet::new(),
                false => refs::scan_path(&real, candidates)
                    .map_err(|e| format!("scanning references: {e}"))?,
            };
            refs_of.insert((*name).clone(), found);
        }
        let scratch_of: BTreeMap<&str, &StorePath> =
            outputs.iter().map(|(n, p)| (n.as_str(), p)).collect();
        let order = topo_order(&refs_of, &scratch_of).map_err(|cycle| {
            format!(
                "cycle detected in the references of '{}' from output '{cycle}'",
                self.dir.print(drv_path)
            )
        })?;

        let mut rewrites: BTreeMap<String, String> = BTreeMap::new();
        let mut result = BTreeMap::new();
        for name in order {
            let scratch = scratch_of[name.as_str()];
            let real = self.real_path(scratch);
            let (method, algo) = drv.outputs[&name]
                .method_algo()
                .ok_or_else(|| format!("output '{name}' has an invalid hash algorithm"))?;
            if method.ingestion() == FileIngestion::Flat {
                check_flat_output(&real, &self.dir.print(scratch))?;
            }
            if !rewrites.is_empty() {
                self.rewrite_path(&real, &rewrites)?;
            }
            let old = scratch.hash_part().to_string();
            let hash = hash_modulo(&real, method.ingestion(), algo, &old)?;
            let mut self_ref = false;
            let mut others = BTreeSet::new();
            for r in &refs_of[&name] {
                if r == scratch {
                    self_ref = true;
                } else if let Some(h) = rewrites.get(r.hash_part()) {
                    others.insert(StorePath::from_base_name(&format!("{h}-{}", r.name()))?);
                } else {
                    others.insert(r.clone());
                }
            }
            let path_name = output_path_name(&drv.name, &name);
            let fin = method
                .make_path(&self.dir, &hash, &path_name, &others, self_ref)
                .map_err(|e| format!("output '{name}' of '{}': {e}", self.dir.print(drv_path)))?;
            // The final path is written like any other object: nobody may
            // replace it while this moves the output there and registers it.
            let _final_lock = if &fin != scratch {
                Some(crate::lock_for_writing(&self.real_path(&fin))?)
            } else {
                None
            };
            if &fin != scratch {
                if self_ref || checks.discards(&name) {
                    self.rewrite_path(&real, &[(old.clone(), fin.hash_part().to_string())].into())?;
                }
                let dest = self.real_path(&fin);
                self.add_temp_root(&fin)?;
                if self.is_valid(&fin) {
                    fsutil::remove_all(&real)?;
                } else {
                    fsutil::remove_all(&dest)?;
                    // macOS only renames directories whose `..` entry it may update.
                    if real.is_dir() && !real.is_symlink() {
                        fs::set_permissions(&real, fs::Permissions::from_mode(0o755))
                            .map_err(|e| e.to_string())?;
                    }
                    fs::rename(&real, &dest)
                        .map_err(|e| format!("moving output to '{}': {e}", dest.display()))?;
                }
            }
            rewrites.insert(old, fin.hash_part().to_string());
            result.insert(name.clone(), fin.clone());
            let paths = result.iter().map(|(n, p)| (n.as_str(), p)).collect();
            let known = self.query_info(&fin)?;
            let is_new = known.is_none();
            let info = if let Some(info) = known {
                info
            } else {
                let dest = self.real_path(&fin);
                canonicalise(&dest)?;
                let (nar_hash, nar_size) = Store::nar_hash(&dest)?;
                let mut references = others;
                if self_ref {
                    references.insert(fin.clone());
                }
                let ca = Some(method.content_address(&hash));
                PathInfo {
                    path: fin.clone(),
                    nar_hash,
                    nar_size,
                    references,
                    deriver: Some(drv_path.clone()),
                    ca,
                }
            };
            // The outputs it refers to are registered by now.
            let infos = [(name.as_str(), &info)].into();
            self.check_output(drv_path, drv, &checks, &name, &infos, &paths)?;
            if is_new {
                self.register_built(&info)?;
            } else {
                self.nix().mark_ultimate(&fin)?;
            }
        }
        Ok(result)
    }

    /// Rewrites the closure of `roots` to content-addressed form, as
    /// `nix store make-content-addressed` does: each path, after the paths
    /// it refers to, with its references and its own hash part replaced,
    /// is stored again under the path its NAR contents determine. Returns
    /// the old and the new path of every path of the closure.
    pub fn make_content_addressed(
        &self,
        roots: &BTreeSet<StorePath>,
        mut progress: impl FnMut(&StorePath, Option<&StorePath>),
    ) -> Result<BTreeMap<StorePath, StorePath>> {
        let closure = self.closure(roots.iter().cloned())?;
        let mut rewrites: BTreeMap<String, String> = BTreeMap::new();
        let mut done: BTreeMap<StorePath, StorePath> = BTreeMap::new();
        for old in self.topo_sort(&closure)? {
            let info = self
                .query_info(&old)?
                .ok_or_else(|| format!("path '{}' is not valid", self.dir.print(&old)))?;
            let tmp = self
                .real_path(&old)
                .with_extension(format!("ca-{}", std::process::id()));
            fsutil::remove_all(&tmp)?;
            let result = (|| -> Result<StorePath> {
                let how = fsutil::CopyAs {
                    nar: true,
                    sealed: false,
                };
                fsutil::copy_tree(&self.real_path(&old), &tmp, &mut None, how)?;
                let mine: BTreeMap<String, String> = info
                    .references
                    .iter()
                    .filter_map(|r| {
                        done.get(r)
                            .filter(|n| *n != r)
                            .map(|n| (self.dir.print(r), self.dir.print(n)))
                    })
                    .collect();
                // The recorded outputs of an input-addressed derivation
                // would be wrong once its inputs change.
                if old.name().ends_with(".drv")
                    && !mine.is_empty()
                    && let Ok(drv) = self.read_derivation(&old)
                    && let Some((name, _)) = drv.outputs.iter().find(|(_, o)| {
                        o.kind() == cranix_core::derivation::OutputKind::InputAddressed
                    })
                {
                    return Err(format!(
                        "derivation '{}' has an input-addressed output '{name}' that would no longer match its inputs",
                        self.dir.print(&old)
                    ));
                }
                if !mine.is_empty() {
                    self.rewrite_path(&tmp, &mine)?;
                }
                let hash = hash_modulo(
                    &tmp,
                    FileIngestion::Recursive,
                    HashAlgo::Sha256,
                    old.hash_part(),
                )?;
                let mut self_ref = false;
                let mut others = BTreeSet::new();
                for r in &info.references {
                    if *r == old {
                        self_ref = true;
                    } else if let Some(h) = rewrites.get(r.hash_part()) {
                        others.insert(StorePath::from_base_name(&format!("{h}-{}", r.name()))?);
                    } else {
                        others.insert(r.clone());
                    }
                }
                let fin = cranix_core::derivation::CaMethod::Nar.make_path(
                    &self.dir,
                    &hash,
                    old.name(),
                    &others,
                    self_ref,
                )?;
                if self_ref {
                    self.rewrite_path(
                        &tmp,
                        &[(old.hash_part().to_string(), fin.hash_part().to_string())].into(),
                    )?;
                }
                let _lock = crate::lock_for_writing(&self.real_path(&fin))?;
                self.add_temp_root(&fin)?;
                if !self.is_valid(&fin) {
                    let dest = self.real_path(&fin);
                    fsutil::remove_all(&dest)?;
                    if tmp.is_dir() && !tmp.is_symlink() {
                        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
                            .map_err(|e| e.to_string())?;
                    }
                    fs::rename(&tmp, &dest)
                        .map_err(|e| format!("moving to '{}': {e}", dest.display()))?;
                    canonicalise(&dest)?;
                    let (nar_hash, nar_size) = Store::nar_hash(&dest)?;
                    let mut references = others;
                    if self_ref {
                        references.insert(fin.clone());
                    }
                    self.register(&PathInfo {
                        path: fin.clone(),
                        nar_hash,
                        nar_size,
                        references,
                        deriver: None,
                        ca: Some(cranix_core::derivation::CaMethod::Nar.content_address(&hash)),
                    })?;
                }
                Ok(fin)
            })();
            let _ = fsutil::remove_all(&tmp);
            let fin = result?;
            rewrites.insert(old.hash_part().to_string(), fin.hash_part().to_string());
            progress(&old, Some(&fin));
            done.insert(old, fin);
        }
        Ok(done)
    }

    /// Replaces the given equal-length strings throughout the file system
    /// object at `real` (contents, names and symlink targets).
    pub(crate) fn rewrite_path(
        &self,
        real: &Path,
        rewrites: &BTreeMap<String, String>,
    ) -> Result<()> {
        let tmp = real.with_extension(format!("rewrite-{}", std::process::id()));
        {
            let f =
                fs::File::create(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
            let mut w = RewritingWriter::new(rewrites, io::BufWriter::new(f));
            nar::dump(real, &mut w)
                .and_then(|_| w.finish())
                .map_err(|e| format!("rewriting '{}': {e}", real.display()))?;
        }
        fsutil::remove_all(real)?;
        let r = fs::File::open(&tmp)
            .and_then(|f| nar::restore(io::BufReader::new(f), real))
            .map_err(|e| format!("rewriting '{}': {e}", real.display()));
        let _ = fs::remove_file(&tmp);
        r?;
        canonicalise(real)
    }
}

/// Orders outputs so every output comes after the outputs it refers to.
/// Fails with an output on a reference cycle.
fn topo_order(
    refs: &BTreeMap<String, BTreeSet<StorePath>>,
    scratch: &BTreeMap<&str, &StorePath>,
) -> std::result::Result<Vec<String>, String> {
    fn visit(
        n: &str,
        refs: &BTreeMap<String, BTreeSet<StorePath>>,
        scratch: &BTreeMap<&str, &StorePath>,
        state: &mut BTreeMap<String, bool>,
        out: &mut Vec<String>,
    ) -> std::result::Result<(), String> {
        match state.get(n) {
            Some(true) => return Ok(()),
            Some(false) => return Err(n.to_string()),
            None => {}
        }
        state.insert(n.to_string(), false);
        for (m, p) in scratch {
            if *m != n && refs[n].contains(*p) {
                visit(m, refs, scratch, state, out)?;
            }
        }
        state.insert(n.to_string(), true);
        out.push(n.to_string());
        Ok(())
    }
    let mut state = BTreeMap::new();
    let mut out = Vec::new();
    for n in refs.keys() {
        visit(n, refs, scratch, &mut state, &mut out)?;
    }
    Ok(out)
}

/// The content hash of `real` with occurrences of `modulus` (the scratch
/// hash part) replaced by NUL bytes, so that it does not depend on where
/// the output was built. As in Nix 2.35 (`HashModuloSink`), the offsets
/// of the replaced occurrences follow as `|<offset>`, so that contents
/// that hold NUL bytes in place of a self-reference hash differently.
pub(crate) fn hash_modulo(
    real: &Path,
    method: FileIngestion,
    algo: HashAlgo,
    modulus: &str,
) -> Result<Hash> {
    let zeros = "\0".repeat(modulus.len());
    let rewrites = [(modulus.to_string(), zeros)].into();
    let mut w = RewritingWriter::new(&rewrites, HashSink::new(algo));
    let r = match method {
        FileIngestion::Recursive => nar::dump(real, &mut w),
        FileIngestion::Flat => fs::File::open(real).and_then(|f| {
            let mut f = io::BufReader::with_capacity(1 << 16, f);
            io::copy(&mut f, &mut w).map(drop)
        }),
        // As in Nix, Git hashes are taken without the modulus: outputs
        // hashed this way cannot refer to themselves.
        FileIngestion::Git => {
            return cranix_core::git::dump_hash(real, algo)
                .map(|r| r.1)
                .map_err(|e| format!("hashing '{}': {e}", real.display()));
        }
    };
    r.and_then(|_| w.flush_carry())
        .map_err(|e| format!("hashing '{}': {e}", real.display()))?;
    let RewritingWriter {
        mut inner, matches, ..
    } = w;
    for pos in matches {
        inner.hasher.update(format!("|{pos}").as_bytes());
    }
    Ok(inner.finish().0)
}

/// A writer that replaces equal-length strings in the stream, keeping back
/// enough bytes to catch matches split across writes.
struct RewritingWriter<'a, W: Write> {
    rewrites: &'a BTreeMap<String, String>,
    keep: usize,
    carry: Vec<u8>,
    /// The bytes passed on so far, and the stream offsets of the
    /// rewritten occurrences.
    pos: u64,
    matches: BTreeSet<u64>,
    inner: W,
}

impl<'a, W: Write> RewritingWriter<'a, W> {
    fn new(rewrites: &'a BTreeMap<String, String>, inner: W) -> Self {
        let keep = rewrites
            .keys()
            .map(String::len)
            .max()
            .unwrap_or(1)
            .saturating_sub(1);
        RewritingWriter {
            rewrites,
            keep,
            carry: Vec::new(),
            pos: 0,
            matches: BTreeSet::new(),
            inner,
        }
    }

    fn flush_carry(&mut self) -> io::Result<()> {
        let c = std::mem::take(&mut self.carry);
        self.pos += c.len() as u64;
        self.inner.write_all(&c)
    }

    fn finish(mut self) -> io::Result<()> {
        self.flush_carry()?;
        self.inner.flush()
    }
}

/// Replaces `from` by `to` in `buf`, adding the offsets of the matches
/// (shifted by `base`) to `matches`.
fn replace_all(buf: &mut [u8], from: &[u8], to: &[u8], base: u64, matches: &mut BTreeSet<u64>) {
    if from == to {
        return;
    }
    let mut i = 0;
    while i + from.len() <= buf.len() {
        if &buf[i..i + from.len()] == from {
            matches.insert(base + i as u64);
            buf[i..i + from.len()].copy_from_slice(to);
            i += from.len();
        } else {
            i += 1;
        }
    }
}

impl<W: Write> Write for RewritingWriter<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut buf = std::mem::take(&mut self.carry);
        buf.extend_from_slice(data);
        for (from, to) in self.rewrites {
            replace_all(
                &mut buf,
                from.as_bytes(),
                to.as_bytes(),
                self.pos,
                &mut self.matches,
            );
        }
        let emit = buf.len().saturating_sub(self.keep);
        self.pos += emit as u64;
        self.inner.write_all(&buf[..emit])?;
        self.carry = buf[emit..].to_vec();
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_across_writes() {
        let rewrites = [("abcd".to_string(), "wxyz".to_string())].into();
        let mut out = Vec::new();
        let mut w = RewritingWriter::new(&rewrites, &mut out);
        w.write_all(b"xxab").unwrap();
        w.write_all(b"cdyyabcd").unwrap();
        w.finish().unwrap();
        assert_eq!(out, b"xxwxyzyywxyz");
    }

    #[test]
    fn records_match_offsets() {
        let rewrites = [("abcd".to_string(), "\0\0\0\0".to_string())].into();
        let mut w = RewritingWriter::new(&rewrites, Vec::new());
        w.write_all(b"xxab").unwrap();
        w.write_all(b"cdyyabcd").unwrap();
        w.flush_carry().unwrap();
        assert_eq!(w.matches, [2, 8].into());
        assert_eq!(w.pos, 12);
    }

    #[test]
    fn self_reference_offsets_change_the_hash() {
        // Nix 2.35: a self-reference and NUL bytes in its place differ.
        let dir = std::env::temp_dir().join(format!("cranix-ca-modulo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = dir.join("a");
        let b = dir.join("b");
        std::fs::write(&a, b"ref abcd").unwrap();
        std::fs::write(&b, b"ref \0\0\0\0").unwrap();
        let ha = hash_modulo(&a, FileIngestion::Flat, HashAlgo::Sha256, "abcd").unwrap();
        let hb = hash_modulo(&b, FileIngestion::Flat, HashAlgo::Sha256, "abcd").unwrap();
        assert_ne!(ha, hb);
        let mut want = HashSink::new(HashAlgo::Sha256);
        want.hasher.update(b"ref \0\0\0\0|4");
        assert_eq!(ha, want.finish().0);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
