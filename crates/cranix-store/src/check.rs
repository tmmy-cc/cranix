//! Reproducibility checks: rebuilding a derivation whose outputs are
//! present and comparing the result with the registered outputs, as
//! `nix build --rebuild` does.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cranix_core::derivation::hash_placeholder;
use cranix_core::{Derivation, StoreDir, StorePath};

use crate::build::{Activity, BuildLog, BuildOptions, Unused};
use crate::nar_import::PathLock;
use crate::output_checks::OutputChecks;
use crate::sources::Origin;
use crate::wanted::Wanted;
use crate::{PathInfo, Result, Store, canonicalise, fsutil, refs, sandbox};

/// An output whose rebuild differs from the registered one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputDiff {
    pub output: String,
    pub path: StorePath,
    /// One line per differing file, relative to the output.
    pub differences: Vec<String>,
    /// Where the rebuilt output was kept (`<path>.check`) with
    /// `keep-failed`.
    pub kept: Option<PathBuf>,
}

impl OutputDiff {
    /// What Nix says of the difference.
    pub fn short_message(&self, dir: &StoreDir, drv: &StorePath) -> String {
        let mut msg = format!(
            "derivation '{}' may not be deterministic: output \"{}\" differs",
            dir.print(drv),
            dir.print(&self.path)
        );
        if self.kept.is_some() {
            msg.push_str(&format!(" from \"{}.check\"", dir.print(&self.path)));
        }
        msg
    }

    pub fn message(&self, dir: &StoreDir, drv: &StorePath) -> String {
        let mut msg = format!(
            "output '{}' of '{}' differs from its rebuild:",
            dir.print(&self.path),
            dir.print(drv)
        );
        for line in &self.differences {
            msg.push_str("\n  ");
            msg.push_str(line);
        }
        if let Some(k) = &self.kept {
            msg.push_str(&format!("\nthe rebuild is kept at '{}'", k.display()));
        }
        msg
    }
}

impl Store {
    /// Rebuilds `drv_path`, whose outputs must all be valid, and compares
    /// each rebuilt output with the registered one, which stays as it is.
    /// Returns the outputs that differ.
    pub fn check_derivation(
        &self,
        drv_path: &StorePath,
        opts: &BuildOptions,
    ) -> Result<Vec<OutputDiff>> {
        crate::cancel::until_stopped(opts, &|| (), |opts| self.check_with(drv_path, opts, false))
    }

    /// Rebuilds `drv_path` and puts its outputs in the place of those whose
    /// contents no longer have their hash.
    pub(crate) fn rebuild_damaged(&self, drv_path: &StorePath, opts: &BuildOptions) -> Result<()> {
        let opts = &crate::repair::careful(opts);
        // It is read before its inputs are known.
        self.check_intact(drv_path, [drv_path], opts)?;
        crate::cancel::until_stopped(opts, &|| (), |opts| self.check_with(drv_path, opts, true))
            .map(|_| ())
    }

    fn check_with(
        &self,
        drv_path: &StorePath,
        opts: &BuildOptions,
        repair: bool,
    ) -> Result<Vec<OutputDiff>> {
        let mut drv = self.read_derivation(drv_path)?;
        let mut drv_path = drv_path;
        let drv_s = self.dir.print(drv_path);
        let not_built = |n: &str| {
            crate::failure::either(
                &format!("cannot check '{drv_s}': its output '{n}' is not valid; build it first"),
                &format!(
                    "some outputs of '{drv_s}' are not valid, so checking is not possible\n\
                     Hint: --rebuild and --check error if the derivation was not previously built and cannot be substituted.\n      \
                     Remove it to perform a fresh build, or use --repair to rewrite missing or corrupted builds in the store."
                ),
            )
        };
        // What such a derivation resolves to is what was built.
        let resolved;
        if drv.has_unknown_outputs() {
            if repair || drv.is_impure() {
                return Err(format!(
                    "cannot check '{drv_s}': the paths of its outputs depend on their contents"
                ));
            }
            let r = self.resolved_derivation(drv_path);
            let (mut d, p) = r.map_err(|_| not_built("out"))?;
            for (n, o) in &mut d.outputs {
                if o.path.is_none() {
                    let made = self.query_output_realisation(&p, n)?;
                    o.path = Some(made.ok_or_else(|| not_built(n))?.out_path);
                }
            }
            (drv, resolved) = (d, p);
            drv_path = &resolved;
        }
        let mut outputs: Vec<(&String, StorePath)> = Vec::new();
        for (n, o) in &drv.outputs {
            let p = o
                .path
                .clone()
                .ok_or_else(|| format!("output '{n}' of '{drv_s}' has no path"))?;
            // A repair makes the outputs that are missing too.
            if !repair && !self.is_valid(&p) {
                return Err(not_built(n));
            }
            outputs.push((n, p));
        }
        if !self.can_build() {
            return Err(format!("cannot check '{drv_s}': this store cannot build"));
        }
        // Kept from here on: a collection takes neither the outputs nor
        // what the rebuild reads.
        self.add_temp_root(drv_path)?;
        for (_, p) in &outputs {
            self.add_temp_root(p)?;
        }
        self.realise_inputs(&drv, opts)?;
        let _no_gc = self.gc_shared();
        let mut keys: Vec<String> = outputs
            .iter()
            .map(|(_, p)| format!("build:{}", self.real_path(p).display()))
            .collect();
        keys.sort();
        let _locks: Vec<PathLock> = keys.into_iter().map(PathLock::take).collect();
        // Another rebuild uses the same paths in place of the outputs.
        let _out_locks = outputs
            .iter()
            .map(|(_, p)| {
                let stopped = || opts.check_cancelled();
                crate::build::OutputLock::take_unless(&self.real_path(p), &stopped)
            })
            .collect::<Result<Vec<_>>>()?;

        let inputs = self.input_closure(&drv, &HashMap::new())?;
        self.check_build_inputs(drv_path, &drv, &inputs, opts)?;
        let mut opts = opts.clone();
        opts.upload = None;
        opts.hook = None;
        let malformed = crate::build::malformed_attribute(&self.dir, &drv_s, &drv);
        if let Some(e) = malformed.or_else(|| opts.refusal(&drv_s, &drv)) {
            return Err(e);
        }
        let log = BuildLog::start(
            &opts,
            &drv_s,
            &drv.name,
            &match repair {
                true => format!("repairing outputs of '{drv_s}'"),
                false => format!("checking outputs of '{drv_s}'"),
            },
        );
        let _activity = Activity(&log);
        for w in crate::build::ignored_attributes(&drv) {
            opts.message(&format!("warning: {w}"));
        }
        let checks = OutputChecks::of(&drv_s, &drv)?;
        let mut candidates = inputs.clone();
        candidates.extend(outputs.iter().map(|(_, p)| p.clone()));

        // The registered outputs stay at their paths, where others use
        // them. A Linux sandbox has a store of its own, so the builder
        // writes the same paths there; elsewhere it gets other ones, as in
        // Nix, which are replaced in what it wrote.
        let builtin = drv.builder.starts_with("builtin:");
        let own_store = cfg!(target_os = "linux")
            && !builtin
            && opts.external_builder(&drv.platform).is_none()
            && sandbox::plan(self, drv_path, &drv, &inputs, &opts)?.is_some();
        let mut places = outputs.clone();
        let mut rebuilt: Vec<PathBuf> = Vec::new();
        let mut unused = Unused(Vec::new());
        let mut redirected: BTreeMap<String, String> = BTreeMap::new();
        for (_, p) in &mut places {
            let other = self.fallback_path(drv_path, p)?;
            let real = self.real_path(&other);
            self.add_temp_root(&other)?;
            // A rebuild that was killed left it.
            fsutil::remove_all(&real)?;
            unused.0.push(real.clone());
            rebuilt.push(real);
            if !own_store {
                redirected.insert(other.hash_part().into(), p.hash_part().into());
                *p = other;
            }
        }
        let mut rewrites: BTreeMap<String, String> = places
            .iter()
            .map(|(n, p)| (hash_placeholder(n), self.dir.print(p)))
            .collect();
        rewrites.extend(
            redirected
                .iter()
                .map(|(new, old)| (old.clone(), new.clone())),
        );
        let built = if builtin {
            match drv.builder.as_str() {
                "builtin:fetchurl" => self.builtin_fetchurl(&drv, &places[0].1, &opts, &log),
                "builtin:buildenv" => crate::buildenv::run(&drv, self, &rebuilt[0], &|w| {
                    log.line(&format!("warning: {w}"))
                }),
                "builtin:unpack-channel" => self.unpack_channel(&drv, &rebuilt[0]),
                b => Err(format!("unsupported builtin builder '{b}'")),
            }
            .map_err(|e| self.own_builder_failed(drv_path, &drv, &opts, &log, e))
        } else {
            let outs: Vec<&StorePath> = places.iter().map(|(_, p)| p).collect();
            self.run_builder(
                drv_path, &drv, &inputs, &outs, &rebuilt, &opts, &log, &rewrites,
            )
        };
        // The outputs that a repair leaves although the rebuild differs.
        let mut left: Vec<&str> = Vec::new();
        let diffs = built.and_then(|()| {
            let mut diffs = Vec::new();
            let mut infos = Vec::new();
            // Outputs to replace, and whether to register them again.
            let mut damaged = Vec::new();
            for ((name, p), real) in outputs.iter().zip(&rebuilt) {
                if real.symlink_metadata().is_err() {
                    return Err(format!(
                        "the rebuild of '{drv_s}' did not produce output '{name}'"
                    ));
                }
                canonicalise(real)?;
                if !redirected.is_empty() {
                    self.rewrite_path(real, &redirected)?;
                }
                let registered = self.real_path(p);
                let recorded = self.query_info(p)?;
                let want = recorded.as_ref().map(|i| i.nar_hash.clone());
                let (got, nar_size) = Store::nar_hash(real)?;
                if repair || want.as_ref() == Some(&got) {
                    let references = match checks.discards(name) {
                        true => BTreeSet::new(),
                        false => refs::scan_path(real, &candidates)
                            .map_err(|e| format!("scanning references: {e}"))?,
                    };
                    let ca = match repair {
                        true => self.check_fixed(drv_path, &drv, name, real, &got, &references)?,
                        false => None,
                    };
                    if repair {
                        let there = Store::nar_hash(&registered).ok().map(|(h, _)| h);
                        // What a cache put there in place of the contents of
                        // the address has the hash that it came with.
                        let other = ca.is_some() && want.as_ref() != Some(&got);
                        // A cache can also name an address that is not the
                        // one of the output.
                        let named = recorded.and_then(|i| i.ca);
                        let misnamed = named.is_some() && named != ca;
                        if there.is_none() || there != want || other || misnamed {
                            let register = want.as_ref() != Some(&got) || misnamed;
                            damaged.push((infos.len(), real, register));
                        } else if want.as_ref() != Some(&got) {
                            left.push(name.as_str());
                        }
                    }
                    infos.push(PathInfo {
                        path: p.clone(),
                        nar_hash: got,
                        nar_size,
                        references,
                        deriver: repair.then(|| drv_path.clone()),
                        ca,
                    });
                    continue;
                }
                let mut differences = Vec::new();
                compare_trees(&registered, real, Path::new(""), &mut differences)?;
                if differences.is_empty() {
                    differences.push("the NAR hashes differ".into());
                }
                let diff = opts.on("run-diff-hook") && !opts.text("diff-hook").is_empty();
                let kept = if opts.keep_failed || diff {
                    let dest = suffixed(&registered, ".check");
                    fsutil::remove_all(&dest)?;
                    move_object(real, &dest)
                        .map_err(|e| format!("keeping '{}': {e}", dest.display()))?;
                    if diff {
                        self.run_diff_hook(&registered, &dest, drv_path, &opts);
                    }
                    Some(dest)
                } else {
                    None
                };
                crate::failure::note(crate::failure::Failure::NotDeterministic);
                diffs.push(OutputDiff {
                    output: (*name).clone(),
                    path: p.clone(),
                    differences,
                    kept,
                });
            }
            // The registered outputs may never have been held to the limits.
            if diffs.is_empty() {
                let names = outputs.iter().map(|(name, _)| name.as_str());
                let infos: BTreeMap<&str, &PathInfo> = names.clone().zip(&infos).collect();
                let paths = names.clone().zip(outputs.iter().map(|(_, p)| p)).collect();
                for (name, info) in &infos {
                    self.check_fixed_references(drv_path, &drv, name, &info.references)?;
                }
                for name in names {
                    self.check_output(drv_path, &drv, &checks, name, &infos, &paths)?;
                }
            }
            let mut changed = Vec::new();
            for (i, real, register) in damaged {
                self.put_in_place(real, &infos[i].path)?;
                if register {
                    changed.push(infos[i].clone());
                }
            }
            self.register_all(changed)?;
            Ok(diffs)
        })?;
        let outs = outputs
            .iter()
            .map(|(n, p)| ((*n).clone(), p.clone()))
            .collect();
        let mut differ = left;
        differ.extend(diffs.iter().map(|d| d.output.as_str()));
        self.write_recording(drv_path, &drv, &outs, Origin::Rebuild(&differ), &opts);
        // Nix runs the hook for a check build too, once nothing differs.
        if diffs.is_empty() {
            self.run_post_build_hook(drv_path, &outs, &opts)?;
        }
        Ok(diffs)
    }

    /// Makes what a build of `drv` reads valid, and keeps it from being
    /// collected.
    fn realise_inputs(&self, drv: &Derivation, opts: &BuildOptions) -> Result<()> {
        let mut wanted = Wanted::default();
        for (d, outs) in &drv.input_drvs {
            wanted.add(d, Some(outs));
            let read = self.read_derivation(d)?;
            for p in outs
                .iter()
                .filter_map(|o| read.outputs.get(o)?.path.as_ref())
            {
                self.add_temp_root(p)?;
            }
        }
        for p in &drv.input_srcs {
            self.add_temp_root(p)?;
            if opts.substitute {
                self.ensure_path_logged(p, opts.logger.as_ref())?;
            } else if !self.is_valid(p) {
                return Err(format!("path '{}' is not valid", self.dir.print(p)));
            }
        }
        if drv.input_drvs.is_empty() {
            return Ok(());
        }
        let opts = BuildOptions {
            upload: None,
            ..opts.clone()
        };
        self.realise_outputs(&wanted, &opts)?;
        Ok(())
    }
}

/// Renames a canonical store object. A directory is writable while it
/// moves, since renaming one updates its `..` entry.
pub(crate) fn move_object(from: &Path, to: &Path) -> Result<()> {
    let md = fs::symlink_metadata(from).map_err(|e| e.to_string())?;
    if md.is_dir() {
        fs::set_permissions(from, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
    }
    let moved = fs::rename(from, to).map_err(|e| e.to_string());
    canonicalise(if moved.is_ok() { to } else { from })?;
    moved
}

fn suffixed(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

fn show(rel: &Path) -> String {
    if rel.as_os_str().is_empty() {
        "(the output itself)".into()
    } else {
        rel.display().to_string()
    }
}

/// Appends a line to `out` for each path under `a` and `b` that differs,
/// in sorted order; text files also show their first differing line.
fn err(p: &Path) -> impl Fn(std::io::Error) -> String + '_ {
    move |e| format!("reading '{}': {e}", p.display())
}

fn compare_trees(a: &Path, b: &Path, rel: &Path, out: &mut Vec<String>) -> Result<()> {
    let ma = fs::symlink_metadata(a).map_err(err(a))?;
    let mb = fs::symlink_metadata(b).map_err(err(b))?;
    let kind = |m: &fs::Metadata| {
        if m.is_dir() {
            "directory"
        } else if m.file_type().is_symlink() {
            "symlink"
        } else {
            "file"
        }
    };
    if kind(&ma) != kind(&mb) {
        out.push(format!(
            "{}: a {} in the existing output, a {} in the rebuild",
            show(rel),
            kind(&ma),
            kind(&mb)
        ));
        return Ok(());
    }
    if ma.is_dir() {
        let names = |p: &Path| -> Result<BTreeSet<std::ffi::OsString>> {
            fs::read_dir(p)
                .map_err(err(p))?
                .map(|e| e.map(|e| e.file_name()).map_err(err(p)))
                .collect()
        };
        let (na, nb) = (names(a)?, names(b)?);
        for n in na.union(&nb) {
            let r = rel.join(n);
            match (na.contains(n), nb.contains(n)) {
                (true, false) => out.push(format!("{}: only in the existing output", show(&r))),
                (false, true) => out.push(format!("{}: only in the rebuild", show(&r))),
                _ => compare_trees(&a.join(n), &b.join(n), &r, out)?,
            }
        }
    } else if ma.file_type().is_symlink() {
        let (ta, tb) = (
            fs::read_link(a).map_err(err(a))?,
            fs::read_link(b).map_err(err(b))?,
        );
        if ta != tb {
            out.push(format!(
                "{}: symlink target '{}' became '{}'",
                show(rel),
                ta.display(),
                tb.display()
            ));
        }
    } else {
        let exec = |m: &fs::Metadata| m.permissions().mode() & 0o100 != 0;
        if exec(&ma) != exec(&mb) {
            out.push(format!("{}: the executable bit differs", show(rel)));
        }
        let (da, db) = (fs::read(a).map_err(err(a))?, fs::read(b).map_err(err(b))?);
        if da != db {
            out.push(format!(
                "{}: contents differ{}",
                show(rel),
                first_line_diff(&da, &db)
            ));
        }
    }
    Ok(())
}

/// For two texts: the first line where they differ, as `-`/`+` lines.
fn first_line_diff(a: &[u8], b: &[u8]) -> String {
    let (Ok(a), Ok(b)) = (std::str::from_utf8(a), std::str::from_utf8(b)) else {
        return format!(" ({} and {} bytes)", a.len(), b.len());
    };
    let (mut la, mut lb) = (a.lines(), b.lines());
    for n in 1.. {
        match (la.next(), lb.next()) {
            (Some(x), Some(y)) if x == y => continue,
            (None, None) => return String::new(),
            (x, y) => {
                let mut s = format!(" at line {n}");
                if let Some(x) = x {
                    s.push_str(&format!("\n    - {}", clip(x)));
                }
                if let Some(y) = y {
                    s.push_str(&format!("\n    + {}", clip(y)));
                }
                return s;
            }
        }
    }
    unreachable!()
}

fn clip(s: &str) -> String {
    if s.chars().count() > 200 {
        s.chars().take(200).collect::<String>() + "..."
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_differing_files() {
        let t = std::env::temp_dir().join(format!("cranix-check-test-{}", std::process::id()));
        let _ = fsutil::remove_all(&t);
        let (a, b) = (t.join("a"), t.join("b"));
        for d in [&a, &b] {
            fs::create_dir_all(d.join("share")).unwrap();
            fs::write(d.join("share/same"), "x\n").unwrap();
        }
        fs::write(a.join("share/stamp"), "built\nMon\n").unwrap();
        fs::write(b.join("share/stamp"), "built\nTue\n").unwrap();
        fs::write(a.join("old"), "").unwrap();
        fs::write(b.join("new"), "").unwrap();
        let mut out = Vec::new();
        compare_trees(&a, &b, Path::new(""), &mut out).unwrap();
        assert_eq!(
            out,
            [
                "new: only in the rebuild",
                "old: only in the existing output",
                "share/stamp: contents differ at line 2\n    - Mon\n    + Tue",
            ]
        );
        let mut out = Vec::new();
        compare_trees(
            &a.join("share/same"),
            &b.join("share/same"),
            Path::new(""),
            &mut out,
        )
        .unwrap();
        assert!(out.is_empty());
        fsutil::remove_all(&t).unwrap();
    }
}
