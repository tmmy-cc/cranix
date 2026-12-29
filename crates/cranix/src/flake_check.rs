//! The evaluation part of `flake check`: every output of a flake has the
//! form Nix 2.35 expects of it.

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::StorePath;
use cranix_eval::ast::Pos;
use cranix_eval::error::{ErrKind, Frame};
use cranix_eval::eval::err;
use cranix_eval::value::{Attrs, Context, CtxElem, Sym, Value};
use cranix_eval::{Eval, R};

use crate::progress::step;

/// What a flake was found to hold.
#[derive(Default)]
pub struct Checked {
    /// The derivations of `checks` for this system, with the attribute
    /// paths that name them.
    pub checks: BTreeMap<StorePath, Vec<String>>,
    /// Systems whose outputs were left out.
    pub omitted: BTreeSet<String>,
    /// Warnings, in the order they were printed.
    pub warnings: Vec<String>,
    /// Errors that were printed because of `keep-going`.
    pub failed: bool,
}

impl Checked {
    pub fn to_json(&self, ev: &Eval) -> serde_json::Value {
        let checks: serde_json::Map<String, serde_json::Value> = self
            .checks
            .iter()
            .map(|(d, paths)| (ev.store.dir.print(d), paths.clone().into()))
            .collect();
        serde_json::json!({
            "checks": checks,
            "omitted": self.omitted,
            "warnings": self.warnings,
        })
    }

    pub fn from_json(ev: &Eval, v: &serde_json::Value) -> Option<Checked> {
        let strings = |v: &serde_json::Value| -> Option<Vec<String>> {
            v.as_array()?
                .iter()
                .map(|s| s.as_str().map(String::from))
                .collect()
        };
        let checks = v["checks"].as_object()?.iter();
        Some(Checked {
            checks: checks
                .map(|(d, paths)| Some((ev.store.dir.parse(d).ok()?, strings(paths)?)))
                .collect::<Option<_>>()?,
            omitted: strings(&v["omitted"])?.into_iter().collect(),
            warnings: strings(&v["warnings"])?,
            failed: false,
        })
    }
}

pub struct Checker<'a> {
    pub ev: &'a Eval,
    pub system: &'a str,
    pub all_systems: bool,
    /// Prints an error and goes on. Without it the first error ends the
    /// check.
    pub report: Option<&'a dyn Fn(&cranix_eval::EvalError)>,
    /// Whether outputs may import from derivations, unless the setting says
    /// otherwise. `None` when it does.
    pub default_ifd: Option<bool>,
    pub found: Checked,
}

/// The replacement Nix suggests for a deprecated output.
fn replacement(name: &str) -> Option<&'static str> {
    Some(match name {
        "defaultPackage" => "packages.<system>.default",
        "defaultApp" => "apps.<system>.default",
        "defaultTemplate" => "templates.default",
        "defaultBundler" => "bundlers.<system>.default",
        "overlay" => "overlays.default",
        "devShell" => "devShells.<system>.default",
        "nixosModule" => "nixosModules.default",
        _ => return None,
    })
}

type Entry = (String, Value, Option<Pos>);

impl Checker<'_> {
    fn warn(&mut self, msg: String) {
        cranix_fetchers::warn(&msg);
        self.found.warnings.push(msg);
    }

    /// Ends the check with the error of `r`, or prints it. `what` and `pos`
    /// say what was looked at.
    fn report<T>(&mut self, r: R<T>, what: String, pos: Option<Pos>) -> R<Option<T>> {
        let mut e = match r {
            Ok(v) => return Ok(Some(v)),
            Err(e) => e,
        };
        if !what.is_empty() {
            e.trace.push(Frame::new(what, pos));
        }
        match self.report {
            Some(report) => {
                report(&e);
                self.found.failed = true;
                Ok(None)
            }
            None => Err(e),
        }
    }

    fn entries(&self, v: &Value) -> R<Vec<Entry>> {
        let a = self.ev.force_attrs(v)?;
        Ok(a.iter()
            .map(|(k, x)| (k.as_str().to_string(), x.get(), a.position(k)))
            .collect())
    }

    /// The entries of an output with one attribute per system, without
    /// those of other systems.
    fn systems(&mut self, v: &Value) -> R<Vec<Entry>> {
        let mut out = Vec::new();
        for (system, v, pos) in self.entries(v)? {
            if !system.contains('-') {
                let at = pos.map_or_else(|| "«none»:0".into(), |p| self.ev.fmt_pos(p));
                let bad = err::<()>(format!("'{system}' is not a valid system type, at {at}"));
                self.report(bad, String::new(), None)?;
            }
            if self.all_systems || system == self.system {
                out.push((system, v, pos));
            } else {
                self.found.omitted.insert(system);
            }
        }
        Ok(out)
    }

    /// The string at `name` of `a`, or an error that says where it is. Only
    /// a `program` may refer to store paths.
    fn string(&self, a: &Attrs, name: &str) -> R<Option<()>> {
        let Some(v) = a.get_str(name) else {
            return Ok(None);
        };
        let r = self.ev.force_str(&v).and_then(|s| {
            let refers = s.ctx.iter().next().map(|c| match c {
                CtxElem::Opaque(p) => p.to_string(),
                CtxElem::DrvDeep(p) => p.to_string(),
                CtxElem::Built { drv, .. } => drv.to_string(),
            });
            match refers.filter(|_| name != "program") {
                Some(p) => err(format!(
                    "the string '{}' is not allowed to refer to a store path (such as '{p}')",
                    &s.s
                )),
                None => Ok(()),
            }
        });
        match r {
            Ok(()) => Ok(Some(())),
            Err(mut e) => {
                if e.pos.is_none() && e.trace.iter().next().is_none() {
                    e.pos = a.position(&Sym::new(name));
                }
                Err(e)
            }
        }
    }

    /// Fails unless every attribute but those of `known` is absent.
    fn only(&self, a: &Attrs, known: &[&str], what: &str) -> R<()> {
        match a.iter().find(|(k, _)| !known.contains(&k.as_str())) {
            Some((k, _)) => err(format!("{what} has unsupported attribute '{}'", k.as_str())),
            None => Ok(()),
        }
    }

    fn derivation(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<Option<StorePath>> {
        let _act = step(&format!("checking derivation {path}"));
        let r = (|| {
            let v = self.ev.force(v)?;
            let is_drv = matches!(&v, Value::Attrs(a) if self.ev.is_derivation(a)?);
            if !is_drv {
                return err(format!("flake attribute '{path}' is not a derivation"));
            }
            let Value::Attrs(a) = &v else { unreachable!() };
            match a.get_str("name") {
                Some(n) => self.ev.force_str(&n)?,
                None => return err("derivation name missing"),
            };
            if a.get_str("drvPath").is_none() {
                return Ok(None);
            }
            // This evaluates everything the derivation depends on.
            crate::installable::drv_path(self.ev, a).map(Some)
        })();
        let what = format!("while checking the derivation '{path}'");
        let drv = self.report(r, what, pos)?.flatten();
        if let Some(d) = &drv {
            crate::progress::info(&format!(
                "derivation evaluated to {}",
                self.ev.store.dir.print(d)
            ));
        }
        Ok(drv)
    }

    fn app(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking app '{path}'"));
        let r = (|| {
            let a = self.ev.force_attrs(v)?;
            for k in ["type", "program"] {
                if self.string(&a, k)?.is_none() {
                    return err(format!("app '{path}' lacks attribute '{k}'"));
                }
            }
            match a.get_str("meta") {
                Some(m) => {
                    let m = self.ev.force_attrs(&m)?;
                    if self.string(&m, "description")?.is_none() {
                        self.warn(format!("app '{path}' lacks attribute 'meta.description'"));
                    }
                }
                None => self.warn(format!("app '{path}' lacks attribute 'meta'")),
            }
            self.only(&a, &["type", "program", "meta"], &format!("app '{path}'"))
        })();
        let what = format!("while checking the app definition '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    fn overlay(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking overlay '{path}'"));
        let r = (|| {
            let v = self.ev.force(v)?;
            let Value::Lambda(def, _) = &v else {
                let what = match &v {
                    Value::PrimOp(p) => format!("the built-in function '{}'", p.op().name),
                    v => v.describe().to_string(),
                };
                return err(format!("overlay is not a function, but {what} instead"));
            };
            let named_final = def.get().arg.as_ref().is_some_and(|a| {
                let a = a.as_str();
                a == "final" || a == "_" || a == "_final"
            });
            match def.get().formals.is_none() && named_final {
                true => Ok(()),
                false => err("overlay does not take an argument named 'final'"),
            }
        })();
        let what = format!("while checking the overlay '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    fn module(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking NixOS module '{path}'"));
        let r = self.ev.force(v);
        let what = format!("while checking the NixOS module '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    fn hydra_jobs(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking Hydra job '{path}'"));
        if path.matches('.').count() > self.ev.opts.max_call_depth {
            return err("stack overflow; max-call-depth exceeded");
        }
        let r = (|| {
            let a = self.ev.force_attrs(v)?;
            if self.ev.is_derivation(&a)? {
                return err("jobset should not be a derivation at top-level");
            }
            for (name, v, pos) in self.entries(v)? {
                let path = format!("{path}.{name}");
                let job = self.ev.force_attrs(&v)?;
                if self.ev.is_derivation(&job)? {
                    let _act = step(&format!("checking Hydra job '{path}'"));
                    self.derivation(&path, &v, pos)?;
                } else {
                    self.hydra_jobs(&path, &v, pos)?;
                }
            }
            Ok(())
        })();
        let what = format!("while checking the Hydra jobset '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    /// `v`, called with the defaults of its arguments if it is a function
    /// of a set.
    fn auto_call(&self, v: &Value) -> R<Value> {
        let v = self.ev.force(v)?;
        let functor = match &v {
            Value::Attrs(a) => a.get_str("__functor"),
            _ => None,
        };
        if let Some(f) = functor {
            let f = self.ev.call(&f, v.clone())?;
            return self.auto_call(&f);
        }
        match &v {
            Value::Lambda(def, _) if def.get().formals.is_some() => {
                let r = self
                    .ev
                    .call(&v, Value::attrs(Attrs::from_unsorted(Vec::new())))?;
                self.ev.force(&r)
            }
            _ => Ok(v),
        }
    }

    fn nixos_configuration(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking NixOS configuration '{path}'"));
        let r = (|| {
            let mut v = v.clone();
            for k in ["config", "system", "build", "toplevel"] {
                let called = self.auto_call(&v)?;
                let a = self.ev.force_attrs(&called)?;
                v = match a.get(&Sym::new(k)) {
                    Some(x) => x,
                    None => {
                        return err(format!(
                            "attribute '{k}' in selection path 'config.system.build.toplevel' not found"
                        ));
                    }
                };
            }
            match self.ev.force(&v)? {
                Value::Attrs(a) if self.ev.is_derivation(&a)? => Ok(()),
                _ => err("attribute 'config.system.build.toplevel' is not a derivation"),
            }
        })();
        let what = format!("while checking the NixOS configuration '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    fn template(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking template '{path}'"));
        let r = (|| {
            let a = self.ev.force_attrs(v)?;
            let Some(p) = a.get_str("path") else {
                return err(format!("template '{path}' lacks attribute 'path'"));
            };
            let p = self.ev.coerce_to_path(&p, &mut Context::new())?;
            let real = cranix_eval::parser::real_path(&p);
            // Without --impure only the store can be read.
            let hidden = self.ev.opts.pure && self.ev.store.dir.to_store_path(real).is_none();
            if hidden || self.ev.store.resolve(real).symlink_metadata().is_err() {
                return err(format!(
                    "template '{path}' refers to a non-existent path '{p}'"
                ));
            }
            if self.string(&a, "description")?.is_none() {
                return err(format!("template '{path}' lacks attribute 'description'"));
            }
            self.only(
                &a,
                &["path", "description", "welcomeText"],
                &format!("template '{path}'"),
            )
        })();
        let what = format!("while checking the template '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    fn bundler(&mut self, path: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        let _act = step(&format!("checking bundler '{path}'"));
        let r = self.ev.force(v).and_then(|v| match v {
            Value::Lambda(..) => Ok(()),
            _ => err("bundler must be a function"),
        });
        // Nix calls it a template as well.
        let what = format!("while checking the template '{path}'");
        self.report(r, what, pos).map(|_| ())
    }

    fn output(&mut self, name: &str, v: &Value, pos: Option<Pos>) -> R<()> {
        if let Some(default) = self.default_ifd {
            self.ev.allow_ifd.set(default && name != "hydraJobs");
            self.ev.present_ifd.set(name != "hydraJobs");
        }
        self.ev.force(v)?;
        if let Some(new) = replacement(name) {
            self.warn(format!(
                "flake output attribute '{name}' is deprecated; use '{new}' instead"
            ));
        }
        match name {
            "checks" | "packages" | "devShells" => {
                for (system, v, _) in self.systems(v)? {
                    for (attr, v, pos) in self.entries(&v)? {
                        let path = format!("{name}.{system}.{attr}");
                        let drv = self.derivation(&path, &v, pos)?;
                        if name == "checks"
                            && system == self.system
                            && let Some(drv) = drv
                        {
                            self.found.checks.entry(drv).or_default().push(path);
                        }
                    }
                }
            }
            "formatter" | "defaultPackage" | "devShell" => {
                for (system, v, pos) in self.systems(v)? {
                    self.derivation(&format!("{name}.{system}"), &v, pos)?;
                }
            }
            "apps" | "bundlers" => {
                for (system, v, _) in self.systems(v)? {
                    for (attr, v, pos) in self.entries(&v)? {
                        let path = format!("{name}.{system}.{attr}");
                        match name {
                            "apps" => self.app(&path, &v, pos)?,
                            _ => self.bundler(&path, &v, pos)?,
                        }
                    }
                }
            }
            "defaultApp" | "defaultBundler" => {
                for (system, v, pos) in self.systems(v)? {
                    let path = format!("{name}.{system}");
                    match name {
                        "defaultApp" => self.app(&path, &v, pos)?,
                        _ => self.bundler(&path, &v, pos)?,
                    }
                }
            }
            "legacyPackages" => {
                self.systems(v)?;
            }
            "overlays" | "nixosModules" | "nixosConfigurations" | "templates" => {
                for (attr, v, pos) in self.entries(v)? {
                    let path = format!("{name}.{attr}");
                    match name {
                        "overlays" => self.overlay(&path, &v, pos)?,
                        "nixosModules" => self.module(&path, &v, pos)?,
                        "templates" => self.template(&path, &v, pos)?,
                        _ => self.nixos_configuration(&path, &v, pos)?,
                    }
                }
            }
            "overlay" => self.overlay(name, v, pos)?,
            "nixosModule" => self.module(name, v, pos)?,
            "defaultTemplate" => self.template(name, v, pos)?,
            "hydraJobs" => self.hydra_jobs(name, v, pos)?,
            // Known to Nix, which does not check them.
            "lib"
            | "darwinConfigurations"
            | "darwinModules"
            | "flakeModule"
            | "flakeModules"
            | "herculesCI"
            | "homeConfigurations"
            | "homeModule"
            | "homeModules"
            | "nixopsConfigurations" => {}
            _ => self.warn(format!("unknown flake output '{name}'")),
        }
        Ok(())
    }

    /// Checks the outputs of `flake`, the value [`call_flake`] returns.
    ///
    /// [`call_flake`]: cranix_eval::flake::call_flake
    pub fn run(mut self, flake: &Value) -> R<Checked> {
        let top = self.ev.force_attrs(flake)?;
        let outputs = match top.get_str("outputs") {
            Some(o) => o,
            None => flake.clone(),
        };
        // Nix looks at the Hydra jobs first, so that what those need is
        // evaluated without importing from derivations.
        let mut entries = self.entries(&outputs)?;
        entries.sort_by_key(|(name, ..)| name != "hydraJobs");
        for (name, v, pos) in entries {
            let _act = step(&format!("checking flake output '{name}'"));
            let r = self.output(&name, &v, pos);
            self.report(r, format!("while checking flake output '{name}'"), pos)?;
        }
        Ok(self.found)
    }
}

/// Whether `e` says that importing from derivations is turned off.
pub fn is_ifd_error(e: &cranix_eval::EvalError) -> bool {
    e.kind == ErrKind::Ifd
}
