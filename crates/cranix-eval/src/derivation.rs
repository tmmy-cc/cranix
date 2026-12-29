//! `derivationStrict`: turns an attribute set into a store derivation,
//! writes the `.drv` file and returns its output paths.

use std::collections::BTreeSet;
use std::rc::Rc;

use cranix_core::derivation::downstream_placeholder;
use cranix_core::{Derivation, DrvHash, Hash, HashAlgo, Output, StorePath};

use crate::error::{Frame, Within as _};
use crate::eval::{CoerceOpts, Eval, R, err};
use crate::value::*;

/// The names of the outputs of a derivation and the paths its file refers to.
#[derive(Clone)]
pub(crate) struct DrvRecord {
    outputs: Rc<[Sym]>,
    references: Rc<[Rc<StorePath>]>,
}

impl Eval {
    /// Notes what closures need of `drv`, the derivation at `p`.
    fn record_derivation(&self, p: &StorePath, drv: &Derivation) -> DrvRecord {
        let mut drvs = self.drvs.borrow_mut();
        let shared = |q: &StorePath| match drvs.get_key_value(q) {
            Some((k, _)) => k.clone(),
            None => Rc::new(q.clone()),
        };
        let paths = drv.input_srcs.iter().chain(drv.input_drvs.keys());
        let record = DrvRecord {
            references: paths.map(shared).collect(),
            outputs: drv.outputs.keys().map(|o| Sym::new(o)).collect(),
        };
        drvs.insert(Rc::new(p.clone()), record.clone());
        record
    }

    /// The record of the derivation at `p`, from this evaluation or the
    /// store.
    fn drv_record(&self, p: &StorePath) -> R<DrvRecord> {
        if let Some(d) = self.drvs.borrow().get(p) {
            return Ok(d.clone());
        }
        Ok(self.record_derivation(p, &self.read_derivation(p)?))
    }

    /// The derivation in the file `p`.
    fn read_derivation(&self, p: &StorePath) -> R<Derivation> {
        self.store.read_derivation(p).or_else(|e| {
            let path = self.store.dir.print(p);
            let empty =
                std::fs::metadata(self.store.resolve(&path)).is_ok_and(|m| m.len() == 0);
            err(match (empty, e.starts_with("expected ")) {
                (true, _) => format!(
                    "error parsing derivation '{path}': file is empty (possible filesystem corruption)"
                ),
                (_, true) => format!("error parsing derivation '{path}': {e}"),
                _ => e,
            })
        })
    }

    /// `hashDerivationModulo(drv, maskOutputs = false)` of a `.drv` file.
    pub fn drv_hash(&self, p: &StorePath) -> R<DrvHash> {
        if let Some(h) = self.drv_hashes.borrow().get(p) {
            return Ok(h.clone());
        }
        let d = self.read_derivation(p)?;
        let mut failure = None;
        let h = d.hash_modulo(&self.store.dir, false, &mut |q| match self.drv_hash(q) {
            Ok(h) => Ok(h),
            Err(e) => {
                let msg = e.msg.clone();
                failure = Some(e);
                Err(msg)
            }
        });
        let h = match (h, failure) {
            (Ok(h), _) => h,
            (Err(_), Some(e)) => return Err(e),
            (Err(m), None) => return err(m),
        };
        self.drv_hashes.borrow_mut().insert(p.clone(), h.clone());
        Ok(h)
    }
}

fn parse_outputs(names: Vec<String>) -> R<Vec<String>> {
    let mut seen = BTreeSet::new();
    for n in &names {
        // Nix 2.35 reserves drvPath, which derivation.nix sets.
        if n == "drvPath" {
            return err(format!("invalid derivation output name '{n}'"));
        }
        if !seen.insert(n.clone()) {
            return err(format!("duplicate derivation output '{n}'"));
        }
    }
    if names.is_empty() {
        return err("derivation cannot have an empty set of outputs");
    }
    Ok(names)
}

pub fn derivation_strict(ev: &Eval, arg: &Value) -> R<Value> {
    let attrs = ev
        .force_attrs(arg)
        .within("while evaluating the argument passed to builtins.derivationStrict")?;
    let whole = "in the attrset passed as argument to builtins.derivationStrict";
    let name = ev.required(&attrs, "name", whole)?;
    let at = attrs.position(&ev.syms.name);
    let name = ev
        .force_plain_str(&name)
        .within("while evaluating the `name` attribute passed to builtins.derivationStrict")
        .within_with(|| Frame::new("while evaluating the derivation attribute 'name'", at))?;
    derivation_inner(ev, &attrs, &name).within_with(|| {
        let at = at.map_or("«none»:0".to_string(), |p| ev.fmt_pos(p));
        format!("while evaluating derivation '{name}'\n  whose name attribute is located at {at}")
    })
}

/// How the hash of an output is made, by its `outputHashMode`.
fn hash_prefix(ev: &Eval, name: &str, mode: &str) -> R<&'static str> {
    Ok(match mode {
        "flat" => "",
        "recursive" | "nar" => "r:",
        "text" => {
            let f = "dynamic-derivations";
            if ev.opts.require_feature(f).is_err() {
                return err(format!(
                    "experimental Nix feature '{f}' is disabled (text-hashed derivation '{name}', outputHashMode = \"text\"); add '--extra-experimental-features {f}' to enable it"
                ));
            }
            "text:"
        }
        "git" => {
            ev.opts.require_feature("git-hashing")?;
            "git:"
        }
        m => {
            return err(format!(
                "invalid value '{m}' for 'outputHashMode' attribute"
            ));
        }
    })
}

fn derivation_inner(ev: &Eval, attrs: &Attrs, name: &str) -> R<Value> {
    cranix_core::store_path::validate_name(name).or_else(|e| {
        err(format!(
            "invalid derivation name: {e}. Please pass a different 'name'."
        ))
    })?;
    let get_bool = |k: &str| -> R<bool> {
        match attrs.get_str(k) {
            Some(v) => ev.force_bool(&v).within_with(|| {
                format!("while evaluating the `{k}` attribute passed to builtins.derivationStrict")
            }),
            None => Ok(false),
        }
    };
    let structured = get_bool("__structuredAttrs")?;
    let ignore_nulls = get_bool("__ignoreNulls")?;

    let mut drv = Derivation {
        name: name.to_string(),
        ..Default::default()
    };
    let mut ctx = Context::new();
    let mut json = String::from("{");
    let mut json_first = true;
    let mut outputs: Vec<String> = vec!["out".into()];
    let mut output_hash: Option<String> = None;
    let mut output_hash_algo: Option<String> = None;
    let mut hash_mode: Option<&'static str> = None;
    let mut content_addressed = false;
    let mut impure = false;
    let coerce = CoerceOpts {
        more: true,
        copy: true,
    };

    let mut add = |k: &Sym, v: &Item| -> R<()> {
        let key = k.as_str();
        if ignore_nulls && matches!(ev.force_item(v)?, Value::Null) {
            return Ok(());
        }
        // Enabled `__contentAddressed` and `__impure` are not passed to the
        // builder.
        if key == "__contentAddressed" && ev.force_bool(v)? {
            ev.opts.require_feature("ca-derivations")?;
            content_addressed = true;
            return Ok(());
        }
        if key == "__impure" && ev.force_bool(v)? {
            ev.opts.require_feature("impure-derivations")?;
            impure = true;
            return Ok(());
        }
        if key == "args" {
            for a in ev.force_list(v)?.iter() {
                let what = "while evaluating an element of the argument list";
                let a = ev.coerce_to_string(a, &coerce, &mut ctx).coerced(what)?;
                drv.args.push(a);
            }
            return Ok(());
        }
        if structured {
            if key == "__structuredAttrs" {
                return Ok(());
            }
            if !json_first {
                json.push(',');
            }
            json_first = false;
            crate::print::json_string(key, &mut json);
            json.push(':');
            crate::print::to_json(ev, &v.get(), &mut json, &mut ctx)?;
            match key {
                "builder" => drv.builder = ev.force_str(v)?.s.to_string(),
                "system" => drv.platform = ev.force_plain_str(v)?,
                "outputHash" => output_hash = Some(ev.force_plain_str(v)?),
                "outputHashAlgo" => output_hash_algo = Some(ev.force_plain_str(v)?),
                "outputHashMode" => {
                    hash_mode = Some(hash_prefix(ev, name, &ev.force_plain_str(v)?)?)
                }
                "outputs" => {
                    let l = ev.force_list(v)?;
                    outputs =
                        parse_outputs(l.iter().map(|o| ev.force_plain_str(o)).collect::<R<_>>()?)?;
                }
                "allowedReferences"
                | "allowedRequisites"
                | "disallowedReferences"
                | "disallowedRequisites"
                | "maxSize"
                | "maxClosureSize" => cranix_fetchers::warn(format!(
                    "In a derivation named '{name}', 'structuredAttrs' disables the effect of the derivation attribute '{key}'; use 'outputChecks.<output>.{key}' instead"
                )),
                _ => {}
            }
        } else {
            let s = ev.coerce_to_string(v, &coerce, &mut ctx)?;
            match key {
                "builder" => drv.builder = s.clone(),
                "system" => drv.platform = s.clone(),
                "outputHash" => output_hash = Some(s.clone()),
                "outputHashAlgo" => output_hash_algo = Some(s.clone()),
                "outputHashMode" => hash_mode = Some(hash_prefix(ev, name, &s)?),
                "outputs" => {
                    outputs = parse_outputs(s.split_whitespace().map(String::from).collect())?
                }
                _ => {}
            }
            drv.env.insert(key.to_string(), s);
        }
        Ok(())
    };
    for (k, v) in attrs.iter() {
        if k.as_str() != "__ignoreNulls" {
            add(k, v).within_with(|| {
                Frame::new(
                    format!("while evaluating attribute '{k}' of derivation '{name}'"),
                    attrs.position(k),
                )
            })?;
        }
    }
    if !structured && drv.env.contains_key("__json") {
        cranix_store::note!(
            "warning: In derivation '{}': setting structured attributes via '__json' is deprecated, and may be disallowed in future versions of Nix. Set '__structuredAttrs = true' instead.",
            drv.name
        );
        let json = crate::print::normal_json_object(&drv.env["__json"])
            .map_err(|e| format!("cannot process __json attribute: {e}"))
            .or_else(err)?;
        drv.env.insert("__json".into(), json);
    }
    if structured {
        json.push('}');
        drv.env.insert("__json".into(), json);
    }

    let sd = &ev.store.dir;
    for c in &ctx {
        match c {
            CtxElem::Opaque(p) => {
                drv.input_srcs.insert(sd.parse(p).or_else(err)?);
            }
            CtxElem::Built { drv: d, output } => {
                drv.input_drvs
                    .entry(sd.parse(d).or_else(err)?)
                    .or_default()
                    .insert(output.to_string());
            }
            CtxElem::DrvDeep(d) => {
                let p = sd.parse(d).or_else(err)?;
                ev.check_written(&p)?;
                for q in drv_closure(ev, &p)? {
                    if q.is_derivation() {
                        let record = ev.drv_record(&q)?;
                        let outs = record.outputs.iter().map(|o| o.to_string()).collect();
                        drv.input_drvs.insert(q.clone(), outs);
                    }
                    drv.input_srcs.insert(q);
                }
            }
        }
    }

    if drv.builder.is_empty() {
        return err("required attribute 'builder' missing");
    }
    if drv.platform.is_empty() {
        return err("required attribute 'system' missing");
    }
    if name.ends_with(".drv") && !(hash_mode == Some("text:") && outputs == ["out"]) {
        return err(
            "derivation names are allowed to end in '.drv' only if they produce a single derivation file",
        );
    }

    if let Some(h) = output_hash {
        if outputs != ["out"] {
            return err("multiple outputs are not supported in fixed-output derivations");
        }
        let algo = match output_hash_algo.as_deref() {
            Some("") | None => None,
            // One that does not exist counts as none.
            Some("blake3") => Some(HashAlgo::parse("blake3").or_else(err)?),
            Some(a) => HashAlgo::parse(a).ok(),
        };
        let hash = if h.is_empty() {
            match algo {
                Some(algo) => empty_hash(algo),
                None => return err("empty hash requires explicit hash algorithm"),
            }
        } else {
            Hash::parse(&h, algo).or_else(err)?
        };
        let prefix = hash_mode.unwrap_or("");
        drv.outputs.insert(
            "out".into(),
            Output {
                path: None,
                hash_algo: format!("{prefix}{}", hash.algo),
                hash: hash.to_base16(),
            },
        );
    } else if content_addressed || impure {
        if content_addressed && impure {
            return err("derivation cannot be both content-addressed and impure");
        }
        let algo = match output_hash_algo.as_deref() {
            Some("") | None => HashAlgo::Sha256,
            Some(a) => HashAlgo::parse(a).or_else(err)?,
        };
        let prefix = hash_mode.unwrap_or("r:");
        let hash = if impure { "impure" } else { "" };
        for o in &outputs {
            drv.outputs.insert(
                o.clone(),
                Output {
                    path: None,
                    hash_algo: format!("{prefix}{algo}"),
                    hash: hash.into(),
                },
            );
        }
    } else {
        for o in &outputs {
            drv.outputs.insert(o.clone(), Output::default());
        }
    }

    let mut failure = None;
    let r = drv.fill_output_paths(sd, &mut |p| match ev.drv_hash(p) {
        Ok(h) => Ok(h),
        Err(e) => {
            let m = e.msg.clone();
            failure = Some(e);
            Err(m)
        }
    });
    if let Err(m) = r {
        return Err(failure.unwrap_or_else(|| {
            Box::new(crate::eval::EvalError::new(crate::eval::ErrKind::Other, m))
        }));
    }

    let text = drv.to_aterm(sd);
    let drv_path = ev
        .store_text(&format!("{name}.drv"), text.as_bytes(), &drv.references())
        .or_else(err)?;
    let drv_s = sd.print(&drv_path);
    let drv_rc: std::rc::Rc<str> = drv_s.as_str().into();

    let mut out = vec![(
        ev.syms.drv_path.clone(),
        Value::str_ctx(drv_s.clone(), [CtxElem::DrvDeep(drv_rc.clone())].into()),
    )];
    out.extend(output_values(ev, &drv_path, &drv));
    ev.record_derivation(&drv_path, &drv);
    let h = drv
        .hash_modulo(sd, false, &mut |p| {
            ev.drv_hash(p).map_err(|e| e.msg.clone())
        })
        .or_else(err)?;
    ev.drv_hashes.borrow_mut().insert(drv_path, h);
    Ok(Value::attrs(Attrs::from_unsorted(out)))
}

/// The output paths of the derivation at `drv_path` by output name, as
/// strings that refer to it.
fn output_values(ev: &Eval, drv_path: &StorePath, drv: &Derivation) -> Vec<(Sym, Value)> {
    let sd = &ev.store.dir;
    let drv_rc: Rc<str> = sd.print(drv_path).into();
    let mut out = Vec::new();
    for (o, info) in &drv.outputs {
        // Outputs whose paths are only known after building are referred
        // to by a placeholder that the builder of a dependent rewrites.
        let p = match &info.path {
            Some(p) => sd.print(p),
            None => downstream_placeholder(drv_path, o),
        };
        out.push((
            Sym::new(o),
            Value::str_ctx(
                p,
                [CtxElem::Built {
                    drv: drv_rc.clone(),
                    output: o.as_str().into(),
                }]
                .into(),
            ),
        ));
    }
    out
}

/// What importing the store derivation at `path` gives, as Nix 2.35.6's
/// `imported-drv-to-derivation.nix` has it.
const IMPORTED_NIX: &str = r#"
attrs@{ drvPath, outputs, name, ... }:
let
  commonAttrs = (builtins.listToAttrs outputsList) // {
    all = map (x: x.value) outputsList;
    inherit drvPath name;
    type = "derivation";
  };
  outputToAttrListElement = outputName: {
    name = outputName;
    value = commonAttrs // {
      outPath = builtins.getAttr outputName attrs;
      inherit outputName;
    };
  };
  outputsList = map outputToAttrListElement outputs;
in
(builtins.head outputsList).value
"#;

/// The derivation in the file `path`, if that is a derivation of the store.
pub fn imported(ev: &Eval, path: &str) -> R<Option<Value>> {
    let path = &*crate::parser::canon_path(path);
    if !path.ends_with(".drv") {
        return Ok(None);
    }
    let Some(p) = ev
        .store
        .dir
        .parse(path)
        .ok()
        // The store of a user next to the daemon does not know those of the
        // host, so what the file holds decides about others.
        .filter(|p| {
            p.is_derivation()
                && (ev.store.is_valid(p)
                    || std::fs::read(ev.store.resolve(path)).is_ok_and(|text| {
                        text.starts_with(b"Derive(") || text.starts_with(b"DrvWithVersion(")
                    }))
        })
    else {
        return Ok(None);
    };
    let drv = ev.read_derivation(&p)?;
    let mut attrs = output_values(ev, &p, &drv);
    let names = drv
        .outputs
        .keys()
        .map(|o| Value::str(o.as_str()))
        .collect::<Vec<_>>();
    // These win over outputs of the same names.
    attrs.retain(|(k, _)| !matches!(k.as_str(), "drvPath" | "name" | "outputs"));
    attrs.push((
        Sym::new("drvPath"),
        Value::str_ctx(path, [CtxElem::DrvDeep(path.into())].into()),
    ));
    attrs.push((
        Sym::new("name"),
        Value::str(drv.env.get("name").map_or("", String::as_str)),
    ));
    attrs.push((Sym::new("outputs"), Value::list(names)));
    let e = ev.parse(IMPORTED_NIX, "<nix/imported-drv-to-derivation.nix>", "/")?;
    let f = ev.eval(e, &ev.base_env().clone())?;
    let v = ev.call(&f, Value::attrs(Attrs::from_unsorted(attrs)))?;
    ev.force(&v).map(Some)
}

/// File system closure of a `.drv` file through derivation inputs.
fn drv_closure(ev: &Eval, p: &StorePath) -> R<BTreeSet<StorePath>> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![p.clone()];
    while let Some(q) = todo.pop() {
        if !seen.insert(q.clone()) {
            continue;
        }
        if q.is_derivation() {
            let record = ev.drv_record(&q)?;
            todo.extend(record.references.iter().map(|r| (**r).clone()));
        } else if let Some(info) = ev.store.query_info(&q).or_else(err)? {
            todo.extend(info.references);
        }
    }
    Ok(seen)
}

/// What an empty hash stands for: all zeros, with a warning.
pub(crate) fn empty_hash(algo: HashAlgo) -> Hash {
    let h = Hash::from_bytes(algo, &vec![0; algo.size()]);
    cranix_store::note!("warning: found empty hash, assuming '{}'", h.to_sri());
    h
}
