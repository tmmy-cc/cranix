//! The `builtins` set and the global names of the base environment.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::rc::Rc;

use cranix_core::hash::{Encoding, Hash, HashAlgo};
use cranix_core::{FileIngestion, StorePath};

use crate::error::Within as _;
use crate::eval::{CoerceOpts, ErrKind, Eval, EvalError, Options, R, err, err_kind};
use crate::parser::{NO_FILE, canon_path, search_path_value};
use crate::value::*;

macro_rules! prim {
    ($name:literal, $arity:literal, $f:expr_2021) => {
        PrimOp {
            name: $name,
            arity: $arity,
            f: $f,
        }
    };
}

pub static PRIMOPS: &[PrimOp] = &[
    prim!("abort", 1, |ev, a| {
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut Context::new(),
            )
            .coerced("while evaluating the error message passed to builtins.abort")?;
        err_kind(
            ErrKind::Abort,
            format!("evaluation aborted with the following error message: '{s}'"),
        )
    }),
    prim!("add", 2, |ev, a| {
        let x = ev.force(&a[0])?;
        let y = ev.force(&a[1])?;
        ev.arith(crate::ast::BinOp::Add, &x, &y)
    }),
    prim!("sub", 2, |ev, a| {
        let x = ev.force(&a[0])?;
        let y = ev.force(&a[1])?;
        ev.arith(crate::ast::BinOp::Sub, &x, &y)
    }),
    prim!("mul", 2, |ev, a| {
        let x = ev.force(&a[0])?;
        let y = ev.force(&a[1])?;
        ev.arith(crate::ast::BinOp::Mul, &x, &y)
    }),
    prim!("div", 2, |ev, a| {
        let x = ev.force(&a[0])?;
        let y = ev.force(&a[1])?;
        if matches!(y, Value::Int(0)) || matches!(y, Value::Float(0.0)) {
            return err("division by zero");
        }
        ev.arith(crate::ast::BinOp::Div, &x, &y)
    }),
    prim!("addErrorContext", 2, |ev, a| {
        ev.force(&a[1]).or_else(|mut e| {
            let opts = CoerceOpts {
                more: false,
                copy: false,
            };
            let s = ev
                .coerce_to_string(&a[0], &opts, &mut Context::new())
                .coerced("while evaluating the error message passed to builtins.addErrorContext")?;
            e.trace.push(crate::error::Frame {
                always: true,
                ..s.to_string().into()
            });
            Err(e)
        })
    }),
    prim!("addDrvOutputDependencies", 1, |ev, a| {
        let s = ev
            .force_str(&a[0])
            .within("while evaluating the argument passed to builtins.addDrvOutputDependencies")?;
        let elems: Vec<&CtxElem> = s.ctx.iter().collect();
        let [elem] = elems.as_slice() else {
            return err(format!(
                "context of string '{}' must have exactly one element, but has {}",
                &s.s,
                elems.len()
            ));
        };
        let deep = match elem {
            CtxElem::Opaque(p) if p.ends_with(".drv") => CtxElem::DrvDeep(p.clone()),
            CtxElem::Opaque(p) => return err(format!("path '{p}' is not a derivation")),
            CtxElem::DrvDeep(p) => CtxElem::DrvDeep(p.clone()),
            CtxElem::Built { output, .. } => {
                return err(format!(
                    "`addDrvOutputDependencies` can only act on derivations, not on a derivation output such as '{output}'"
                ));
            }
        };
        Ok(Value::str_ctx(&s.s, [deep].into_iter().collect()))
    }),
    prim!("all", 2, |ev, a| {
        let f = ev.force_fn(&a[0]).arg("first", "all")?;
        for x in ev.force_list(&a[1]).arg("second", "all")?.iter() {
            if !ev.force_bool(&ev.call(&f, x.get())?).within(
                "while evaluating the return value of the function passed to builtins.all",
            )? {
                return Ok(Value::Bool(false));
            }
        }
        Ok(Value::Bool(true))
    }),
    prim!("any", 2, |ev, a| {
        let f = ev.force_fn(&a[0]).arg("first", "any")?;
        for x in ev.force_list(&a[1]).arg("second", "any")?.iter() {
            if ev.force_bool(&ev.call(&f, x.get())?).within(
                "while evaluating the return value of the function passed to builtins.any",
            )? {
                return Ok(Value::Bool(true));
            }
        }
        Ok(Value::Bool(false))
    }),
    prim!("appendContext", 2, |ev, a| {
        let s = ev.force_str(&a[0]).arg("first", "appendContext")?;
        let mut ctx = s.ctx.clone();
        for (k, v) in ev.force_attrs(&a[1]).arg("second", "appendContext")?.iter() {
            let path: Rc<str> = k.as_str().into();
            let info = ev
                .force_attrs(v)
                .within("while evaluating the value of a string context")?;
            if let Some(p) = info.get_str("path")
                && ev
                    .force_bool(&p)
                    .within("while evaluating the `path` attribute of a string context")?
            {
                ctx.insert(CtxElem::Opaque(path.clone()));
            }
            if let Some(p) = info.get_str("allOutputs")
                && ev
                    .force_bool(&p)
                    .within("while evaluating the `allOutputs` attribute of a string context")?
            {
                ctx.insert(CtxElem::DrvDeep(path.clone()));
            }
            if let Some(o) = info.get_str("outputs") {
                for o in ev
                    .force_list(&o)
                    .within("while evaluating the `outputs` attribute of a string context")?
                    .iter()
                {
                    ctx.insert(CtxElem::Built {
                        drv: path.clone(),
                        output: ev
                            .force_plain_str(o)
                            .within("while evaluating an output name within a string context")?
                            .into(),
                    });
                }
            }
        }
        Ok(Value::str_ctx(&s.s, ctx))
    }),
    prim!("attrNames", 1, |ev, a| {
        let s = ev
            .force_attrs(&a[0])
            .within("while evaluating the argument passed to builtins.attrNames")?;
        Ok(Value::list(s.iter().map(|(k, _)| k.as_value()).collect()))
    }),
    prim!("attrValues", 1, |ev, a| {
        let s = ev
            .force_attrs(&a[0])
            .within("while evaluating the argument passed to builtins.attrValues")?;
        Ok(Value::list(s.iter().map(|(_, v)| v.get()).collect()))
    }),
    prim!("baseNameOf", 1, |ev, a| {
        let mut ctx = Context::new();
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: false,
                    copy: false,
                },
                &mut ctx,
            )
            .coerced("while evaluating the first argument passed to builtins.baseNameOf")?;
        let t = s.strip_suffix('/').unwrap_or(&s);
        let b = match t.rfind('/') {
            Some(i) => &t[i + 1..],
            None => t,
        };
        Ok(Value::str_ctx(b, ctx))
    }),
    prim!("bitAnd", 2, |ev, a| Ok(Value::Int(
        ev.force_int(&a[0]).arg("first", "bitAnd")?
            & ev.force_int(&a[1]).arg("second", "bitAnd")?
    ))),
    prim!("bitOr", 2, |ev, a| Ok(Value::Int(
        ev.force_int(&a[0]).arg("first", "bitOr")? | ev.force_int(&a[1]).arg("second", "bitOr")?
    ))),
    prim!("bitXor", 2, |ev, a| Ok(Value::Int(
        ev.force_int(&a[0]).arg("first", "bitXor")?
            ^ ev.force_int(&a[1]).arg("second", "bitXor")?
    ))),
    prim!("break", 1, |ev, a| {
        ev.stop_at_break()?;
        ev.force(&a[0])
    }),
    prim!("catAttrs", 2, |ev, a| {
        let name = Sym::new(&ev.force_plain_str(&a[0]).arg("first", "catAttrs")?);
        let mut out = Vec::new();
        for x in ev.force_list(&a[1]).arg("second", "catAttrs")?.iter() {
            if let Some(v) = ev
                .force_attrs(x)
                .within("while evaluating an element in the list passed as second argument to builtins.catAttrs")?
                .get(&name) {
                out.push(v.clone());
            }
        }
        Ok(Value::list(out))
    }),
    prim!("ceil", 1, |ev, a| match ev.force(&a[0])? {
        Value::Float(f) => Ok(Value::Int(f.ceil() as i64)),
        Value::Int(n) => Ok(Value::Int(n)),
        v => ev.type_error("a float", &v).arg("first", "ceil"),
    }),
    prim!("floor", 1, |ev, a| match ev.force(&a[0])? {
        Value::Float(f) => Ok(Value::Int(f.floor() as i64)),
        Value::Int(n) => Ok(Value::Int(n)),
        v => ev.type_error("a float", &v).arg("first", "floor"),
    }),
    prim!("compareVersions", 2, |ev, a| {
        let x = ev.force_plain_str(&a[0]).arg("first", "compareVersions")?;
        let y = ev.force_plain_str(&a[1]).arg("second", "compareVersions")?;
        Ok(Value::Int(match compare_versions(&x, &y) {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        }))
    }),
    prim!("concatLists", 1, |ev, a| {
        let mut out = Vec::new();
        for l in ev.force_list(&a[0]).arg("first", "concatLists")?.iter() {
            out.extend(
                ev.force_list(l)
                    .within("while evaluating a value of the list passed to builtins.concatLists")?
                    .iter()
                    .cloned(),
            );
        }
        Ok(Value::items(out))
    }),
    prim!("concatMap", 2, |ev, a| {
        let f = ev.force_fn(&a[0]).arg("first", "concatMap")?;
        let mut out = Vec::new();
        for x in ev.force_list(&a[1]).arg("second", "concatMap")?.iter() {
            out.extend(
                ev.force_list(&ev.call(&f, x.get())?)
                    .within_with(|| {
                        crate::error::Frame::new(
                            "while evaluating the return value of the function passed to builtins.concatMap",
                            Eval::fn_pos(&f),
                        )
                    })?
                    .iter()
                    .cloned(),
            );
        }
        Ok(Value::items(out))
    }),
    prim!("concatStringsSep", 2, |ev, a| {
        let mut ctx = Context::new();
        let sep = ev.force_str(&a[0]).within(
            "while evaluating the first argument (the separator string) passed to builtins.concatStringsSep",
        )?;
        ctx.union(&sep.ctx);
        let mut out = String::new();
        let o = CoerceOpts {
            more: false,
            copy: true,
        };
        let list = ev.force_list(&a[1]).within(
            "while evaluating the second argument (the list of strings to concat) passed to builtins.concatStringsSep",
        )?;
        for (i, x) in list.iter().enumerate() {
            if i > 0 {
                out.push_str(&sep.s);
            }
            ev.append_string(&mut out, x, &o, &mut ctx).coerced(
                "while evaluating one element of the list of strings to concat passed to builtins.concatStringsSep",
            )?;
        }
        Ok(Value::str_ctx(out, ctx))
    }),
    prim!("convertHash", 1, |ev, a| {
        let args = ev.force_attrs(&a[0])?;
        let get = |k: &str| -> R<Option<String>> {
            match args.get_str(k) {
                Some(v) => Ok(Some(ev.force_plain_str(&v)?)),
                None => Ok(None),
            }
        };
        let hash = get("hash")?
            .ok_or(())
            .or_else(|_| err("convertHash: missing 'hash'"))?;
        let algo = match get("hashAlgo")? {
            Some(a) => Some(parse_algo(&a)?),
            None => None,
        };
        let fmt = get("toHashFormat")?
            .ok_or(())
            .or_else(|_| err("convertHash: missing 'toHashFormat'"))?;
        let h = Hash::parse(&hash, algo).or_else(err)?;
        Ok(Value::str(encode_hash(&h, &fmt)?))
    }),
    prim!("deepSeq", 2, |ev, a| {
        ev.deep_force(&a[0])?;
        ev.force(&a[1])
    }),
    prim!("derivationStrict", 1, |ev, a| {
        crate::derivation::derivation_strict(ev, &a[0])
    }),
    prim!("dirOf", 1, |ev, a| {
        let v = ev.force(&a[0])?;
        let dir = |s: &str| -> String {
            match s.rfind('/') {
                Some(0) => "/".into(),
                Some(i) => s[..i].into(),
                None => ".".into(),
            }
        };
        match &v {
            Value::Path(p) => {
                // A search path value keeps its accessor, and the parent is
                // taken of the path it shows (and of the file behind it).
                if let Some((label, shown, real)) = crate::parser::search_path_parts(p) {
                    // The root of the accessor has no parent.
                    if shown == "/" {
                        return Ok(Value::Path(p.clone()));
                    }
                    let real = if crate::parser::has_file(real) {
                        dir(real)
                    } else {
                        real.to_string()
                    };
                    Ok(Value::Path(
                        crate::parser::search_path_value(label, &dir(shown), &real).into(),
                    ))
                } else {
                    Ok(Value::Path(dir(p).into()))
                }
            }
            _ => {
                let mut ctx = Context::new();
                let s = ev
                    .coerce_to_string(
                        &v,
                        &CoerceOpts {
                            more: false,
                            copy: false,
                        },
                        &mut ctx,
                    )
                    .coerced("while evaluating the first argument passed to 'builtins.dirOf'")?;
                Ok(Value::str_ctx(dir(&s), ctx))
            }
        }
    }),
    prim!("elem", 2, |ev, a| {
        for x in ev.force_list(&a[1]).arg("second", "elem")?.iter() {
            if ev.eq_member(&a[0], &x.get())? {
                return Ok(Value::Bool(true));
            }
        }
        Ok(Value::Bool(false))
    }),
    prim!("elemAt", 2, |ev, a| {
        let i = ev
            .force_int(&a[1])
            .within("while evaluating the second argument passed to 'builtins.elemAt'")?;
        let l = ev
            .force_list(&a[0])
            .within("while evaluating the first argument passed to 'builtins.elemAt'")?;
        match usize::try_from(i).ok().and_then(|i| l.get(i)) {
            Some(v) => ev.force(v),
            None => err(format!(
                "'builtins.elemAt' called with index {i} on a list of size {}",
                l.len()
            )),
        }
    }),
    prim!("fetchGit", 1, crate::fetch::prim_fetch_git),
    prim!(
        "flakeRefToString",
        1,
        crate::flake::prim_flake_ref_to_string
    ),
    prim!("fetchMercurial", 1, crate::fetch::prim_fetch_mercurial),
    prim!("fetchTarball", 1, crate::fetch::prim_fetch_tarball),
    prim!("fetchTree", 1, crate::fetch::prim_fetch_tree),
    prim!("fetchurl", 1, crate::fetch::prim_fetchurl),
    prim!("filter", 2, |ev, a| {
        let l = ev.force_list(&a[1]).arg("second", "filter")?;
        if l.is_empty() {
            return Ok(Value::List(l));
        }
        let f = ev.force_fn(&a[0]).arg("first", "filter")?;
        let mut out = Vec::new();
        for x in l.iter() {
            if ev.force_bool(&ev.call(&f, x.get())?).within(
                "while evaluating the return value of the filtering function passed to builtins.filter",
            )? {
                out.push(x.clone());
            }
        }
        if out.len() == l.len() {
            return Ok(Value::List(l));
        }
        Ok(Value::items(out))
    }),
    prim!("filterSource", 2, |ev, a| {
        let mut ctx = Context::new();
        let p = ev.coerce_to_path_value(&a[1], &mut ctx).within(
            "while evaluating the second argument (the path to filter) passed to 'builtins.filterSource'",
        )?;
        ev.force_fn(&a[0]).arg("first", "filterSource")?;
        let name = path_name(&p);
        let method = FileIngestion::Recursive;
        add_value_to_store(ev, &p, &ctx, &name, Some(a[0].clone()), method, None)
    }),
    prim!("findFile", 2, |ev, a| find_file(
        ev,
        &a[0],
        &ev.force_plain_str(&a[1]).arg("second", "findFile")?
    )),
    prim!("foldl'", 3, |ev, a| {
        // The initial accumulator is forced only for an empty list; each
        // result of the function is forced before the next step.
        let f = ev.force_fn(&a[0]).arg("first", "foldlStrict")?;
        let list = ev.force_list(&a[2]).arg("third", "foldlStrict")?;
        let mut acc = a[1].clone();
        for x in list.iter() {
            acc = ev.force(&ev.call2(&f, acc, (x.clone()).get())?)?;
        }
        ev.force(&acc)
    }),
    prim!("fromJSON", 1, |ev, a| {
        let s = ev.force_plain_str(&a[0]).arg("first", "fromJSON")?;
        crate::print::from_json(&s)
    }),
    prim!("fromTOML", 1, |ev, a| {
        let timestamps = ev
            .opts
            .experimental_features
            .contains("parse-toml-timestamps");
        let s = ev
            .force_plain_str(&a[0])
            .within("while evaluating the argument passed to builtins.fromTOML")?;
        crate::toml::from_toml_with(&s, timestamps)
    }),
    prim!("functionArgs", 1, |ev, a| match ev.force(&a[0])? {
        Value::Lambda(def, _) => Ok(Value::Attrs(match &def.get().formals {
            Some(f) => f.args.get_or_init(|| f.function_args()).clone(),
            None => Attrs::default(),
        })),
        Value::PrimOp(_) => Ok(Value::Attrs(Attrs::default())),
        _ => err("'functionArgs' requires a function"),
    }),
    prim!("genList", 2, |ev, a| {
        let n = ev.force_int(&a[1]).arg("second", "genList")?;
        if n < 0 {
            return err(format!("cannot create list of size {n}"));
        }
        ev.force_fn(&a[0]).arg("first", "genList")?;
        let f = Rc::new(a[0].clone());
        Ok(Value::list(
            (0..n)
                .map(|i| Value::app_thunk(f.clone(), Value::Int(i)))
                .collect(),
        ))
    }),
    prim!("genericClosure", 1, generic_closure),
    prim!("getFlake", 1, crate::flake::prim_get_flake),
    prim!("getAttr", 2, |ev, a| {
        let k = ev.force_plain_str(&a[0]).arg("first", "getAttr")?;
        match ev.force_attrs(&a[1]).arg("second", "getAttr")?.item_str(&k) {
            Some(v) => ev.force(v),
            None => err(format!("attribute '{k}' missing"))
                .within("in the attribute set under consideration"),
        }
    }),
    prim!("getContext", 1, |ev, a| {
        let s = ev
            .force_str(&a[0])
            .within("while evaluating the argument passed to builtins.getContext")?;
        let mut m: BTreeMap<String, (bool, bool, Vec<String>)> = BTreeMap::new();
        for c in &s.ctx {
            match c {
                CtxElem::Opaque(p) => m.entry(p.to_string()).or_default().0 = true,
                CtxElem::DrvDeep(p) => m.entry(p.to_string()).or_default().1 = true,
                CtxElem::Built { drv, output } => m
                    .entry(drv.to_string())
                    .or_default()
                    .2
                    .push(output.to_string()),
            }
        }
        let entries = m
            .into_iter()
            .map(|(k, (path, all, outs))| {
                let mut info = Vec::new();
                if path {
                    info.push((Sym::new("path"), Value::Bool(true)));
                }
                if all {
                    info.push((Sym::new("allOutputs"), Value::Bool(true)));
                }
                if !outs.is_empty() {
                    info.push((
                        Sym::new("outputs"),
                        Value::list(outs.into_iter().map(Value::str).collect()),
                    ));
                }
                (Sym::new(&k), Value::attrs(Attrs::from_unsorted(info)))
            })
            .collect();
        Ok(Value::attrs(Attrs::from_unsorted(entries)))
    }),
    prim!("getEnv", 1, |ev, a| {
        let k = ev.force_plain_str(&a[0]).arg("first", "getEnv")?;
        if ev.is_restricted() {
            return Ok(Value::str(""));
        }
        Ok(Value::str(std::env::var(k).unwrap_or_default()))
    }),
    prim!("groupBy", 2, |ev, a| {
        let f = ev.force_fn(&a[0]).arg("first", "groupBy")?;
        let mut m: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for x in ev.force_list(&a[1]).arg("second", "groupBy")?.iter() {
            let k = ev.force_plain_str(&ev.call(&f, x.get())?).within(
                "while evaluating the return value of the grouping function passed to builtins.groupBy",
            )?;
            m.entry(k).or_default().push((x.clone()).get());
        }
        Ok(Value::attrs(Attrs::from_unsorted(
            m.into_iter()
                .map(|(k, v)| (Sym::new(&k), Value::list(v)))
                .collect(),
        )))
    }),
    prim!("hasAttr", 2, |ev, a| {
        let k = ev.force_plain_str(&a[0]).arg("first", "hasAttr")?;
        let set = ev.force_attrs(&a[1]).arg("second", "hasAttr")?;
        Ok(Value::Bool(set.get_str(&k).is_some()))
    }),
    prim!("hasContext", 1, |ev, a| Ok(Value::Bool(
        !ev.force_str(&a[0])
            .within("while evaluating the argument passed to builtins.hasContext")?
            .ctx
            .is_empty()
    ))),
    prim!("hashFile", 2, |ev, a| {
        let algo = parse_algo(&ev.force_plain_str(&a[0]).arg("first", "hashFile")?)?;
        let mut ctx = Context::new();
        let p = ev
            .coerce_to_path_value(&a[1], &mut ctx)
            .within("while realising the context of a path")?;
        let p = realise_context(ev, p.to_string(), &ctx)?;
        let data = read_file(ev, &p)?;
        Ok(Value::str(Hash::digest(algo, &data).to_base16()))
    }),
    prim!("hashString", 2, |ev, a| {
        let algo = parse_algo(&ev.force_plain_str(&a[0]).arg("first", "hashString")?)?;
        let s = ev.force_str(&a[1]).arg("second", "hashString")?;
        Ok(Value::str(Hash::digest(algo, s.s.as_bytes()).to_base16()))
    }),
    prim!("head", 1, |ev, a| match ev
        .force_list(&a[0])
        .within("while evaluating the first argument passed to 'builtins.head'")?
        .first()
    {
        Some(v) => ev.force(v),
        None => err("'builtins.head' called on an empty list"),
    }),
    prim!("import", 1, |ev, a| {
        let p = realised_path(ev, &a[0])?;
        match crate::derivation::imported(ev, &p)? {
            Some(v) => Ok(v),
            None => ev.import(&p),
        }
    }),
    prim!("intersectAttrs", 2, |ev, a| {
        let x = ev.force_attrs(&a[0]).arg("first", "intersectAttrs")?;
        let y = ev.force_attrs(&a[1]).arg("second", "intersectAttrs")?;
        Ok(Value::Attrs(Attrs::intersected(&x, &y)))
    }),
    prim!("isAttrs", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Attrs(_)
    )))),
    prim!("isBool", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Bool(_)
    )))),
    prim!("isFloat", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Float(_)
    )))),
    prim!("isFunction", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Lambda(..) | Value::PrimOp(_)
    )))),
    prim!("isInt", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Int(_)
    )))),
    prim!("isList", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::List(_)
    )))),
    prim!("isNull", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Null
    )))),
    prim!("isPath", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Path(_)
    )))),
    prim!("isString", 1, |ev, a| Ok(Value::Bool(matches!(
        ev.force(&a[0])?,
        Value::Str(_)
    )))),
    prim!("length", 1, |ev, a| Ok(Value::Int(
        ev.force_list(&a[0]).arg("first", "length")?.len() as i64
    ))),
    prim!("lessThan", 2, |ev, a| Ok(Value::Bool(
        ev.compare(&a[0], &a[1])? == Ordering::Less
    ))),
    prim!("listToAttrs", 1, |ev, a| {
        let l = ev
            .force_list(&a[0])
            .within("while evaluating the argument passed to builtins.listToAttrs")?;
        let mut v = Vec::with_capacity(l.len());
        for x in l.iter() {
            let e = ev
                .force_attrs(x)
                .within("while evaluating an element of the list passed to builtins.listToAttrs")?;
            let pair = "in a {name=...; value=...;} pair";
            let name = ev.required(&e, "name", pair)?;
            let at = e.position(&ev.syms.name);
            let name = ev.force_plain_str(&name).map_err(|mut e| {
                e.pos = e.pos.or(at);
                e
            });
            let name = name.within_with(|| {
                crate::error::Frame::new(
                    "while evaluating the `name` attribute of an element of the list passed to builtins.listToAttrs",
                    at,
                )
            })?;
            let k = Sym::new(&name);
            let value = ev.required(&e, "value", pair)?;
            v.push((k, value, e.position(&ev.syms.value)));
        }
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        Ok(Value::Attrs(Attrs::from_defined(v)))
    }),
    prim!("map", 2, |ev, a| {
        let l = ev.force_list(&a[1]).arg("second", "map")?;
        if !l.is_empty() {
            ev.force_fn(&a[0]).arg("first", "map")?;
        }
        let f = Rc::new(a[0].clone());
        Ok(Value::list(
            l.iter()
                .map(|x| Value::app_thunk(f.clone(), x.get()))
                .collect(),
        ))
    }),
    prim!("mapAttrs", 2, |ev, a| {
        let s = ev.force_attrs(&a[1]).arg("second", "mapAttrs")?;
        let call = Rc::new((a[0].clone(), s.clone()));
        Ok(Value::Attrs(s.map_names(|k| {
            Value::LazyAttr(MapRef::new(call.clone()), k.clone())
        })))
    }),
    prim!("match", 2, |ev, a| {
        let re = regex(ev, &ev.force_plain_str(&a[0]).arg("first", "match")?, true)?;
        let s = ev.force_str(&a[1]).arg("second", "match")?;
        match re.captures(&s.s) {
            None => Ok(Value::Null),
            Some(c) => Ok(Value::list(
                (1..c.len())
                    .map(|i| c.get(i).map_or(Value::Null, |m| Value::str(m.as_str())))
                    .collect(),
            )),
        }
    }),
    prim!("parseFlakeRef", 1, crate::flake::prim_parse_flake_ref),
    prim!("parseDrvName", 1, |ev, a| {
        let s = ev.force_plain_str(&a[0]).arg("first", "parseDrvName")?;
        let s = s.as_str();
        let b = s.as_bytes();
        let split = (0..b.len())
            .find(|&i| b[i] == b'-' && b.get(i + 1).is_some_and(|c| !c.is_ascii_alphabetic()));
        let (n, v) = match split {
            Some(i) => (&s[..i], &s[i + 1..]),
            None => (s, ""),
        };
        Ok(Value::attrs(Attrs::from_unsorted(vec![
            (Sym::new("name"), Value::str(n)),
            (Sym::new("version"), Value::str(v)),
        ])))
    }),
    prim!("partition", 2, |ev, a| {
        let f = ev.force_fn(&a[0]).arg("first", "partition")?;
        let (mut right, mut wrong) = (Vec::new(), Vec::new());
        for x in ev.force_list(&a[1]).arg("second", "partition")?.iter() {
            if ev.force_bool(&ev.call(&f, x.get())?).within(
                "while evaluating the return value of the partition function passed to builtins.partition",
            )? {
                right.push(x.clone());
            } else {
                wrong.push(x.clone());
            }
        }
        Ok(Value::attrs(Attrs::from_unsorted(vec![
            (Sym::new("right"), Value::items(right)),
            (Sym::new("wrong"), Value::items(wrong)),
        ])))
    }),
    prim!("path", 1, |ev, a| {
        let args = ev
            .force_attrs(&a[0])
            .within("while evaluating the argument passed to 'builtins.path'")?;
        for (k, _) in args.iter() {
            if !matches!(
                k.as_str(),
                "path" | "name" | "filter" | "recursive" | "sha256"
            ) {
                return err(format!(
                    "unsupported argument '{}' to 'builtins.path'",
                    k.as_str()
                ));
            }
        }
        let mut ctx = Context::new();
        let Some(p) = args.get_str("path") else {
            return err(
                "missing required 'path' attribute in the first argument to 'builtins.path'",
            );
        };
        let p = ev
            .coerce_to_path_value(&p, &mut ctx)
            .within("while evaluating the 'path' attribute passed to 'builtins.path'")?;
        let name = match args.get_str("name") {
            Some(n) => ev
                .force_plain_str(&n)
                .within("while evaluating the `name` attribute passed to builtins.path")?,
            None => String::new(),
        };
        let name = if name.is_empty() { path_name(&p) } else { name };
        let filter = args.get_str("filter");
        if let Some(f) = &filter {
            ev.force_fn(f)
                .within("while evaluating the `filter` parameter passed to builtins.path")?;
        }
        let recursive = match args.get_str("recursive") {
            Some(r) => ev
                .force_bool(&r)
                .within("while evaluating the `recursive` attribute passed to builtins.path")?,
            None => true,
        };
        let method = if recursive {
            FileIngestion::Recursive
        } else {
            FileIngestion::Flat
        };
        let expected = match args.get_str("sha256") {
            Some(h) => {
                let h = ev
                    .force_plain_str(&h)
                    .within("while evaluating the `sha256` attribute passed to builtins.path")?;
                Some(if h.is_empty() {
                    crate::derivation::empty_hash(HashAlgo::Sha256)
                } else {
                    Hash::parse(&h, Some(HashAlgo::Sha256)).or_else(err)?
                })
            }
            None => None,
        };
        add_value_to_store(ev, &p, &ctx, &name, filter, method, expected)
    }),
    prim!("pathExists", 1, |ev, a| {
        match path_exists(ev, &a[0]) {
            // What must not be read is not there.
            Err(e) if e.kind == ErrKind::Restricted => Ok(Value::Bool(false)),
            r => r.map(Value::Bool),
        }
    }),
    prim!("placeholder", 1, |ev, a| {
        let o = ev.force_plain_str(&a[0]).arg("first", "placeholder")?;
        Ok(Value::str(format!(
            "/{}",
            Hash::sha256(format!("nix-output:{o}").as_bytes()).to_nix32()
        )))
    }),
    prim!("readDir", 1, |ev, a| {
        let p = realised_path(ev, &a[0])?;
        let path = crate::parser::real_path(&p);
        // The corepkgs accessor holds only files, never a directory.
        if path
            .strip_prefix("/__corepkgs__/")
            .and_then(corepkg)
            .is_some()
        {
            return err(format!("'{}' is not a directory", reader_name(&p)));
        }
        if path == "/__corepkgs__" {
            // The accessor root holds its one file.
            return Ok(Value::attrs(Attrs::from_unsorted(vec![(
                Sym::new("fetchurl.nix"),
                Value::str("regular"),
            )])));
        }
        if !crate::parser::has_file(path) {
            return err(format!("path '{}' does not exist", reader_name(&p)));
        }
        let dir = ev.real_path(path)?;
        let rd = std::fs::read_dir(ev.host_path(path, true)?).or_else(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                err(format!("path '{}' does not exist", reader_name(&p)))
            }
            std::io::ErrorKind::NotADirectory => err(format!("'{dir}' is not a directory")),
            _ => err(format!("reading directory '{}': {e}", reader_name(&p))),
        })?;
        let mut v = Vec::new();
        for e in rd {
            let e = e.or_else(|e| err(e.to_string()))?;
            if !ev.may_read(&format!("{dir}/{}", e.file_name().to_string_lossy())) {
                continue;
            }
            let ft = e.file_type().or_else(|e| err(e.to_string()))?;
            let t = file_type_name(&ft);
            v.push((Sym::new(&e.file_name().to_string_lossy()), Value::str(t)));
        }
        Ok(Value::attrs(Attrs::from_unsorted(v)))
    }),
    prim!("readFile", 1, |ev, a| {
        let p = realised_path(ev, &a[0])?;
        let data = read_file(ev, &p)?;
        Ok(Value::str(String::from_utf8_lossy(&data)))
    }),
    prim!("readFileType", 1, |ev, a| {
        let p = realised_path(ev, &a[0])?;
        let path = crate::parser::real_path(&p);
        if path
            .strip_prefix("/__corepkgs__/")
            .and_then(corepkg)
            .is_some()
        {
            return Ok(Value::str("regular"));
        }
        if path == "/__corepkgs__" {
            return Ok(Value::str("directory"));
        }
        if !crate::parser::has_file(path) {
            return err(format!("path '{}' does not exist", reader_name(&p)));
        }
        let md =
            std::fs::symlink_metadata(ev.host_path(path, false)?).or_else(|e| match e.kind() {
                std::io::ErrorKind::NotFound => {
                    err(format!("path '{}' does not exist", reader_name(&p)))
                }
                _ => err(format!("reading '{}': {e}", reader_name(&p))),
            })?;
        Ok(Value::str(file_type_name(&md.file_type())))
    }),
    prim!("removeAttrs", 2, |ev, a| {
        let s = ev.force_attrs(&a[0]).arg("first", "removeAttrs")?;
        let names: BTreeSet<String> = ev
            .force_list(&a[1])
            .arg("second", "removeAttrs")?
            .iter()
            .map(|n| {
                ev.force_plain_str(n).within(
                    "while evaluating the values of the second argument passed to builtins.removeAttrs",
                )
            })
            .collect::<R<_>>()?;
        if names.is_empty() {
            return Ok(Value::Attrs(s));
        }
        Ok(Value::Attrs(Attrs::filtered(&s, |k| {
            !names.contains(k.as_str())
        })))
    }),
    prim!("replaceStrings", 3, replace_strings),
    prim!("scopedImport", 2, |ev, a| {
        let scope = ev.force_attrs(&a[0]).arg("first", "scopedImport")?;
        let p = realised_path(ev, &a[1])?;
        match crate::derivation::imported(ev, &p)? {
            Some(v) => Ok(v),
            None => ev.scoped_import(&p, &scope),
        }
    }),
    prim!("seq", 2, |ev, a| {
        ev.force(&a[0])?;
        ev.force(&a[1])
    }),
    prim!("sort", 2, |ev, a| {
        // Nix bounds these before it looks at the comparator: an empty list
        // never calls it, and every element is forced before the sort.
        let l = ev.force_list(&a[1]).arg("second", "sort")?;
        if l.is_empty() {
            return Ok(Value::List(l));
        }
        let f = ev.force_fn(&a[0]).arg("first", "sort")?;
        let mut v = Vec::with_capacity(l.len());
        for x in l.iter() {
            v.push(ev.force(&x.get())?);
        }
        peeksort(&mut v, &mut |x, y| {
            ev.force_bool(&ev.call2(&f, x.clone(), y.clone())?).within(
                "while evaluating the return value of the sorting function passed to builtins.sort",
            )
        })?;
        Ok(Value::list(v))
    }),
    prim!("split", 2, |ev, a| {
        let re = regex(ev, &ev.force_plain_str(&a[0]).arg("first", "split")?, false)?;
        let s = ev.force_str(&a[1]).arg("second", "split")?;
        // Matches are found as std::regex_iterator finds them: the search
        // goes on at the end of a match, where an empty match counts too,
        // and moves one character past an empty match.
        let text = &s.s;
        let mut out = Vec::new();
        let mut last = 0;
        let mut pos = 0;
        while pos <= text.len() {
            let Some(c) = re.captures_at(text, pos) else {
                break;
            };
            let m = c.get(0).unwrap();
            out.push(Value::str(&text[last..m.start()]));
            out.push(Value::list(
                (1..c.len())
                    .map(|i| c.get(i).map_or(Value::Null, |g| Value::str(g.as_str())))
                    .collect(),
            ));
            last = m.end();
            pos = if m.is_empty() {
                match text[m.end()..].chars().next() {
                    Some(ch) => m.end() + ch.len_utf8(),
                    None => break,
                }
            } else {
                m.end()
            };
        }
        out.push(Value::str(&text[last..]));
        Ok(Value::list(out))
    }),
    prim!("splitVersion", 1, |ev, a| {
        let s = ev.force_plain_str(&a[0]).arg("first", "splitVersion")?;
        let mut rest = s.as_str();
        let mut out = Vec::new();
        loop {
            let (c, r) = next_component(rest);
            if c.is_empty() {
                break;
            }
            out.push(Value::str(c));
            rest = r;
        }
        Ok(Value::list(out))
    }),
    prim!("storePath", 1, |ev, a| {
        let mut ctx = Context::new();
        let p = ev
            .coerce_to_path_value(&a[0], &mut ctx)
            .within("while evaluating the first argument passed to 'builtins.storePath'")?;
        if ev.opts.pure {
            return err("'builtins.storePath' is not allowed in pure evaluation mode");
        }
        if crate::parser::search_path_parts(&p).is_some() {
            return err(format!(
                "path '{}' is not in the Nix store",
                ev.path_display(&p)
            ));
        }
        let (sp, _) = ev
            .store
            .dir
            .to_store_path(&p)
            .ok_or(())
            .or_else(|_| err(format!("path '{p}' is not in the Nix store")))?;
        let s = ev.store.dir.print(&sp);
        // Like Nix, fetch the path from a substituter when it is missing;
        // paths in the host's store at the same location count as present.
        if !ev.read_only.get() {
            ev.store.hold(&sp);
        }
        if !ev.read_only.get() && !ev.store.is_readable(&sp) {
            match ev.realiser.get() {
                Some(r) => r.ensure(&ev.store, &sp),
                None => ev.store.ensure_path(&sp),
            }
            .or_else(err)?;
        }
        ctx.insert(CtxElem::Opaque(s.as_str().into()));
        Ok(Value::str_ctx(s, ctx))
    }),
    prim!("stringLength", 1, |ev, a| {
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut Context::new(),
            )
            .coerced("while evaluating the argument passed to builtins.stringLength")?;
        Ok(Value::Int(s.len() as i64))
    }),
    prim!("substring", 3, |ev, a| {
        let start = ev.force_int(&a[0]).within(
            "while evaluating the first argument (the start offset) passed to builtins.substring",
        )?;
        if start < 0 {
            return err("negative start position in 'substring'");
        }
        let len = ev.force_int(&a[1]).within(
            "while evaluating the second argument (the substring length) passed to builtins.substring",
        )?;
        let mut ctx = Context::new();
        let s = ev
            .coerce_to_string(
                &a[2],
                &CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut ctx,
            )
            .coerced(
                "while evaluating the third argument (the string) passed to builtins.substring",
            )?;
        let b = s.as_bytes();
        let start = (start as usize).min(b.len());
        let end = if len < 0 {
            b.len()
        } else {
            start.saturating_add(len as usize).min(b.len())
        };
        Ok(Value::str_ctx(String::from_utf8_lossy(&b[start..end]), ctx))
    }),
    prim!("tail", 1, |ev, a| {
        let l = ev
            .force_list(&a[0])
            .within("while evaluating the first argument passed to 'builtins.tail'")?;
        if l.is_empty() {
            return err("'builtins.tail' called on an empty list");
        }
        Ok(Value::items(l[1..].to_vec()))
    }),
    prim!("throw", 1, |ev, a| {
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut Context::new(),
            )
            .coerced("while evaluating the error message passed to builtin.throw")?;
        err_kind(ErrKind::Throw, s)
    }),
    prim!("toFile", 2, |ev, a| {
        let name = ev.force_plain_str(&a[0]).arg("first", "toFile")?;
        let c = ev.force_str(&a[1]).arg("second", "toFile")?;
        let mut refs = BTreeSet::new();
        for e in &c.ctx {
            match e {
                CtxElem::Opaque(p) => {
                    refs.insert(ev.store.dir.parse(p).or_else(err)?);
                }
                _ => {
                    return err(format!(
                        "in 'toFile': the file named '{name}' must not contain a reference to a derivation"
                    ));
                }
            }
        }
        let p = ev.store_text(&name, c.s.as_bytes(), &refs).or_else(err)?;
        ev.allow(&p);
        let s = ev.store.dir.print(&p);
        Ok(Value::str_ctx(
            s.clone(),
            [CtxElem::Opaque(s.as_str().into())].into(),
        ))
    }),
    prim!("toJSON", 1, |ev, a| {
        let mut ctx = Context::new();
        let mut out = String::new();
        crate::print::to_json(ev, &a[0], &mut out, &mut ctx)?;
        Ok(Value::str_ctx(out, ctx))
    }),
    prim!("toPath", 1, |ev, a| {
        let mut ctx = Context::new();
        let v = ev.force(&a[0])?;
        // Nix renders a path as its accessor shows it; only a non-path is
        // coerced, and then it is already an absolute path string.
        let p = match &v {
            Value::Path(p) => crate::parser::displayed_path(p).to_string(),
            _ => ev.coerce_to_path(&v, &mut ctx).arg("first", "toPath")?,
        };
        Ok(Value::str_ctx(canon_path(&p), ctx))
    }),
    prim!("toString", 1, |ev, a| {
        let mut ctx = Context::new();
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: true,
                    copy: false,
                },
                &mut ctx,
            )
            .coerced("while evaluating the first argument passed to builtins.toString")?;
        Ok(Value::str_ctx(s, ctx))
    }),
    prim!("toXML", 1, |ev, a| {
        let (s, ctx) = crate::xml::to_xml(ev, &a[0])?;
        Ok(Value::str_ctx(s, ctx))
    }),
    prim!("trace", 2, |ev, a| {
        print_trace(ev, &a[0])?;
        ev.stop_at_message(false)?;
        ev.force(&a[1])
    }),
    prim!("traceVerbose", 2, |ev, a| {
        if ev.opts.trace_verbose {
            print_trace(ev, &a[0])?;
        }
        ev.force(&a[1])
    }),
    prim!("tryEval", 1, |ev, a| {
        let (ok, v) = match ev.trying(|| ev.force(&a[0])) {
            Ok(v) => (true, v),
            Err(e) if matches!(e.kind, ErrKind::Throw | ErrKind::Assert) => {
                (false, Value::Bool(false))
            }
            Err(e) => return Err(e),
        };
        Ok(Value::attrs(Attrs::from_unsorted(vec![
            (Sym::new("success"), Value::Bool(ok)),
            (Sym::new("value"), v),
        ])))
    }),
    prim!("typeOf", 1, |ev, a| Ok(Value::str(
        ev.force(&a[0])?.type_name()
    ))),
    // Like Nix, both coerce: a derivation gives its outPath, a path is
    // copied to the store.
    prim!("unsafeDiscardOutputDependency", 1, |ev, a| {
        let mut c = Context::new();
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut c,
            )
            .coerced(
                "while evaluating the argument passed to builtins.unsafeDiscardOutputDependency",
            )?;
        let ctx = c
            .iter()
            .map(|c| match c {
                CtxElem::DrvDeep(p) => CtxElem::Opaque(p.clone()),
                c => c.clone(),
            })
            .collect();
        Ok(Value::str_ctx(s, ctx))
    }),
    prim!("unsafeDiscardStringContext", 1, |ev, a| {
        let s = ev
            .coerce_to_string(
                &a[0],
                &CoerceOpts {
                    more: false,
                    copy: true,
                },
                &mut Context::new(),
            )
            .coerced(
                "while evaluating the argument passed to builtins.unsafeDiscardStringContext",
            )?;
        Ok(Value::str(s))
    }),
    prim!("unsafeGetAttrPos", 2, |ev, a| {
        let name = Sym::new(&ev.force_plain_str(&a[0]).arg("first", "unsafeGetAttrPos")?);
        let set = ev.force_attrs(&a[1]).arg("second", "unsafeGetAttrPos")?;
        Ok(match set.position(&name).filter(|_| set.contains(&name)) {
            Some(pos) => ev.pos_value(pos),
            None => Value::Null,
        })
    }),
    prim!("warn", 2, |ev, a| {
        let s = ev
            .force_str(&a[0])
            .within("while evaluating the first argument; the message passed to builtins.warn")?
            .s
            .to_string();
        let text = format!("evaluation warning: {s}");
        cranix_fetchers::message(cranix_fetchers::LEVEL_WARN, &text);
        ev.stop_at_message(true)?;
        if ev.abort_on_warn.get() {
            return err_kind(
                ErrKind::Abort,
                "aborting to reveal stack trace of warning, as abort-on-warn is set",
            );
        }
        ev.force(&a[1])
    }),
    prim!("zipAttrsWith", 2, |ev, a| {
        let mut m: BTreeMap<Sym, Vec<Value>> = BTreeMap::new();
        ev.force_fn(&a[0]).arg("first", "zipAttrsWith")?;
        for s in ev.force_list(&a[1]).arg("second", "zipAttrsWith")?.iter() {
            let set = ev.force_attrs(s).within(
                "while evaluating a value of the list passed as second argument to builtins.zipAttrsWith",
            )?;
            for (k, v) in set.iter() {
                m.entry(k.clone()).or_default().push(v.get());
            }
        }
        let f = Rc::new(a[0].clone());
        Ok(Value::attrs(Attrs::from_sorted(
            m.into_iter()
                .map(|(k, vs)| {
                    (
                        k.clone(),
                        Value::attr_app_thunk(f.clone(), k, Value::list(vs)),
                    )
                })
                .collect(),
        )))
    }),
];

/// Names exposed directly in the base environment, besides `__<name>`.
const TOP_LEVEL: &[&str] = &[
    "abort",
    "baseNameOf",
    "break",
    "derivationStrict",
    "dirOf",
    "fetchGit",
    "fetchMercurial",
    "fetchTarball",
    "fetchTree",
    "fromTOML",
    "import",
    "isNull",
    "map",
    "placeholder",
    "removeAttrs",
    "scopedImport",
    "throw",
    "toString",
];

/// Nix's `derivation`, with the comment that `:doc derivation` shows.
const DERIVATION_NIX: &str = concat!("\n", include_str!("derivation-internal.nix"));

const FETCHURL_NIX: &str = "\n{\n  system ? \"\", # obsolete\n  url,\n  hash ? \"\", # an SRI hash\n\n  # Legacy hash specification\n  md5 ? \"\",\n  sha1 ? \"\",\n  sha256 ? \"\",\n  sha512 ? \"\",\n  outputHash ?\n    if hash != \"\" then\n      hash\n    else if sha512 != \"\" then\n      sha512\n    else if sha1 != \"\" then\n      sha1\n    else if md5 != \"\" then\n      md5\n    else\n      sha256,\n  outputHashAlgo ?\n    if hash != \"\" then\n      \"\"\n    else if sha512 != \"\" then\n      \"sha512\"\n    else if sha1 != \"\" then\n      \"sha1\"\n    else if md5 != \"\" then\n      \"md5\"\n    else\n      \"sha256\",\n\n  executable ? false,\n  unpack ? false,\n  name ? baseNameOf (toString url),\n  impure ? false,\n}:\n\nderivation (\n  {\n    builder = \"builtin:fetchurl\";\n\n    # New-style output content requirements.\n    outputHashMode = if unpack || executable then \"recursive\" else \"flat\";\n\n    inherit\n      name\n      url\n      executable\n      unpack\n      ;\n\n    system = \"builtin\";\n\n    # No need to double the amount of network traffic\n    preferLocalBuild = true;\n\n    # This attribute does nothing; it's here to avoid changing evaluation results.\n    impureEnvVars = [\n      \"http_proxy\"\n      \"https_proxy\"\n      \"ftp_proxy\"\n      \"all_proxy\"\n      \"no_proxy\"\n    ];\n\n    # To make \"nix-prefetch-url\" work.\n    urls = [ url ];\n  }\n  // (if impure then { __impure = true; } else { inherit outputHashAlgo outputHash; })\n)\n";

fn path_exists(ev: &Eval, v: &Value) -> R<bool> {
    let mut ctx = Context::new();
    let p = ev
        .coerce_to_path_value(v, &mut ctx)
        .within("while realising the context of a path")?;
    let p = realise_context(ev, p.to_string(), &ctx)?;
    // A trailing `/` or `/.` asks whether the path is a directory.
    if let Some((_, shown, real)) = crate::parser::search_path_parts(&p) {
        let must_be_dir = shown.ends_with('/') || shown.ends_with("/.");
        return Ok(search_path_exists(shown, real, must_be_dir));
    }
    let must_be_dir = p.ends_with('/') || p.ends_with("/.");
    let real = ev.host_path(&p, must_be_dir)?;
    // The last component is not followed, so a dangling symlink exists.
    Ok(match must_be_dir {
        true => real.is_dir(),
        false => real.symlink_metadata().is_ok(),
    })
}

/// Builds the base environment: its names (slot order) and values.
pub fn globals(opts: &Options) -> (Vec<Sym>, Vec<Value>) {
    let mut builtins: Vec<(Sym, Value)> = Vec::new();
    let mut top: Vec<(Sym, Value)> = Vec::new();
    for op in PRIMOPS {
        let v = Value::PrimOp(PrimOpApp::new(op, Vec::new()));
        builtins.push((Sym::new(op.name), v.clone()));
        top.push((Sym::new(&format!("__{}", op.name)), v.clone()));
        if TOP_LEVEL.contains(&op.name) {
            top.push((Sym::new(op.name), v));
        }
    }
    let derivation = Value::native(|ev| {
        let e = ev.parse(
            DERIVATION_NIX,
            "«nix-internal»/derivation-internal.nix",
            "/",
        )?;
        ev.eval(e, &ev.base_env().clone())
    });
    let nix_path = Value::list(
        opts.search_path
            .iter()
            .map(|(prefix, path)| {
                Value::attrs(Attrs::from_unsorted(vec![
                    (Sym::new("prefix"), Value::str(prefix.as_str())),
                    (Sym::new("path"), Value::str(path.as_str())),
                ]))
            })
            .collect(),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let consts: Vec<(&str, Value)> = vec![
        ("true", Value::Bool(true)),
        ("false", Value::Bool(false)),
        ("null", Value::Null),
        ("currentSystem", Value::str(opts.system.as_str())),
        ("currentTime", Value::Int(now)),
        ("langVersion", Value::Int(6)),
        ("nixVersion", Value::str(cranix_core::NIX_VERSION)),
        ("nixPath", nix_path),
        ("derivation", derivation),
    ];
    for (k, v) in consts {
        // Pure expressions must not see where and when they are evaluated.
        if opts.pure && matches!(k, "currentSystem" | "currentTime") {
            continue;
        }
        builtins.push((Sym::new(k), v.clone()));
        if matches!(k, "true" | "false" | "null" | "derivation") {
            top.push((Sym::new(k), v));
        } else {
            top.push((Sym::new(&format!("__{k}")), v));
        }
    }
    // storeDir depends on the store; it is filled in lazily.
    let store_dir = Value::native(|ev| Ok(Value::str(ev.store.dir.as_str())));
    builtins.push((Sym::new("storeDir"), store_dir.clone()));
    top.push((Sym::new("__storeDir"), store_dir));

    // `builtins.builtins` refers to the set itself.
    let selfref = ThunkRef::new(ThunkState::Blackhole);
    builtins.push((Sym::new("builtins"), Value::Thunk(selfref.clone())));
    let set = Value::attrs(Attrs::from_unsorted(builtins));
    selfref.put(ThunkState::Done(set.clone()));
    top.push((Sym::new("builtins"), set));

    top.sort_by(|a, b| a.0.cmp(&b.0));
    top.dedup_by(|a, b| a.0 == b.0);
    top.into_iter().unzip()
}

/// Source of `<nix/fetchurl.nix>`, served from the evaluator itself.
pub fn corepkg(name: &str) -> Option<&'static str> {
    match name {
        "fetchurl.nix" => Some(FETCHURL_NIX),
        _ => None,
    }
}

fn parse_algo(s: &str) -> R<HashAlgo> {
    // Nix knows the name of an algorithm that is off.
    let kind = match s {
        "blake3" => ErrKind::Other,
        _ => ErrKind::Usage,
    };
    HashAlgo::parse(s).or_else(|e| crate::error::err_kind(kind, e))
}

fn encode_hash(h: &Hash, fmt: &str) -> R<String> {
    if fmt == "base32" {
        cranix_fetchers::warn("\"base32\" is a deprecated alias for hash format \"nix32\".");
    }
    Ok(match fmt {
        "base16" => h.encode(Encoding::Base16, false),
        "nix32" | "base32" => h.encode(Encoding::Nix32, false),
        "base64" => h.encode(Encoding::Base64, false),
        "sri" => h.to_sri(),
        f => {
            let message =
                format!("unknown hash format '{f}', expect 'base16', 'base32', 'base64', or 'sri'");
            return crate::error::err_kind(ErrKind::Usage, message);
        }
    })
}

fn file_type_name(ft: &std::fs::FileType) -> &'static str {
    if ft.is_symlink() {
        "symlink"
    } else if ft.is_dir() {
        "directory"
    } else if ft.is_file() {
        "regular"
    } else {
        "unknown"
    }
}

/// The name a reader's path is reported by in errors: the form the accessor
/// shows for a search path value, the real path for anything else.
fn reader_name(p: &str) -> String {
    crate::parser::shown_form(p).unwrap_or_else(|| crate::parser::real_path(p).to_string())
}

/// Whether a search path value names something: the accessor root is a
/// directory, a corepkg is a memory file, and any other name below an
/// accessor does not exist.
fn search_path_exists(shown: &str, real: &str, must_be_dir: bool) -> bool {
    if shown == "/" {
        return true;
    }
    if must_be_dir {
        return false;
    }
    real.strip_prefix("/__corepkgs__/")
        .and_then(corepkg)
        .is_some()
}

fn read_file(ev: &Eval, p: &str) -> R<Vec<u8>> {
    let real = crate::parser::real_path(p);
    // A corepkg is a memory file, not a file of the store.
    if let Some(core) = real.strip_prefix("/__corepkgs__/").and_then(corepkg) {
        return Ok(core.as_bytes().to_vec());
    }
    if !crate::parser::has_file(real) {
        return err(format!("file '{}' does not exist", reader_name(p)));
    }
    std::fs::read(ev.host_path(real, true)?).or_else(|e| match e.kind() {
        std::io::ErrorKind::NotFound => err(format!("path '{}' does not exist", reader_name(p))),
        _ => err(format!("reading '{}': {e}", reader_name(p))),
    })
}

/// Coerces to a path, building derivation outputs it refers to first
/// (import from derivation).
fn realised_path(ev: &Eval, v: &Value) -> R<String> {
    let v = ev.force(v)?;
    if let Value::Path(p) = &v {
        return Ok(p.to_string());
    }
    let mut ctx = Context::new();
    let p = ev
        .coerce_to_path(&v, &mut ctx)
        .within("while realising the context of a path")?;
    realise_context(ev, p, &ctx)
}

/// Builds the derivation outputs in the context `ctx` of the path `p`,
/// which is about to be read, and returns the path of the built output.
fn realise_context(ev: &Eval, p: String, ctx: &Context) -> R<String> {
    for c in ctx {
        let (CtxElem::Opaque(p) | CtxElem::DrvDeep(p) | CtxElem::Built { drv: p, .. }) = c;
        if let Ok(p) = ev.store.dir.parse(p) {
            ev.check_written(&p)?;
        }
    }
    let mut first = None;
    let outputs: Vec<_> = ctx
        .iter()
        .filter_map(|c| match c {
            CtxElem::Built { drv, output } => {
                first.get_or_insert_with(|| format!("{drv}^{output}"));
                Some((ev.store.dir.parse(drv).ok()?, output.to_string()))
            }
            _ => None,
        })
        .collect();
    let Some(first) = first else {
        return Ok(p);
    };
    realise_for_import(ev, &p, &outputs, &first).map_err(|mut e| {
        e.trace
            .push(format!("while realising the context of path '{p}'"));
        e
    })
}

/// Builds `outputs`, of which `first` names one, because the path `p` is read,
/// and returns the path with their outputs filled in.
fn realise_for_import(
    ev: &Eval,
    p: &str,
    outputs: &[(StorePath, String)],
    first: &str,
) -> R<String> {
    // Without permission to build, what is there already can be read.
    let present = || {
        outputs.iter().all(|(d, o)| {
            ev.store.read_derivation(d).is_ok_and(|drv| {
                matches!(ev.store.output_path(d, &drv, o), Ok(Some(p)) if ev.store.is_valid(&p))
            })
        })
    };
    let allowed = ev.allow_ifd.get() || ev.present_ifd.get() && present();
    if !allowed {
        return err_kind(
            ErrKind::Ifd,
            format!(
                "cannot build '{first}' during evaluation because the option 'allow-import-from-derivation' is disabled"
            ),
        );
    }
    if ev.trace_ifd.get() {
        cranix_fetchers::warn(format!(
            "built '{first}' during evaluation due to an import from derivation"
        ));
    }
    let wanted = outputs.iter().collect();
    let built = match ev.realiser.get() {
        Some(r) => r.realise(&ev.store, &wanted),
        None => {
            let features = &ev.opts.experimental_features;
            let opts = cranix_store::build::BuildOptions {
                system: ev.opts.system.clone(),
                ca_derivations: features.contains("ca-derivations"),
                impure_derivations: features.contains("impure-derivations"),
                logger: cranix_store::activity::logger(),
                ..Default::default()
            };
            ev.store.realise_outputs(&wanted, &opts)
        }
    };
    let built = built.or_else(|e| {
        let own = format!("building for import from derivation: {e}");
        err(cranix_store::failure::either(&own, &e))
    })?;
    // Outputs of content-addressed derivations appear as placeholders
    // until they are built.
    let mut rewrites = std::collections::BTreeMap::new();
    ev.allow_closure(built.values().flat_map(|o| o.values().cloned()))?;
    for (drv, outs) in &built {
        for (o, path) in outs {
            rewrites.insert(
                cranix_core::derivation::downstream_placeholder(drv, o),
                ev.store.dir.print(path),
            );
        }
    }
    Ok(cranix_core::derivation::rewrite_strings(p, &rewrites))
}

/// The file `name` in `path`, which is a value like `builtins.nixPath`.
pub fn find_file(ev: &Eval, path: &Value, name: &str) -> R<Value> {
    for e in ev.force_list(path).arg("first", "findFile")?.iter() {
        let e = ev
            .force_attrs(e)
            .within("while evaluating an element of the list passed to builtins.findFile")?;
        let prefix = match e.get_str("prefix") {
            Some(p) => ev.force_plain_str(&p).within(
                "while evaluating the `prefix` attribute of an element of the list passed to builtins.findFile",
            )?,
            None => String::new(),
        };
        let p = ev.required(&e, "path", "in an element of the __nixPath")?;
        let entry = match ev.force(&p)? {
            Value::Path(p) => p.to_string(),
            _ => {
                let s = ev.force_str(&p)?;
                realise_context(ev, s.s.to_string(), &s.ctx)?
            }
        };
        let rest = if prefix.is_empty() {
            Some(format!("/{name}"))
        } else if name == prefix {
            Some(String::new())
        } else {
            name.strip_prefix(&format!("{prefix}/"))
                .map(|r| format!("/{r}"))
        };
        if let Some(rest) = rest {
            let Some(base) = ev.resolve_search_entry(&entry) else {
                continue;
            };
            // Canonicalise the suffix before joining it, as Nix's
            // `CanonPath(suffix)` does, so `..` cannot walk out of the
            // entry: `<nix/../../../etc/passwd>` names `/etc/passwd`
            // inside it, not the host's.
            let full = canon_path(&format!("{base}{}", canon_path(&rest)));
            let real_base = ev.real_path(&base)?;
            if !ev.may_read(&real_base) {
                // An entry that is a link to elsewhere counts as missing.
                ev.check_access(&canon_path(&base))?;
                continue;
            }
            if !ev.store.resolve(&real_base).exists() {
                continue;
            }
            let full = ev.real_path(&full)?;
            ev.check_access(&full)?;
            if ev.store.resolve(&full).exists() {
                return Ok(Value::Path(full.into()));
            }
        }
    }
    // Below the search path, Nix falls back to its corepkgs accessor, shown
    // as `<nix>`, for any name starting with `nix/`, without asking whether
    // the path exists. Canonicalise the name inside the accessor first, as
    // Nix's `CanonPath` does, so `.` and `..` name what they resolve to.
    if let Some(rest) = name.strip_prefix("nix/") {
        let inside = canon_path(&format!("/{rest}"));
        if inside == "/" {
            // The root of the accessor is a directory holding its file.
            return Ok(Value::Path(
                search_path_value("<nix", "/", "/__corepkgs__").into(),
            ));
        }
        let core = inside.trim_start_matches('/');
        if corepkg(core).is_some() {
            // Its one file is read from the corepkgs root.
            return Ok(Value::Path(
                search_path_value("<nix", &inside, &format!("/__corepkgs__{inside}")).into(),
            ));
        }
        // The accessor holds no such file: the value exists and prints as
        // `<nix/...>`, and reads a path that is never there. It must not
        // name a path of the host, which `..` would otherwise reach.
        return Ok(Value::Path(
            search_path_value("<nix", &inside, NO_FILE).into(),
        ));
    }
    // Thrown so that `tryEval <name>` can probe for optional entries.
    if ev.opts.pure {
        return err_kind(
            ErrKind::Throw,
            format!(
                "cannot look up '<{name}>' in pure evaluation mode (use '--impure' to override)"
            ),
        );
    }
    err_kind(
        ErrKind::Throw,
        format!(
            "file '{name}' was not found in the Nix search path (add it using $NIX_PATH or -I)"
        ),
    )
}

/// The last component of the path value `p`, or `source` for the root.
fn path_name(p: &str) -> String {
    canon_path(crate::parser::displayed_path(p))
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("source")
        .to_string()
}

/// Adds the file or directory the path value `p`, coerced with the context
/// `ctx`, names to the store. With `expected`, the hash of the result, it
/// is read only if that result is not in the store.
fn add_value_to_store(
    ev: &Eval,
    p: &str,
    ctx: &Context,
    name: &str,
    filter: Option<Value>,
    method: FileIngestion,
    expected: Option<Hash>,
) -> R<Value> {
    let mut p = std::borrow::Cow::Borrowed(p);
    // As in Nix, a store path in a string with context is built, and its
    // copy keeps the references.
    let mut refs = BTreeSet::new();
    if !ctx.is_empty() && ev.store.dir.is_in_store(&canon_path(&p)) {
        // The store of an evaluation reads the outputs of the host's store.
        if !ev.store.shares_host() || !ev.store.resolve(&canon_path(&p)).exists() {
            p = realise_context(ev, p.into_owned(), ctx)?.into();
        }
        if let Some((root, _)) = ev.store.dir.to_store_path(&canon_path(&p)) {
            refs = ev.store.references_here_or_on_host(&root).or_else(err)?;
        }
    }
    let expected = match expected {
        Some(h) => Some(
            ev.store
                .dir
                .make_fixed_output_path(method, &h, name, &refs, false)
                .or_else(err)?,
        ),
        None => None,
    };
    if let Some(e) = &expected
        && !ev.read_only.get()
    {
        ev.store.add_temp_root(e).or_else(err)?;
    }
    let sp = match &expected {
        Some(e) if ev.store.is_valid(e) => e.clone(),
        _ => copy_value_to_store(ev, &p, name, filter, method, &refs)?,
    };
    ev.allow(&sp);
    if expected.is_some_and(|e| e != sp) {
        return err(format!(
            "store path mismatch in (possibly filtered) path added from '{}'",
            ev.path_display(&p)
        ));
    }
    let s = ev.store.dir.print(&sp);
    Ok(Value::str_ctx(
        s.clone(),
        [CtxElem::Opaque(s.as_str().into())].into(),
    ))
}

/// Copies what `p` names to the store, creating a scratch source for a
/// corepkg memory file or the accessor root first.
fn copy_value_to_store(
    ev: &Eval,
    p: &str,
    name: &str,
    filter: Option<Value>,
    method: FileIngestion,
    refs: &BTreeSet<StorePath>,
) -> R<StorePath> {
    let real = crate::parser::real_path(p);
    let shown = crate::parser::displayed_path(p);
    if !crate::parser::has_file(real) {
        return err(format!("path '{}' does not exist", reader_name(p)));
    }
    if real == "/__corepkgs__" {
        let dir = ev.scratch_dir("cranix-corepkgs")?;
        let core = corepkg("fetchurl.nix").unwrap_or_default();
        let r = match std::fs::write(dir.join("fetchurl.nix"), core) {
            Ok(()) => add_path_source(ev, p, shown, None, &dir, name, filter, method, refs),
            Err(e) => err(format!("copying '{}': {e}", reader_name(p))),
        };
        let _ = std::fs::remove_dir_all(&dir);
        return r;
    }
    if let Some(core) = real.strip_prefix("/__corepkgs__/").and_then(corepkg) {
        let tmp = ev.scratch_file("cranix-corepkg", core.as_bytes())?;
        let r = add_path_source(ev, p, shown, None, &tmp, name, filter, method, refs);
        let _ = std::fs::remove_file(&tmp);
        return r;
    }
    // As Nix, a symbolic link is followed: the tree it names is added, and
    // the filter sees the paths of that tree.
    let target = match ev.is_restricted() {
        true => ev.checked_path(real, true)?,
        false => resolve_symlinks(ev, &canon_path(real))?,
    };
    let host = ev.store.resolve(&target);
    let base = if shown == real { &target } else { shown };
    let partial = ev.is_partial(&target).then_some(target.as_str());
    add_path_source(ev, p, base, partial, &host, name, filter, method, refs)
}

/// `path` with every symbolic link in it followed, inside the store too.
/// From an entry that does not exist on, the rest is taken as it is.
pub(crate) fn resolve_symlinks(ev: &Eval, path: &str) -> R<String> {
    let link = |p: &str| {
        let to = std::fs::read_link(ev.store.resolve(p)).ok()?;
        Some(to.to_string_lossy().into_owned())
    };
    // What is in the store stays as it is, so a directory there that was
    // reached without links before is not walked to again.
    let store = ev.store.dir.as_str();
    let dir = path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let in_store = dir.strip_prefix(store).is_some_and(|r| r.starts_with('/'));
    if in_store && ev.store_dirs.borrow().contains(dir) {
        return match link(path) {
            None => Ok(path.to_string()),
            Some(_) => resolve_links(path, link),
        };
    }
    let real = resolve_links(path, link)?;
    if in_store && real == path && ev.store.resolve(path).symlink_metadata().is_ok() {
        ev.store_dirs.borrow_mut().insert(dir.to_string());
    }
    Ok(real)
}

/// `path` with the links in it, which `link` gives the target of, followed.
pub(crate) fn resolve_links(path: &str, link: impl Fn(&str) -> Option<String>) -> R<String> {
    let mut todo: Vec<String> = path.rsplit('/').map(str::to_string).collect();
    let mut done = String::new();
    let mut followed = 0;
    while let Some(part) = todo.pop() {
        match part.as_str() {
            "" | "." => continue,
            ".." => {
                done.truncate(done.rfind('/').unwrap_or(0));
                continue;
            }
            _ => {}
        }
        let next = format!("{done}/{part}");
        match link(&next) {
            Some(to) => {
                followed += 1;
                if followed > 1024 {
                    return err(format!("infinite symlink recursion in path '{path}'"));
                }
                if to.starts_with('/') {
                    done.clear();
                }
                todo.extend(to.rsplit('/').map(str::to_string));
            }
            None => done = next,
        }
    }
    Ok(if done.is_empty() { "/".into() } else { done })
}

/// Adds `real` to the store for the path value `p`; the filter sees its
/// entries below `logical_base`. `partial` names the directory when only
/// some of what is in it may be read, and the rest is left out.
#[allow(clippy::too_many_arguments)]
fn add_path_source(
    ev: &Eval,
    p: &str,
    logical_base: &str,
    partial: Option<&str>,
    real: &std::path::Path,
    name: &str,
    filter: Option<Value>,
    method: FileIngestion,
    refs: &BTreeSet<StorePath>,
) -> R<StorePath> {
    let real_prefix = real.to_string_lossy().into_owned();
    let failure: RefCell<Option<Box<crate::eval::EvalError>>> = RefCell::new(None);
    let filter = match filter {
        Some(f) => Some(ev.force_fn(&f)?),
        None => None,
    };
    let mut cb = |path: &std::path::Path, md: &std::fs::Metadata| -> std::io::Result<bool> {
        let ps = path.to_string_lossy();
        let below = &ps[real_prefix.len()..];
        if partial.is_some_and(|dir| !ev.may_read(&canon_path(&format!("{dir}/{below}")))) {
            return Ok(false);
        }
        let Some(f) = &filter else {
            return Ok(true);
        };
        // As in Nix, the name is that in the NAR.
        let (dir, file) = below.rsplit_once('/').unwrap_or(("", below));
        let file = cranix_core::nar::archived_name(file.as_bytes());
        let file = String::from_utf8_lossy(file);
        let logical = canon_path(&format!("{logical_base}{dir}/{file}"));
        let ty = file_type_name(&md.file_type());
        let r = ev
            .call2(f, Value::str(logical), Value::str(ty))
            .and_then(|v| {
                ev.force_bool(&v)
                    .within("while evaluating the return value of the path filter function")
            });
        match r {
            Ok(b) => Ok(b),
            Err(e) => {
                *failure.borrow_mut() = Some(e);
                Err(std::io::Error::other("filter failed"))
            }
        }
    };
    let r = ev.store_copy(
        real,
        name,
        method,
        if filter.is_some() || partial.is_some() {
            Some(&mut cb as cranix_core::nar::Filter<'_>)
        } else {
            None
        },
        refs,
    );
    if let Some(e) = failure.into_inner() {
        return Err(e).within_with(|| format!("while adding path '{}'", ev.path_display(p)));
    }
    r.or_else(|e| err(format!("adding '{}' to the store: {e}", ev.path_display(p))))
}

fn regex(ev: &Eval, pat: &str, anchored: bool) -> R<Rc<regex::Regex>> {
    if let Some(r) = ev.regex_cache.borrow()[usize::from(anchored)].get(pat) {
        return Ok(r.clone());
    }
    let src = if anchored {
        format!("(?s)^(?:{pat})$")
    } else {
        format!("(?s){pat}")
    };
    let re =
        regex::Regex::new(&src).or_else(|_| err(format!("invalid regular expression '{pat}'")))?;
    let re = Rc::new(re);
    let cache = &mut ev.regex_cache.borrow_mut()[usize::from(anchored)];
    // A compiled pattern can take a hundred kilobytes or more, and an
    // evaluation that builds patterns from data never repeats most of them,
    // so the cache starts over once it is full.
    if cache.len() >= REGEX_CACHE_SIZE {
        cache.clear();
    }
    cache.insert(pat.to_string(), re.clone());
    Ok(re)
}

/// The most compiled patterns [`regex`] keeps of each kind.
pub const REGEX_CACHE_SIZE: usize = 512;

fn replace_strings(ev: &Eval, a: &[Value]) -> R<Value> {
    let from = ev.force_list(&a[0]).arg("first", "replaceStrings")?;
    let to_l = ev.force_list(&a[1]).arg("second", "replaceStrings")?;
    if from.len() != to_l.len() {
        return err(
            "'from' and 'to' arguments passed to builtins.replaceStrings have different lengths",
        );
    }
    let from: Vec<String> = from
        .iter()
        .map(|x| {
            ev.force_text(x).within(
                "while evaluating one of the strings to replace passed to builtins.replaceStrings",
            )
        })
        .collect::<R<_>>()?;
    let mut to: Vec<Option<StrRef>> = vec![None; to_l.len()];
    let s = ev.force_str(&a[2]).arg("third", "replaceStrings")?;
    let b = s.s.as_bytes();
    let mut ctx = s.ctx.clone();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut p = 0;
    while p <= b.len() {
        let mut found = false;
        for (i, f) in from.iter().enumerate() {
            let fb = f.as_bytes();
            if b[p..].starts_with(fb) {
                found = true;
                if to[i].is_none() {
                    to[i] = Some(ev.force_str(&to_l[i].get()).within(
                        "while evaluating one of the replacement strings passed to builtins.replaceStrings",
                    )?);
                }
                let t = to[i].as_ref().unwrap();
                out.extend_from_slice(t.s.as_bytes());
                ctx.union(&t.ctx);
                if fb.is_empty() {
                    if p < b.len() {
                        out.push(b[p]);
                    }
                    p += 1;
                } else {
                    p += fb.len();
                }
                break;
            }
        }
        if !found {
            if p < b.len() {
                out.push(b[p]);
            }
            p += 1;
        }
    }
    Ok(Value::str_ctx(String::from_utf8_lossy(&out), ctx))
}

fn generic_closure(ev: &Eval, a: &[Value]) -> R<Value> {
    let args = ev.force_attrs(&a[0]).arg("first", "genericClosure")?;
    let whole = "in the attrset passed as argument to builtins.genericClosure";
    let start = ev.required(&args, "startSet", whole)?;
    let start = ev.force_list(&start).within(
        "while evaluating the 'startSet' attribute passed as argument to builtins.genericClosure",
    )?;
    let mut todo: std::collections::VecDeque<Value> = start.iter().map(Item::get).collect();
    if todo.is_empty() {
        return Ok(Value::List(start));
    }
    let op = ev.required(&args, "operator", whole)?;
    let op = ev.force_fn(&op).within(
        "while evaluating the 'operator' attribute passed as argument to builtins.genericClosure",
    )?;
    // Nix keeps the keys in an ordered set, so a key that cannot be
    // compared with one already seen is an error (Nix 2.35). Plain values
    // of one type all compare with each other, so one of each type stands
    // for the others; keys that are no plain values are compared one by one.
    let mut seen_keys: Vec<Value> = Vec::new();
    let mut shapes: Vec<Value> = Vec::new();
    let mut plain_shapes: HashSet<std::mem::Discriminant<PlainKey>> = HashSet::new();
    let mut seen_plain: HashSet<PlainKey> = HashSet::new();
    let mut out = Vec::new();
    let key_sym = Sym::new("key");
    while let Some(x) = todo.pop_front() {
        let in_element = |mut e: Box<EvalError>| {
            let element = ev.preview(&x);
            e.trace.push(format!("in genericClosure element {element}"));
            e
        };
        let e = ev.force_attrs(&x).map_err(in_element)?;
        let k = match e.get(&key_sym) {
            Some(k) => ev.force(&k)?,
            None => return err("attribute 'key' missing").map_err(in_element),
        };
        let plain = PlainKey::of(&k);
        let known = plain.as_ref().map(std::mem::discriminant);
        if shapes.len() != 1
            || !seen_keys.is_empty()
            || known.is_none_or(|d| !plain_shapes.contains(&d))
        {
            for prev in shapes.iter().chain(&seen_keys) {
                ev.compare(&k, prev).map_err(|mut e| {
                    // The first element whose key does not compare.
                    let other = out.iter().find(|x: &&Value| {
                        let key = ev.force_attrs(*x).ok().and_then(|e| e.get(&key_sym));
                        key.and_then(|o| ev.force(&o).ok())
                            .is_some_and(|o| ev.compare(&k, &o).is_err())
                    });
                    let element = ev.preview(&x);
                    match other {
                        Some(o) => {
                            e.trace.push(format!("with element {}", ev.preview(o)));
                            e.trace.push(format!("while comparing element {element}"));
                        }
                        None => e
                            .trace
                            .push(format!("while checking key of element {element}")),
                    }
                    e
                })?;
            }
        }
        let new = match plain {
            Some(p) => {
                if plain_shapes.insert(std::mem::discriminant(&p)) {
                    shapes.push(k);
                }
                seen_plain.insert(p)
            }
            None => {
                let mut dup = false;
                for s in &seen_keys {
                    if ev.eq(s, &k)? {
                        dup = true;
                        break;
                    }
                }
                if !dup {
                    seen_keys.push(k);
                }
                !dup
            }
        };
        if !new {
            continue;
        }
        out.push(x.clone());
        let more = ev
            .call(&op, x.clone())
            .and_then(|v| {
                ev.force_list(&v).within(
                    "while evaluating the return value of the `operator` passed to builtins.genericClosure",
                )
            })
            .map_err(|mut e| {
                let element = ev.preview(&x);
                e.trace.push(format!(
                    "while calling operator on genericClosure element {element}"
                ));
                e
            })?;
        todo.extend(more.iter().map(Item::get));
    }
    Ok(Value::list(out))
}

/// A key of `genericClosure` that is a number, a string or a path.
#[derive(PartialEq, Eq, Hash)]
enum PlainKey {
    /// The bits of the number as a float when it is no integer.
    Number(Result<i64, u64>),
    Str(String),
    Path(Rc<String>),
}

impl PlainKey {
    fn of(k: &Value) -> Option<PlainKey> {
        Some(match k {
            Value::Int(n) => PlainKey::Number(Ok(*n)),
            Value::Float(f) if *f == (*f as i64) as f64 => PlainKey::Number(Ok(*f as i64)),
            Value::Float(f) => PlainKey::Number(Err(f.to_bits())),
            Value::Str(s) => PlainKey::Str(s.s.to_string()),
            Value::Path(p) => PlainKey::Path(p.clone()),
            _ => return None,
        })
    }
}

/// Nix's `builtins.sort` uses PeekSort, a stable natural mergesort that
/// keeps returning a permutation of its input even for a comparator that
/// violates strict weak ordering (Nix 2.35.6). This follows Nix's
/// `src/libutil/sort.hh`.
fn peeksort(v: &mut [Value], lt: &mut dyn FnMut(&Value, &Value) -> R<bool>) -> R<()> {
    match v.len() {
        0 | 1 => return Ok(()),
        2 => {
            if lt(&v[1], &v[0])? {
                v.swap(0, 1);
            }
            return Ok(());
        }
        _ => {}
    }
    let len = v.len();
    let mut buf = vec![Value::Null; len];
    peeksort_impl(v, &mut buf, 0, len, 0, len, lt)
}

/// Sorts `[begin, end)`, assuming `[begin, left_run_end)` and
/// `[right_run_begin, end)` are sorted.
#[allow(clippy::too_many_arguments)]
fn peeksort_impl(
    v: &mut [Value],
    buf: &mut [Value],
    begin: usize,
    end: usize,
    left_run_end: usize,
    right_run_begin: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<()> {
    if left_run_end == end || right_run_begin == begin {
        return Ok(());
    }
    let length = end - begin;
    if length <= 16 {
        insertionsort(v, begin, end, lt)?;
        return Ok(());
    }
    let middle = begin + length / 2;

    if middle <= left_run_end {
        // |XXXXXXXX|XX     X|
        peeksort_impl(
            v,
            buf,
            left_run_end,
            end,
            left_run_end + 1,
            right_run_begin,
            lt,
        )?;
        return merge_runs(v, buf, begin, left_run_end, end, lt);
    }
    if middle >= right_run_begin {
        // |XX     X|XXXXXXXX|
        peeksort_impl(
            v,
            buf,
            begin,
            right_run_begin,
            left_run_end,
            right_run_begin.saturating_sub(1),
            lt,
        )?;
        return merge_runs(v, buf, begin, right_run_begin, end, lt);
    }

    // Find the middle run, the one containing `middle - 1`.
    let (i, j);
    let ascending = !lt(&v[middle], &v[middle - 1])?;
    if ascending {
        i = weakly_increasing_suffix(v, left_run_end, middle, lt)?;
        j = weakly_increasing_prefix(v, middle - 1, right_run_begin, lt)?;
    } else {
        i = strictly_decreasing_suffix(v, left_run_end, middle, lt)?;
        j = strictly_decreasing_prefix(v, middle - 1, right_run_begin, lt)?;
        v[i..j].reverse();
    }

    if i == begin && j == end {
        return Ok(());
    }

    if middle - i < j - middle {
        // |XX     x|xxxx   X|
        peeksort_impl(v, buf, begin, i, left_run_end, i.saturating_sub(1), lt)?;
        peeksort_impl(v, buf, i, end, j, right_run_begin, lt)?;
        merge_runs(v, buf, begin, i, end, lt)
    } else {
        // |XX   xxx|x      X|
        peeksort_impl(v, buf, begin, j, left_run_end, i, lt)?;
        peeksort_impl(v, buf, j, end, j + 1, right_run_begin, lt)?;
        merge_runs(v, buf, begin, j, end, lt)
    }
}

/// Merges the sorted runs `[begin, middle)` and `[middle, end)` in place,
/// copying them to `buf` first. The merge is stable.
fn merge_runs(
    v: &mut [Value],
    buf: &mut [Value],
    begin: usize,
    middle: usize,
    end: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<()> {
    let len = end - begin;
    buf[..len].clone_from_slice(&v[begin..end]);
    let (mut left, working_middle, mut right, working_end) =
        (0, middle - begin, middle - begin, len);
    let mut out = begin;
    while left < working_middle && right < working_end {
        // `!lt(right, left)` keeps equal elements in their input order.
        if !lt(&buf[right], &buf[left])? {
            v[out] = buf[left].clone();
            left += 1;
        } else {
            v[out] = buf[right].clone();
            right += 1;
        }
        out += 1;
    }
    while left < working_middle {
        v[out] = buf[left].clone();
        left += 1;
        out += 1;
    }
    while right < working_end {
        v[out] = buf[right].clone();
        right += 1;
        out += 1;
    }
    Ok(())
}

fn insertionsort(
    v: &mut [Value],
    begin: usize,
    end: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<()> {
    if begin == end {
        return Ok(());
    }
    for current in begin + 1..end {
        let mut at = current;
        while at != begin && lt(&v[at], &v[at - 1])? {
            v.swap(at, at - 1);
            at -= 1;
        }
    }
    Ok(())
}

/// The end of the maximal strictly decreasing prefix `[begin, i)`.
fn strictly_decreasing_prefix(
    v: &[Value],
    mut begin: usize,
    end: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<usize> {
    if begin == end {
        return Ok(begin);
    }
    while begin + 1 != end && lt(&v[begin + 1], &v[begin])? {
        begin += 1;
    }
    Ok(begin + 1)
}

/// The start of the maximal strictly decreasing suffix `[i, end)`.
fn strictly_decreasing_suffix(
    v: &[Value],
    begin: usize,
    mut end: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<usize> {
    if begin == end {
        return Ok(end);
    }
    while end - 1 > begin && lt(&v[end - 1], &v[end - 2])? {
        end -= 1;
    }
    Ok(end - 1)
}

/// The end of the maximal weakly increasing prefix `[begin, i)`.
fn weakly_increasing_prefix(
    v: &[Value],
    mut begin: usize,
    end: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<usize> {
    if begin == end {
        return Ok(begin);
    }
    while begin + 1 != end && !lt(&v[begin + 1], &v[begin])? {
        begin += 1;
    }
    Ok(begin + 1)
}

/// The start of the maximal weakly increasing suffix `[i, end)`.
fn weakly_increasing_suffix(
    v: &[Value],
    begin: usize,
    mut end: usize,
    lt: &mut dyn FnMut(&Value, &Value) -> R<bool>,
) -> R<usize> {
    if begin == end {
        return Ok(end);
    }
    while end - 1 > begin && !lt(&v[end - 1], &v[end - 2])? {
        end -= 1;
    }
    Ok(end - 1)
}

fn next_component(s: &str) -> (&str, &str) {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() && (b[i] == b'.' || b[i] == b'-') {
        i += 1;
    }
    let start = i;
    if i < b.len() && b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        while i < b.len() && !(b[i].is_ascii_digit() || b[i] == b'.' || b[i] == b'-') {
            i += 1;
        }
    }
    (&s[start..i], &s[i..])
}

fn components_lt(c1: &str, c2: &str) -> bool {
    let n1: Option<u64> = c1.parse().ok();
    let n2: Option<u64> = c2.parse().ok();
    match (n1, n2) {
        (Some(a), Some(b)) => a < b,
        _ if c1.is_empty() && n2.is_some() => true,
        _ if c1 == "pre" && c2 != "pre" => true,
        _ if c2 == "pre" => false,
        (_, Some(_)) => true,
        (Some(_), _) => false,
        _ => c1 < c2,
    }
}

pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (mut x, mut y) = (a, b);
    loop {
        let (c1, r1) = next_component(x);
        let (c2, r2) = next_component(y);
        if c1.is_empty() && c2.is_empty() {
            return Ordering::Equal;
        }
        if components_lt(c1, c2) {
            return Ordering::Less;
        }
        if components_lt(c2, c1) {
            return Ordering::Greater;
        }
        x = r1;
        y = r2;
    }
}
/// Prints a value for `trace` and `traceVerbose`.
fn print_trace(ev: &Eval, v: &Value) -> R<()> {
    let v = ev.force(v)?;
    let text = match &v {
        Value::Str(s) => s.s.to_string(),
        _ => crate::print::print_value(ev, &v, false)?,
    };
    cranix_fetchers::message(cranix_fetchers::LEVEL_ERROR, &format!("trace: {text}"));
    Ok(())
}
