//! `bundle`: turns an app into something that runs without the store.

use std::path::Path;

use cranix_eval::Value;
use cranix_eval::eval::EvalError;

use crate::flake_cmd::{self, Kind};
use crate::{Cli, installable, profiles, progress, remote};

const DEFAULT_BUNDLER: &str = "github:NixOS/bundlers";

/// `bundle [--bundler FLAKE] [-o LINK] [INSTALLABLE]`.
pub fn cmd_bundle(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut bundler = DEFAULT_BUNDLER.to_string();
    let mut link = None;
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-B" | "--bundler" => bundler = it.next().ok_or_else(|| installable::no_value(&a))?,
            "-o" | "--out-link" => link = Some(it.next().ok_or_else(|| installable::no_value(&a))?),
            _ => rest.push(a),
        }
    }
    let mut specs = installable::only_specs(rest)?.into_iter();
    let spec = specs.next().unwrap_or_else(|| ".".into());
    if let Some(extra) = specs.next() {
        return Err(format!("unexpected argument '{extra}'"));
    }
    let ev = installable::eval_for(cli, &source)?;
    let show = |e: Box<EvalError>| crate::render_error(&ev, cli, &e);
    let app = installable::value_of(&ev, cli, &source, &spec, Kind::Run).map_err(show)?;
    // The lock file of the bundler is not the user's to update.
    let mut flags = flake_cmd::take_flake_flags(&mut Vec::new())?;
    flags.impure = source.flags.impure;
    flags.lock.write_lock_file = false;
    let function = flake_cmd::eval_installable(&ev, cli, &flags, &bundler, Kind::Bundler);
    let bundle = function
        .and_then(|f| ev.call(&f.value, app))
        .and_then(|v| ev.force(&v))
        .map_err(show)?;
    let attrs = match &bundle {
        Value::Attrs(a) if ev.is_derivation(a).map_err(show)? => a,
        _ => {
            return Err(format!(
                "the bundler '{bundler}' does not produce a derivation"
            ));
        }
    };
    let link = match link {
        Some(l) => l,
        None => {
            let name = attrs.get_str("name").ok_or("attribute 'name' missing")?;
            ev.force_str(&name).map_err(show)?.s.to_string()
        }
    };
    let drvs = flake_cmd::drvs_of(&ev, cli, &bundle).map_err(show)?;
    let outputs = flake_cmd::realise_opt(&ev, cli, &drvs, false, crate::build_options(cli))
        .inspect_err(|_| cranix_store::failure::clear())?;
    let out = outputs
        .first()
        .ok_or_else(|| format!("the bundler '{bundler}' does not produce a derivation"))?;
    progress::close();
    let link = profiles::absolute(Path::new(&link))?;
    flake_cmd::place_link(&link, out)?;
    match &cli.remote {
        Some(u) => remote::Session::open(u)?.add_indirect_root(&link),
        None => ev.store.add_indirect_root(&link),
    }
}
