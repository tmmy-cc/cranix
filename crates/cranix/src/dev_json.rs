//! `print-dev-env --json`: the variables and functions that a build of a
//! derivation starts with.
//!
//! As in Nix, they come from a build: of the same derivation, with a script
//! in place of the arguments of its builder that writes them down.

use std::collections::BTreeSet;

use cranix_core::derivation::Output;
use cranix_core::{Derivation, StorePath};
use cranix_eval::eval::Eval;
use serde_json::Value;

use crate::Cli;
use crate::flake_cmd::realise;

const SCRIPT: &str = include_str!("dump-env.sh");

/// Attributes that limit what the outputs may refer to or how large they
/// are, which is about the outputs of the derivation itself.
const CHECKS: [&str; 5] = [
    "outputChecks",
    "allowedReferences",
    "allowedRequisites",
    "disallowedReferences",
    "disallowedRequisites",
];

/// Builds the environment of the derivation `drv_path`: the store path
/// that holds it, and its contents.
pub fn environment(ev: &Eval, cli: &Cli, drv_path: &StorePath) -> Result<(String, Value), String> {
    let store = &ev.store;
    let mut drv = store.read_derivation(drv_path)?;
    if drv.builder.rsplit('/').next() != Some("bash") {
        return Err(
            "'nix develop' only works on derivations that use 'bash' as their builder".into(),
        );
    }
    let script = store.add_text("dump-env.sh", SCRIPT.as_bytes(), &BTreeSet::new())?;
    drv.args = vec![store.dir.print(&script)];
    drv.input_srcs.insert(script);
    without_checks(&mut drv)?;
    drv.name.push_str("-env");
    drv.env.insert("name".into(), drv.name.clone());
    for output in drv.outputs.values_mut() {
        *output = Output::default();
    }
    drv.fill_output_paths(&store.dir, &mut |p| store.drv_hash(p))?;
    let path = store.add_text(
        &format!("{}.drv", drv.name),
        drv.to_aterm(&store.dir).as_bytes(),
        &drv.references(),
    )?;
    let wanted: Vec<_> = drv
        .outputs
        .keys()
        .map(|o| (path.clone(), o.clone()))
        .collect();
    for out in realise(ev, cli, &wanted)? {
        let text = std::fs::read(store.resolve(&out))
            .map_err(|e| format!("reading environment file '{out}': {e}"))?;
        if !text.is_empty() {
            let env = serde_json::from_slice(&text)
                .map_err(|e| format!("reading environment file '{out}': {e}"))?;
            return Ok((out, env));
        }
    }
    Err("the build of the environment wrote nothing".into())
}

fn without_checks(drv: &mut Derivation) -> Result<(), String> {
    for name in CHECKS {
        drv.env.remove(name);
    }
    if let Some(text) = drv.env.get_mut("__json") {
        let mut attrs: serde_json::Map<String, Value> =
            serde_json::from_str(text).map_err(|e| format!("parsing __json: {e}"))?;
        attrs.retain(|name, _| !CHECKS.contains(&name.as_str()));
        *text = Value::from(attrs).to_string();
    }
    Ok(())
}
