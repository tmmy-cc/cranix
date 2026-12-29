//! The variables and functions that a build of a
//! derivation starts with.
//!
//! As in Nix, they come from a build: of the same derivation, with a script
//! in place of the arguments of its builder that writes them down.

use std::collections::BTreeSet;

use cranix_core::{Derivation, Output, OutputKind, StorePath};
use cranix_eval::eval::Eval;
use serde_json::Value;

use crate::Cli;
use crate::flake_cmd::build;
use crate::remote::Session;

const SCRIPT: &str = include_str!("dump-env.sh");

/// Attributes that limit what the outputs may refer to or how large they
/// are, which is about the outputs of the derivation itself. With structured
/// attributes the first has all of them.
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
    // The path of a content-addressed output follows from the build.
    for output in drv.outputs.values_mut() {
        if matches!(
            output.kind(),
            OutputKind::InputAddressed | OutputKind::Fixed
        ) {
            *output = Output::default();
        }
    }
    drv.fill_output_paths(&store.dir, &mut |p| store.drv_hash(p))?;
    let path = store.add_text(
        &format!("{}.drv", drv.name),
        drv.to_aterm(&store.dir).as_bytes(),
        &drv.references(),
    )?;
    let built = build(ev, cli, &path)?;
    if let Some(o) = drv.outputs.keys().find(|o| !built.contains_key(*o)) {
        let shown = store.dir.print(&path);
        return Err(format!(
            "the path of output '{o}' of '{shown}' is not known"
        ));
    }
    for out in built.values() {
        let text = read(ev, cli, out)?;
        if !text.is_empty() {
            let shown = store.dir.print(out);
            let env = serde_json::from_slice(&text)
                .map_err(|e| format!("reading environment file '{shown}': {e}"))?;
            return Ok((shown, env));
        }
    }
    Err("the build of the environment wrote nothing".into())
}

/// The environment that the store path `out` holds.
pub fn read_environment(ev: &Eval, cli: &Cli, out: &StorePath) -> Result<Value, String> {
    let shown = ev.store.dir.print(out);
    serde_json::from_slice(&read(ev, cli, out)?)
        .map_err(|e| format!("reading environment file '{shown}': {e}"))
}

/// The contents of the file `path` in the store that built it.
fn read(ev: &Eval, cli: &Cli, path: &StorePath) -> Result<Vec<u8>, String> {
    let shown = ev.store.dir.print(path);
    let failed = |e: std::io::Error| format!("reading environment file '{shown}': {e}");
    let Some(url) = &cli.remote else {
        return std::fs::read(ev.store.resolve(&shown)).map_err(failed);
    };
    let mut nar = Vec::new();
    Session::open(url)?.nar_from_path(path, &mut nar)?;
    let tmp = std::env::temp_dir().join(format!("cranix-env-{}", std::process::id()));
    let restored = cranix_core::nar::restore(&nar[..], &tmp).and_then(|()| std::fs::read(&tmp));
    let _ = std::fs::remove_file(&tmp);
    restored.map_err(failed)
}

fn without_checks(drv: &mut Derivation) -> Result<(), String> {
    for name in CHECKS {
        drv.env.remove(name);
    }
    if let Some(text) = drv.env.get_mut("__json") {
        let mut attrs: serde_json::Map<String, Value> =
            serde_json::from_str(text).map_err(|e| format!("parsing __json: {e}"))?;
        attrs.remove(CHECKS[0]);
        *text = Value::from(attrs).to_string();
    }
    Ok(())
}
