//! `cranix-installer`: installs cranix as the system's Nix, upgrades a Nix
//! or Lix install to it in place, and uninstalls it again.
//!
//! An install is a list of [`steps::Step`]s worked out up front
//! ([`plan`]). Each applied step goes into a receipt with what reverting it
//! needs, and `uninstall` reverts the receipt's steps in reverse order. A
//! step that fails during an install reverts the steps before it.

pub mod plan;
pub mod steps;
pub mod system;

use serde_json::{Map, Value, json};

use steps::Step;
use system::System;

/// A receipt entry: the step and what reverting it needs.
pub struct Applied {
    pub step: Step,
    pub done: Map<String, Value>,
}

pub fn receipt_json(kind: &str, sys: &System, applied: &[Applied]) -> Value {
    json!({
        "version": 1,
        "installer": env!("CARGO_PKG_VERSION"),
        "kind": kind,
        "platform": sys.platform.name(),
        "steps": applied.iter().map(|a| json!({"step": a.step.to_json(), "done": a.done})).collect::<Vec<_>>(),
    })
}

pub fn parse_receipt(v: &Value) -> Result<Vec<Applied>, String> {
    let steps = v
        .get("steps")
        .and_then(Value::as_array)
        .ok_or("the receipt has no steps")?;
    steps
        .iter()
        .map(|e| {
            Ok(Applied {
                step: Step::from_json(e.get("step").ok_or("receipt entry without a step")?)?,
                done: e
                    .get("done")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Writes the receipt when its directory exists.
fn save_receipt(kind: &str, sys: &System, applied: &[Applied]) -> Result<(), String> {
    let p = sys.path(plan::RECEIPT);
    if !p.parent().is_some_and(|d| d.exists()) {
        return Ok(());
    }
    let text = serde_json::to_string_pretty(&receipt_json(kind, sys, applied))
        .map_err(|e| e.to_string())?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, text + "\n").map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("writing {}: {e}", p.display()))
}

/// Applies the steps, keeping the receipt current. When a step fails, the
/// ones applied before it are reverted and the error returned.
pub fn apply(
    kind: &str,
    sys: &System,
    steps: Vec<Step>,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let mut applied: Vec<Applied> = Vec::new();
    for step in steps {
        log(&step.describe());
        match step.apply(sys) {
            Ok(done) => {
                applied.push(Applied { step, done });
                if let Err(e) = save_receipt(kind, sys, &applied) {
                    return Err(rollback(sys, applied, e, log));
                }
            }
            Err(e) => return Err(rollback(sys, applied, e, log)),
        }
    }
    Ok(())
}

fn rollback(sys: &System, applied: Vec<Applied>, e: String, log: &mut dyn FnMut(&str)) -> String {
    log(&format!("error: {e}; reverting what was done"));
    match revert(sys, applied, log) {
        Ok(()) => e,
        Err(r) => format!("{e}; reverting failed as well: {r}"),
    }
}

/// Reverts receipt entries in reverse order. Every entry is attempted; the
/// ones that fail stay in the receipt, which goes once all are reverted.
pub fn revert(
    sys: &System,
    applied: Vec<Applied>,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let receipt = sys.path(plan::RECEIPT);
    let mut failed = Vec::new();
    let mut first = None;
    for a in applied.into_iter().rev() {
        log(&format!(
            "undo: {}",
            a.step.describe().lines().next().unwrap_or_default()
        ));
        if let Err(e) = a.step.revert(sys, &a.done) {
            log(&format!("error: {e}"));
            first.get_or_insert(e);
            failed.insert(0, a);
        }
    }
    match first {
        None => {
            let _ = std::fs::remove_file(&receipt);
            Ok(())
        }
        Some(e) => {
            let _ = save_receipt("partial", sys, &failed);
            Err(e)
        }
    }
}

/// Reads the receipt of the target.
pub fn read_receipt(sys: &System) -> Result<(String, Vec<Applied>), String> {
    let p = sys.path(plan::RECEIPT);
    let text = std::fs::read_to_string(&p)
        .map_err(|e| format!("no cranix-installer receipt at {}: {e}", p.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    let kind = v
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("install")
        .to_string();
    Ok((kind, parse_receipt(&v)?))
}
