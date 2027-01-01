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

use std::borrow::Borrow;

use serde_json::{Map, Value, json};

use steps::Step;
use system::System;

/// A receipt entry: the step and what reverting it needs.
pub struct Applied {
    pub step: Step,
    pub done: Map<String, Value>,
}

/// What an upgrade of an installed cranix adds to.
#[derive(Default)]
pub struct Installed {
    /// The entries of its receipt.
    pub applied: Vec<Applied>,
    /// An upgrade before this one was cut off, so the receipt keeps saying
    /// that until one is complete.
    pub unfinished: bool,
}

/// `unfinished` is the number of entries that an upgrade still under way
/// found in the receipt.
pub fn receipt_json<A: Borrow<Applied>>(
    kind: &str,
    sys: &System,
    applied: &[A],
    unfinished: Option<usize>,
) -> Value {
    json!({
        "unfinishedUpgrade": unfinished,
        "version": 1,
        "installer": env!("CARGO_PKG_VERSION"),
        "kind": kind,
        "platform": sys.platform.name(),
        "steps": applied.iter().map(Borrow::borrow).map(|a| json!({"step": a.step.to_json(), "done": a.done})).collect::<Vec<_>>(),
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
fn save_receipt<A: Borrow<Applied>>(
    kind: &str,
    sys: &System,
    applied: &[A],
    unfinished: Option<usize>,
) -> Result<(), String> {
    let p = sys.path(plan::RECEIPT);
    if !p.parent().is_some_and(|d| d.exists()) {
        return Ok(());
    }
    let text = serde_json::to_string_pretty(&receipt_json(kind, sys, applied, unfinished))
        .map_err(|e| e.to_string())?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, text + "\n").map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("writing {}: {e}", p.display()))
}

/// Applies the steps, keeping the receipt current. When a step fails, the
/// ones applied before it are reverted and the error returned. The entries of
/// an installed cranix stay in front, so that an uninstall goes back all the
/// way.
pub fn apply(
    kind: &str,
    sys: &System,
    installed: Installed,
    steps: Vec<Step>,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let mut applied = installed.applied;
    let kept = applied.len();
    let unfinished = (kept > 0).then_some(kept);
    let was_unfinished = unfinished.filter(|_| installed.unfinished);
    let failed = |applied, e, log: &mut dyn FnMut(&str)| {
        Err(rollback(kind, sys, applied, kept, was_unfinished, e, log))
    };
    for step in steps {
        log(&step.describe());
        match step.apply(sys) {
            Ok(done) => {
                applied.push(Applied { step, done });
                if let Err(e) = save_receipt(kind, sys, &applied, unfinished) {
                    return failed(applied, e, log);
                }
            }
            Err(e) => return failed(applied, e, log),
        }
    }
    if kept > 0 {
        // Undoing the first install stops or restarts the daemon already.
        let mut i = 0;
        applied.retain(|a| {
            i += 1;
            i <= kept || !matches!(a.step, Step::Command { .. } | Step::Closure { .. })
        });
        save_receipt(kind, sys, &applied, None)?;
    }
    Ok(())
}

fn rollback(
    kind: &str,
    sys: &System,
    mut applied: Vec<Applied>,
    kept: usize,
    was_unfinished: Option<usize>,
    e: String,
    log: &mut dyn FnMut(&str),
) -> String {
    log(&format!("error: {e}; reverting what was done"));
    let new = applied.split_off(kept);
    // Each undone entry leaves the receipt, so that a rollback that is cut
    // off does not undo it again.
    let save = |left: &[&Applied]| {
        if kept == 0 {
            return save_receipt("partial", sys, left, None);
        }
        let all: Vec<&Applied> = applied.iter().chain(left.iter().copied()).collect();
        save_receipt(kind, sys, &all, Some(kept))
    };
    let (mut left, result) = revert_entries(sys, new, &save, log);
    let saved = match &result {
        _ if kept == 0 => finish_revert(sys, &left),
        Ok(()) => save_receipt(kind, sys, &applied, was_unfinished),
        // What is left goes with an uninstall; another upgrade completes.
        Err(_) => {
            applied.append(&mut left);
            save_receipt(kind, sys, &applied, Some(kept))
        }
    };
    match result.and(saved) {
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
    let save = |left: &[&Applied]| save_receipt("partial", sys, left, None);
    let (left, result) = revert_entries(sys, applied, &save, log);
    let saved = finish_revert(sys, &left);
    result.and(saved)
}

fn finish_revert(sys: &System, left: &[Applied]) -> Result<(), String> {
    if left.is_empty() {
        let _ = std::fs::remove_file(sys.path(plan::RECEIPT));
        return Ok(());
    }
    save_receipt("partial", sys, left, None)
}

/// The entries that could not be reverted, and the first error.
fn revert_entries(
    sys: &System,
    mut applied: Vec<Applied>,
    save: &dyn Fn(&[&Applied]) -> Result<(), String>,
    log: &mut dyn FnMut(&str),
) -> (Vec<Applied>, Result<(), String>) {
    let mut left: Vec<Applied> = Vec::new();
    let mut result = Ok(());
    while let Some(a) = applied.pop() {
        log(&format!(
            "undo: {}",
            a.step.describe().lines().next().unwrap_or_default()
        ));
        if let Err(e) = a.step.revert(sys, &a.done) {
            log(&format!("error: {e}"));
            result = result.and(Err(e));
            left.insert(0, a);
        }
        let remaining: Vec<&Applied> = applied.iter().chain(&left).collect();
        if !remaining.is_empty() {
            result = result.and(save(&remaining));
        }
    }
    (left, result)
}

/// Reads the receipt of the target: the kind, the entries, and the number
/// of them that an unfinished upgrade found there.
pub fn read_receipt(sys: &System) -> Result<(String, Vec<Applied>, Option<usize>), String> {
    let p = sys.path(plan::RECEIPT);
    let text = std::fs::read_to_string(&p)
        .map_err(|e| format!("no cranix-installer receipt at {}: {e}", p.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
    let kind = v
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("install")
        .to_string();
    let unfinished = v.get("unfinishedUpgrade").and_then(Value::as_u64);
    Ok((kind, parse_receipt(&v)?, unfinished.map(|n| n as usize)))
}
