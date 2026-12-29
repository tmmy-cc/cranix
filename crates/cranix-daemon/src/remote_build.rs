//! Remote builders: a build hook that picks a machine from the `builders`
//! setting, copies the input closure there, builds with `BuildDerivation`
//! and copies the outputs back.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use cranix_core::{Derivation, StorePath};
use cranix_store::build::{
    BuildHook, BuildLog, BuildOptions, HookOutcome, prefers_local_build, required_features,
};
use cranix_store::cancel::CANCELLED;
use cranix_store::{PathInfo, Store};

use crate::client::{ClientOptions, LogOptions};
use crate::machines::Machine;
use crate::remote_store::CutBy;

#[derive(Debug, Default)]
struct State {
    running: Vec<usize>,
    /// Machines that could not be reached or set up; skipped from then on.
    failed: Vec<bool>,
}

#[derive(Debug)]
struct Inner {
    machines: Vec<Machine>,
    state: Mutex<State>,
    cv: Condvar,
}

impl Inner {
    /// Waits until a slot may be free. A build that was cancelled looks at
    /// that from time to time.
    fn wait<'a>(&self, st: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.cv
            .wait_timeout(st, Duration::from_millis(200))
            .unwrap()
            .0
    }
}

#[derive(Debug, Clone)]
pub struct RemoteBuilders {
    inner: Arc<Inner>,
}

/// Held while a build runs locally; frees the local slot when dropped.
struct LocalSlot(Arc<Inner>, Arc<AtomicUsize>);

impl Drop for LocalSlot {
    fn drop(&mut self) {
        let _state = self.0.state.lock().unwrap();
        self.1.fetch_sub(1, Ordering::Relaxed);
        self.0.cv.notify_all();
    }
}

/// Held while a build runs on machine `.1`.
struct MachineSlot(Arc<Inner>, usize);

impl Drop for MachineSlot {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().running[self.1] -= 1;
        self.0.cv.notify_all();
    }
}

/// Failures on the way to a remote build count against the machine and
/// allow falling back; a failed build is final.
enum Failure {
    Machine(String),
    Build(String),
}

impl RemoteBuilders {
    pub fn new(machines: Vec<Machine>) -> RemoteBuilders {
        let n = machines.len();
        RemoteBuilders {
            inner: Arc::new(Inner {
                machines,
                state: Mutex::new(State {
                    running: vec![0; n],
                    failed: vec![false; n],
                }),
                cv: Condvar::new(),
            }),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.machines.is_empty()
    }

    /// Takes one of the local slots of `opts`; the caller holds the state
    /// lock.
    fn local_slot(&self, opts: &BuildOptions) -> Box<dyn std::any::Any + Send> {
        opts.local_running.fetch_add(1, Ordering::Relaxed);
        Box::new(LocalSlot(
            Arc::clone(&self.inner),
            Arc::clone(&opts.local_running),
        ))
    }
}

impl BuildHook for RemoteBuilders {
    fn slots(&self) -> usize {
        self.inner.machines.iter().map(|m| m.max_jobs).sum()
    }

    fn build(
        &self,
        store: &Store,
        drv_path: &StorePath,
        drv: &Derivation,
        opts: &BuildOptions,
        log: &BuildLog,
    ) -> Result<HookOutcome, String> {
        let inner = &self.inner;
        let features = required_features(drv);
        let refusal = opts.refusal(&store.dir.print(drv_path), drv);
        let local_ok = store.can_build() && refusal.is_none();
        let local_busy = || opts.local_running.load(Ordering::Relaxed) >= opts.jobs;
        let prefer_local = local_ok && prefers_local_build(drv);
        let mut errors = Vec::new();
        loop {
            opts.check_cancelled()?;
            let mut st = inner.state.lock().unwrap();
            let candidates: Vec<usize> = (0..inner.machines.len())
                .filter(|&i| !st.failed[i] && inner.machines[i].can_build(&drv.platform, &features))
                .collect();
            if candidates.is_empty() || prefer_local {
                if local_ok {
                    // Waits for a local slot like any other local build.
                    while local_busy() {
                        st = inner.wait(st);
                        opts.check_cancelled()?;
                    }
                    return Ok(HookOutcome::Local(Some(self.local_slot(opts))));
                }
                if !errors.is_empty() {
                    return Err(format!(
                        "cannot build '{}' on any remote machine:\n{}",
                        store.dir.print(drv_path),
                        errors.join("\n")
                    ));
                }
                // The local builder reports why it cannot build this.
                return Ok(HookOutcome::Local(None));
            }
            let free = candidates
                .iter()
                .copied()
                .filter(|&i| st.running[i] < inner.machines[i].max_jobs)
                .min_by(|&a, &b| {
                    let la = st.running[a] as f64 / inner.machines[a].speed_factor;
                    let lb = st.running[b] as f64 / inner.machines[b].speed_factor;
                    la.total_cmp(&lb)
                });
            let Some(i) = free else {
                // As in Nix, only a system this machine runs is built here
                // while the machines for it are busy: an external builder is
                // for systems without any.
                if local_ok && opts.runs_platform(&drv.platform) && !local_busy() {
                    return Ok(HookOutcome::Local(Some(self.local_slot(opts))));
                }
                drop(inner.wait(st));
                continue;
            };
            st.running[i] += 1;
            drop(st);
            let _slot = MachineSlot(Arc::clone(inner), i);
            let m = &inner.machines[i];
            match build_on(m, store, drv_path, drv, opts, log) {
                Ok(outputs) => return Ok(HookOutcome::Built(outputs)),
                Err(_) if opts.check_cancelled().is_err() => return Err(CANCELLED.into()),
                Err(Failure::Build(e)) => return Err(e),
                Err(Failure::Machine(e)) => {
                    log.info(&format!(
                        "warning: remote builder '{}' failed, trying elsewhere: {e}",
                        m.uri
                    ));
                    errors.push(format!("  {}: {e}", m.uri));
                    inner.state.lock().unwrap().failed[i] = true;
                }
            }
        }
    }
}

/// Builds `drv` on `m` and copies its outputs back. Returns their paths.
fn build_on(
    m: &Machine,
    store: &Store,
    drv_path: &StorePath,
    drv: &Derivation,
    opts: &BuildOptions,
    log: &BuildLog,
) -> Result<BTreeMap<String, StorePath>, Failure> {
    let sd = &store.dir;
    let fail = Failure::Machine;
    let uri = m.store_uri().map_err(fail)?;
    log.info(&format!("building '{}' on '{}'", sd.print(drv_path), m.uri));
    let cancel = opts.cancel.as_deref();
    let mut conn = crate::remote_store::open_until(&uri, cancel).map_err(fail)?;
    let link = conn.link();
    let _cut = cancel.map(|c| CutBy::new(c, link));
    conn.set_store_dir(sd.clone());
    // The remote build's output becomes this build's output.
    let sink_log = log.clone();
    // The remote build's log is kept here too, as Nix does.
    let log_file = std::sync::Mutex::new(std::fs::File::create(store.log_path(drv_path)).ok());
    conn.set_log(LogOptions {
        build_logs: true,
        prefix: String::new(),
        sink: Some(std::sync::Arc::new(move |l: &str| {
            if let Some(f) = log_file.lock().unwrap().as_mut() {
                let _ = writeln!(f, "{l}");
            }
            sink_log.line(l)
        })),
        activities: None,
    });
    let copts = ClientOptions {
        keep_failed: opts.keep_failed,
        verbose_build: opts.print_logs,
        max_jobs: 1,
        cores: opts.cores as u64,
        ..Default::default()
    };
    conn.set_options(&copts).map_err(fail)?;

    // Inputs are the sources and the needed outputs of input derivations,
    // with everything they reference.
    let mut inputs = drv.input_srcs.clone();
    for (d, outs) in &drv.input_drvs {
        let dd = store.read_derivation(d).map_err(fail)?;
        inputs.extend(outs.iter().filter_map(|o| dd.outputs.get(o)?.path.clone()));
    }
    let closure = store.closure(inputs).map_err(fail)?;
    let present = match opts.on("builders-use-substitutes") {
        true => conn.valid_or_substituted(&closure),
        false => conn.query_valid_paths(&closure),
    };
    let present = present.map_err(fail)?;
    let missing: BTreeSet<StorePath> = closure.difference(&present).cloned().collect();
    if !missing.is_empty() {
        let infos = store.infos_to_send(&missing).map_err(fail)?;
        log.info(&format!("copying {} paths to '{}'", infos.len(), m.uri));
        let nar_of = |info: &cranix_store::PathInfo, w: &mut dyn Write| {
            cranix_core::nar::dump(&store.real_path(&info.path), w)
        };
        conn.add_paths(&infos, &nar_of, false)
            .map_err(|e| Failure::Machine(format!("copying inputs: {e}")))?;
    }

    let mut basic = drv.clone();
    basic.input_drvs.clear();
    basic.input_srcs = closure;
    let res = conn.build_derivation(drv_path, &basic).map_err(fail)?;
    if !res.status.success() {
        return Err(Failure::Build(format!(
            "build of '{}' on '{}' failed: {}",
            sd.print(drv_path),
            m.uri,
            res.error_msg
        )));
    }

    let mut outputs = BTreeMap::new();
    let mut fetched = Vec::new();
    let mut signatures = BTreeMap::new();
    for (name, o) in &drv.outputs {
        // The machine tells the paths only the build determines.
        let built = res.built_outputs.get(name).map(|r| &r.out_path);
        let p = o.path.as_ref().or(built).ok_or_else(|| {
            Failure::Build(format!(
                "remote builder '{}' did not report the path of output '{name}' of '{}'",
                m.uri,
                sd.print(drv_path)
            ))
        })?;
        outputs.insert(name.clone(), p.clone());
        if store.is_valid(p) {
            continue;
        }
        let (info, reg) = conn
            .query_registered(p)
            .map_err(Failure::Build)?
            .ok_or_else(|| {
                Failure::Build(format!(
                    "remote builder '{}' did not produce output '{name}' of '{}'",
                    m.uri,
                    sd.print(drv_path)
                ))
            })?;
        signatures.insert(p.clone(), reg.sigs);
        fetched.push((p.clone(), info));
    }
    // One output can refer to another (`foo` to `out`), and a path is
    // only registered once its references are valid.
    for (p, info) in outputs_in_dependency_order(fetched) {
        let p = &p;
        let tmp = store.state_dir().join(format!(
            "remote-{}-{}.nar",
            std::process::id(),
            p.hash_part()
        ));
        let r = (|| {
            let mut f =
                fs::File::create(&tmp).map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
            conn.nar_from_path(p, &mut f)?;
            f.flush().map_err(|e| e.to_string())?;
            drop(f);
            let built = cranix_store::Registered {
                ultimate: true,
                sigs: signatures.get(p).cloned().unwrap_or_default(),
                ..Default::default()
            };
            let nar = fs::File::open(&tmp).map_err(|e| e.to_string())?;
            store.import_from(&info, &built, nar)
        })();
        let _ = fs::remove_file(&tmp);
        r.map_err(|e| {
            Failure::Build(format!(
                "copying '{}' back from '{}': {e}",
                sd.print(p),
                m.uri
            ))
        })?;
    }
    Ok(outputs)
}

/// Orders the outputs fetched from a builder so that each comes after the
/// other outputs it refers to.
fn outputs_in_dependency_order(
    mut pending: Vec<(StorePath, PathInfo)>,
) -> Vec<(StorePath, PathInfo)> {
    let mut ordered = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let ready = pending
            .iter()
            .position(|(p, i)| {
                !pending
                    .iter()
                    .any(|(q, _)| q != p && i.references.contains(q))
            })
            // Store paths cannot refer to each other in a cycle.
            .unwrap_or(0);
        ordered.push(pending.remove(ready));
    }
    ordered
}

#[cfg(test)]
mod tests {
    use super::*;
    use cranix_core::hash::Hash;

    fn info(path: &str, references: &[&str]) -> (StorePath, PathInfo) {
        let sp = |s: &str| StorePath::from_base_name(s).unwrap();
        let path = sp(path);
        let info = PathInfo {
            path: path.clone(),
            nar_hash: Hash::sha256(b""),
            nar_size: 0,
            references: references.iter().map(|r| sp(r)).collect(),
            deriver: None,
            ca: None,
        };
        (path, info)
    }

    #[test]
    fn outputs_come_after_the_outputs_they_refer_to() {
        let out = "00000000000000000000000000000000-hello-1";
        let foo = "11111111111111111111111111111111-hello-1-foo";
        let bar = "22222222222222222222222222222222-hello-1-bar";
        let ordered = outputs_in_dependency_order(vec![
            info(bar, &[foo, bar]),
            info(foo, &[out]),
            info(out, &[out]),
        ]);
        let names: Vec<_> = ordered.iter().map(|(p, _)| p.to_string()).collect();
        assert_eq!(names, [out, foo, bar]);
    }
}
