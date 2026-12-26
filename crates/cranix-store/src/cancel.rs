//! Ends the builds that run when another one fails.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::sync::Mutex;

use cranix_core::StorePath;

/// What became of the builds of a realisation that have no outputs.
#[derive(Debug, Default)]
pub struct Failures {
    /// The builds that failed, with their messages.
    pub failed: BTreeMap<StorePath, String>,
    /// The builds that could not start because of them, each with the
    /// derivations it needs directly that failed or are blocked too.
    pub blocked: BTreeMap<StorePath, Vec<StorePath>>,
}

impl Failures {
    /// Notes what `failed` blocks, where `dependents` names the derivations
    /// that wait for one.
    pub(crate) fn block(&mut self, dependents: &HashMap<StorePath, Vec<StorePath>>) {
        let mut todo: Vec<StorePath> = self.failed.keys().cloned().collect();
        while let Some(p) = todo.pop() {
            for d in dependents.get(&p).into_iter().flatten() {
                let by = self.blocked.entry(d.clone()).or_default();
                if by.is_empty() {
                    todo.push(d.clone());
                }
                by.push(p.clone());
            }
        }
    }
}

/// The result of a build that was ended because another one failed. It is
/// not a failure of its own.
pub const CANCELLED: &str = "the build was cancelled";

/// The processes of the builders of one realisation.
#[derive(Debug, Default)]
pub struct Cancel(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    cancelled: bool,
    /// What `kill` takes: a process, or a process group when negative.
    targets: Vec<libc::pid_t>,
}

impl Cancel {
    /// Kills every builder that runs, and those that start from now on.
    pub(crate) fn cancel(&self) {
        let mut s = self.0.lock().unwrap();
        s.cancelled = true;
        s.targets.iter().copied().for_each(kill);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.lock().unwrap().cancelled
    }

    /// Has `cancel` kill `target`.
    pub(crate) fn add(&self, target: libc::pid_t) {
        let mut s = self.0.lock().unwrap();
        s.targets.push(target);
        if s.cancelled {
            kill(target);
        }
    }

    /// Forgets `target`, before the process is reaped and the number can
    /// name another one. Returns whether it was killed here.
    pub(crate) fn remove(&self, target: libc::pid_t) -> bool {
        let mut s = self.0.lock().unwrap();
        s.targets.retain(|x| *x != target);
        s.cancelled
    }

    /// Runs `cmd`, which `cancel` ends, and collects its standard error. It
    /// stays in the process group of this process, so that an interrupt from
    /// the terminal reaches it.
    pub(crate) fn output(&self, cmd: &mut Command) -> std::io::Result<Output> {
        let mut child = cmd.stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
        let pid = child.id() as libc::pid_t;
        self.add(pid);
        let mut stderr = Vec::new();
        let read = child.stderr.take().map(|mut e| e.read_to_end(&mut stderr));
        let exited = crate::build::wait_exited(pid);
        self.remove(pid);
        exited?;
        let status = child.wait()?;
        read.transpose()?;
        Ok(Output {
            status,
            stdout: Vec::new(),
            stderr,
        })
    }
}

fn kill(target: libc::pid_t) {
    // SAFETY: kill has no memory-safety preconditions.
    unsafe { libc::kill(target, libc::SIGKILL) };
}
