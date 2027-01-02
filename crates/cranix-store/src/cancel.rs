//! Ends the builds that run when another one fails, at an interrupt and when
//! the client they run for has gone.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cranix_core::StorePath;

use crate::Result;
use crate::build::BuildOptions;
use crate::interrupt;

/// What became of the builds of a realisation that have no outputs, with
/// their messages.
#[derive(Debug, Default)]
pub struct Failures {
    /// The builds that failed.
    pub failed: BTreeMap<StorePath, String>,
    /// The builds that could not start because of them.
    pub blocked: BTreeMap<StorePath, String>,
}

impl Failures {
    /// Notes what `failed` blocks, where `dependents` names the derivations
    /// that wait for one. `message` words it for a derivation and the number
    /// of its inputs that failed. Returns the blocked ones, inputs first.
    pub(crate) fn block(
        &mut self,
        dependents: &HashMap<StorePath, Vec<StorePath>>,
        message: &dyn Fn(&StorePath, usize) -> String,
    ) -> Vec<StorePath> {
        let of = |p: &StorePath| dependents.get(p).into_iter().flatten();
        let mut by: BTreeMap<&StorePath, usize> = BTreeMap::new();
        let mut todo: Vec<&StorePath> = self.failed.keys().collect();
        while let Some(p) = todo.pop() {
            for d in of(p) {
                let n = by.entry(d).or_default();
                if *n == 0 {
                    todo.push(d);
                }
                *n += 1;
            }
        }
        let mut left = by.clone();
        let mut order: Vec<StorePath> = Vec::new();
        let mut todo: Vec<StorePath> = self.failed.keys().cloned().collect();
        while let Some(p) = todo.pop() {
            for d in of(&p) {
                if let Some(n) = left.get_mut(d) {
                    *n -= 1;
                    if *n == 0 {
                        todo.push(d.clone());
                        order.push(d.clone());
                    }
                }
            }
        }
        self.blocked = by
            .into_iter()
            .map(|(p, n)| (p.clone(), message(p, n)))
            .collect();
        order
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
    /// Connections to machines that build.
    connections: Vec<Arc<OwnedFd>>,
}

/// The builds that an interrupt ends.
static ACTIVE: Mutex<Vec<Arc<Cancel>>> = Mutex::new(Vec::new());

/// Kills the builders of all builds that run.
pub(crate) fn cancel_all() {
    ACTIVE.lock().unwrap().iter().for_each(|c| c.cancel());
}

/// Has [`cancel_all`] reach a build until it is dropped.
struct Active(Arc<Cancel>);

impl Active {
    fn new(cancel: Arc<Cancel>) -> Active {
        ACTIVE.lock().unwrap().push(cancel.clone());
        Active(cancel)
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        let mut active = ACTIVE.lock().unwrap();
        active.retain(|c| !Arc::ptr_eq(c, &self.0));
    }
}

impl Cancel {
    /// Kills every builder that runs, and those that start from now on.
    pub(crate) fn cancel(&self) {
        let mut s = self.0.lock().unwrap();
        s.cancelled = true;
        s.targets.iter().copied().for_each(kill);
        s.connections.iter().for_each(|c| shut_down(c));
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.lock().unwrap().cancelled
    }

    /// Has `cancel` kill `target`.
    pub fn add(&self, target: libc::pid_t) {
        let mut s = self.0.lock().unwrap();
        s.targets.push(target);
        if s.cancelled {
            kill(target);
        }
    }

    /// Forgets `target`, before the process is reaped and the number can
    /// name another one. Returns whether it was killed here.
    pub fn remove(&self, target: libc::pid_t) -> bool {
        let mut s = self.0.lock().unwrap();
        s.targets.retain(|x| *x != target);
        s.cancelled
    }

    /// Has `cancel` shut down the socket `connection`.
    pub fn add_connection(&self, connection: Arc<OwnedFd>) {
        let mut s = self.0.lock().unwrap();
        if s.cancelled {
            shut_down(&connection);
        }
        s.connections.push(connection);
    }

    pub fn remove_connection(&self, connection: &Arc<OwnedFd>) {
        let mut s = self.0.lock().unwrap();
        s.connections.retain(|c| !Arc::ptr_eq(c, connection));
    }

    /// Runs `cmd`, which `cancel` ends, and collects its standard error. It
    /// stays in the process group of this process, so that an interrupt from
    /// the terminal reaches it.
    pub(crate) fn output(&self, cmd: &mut Command) -> std::io::Result<Output> {
        crate::build::close_inherited(cmd);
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

fn shut_down(connection: &OwnedFd) {
    // SAFETY: shutdown has no memory-safety preconditions.
    unsafe { libc::shutdown(connection.as_raw_fd(), libc::SHUT_RDWR) };
}

/// The client that builds run for, by the connection to it.
#[derive(Clone, Debug)]
pub struct Client(pub Arc<OwnedFd>);

impl Client {
    /// Whether the other end of the connection is closed.
    pub fn is_gone(&self) -> bool {
        let mut p = libc::pollfd {
            fd: self.0.as_raw_fd(),
            // macOS reports it only if it is asked for.
            events: libc::POLLHUP,
            revents: 0,
        };
        // SAFETY: `p` is one valid pollfd.
        let n = unsafe { libc::poll(&mut p, 1, 0) };
        n > 0 && p.revents & (libc::POLLHUP | libc::POLLERR) != 0
    }
}

/// An error when the process is to end or the client of `opts` is gone.
pub(crate) fn check_stopped(opts: &BuildOptions) -> Result<()> {
    interrupt::check()?;
    match opts.client.as_ref().is_some_and(Client::is_gone) {
        true => Err(interrupt::MESSAGE.into()),
        false => Ok(()),
    }
}

/// Runs `build` with options that end its builders at an interrupt, or once
/// the client is gone; `on_stop` is called after that. The result is then
/// that error, whatever `build` returned.
pub(crate) fn until_stopped<T>(
    opts: &BuildOptions,
    on_stop: &(dyn Fn() + Sync),
    build: impl FnOnce(&BuildOptions) -> Result<T>,
) -> Result<T> {
    let cancel = Arc::new(Cancel::default());
    let opts = &BuildOptions {
        cancel: Some(cancel.clone()),
        ..opts.clone()
    };
    if !interrupt::is_handled() && opts.client.is_none() {
        return build(opts);
    }
    let is_stopped = || check_stopped(opts).is_err();
    let building = interrupt::Building::start();
    let active = Active::new(cancel.clone());
    let ended = AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        let watcher = scope.spawn(|| {
            while !ended.load(Ordering::SeqCst) {
                if is_stopped() {
                    cancel.cancel();
                    on_stop();
                    return;
                }
                std::thread::park_timeout(Duration::from_millis(20));
            }
        });
        let _end = End(&ended, watcher.thread().clone());
        build(opts)
    });
    drop(active);
    drop(building);
    match is_stopped() {
        true => Err(interrupt::MESSAGE.into()),
        false => result,
    }
}

/// Ends the watcher when it is dropped, also by a panic.
struct End<'a>(&'a AtomicBool, std::thread::Thread);

impl Drop for End<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
        self.1.unpark();
    }
}
