//! What a signal that ends the program ends before: evaluations, builds and
//! their builders. While [`Collect`] exists, the program outlives it.

use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The error of what an interrupt ended.
pub const MESSAGE: &str = "interrupted by the user";

static HANDLED: AtomicBool = AtomicBool::new(false);
/// The number of the [`Collect`] that exists, or 0.
static COLLECTING: AtomicUsize = AtomicUsize::new(0);
static COLLECTS: AtomicUsize = AtomicUsize::new(0);
static BUILDING: AtomicUsize = AtomicUsize::new(0);
static PENDING: AtomicBool = AtomicBool::new(false);
/// How many builds are at a point where the store is not as it was.
static CRITICAL: AtomicUsize = AtomicUsize::new(0);
/// The programs that do the work of this one.
static CHILDREN: Mutex<Vec<libc::pid_t>> = Mutex::new(Vec::new());
static REPORTED: AtomicBool = AtomicBool::new(false);
/// When the first interrupt since [`Collect::start`] came.
static SINCE: Mutex<Option<Instant>> = Mutex::new(None);

/// How long the end of the program waits for its builds.
const PATIENCE: Duration = Duration::from_secs(3);
/// The same for builds that have to put the store in order.
const LONG_PATIENCE: Duration = Duration::from_secs(60);

/// Has the program go on after an interrupt until it is dropped.
pub struct Collect(());

impl Collect {
    pub fn start() -> Collect {
        forget();
        let n = COLLECTS.fetch_add(1, Ordering::SeqCst) + 1;
        COLLECTING.store(n, Ordering::SeqCst);
        Collect(())
    }
}

impl Drop for Collect {
    fn drop(&mut self) {
        COLLECTING.store(0, Ordering::SeqCst);
        forget();
    }
}

fn forget() {
    PENDING.store(false, Ordering::SeqCst);
    *SINCE.lock().unwrap() = None;
}

/// Tells that a build runs, whose builders have to be ended before the
/// program is.
pub(crate) struct Building(());

impl Building {
    pub(crate) fn start() -> Building {
        BUILDING.fetch_add(1, Ordering::SeqCst);
        Building(())
    }
}

impl Drop for Building {
    fn drop(&mut self) {
        BUILDING.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Has the end of the program wait longer until it is dropped, since the
/// store is not as it was.
pub(crate) struct Critical(());

impl Critical {
    pub(crate) fn start() -> Critical {
        CRITICAL.fetch_add(1, Ordering::SeqCst);
        Critical(())
    }
}

impl Drop for Critical {
    fn drop(&mut self) {
        CRITICAL.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs `cmd`, which does the work of this program and gets its signals,
/// and returns its standard output. `cmd` reports an interrupt.
pub fn output_of(cmd: &mut Command) -> crate::Result<(ExitStatus, Vec<u8>)> {
    let error = |e: std::io::Error| e.to_string();
    // `forward` waits for the lock: it comes before the program starts, or
    // finds it.
    let mut children = CHILDREN.lock().unwrap();
    check()?;
    let mut child = cmd.stdout(Stdio::piped()).spawn().map_err(error)?;
    let pid = child.id() as libc::pid_t;
    children.push(pid);
    drop(children);
    let mut out = Vec::new();
    let read = child.stdout.take().map(|mut o| o.read_to_end(&mut out));
    let exited = crate::build::wait_exited(pid);
    // Once it is reaped, the number can name another process.
    let mut children = CHILDREN.lock().unwrap();
    let status = child.wait();
    children.retain(|p| *p != pid);
    // A child that had no handler yet dies of the signal without a word.
    if is_pending() && status.as_ref().is_ok_and(|s| s.code() == Some(1)) {
        REPORTED.store(true, Ordering::SeqCst);
    }
    drop(children);
    exited.map_err(error)?;
    read.transpose().map_err(error)?;
    Ok((status.map_err(error)?, out))
}

/// Says that this program calls [`stop`] for the signals that end it.
pub fn handle() {
    HANDLED.store(true, Ordering::SeqCst);
}

/// Whether [`stop`] ends builds.
pub(crate) fn is_handled() -> bool {
    HANDLED.load(Ordering::SeqCst) || mark() != 0
}

/// The bits of [`note`], which leave room for the number of a signal.
pub const MARK: u8 = COLLECTED | ODD;
const COLLECTED: u8 = 0x80;
const ODD: u8 = 0x40;

/// Which [`Collect`] exists: tells one evaluation from the next.
fn mark() -> u8 {
    match COLLECTING.load(Ordering::SeqCst) {
        0 => 0,
        n if n % 2 == 1 => COLLECTED | ODD,
        _ => COLLECTED,
    }
}

/// Has what waits or evaluates fail, and returns the mark of the
/// [`Collect`] that exists, for [`stop`]. It is called in the signal
/// handler, before the end of a program that got the same signal can be
/// taken for a failure of its own.
pub fn note() -> u8 {
    PENDING.store(true, Ordering::SeqCst);
    mark()
}

/// Ends the builders that run. `noted` is what [`note`] returned. Returns
/// whether the program goes on afterwards. It does not at another interrupt
/// of a build that does not end.
pub fn stop(noted: u8) -> bool {
    if noted != 0 && noted != mark() {
        // What the signal was for has ended by now.
        return true;
    }
    crate::cancel::cancel_all();
    let since = *SINCE.lock().unwrap().get_or_insert_with(Instant::now);
    noted != 0 && !(is_building() && since.elapsed() > Duration::from_secs(1))
}

/// Sends `signal` to the programs that do the work of this one.
pub fn forward(signal: libc::c_int) {
    let children = CHILDREN.lock().unwrap();
    for pid in children.iter() {
        // SAFETY: kill has no memory-safety preconditions.
        unsafe { libc::kill(*pid, signal) };
    }
}

/// Whether a program that did the work of this one reported the interrupt.
pub fn is_reported() -> bool {
    REPORTED.load(Ordering::SeqCst)
}

/// Waits until the builds that [`stop`] ended have cleaned up, and the
/// programs that [`forward`] reached are gone, but not for ever: a build may
/// hang in something else.
pub fn wait_for_builds() {
    let start = Instant::now();
    while is_building() || !CHILDREN.lock().unwrap().is_empty() {
        let patience = match CRITICAL.load(Ordering::SeqCst) > 0 {
            true => LONG_PATIENCE,
            false if is_building() => PATIENCE,
            // A child waits for its own builds.
            false => PATIENCE + LONG_PATIENCE,
        };
        if start.elapsed() > patience {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Whether builds run whose builders an interrupt ends.
fn is_building() -> bool {
    BUILDING.load(Ordering::SeqCst) > 0
}

/// Whether an interrupt was noted since [`Collect::start`].
pub fn is_pending() -> bool {
    PENDING.load(Ordering::Relaxed)
}

/// Fails with [`MESSAGE`] when an interrupt was noted.
pub fn check() -> crate::Result<()> {
    match is_pending() {
        true => Err(MESSAGE.into()),
        false => Ok(()),
    }
}
