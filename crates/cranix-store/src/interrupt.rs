//! Lets a program outlive a Ctrl-C: while [`Collect`] exists, one is noted
//! here, and evaluations and builds that see it end with an error.

use std::sync::atomic::{AtomicBool, Ordering};

/// The error of what an interrupt ended.
pub const MESSAGE: &str = "interrupted by the user";

static COLLECTING: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(false);

/// Notes interrupts until it is dropped.
pub struct Collect(());

impl Collect {
    pub fn start() -> Collect {
        PENDING.store(false, Ordering::SeqCst);
        COLLECTING.store(true, Ordering::SeqCst);
        Collect(())
    }
}

impl Drop for Collect {
    fn drop(&mut self) {
        COLLECTING.store(false, Ordering::SeqCst);
        PENDING.store(false, Ordering::SeqCst);
    }
}

/// Notes an interrupt and returns whether anything collects them. A signal
/// handler may call this.
pub fn note() -> bool {
    let collecting = COLLECTING.load(Ordering::SeqCst);
    if collecting {
        PENDING.store(true, Ordering::SeqCst);
    }
    collecting
}

/// Whether interrupts are noted.
pub(crate) fn is_collected() -> bool {
    COLLECTING.load(Ordering::SeqCst)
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
