//! A guard against running out of native stack. Forcing a long chain of
//! thunks recurses without calling a function, so the call depth limit
//! does not catch it; this compares the stack pointer with the end of the
//! thread's stack instead and gives Nix's error rather than aborting.

use std::cell::Cell;

use crate::error::R;

thread_local! {
    /// The lowest stack address evaluation may reach, or 0 if unknown.
    static LIMIT: Cell<usize> = const { Cell::new(0) };
}

#[inline(always)]
fn sp() -> usize {
    let x = 0u8;
    std::ptr::addr_of!(x) as usize
}

/// Declares that the current thread's stack is `size` bytes and that it
/// started near the caller's frame. Keeps a reserve at the end for the
/// error path (unwinding, building the trace).
pub fn set_size(size: usize) {
    let reserve = (size / 8).min(32 << 20);
    LIMIT.with(|l| l.set(sp().saturating_sub(size - reserve)));
}

/// Fails once the stack is nearly used up.
#[inline]
pub fn check() -> R<()> {
    let limit = LIMIT.with(Cell::get);
    if limit != 0 && sp() < limit {
        return crate::error::err_kind(
            crate::error::ErrKind::Overflow,
            "stack overflow (possible infinite recursion)",
        );
    }
    Ok(())
}
