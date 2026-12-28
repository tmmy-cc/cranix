//! Shared allocations that hold a header and the items behind it, so that a
//! set, a list or a partial call takes one allocation of its exact size.

use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::cell::Cell;
use std::marker::PhantomData;
use std::ptr::NonNull;

/// A counted pointer to a header `H`, a number of items `T` and, for some
/// blocks, a tail `X` behind them.
pub struct Block<H, T, X = ()>(NonNull<Head<H>>, PhantomData<(H, T, X)>);

#[repr(C, align(8))]
struct Head<H> {
    refs: Cell<u32>,
    /// The number of items, with [`TAIL`] and [`MARK`].
    len: u32,
    head: H,
}

/// The block has a tail.
const TAIL: u32 = 1 << 31;
/// A bit for the user of the block.
const MARK: u32 = 1 << 30;

fn size_error() -> ! {
    panic!("a value with too many items")
}

impl<H, T, X> Block<H, T, X> {
    /// The layout of a block, and where its items and its tail are.
    fn layout(len: usize, tail: bool) -> (Layout, usize, usize) {
        let sized = || {
            let (l, items) = Layout::new::<Head<H>>()
                .extend(Layout::array::<T>(len).ok()?)
                .ok()?;
            let (l, end) = match tail {
                true => l.extend(Layout::new::<X>()).ok()?,
                false => (l, 0),
            };
            Some((l.pad_to_align(), items, end))
        };
        sized().unwrap_or_else(|| size_error())
    }

    /// A block with the `len` items that `item` gives in order.
    pub fn new(
        head: H,
        len: usize,
        mark: bool,
        tail: Option<X>,
        mut item: impl FnMut(usize) -> T,
    ) -> Self {
        let (layout, items, end) = Self::layout(len, tail.is_some());
        let mut bits = u32::try_from(len).unwrap_or_else(|_| size_error());
        if bits >= MARK {
            size_error();
        }
        if mark {
            bits |= MARK;
        }
        if tail.is_some() {
            bits |= TAIL;
        }
        // SAFETY: the layout has the size of the header at least and the
        // offsets are inside it. Everything is written before the block is
        // shared; if `item` panics, the allocation leaks.
        unsafe {
            let Some(p) = NonNull::new(alloc(layout)) else {
                handle_alloc_error(layout)
            };
            let to = p.add(items).cast::<T>();
            for i in 0..len {
                to.add(i).write(item(i));
            }
            if let Some(x) = tail {
                p.add(end).cast::<X>().write(x);
            }
            let p = p.cast::<Head<H>>();
            p.write(Head {
                refs: Cell::new(1),
                len: bits,
                head,
            });
            Block(p, PhantomData)
        }
    }

    pub fn from_vec(head: H, mark: bool, tail: Option<X>, v: Vec<T>) -> Self {
        let len = v.len();
        let mut v = v.into_iter();
        Self::new(head, len, mark, tail, |_| {
            v.next().expect("as many items as the vector has")
        })
    }

    #[inline]
    fn inner(&self) -> &Head<H> {
        // SAFETY: the allocation lives while this reference does.
        unsafe { self.0.as_ref() }
    }

    #[inline]
    pub fn head(&self) -> &H {
        &self.inner().head
    }

    #[inline]
    pub fn len(&self) -> usize {
        (self.inner().len & !(TAIL | MARK)) as usize
    }

    pub fn marked(&self) -> bool {
        self.inner().len & MARK != 0
    }

    fn has_tail(&self) -> bool {
        self.inner().len & TAIL != 0
    }

    #[inline]
    fn items_ptr(&self) -> NonNull<[T]> {
        // The items follow the header, whose size is a multiple of its
        // alignment.
        const { assert!(align_of::<T>() <= align_of::<Head<H>>()) };
        // SAFETY: as in `new`.
        let at = unsafe { self.0.add(1).cast::<T>() };
        NonNull::slice_from_raw_parts(at, self.len())
    }

    fn tail_ptr(&self) -> Option<NonNull<X>> {
        self.has_tail().then(|| {
            let (_, _, end) = Self::layout(self.len(), true);
            // SAFETY: as in `new`.
            unsafe { self.0.cast::<u8>().add(end).cast::<X>() }
        })
    }

    #[inline]
    pub fn items(&self) -> &[T] {
        // SAFETY: the items live while this reference does.
        unsafe { self.items_ptr().as_ref() }
    }

    #[inline]
    pub fn tail(&self) -> Option<&X> {
        // SAFETY: as in `items`.
        self.tail_ptr().map(|p| unsafe { p.as_ref() })
    }

    /// The items, when nothing else refers to the block.
    pub fn items_mut(&mut self) -> Option<&mut [T]> {
        // SAFETY: this is the only reference, and it is borrowed.
        (self.inner().refs.get() == 1).then(|| unsafe { self.items_ptr().as_mut() })
    }

    #[inline]
    pub fn ptr_eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }

    /// The address of the block, as a key.
    #[inline]
    pub fn addr(&self) -> usize {
        self.0.addr().get()
    }
}

impl<H, T, X> Clone for Block<H, T, X> {
    #[inline]
    fn clone(&self) -> Self {
        let refs = &self.inner().refs;
        let n = refs.get().checked_add(1);
        refs.set(n.unwrap_or_else(|| std::process::abort()));
        Block(self.0, PhantomData)
    }
}

impl<H, T, X> Drop for Block<H, T, X> {
    #[inline]
    fn drop(&mut self) {
        let refs = &self.inner().refs;
        let n = refs.get() - 1;
        refs.set(n);
        if n == 0 {
            self.free();
        }
    }
}

impl<H, T, X> Block<H, T, X> {
    fn free(&mut self) {
        let (layout, ..) = Self::layout(self.len(), self.has_tail());
        let (items, tail) = (self.items_ptr(), self.tail_ptr());
        // SAFETY: this was the last reference, and `new` initialised
        // everything that is dropped here.
        unsafe {
            items.drop_in_place();
            if let Some(x) = tail {
                x.drop_in_place();
            }
            self.0.drop_in_place();
            dealloc(self.0.as_ptr().cast(), layout);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    #[test]
    fn everything_is_dropped_once() {
        let x = Rc::new(());
        let mut b: Block<Rc<()>, Rc<()>, Rc<()>> =
            Block::from_vec(x.clone(), true, Some(x.clone()), vec![x.clone(); 3]);
        assert_eq!(Rc::strong_count(&x), 6);
        assert!(b.items_mut().is_some());
        let c = b.clone();
        assert!(b.items_mut().is_none() && b.ptr_eq(&c) && b.marked());
        assert_eq!((c.len(), c.items().len()), (3, 3));
        assert!(Rc::ptr_eq(c.tail().unwrap(), &x) && Rc::ptr_eq(c.head(), &x));
        drop(b);
        assert_eq!(Rc::strong_count(&x), 6);
        drop(c);
        assert_eq!(Rc::strong_count(&x), 1);
    }

    #[test]
    fn a_block_may_be_empty() {
        let b: Block<(), String> = Block::new((), 0, false, None, |_| unreachable!());
        assert!(b.items().is_empty() && b.tail().is_none() && !b.marked());
    }
}
