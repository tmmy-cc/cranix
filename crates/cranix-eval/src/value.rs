//! Runtime values, thunks, environments and interned symbols.

use std::alloc::{Layout, alloc, dealloc, handle_alloc_error};
use std::borrow::{Borrow, Cow};
use std::cell::{Cell, OnceCell, RefCell, UnsafeCell};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ptr::NonNull;
use std::rc::{Rc, Weak};

use crate::compile::{Expr, LambdaDef};
use crate::eval::{Eval, R};

/// The code of a thunk computed by Rust rather than by Nix code.
pub type NativeThunk = Rc<dyn Fn(&Eval) -> R<Value>>;

/// Interned identifier. Equality and hashing are by pointer; ordering is
/// by string so attribute sets iterate in Nix's lexicographic order.
#[derive(Clone)]
pub struct Sym(Rc<SymInner>);

struct SymInner {
    /// The first eight bytes of the name, which decide most comparisons.
    prefix: u64,
    name: Box<str>,
    /// The name as a Nix string, shared by every `attrNames` and `mapAttrs`
    /// result that mentions it.
    value: OnceCell<StrRef>,
}

/// Interner key: the name, with a weak pointer to the symbol that carries it.
/// Holding the name weakly lets a symbol that nothing uses any more be freed,
/// and its entry pruned, so parsing many distinct names does not grow the
/// interner without bound (the `expr_parse` fuzz target hit 2 GiB this way).
struct SymKey {
    name: Box<str>,
    sym: Weak<SymInner>,
}

impl PartialEq for SymKey {
    fn eq(&self, o: &SymKey) -> bool {
        self.name == o.name
    }
}
impl Eq for SymKey {}
impl Hash for SymKey {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.name.hash(h)
    }
}
impl Borrow<str> for SymKey {
    fn borrow(&self) -> &str {
        &self.name
    }
}

thread_local! {
    static INTERNER: RefCell<HashSet<SymKey>> = RefCell::new(HashSet::new());
    /// The size at which the interner is next pruned of dead symbols.
    static PRUNE_EVERY: Cell<usize> = const { Cell::new(PRUNE_MIN) };
}

/// The interner is not pruned below this many entries, and grows its prune
/// threshold by doubling so that pruning costs amortized constant time.
const PRUNE_MIN: usize = 4096;

/// The number of interned symbols on this thread, for tests that check the
/// interner does not grow without bound.
#[doc(hidden)]
pub fn interner_entries_for_test() -> usize {
    INTERNER.with(|i| i.borrow().len())
}

impl Sym {
    pub fn new(s: &str) -> Sym {
        INTERNER.with(|i| {
            let mut i = i.borrow_mut();
            if let Some(r) = i.get(s).and_then(|k| k.sym.upgrade()) {
                return Sym(r);
            }
            let mut prefix = [0; 8];
            let n = s.len().min(8);
            prefix[..n].copy_from_slice(&s.as_bytes()[..n]);
            let r = Rc::new(SymInner {
                prefix: u64::from_be_bytes(prefix),
                name: s.into(),
                value: OnceCell::new(),
            });
            // Drop the entries of symbols that are gone, so a long run that
            // keeps inventing names does not grow the set without bound.
            // Prune when the set has doubled since the last prune, which is
            // amortized O(1) per insert; pruning on every insert above a
            // fixed size would be quadratic in the number of live names.
            let n = i.len();
            if n >= PRUNE_MIN && n >= PRUNE_EVERY.with(|e| e.get()) {
                i.retain(|k| k.sym.strong_count() > 0);
                let len = i.len();
                PRUNE_EVERY.with(|e| e.set(len.saturating_mul(2).max(PRUNE_MIN)));
            }
            i.replace(SymKey {
                name: r.name.clone(),
                sym: Rc::downgrade(&r),
            });
            Sym(r)
        })
    }
    pub fn as_str(&self) -> &str {
        &self.0.name
    }
    pub fn as_value(&self) -> Value {
        Value::Str(
            self.0
                .value
                .get_or_init(|| StrRef::new(&self.0.name, Context::new()))
                .clone(),
        )
    }
}

impl PartialEq for Sym {
    fn eq(&self, o: &Sym) -> bool {
        Rc::ptr_eq(&self.0, &o.0)
    }
}
impl Eq for Sym {}
impl Hash for Sym {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (Rc::as_ptr(&self.0) as usize).hash(h)
    }
}
impl PartialOrd for Sym {
    fn partial_cmp(&self, o: &Sym) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Sym {
    fn cmp(&self, o: &Sym) -> std::cmp::Ordering {
        if Rc::ptr_eq(&self.0, &o.0) {
            std::cmp::Ordering::Equal
        } else {
            let prefixes = self.0.prefix.cmp(&o.0.prefix);
            prefixes.then_with(|| self.0.name.cmp(&o.0.name))
        }
    }
}
impl fmt::Debug for Sym {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
impl fmt::Display for Sym {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One element of a string's context: the store objects it refers to.
/// The paths are shared by every string whose context mentions them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CtxElem {
    /// A plain store path.
    Opaque(Rc<str>),
    /// A derivation and its whole closure (`drvPath` references).
    DrvDeep(Rc<str>),
    /// One output of a derivation.
    Built { drv: Rc<str>, output: Rc<str> },
}

thread_local! {
    /// The store paths and output names of context elements, so that equal
    /// ones read from different strings share one allocation. Held weakly,
    /// so the set does not keep every path ever seen alive.
    static CTX_STRS: RefCell<HashSet<CtxStrKey>> = RefCell::new(HashSet::new());
    static CTX_PRUNE_EVERY: Cell<usize> = const { Cell::new(PRUNE_MIN) };
}

/// An interned context string: the text, with a weak pointer to the shared
/// allocation, so an unused one is collected and its entry pruned.
struct CtxStrKey(Box<str>, Weak<str>);

impl PartialEq for CtxStrKey {
    fn eq(&self, o: &CtxStrKey) -> bool {
        self.0 == o.0
    }
}
impl Eq for CtxStrKey {}
impl Hash for CtxStrKey {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.0.hash(h);
    }
}
impl Borrow<str> for CtxStrKey {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// The shared copy of a store path or output name of a context element.
fn intern_ctx_str(s: &Rc<str>) -> Rc<str> {
    CTX_STRS.with(|i| {
        let mut i = i.borrow_mut();
        if let Some(r) = i.get(&**s).and_then(|k| k.1.upgrade()) {
            return r;
        }
        let n = i.len();
        if n >= PRUNE_MIN && n >= CTX_PRUNE_EVERY.with(|e| e.get()) {
            i.retain(|k| k.1.strong_count() > 0);
            let len = i.len();
            CTX_PRUNE_EVERY.with(|e| e.set(len.saturating_mul(2).max(PRUNE_MIN)));
        }
        i.replace(CtxStrKey(Box::from(&**s), Rc::downgrade(s)));
        s.clone()
    })
}

impl CtxElem {
    /// This element with its strings replaced by their shared copies.
    fn interned(self) -> CtxElem {
        match self {
            CtxElem::Opaque(p) => CtxElem::Opaque(intern_ctx_str(&p)),
            CtxElem::DrvDeep(p) => CtxElem::DrvDeep(intern_ctx_str(&p)),
            CtxElem::Built { drv, output } => CtxElem::Built {
                drv: intern_ctx_str(&drv),
                output: intern_ctx_str(&output),
            },
        }
    }

    pub fn encode(&self) -> String {
        match self {
            CtxElem::Opaque(p) => p.to_string(),
            CtxElem::DrvDeep(p) => format!("={p}"),
            CtxElem::Built { drv, output } => format!("!{output}!{drv}"),
        }
    }
}

/// A string's context: its elements in order, without duplicates. The list
/// is shared: interpolating a string with a context into one without copies
/// a pointer, and only joining two non-empty contexts builds a new list.
/// Most contexts have one or two elements, for which a list takes a tenth
/// of the memory of a tree.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Context(Option<Rc<Vec<CtxElem>>>);

impl Context {
    pub const fn new() -> Context {
        Context(None)
    }

    fn from_vec(mut v: Vec<CtxElem>) -> Context {
        v.sort_unstable();
        v.dedup();
        v.shrink_to_fit();
        match v.is_empty() {
            true => Context(None),
            false => Context(Some(Rc::new(v))),
        }
    }

    fn elems(&self) -> &[CtxElem] {
        self.0.as_ref().map_or(&[], |v| v)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    pub fn len(&self) -> usize {
        self.elems().len()
    }

    pub fn iter(&self) -> CtxIter<'_> {
        self.elems().iter()
    }

    pub fn contains(&self, e: &CtxElem) -> bool {
        self.elems().binary_search(e).is_ok()
    }

    pub fn insert(&mut self, e: CtxElem) {
        let Err(i) = self.elems().binary_search(&e) else {
            return;
        };
        let e = e.interned();
        match &mut self.0 {
            None => self.0 = Some(Rc::new(vec![e])),
            Some(v) => Rc::make_mut(v).insert(i, e),
        }
    }

    /// Adds the elements of `other`, sharing its list when this one is
    /// empty or a part of it.
    pub fn union(&mut self, other: &Context) {
        let Some(o) = &other.0 else { return };
        let Some(s) = &self.0 else {
            self.0 = Some(o.clone());
            return;
        };
        if Rc::ptr_eq(s, o) || (o.len() <= s.len() && o.iter().all(|e| self.contains(e))) {
            return;
        }
        let merged = merge_sorted(s, o);
        self.0 = Some(match merged.len() == o.len() {
            true => o.clone(),
            false => Rc::new(merged.into_iter().cloned().collect()),
        });
    }
}

/// The elements of two sorted lists in order, each once.
fn merge_sorted<'a, T: Ord>(a: &'a [T], b: &'a [T]) -> Vec<&'a T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let order = a[i].cmp(&b[j]);
        out.push(if order.is_le() { &a[i] } else { &b[j] });
        i += usize::from(order.is_le());
        j += usize::from(order.is_ge());
    }
    out.extend(&a[i..]);
    out.extend(&b[j..]);
    out
}

impl Extend<CtxElem> for Context {
    fn extend<I: IntoIterator<Item = CtxElem>>(&mut self, it: I) {
        self.union(&it.into_iter().collect());
    }
}

impl FromIterator<CtxElem> for Context {
    fn from_iter<I: IntoIterator<Item = CtxElem>>(it: I) -> Context {
        Context::from_vec(it.into_iter().map(CtxElem::interned).collect())
    }
}

impl<const N: usize> From<[CtxElem; N]> for Context {
    fn from(a: [CtxElem; N]) -> Context {
        a.into_iter().collect()
    }
}

/// The elements of a [`Context`], in order.
pub type CtxIter<'a> = std::slice::Iter<'a, CtxElem>;

impl<'a> IntoIterator for &'a Context {
    type Item = &'a CtxElem;
    type IntoIter = CtxIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

/// A string with its context.
#[repr(C)]
pub struct NixStr {
    pub ctx: Context,
    pub s: str,
}

/// A shared pointer to a string. The count, the length, the context and the
/// text are one allocation, since most strings are short.
pub struct StrRef(NonNull<StrHeader>);

#[repr(C)]
struct StrHeader {
    refs: Cell<u32>,
    len: u32,
    /// The first field of the [`NixStr`], with the text behind it.
    ctx: Context,
}

fn str_layout(len: usize) -> Layout {
    let size = size_of::<StrHeader>().checked_add(len);
    let layout = size.map(|n| Layout::from_size_align(n, align_of::<StrHeader>()));
    let layout = layout.and_then(Result::ok).expect("string size");
    // A `NixStr` has a size that is a multiple of its alignment.
    layout.pad_to_align()
}

impl StrRef {
    pub fn new(s: &str, ctx: Context) -> StrRef {
        let len = u32::try_from(s.len()).expect("a string of less than 4 GiB");
        let layout = str_layout(s.len());
        // SAFETY: the layout has room for the header and the text, which
        // are written before the string is shared.
        unsafe {
            let Some(p) = NonNull::new(alloc(layout).cast::<StrHeader>()) else {
                handle_alloc_error(layout)
            };
            let refs = Cell::new(1);
            p.write(StrHeader { refs, len, ctx });
            let text = p.add(1).cast::<u8>().as_ptr();
            std::ptr::copy_nonoverlapping(s.as_ptr(), text, s.len());
            StrRef(p)
        }
    }

    fn header(&self) -> &StrHeader {
        // SAFETY: the allocation lives while this reference does.
        unsafe { self.0.as_ref() }
    }

    fn is_unique(&self) -> bool {
        self.header().refs.get() == 1
    }
}

impl std::ops::Deref for StrRef {
    type Target = NixStr;
    fn deref(&self) -> &NixStr {
        let len = self.header().len as usize;
        // SAFETY: a `NixStr` with a text of `len` bytes starts at the
        // context, and lives while this reference does.
        unsafe {
            let ctx = &raw const (*self.0.as_ptr()).ctx;
            &*(std::ptr::slice_from_raw_parts(ctx.cast::<u8>(), len) as *const NixStr)
        }
    }
}

impl Clone for StrRef {
    fn clone(&self) -> StrRef {
        let refs = &self.header().refs;
        let n = refs.get().checked_add(1);
        refs.set(n.unwrap_or_else(|| std::process::abort()));
        StrRef(self.0)
    }
}

impl Drop for StrRef {
    fn drop(&mut self) {
        let refs = &self.header().refs;
        let n = refs.get() - 1;
        refs.set(n);
        if n == 0 {
            // SAFETY: this was the last reference.
            unsafe {
                let layout = str_layout(self.0.as_ref().len as usize);
                self.0.drop_in_place();
                dealloc(self.0.as_ptr().cast(), layout);
            }
        }
    }
}

impl fmt::Debug for StrRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} {:?}", &self.s, self.ctx)
    }
}

/// Strings of this many bytes are compared with ones made before.
const SHARE_MIN: usize = 256;

thread_local! {
    static TEXTS: RefCell<Texts> = RefCell::default();
}

/// Long strings by [`text_key`], so that the scripts that thousands of
/// packages build from the same parts take their memory once.
#[derive(Default)]
struct Texts {
    known: HashMap<u64, StrRef>,
    /// The bytes added since strings without another user were dropped,
    /// and how many bytes were left then.
    added: usize,
    kept: usize,
}

impl Texts {
    /// Bytes of unused strings that may stay at least.
    const SLACK: usize = 1 << 20;

    fn add(&mut self, key: u64, s: StrRef) {
        self.added += s.s.len();
        self.known.insert(key, s);
        if self.added > self.kept.max(Texts::SLACK) {
            self.known.retain(|_, s| !s.is_unique());
            self.added = 0;
            self.kept = self.known.values().map(|s| s.s.len()).sum();
        }
    }
}

/// A key made from the length and up to 32 words spread over `s`.
fn text_key(s: &str) -> u64 {
    let b = s.as_bytes();
    let step = (b.len() / 32).max(8);
    let words = (0..b.len() - 7)
        .step_by(step)
        .chain([b.len() - 8])
        .map(|i| u64::from_le_bytes(b[i..i + 8].try_into().expect("eight bytes")));
    words.fold(b.len() as u64, |h, w| {
        (h.rotate_left(5) ^ w).wrapping_mul(0x517c_c1b7_2722_0a95)
    })
}

/// The string `s` with `ctx`, which is one made before if there is one.
fn share_text(s: &str, ctx: Context) -> StrRef {
    let key = text_key(s);
    TEXTS.with_borrow_mut(|t| {
        if let Some(known) = t.known.get(&key)
            && known.s == *s
            && known.ctx == ctx
        {
            return known.clone();
        }
        let new = StrRef::new(s, ctx);
        t.add(key, new.clone());
        new
    })
}

pub type Entry = (Sym, Item);

/// A set entry's value or a list item. Forcing an item stores the forced
/// value back with [`Item::set_forced`], so the set or list no longer
/// keeps the thunk's allocation alive.
///
/// Items are shared and read while other values are being forced, which
/// may write to the same item. Every read therefore copies the value out
/// with [`Item::get`], and no reference into an item's value outlives a
/// call that runs no evaluator code, as for environment slots.
#[repr(transparent)]
pub struct Item(UnsafeCell<Value>);

impl Item {
    pub fn new(v: Value) -> Item {
        Item(UnsafeCell::new(v))
    }

    #[inline]
    pub fn get(&self) -> Value {
        // SAFETY: the cell is only reached through this module, whose
        // accesses run no evaluator code.
        unsafe { read_shared(self.0.get()) }
    }

    /// The value, out of an item that is read no more.
    fn take(&mut self) -> Value {
        std::mem::replace(self.0.get_mut(), Value::Null)
    }

    /// Where the value is, for forcing it there.
    pub(crate) fn place(&self) -> *mut Value {
        self.0.get()
    }

    /// Replaces the item's thunk with the value it was forced to, so every
    /// reader sees the same value before and after.
    pub fn set_forced(&self, v: Value) {
        // SAFETY: as in `get`. The old value is dropped after the write,
        // so its destructor cannot observe a half-written item.
        let old = unsafe { std::ptr::replace(self.0.get(), v) };
        drop(old);
    }
}

impl Clone for Item {
    /// Copies the value, or the value of a thunk forced already.
    fn clone(&self) -> Item {
        Item::new(self.get().unthunked())
    }
}

/// Attribute set. Entries iterate sorted by key.
///
/// `a // b` with a small `b` and a large `a` is stored as a layer over a
/// shared `a`, so overlays on the package set share its entries.
pub struct Attrs {
    /// The entries of a flat set, or the top layer of a layered one.
    entries: Box<[Entry]>,
    layer: Option<Box<Layer>>,
    /// Where the attributes were defined: tables of the set expressions
    /// the set came from, the ones of `//`'s right side first.
    pos: Option<&'static Positions>,
}

/// Positions of attributes by name, sorted.
type PosTable = &'static [(Sym, crate::ast::Pos)];

/// Where the attributes of a set were defined: one table for a set
/// expression, several for the result of `//`. The tables belong to the
/// compiled code, which lives as long as the process, and sets that `//`
/// makes of the same expressions share one list.
pub struct Positions(Box<[PosTable]>);

/// Position tables kept for a set made by `//`.
const POS_TABLES_MAX: usize = 8;

#[derive(Default)]
struct MergedPositions {
    /// By the addresses of the two lists.
    pairs: HashMap<(usize, usize), &'static Positions>,
    /// By the addresses of the tables.
    lists: HashMap<Vec<usize>, &'static Positions>,
}

thread_local! {
    static MERGED_POSITIONS: RefCell<MergedPositions> = RefCell::default();
}

impl Positions {
    /// The table of one set expression.
    pub fn new(mut v: Vec<(Sym, crate::ast::Pos)>) -> &'static Positions {
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Box::leak(Box::new(Positions(Box::new([Box::leak(
            v.into_boxed_slice(),
        )]))))
    }

    fn get(&self, k: &Sym) -> Option<crate::ast::Pos> {
        self.0
            .iter()
            .find_map(|t| t.binary_search_by(|(s, _)| s.cmp(k)).ok().map(|i| t[i].1))
    }

    /// The positions of `a // b`.
    fn merged(a: &'static Positions, b: &'static Positions) -> &'static Positions {
        let addr = |p: &'static Positions| std::ptr::from_ref(p).addr();
        if addr(a) == addr(b) {
            return a;
        }
        MERGED_POSITIONS.with_borrow_mut(|m| {
            *m.pairs.entry((addr(a), addr(b))).or_insert_with(|| {
                let mut tables: Vec<PosTable> = Vec::new();
                let mut key = Vec::new();
                for t in b.0.iter().chain(&a.0) {
                    let at = t.as_ptr().addr();
                    if key.len() < POS_TABLES_MAX && !key.contains(&at) {
                        key.push(at);
                        tables.push(t);
                    }
                }
                m.lists
                    .entry(key)
                    .or_insert_with(|| Box::leak(Box::new(Positions(tables.into()))))
            })
        })
    }
}

/// What a layered set adds to its top layer of entries.
struct Layer {
    base: Rc<Attrs>,
    len: u32,
    depth: u8,
    /// Sorted entries, materialised on first iteration.
    flat: OnceCell<Box<[Entry]>>,
}

/// Layering applies when the left side has at least this many entries and
/// the right side is at most as large. nixpkgs builds most package
/// attribute sets as a small `//` over a larger one, and sharing the larger
/// one saves copying its entries for each. These values give the smallest
/// peak memory on all of release.nix and on haskellPackages.
const LAYER_MIN: usize = 32;
/// Deeper chains are flattened so lookups stay cheap.
const LAYER_MAX_DEPTH: u8 = 16;

impl Default for Attrs {
    fn default() -> Self {
        Attrs::from_sorted(Vec::new())
    }
}

fn find<'a>(v: &'a [Entry], k: &Sym) -> Option<&'a Item> {
    // Symbols are interned, so small sets are scanned by pointer identity;
    // string comparisons are only needed for binary search.
    if v.len() <= 24 {
        return v.iter().find(|(s, _)| s == k).map(|(_, x)| x);
    }
    v.binary_search_by(|(s, _)| s.cmp(k)).ok().map(|i| &v[i].1)
}

fn find_str<'a>(v: &'a [Entry], k: &str) -> Option<&'a Item> {
    v.binary_search_by(|(s, _)| s.as_str().cmp(k))
        .ok()
        .map(|i| &v[i].1)
}

/// `v` in an allocation of its own size when it wastes much of the one it
/// has. Values live long, and the allocator hands back nothing when a block
/// shrinks to more than half of its size.
fn exact<T>(mut v: Vec<T>) -> Vec<T> {
    if v.capacity() - v.len() <= v.len() / 8 {
        return v;
    }
    let mut out = Vec::with_capacity(v.len());
    out.append(&mut v);
    out
}

/// The entries of a set that `//` reads: those of a set nothing else uses
/// are taken out of it, so that what waits in them stays unshared.
enum Entries<'a> {
    Taken(Box<[Entry]>),
    Shared(Cow<'a, [Entry]>),
}

impl<'a> Entries<'a> {
    fn of(set: &'a mut Rc<Attrs>) -> Entries<'a> {
        if set.layer.is_none() && Rc::get_mut(set).is_some() {
            let set = Rc::get_mut(set).expect("a set with one reference");
            return Entries::Taken(std::mem::take(&mut set.entries));
        }
        Entries::Shared(set.entries_uncached())
    }

    fn list(&self) -> &[Entry] {
        match self {
            Entries::Taken(v) => v,
            Entries::Shared(v) => v,
        }
    }

    /// Entry `i`, which is not asked for again.
    fn entry(&mut self, i: usize) -> Entry {
        match self {
            Entries::Taken(v) => (v[i].0.clone(), Item::new(v[i].1.take())),
            Entries::Shared(v) => v[i].clone(),
        }
    }

    fn into_box(self) -> Box<[Entry]> {
        match self {
            Entries::Taken(v) => v,
            Entries::Shared(v) => exact(v.into_owned()).into(),
        }
    }
}

/// Merges two sorted entry lists; `b` wins on equal keys.
fn merge(mut a: Entries, mut b: Entries) -> Vec<Entry> {
    let (x, y) = (a.list().len(), b.list().len());
    let mut out = Vec::with_capacity(x + y);
    let (mut i, mut j) = (0, 0);
    while i < x && j < y {
        let order = a.list()[i].0.cmp(&b.list()[j].0);
        out.push(if order.is_lt() {
            a.entry(i)
        } else {
            b.entry(j)
        });
        i += usize::from(order.is_le());
        j += usize::from(order.is_ge());
    }
    out.extend((i..x).map(|i| a.entry(i)));
    out.extend((j..y).map(|j| b.entry(j)));
    out
}

impl Attrs {
    /// Wraps entries that are already sorted by key without duplicates.
    pub fn from_sorted(v: Vec<(Sym, Value)>) -> Attrs {
        // Collecting into the same layout reuses the allocation.
        Attrs::from_entries(v.into_iter().map(|(k, v)| (k, Item::new(v))).collect())
    }

    /// Wraps entries that are already sorted by key without duplicates.
    pub fn from_entries(v: Vec<Entry>) -> Attrs {
        Attrs {
            entries: exact(v).into_boxed_slice(),
            layer: None,
            pos: None,
        }
    }

    /// The set with the attribute positions of one set expression.
    pub fn with_positions(mut self, table: &'static Positions) -> Attrs {
        if table.0.iter().any(|t| !t.is_empty()) {
            self.pos = Some(table);
        }
        self
    }

    /// The set with the attribute positions of `from`, whose attributes it
    /// takes.
    pub fn positions_of(mut self, from: &Attrs) -> Attrs {
        self.pos = from.pos;
        self
    }

    /// Where the attribute `k` was defined, if a set expression made it.
    pub fn position(&self, k: &Sym) -> Option<crate::ast::Pos> {
        self.pos?.get(k)
    }

    fn merged_positions(a: &Attrs, b: &Attrs) -> Option<&'static Positions> {
        match (a.pos, b.pos) {
            (Some(a), Some(b)) => Some(Positions::merged(a, b)),
            (a, b) => b.or(a),
        }
    }

    /// The entry for `k`, to read or to store its forced value into.
    pub fn item(&self, k: &Sym) -> Option<&Item> {
        let v = find(&self.entries, k);
        match &self.layer {
            Some(l) if v.is_none() => l.base.item(k),
            _ => v,
        }
    }

    /// The attribute `k`, out of `set` when nothing else uses that.
    pub(crate) fn take(set: &mut Rc<Attrs>, k: &Sym) -> Option<Value> {
        if set.layer.is_none()
            && let Some(set) = Rc::get_mut(set)
        {
            let i = set.entries.iter().position(|(s, _)| s == k)?;
            return Some(set.entries[i].1.take());
        }
        set.get(k)
    }

    pub fn get(&self, k: &Sym) -> Option<Value> {
        self.item(k).map(Item::get)
    }

    pub fn contains(&self, k: &Sym) -> bool {
        self.item(k).is_some()
    }

    /// [`Attrs::get`] with an inline cache: `hint` is the index at which a
    /// lookup from the same place found the key last time. Sets built by
    /// the same expression share their layout, so the guess usually hits
    /// and skips the search.
    #[inline]
    pub fn get_hinted(&self, k: &Sym, hint: &std::cell::Cell<u32>) -> Option<&Item> {
        let v = &self.entries;
        if let Some((s, x)) = v.get(hint.get() as usize)
            && s == k
        {
            return Some(x);
        }
        let i = if v.len() <= 24 {
            v.iter().position(|(s, _)| s == k)
        } else {
            v.binary_search_by(|(s, _)| s.cmp(k)).ok()
        };
        match (i, &self.layer) {
            (Some(i), _) => {
                hint.set(i as u32);
                Some(&v[i].1)
            }
            (None, Some(l)) => l.base.get_hinted(k, hint),
            (None, None) => None,
        }
    }

    pub fn get_str(&self, k: &str) -> Option<Value> {
        self.item_str(k).map(Item::get)
    }

    pub fn item_str(&self, k: &str) -> Option<&Item> {
        let v = find_str(&self.entries, k);
        match &self.layer {
            Some(l) if v.is_none() => l.base.item_str(k),
            _ => v,
        }
    }

    pub fn len(&self) -> usize {
        match &self.layer {
            Some(l) => l.len as usize,
            None => self.entries.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// All entries, sorted by key. A layered set keeps the merged list it
    /// builds here; its base layers keep only their own entries.
    pub fn entries(&self) -> &[Entry] {
        match &self.layer {
            None => &self.entries,
            Some(l) => l.flat.get_or_init(|| exact(self.merged(l)).into()),
        }
    }

    /// All entries, sorted by key, merging layers into a temporary list when
    /// no merged list is cached yet.
    pub fn entries_uncached(&self) -> Cow<'_, [Entry]> {
        match &self.layer {
            None => Cow::Borrowed(&self.entries),
            Some(l) => match l.flat.get() {
                Some(v) => Cow::Borrowed(v),
                None => Cow::Owned(self.merged(l)),
            },
        }
    }

    fn merged(&self, l: &Layer) -> Vec<Entry> {
        merge(
            Entries::Shared(l.base.entries_uncached()),
            Entries::Shared(Cow::Borrowed(&self.entries)),
        )
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Entry> {
        self.entries().iter()
    }

    fn depth(&self) -> u8 {
        self.layer.as_ref().map_or(0, |l| l.depth)
    }

    /// `a // b`.
    pub fn update(mut a: Rc<Attrs>, mut b: Rc<Attrs>) -> Rc<Attrs> {
        if a.is_empty() {
            return b;
        }
        if b.is_empty() {
            return a;
        }
        let pos = Attrs::merged_positions(&a, &b);
        if a.len() >= LAYER_MIN && b.len() <= a.len() && a.depth() < LAYER_MAX_DEPTH {
            let top = Entries::of(&mut b).into_box();
            let shadowed = top.iter().filter(|(k, _)| a.contains(k)).count();
            return Rc::new(Attrs {
                layer: Some(Box::new(Layer {
                    len: (a.len() + top.len() - shadowed) as u32,
                    depth: a.depth() + 1,
                    base: a,
                    flat: OnceCell::new(),
                })),
                entries: top,
                pos,
            });
        }
        let merged = merge(Entries::of(&mut a), Entries::of(&mut b));
        let mut out = Attrs::from_entries(merged);
        out.pos = pos;
        Rc::new(out)
    }

    /// Builds a set from unsorted entries; later duplicates win.
    pub fn from_unsorted(mut v: Vec<(Sym, Value)>) -> Attrs {
        v.reverse();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        Attrs::from_sorted(v)
    }

    /// Builds a set from unsorted entries; earlier duplicates win.
    pub fn from_unsorted_first(mut v: Vec<(Sym, Value)>) -> Attrs {
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        Attrs::from_sorted(v)
    }
}

impl<'a> IntoIterator for &'a Attrs {
    type Item = &'a Entry;
    type IntoIter = std::slice::Iter<'a, Entry>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub type PrimFn = fn(&Eval, &[Value]) -> R<Value>;

pub struct PrimOp {
    pub name: &'static str,
    pub arity: usize,
    pub f: PrimFn,
}

pub struct PrimOpApp {
    pub op: &'static PrimOp,
    pub args: Vec<Value>,
}

pub struct Closure {
    pub def: &'static LambdaDef,
    pub env: Env,
}

pub enum ThunkState {
    Pending(&'static Expr, Env),
    /// Lazy `f x`, used by builtins such as `map`; the function is shared
    /// by all elements of one call.
    App(Rc<Value>, Value),
    /// Lazy `f name x` for one attribute of `zipAttrsWith`;
    /// the function is shared by all attributes of one call. Boxed so the
    /// other states set the size of every thunk.
    AttrApp(Box<(Rc<Value>, Sym, Value)>),
    /// The attribute of this name of a `mapAttrs`. All attributes of a call
    /// share the function and the set it maps, so that a thunk, of which
    /// the module system makes many, needs no memory beside its own.
    MapAttr(MapCall, Sym),
    Native(NativeThunk),
    Blackhole,
    Done(Value),
}

/// A lazy value. The state is only touched by `take`, `put` and `peek`,
/// none of which hold a reference across evaluation, so a plain
/// `UnsafeCell` is enough in this single-threaded evaluator.
pub struct Thunk(UnsafeCell<ThunkState>);

// Dropping a long chain of values (a thunk whose environment holds a set
// whose attribute is a thunk whose environment ...) recurses once per link
// and can overflow the native stack, where Nix's garbage collector has no
// such limit. Past `DROP_DEPTH` nested drops, thunk states and environment
// contents are queued instead, and the outermost drop empties the queue.
const DROP_DEPTH: usize = 1000;

// The fields are only held to be dropped.
#[allow(dead_code)]
enum Deferred {
    Thunk(ThunkState),
    Env(DeadEnv),
    Map((Value, Rc<Attrs>)),
}

thread_local! {
    static DROPPING: Cell<usize> = const { Cell::new(0) };
    static DROP_QUEUE: RefCell<Vec<Deferred>> = const { RefCell::new(Vec::new()) };
}

fn drop_bounded(d: Deferred) {
    let depth = DROPPING.with(Cell::get);
    if depth >= DROP_DEPTH {
        // During thread teardown the queue may be gone; `d` is then
        // dropped in place with the closure.
        let _ = DROP_QUEUE.try_with(|q| q.borrow_mut().push(d));
        return;
    }
    DROPPING.with(|c| c.set(depth + 1));
    drop(d);
    if depth == 0 {
        while let Some(d) = DROP_QUEUE.with(|q| q.borrow_mut().pop()) {
            drop(d);
        }
    }
    DROPPING.with(|c| c.set(depth));
}

impl Drop for Thunk {
    fn drop(&mut self) {
        let st = std::mem::replace(self.0.get_mut(), ThunkState::Blackhole);
        if !matches!(st, ThunkState::Blackhole) {
            drop_bounded(Deferred::Thunk(st));
        }
    }
}

impl Thunk {
    pub fn new(st: ThunkState) -> Thunk {
        Thunk(UnsafeCell::new(st))
    }

    /// The value, if the thunk has been forced.
    pub fn peek(&self) -> Option<Value> {
        // SAFETY: shared read; no `&mut` to the state exists outside
        // `take`/`put`, which do not call back into evaluation.
        match unsafe { &*self.0.get() } {
            ThunkState::Done(v) => Some(v.clone()),
            _ => None,
        }
    }

    /// The expression and environment of a thunk that was never forced.
    pub fn pending(&self) -> Option<(&'static Expr, Env)> {
        // SAFETY: as in `peek`.
        match unsafe { &*self.0.get() } {
            ThunkState::Pending(e, env) => Some((e, env.clone())),
            _ => None,
        }
    }

    pub fn is_blackhole(&self) -> bool {
        // SAFETY: as in `peek`.
        matches!(unsafe { &*self.0.get() }, ThunkState::Blackhole)
    }

    /// Replaces the state with a black hole and returns the old one.
    pub fn take(&self) -> ThunkState {
        // SAFETY: as in `peek`; the swap itself runs no evaluator code.
        unsafe { std::ptr::replace(self.0.get(), ThunkState::Blackhole) }
    }

    pub fn put(&self, st: ThunkState) {
        // SAFETY: as in `take`. The old state is dropped after the write,
        // so its destructor cannot observe a half-written cell.
        let old = unsafe { std::ptr::replace(self.0.get(), st) };
        drop(old);
    }
}

/// A shared pointer to a thunk. Millions of thunks exist at once while
/// evaluating nixpkgs, and none is referred to weakly, so the allocation
/// holds only a strong count beside the thunk: 32 bytes in all, where an
/// `Rc` would add a weak count.
pub struct ThunkRef(NonNull<ThunkBox>);

struct ThunkBox {
    refs: Cell<usize>,
    thunk: Thunk,
}

impl ThunkRef {
    pub fn new(st: ThunkState) -> ThunkRef {
        let b = Box::new(ThunkBox {
            refs: Cell::new(1),
            thunk: Thunk::new(st),
        });
        ThunkRef(NonNull::from(Box::leak(b)))
    }

    /// The address of the thunk, for telling shared thunks apart.
    pub fn as_ptr(&self) -> *const Thunk {
        // SAFETY: the box lives while this reference does.
        unsafe { &raw const (*self.0.as_ptr()).thunk }
    }

    /// Whether this is the only reference.
    pub(crate) fn is_unique(&self) -> bool {
        // SAFETY: the box lives while this reference does.
        unsafe { self.0.as_ref().refs.get() == 1 }
    }

    pub fn ptr_eq(a: &ThunkRef, b: &ThunkRef) -> bool {
        a.0 == b.0
    }
}

impl Clone for ThunkRef {
    fn clone(&self) -> ThunkRef {
        // SAFETY: the box lives while this reference does.
        let refs = unsafe { &self.0.as_ref().refs };
        let n = refs
            .get()
            .checked_add(1)
            .unwrap_or_else(|| std::process::abort());
        refs.set(n);
        ThunkRef(self.0)
    }
}

impl Drop for ThunkRef {
    fn drop(&mut self) {
        // SAFETY: the box lives while this reference does, and the last
        // reference frees it exactly once.
        unsafe {
            let refs = &self.0.as_ref().refs;
            let n = refs.get() - 1;
            refs.set(n);
            if n == 0 {
                drop(Box::from_raw(self.0.as_ptr()));
            }
        }
    }
}

impl std::ops::Deref for ThunkRef {
    type Target = Thunk;
    fn deref(&self) -> &Thunk {
        // SAFETY: the box lives while this reference does.
        unsafe { &self.0.as_ref().thunk }
    }
}

#[derive(Clone)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(StrRef),
    // `Rc<String>` keeps the pointer thin, so `Value` stays 16 bytes.
    Path(Rc<String>),
    Attrs(Rc<Attrs>),
    List(Rc<Vec<Item>>),
    Lambda(Rc<Closure>),
    PrimOp(Rc<PrimOpApp>),
    Thunk(ThunkRef),
    /// An expression to evaluate, in the one place that holds it: a set
    /// entry, a list item or a variable, which then takes the result.
    /// Reading the place moves the expression to a thunk that the place and
    /// the reader share.
    Lazy(Code, Env),
    /// The attribute of this name of a `mapAttrs`, in one place like
    /// [`Value::Lazy`].
    LazyAttr(MapRef, Sym),
    /// What is in the place of a value being evaluated there.
    Busy,
}

/// The address of an expression in the seven bytes that a [`Value`] has
/// beside its tag and a pointer. Addresses of the supported systems have at
/// most 56 bits.
#[derive(Clone, Copy)]
pub struct Code([u8; 7]);

const _: () = assert!(size_of::<usize>() == 8 && size_of::<Value>() == 16);

impl Code {
    fn new(e: &'static Expr) -> Code {
        Code(pack((&raw const *e).expose_provenance()))
    }

    pub(crate) fn expr(self) -> &'static Expr {
        // SAFETY: `new` got the address from a `&'static Expr`.
        unsafe { &*std::ptr::with_exposed_provenance(unpack(self.0)) }
    }
}

fn pack(address: usize) -> [u8; 7] {
    let [a, b, c, d, e, f, g, high] = address.to_le_bytes();
    assert_eq!(high, 0, "an address of more than 56 bits");
    [a, b, c, d, e, f, g]
}

fn unpack([a, b, c, d, e, f, g]: [u8; 7]) -> usize {
    usize::from_le_bytes([a, b, c, d, e, f, g, 0])
}

/// The function of a `mapAttrs` and the set it maps, which all attributes of
/// a call share.
pub type MapCall = Rc<(Value, Rc<Attrs>)>;

/// A [`MapCall`] in the seven bytes of a [`Code`].
pub struct MapRef([u8; 7]);

impl MapRef {
    pub fn new(call: MapCall) -> MapRef {
        MapRef(pack(Rc::into_raw(call).expose_provenance()))
    }

    fn raw(&self) -> *const (Value, Rc<Attrs>) {
        std::ptr::with_exposed_provenance(unpack(self.0))
    }

    pub(crate) fn call(&self) -> MapCall {
        // SAFETY: the pointer is that of an `Rc` this holds a count of, and
        // the new one gets its own.
        unsafe {
            Rc::increment_strong_count(self.raw());
            Rc::from_raw(self.raw())
        }
    }
}

impl Clone for MapRef {
    fn clone(&self) -> MapRef {
        MapRef::new(self.call())
    }
}

impl Drop for MapRef {
    fn drop(&mut self) {
        // SAFETY: gives back the count that `new` took over.
        if let Some(call) = Rc::into_inner(unsafe { Rc::from_raw(self.raw()) }) {
            drop_bounded(Deferred::Map(call));
        }
    }
}

/// A copy of the value at `at`. An expression that waits there moves to a
/// thunk first, so that it is evaluated once for both.
///
/// # Safety
/// `at` is a value that nothing refers to during the call.
#[inline]
unsafe fn read_shared(at: *mut Value) -> Value {
    // SAFETY: as the caller promises; nothing below runs evaluator code.
    unsafe {
        if matches!(*at, Value::Lazy(..) | Value::LazyAttr(..) | Value::Busy) {
            let v = std::ptr::replace(at, Value::Null).shared();
            at.write(v);
        }
        (*at).clone()
    }
}

impl Value {
    /// `e` to evaluate in `env`, for a place that evaluates it there.
    pub fn lazy(e: &'static Expr, env: Env) -> Value {
        Value::Lazy(Code::new(e), env)
    }

    /// The state of a thunk that evaluates to what this one waits for.
    pub(crate) fn state(self) -> ThunkState {
        match self {
            Value::Lazy(e, env) => ThunkState::Pending(e.expr(), env),
            Value::LazyAttr(map, name) => ThunkState::MapAttr(map.call(), name),
            Value::Busy => ThunkState::Blackhole,
            v => ThunkState::Done(v),
        }
    }

    /// What the variable that this waits for is for all its places.
    pub(crate) fn variable(&self) -> Option<Value> {
        let Value::Lazy(code, env) = self else {
            return None;
        };
        match code.expr() {
            Expr::Local { up, idx } => env.variable(*up, *idx),
            _ => None,
        }
    }

    /// This value for more than one place. A variable that waits is the thunk
    /// of the variable, so that all its places are the same one.
    pub fn shared(self) -> Value {
        if let Some(v) = self.variable() {
            return v;
        }
        match self {
            Value::Lazy(..) | Value::LazyAttr(..) | Value::Busy => {
                Value::Thunk(ThunkRef::new(self.state()))
            }
            v => v,
        }
    }

    pub fn str(s: impl AsRef<str>) -> Value {
        Value::str_ctx(s, Context::new())
    }
    pub fn str_ctx(s: impl AsRef<str>, ctx: Context) -> Value {
        let s = s.as_ref();
        Value::Str(match s.len() >= SHARE_MIN {
            true => share_text(s, ctx),
            false => StrRef::new(s, ctx),
        })
    }
    pub fn attrs(a: Attrs) -> Value {
        Value::Attrs(Rc::new(a))
    }
    pub fn list(v: Vec<Value>) -> Value {
        // Collecting into the same layout reuses the allocation.
        Value::items(exact(v).into_iter().map(Item::new).collect())
    }
    pub fn items(v: Vec<Item>) -> Value {
        Value::List(Rc::new(v))
    }
    pub fn thunk(e: &'static Expr, env: Env) -> Value {
        Value::Thunk(ThunkRef::new(ThunkState::Pending(e, env)))
    }
    pub fn app_thunk(f: Rc<Value>, x: Value) -> Value {
        Value::Thunk(ThunkRef::new(ThunkState::App(f, x)))
    }
    pub fn attr_app_thunk(f: Rc<Value>, name: Sym, x: Value) -> Value {
        let app = Box::new((f, name, x));
        Value::Thunk(ThunkRef::new(ThunkState::AttrApp(app)))
    }
    pub fn native(f: impl Fn(&Eval) -> R<Value> + 'static) -> Value {
        Value::Thunk(ThunkRef::new(ThunkState::Native(Rc::new(f))))
    }

    /// The value itself for a thunk that has been forced already, so a
    /// copy stored elsewhere does not keep the thunk alive.
    pub fn unthunked(self) -> Value {
        match &self {
            // The thunk tells printing that its places are one list.
            Value::Thunk(t) => match t.peek() {
                None | Some(Value::List(_)) => self,
                Some(v) => v,
            },
            _ => self,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Null => "null",
            Value::Bool(_) => "bool",
            Value::Int(_) => "int",
            Value::Float(_) => "float",
            Value::Str(_) => "string",
            Value::Path(_) => "path",
            Value::Attrs(_) => "set",
            Value::List(_) => "list",
            Value::Lambda(_) | Value::PrimOp(_) => "lambda",
            Value::Thunk(_) | Value::Lazy(..) | Value::LazyAttr(..) | Value::Busy => "thunk",
        }
    }

    /// Wording used in type errors ("a string", "an integer").
    pub fn describe(&self) -> Cow<'static, str> {
        let s = match self {
            Value::Null => "null",
            Value::Bool(_) => "a Boolean",
            Value::Int(_) => "an integer",
            Value::Float(_) => "a float",
            Value::Str(_) => "a string",
            Value::Path(_) => "a path",
            Value::Attrs(_) => "a set",
            Value::List(_) => "a list",
            Value::Lambda(_) => "a function",
            Value::PrimOp(p) if p.args.is_empty() => {
                return format!("the built-in function '{}'", p.op.name).into();
            }
            Value::PrimOp(p) => {
                return format!("the partially applied built-in function '{}'", p.op.name).into();
            }
            Value::Thunk(_) | Value::Lazy(..) | Value::LazyAttr(..) | Value::Busy => "a thunk",
        };
        s.into()
    }
}

/// A shared pointer to a scope. The scope's variables follow its header in
/// the same allocation, so that entering a scope allocates once. Slots are
/// written only while the scope is built (and by `__overrides`), and every
/// access copies the value out without running evaluator code, which is
/// what makes the shared writes sound in this single-threaded evaluator.
pub struct Env(NonNull<EnvHeader>);

/// 16 bytes, so that no size of scope leaves a part of its block unused;
/// the allocator hands out multiples of 16.
struct EnvHeader {
    refs: Cell<u32>,
    /// The number of slots, or [`WITH`].
    len: u32,
    parent: Option<Env>,
}

/// The length of the scope of a `with`, whose one slot is the (lazy)
/// attribute set.
const WITH: u32 = u32::MAX;

impl EnvHeader {
    fn slots(&self) -> usize {
        if self.len == WITH {
            1
        } else {
            self.len as usize
        }
    }
}

/// The slots start right behind the header.
const _: () = assert!(size_of::<EnvHeader>().is_multiple_of(align_of::<Value>()));

fn env_layout(len: usize) -> Layout {
    let slots = Layout::array::<Value>(len).expect("scope size");
    let (layout, offset) = Layout::new::<EnvHeader>()
        .extend(slots)
        .expect("scope size");
    debug_assert_eq!(offset, size_of::<EnvHeader>());
    layout.pad_to_align()
}

impl Env {
    /// A scope with `values`, which has to yield `len` of them.
    fn build(
        parent: Option<Env>,
        with: bool,
        len: usize,
        mut values: impl FnMut(usize) -> Value,
    ) -> Env {
        let count = match with {
            true => WITH,
            false => u32::try_from(len).expect("scope size"),
        };
        let layout = env_layout(len);
        // SAFETY: the layout has the size of the header at least. The
        // header and every slot are written before the scope is shared; if
        // `values` panics, the allocation leaks.
        unsafe {
            let Some(p) = NonNull::new(alloc(layout).cast::<EnvHeader>()) else {
                handle_alloc_error(layout)
            };
            p.write(EnvHeader {
                refs: Cell::new(1),
                len: count,
                parent,
            });
            let slots = p.add(1).cast::<Value>();
            for i in 0..len {
                slots.add(i).write(values(i));
            }
            Env(p)
        }
    }

    pub fn new(parent: Option<Env>, values: Vec<Value>) -> Env {
        let len = values.len();
        let mut values = values.into_iter();
        Env::build(parent, false, len, |_| values.next().unwrap_or(Value::Null))
    }

    /// A scope with one variable.
    pub fn one(parent: Env, value: Value) -> Env {
        let mut value = Some(value);
        Env::build(Some(parent), false, 1, |_| {
            value.take().unwrap_or(Value::Null)
        })
    }

    /// A scope whose `len` variables are filled in with `set`.
    pub fn empty(parent: Env, len: usize) -> Env {
        Env::build(Some(parent), false, len, |_| Value::Null)
    }

    /// The scope of `with attrs; ...`.
    pub fn with(parent: Env, attrs: Value) -> Env {
        let mut attrs = Some(attrs);
        Env::build(Some(parent), true, 1, |_| {
            attrs.take().unwrap_or(Value::Null)
        })
    }

    fn header(&self) -> &EnvHeader {
        // SAFETY: the allocation lives while this reference does.
        unsafe { self.0.as_ref() }
    }

    fn slot_ptr(&self, i: usize) -> NonNull<Value> {
        let len = self.header().slots();
        assert!(i < len, "slot {i} of a scope with {len}");
        // SAFETY: the slot is inside the allocation.
        unsafe { self.0.add(1).cast::<Value>().add(i) }
    }

    pub fn parent(&self) -> Option<&Env> {
        self.header().parent.as_ref()
    }

    /// The attribute set of a `with` scope.
    pub fn with_attrs(&self) -> Option<Value> {
        (self.header().len == WITH).then(|| self.slot(0))
    }

    pub fn slot(&self, i: usize) -> Value {
        // SAFETY: the slots are only reached through this module, whose
        // accesses run no evaluator code.
        unsafe { read_shared(self.slot_ptr(i).as_ptr()) }
    }

    /// The value of slot `i` for another place. What waits in the slot
    /// waits there for both, as long as that takes one step.
    pub(crate) fn alias(&self, i: usize) -> Value {
        // SAFETY: as in `slot`.
        if let Value::Lazy(code, env) = unsafe { self.slot_ptr(i).as_ref() } {
            if let Expr::Local { .. } = code.expr() {
                return Value::Lazy(*code, env.clone());
            }
            if let Some(e) = crate::compile::shared_local(i) {
                return Value::lazy(e, self.clone());
            }
        }
        self.slot(i).unthunked()
    }

    /// What the variable `idx`, `up` scopes further out, is for all its
    /// places: its value, or the thunk of what waits in its slot. `None` for
    /// a slot that is being filled or evaluated.
    fn variable(&self, up: u32, idx: u32) -> Option<Value> {
        let mut env = self;
        for _ in 0..up {
            env = env.parent()?;
        }
        // SAFETY: as in `slot`.
        match unsafe { env.slot_ptr(idx as usize).as_ref() } {
            Value::Null | Value::Busy => None,
            Value::Lazy(code, _) if matches!(code.expr(), Expr::Local { .. }) => None,
            _ => Some(env.slot(idx as usize)),
        }
    }

    /// Where slot `i` is, for forcing it there.
    pub(crate) fn place(&self, i: usize) -> *mut Value {
        self.slot_ptr(i).as_ptr()
    }

    pub fn set(&self, i: usize, v: Value) {
        // SAFETY: as in `slot`. The old value is dropped after the write,
        // so its destructor cannot observe a half-written slot.
        let old = unsafe { self.slot_ptr(i).replace(v) };
        drop(old);
    }
}

impl Clone for Env {
    fn clone(&self) -> Env {
        let refs = &self.header().refs;
        let n = refs
            .get()
            .checked_add(1)
            .unwrap_or_else(|| std::process::abort());
        refs.set(n);
        Env(self.0)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let refs = &self.header().refs;
        let n = refs.get() - 1;
        refs.set(n);
        if n == 0 {
            drop_bounded(Deferred::Env(DeadEnv(self.0)));
        }
    }
}

/// A scope nothing refers to any more; dropping it frees its contents.
struct DeadEnv(NonNull<EnvHeader>);

impl Drop for DeadEnv {
    fn drop(&mut self) {
        // SAFETY: the last reference made this one, so nothing else reaches
        // the allocation, and every slot was initialised by `build`.
        unsafe {
            let len = self.0.as_ref().slots();
            let slots = self.0.add(1).cast::<Value>();
            std::ptr::slice_from_raw_parts_mut(slots.as_ptr(), len).drop_in_place();
            self.0.drop_in_place();
            dealloc(self.0.as_ptr().cast(), env_layout(len));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every value, set entry and thunk is multiplied by millions when
    /// evaluating nixpkgs; these sizes are part of the memory budget.
    #[test]
    fn sizes() {
        assert_eq!(std::mem::size_of::<Value>(), 16);
        assert_eq!(std::mem::size_of::<Item>(), 16);
        assert_eq!(std::mem::size_of::<Entry>(), 24);
        assert_eq!(std::mem::size_of::<Thunk>(), 24);
        assert_eq!(std::mem::size_of::<ThunkBox>(), 32);
        assert_eq!(std::mem::size_of::<EnvHeader>(), 16);
        // With the two counts of an `Rc`.
        assert_eq!(std::mem::size_of::<Attrs>(), 32);
        assert_eq!(std::mem::size_of::<Layer>(), 32);
        assert_eq!(std::mem::size_of::<Env>(), 8);
    }

    #[test]
    fn equal_context_paths_share_one_allocation() {
        let p = "/nix/store/00000000000000000000000000000000-a";
        let a: Context = [CtxElem::Opaque(p.into())].into();
        let mut b = Context::new();
        b.insert(CtxElem::Opaque(p.into()));
        match (a.iter().next(), b.iter().next()) {
            (Some(CtxElem::Opaque(x)), Some(CtxElem::Opaque(y))) => assert!(Rc::ptr_eq(x, y)),
            _ => panic!("expected one opaque element in each context"),
        }
    }

    fn set(keys: impl IntoIterator<Item = (String, i64)>) -> Rc<Attrs> {
        Rc::new(Attrs::from_unsorted(
            keys.into_iter()
                .map(|(k, v)| (Sym::new(&k), Value::Int(v)))
                .collect(),
        ))
    }

    fn dump(a: &Attrs) -> Vec<(String, i64)> {
        a.iter()
            .map(|(k, v)| match v.get() {
                Value::Int(n) => (k.as_str().to_string(), n),
                _ => unreachable!(),
            })
            .collect()
    }

    /// Layered updates must be indistinguishable from flat merges.
    #[test]
    fn layered_update_matches_flat_merge() {
        let mut layered = set((0..200).map(|i| (format!("k{i:03}"), i)));
        let mut flat = layered.clone();
        for round in 0..20i64 {
            // Overrides two existing keys and adds a new one.
            let b = set([
                (format!("k{:03}", round * 7 % 200), 1000 + round),
                (format!("k{:03}", round * 13 % 200), 2000 + round),
                (format!("new{round:02}"), 3000 + round),
            ]);
            layered = Attrs::update(layered, b.clone());
            flat = Rc::new(Attrs::from_entries(merge(
                Entries::Shared(Cow::Borrowed(flat.entries())),
                Entries::Shared(Cow::Borrowed(b.entries())),
            )));
            assert_eq!(layered.len(), flat.len());
            for (k, _) in flat.iter() {
                assert!(layered.get(k).is_some());
                assert!(layered.get_str(k.as_str()).is_some());
            }
            assert!(layered.get(&Sym::new("absent")).is_none());
        }
        assert!(layered.depth() <= LAYER_MAX_DEPTH);
        assert_eq!(dump(&layered), dump(&flat));
        let k = Sym::new("k007");
        assert!(
            matches!((layered.get(&k), flat.get(&k)), (Some(Value::Int(a)), Some(Value::Int(b))) if a == b)
        );
    }
}
