//! Attribute sets. A set refers to a list of names, which it shares with
//! every other set of the same shape, and holds only the values itself.

use std::cell::{Cell, OnceCell, RefCell};

use crate::ast::Pos;
use crate::block::Block;
use crate::value::{Item, Sym, Value};

/// Sorted attribute names without duplicates, and where they were defined.
/// Sets made by one expression share one list, and so do the sets that
/// `mapAttrs` and `//` make of them.
#[derive(Clone)]
pub struct Names(Block<Origin, Sym>);

/// Where the attributes of a list of names were defined.
enum Origin {
    Unknown,
    /// At these places, one for each name.
    At(Box<[Pos]>),
    /// Where the first of these lists that has the name says.
    Of(Box<[Names]>),
}

/// Stands for no position in [`Origin::At`].
const NOWHERE: Pos = Pos {
    file: u32::MAX,
    offset: u32::MAX,
};

/// Lists kept in [`Origin::Of`].
const ORIGINS_MAX: usize = 8;

impl Names {
    /// Names that are sorted already.
    fn new(names: Vec<Sym>, origin: Origin) -> Names {
        Names(Block::from_vec(origin, false, None, names))
    }

    /// The names of `v`, sorted by name without duplicates, with the places
    /// they were defined at.
    pub fn defined(v: impl IntoIterator<Item = (Sym, Pos)>) -> Names {
        let (names, at): (Vec<Sym>, Vec<Pos>) = v.into_iter().unzip();
        debug_assert!(names.is_sorted());
        Names::new(names, Origin::At(at.into()))
    }

    #[inline]
    pub fn list(&self) -> &[Sym] {
        self.0.items()
    }

    /// The index of `k`. Symbols are interned, so small lists are scanned
    /// by identity; string comparisons are only needed for binary search.
    #[inline]
    pub fn find(&self, k: &Sym) -> Option<usize> {
        let v = self.list();
        if v.len() <= 24 {
            return v.iter().position(|s| s == k);
        }
        v.binary_search(k).ok()
    }

    fn find_str(&self, k: &str) -> Option<usize> {
        self.list().binary_search_by(|s| s.as_str().cmp(k)).ok()
    }

    /// Where the name at `i` was defined.
    pub(crate) fn position(&self, i: usize) -> Option<Pos> {
        match self.0.head() {
            Origin::Unknown => None,
            Origin::At(at) => Some(at[i]).filter(|p| *p != NOWHERE),
            Origin::Of(lists) => {
                let k = &self.list()[i];
                lists.iter().find_map(|l| l.position(l.find(k)?))
            }
        }
    }

    /// The lists that say where these names were defined.
    fn origins(&self) -> &[Names] {
        match self.0.head() {
            Origin::Unknown => &[],
            Origin::At(_) => std::slice::from_ref(self),
            Origin::Of(lists) => lists,
        }
    }

    /// The origin of names taken from `lists`, the ones that count first.
    fn origin_of(lists: &[&Names]) -> Origin {
        let mut out: Vec<Names> = Vec::new();
        for l in lists.iter().flat_map(|l| l.origins()) {
            if out.len() < ORIGINS_MAX && !out.iter().any(|o| o.0.ptr_eq(&l.0)) {
                out.push(l.clone());
            }
        }
        match out.is_empty() {
            true => Origin::Unknown,
            false => Origin::Of(out.into()),
        }
    }
}

/// An attribute set. Entries iterate sorted by name.
///
/// `a // b` with a small `b` and a large `a` is stored as a layer over a
/// shared `a`, so overlays on the package set share its entries. The block
/// is marked when the set does not say where its attributes were defined.
#[derive(Clone)]
pub struct Attrs(Block<Names, Item, Layer>);

/// What a layered set has below its own entries.
struct Layer {
    base: Attrs,
    /// The number of entries, counted when it is first asked for, and at
    /// most how many there are.
    len: OnceCell<u32>,
    at_most: u32,
    depth: u8,
    /// The names of all entries, listed when they are first asked for.
    names: OnceCell<Names>,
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
        thread_local! {
            static EMPTY: Attrs = Attrs::with_names(Names::new(Vec::new(), Origin::Unknown), Vec::new());
        }
        EMPTY.with(Clone::clone)
    }
}

/// How two lists of names merge: the names of the result and where the item
/// of each comes from, as twice its index, plus one for the right side.
struct Plan {
    a: Names,
    b: Names,
    names: Names,
    from: Box<[u32]>,
}

/// Merges of longer lists are not kept.
const PLAN_MAX: usize = 256;
const PLANS: usize = 512;

thread_local! {
    /// The last merges, by the addresses of the two lists. The same `//`
    /// runs for thousands of packages and options.
    static MERGES: RefCell<Vec<Option<Plan>>> = const { RefCell::new(Vec::new()) };
}

fn plan(a: &Names, b: &Names) -> Plan {
    let (x, y) = (a.list(), b.list());
    let mut from = Vec::with_capacity(x.len() + y.len());
    let (mut i, mut j) = (0, 0);
    while i < x.len() && j < y.len() {
        let order = x[i].cmp(&y[j]);
        from.push(if order.is_lt() { i * 2 } else { j * 2 + 1 } as u32);
        i += usize::from(order.is_le());
        j += usize::from(order.is_ge());
    }
    from.extend((i..x.len()).map(|i| i as u32 * 2));
    from.extend((j..y.len()).map(|j| j as u32 * 2 + 1));
    let names = if from.len() == y.len() {
        b.clone()
    } else {
        let name = |f: &u32| {
            if f & 1 == 0 {
                &x[*f as usize / 2]
            } else {
                &y[*f as usize / 2]
            }
        };
        let names = from.iter().map(|f| name(f).clone()).collect();
        Names::new(names, Names::origin_of(&[b, a]))
    };
    Plan {
        a: a.clone(),
        b: b.clone(),
        names,
        from: from.into(),
    }
}

/// Calls `f` with the plan for merging `a` and `b`.
fn with_plan<T>(a: &Names, b: &Names, f: impl FnOnce(&Plan) -> T) -> T {
    if a.list().len() + b.list().len() > PLAN_MAX {
        return f(&plan(a, b));
    }
    let hash = (a.0.addr() >> 4).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (b.0.addr() >> 4);
    let slot = hash.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> (usize::BITS - PLANS.ilog2());
    MERGES.with_borrow_mut(|m| {
        if m.is_empty() {
            m.resize_with(PLANS, || None);
        }
        match &m[slot] {
            Some(p) if p.a.0.ptr_eq(&a.0) && p.b.0.ptr_eq(&b.0) => {}
            _ => m[slot] = Some(plan(a, b)),
        }
        f(m[slot].as_ref().expect("a plan"))
    })
}

/// The items of a set that `//` reads: those of a set nothing else uses are
/// taken out of it, so that what waits in them stays unshared.
enum Items<'a> {
    Taken(&'a mut [Item]),
    Shared(&'a [Item]),
    Layered(Vec<&'a Item>),
}

impl<'a> Items<'a> {
    fn of(set: &'a mut Attrs) -> Items<'a> {
        if set.0.tail().is_some() {
            return Items::Layered(set.iter().map(|(_, x)| x).collect());
        }
        // Asked twice, as the borrow of a match would last for both arms.
        match set.0.items_mut().is_some() {
            true => Items::Taken(set.0.items_mut().expect("a set with one reference")),
            false => Items::Shared(set.0.items()),
        }
    }

    /// Item `i`, which is not asked for again.
    fn item(&mut self, i: usize) -> Item {
        match self {
            Items::Taken(v) => Item::new(v[i].take()),
            Items::Shared(v) => v[i].clone(),
            Items::Layered(v) => v[i].clone(),
        }
    }
}

/// The entries of `base` under those of `top`, sorted by name.
fn overlay<'a>(base: &'a Attrs, top: Vec<(&'a Sym, &'a Item)>) -> Vec<(&'a Sym, &'a Item)> {
    let (names, items) = (base.0.head().list(), base.0.items());
    let mut out = Vec::with_capacity(names.len() + top.len());
    let mut i = 0;
    for (k, x) in top {
        while i < names.len() && names[i] < *k {
            out.push((&names[i], &items[i]));
            i += 1;
        }
        i += usize::from(names.get(i) == Some(k));
        out.push((k, x));
    }
    out.extend(names[i..].iter().zip(&items[i..]));
    out
}

impl Attrs {
    /// A set of the values of `names`, in the same order.
    pub fn with_names(names: Names, items: Vec<Item>) -> Attrs {
        assert_eq!(names.list().len(), items.len());
        Attrs(Block::from_vec(names, false, None, items))
    }

    /// A set of the values that `item` gives for `names` in order.
    pub fn build(names: Names, item: impl FnMut(usize) -> Item) -> Attrs {
        let len = names.list().len();
        Attrs(Block::new(names, len, false, None, item))
    }

    /// Wraps entries that are already sorted by name without duplicates.
    pub fn from_sorted(v: Vec<(Sym, Value)>) -> Attrs {
        if v.is_empty() {
            return Attrs::default();
        }
        let (names, items) = v.into_iter().map(|(k, v)| (k, Item::new(v))).unzip();
        Attrs::with_names(Names::new(names, Origin::Unknown), items)
    }

    /// Wraps sorted entries that say where they were defined.
    pub fn from_defined(v: Vec<(Sym, Value, Option<Pos>)>) -> Attrs {
        let mut items = Vec::with_capacity(v.len());
        let names = v.into_iter().map(|(k, v, pos)| {
            items.push(Item::new(v));
            (k, pos.unwrap_or(NOWHERE))
        });
        let names = Names::defined(names);
        Attrs::with_names(names, items)
    }

    /// Builds a set from unsorted entries; later duplicates win.
    pub fn from_unsorted(mut v: Vec<(Sym, Value)>) -> Attrs {
        v.reverse();
        Attrs::from_unsorted_first(v)
    }

    /// Builds a set from unsorted entries; earlier duplicates win.
    pub fn from_unsorted_first(mut v: Vec<(Sym, Value)>) -> Attrs {
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| a.0 == b.0);
        Attrs::from_sorted(v)
    }

    /// The entries of `set` whose names `keep` accepts, with their positions.
    pub fn filtered(set: &Attrs, mut keep: impl FnMut(&Sym) -> bool) -> Attrs {
        let kept: Vec<(&Sym, &Item)> = set.iter().filter(|(k, _)| keep(k)).collect();
        if kept.len() == set.len() {
            return set.clone();
        }
        Attrs::taken(set, None, kept)
    }

    /// The entries of `set` that `of` has a name for, with their positions.
    pub fn intersected(of: &Attrs, set: &Attrs) -> Attrs {
        // `callPackage` intersects a few formals with the whole package set:
        // walk the smaller side so the large one is only probed.
        if of.len() >= set.len() {
            return Attrs::filtered(set, |k| of.contains(k));
        }
        let found = of.iter().filter_map(|(k, _)| Some((k, set.item(k)?)));
        Attrs::taken(set, Some(of.0.head()), found.collect())
    }

    /// Copies `entries` of `set`. Where the names are known to include all
    /// of `names`, as many entries have exactly these.
    fn taken(set: &Attrs, names: Option<&Names>, entries: Vec<(&Sym, &Item)>) -> Attrs {
        if entries.is_empty() {
            return Attrs::default();
        }
        let mut lists = Vec::new();
        let mut at = Some(set);
        while let Some(s) = at.filter(|s| !s.0.marked()) {
            lists.push(s.0.head());
            at = s.0.tail().map(|l| &l.base);
        }
        let same = names.filter(|names| {
            names.list().len() == entries.len()
                && lists.first().is_some_and(|l| l.0.ptr_eq(&names.0))
        });
        let names = match same {
            Some(names) => names.clone(),
            None => {
                let list = entries.iter().map(|(k, _)| (*k).clone()).collect();
                Names::new(list, Names::origin_of(&lists))
            }
        };
        Attrs::with_names(names, entries.into_iter().map(|(_, x)| x.clone()).collect())
    }

    /// A set with the names of this one, which hides where they were
    /// defined, as `mapAttrs` does.
    pub fn map_names(&self, mut value: impl FnMut(&Sym) -> Value) -> Attrs {
        let names = self.names();
        let of = names.clone();
        let item = |i| Item::new(value(&of.list()[i]));
        Attrs(Block::new(names, of.list().len(), true, None, item))
    }

    /// Where the attribute `k` was defined, if that is known.
    pub fn position(&self, k: &Sym) -> Option<Pos> {
        let names = self.0.head();
        match (names.find(k), self.0.tail()) {
            (Some(i), _) if !self.0.marked() => names.position(i),
            (None, Some(l)) => l.base.position(k),
            _ => None,
        }
    }

    /// The entry for `k`, to read or to store its forced value into.
    pub fn item(&self, k: &Sym) -> Option<&Item> {
        match self.0.head().find(k) {
            Some(i) => Some(&self.0.items()[i]),
            None => self.0.tail()?.base.item(k),
        }
    }

    /// The attribute `k`, out of the set when nothing else uses that.
    pub(crate) fn take(&mut self, k: &Sym) -> Option<Value> {
        if self.0.tail().is_none() {
            let i = self.0.head().find(k)?;
            return Some(match self.0.items_mut() {
                Some(items) => items[i].take(),
                None => self.0.items()[i].get(),
            });
        }
        self.get(k)
    }

    pub fn get(&self, k: &Sym) -> Option<Value> {
        self.item(k).map(Item::get)
    }

    pub fn contains(&self, k: &Sym) -> bool {
        self.item(k).is_some()
    }

    /// [`Attrs::get`] with an inline cache: `hint` is the index at which a
    /// lookup from the same place found the name last time. Sets built by
    /// the same expression share their names, so the guess usually hits
    /// and skips the search.
    #[inline]
    pub fn get_hinted(&self, k: &Sym, hint: &Cell<u32>) -> Option<&Item> {
        let names = self.0.head();
        let guess = hint.get() as usize;
        if names.list().get(guess) == Some(k) {
            return Some(&self.0.items()[guess]);
        }
        match names.find(k) {
            Some(i) => {
                hint.set(i as u32);
                Some(&self.0.items()[i])
            }
            None => self.0.tail()?.base.get_hinted(k, hint),
        }
    }

    pub fn get_str(&self, k: &str) -> Option<Value> {
        self.item_str(k).map(Item::get)
    }

    pub fn item_str(&self, k: &str) -> Option<&Item> {
        match self.0.head().find_str(k) {
            Some(i) => Some(&self.0.items()[i]),
            None => self.0.tail()?.base.item_str(k),
        }
    }

    pub fn len(&self) -> usize {
        let Some(l) = self.0.tail() else {
            return self.0.len();
        };
        let count = || {
            let own = self.0.head().list().iter();
            let added = own.filter(|k| !l.base.contains(k)).count();
            (l.base.len() + added) as u32
        };
        *l.len.get_or_init(count) as usize
    }

    /// The number of entries, or a little more.
    fn at_most(&self) -> usize {
        self.0.tail().map_or(self.0.len(), |l| l.at_most as usize)
    }

    pub fn is_empty(&self) -> bool {
        self.at_most() == 0
    }

    /// The address of the set, which tells it from others.
    pub fn addr(&self) -> usize {
        self.0.addr()
    }

    pub fn ptr_eq(&self, other: &Attrs) -> bool {
        self.0.ptr_eq(&other.0)
    }

    /// The names of all entries. The positions they tell are those of the
    /// top layer alone.
    fn names(&self) -> Names {
        let Some(l) = self.0.tail() else {
            return self.0.head().clone();
        };
        let list = || self.iter().map(|(k, _)| k.clone()).collect();
        let names = l.names.get_or_init(|| Names::new(list(), Origin::Unknown));
        names.clone()
    }

    /// All entries, sorted by name.
    pub fn iter(&self) -> Iter<'_> {
        let own = self.0.head().list().iter().zip(self.0.items());
        let mut layer = self.0.tail();
        if layer.is_none() {
            return Iter::Flat(own);
        }
        // The small layers merge first, so that the large base is walked
        // once.
        let mut entries = own.collect();
        while let Some(l) = layer {
            entries = overlay(&l.base, entries);
            layer = l.base.0.tail();
        }
        Iter::Merged(entries.into_iter())
    }

    fn depth(&self) -> u8 {
        self.0.tail().map_or(0, |l| l.depth)
    }

    /// `a // b`.
    pub fn update(mut a: Attrs, mut b: Attrs) -> Attrs {
        if a.is_empty() {
            return b;
        }
        if b.is_empty() {
            return a;
        }
        let (x, y) = (a.at_most(), b.at_most());
        if x >= LAYER_MIN && y <= x && a.depth() < LAYER_MAX_DEPTH {
            let layered = b.0.tail().is_some();
            let (names, mark) = match layered {
                true => (b.plan_names(), false),
                false => (b.0.head().clone(), b.0.marked()),
            };
            let layer = Layer {
                len: OnceCell::new(),
                at_most: (x + y) as u32,
                depth: a.depth() + 1,
                base: a,
                names: OnceCell::new(),
            };
            let mut items = Items::of(&mut b);
            let len = names.list().len();
            return Attrs(Block::new(names, len, mark, Some(layer), |i| items.item(i)));
        }
        Attrs::merged(&mut a, &mut b)
    }

    /// `a // b` in a set without layers.
    fn merged(a: &mut Attrs, b: &mut Attrs) -> Attrs {
        let (x, y) = (a.plan_names(), b.plan_names());
        with_plan(&x, &y, |p| {
            let (mut a, mut b) = (Items::of(a), Items::of(b));
            Attrs::build(p.names.clone(), |i| {
                let from = p.from[i];
                let side = if from & 1 == 0 { &mut a } else { &mut b };
                side.item(from as usize / 2)
            })
        })
    }

    /// The names of all entries with their positions.
    fn plan_names(&self) -> Names {
        if self.0.tail().is_none() && !self.0.marked() {
            return self.0.head().clone();
        }
        let names = self.names();
        if self.0.marked() && self.0.tail().is_none() && names.origins().is_empty() {
            return names;
        }
        let mut lists = Vec::new();
        let mut at = Some(self);
        while let Some(s) = at {
            if !s.0.marked() {
                lists.push(s.0.head());
            }
            at = s.0.tail().map(|l| &l.base);
        }
        Names::new(names.list().to_vec(), Names::origin_of(&lists))
    }
}

/// The entries of a set.
pub enum Iter<'a> {
    Flat(std::iter::Zip<std::slice::Iter<'a, Sym>, std::slice::Iter<'a, Item>>),
    Merged(std::vec::IntoIter<(&'a Sym, &'a Item)>),
}

impl<'a> Iterator for Iter<'a> {
    type Item = (&'a Sym, &'a Item);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Flat(i) => i.next(),
            Iter::Merged(i) => i.next(),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Iter::Flat(i) => i.size_hint(),
            Iter::Merged(i) => i.size_hint(),
        }
    }
}

impl ExactSizeIterator for Iter<'_> {}

impl<'a> IntoIterator for &'a Attrs {
    type Item = (&'a Sym, &'a Item);
    type IntoIter = Iter<'a>;
    fn into_iter(self) -> Iter<'a> {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(keys: impl IntoIterator<Item = (String, i64)>) -> Attrs {
        Attrs::from_unsorted(
            keys.into_iter()
                .map(|(k, v)| (Sym::new(&k), Value::Int(v)))
                .collect(),
        )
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
            flat = Attrs::merged(&mut flat, &mut b.clone());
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
