//! `builtins.sort` follows Nix's PeekSort: its result is defined even for a
//! comparator that violates strict weak ordering, and it is stable.

use std::rc::Rc;

use cranix_eval::{Eval, Options};
use cranix_store::Store;

fn eval(name: &str) -> Rc<Eval> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("cranix-sort-{name}-{}-{n}", std::process::id()));
    let store = Store::open_at(&root).expect("opening a temporary store");
    let opts = Options {
        search_path: Vec::new(),
        system: "x86_64-linux".into(),
        pure: true,
        trace_verbose: false,
        experimental_features: Default::default(),
        resolve_search: None,
        deprecations: Default::default(),
        literal_lints: Default::default(),
        max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
    };
    Eval::new(store, opts)
}

/// Sorts `list` with `compare` and returns the JSON form of the result.
fn sorted(ev: &Eval, compare: &str, list: &str) -> String {
    let src = format!("builtins.toJSON (builtins.sort ({compare}) {list})");
    let v = ev.eval_string(&src, "/").unwrap();
    let v = ev.deep_force(&v).unwrap();
    ev.force_str(&v).unwrap().s.to_string()
}

#[test]
fn a_valid_comparator_sorts_as_less_than() {
    let ev = eval("valid");
    assert_eq!(
        sorted(&ev, "a: b: a < b", "[ 5 3 9 1 2 8 7 0 4 6 ]"),
        "[0,1,2,3,4,5,6,7,8,9]"
    );
}

#[test]
fn equal_elements_keep_their_order() {
    let ev = eval("stable");
    assert_eq!(
        sorted(
            &ev,
            "a: b: builtins.elemAt a 0 < builtins.elemAt b 0",
            "[[1 \"a\"] [0 \"b\"] [1 \"c\"] [0 \"d\"]]"
        ),
        "[[0,\"b\"],[0,\"d\"],[1,\"a\"],[1,\"c\"]]"
    );
}

#[test]
fn an_inconsistent_comparator_orders_as_nix_does() {
    let ev = eval("inconsistent");
    // Orders pinned against Nix 2.35.6: the first comparator violates
    // strict weak ordering, the second is a consistent hash order. Both
    // pin the algorithm's run detection and merge order.
    assert_eq!(
        sorted(
            &ev,
            "a: b: builtins.hashString \"md5\" (builtins.toString a + builtins.toString b) < builtins.hashString \"md5\" (builtins.toString b + builtins.toString a)",
            "[ 1 2 3 4 5 6 7 8 9 10 ]"
        ),
        "[2,4,3,5,6,10,1,7,8,9]"
    );
    assert_eq!(
        sorted(
            &ev,
            "a: b: builtins.hashString \"md5\" (builtins.toString a) < builtins.hashString \"md5\" (builtins.toString b)",
            "[ 1 2 3 4 5 6 7 8 9 10 ]"
        ),
        "[6,9,7,4,1,2,8,10,5,3]"
    );
}

#[test]
fn the_list_is_decided_before_the_comparator_and_its_elements() {
    let ev = eval("forcing");
    // An empty list returns before the comparator is forced.
    assert_eq!(sorted(&ev, "42", "[]"), "[]");
    // Every element is forced before sorting, as in Nix. `length` only
    // reaches into the list, so this fails only if the sort forced the
    // element itself.
    assert!(
        ev.eval_string(
            "builtins.length (builtins.sort (a: b: false) [ (throw \"x\") 2 ])",
            "/"
        )
        .and_then(|v| ev.deep_force(&v))
        .is_err()
    );
}
