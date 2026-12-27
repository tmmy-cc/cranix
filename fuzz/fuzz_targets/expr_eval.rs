//! Parsing and evaluating Nix expressions with a step and memory limit.
//!
//! The expression runs in a scope without the builtins that build, fetch,
//! import or read the file system, and sources containing `/` (needed for
//! every path literal) are skipped, so evaluation only touches a scratch
//! store. Long lists are refused before they are allocated.
#![no_main]

use std::alloc::{GlobalAlloc, Layout, System};
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use cranix_eval::value::{Env as Scope, Sym};
use cranix_eval::{Eval, Options, print};
use cranix_store::Store;
use libfuzzer_sys::fuzz_target;

/// Counts live heap bytes, so evaluation can stop before libFuzzer's
/// memory limit.
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
const MEMORY_LIMIT: usize = 512 << 20;
const STEP_LIMIT: u64 = 200_000;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size(), Relaxed);
        // SAFETY: the caller upholds `GlobalAlloc`'s contract.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Relaxed);
        // SAFETY: the caller upholds `GlobalAlloc`'s contract.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n, Relaxed);
        LIVE.fetch_sub(l.size(), Relaxed);
        // SAFETY: the caller upholds `GlobalAlloc`'s contract.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

static BASE: AtomicUsize = AtomicUsize::new(0);

fn over_memory() -> bool {
    LIVE.load(Relaxed).saturating_sub(BASE.load(Relaxed)) > MEMORY_LIMIT
}

fn forbidden(name: &str) -> bool {
    let n = name.trim_start_matches("__");
    [
        "fetch",
        "erivation",
        "mport",
        "Flake",
        "storePath",
        "exec",
        "read",
        "path",
        "Path",
        "hashFile",
        "findFile",
        "filterSource",
        "outputOf",
        "toFile",
    ]
    .iter()
    .any(|w| n.contains(w))
        || n == "genList"
}

struct Env {
    ev: Rc<Eval>,
    /// The variables in front of the globals and the scope holding them.
    names: Vec<Sym>,
    scope: Rc<Scope>,
}

fn env() -> Env {
    let root = cranix_fuzz::fresh_dir("eval");
    let store = Store::open_at(&root).unwrap();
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
    let ev = Eval::new(store, opts);
    let names = ev.eval_string("builtins.attrNames builtins", "/").unwrap();
    let names = print::print_value(&ev, &names, true).unwrap();
    let names: Vec<String> = names
        .trim_matches(['[', ']', ' '])
        .split_whitespace()
        .map(|s| s.trim_matches('"').to_string())
        .collect();
    let bad: Vec<&String> = names.iter().filter(|n| forbidden(n)).collect();
    let mut shadow = String::new();
    // genList is bound once below, to the bounded one: a second binding
    // made every input fail with "attribute 'genList' already defined".
    for n in bad.iter().filter(|n| **n != "genList") {
        shadow.push_str(&format!("{n} = null; __{n} = null; "));
    }
    let list: Vec<String> = bad.iter().map(|n| format!("\"{n}\"")).collect();
    // `builtins` (and the `__` aliases) are replaced in the expression's
    // scope by a copy without the forbidden builtins and a bounded genList.
    // The scope is evaluated once, not parsed in front of every input: the
    // evaluator keeps each source it parses and the code compiled from it
    // for the life of the process, so a prelude with every input grew the
    // heap by over a kilobyte per run.
    let scope = format!(
        "(builtins: {{ inherit builtins; {shadow} genList = builtins.genList; __genList = builtins.genList; }}) \
         ((removeAttrs builtins [{}]) // {{ genList = f: n: if n > 10000 then throw \"fuzz: list too long\" else builtins.genList f n; }})",
        list.join(" ")
    );
    let scope = ev.eval_string(&scope, "/").unwrap();
    let scope = ev.force_attrs(&scope).unwrap();
    let names = scope.iter().map(|(k, _)| k.clone()).collect();
    let values = scope.iter().map(|(_, v)| v.get()).collect();
    let scope = Scope::new(Some(ev.base_env().clone()), values);
    Env { ev, names, scope }
}

thread_local! {
    static ENV: std::cell::RefCell<Option<Env>> = const { std::cell::RefCell::new(None) };
}

fuzz_target!(|data: &[u8]| {
    cranix_fuzz::init();
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    if src.contains('/') || src.len() > 4096 {
        return;
    }
    let src = src.to_string();
    cranix_fuzz::on_big_stack(move || {
        ENV.with(|e| {
            let mut e = e.borrow_mut();
            let e = e.get_or_insert_with(env);
            BASE.store(LIVE.load(Relaxed), Relaxed);
            e.ev.limit(STEP_LIMIT, Some(over_memory));
            let v =
                e.ev.parse_scoped(&src, "«string»", "/fuzz-base", &[&e.names])
                    .and_then(|x| e.ev.eval(x, &e.scope));
            if let Ok(v) = v {
                let _ = print::print_value(&e.ev, &v, true);
            }
            e.ev.limit(u64::MAX, None);
        })
    });
});
