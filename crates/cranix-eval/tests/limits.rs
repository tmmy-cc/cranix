//! Evaluation stops cleanly at the limits set with `Eval::limit`.

use std::rc::Rc;

use cranix_eval::{Eval, Options};
use cranix_store::Store;

fn eval(name: &str) -> Rc<Eval> {
    let root =
        std::env::temp_dir().join(format!("cranix-limit-tests-{name}-{}", std::process::id()));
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

const LONG: &str = "builtins.foldl' (a: b: a + b) 0 (builtins.genList (x: x) 100000)";

#[test]
fn step_limit_stops_evaluation() {
    let ev = eval("steps");
    ev.limit(1000, None);
    let e = ev
        .eval_string(LONG, "/")
        .and_then(|v| ev.deep_force(&v))
        .err()
        .expect("the limit is reached");
    assert!(
        ev.render_error(
            &e,
            &cranix_eval::RenderOptions {
                plain: true,
                show_trace: false,
                color: false
            }
        )
        .contains("evaluation limit reached")
    );
    ev.limit(u64::MAX, None);
    assert!(ev.eval_string("1 + 1", "/").is_ok());
}

#[test]
fn stop_hook_stops_evaluation() {
    let ev = eval("hook");
    ev.limit(u64::MAX - 1, Some(|| true));
    assert!(
        ev.eval_string(LONG, "/")
            .and_then(|v| ev.deep_force(&v))
            .is_err()
    );
    ev.limit(u64::MAX, None);
    let v = ev
        .eval_string(LONG, "/")
        .and_then(|v| ev.deep_force(&v).map(|_| v));
    assert!(v.is_ok());
}

/// The compiled patterns of `builtins.match` stay bounded when an
/// evaluation builds a new pattern each time.
#[test]
fn regex_cache_stays_bounded() {
    let ev = eval("regex");
    let n = 3 * cranix_eval::builtins::REGEX_CACHE_SIZE;
    let src = format!(
        "builtins.length (builtins.filter (i: builtins.match \"a{{${{toString i}}}}\" \"a\" != null) (builtins.genList (i: i) {n}))"
    );
    let v = ev
        .eval_string(&src, "/")
        .and_then(|v| ev.force(&v))
        .unwrap();
    assert!(matches!(v, cranix_eval::Value::Int(1)));
    assert!(ev.regex_cache.borrow().len() <= cranix_eval::builtins::REGEX_CACHE_SIZE);
}

/// `builtins.toXML` stops at the step limit on a set that contains itself.
/// The input is the fuzzer's: `builtins` sits in a list and its
/// `builtins` attribute leads back to it.
#[test]
fn to_xml_of_a_cyclic_set_stops_at_the_limit() {
    // The fuzzer's stack: the limit is reached before it runs out.
    const SIZE: usize = 1 << 30;
    let run = || {
        cranix_eval::stack::set_size(SIZE);
        let ev = eval("toxml");
        let src = "builtins.toXML { at2MXiwL= [ \"s[ [ \"builtins\"\"\"''''\"\"  \"\"oXML { aw1MXiu\"1\"&]\0\0\0\" ]; }";
        ev.limit(200_000, None);
        let start = std::time::Instant::now();
        let r = ev.eval_string(src, "/").and_then(|v| ev.deep_force(&v));
        assert!(r.is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    };
    std::thread::Builder::new()
        .stack_size(SIZE)
        .spawn(run)
        .unwrap()
        .join()
        .unwrap();
}

/// Parsing many distinct attribute names must not keep them alive in the
/// symbol interner: the `expr_parse` fuzz target hit its 2 GiB limit because
/// every name it ever saw stayed resident.
///
/// The interner is per-thread, so this runs on a thread of its own and checks
/// that a name no longer in use can be collected.
#[test]
fn distinct_names_do_not_stay_in_the_interner() {
    use cranix_eval::parser::Parser;

    std::thread::spawn(|| {
        // Parse many distinct names; nothing keeps their symbols.
        for i in 0..50_000u32 {
            let src = format!("{{ n{i} = 1; }}");
            let _ = Parser::new(&src, 0, "/t").parse_file();
        }
        // A symbol still holding its name is interned; one whose parse tree
        // is dropped must not be reachable through the interner any more, so
        // interning the same name again allocates a fresh, equal symbol.
        assert!(Parser::new("{ x = 1; }", 0, "/t").parse_file().is_ok());
        assert!(
            cranix_eval::value::interner_entries_for_test() < 50_000,
            "the interner kept {} entries after 50k names went out of use",
            cranix_eval::value::interner_entries_for_test()
        );

        // Interning many LIVE names must stay near-linear: pruning on every
        // insert above a fixed size made it quadratic, about 16x the time for
        // 4x the names. Compare two sizes and take the best of three runs, so
        // a scheduled-out window on a shared runner does not inflate it. A
        // wall-clock rate would vary with the machine and its load; a ratio
        // does not.
        let intern = |n: u32| {
            let t = std::time::Instant::now();
            let live: Vec<_> = (0..n)
                .map(|i| cranix_eval::value::Sym::new(&format!("l{i}")))
                .collect();
            let elapsed = t.elapsed().as_secs_f64();
            std::hint::black_box(&live);
            elapsed
        };
        let best = |n: u32| (0..3).map(|_| intern(n)).fold(f64::INFINITY, f64::min);
        // Warm the allocator and the interner first.
        intern(10_000);
        // Linear cost is about 4x for 4x the names; the quadratic pruning this
        // guards against took about 16x, every time. 12 is clear of both. The
        // load of a machine can slow all runs of one size, so one of several
        // comparisons has to be below.
        let ratio = || best(80_000) / best(20_000).max(1e-9);
        let ratios: Vec<f64> = (0..10).map(|_| ratio()).collect();
        assert!(
            ratios.iter().any(|r| *r < 12.0),
            "interning 4x the names took {ratios:.1?} times as long"
        );
    })
    .join()
    .unwrap();
}

/// `builtins.nixVersion` is the Nix release cranix follows, the one
/// `nix --version` names.
#[test]
fn nix_version_is_the_target_release() {
    let ev = eval("nixversion");
    let v = ev
        .eval_string("builtins.nixVersion", "/")
        .and_then(|v| ev.force_plain_str(&v))
        .unwrap();
    assert_eq!(v, cranix_core::NIX_VERSION);
}
