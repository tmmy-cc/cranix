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
