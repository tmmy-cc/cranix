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
