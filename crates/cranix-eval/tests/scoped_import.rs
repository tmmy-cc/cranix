//! `scopedImport` with an empty scope evaluates the file in the builtins'
//! environment: the file's own variables resolve and its errors are
//! reported, rather than reading past an environment that is not there.

use cranix_eval::{Eval, Options};
use cranix_store::Store;

#[test]
fn an_empty_scope_adds_no_environment() {
    let root = std::env::temp_dir().join(format!("cranix-scoped-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = Store::open_at(&root.join("store")).expect("opening a temporary store");
    let opts = Options {
        search_path: Vec::new(),
        system: "x86_64-linux".into(),
        pure: false,
        trace_verbose: false,
        experimental_features: Default::default(),
        resolve_search: None,
        deprecations: Default::default(),
        literal_lints: Default::default(),
        max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
    };
    let ev = Eval::new(store, opts);
    let ok = root.join("ok.nix");
    std::fs::write(&ok, "let x = 2; in x * 21").unwrap();
    let boom = root.join("boom.nix");
    std::fs::write(&boom, "{ a = throw \"boom\"; }.a").unwrap();
    let run = |p: &std::path::Path, scope: &str| {
        let src = format!("scopedImport {scope} {}", p.display());
        ev.eval_string(&src, "/")
            .and_then(|v| ev.deep_force(&v))
            .map(|v| ev.force_int(&v).unwrap_or(-1))
            .map_err(|e| e.msg.clone())
    };
    assert_eq!(run(&ok, "{}"), Ok(42));
    assert_eq!(run(&ok, "{ y = 1; }"), Ok(42));
    assert_eq!(run(&boom, "{}"), Err("boom".to_string()));
    assert_eq!(run(&boom, "{ y = 1; }"), Err("boom".to_string()));
    let _ = std::fs::remove_dir_all(&root);
}
