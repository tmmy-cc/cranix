//! `builtins.getFlake` accepts a path value in Nix 2.35: the path must hold
//! a `flake.nix` and already be in the store, unlike a path reference
//! string, which may be copied.

use std::rc::Rc;

use cranix_eval::{Eval, Options, RenderOptions};
use cranix_store::Store;

fn eval(name: &str, pure: bool) -> Rc<Eval> {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "cranix-get-flake-{name}-{}-{n}",
        std::process::id()
    ));
    let store = Store::open_at(&root).expect("opening a temporary store");
    let opts = Options {
        search_path: Vec::new(),
        system: "x86_64-linux".into(),
        pure,
        trace_verbose: false,
        experimental_features: Default::default(),
        resolve_search: None,
        deprecations: Default::default(),
        literal_lints: Default::default(),
        max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
    };
    Eval::new(store, opts)
}

/// The rendered error of evaluating `src` strictly.
fn error(ev: &Eval, src: &str) -> String {
    let e = ev
        .eval_string(src, "/")
        .and_then(|v| ev.deep_force(&v))
        .err()
        .expect("evaluation should fail");
    ev.render_error(
        &e,
        &RenderOptions {
            plain: false,
            show_trace: false,
            color: false,
        },
    )
}

#[test]
fn a_path_value_must_be_in_the_store() {
    let dir = std::env::temp_dir().join(format!("cranix-get-flake-root-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("flake.nix"), "{ outputs = { self }: {}; }").unwrap();
    let ev = eval("store", false);
    let msg = error(
        &ev,
        &format!("(builtins.getFlake (/. + \"{}\")).x", dir.display()),
    );
    let resolved = std::fs::canonicalize(&dir).unwrap();
    assert!(
        msg.contains(&format!(
            "path '{}' is not in the Nix store",
            resolved.display()
        )),
        "{msg}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_path_value_without_a_flake_names_the_flake_file() {
    let dir = std::env::temp_dir().join(format!("cranix-get-nolake-{}", std::process::id()));
    let ev = eval("missing", false);
    let msg = error(
        &ev,
        &format!("(builtins.getFlake (/. + \"{}\")).x", dir.display()),
    );
    assert!(msg.contains("flake.nix' does not exist"), "{msg}");
}

#[test]
fn a_store_path_value_is_the_flake_root_in_pure_evaluation() {
    let src = std::env::temp_dir().join(format!("cranix-get-flake-src-{}", std::process::id()));
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(
        src.join("sub/flake.nix"),
        "{ outputs = { self }: { z = 1; }; }",
    )
    .unwrap();
    let ev = eval("pure", true);
    let sp = ev
        .store
        .add_path(&src, "parent", cranix_core::FileIngestion::Recursive, None)
        .unwrap();
    let root = ev.store.dir.print(&sp);
    let flake = format!("(builtins.getFlake (/. + \"{root}/sub\"))");
    // Only a path that the evaluation was given can be read.
    let msg = error(&ev, &format!("{flake}.z"));
    assert!(
        msg.contains("is forbidden in pure evaluation mode"),
        "{msg}"
    );
    ev.allow(&sp);
    // The path is used where it is: nothing is copied and nothing is
    // fetched, so there are no source attributes beyond the path.
    let v = ev
        .eval_string(
            &format!(
                "builtins.toJSON [ {flake}.z {flake}.outPath {flake}.sourceInfo.outPath \
                 ({flake} ? narHash) ]"
            ),
            "/",
        )
        .and_then(|v| ev.deep_force(&v))
        .unwrap();
    assert_eq!(
        ev.force_str(&v).unwrap().s,
        format!("[1,\"{root}/sub\",\"{root}\",false]")
    );
    let _ = std::fs::remove_dir_all(&src);
}

#[test]
fn a_path_flake_is_named_flake_get_flake_in_errors() {
    let src = std::env::temp_dir().join(format!("cranix-get-flake-name-{}", std::process::id()));
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("sub/flake.nix"), "{ }").unwrap();
    let ev = eval("name", false);
    let sp = ev
        .store
        .add_path(&src, "noout", cranix_core::FileIngestion::Recursive, None)
        .unwrap();
    let root = ev.store.dir.print(&sp);
    let msg = error(&ev, &format!("builtins.getFlake (/. + \"{root}/sub\")"));
    assert!(
        msg.contains("flake 'flake:get-flake' lacks attribute 'outputs'"),
        "{msg}"
    );
    let _ = std::fs::remove_dir_all(&src);
}
