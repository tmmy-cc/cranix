//! Search path values: `<nix/...>` reads the corepkgs accessor, never the
//! host's file system, and is displayed as the accessor shows it.

use std::rc::Rc;

use cranix_eval::print::print_value;
use cranix_eval::{Eval, Options, RenderOptions};
use cranix_store::Store;

fn eval(name: &str) -> Rc<Eval> {
    // A store per evaluation: the tests run at once, and one store's lock
    // is held for its handle's lifetime.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "cranix-search-path-{name}-{}-{n}",
        std::process::id()
    ));
    let store = Store::open_at(&root).expect("opening a temporary store");
    let opts = Options {
        // Empty: every `<nix/...>` below is looked up in the corepkgs.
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

/// Evaluates `src` strictly and returns the string it yields.
fn string(ev: &Eval, src: &str) -> String {
    let v = ev.eval_string(src, "/").unwrap();
    let v = ev.deep_force(&v).unwrap();
    ev.force_str(&v).unwrap().s.to_string()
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
fn a_search_path_value_never_reads_the_host() {
    let ev = eval("host");
    assert_eq!(
        string(
            &ev,
            "builtins.toJSON (builtins.pathExists <nix/etc/passwd>)"
        ),
        "false"
    );
    // `..` names a path inside the accessor, as Nix's `CanonPath` suffix
    // does, so it cannot walk out to the host's own file.
    assert_eq!(
        string(
            &ev,
            "builtins.toJSON (builtins.pathExists <nix/../../../etc/passwd>)"
        ),
        "false"
    );
    assert!(
        error(&ev, "builtins.readFile <nix/etc/passwd>")
            .contains("file '<nix/etc/passwd>' does not exist")
    );
    // No consumer may show the internal marker instead of the accessor.
    for src in [
        "builtins.hashFile \"sha256\" <nix/etc/passwd>",
        "builtins.storePath <nix/some/path>",
        "builtins.path { path = <nix/some/path>; }",
        "builtins.filterSource (p: t: true) <nix/some/path>",
    ] {
        let msg = error(&ev, src);
        assert!(msg.contains("<nix/"), "{src}: {msg}");
        assert!(!msg.contains("cranix"), "{src}: {msg}");
    }
}

#[test]
fn a_search_path_value_exists_where_the_accessor_has_something() {
    let ev = eval("exists");
    assert_eq!(
        string(
            &ev,
            "builtins.toJSON (builtins.pathExists <nix/fetchurl.nix>)"
        ),
        "true"
    );
    // The root of the accessor is the directory holding the corepkgs.
    assert_eq!(
        string(
            &ev,
            "builtins.toJSON (builtins.pathExists (builtins.dirOf <nix/fetchurl.nix>))"
        ),
        "true"
    );
    assert_eq!(
        string(
            &ev,
            "builtins.toJSON (builtins.attrNames (builtins.readDir (builtins.dirOf <nix/fetchurl.nix>)))"
        ),
        "[\"fetchurl.nix\"]"
    );
}

#[test]
fn paths_compare_by_the_form_nix_shows() {
    let ev = eval("compare");
    assert_eq!(
        string(&ev, "builtins.toJSON (builtins.lessThan /A <nix/a>)"),
        "true"
    );
    assert_eq!(
        string(&ev, "builtins.toJSON (builtins.lessThan <nix/a> /A)"),
        "false"
    );
}

#[test]
fn a_search_path_name_is_canonicalised() {
    let ev = eval("canonical");
    for src in [
        "builtins.pathExists <nix/fetchurl.nix/.>",
        "builtins.pathExists <nix/./fetchurl.nix>",
        "builtins.pathExists <nix/fetchurl.nix/../fetchurl.nix>",
        "builtins.pathExists <nix/..>",
    ] {
        assert_eq!(
            string(&ev, &format!("builtins.toJSON ({src})")),
            "true",
            "{src}"
        );
    }
    let text = cranix_eval::builtins::corepkg("fetchurl.nix").expect("the corepkg exists");
    assert_eq!(string(&ev, "builtins.readFile <nix/fetchurl.nix/.>"), text);
    assert_eq!(
        string(
            &ev,
            "builtins.toJSON (<nix/fetchurl.nix> == <nix/fetchurl.nix/.>)"
        ),
        "true"
    );
}

#[test]
fn importing_a_missing_search_path_value_names_the_accessor() {
    let ev = eval("import");
    assert!(
        error(&ev, "import <nix/etc/passwd>").contains("path '<nix/etc/passwd>' does not exist")
    );
    // The accessor root is a directory, and has no default.nix.
    assert!(
        error(&ev, "import (builtins.dirOf <nix/fetchurl.nix>)")
            .contains("file '<nix/default.nix>' does not exist")
    );
}

#[test]
fn a_search_path_value_prints_as_its_accessor_shows_it() {
    let ev = eval("print");
    let v = ev.eval_string("<nix/some/path>", "/").unwrap();
    assert_eq!(print_value(&ev, &v, true).unwrap(), "<nix/some/path>");
    assert_eq!(
        string(&ev, "builtins.toString <nix/some/path>"),
        "/some/path"
    );
}

#[test]
fn the_corepkgs_are_read_as_memory_files() {
    let ev = eval("corepkg");
    let text = cranix_eval::builtins::corepkg("fetchurl.nix").expect("the corepkg exists");
    assert_eq!(string(&ev, "builtins.readFile <nix/fetchurl.nix>"), text);
    assert_eq!(
        string(&ev, "builtins.readFileType <nix/fetchurl.nix>"),
        "regular"
    );
    assert_eq!(
        string(&ev, "builtins.hashFile \"sha256\" <nix/fetchurl.nix>"),
        cranix_core::hash::Hash::digest(cranix_core::hash::HashAlgo::Sha256, text.as_bytes())
            .to_base16()
    );
    // Copying one to the store reads the memory file, not a host path.
    assert!(
        string(&ev, "builtins.toJSON <nix/fetchurl.nix>").contains("-fetchurl.nix"),
        "the corepkg is copied to the store"
    );
}

#[test]
fn paths_keep_the_form_nix_gives_them() {
    let ev = eval("forms");
    assert_eq!(
        string(&ev, "builtins.toPath <nix/fetchurl.nix>"),
        "/fetchurl.nix"
    );
    assert_eq!(
        string(
            &ev,
            "builtins.toString (builtins.dirOf <nix/some/other/path>)"
        ),
        "/some/other"
    );
    assert_eq!(
        string(&ev, "builtins.toString (<nix/fetchurl.nix> + \"x\")"),
        "/fetchurl.nixx"
    );
}

#[test]
fn a_corepkg_diagnostic_names_the_accessor() {
    let ev = eval("diagnostic");
    // Fails inside the imported file, so the source position is rendered.
    let msg = error(&ev, "(import <nix/fetchurl.nix> {})");
    assert!(msg.contains("<nix/fetchurl.nix>"), "{msg}");
    assert!(!msg.contains('\u{0}'), "{msg}");
    assert!(!msg.contains("<nix><nix"), "{msg}");
}
