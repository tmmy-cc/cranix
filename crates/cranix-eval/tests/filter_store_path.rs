//! `builtins.path` and `builtins.filterSource` apply their filter to a path
//! that is in the store and valid, as to any other path, and follow a
//! symbolic link given as the path.

use cranix_eval::{Eval, Options};
use cranix_store::Store;

#[test]
fn a_filter_applies_to_a_valid_store_path() {
    let root = std::env::temp_dir().join(format!("cranix-filter-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("src/sub")).unwrap();
    std::fs::write(root.join("src/keep"), "keep").unwrap();
    std::fs::write(root.join("src/drop"), "drop").unwrap();
    std::fs::write(root.join("src/sub/keep"), "keep").unwrap();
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
    let eval = |src: &str| {
        let v = ev.eval_string(src, "/").map_err(|e| e.msg.clone()).unwrap();
        ev.force_str(&v)
            .map_err(|e| e.msg.clone())
            .unwrap()
            .s
            .to_string()
    };
    let src = root.join("src").display().to_string();
    let filter = "(n: t: baseNameOf n != \"drop\")";
    // The whole tree is in the store first, under the name `source`.
    let whole = eval(&format!(
        "builtins.path {{ name = \"source\"; path = {src}; }}"
    ));
    let want = eval(&format!(
        "builtins.path {{ name = \"source\"; path = {src}; filter = {filter}; }}"
    ));
    assert_ne!(whole, want);
    let path = |p: &str| {
        eval(&format!(
            "builtins.path {{ name = \"source\"; path = /. + \"{p}\"; filter = {filter}; }}"
        ))
    };
    assert_eq!(path(&whole), want);
    let link = root.join("link");
    std::os::unix::fs::symlink(&whole, &link).unwrap();
    assert_eq!(path(&link.display().to_string()), want);
    let names = eval(&format!(
        "builtins.concatStringsSep \" \" (builtins.attrNames (builtins.readDir (builtins.filterSource {filter} (/. + \"{whole}\"))))"
    ));
    assert_eq!(names, "keep sub");
    // Without a filter the path keeps its hash.
    let again = eval(&format!(
        "builtins.path {{ name = \"source\"; path = /. + \"{whole}\"; }}"
    ));
    assert_eq!(again, whole);
    // Links that name nothing are errors.
    for (name, to) in [("dangling", "nowhere"), ("loop", "loop")] {
        std::os::unix::fs::symlink(to, root.join(name)).unwrap();
        let src = format!(
            "builtins.path {{ name = \"x\"; path = {}; }}",
            root.join(name).display()
        );
        assert!(ev.eval_string(&src, "/").is_err(), "{name}");
    }
    let _ = std::process::Command::new("chmod")
        .args(["-R", "u+w"])
        .arg(&root)
        .status();
    let _ = std::fs::remove_dir_all(&root);
}
