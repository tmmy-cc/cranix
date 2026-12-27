//! The syntax tree as `nix-instantiate --parse` prints it.

use std::rc::Rc;

use cranix_eval::{Eval, Options};
use cranix_store::Store;

fn eval(dir: &std::path::Path) -> Rc<Eval> {
    let _ = std::fs::remove_dir_all(dir);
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
    Eval::new(Store::open_at(dir).unwrap(), opts)
}

#[test]
fn parsed_expressions_print_as_in_nix() {
    let dir = std::env::temp_dir().join(format!("cranix-show-{}", std::process::id()));
    let ev = eval(&dir);
    let show = |e: &str| ev.show_parsed(e, "«string»", "/w").map_err(|e| e.msg);
    for (e, want) in [
        ("''${\"i\"}''", "\"i\""),
        ("/a//b/c${\"d\"}", "(/a/ + \"/b/c\" + \"d\")"),
        ("''\n  a''\\n  ''", "(\"a\" + \"\\n\")"),
        ("-1 - 2", "(__sub (__sub 0 1) 2)"),
        ("1 <= 2", "(! (__lessThan 2 1))"),
        ("1 > 2", "(__lessThan 2 1)"),
        ("<x/y>", "(__findFile __nixPath \"x/y\")"),
        ("x: (x 1) 2", "(x: (x 1 2))"),
        ("{ b, a ? 1, ... }@c: ./x", "({ a ? 1, b, ... } @ c: /w/x)"),
        ("{ a.b = 1; a.c = 2; }", "{ a = { b = 1; c = 2; }; }"),
        (
            "{ a = rec { b = 1; }; a = rec { c = b; }; }",
            "{ a = rec { b = 1; c = b; }; }",
        ),
        (
            "x: { z = 1; inherit x; inherit (x) d c; \"${x}\" = 2; \"a b\" = 3; }",
            "(x: { inherit x; inherit (x) c d; \"a b\" = 3; z = 1; \"${(x)}\" = 2; })",
        ),
        ("let { body = 1; }", "(rec { body = 1; }).body"),
        ("x: x.a.\"${x}\" or 2", "(x: (x).a.\"${(x)}\" or (2))"),
        ("x: x ? a", "(x: ((x) ? a))"),
        (
            "x: ''\n  a''${b'${x}\n''",
            "(x: (\"a\" + \"$\" + \"{b\" + \"'\" + x + \"\\n\"))",
        ),
        ("[ 1 [ ] ]", "[ (1) ([ ]) ]"),
        ("if true then 1.5 else null", "(if true then 1.5 else null)"),
        ("assert true; 1", "assert true; 1"),
    ] {
        assert_eq!(show(e).as_deref(), Ok(want), "{e}");
    }
    assert_eq!(show("x").unwrap_err(), "undefined variable 'x'");
    assert!(
        show("{ a = 1; a = 2; }")
            .unwrap_err()
            .contains("already defined")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_blank_last_line_after_an_escaped_newline_stays() {
    let dir = std::env::temp_dir().join(format!("cranix-show-ind-{}", std::process::id()));
    let ev = eval(&dir);
    let v = ev.eval_string("''a''\\n   ''", "/").unwrap();
    assert_eq!(ev.force_plain_str(&v).unwrap(), "a\n   ");
    let _ = std::fs::remove_dir_all(&dir);
}
