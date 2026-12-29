//! Snapshot tests for the rendering of evaluation errors.

use std::rc::Rc;

use cranix_eval::value::Value;
use cranix_eval::{Eval, Options, RenderOptions};
use cranix_store::Store;

/// A store root of its own for each evaluation: the tests run at once, and
/// one store's lock is held for its handle's lifetime, so sharing a root
/// can deadlock.
fn store_root() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("cranix-error-tests-{}-{n}", std::process::id()))
}

fn eval() -> Rc<Eval> {
    eval_with(true)
}

fn eval_impure() -> Rc<Eval> {
    eval_with(false)
}

fn eval_with(pure: bool) -> Rc<Eval> {
    let store = Store::open_at(&store_root()).expect("opening a temporary store");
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
fn render(src: &str, show_trace: bool) -> String {
    let ev = eval();
    let e = ev
        .eval_string(src, "/")
        .and_then(|v| ev.deep_force(&v))
        .err()
        .expect("evaluation should fail");
    ev.render_error(
        &e,
        &RenderOptions {
            plain: true,
            show_trace,
            color: false,
        },
    )
}

/// Runs `f` on a thread with the 1 GiB stack cranix evaluates with, for
/// deeply recursive expressions: the test harness's threads have the
/// platform's default (2 MiB on Linux), which such a recursion overflows.
fn with_large_stack<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

#[track_caller]
fn check(src: &str, want: &str) {
    let got = render(src, false);
    assert_eq!(
        got,
        want.strip_prefix('\n').unwrap(),
        "\n--- got ---\n{got}\n"
    );
}

/// Checks the advice that cranix gives and Nix does not.
#[track_caller]
fn advises(src: &str, hint: &str) {
    let got = render_as_cranix(src, false, false);
    assert!(got.ends_with(&format!("\nhint: {hint}")), "{got}");
}

#[test]
fn undefined_variable_suggests_names_in_scope() {
    check(
        "let longName = 1; in longNme",
        r#"
error: undefined variable 'longNme'
       at «string»:1:22:
            1| let longName = 1; in longNme
             |                      ^"#,
    );
    advises("let longName = 1; in longNme", "Did you mean longName?");
}

#[test]
fn undefined_variable_suggests_with_attributes() {
    check(
        "with { abc = 1; }; abd",
        r#"
error: undefined variable 'abd'
       at «string»:1:20:
            1| with { abc = 1; }; abd
             |                    ^"#,
    );
    advises("with { abc = 1; }; abd", "Did you mean abc?");
}

#[test]
fn missing_attribute_suggests_close_names() {
    check(
        "let pkgs = { hello = 1; hellp = 2; foo = 3; };\nin pkgs.hallo",
        r#"
error: attribute 'hallo' missing
       at «string»:2:4:
            1| let pkgs = { hello = 1; hellp = 2; foo = 3; };
            2| in pkgs.hallo
             |    ^
       Did you mean one of hello or hellp?"#,
    );
}

#[test]
fn type_error_names_the_value() {
    check(
        "builtins.length 5",
        r#"
error:
       … while calling the 'length' builtin
         at «string»:1:1:
            1| builtins.length 5
             | ^

       … while evaluating the first argument passed to builtins.length

       error: expected a list but found an integer: 5"#,
    );
}

#[test]
fn values_in_messages_are_truncated() {
    check(
        "toString { a = [ 1 2 3 4 5 6 7 8 9 10 11 12 ]; b = 1 + 1; }",
        r#"
error:
       … while calling the 'toString' builtin
         at «string»:1:1:
            1| toString { a = [ 1 2 3 4 5 6 7 8 9 10 11 12 ]; b = 1 + 1; }
             | ^

       … while evaluating the first argument passed to builtins.toString

       error: cannot coerce a set to a string: { a = «thunk»; b = «thunk»; }"#,
    );
    check(
        "1 + [ 1 2 3 4 5 6 7 8 9 10 11 12 ]",
        r#"
error: cannot add a list to an integer
       at «string»:1:5:
            1| 1 + [ 1 2 3 4 5 6 7 8 9 10 11 12 ]
             |     ^"#,
    );
    check(
        "\"\" + [ 1 2 3 4 5 6 7 8 9 10 11 12 ]",
        r#"
error:
       … while evaluating a path segment
         at «string»:1:6:
            1| "" + [ 1 2 3 4 5 6 7 8 9 10 11 12 ]
             |      ^

       error: cannot coerce a list to a string: [ 1 2 3 4 5 6 7 8 9 10 «2 items elided» ]"#,
    );
}

#[test]
fn unexpected_argument_lists_valid_ones() {
    check(
        "let f = { src, version ? 1 }: src; in\nf { src = 1; source = 2; }",
        r#"
error:
       … from call site
         at «string»:2:1:
            1| let f = { src, version ? 1 }: src; in
            2| f { src = 1; source = 2; }
             | ^

       error: function 'f' called with unexpected argument 'source'
       at «string»:1:9:
            1| let f = { src, version ? 1 }: src; in
             |         ^
            2| f { src = 1; source = 2; }"#,
    );
    advises(
        "let f = { src, version ? 1 }: src; in\nf { src = 1; source = 2; }",
        "The function accepts 'src' and 'version'.",
    );
}

#[test]
fn missing_argument_names_the_function() {
    check(
        "let f = { a, b }: a; in f { a = 1; bb = 2; }",
        r#"
error:
       … from call site
         at «string»:1:25:
            1| let f = { a, b }: a; in f { a = 1; bb = 2; }
             |                         ^

       error: function 'f' called without required argument 'b'
       at «string»:1:9:
            1| let f = { a, b }: a; in f { a = 1; bb = 2; }
             |         ^"#,
    );
    advises(
        "let f = { a, b }: a; in f { a = 1; bb = 2; }",
        "Did you mean to pass 'b' instead of 'bb'?",
    );
}

#[test]
fn assertion_shows_its_condition() {
    check(
        "let x = 1; in assert x > 1; x",
        r#"
error: assertion '(__lessThan 1 x)' failed
       at «string»:1:15:
            1| let x = 1; in assert x > 1; x
             |               ^"#,
    );
}

#[test]
fn infinite_recursion_points_at_the_attribute() {
    check(
        "let r = { a = r.a; }; in r.a",
        r#"
error:
       … while evaluating the attribute 'a'
         at «string»:1:11:
            1| let r = { a = r.a; }; in r.a
             |           ^

       … while evaluating the attribute 'a'
         at «string»:1:11:
            1| let r = { a = r.a; }; in r.a
             |           ^

       error: infinite recursion encountered
       at «string»:1:11:
            1| let r = { a = r.a; }; in r.a
             |           ^"#,
    );
}

#[test]
fn operator_errors_name_the_operand() {
    check(
        r#"{ a = 1; } // 3"#,
        r#"
error:
       … in the right operand of the update (//) operator

       error: expected a set but found an integer: 3"#,
    );
    check(
        r#"[ 1 ] ++ 2"#,
        r#"
error:
       … while evaluating one of the elements to concatenate
         at «string»:1:7:
            1| [ 1 ] ++ 2
             |       ^

       error: expected a list but found an integer: 2"#,
    );
    check(
        r#"5 - 9223372036854775807 * 2"#,
        r#"
error:
       … while calling the 'sub' builtin
         at «string»:1:3:
            1| 5 - 9223372036854775807 * 2
             |   ^

       … while calling the 'mul' builtin
         at «string»:1:25:
            1| 5 - 9223372036854775807 * 2
             |                         ^

       error: integer overflow in multiplying 9223372036854775807 * 2"#,
    );
    check(
        r#"1.5 / 0"#,
        r#"
error:
       … while calling the 'div' builtin
         at «string»:1:5:
            1| 1.5 / 0
             |     ^

       error: division by zero"#,
    );
    check(
        r#"1 - "a""#,
        r#"
error:
       … while calling the 'sub' builtin
         at «string»:1:3:
            1| 1 - "a"
             |   ^

       … while evaluating the second argument of the subtraction

       error: expected an integer but found a string: "a""#,
    );
    check(
        r#"[ 1 2 ] < [ 1 "a" ]"#,
        r#"
error:
       … while calling the 'lessThan' builtin
         at «string»:1:9:
            1| [ 1 2 ] < [ 1 "a" ]
             |         ^

       … while comparing two list elements

       error: cannot compare an integer with a string; values are 2 and "a""#,
    );
    check(
        r#"null < null"#,
        r#"
error:
       … while calling the 'lessThan' builtin
         at «string»:1:6:
            1| null < null
             |      ^

       error: cannot compare null with null; values of that type are incomparable (values are null and null)"#,
    );
    check(
        r#"1 && true"#,
        r#"
error:
       … in the left operand of the AND (&&) operator
         at «string»:1:3:
            1| 1 && true
             |   ^

       error: expected a Boolean but found an integer: 1
       at «string»:1:3:
            1| 1 && true
             |   ^"#,
    );
    check(
        r#"1 + "a""#,
        r#"
error: cannot add a string to an integer
       at «string»:1:5:
            1| 1 + "a"
             |     ^"#,
    );
}

#[test]
fn parse_errors_say_what_was_expected() {
    check(
        "{ a = 1;",
        r#"
error: syntax error, unexpected end of file, expecting 'inherit'
       at «string»:1:9:
            1| { a = 1;
             |         ^"#,
    );
    check(
        "x: x x)",
        r#"
error: syntax error, unexpected ')', expecting end of file
       at «string»:1:7:
            1| x: x x)
             |       ^"#,
    );
}

#[test]
fn duplicate_attribute_names_the_first_definition() {
    check(
        "{ a = 2; a = 3; }",
        r#"
error: attribute 'a' already defined at «string»:1:3
       at «string»:1:10:
            1| { a = 2; a = 3; }
             |          ^"#,
    );
}

#[test]
fn duplicate_attribute_names_the_whole_dotted_path() {
    check(
        "{ a.b = 1; a.b = 2; }",
        r#"
error: attribute 'a.b' already defined at «string»:1:3
       at «string»:1:12:
            1| { a.b = 1; a.b = 2; }
             |            ^"#,
    );
    check(
        "{ a.b = 1; a.b.c = 2; }",
        r#"
error: attribute 'a.b.c' already defined at «string»:1:3
       at «string»:1:12:
            1| { a.b = 1; a.b.c = 2; }
             |            ^"#,
    );
}

#[test]
fn short_trace_shows_the_outermost_frames_then_truncates() {
    // Nix shows two frames of this chain and then the truncation line just
    // before the error; it never shows the innermost frames.
    let src =
        "let s = { a = s.b; b = s.c; c = s.d; d = s.e; e = s.f; f = throw \"deep\"; }; in s.a";
    let short = render(src, false);
    assert!(
        short.contains(
            "(stack trace truncated; use '--show-trace' to show the full, detailed trace)"
        ),
        "{short}"
    );
    let frames: Vec<&str> = short
        .lines()
        .filter(|l| l.contains("attribute '"))
        .collect();
    assert_eq!(frames.len(), 2, "{short}");
    assert!(frames[0].contains("attribute 'a'"), "{short}");
    assert!(frames[1].contains("attribute 'b'"), "{short}");
    // The truncation line comes after the frames and before the error.
    let truncated = short.find("stack trace truncated").unwrap();
    assert!(truncated > short.find("attribute 'b'").unwrap(), "{short}");
    assert!(truncated < short.rfind("error: deep").unwrap(), "{short}");
}

#[test]
fn short_trace_matches_nix_on_a_chain_longer_than_the_trace_buffer() {
    // A recursion deeper than the 256 frames the trace keeps, with a frame
    // at each step: Nix shows the two outermost frames and then the
    // truncation line just before the error, without a count of the frames
    // left out. The recursion runs where cranix evaluates, on a thread with
    // its large stack.
    let (short, full) = with_large_stack(|| {
        let src = "let f = n: if n == 0 then throw \"deep\" else builtins.deepSeq (f (n - 1)) n; in builtins.seq (f 300) 1";
        (render(src, false), render(src, true))
    });
    let frames: Vec<&str> = short.lines().filter(|l| l.contains("… while")).collect();
    assert_eq!(frames.len(), 2, "{short}");
    assert!(frames[0].contains("'seq' builtin"), "{short}");
    assert!(frames[1].contains("'deepSeq' builtin"), "{short}");
    let truncated = short.find("stack trace truncated").unwrap();
    assert!(truncated > short.find("'deepSeq'").unwrap(), "{short}");
    assert!(truncated < short.rfind("error: deep").unwrap(), "{short}");
    // The innermost frames, past the buffer's start, show with the whole
    // trace.
    assert!(full.contains("'throw' builtin"), "{full}");
}

#[test]
fn full_trace_collapses_repeated_frames() {
    let src = "let f = n: if n == 0 then throw \"bottom\" else f (n - 1); in f 5";
    let short = render(src, false);
    assert!(!short.contains("while calling 'f'"), "{short}");
    let full = render(src, true);
    assert_eq!(full.matches("while calling 'f'").count(), 1, "{full}");
    assert!(full.contains("(9 duplicate frames omitted)"), "{full}");
    assert!(full.ends_with("error: bottom"), "{full}");
}

#[test]
fn colour_marks_the_error_and_caret() {
    let ev = eval();
    let e = ev.eval_string("x", "/").err().unwrap();
    let out = ev.render_error(
        &e,
        &RenderOptions {
            plain: true,
            show_trace: false,
            color: true,
        },
    );
    assert!(
        out.starts_with("\x1b[31;1merror:\x1b[0m undefined variable '\x1b[35;1mx\x1b[0m'"),
        "{out:?}"
    );
    assert!(out.contains("\x1b[31;1m^\x1b[0m"), "{out:?}");
}

#[test]
fn deprecations_are_allowed_by_default_and_rejected_when_asked() {
    use cranix_eval::eval::{Deprecation, Lint};
    let src = "[ http://example.org (let { body = 1; }) __curPos.line { __overrides = 1; }.__overrides (rec { a = 1; b = let a = 2; in a; }).b ]";
    let ev = eval();
    assert!(ev.eval_string(src, "/").is_ok());
    for d in Deprecation::ALL {
        let opts = Options {
            search_path: Vec::new(),
            system: "x86_64-linux".into(),
            pure: true,
            trace_verbose: false,
            experimental_features: Default::default(),
            resolve_search: None,
            deprecations: [(d, Lint::Error)].into(),
            literal_lints: Default::default(),
            max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
        };
        let ev = Eval::new(Store::open_at(&store_root()).unwrap(), opts);
        let e = ev.eval_string(src, "/").err().expect("should be rejected");
        assert_eq!(e.msg, d.message(), "{}", d.name());
        assert_eq!(Deprecation::from_name(d.name()), Some(d));
    }
}

#[test]
fn literal_lints_of_nix_2_35() {
    use cranix_eval::eval::Lint;
    use cranix_eval::parser::LiteralLint as L;
    let fatal = |l: L| {
        let opts = Options {
            search_path: Vec::new(),
            system: "x86_64-linux".into(),
            pure: true,
            trace_verbose: false,
            experimental_features: Default::default(),
            resolve_search: None,
            deprecations: Default::default(),
            literal_lints: [(l, Lint::Error)].into(),
            max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
        };
        Eval::new(Store::open_at(&store_root()).unwrap(), opts)
    };
    let cases = [
        (
            L::Url,
            "http://example.com",
            "URL literals are disallowed. Consider using a string literal \"http://example.com\" instead (lint-url-literals)",
        ),
        (
            L::ShortPath,
            "foo/bar",
            "relative path literal 'foo/bar' should be prefixed with '.' for clarity: './foo/bar' (lint-short-path-literals)",
        ),
        (
            L::AbsolutePath,
            "/tmp/foo",
            "absolute path literals are not portable. Consider replacing path literal '/tmp/foo' by a string, relative path, or parameter (lint-absolute-path-literals)",
        ),
    ];
    for (l, src, msg) in cases {
        assert!(eval().eval_string(src, "/").is_ok());
        assert_eq!(fatal(l).eval_string(src, "/").err().expect(src).msg, msg);
    }
    // Quoted URLs and paths starting with `.` are never linted.
    assert!(
        fatal(L::Url)
            .eval_string("\"http://example.com\"", "/")
            .is_ok()
    );
    assert!(fatal(L::ShortPath).eval_string("./foo/bar", "/").is_ok());
    assert!(fatal(L::ShortPath).eval_string(".hidden/bar", "/").is_ok());
    // A warning says "discouraged", as Nix does.
    assert_eq!(
        L::Url.message("http://example.com", false),
        "URL literals are discouraged. Consider using a string literal \"http://example.com\" instead"
    );
}

#[test]
fn strings_with_nul_bytes_are_rejected() {
    for src in [
        "\"a\u{0}b\"",
        "{ \"a\u{0}b\" = 1; }",
        "let \"a\u{0}b\" = 1; in { inherit \"a\u{0}b\"; }",
        "builtins.fromJSON ''\"a\\u0000b\"''",
        "builtins.fromTOML ''a = \"x\\u0000\"''",
    ] {
        let e = eval().eval_string(src, "/").err().expect(src);
        assert!(
            e.msg
                .contains("cannot be represented as Nix string because it contains null bytes"),
            "{src}: {}",
            e.msg
        );
    }
    let e = eval()
        .eval_string("builtins.fromJSON \"18446744073709551615\"", "/")
        .err()
        .unwrap();
    assert_eq!(
        e.msg,
        "unsigned json number 18446744073709551615 outside of Nix integer range"
    );
    // toJSON refuses a NUL string rather than write a \u0000 that fromJSON
    // rejects, so its output always parses back.
    let e = eval()
        .eval_string("builtins.toJSON \"a\u{0}b\"", "/")
        .err()
        .expect("toJSON of a NUL string should fail");
    assert!(
        e.msg
            .contains("cannot be represented as Nix string because it contains null bytes"),
        "{}",
        e.msg
    );
}

/// An evaluator that treats the `rec-shadowing` deprecation as `lint`.
fn rec_shadowing(lint: cranix_eval::eval::Lint) -> Rc<Eval> {
    use cranix_eval::eval::Deprecation;
    let opts = Options {
        search_path: Vec::new(),
        system: "x86_64-linux".into(),
        pure: true,
        trace_verbose: false,
        experimental_features: Default::default(),
        resolve_search: None,
        deprecations: [(Deprecation::RecShadowing, lint)].into(),
        literal_lints: Default::default(),
        max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
    };
    Eval::new(Store::open_at(&store_root()).unwrap(), opts)
}

#[test]
fn rec_shadowing_is_reported_for_each_kind_of_inner_binding() {
    use cranix_eval::eval::Lint;
    let flagged = [
        ("rec { x = 1; y = let x = 2; in x; }", 21),
        ("rec { x = 1; f = x: x; }", 17),
        ("rec { x = 1; f = { x ? 0 }: x; }", 19),
        ("rec { x = 1; y = rec { x = 2; }; }", 23),
        ("rec { x = 1; y = with { x = 2; }; x; }", 34),
        ("let { x = 1; body = with { x = 2; }; x; }", 37),
    ];
    for (src, offset) in flagged {
        assert!(eval().eval_string(src, "/").is_ok(), "{src}");
        assert!(
            rec_shadowing(Lint::Warn).eval_string(src, "/").is_ok(),
            "{src}"
        );
        let e = rec_shadowing(Lint::Error)
            .eval_string(src, "/")
            .err()
            .unwrap_or_else(|| panic!("{src} should be rejected"));
        assert_eq!(e.pos.map(|p| p.offset), Some(offset), "{src}");
    }
    let clean = [
        "rec { x = 1; y = x; }",
        "let x = 1; in rec { x = 2; y = x; }",
        "let x = 1; in rec { y = let x = 3; in x; }",
        "let x = 1; in { y = with { x = 2; }; x; }",
        "rec { x = 1; y = with { z = 2; }; z; }",
        "rec { x = 1; y = let z = 2; in x + z; }",
    ];
    for src in clean {
        assert!(
            rec_shadowing(Lint::Error).eval_string(src, "/").is_ok(),
            "{src}"
        );
    }
}

#[test]
fn generic_closure_rejects_keys_incomparable_with_any_earlier_key() {
    // Nix compares a key with every key it has already kept, so a conflict
    // between two later keys is an error even when the first key compares
    // with all of them.
    let ev = eval();
    let src = r#"
        builtins.genericClosure {
          startSet = [ { key = [1]; } { key = [1 "a"]; } { key = [1 2]; } ];
          operator = x: [ ];
        }
    "#;
    let e = ev
        .eval_string(src, "/")
        .and_then(|v| ev.deep_force(&v))
        .err()
        .expect("incomparable keys should fail");
    assert!(e.msg.contains("cannot compare"), "{}", e.msg);
    // Keys that compare with one another stay accepted.
    let ok = r#"
        builtins.genericClosure {
          startSet = [ { key = [1]; } { key = [1 2]; } ];
          operator = x: [ ];
        }
    "#;
    assert!(ev.eval_string(ok, "/").is_ok());
}

#[test]
fn generic_closure_takes_equal_keys_once() {
    let ev = eval();
    let count = |keys: &str| {
        let src = format!(
            "builtins.length (builtins.genericClosure {{ startSet = map (key: {{ inherit key; }}) {keys}; operator = x: [ ]; }})"
        );
        let v = ev.eval_string(&src, "/").and_then(|v| ev.force_int(&v));
        v.map_err(|e| e.msg.clone())
    };
    assert_eq!(count("[ 1 1.0 2 2.5 2.5 ]"), Ok(3));
    assert_eq!(count(r#"[ "a" "b" "a" ]"#), Ok(2));
    assert_eq!(count("[ /a /b /a ]"), Ok(2));
    assert_eq!(count("[ [ 1 ] [ 1.0 ] [ 2 ] ]"), Ok(2));
    assert_eq!(count("[ null ]"), Ok(1));
    for keys in [
        r#"[ 1 "a" ]"#,
        r#"[ "a" "b" /a ]"#,
        r#"[ "a" [ 1 ] ]"#,
        r#"[ [ 1 1 "a" ] [ 1 1 2 ] ]"#,
        "[ [ 1 ] 1 ]",
        "[ null null ]",
    ] {
        assert!(
            count(keys).unwrap_err().contains("cannot compare"),
            "{keys}"
        );
    }
}

#[test]
fn syntax_errors_name_what_nix_does() {
    for (src, want) in [
        ("1 ++ ++ 2", "unexpected '++'\n"),
        (
            "let a = 1; b",
            "unexpected end of file, expecting '.' or '='\n",
        ),
        ("let 1", "unexpected integer, expecting 'in' or 'inherit'\n"),
        (
            "rec { 1",
            "unexpected integer, expecting 'inherit' or '}'\n",
        ),
        ("{ inherit 1; }", "unexpected integer\n"),
        (
            "{ a, 1 }: 1",
            "unexpected integer, expecting identifier or '...' or '}'\n",
        ),
        ("{ a, b } 1", "unexpected integer, expecting ':' or '@'\n"),
        ("1 )", "unexpected ')', expecting end of file\n"),
        (
            "a ? 1",
            "unexpected integer, expecting identifier or 'or' or '${' or '\"'\n",
        ),
        ("1 % 2", "unexpected invalid token, expecting end of file\n"),
        ("1 == 2 == 3", "unexpected '=='\n"),
        ("1 < 2 >= 3", "unexpected '>='\n"),
    ] {
        let e = render(src, false);
        assert!(
            e.starts_with(&format!("error: syntax error, {want}")),
            "{src}: {e}"
        );
    }
}

#[test]
fn overflow_names_the_operation() {
    for (src, want) in [
        ("9223372036854775807 + 1", "adding 9223372036854775807 + 1"),
        (
            "-9223372036854775807 - 2",
            "subtracting -9223372036854775807 - 2",
        ),
        (
            "9223372036854775807 * 2",
            "multiplying 9223372036854775807 * 2",
        ),
    ] {
        let e = render(src, false);
        assert!(e.contains(&format!("integer overflow in {want}")), "{e}");
    }
}

#[test]
fn pipe_operators_need_their_feature() {
    let e = render("1 |> (x: x)", false);
    assert!(
        e.starts_with("error: experimental Nix feature 'pipe-operators' is disabled"),
        "{e}"
    );
    let mut ev = eval();
    Rc::get_mut(&mut ev)
        .expect("the only reference")
        .opts
        .experimental_features
        .insert("pipe-operators".into());
    for (src, want) in [
        ("1 |> (x: x + 1) |> (x: x * 5)", 10),
        ("(x: x + 1) <| (x: x * 5) <| 1", 6),
        ("1 |> builtins.sub 5", 4),
        ("1 + 1 |> (x: x * 3)", 6),
    ] {
        let v = ev.eval_string(src, "/").and_then(|v| ev.force(&v));
        assert!(
            matches!(v, Ok(cranix_eval::value::Value::Int(n)) if n == want),
            "{src}"
        );
    }
    assert!(ev.eval_string("1 |> (x: x) <| 2", "/").is_err());
}

#[test]
fn a_store_derivation_is_imported() {
    let ev = eval();
    let src = r#"
        let
          d = derivation { name = "x"; system = "s"; builder = "b"; outputs = [ "out" "dev" ]; };
          i = import d.drvPath;
        in
          i.type == "derivation" && i.name == "x" && i.dev.outPath == d.dev.outPath
          && i.out.outputName == "out" && "${i.out}" == "${d.out}"
          && builtins.getContext "${i.out}" == builtins.getContext "${d.out}"
    "#;
    let v = ev.eval_string(src, "/").and_then(|v| ev.force(&v));
    assert!(matches!(v, Ok(cranix_eval::value::Value::Bool(true))));
    let e = render(r#"import (builtins.toFile "x.drv" "")"#, false);
    assert!(e.contains("file is empty"), "{e}");
}

#[test]
fn an_old_let_is_an_operand() {
    for (e, want) in [
        ("let { body = { x = 1; }; }.x", "1"),
        ("let { body = x: x; } 2", "2"),
        ("let { body = 1; } + 2", "3"),
    ] {
        let ev = eval();
        let v = ev.eval_string(e, "/").unwrap();
        assert_eq!(
            cranix_eval::print::print_value(&ev, &v, true).unwrap(),
            want
        );
    }
}

/// The message of the error `src` gives, and the column it points at.
fn message(src: &str) -> (String, String) {
    let ev = eval();
    let Err(e) = ev.eval_string(src, "/").and_then(|v| ev.deep_force(&v)) else {
        panic!("{src} evaluates");
    };
    let text = render(src, false);
    let at = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("at «string»:1:"));
    (e.msg.to_string(), at.unwrap_or("").replace(':', ""))
}

#[test]
fn syntax_errors_name_what_nix_names() {
    for (src, want, at) in [
        (
            "f let x = 1; in x",
            "syntax error, unexpected identifier, expecting '{'",
            "7",
        ),
        ("1 /* a", "syntax error, unexpected '*'", "4"),
        ("a: ) |> b", "syntax error, unexpected ')'", "4"),
        (
            "a@{a}b: 1",
            "syntax error, unexpected identifier, expecting ':'",
            "6",
        ),
        ("{a,a}: )", "syntax error, unexpected ')'", "8"),
        ("{a,a}: 1", "duplicate formal function argument 'a'", "4"),
        ("./foo/", "path has a trailing slash", "1"),
        ("./foo/${\"a\"}/", "path has a trailing slash", "13"),
        ("[ /a/b/ ]", "path has a trailing slash", "8"),
        ("<a/b/>", "syntax error, unexpected '<'", "1"),
    ] {
        assert_eq!(message(src), (want.into(), at.into()), "{src}");
    }
}

#[test]
fn forge_references_are_checked() {
    let ev = eval();
    for (src, want) in [
        (
            "parseFlakeRef \"gitlab:o%2Fg/r\"",
            "{\"owner\":\"o/g\",\"repo\":\"r\",\"type\":\"gitlab\"}",
        ),
        ("(parseFlakeRef \"github:o/r/a%23b\").ref", "\"a#b\""),
        (
            "flakeRefToString { type = \"gitlab\"; owner = \"o/g\"; repo = \"r\"; host = \"a.b\"; }",
            "\"gitlab:o%2Fg/r?host=a.b\"",
        ),
    ] {
        let v = ev
            .eval_string(&format!("builtins.toJSON (with builtins; {src})"), "/")
            .unwrap();
        let cranix_eval::Value::Str(s) = v else {
            panic!("{src}")
        };
        assert_eq!(&s.s, want, "{src}");
    }
    for (attrs, want) in [
        ("ref = \"a..b\";", "contains an invalid branch/tag name"),
        ("host = \"a/b\";", "contains an invalid instance host"),
    ] {
        let src = format!(
            "builtins.flakeRefToString {{ type = \"github\"; owner = \"o\"; repo = \"r\"; {attrs} }}"
        );
        let e = ev.eval_string(&src, "/").err().unwrap();
        assert!(e.msg.contains(want), "{}", e.msg);
    }
}

#[test]
fn json_of_a_derivation_is_an_object() {
    let ev = eval();
    let path = |json: &str| {
        let e = format!(
            "(derivation {{ name = \"y\"; system = \"s\"; builder = \"b\"; __json = ''{json}''; }}).drvPath"
        );
        ev.eval_string(&e, "/")
            .and_then(|v| ev.force_str(&v))
            .map(|s| s.s.to_string())
    };
    // The text is written anew, so its spelling does not matter.
    assert_eq!(
        path(" { \"b\": 1.50, \"a\": 1, \"a\": 2 } ").unwrap(),
        path("{\"a\":2,\"b\":1.5}").unwrap()
    );
    for (json, want) in [("[1]", "is array"), ("null", "is null"), ("{x", "line 1")] {
        let e = path(json).unwrap_err();
        assert!(e.msg.contains(want), "{}", e.msg);
    }
}

#[test]
fn a_double_slash_goes_on_only_in_a_path() {
    let ev = eval();
    let path = |e: &str| {
        let src = format!("let b = \"c\"; s = {{ x = 1; }}; in toString ({e})");
        ev.eval_string(&src, "/w")
            .and_then(|v| ev.force_plain_str(&v))
    };
    for (e, want) in [
        ("./a//b${b}", "/w/a/bc"),
        ("./a//.${b}", "/w/a/.c"),
        ("./a//..${b}", "/w/a/..c"),
        ("a/b//c/${b}", "/w/a/b/c/c"),
    ] {
        assert_eq!(path(e).unwrap(), want, "{e}");
    }
    for e in ["s//./c/${b}", "s//${b}", "//a${b}", "~//a${b}"] {
        assert!(path(e).is_err(), "{e}");
    }
}

/// The text of a file is read again for messages, when it may have changed.
#[test]
fn a_file_may_change_after_it_was_parsed() {
    let dir = store_root();
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.canonicalize().unwrap().join("f.nix");
    for text in ["1", "", "ä # and more text than before, in one line"] {
        std::fs::write(&file, "x:\n# a comment\nassert x == 2; 1").unwrap();
        let ev = eval_impure();
        let f = ev.eval_string(file.to_str().unwrap(), "/").unwrap();
        let import = ev.eval_string("import", "/").unwrap();
        let f = ev.call(&import, f).unwrap();
        std::fs::write(&file, text).unwrap();
        let e = ev.call(&f, Value::Int(1)).err().expect("a failure");
        let shown = ev.render_error(
            &e,
            &RenderOptions {
                plain: true,
                show_trace: true,
                color: false,
            },
        );
        assert!(shown.contains("is not equal to"), "{shown}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// Sets that `mapAttrs` maps again and again are dropped without recursion.
#[test]
fn a_long_chain_of_maps_is_dropped() {
    let src = "builtins.length (builtins.attrNames (builtins.foldl' \
        (s: _: builtins.mapAttrs (_: v: v) s) { a = 1; } \
        (builtins.genList (x: x) 200000)))";
    let ev = eval();
    assert!(matches!(ev.eval_string(src, "/"), Ok(Value::Int(1))));
}

/// The error of evaluating `src` in the layout of cranix.
fn render_as_cranix(src: &str, show_trace: bool, color: bool) -> String {
    let ev = eval();
    let e = ev
        .eval_string(src, "/")
        .and_then(|v| ev.deep_force(&v))
        .err()
        .expect("evaluation should fail");
    let options = RenderOptions {
        plain: false,
        show_trace,
        color,
    };
    ev.render_error(&e, &options)
}

#[test]
fn cranix_shows_the_source_below_the_message_and_then_advice() {
    let src = "let longName = 1; in longNme";
    assert_eq!(
        render_as_cranix(src, false, false),
        "\
error: undefined variable 'longNme'
  at «string»:1:22:
     1| let longName = 1; in longNme
      |                      ^
hint: Did you mean longName?"
    );
    let colored = render_as_cranix(src, false, true);
    assert!(
        colored.ends_with("\n\x1b[36;1mhint:\x1b[0m Did you mean \x1b[35;1mlongName\x1b[0m?"),
        "{colored:?}"
    );
}

#[test]
fn cranix_shortens_traces_around_the_error() {
    let src = "let f = n: if n == 0 then throw \"deep\" else builtins.add 1 (f (n - 1)); in { a.b.c = f 9; }";
    let short = render_as_cranix(src, false, false);
    assert_eq!(
        short,
        r#"error:
  … while evaluating the attribute 'a'
    at «string»:1:78
  … while evaluating the attribute 'b'
    at «string»:1:78
  … while evaluating the attribute 'c'
    at «string»:1:78
  … while calling the 'add' builtin
    at «string»:1:45
  … while calling the 'throw' builtin
    at «string»:1:27:
       1| let f = n: if n == 0 then throw "deep" else builtins.add 1 (f (n - 1)); in { a.b.c = f 9; }
        |                           ^
  … (28 more steps; use '--show-trace' to see all of them)

error: deep"#
    );
    let long = render_as_cranix(src, true, false);
    assert!(long.lines().count() > short.lines().count());
    assert!(!long.contains("--show-trace"), "{long}");
}

#[test]
fn colours_name_the_type_that_is_wrong() {
    let ev = eval();
    let e = ev
        .eval_string("1 + { }", "/")
        .err()
        .expect("a set is no number");
    let options = RenderOptions {
        plain: true,
        show_trace: false,
        color: true,
    };
    let out = ev.render_error(&e, &options);
    assert!(out.contains("\x1b[35;1m"), "{out:?}");
}
