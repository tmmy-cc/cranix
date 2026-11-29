//! The parser bounds nesting instead of overflowing its stack.

use cranix_eval::parser::{MAX_NESTING, Parser};

/// Found by the `expr_parse` fuzz target: 10000 nested parentheses,
/// lists, attribute sets, negations, lambdas, `let`s, `if`s and
/// interpolations overflowed the stack.
#[test]
fn deep_nesting_is_an_error() {
    // cranix parses on a thread with 1 GiB of stack.
    std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(check)
        .unwrap()
        .join()
        .unwrap();
}

fn check() {
    for (open, close) in [
        ("(", ")"),
        ("[", "]"),
        ("{a=", ";}"),
        ("-", ""),
        ("!", ""),
        ("a: ", ""),
        ("let a=1; in ", ""),
        ("if a then a else ", ""),
        ("\"${", "}\""),
        ("a ++ ", ""),
    ] {
        for n in [MAX_NESTING / 4, MAX_NESTING * 10] {
            let src = format!("{}1{}", open.repeat(n), close.repeat(n));
            let r = Parser::new(&src, 0, "/").parse_file();
            if n > MAX_NESTING {
                let e = r.err().unwrap_or_else(|| panic!("{open:?} x {n} parsed"));
                assert!(
                    e.msg.contains("nested more than"),
                    "{open:?} x {n}: {}",
                    e.msg
                );
            } else {
                assert!(r.is_ok(), "{open:?} x {n}: {}", r.err().unwrap().msg);
            }
        }
    }
}
