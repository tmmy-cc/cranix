//! What `eval` and `nix-instantiate --eval` print for a value.

use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("cranix-eval-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d.canonicalize().unwrap())
    }

    /// Standard output, or the last line of the error.
    fn run(&self, arg0: &str, args: &[&str]) -> Result<String, String> {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg0(arg0)
            .args(args)
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("CRANIX_STORE", self.0.join("store"))
            .env("NIX_CONFIG", "substituters =")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap()),
            false => Err(err
                .lines()
                .rfind(|l| l.contains("error: "))
                .unwrap_or(&err)
                .trim()
                .to_string()),
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn eval_prints_functions_and_failures_in_place() {
    let d = Dir::new("value");
    for (e, want) in [
        ("x: x", "«lambda @ «string»:1:1»"),
        ("{ f = x: x; }", "{ f = «lambda f @ «string»:1:7»; }"),
        ("map", "«primop map»"),
        ("map (x: x)", "«partially applied primop map»"),
        ("[ (throw \"no\") 1 ]", "[ «error: no» 1 ]"),
        ("let a = { b = a; }; in a", "{ b = «repeated»; }"),
        ("-0.0", "0"),
        // All places of a variable are one list, a value made from it is
        // another.
        (
            "rec { a = [ e ]; b = if true then e else 0; e = [ 1 ]; }",
            "{ a = [ [ 1 ] ]; b = [ 1 ]; e = «repeated»; }",
        ),
        (
            "let l = [ 1 ]; in { a = l; b = [ l ]; }",
            "{ a = [ 1 ]; b = [ «repeated» ]; }",
        ),
    ] {
        let got = d.run("cranix", &["eval", "--expr", e]).unwrap();
        assert_eq!(got.trim_end(), want, "{e}");
    }
}

#[test]
fn instantiate_leaves_nested_values_unless_strict() {
    let d = Dir::new("instantiate");
    let e = "{ a = 1 + 1; f = x: x; l = [ ]; }";
    let run = |args: &[&str]| d.run("nix-instantiate", &[&["--eval"], args].concat());
    assert_eq!(
        run(&["-E", e]).unwrap(),
        "{ a = <CODE>; f = <CODE>; l = [ ]; }\n"
    );
    assert_eq!(
        run(&["--strict", "-E", e]).unwrap(),
        "{ a = 2; f = <LAMBDA>; l = [ ]; }\n"
    );
    assert_eq!(
        run(&["--xml", "--no-location", "-E", e]).unwrap(),
        "<?xml version='1.0' encoding='utf-8'?>\n<expr>\n  <attrs>\n    \
         <attr name=\"a\">\n      <unevaluated />\n    </attr>\n    \
         <attr name=\"f\">\n      <unevaluated />\n    </attr>\n    \
         <attr name=\"l\">\n      <list>\n      </list>\n    </attr>\n  \
         </attrs>\n</expr>\n"
    );
    assert_eq!(
        run(&["--json", "-E", e]).unwrap_err(),
        "error: cannot convert a thunk to JSON"
    );
    // Each attribute path is printed on its own.
    assert_eq!(
        run(&["-E", "{ a = 1; b = \"x\"; }", "-A", "a", "-A", "b"]).unwrap(),
        "1\n\"x\"\n"
    );
}

#[test]
fn eval_takes_a_file_an_attribute_and_a_function() {
    let d = Dir::new("source");
    std::fs::write(d.0.join("a.nix"), "{ a.b = 2; l = [ 1 2 ]; }").unwrap();
    let run = |args: &[&str]| d.run("cranix", &[&["eval", "--file", "a.nix"], args].concat());
    assert_eq!(run(&["a.b", "--apply", "x: x * 3"]).unwrap(), "6\n");
    assert_eq!(run(&["l.1", "--json"]).unwrap(), "2\n");
    assert_eq!(
        run(&["l.5"]).unwrap_err(),
        "error: list index 5 in selection path 'l.5' is out of range"
    );
    assert_eq!(
        run(&["a.b.c"]).unwrap_err(),
        "error: the expression selected by the selection path 'a.b.c' should be a set but is an integer"
    );
    assert!(run(&["--raw", "--json"]).is_err());
}

#[test]
fn write_to_makes_files_and_directories() {
    let d = Dir::new("write");
    let write = |e: &str| d.run("cranix", &["eval", "--expr", e, "--write-to", "out"]);
    assert_eq!(write("{ a = \"x\"; b.c = \"y\"; }").unwrap(), "");
    let read = |p: &str| std::fs::read_to_string(d.0.join("out").join(p)).unwrap();
    assert_eq!((read("a"), read("b/c")), ("x".into(), "y".into()));
    assert!(write("\"z\"").unwrap_err().ends_with("already exists"));
}

#[test]
fn instantiate_finds_files_and_takes_build_flags() {
    let d = Dir::new("flags");
    std::fs::write(d.0.join("a.nix"), "{ a = 5; }").unwrap();
    std::fs::create_dir(d.0.join("np")).unwrap();
    std::fs::write(d.0.join("np/default.nix"), "{ a = 1; }").unwrap();
    let run = |args: &[&str]| d.run("nix-instantiate", &[&["-I", "."], args].concat());
    for flags in [
        &["--readonly-mode"][..],
        &["-v"],
        &["-vv"],
        &["-j", "3"],
        &["-k", "-K", "-Q"],
        &["-kKv"],
        &["--eval-store", "dummy://"],
    ] {
        let args = [&["--eval", "a.nix", "-A", "a"], flags].concat();
        assert_eq!(run(&args).unwrap(), "5\n", "{flags:?}");
    }
    assert!(run(&["--eval", "a.nix", "--nonsense"]).is_err());
    assert_eq!(
        run(&["--eval", "a.nix", "<np>", "-A", "a."]).unwrap(),
        "5\n1\n"
    );
    let np = d.0.canonicalize().unwrap().join("np");
    let found = run(&["--find-file", "np", "np/default.nix"]).unwrap();
    let names: Vec<_> = found
        .lines()
        .map(|l| std::path::Path::new(l).canonicalize().unwrap())
        .collect();
    assert_eq!(names, [np.clone(), np.join("default.nix")]);
    assert_eq!(
        run(&["--eval", "--find-file", "np", "np/default.nix"]).unwrap(),
        found
    );
    assert_eq!(run(&["--find-file"]).unwrap(), "");
    assert_eq!(
        d.run("cranix", &["eval", "--file", "a.nix", "."]).unwrap(),
        "{ a = 5; }\n"
    );
    assert_eq!(
        run(&["--eval", "a.nix", "-A", "\"a"]).unwrap_err(),
        "error: missing closing quote in selection path '\"a'"
    );
}

/// The cache of parsed files knows a file by its times and size, and an edit
/// that keeps the size and the modification time all the same.
#[test]
fn an_edited_file_is_parsed_again() {
    let d = Dir::new("edited");
    let file = d.0.join("f.nix");
    let write = |n: u8| std::fs::write(&file, format!("{n} # {}", "-".repeat(600))).unwrap();
    let expr = format!("import {}", file.display());
    let eval = || d.run("nix-instantiate", &["--eval", "-E", &expr]).unwrap();
    write(1);
    let times = std::fs::FileTimes::new().set_modified(std::time::SystemTime::UNIX_EPOCH);
    let set_times = || {
        let f = std::fs::File::options().write(true).open(&file).unwrap();
        f.set_times(times).unwrap();
    };
    set_times();
    assert_eq!(eval(), "1\n");
    std::thread::sleep(std::time::Duration::from_millis(2100));
    for _ in 0..2 {
        assert_eq!(eval(), "1\n");
    }
    for n in 2..5 {
        write(n);
        set_times();
        assert_eq!(eval(), format!("{n}\n"));
    }
}
