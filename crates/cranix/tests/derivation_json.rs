//! `derivation show` and `derivation add`, which write and read the JSON
//! format 4 of Nix 2.35, and `show-derivation --recursive`.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Env {
    root: std::path::PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-drv-json-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Env { root }
    }

    fn run(&self, args: &[&str], stdin: &str) -> (bool, String, String) {
        let mut c = Command::new(CRANIX)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .arg("--store")
            .arg(self.root.join("store"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let o = c.wait_with_output().unwrap();
        (
            o.status.success(),
            String::from_utf8(o.stdout).unwrap(),
            String::from_utf8(o.stderr).unwrap(),
        )
    }

    fn ok(&self, args: &[&str], stdin: &str) -> String {
        let (ok, out, err) = self.run(args, stdin);
        assert!(ok, "{args:?}: {err}");
        out.trim().to_string()
    }
}

/// Two derivations, the second needing the first.
const EXPR: &str = r#"let d = derivation { name = "dep"; system = "x86_64-linux"; builder = "/bin/sh"; };
in derivation { name = "top"; system = "x86_64-linux"; builder = "/bin/sh"; inherit d; outputs = [ "out" "dev" ]; }"#;

/// The derivation `drv` of the JSON that `show` printed, without its wrapper.
fn unwrap(shown: &str, drv: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(shown).unwrap();
    let name = drv.rsplit('/').next().unwrap();
    v["derivations"][name].to_string()
}

#[test]
fn a_shown_derivation_is_added_again() {
    let e = Env::new("roundtrip");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    let shown = e.ok(&["derivation", "show", &drv], "");
    // Format 4 wraps the derivations and names its version.
    let v: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(v["version"], 4);
    assert_eq!(v["derivations"].as_object().unwrap().len(), 1);
    let added = e.ok(&["derivation", "add"], &unwrap(&shown, &drv));
    assert_eq!(added, drv);
    // The old name still works and prints the same.
    assert_eq!(e.ok(&["show-derivation", &drv], ""), shown);
}

#[test]
fn recursive_shows_the_derivations_it_needs() {
    let e = Env::new("recursive");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    for flag in ["-r", "--recursive"] {
        let shown = e.ok(&["derivation", "show", flag, &drv], "");
        let v: serde_json::Value = serde_json::from_str(&shown).unwrap();
        let names: Vec<_> = v["derivations"].as_object().unwrap().keys().collect();
        assert_eq!(names.len(), 2, "{flag}: {names:?}");
        assert!(names.iter().any(|n| n.ends_with("-dep.drv")));
        assert!(names.iter().any(|n| n.ends_with("-top.drv")));
    }
}

#[test]
fn only_format_4_is_added() {
    let e = Env::new("formats");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    let one = unwrap(&e.ok(&["derivation", "show", &drv], ""), &drv);
    let mut v: serde_json::Value = serde_json::from_str(&one).unwrap();
    v["version"] = 3.into();
    let (ok, _, err) = e.run(&["derivation", "add"], &v.to_string());
    assert!(!ok);
    assert!(
        err.contains(
            "Unsupported derivation JSON format version 3, only format version 4 is currently supported."
        ),
        "{err}"
    );
    for key in ["version", "name"] {
        let mut v: serde_json::Value = serde_json::from_str(&one).unwrap();
        v.as_object_mut().unwrap().remove(key);
        let (ok, _, err) = e.run(&["derivation", "add"], &v.to_string());
        assert!(!ok);
        assert!(
            err.contains(&format!(
                "Expected JSON object to contain key '{key}' but it doesn't"
            )),
            "{err}"
        );
    }
}

#[test]
fn an_input_addressed_output_must_be_the_one_the_derivation_gives() {
    let e = Env::new("outputs");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    let one = unwrap(&e.ok(&["derivation", "show", &drv], ""), &drv);
    let mut v: serde_json::Value = serde_json::from_str(&one).unwrap();
    // A different name makes every output path wrong.
    v["name"] = "renamed".into();
    let (ok, _, err) = e.run(&["derivation", "add"], &v.to_string());
    assert!(!ok);
    assert!(err.contains("derivation has incorrect output"), "{err}");
}

#[test]
fn fixed_content_addressed_and_impure_outputs_round_trip() {
    let e = Env::new("kinds");
    let exprs = [
        r#"derivation { name = "fo"; system = "x86_64-linux"; builder = "/bin/sh"; outputHashMode = "recursive"; outputHashAlgo = "sha256"; outputHash = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="; }"#,
        r#"derivation { name = "sa"; system = "x86_64-linux"; builder = "/bin/sh"; __structuredAttrs = true; foo = "bar"; }"#,
        r#"derivation { name = "ca"; system = "x86_64-linux"; builder = "/bin/sh"; __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; }"#,
        r#"derivation { name = "imp"; system = "x86_64-linux"; builder = "/bin/sh"; __impure = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; }"#,
    ];
    for expr in exprs {
        let drv = e.ok(
            &[
                "--extra-experimental-features",
                "ca-derivations impure-derivations",
                "instantiate",
                "--expr",
                expr,
            ],
            "",
        );
        let one = unwrap(&e.ok(&["derivation", "show", &drv], ""), &drv);
        let added = e.ok(
            &[
                "--extra-experimental-features",
                "ca-derivations impure-derivations",
                "derivation",
                "add",
            ],
            &one,
        );
        assert_eq!(added, drv, "{expr}");
    }
}

/// What Nix 2.35.6 says of derivations that are not well formed.
#[test]
fn invalid_derivations_are_refused_as_nix_refuses_them() {
    let e = Env::new("invalid");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    let one = unwrap(&e.ok(&["derivation", "show", &drv], ""), &drv);
    let refused = |edit: &dyn Fn(&mut serde_json::Value)| -> String {
        let mut v: serde_json::Value = serde_json::from_str(&one).unwrap();
        edit(&mut v);
        let (ok, out, err) = e.run(&["derivation", "add"], &v.to_string());
        assert!(!ok, "added: {out}");
        err
    };
    // The keys are read in the order Nix reads them: removing two of them
    // names the first of the two.
    let order = [
        "name", "version", "outputs", "system", "builder", "args", "env", "inputs",
    ];
    for (i, first) in order.iter().enumerate() {
        for second in &order[i + 1..] {
            let err = refused(&|v| {
                v.as_object_mut().unwrap().remove(*first);
                v.as_object_mut().unwrap().remove(*second);
            });
            assert!(
                err.contains(&format!("contain key '{first}' but it doesn't")),
                "{first} and {second}: {err}"
            );
        }
    }
    let err = refused(&|v| v["outputs"] = serde_json::json!({}));
    assert!(err.contains("must have at least one output"), "{err}");
    let err = refused(&|v| v["outputs"] = serde_json::json!({ "out": 5 }));
    assert!(
        err.contains("Expected JSON value to be of type 'object' but it is of type 'number': 5"),
        "{err}"
    );
    let err = refused(&|v| v["outputs"] = serde_json::json!({ "out": { "path": "x", "foo": 1 } }));
    assert!(err.contains("invalid JSON for derivation output"), "{err}");
    let err = refused(&|v| v["args"] = serde_json::json!([1]));
    assert!(
        err.contains("Expected JSON value to be of type 'string' but it is of type 'number': 1"),
        "{err}"
    );
    let err = refused(&|v| v["env"]["out"] = "/x".into());
    assert!(
        err.contains("derivation has incorrect environment variable 'out', should be '")
            && err.contains("' but is actually '/x'"),
        "{err}"
    );
    let err = refused(&|v| v["env"]["__json"] = "{}".into());
    assert!(
        err.contains("Cannot have an environment variable named '__json'"),
        "{err}"
    );
    let err = refused(&|v| v["structuredAttrs"] = serde_json::json!([1]));
    assert!(
        err.contains("[json.exception.type_error.302] type must be object, but is array"),
        "{err}"
    );
    // The experimental kinds need their features.
    let err = refused(&|v| {
        v["outputs"] = serde_json::json!({ "out": { "hashAlgo": "sha256", "method": "nar" } })
    });
    assert!(
        err.contains("experimental Nix feature 'ca-derivations' is disabled"),
        "{err}"
    );
}

/// An empty value of an output's variable is filled in, as Nix does.
#[test]
fn an_empty_output_variable_is_filled_in() {
    let e = Env::new("empty-env");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    let one = unwrap(&e.ok(&["derivation", "show", &drv], ""), &drv);
    let mut v: serde_json::Value = serde_json::from_str(&one).unwrap();
    v["env"]["out"] = "".into();
    v["outputs"] = serde_json::json!({ "out": {}, "dev": {} });
    assert_eq!(e.ok(&["derivation", "add"], &v.to_string()), drv);
}

/// Content-addressed and impure outputs keep the environment they are
/// given, and the kinds of output are not mixed.
#[test]
fn content_addressed_outputs_are_checked_by_their_kind() {
    let e = Env::new("kinds-check");
    let drv = e.ok(&["instantiate", "--expr", EXPR], "");
    let one = unwrap(&e.ok(&["derivation", "show", &drv], ""), &drv);
    let features = [
        "--extra-experimental-features",
        "ca-derivations impure-derivations",
    ];
    let add = |edit: &dyn Fn(&mut serde_json::Value)| -> (bool, String, String) {
        let mut v: serde_json::Value = serde_json::from_str(&one).unwrap();
        edit(&mut v);
        let mut args = features.to_vec();
        args.extend(["derivation", "add"]);
        e.run(&args, &v.to_string())
    };
    let floating = |algo: &str| serde_json::json!({ "hashAlgo": algo, "method": "nar" });
    // An environment variable of a floating or impure output is not
    // checked, and is not filled in.
    for output in [
        floating("sha256"),
        serde_json::json!({ "hashAlgo": "sha256", "method": "nar", "impure": true }),
    ] {
        let (ok, _, err) = add(&|v| {
            v["outputs"] = serde_json::json!({ "out": output });
            v["env"]["out"] = "/x".into();
        });
        assert!(ok, "{err}");
    }
    let (ok, _, err) = add(&|v| {
        v["outputs"] = serde_json::json!({ "out": floating("sha512"), "dev": floating("sha256") })
    });
    assert!(!ok);
    assert!(
        err.contains("all floating outputs must use the same hash algorithm"),
        "{err}"
    );
    // A deferred output, which has no keys, does not go with a path.
    let (ok, _, err) = add(&|v| {
        let path = v["outputs"]["out"]["path"].clone();
        v["outputs"] = serde_json::json!({ "out": {}, "dev": { "path": path } });
    });
    assert!(!ok);
    assert!(err.contains("can't mix derivation output types"), "{err}");
    // The method is read before the algorithm.
    let (ok, _, err) = add(&|v| {
        v["outputs"] = serde_json::json!({ "out": { "hashAlgo": "foo", "method": "zzz" } })
    });
    assert!(!ok);
    assert!(err.contains("Unknown file ingestion method 'zzz'"), "{err}");
}
