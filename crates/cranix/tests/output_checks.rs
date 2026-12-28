//! The limits a derivation sets on the references and the size of its outputs.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

struct Env {
    root: PathBuf,
}

const FILE: &str = r#"let
  d = a: derivation ({
    system = builtins.currentSystem; builder = "/bin/sh";
    args = [ "-c" "echo hi > $out" ];
  } // a);
  ca = { __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; };
  low = d { name = "low"; };
  mid = d { name = "mid"; args = [ "-c" "echo ${low} > $out" ]; };
  caMid = d (ca // { name = "caMid"; args = [ "-c" "echo ${low} > $out" ]; });
  top = a: d ({ args = [ "-c" "echo ${mid} $out > $out" ]; } // a);
  attrs = a: d ({ __structuredAttrs = true; args = [ "-c" ''
    read -r json < "$NIX_ATTRS_JSON_FILE"
    o="''${json#*\"outputs\":\{\"out\":\"}"; echo ${mid} > "''${o%%\"*}"
  '' ]; } // a);
  flat = text: { outputHashMode = "flat"; outputHashAlgo = "sha256"; outputHash = builtins.hashString "sha256" (builtins.unsafeDiscardStringContext text); };
in {
  allowed = top { name = "allowed"; allowedReferences = [ "out" mid ]; };
  requisites = top { name = "requisites"; allowedRequisites = [ low mid ]; };
  unknown = top { name = "unknown"; allowedReferences = [ "dev" ]; };
  own = top { name = "own"; allowedReferences = [ mid ]; };
  deep = top { name = "deep"; allowedRequisites = [ mid ]; };
  direct = top { name = "direct"; disallowedReferences = [ mid ]; };
  indirect = top { name = "indirect"; disallowedRequisites = [ low ]; };
  other = d { name = "other"; outputs = [ "out" "dev" ]; args = [ "-c" "echo $out > $dev; echo ${mid} > $out" ]; disallowedRequisites = [ low ]; };
  floating = top (ca // { name = "floating"; allowedReferences = [ mid ]; });
  floatingGood = d (ca // { name = "floatingGood"; args = [ "-c" "echo ${caMid} $out > $out" ]; allowedReferences = [ "out" caMid ]; });
  size = attrs { name = "size"; outputChecks.out.maxSize = 1; };
  closure = attrs { name = "closure"; outputChecks.out.maxClosureSize = 200; };
  structured = attrs { name = "structured"; outputChecks.out.allowedReferences = [ ]; };
  discarded = attrs { name = "discarded"; outputChecks.out.allowedRequisites = [ "out" ]; unsafeDiscardReferences.out = true; };
  floatingDiscarded = attrs (ca // { name = "floatingDiscarded"; outputChecks.out.allowedReferences = [ ]; unsafeDiscardReferences.out = true; });
  ignored = attrs { name = "ignored"; allowedReferences = [ ]; };
  fixed = d ({ name = "fixed"; args = [ "-c" "echo ${mid} > $out" ]; } // flat "${mid}\n");
  fixedDiscarded = attrs ({ name = "fixedDiscarded"; unsafeDiscardReferences.out = true; } // flat "${mid}\n");
  sharedReferences = d ({ name = "fixedDiscarded"; args = [ "-c" "echo ${mid} > $out" ]; } // flat "${mid}\n");
  fixedA = d ({ name = "fixedA"; args = [ "-c" ": ${mid}; echo a > $out" ]; } // flat "a\n");
  fixedB = d ({ name = "fixedB"; args = [ "-c" ": ${mid}; echo b > $out" ]; } // flat "b\n");
  shared = d ({ name = "shared"; } // flat "hi\n");
  sharedPlain = d ({ name = "shared"; allowedReferences = [ "zz" ]; } // flat "hi\n");
  sharedSize = d ({ name = "shared"; __structuredAttrs = true; maxSize = 1; outputChecks.out.maxSize = 1; args = [ "-c" ''
    read -r json < "$NIX_ATTRS_JSON_FILE"
    o="''${json#*\"outputs\":\{\"out\":\"}"; echo hi > "''${o%%\"*}"
  '' ]; } // flat "hi\n");
  text = attrs { name = "text"; outputChecks = "two"; };
  number = attrs { name = "number"; outputChecks.out.disallowedReferences = [ 1 ]; };
  discardText = attrs { name = "discardText"; unsafeDiscardReferences.out = "yes"; };
}"#;

impl Env {
    fn new(name: &str) -> Env {
        let root =
            std::env::temp_dir().join(format!("cranix-checks-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        fs::write(root.join("x.nix"), FILE).unwrap();
        Env { root }
    }

    fn cranix(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("CRANIX_STORE", self.root.join("store"))
            .env(
                "NIX_CONFIG",
                "substituters =\nbuilders =\nsandbox = false\n\
                 extra-experimental-features = ca-derivations",
            );
        c
    }

    /// Builds `attr`: the path of its output and what was printed, or the
    /// error.
    fn build(&self, attr: &str) -> Result<(String, String), String> {
        self.build_with(attr, &[])
    }

    fn build_with(&self, attr: &str, args: &[&str]) -> Result<(String, String), String> {
        let out = self
            .cranix()
            .arg0("nix-build")
            .args(["--no-out-link", "x.nix", "-A", attr])
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        match out.status.success() {
            true => Ok((String::from_utf8(out.stdout).unwrap().trim().into(), err)),
            false => Err(err),
        }
    }

    /// The names of the paths that `path` refers to.
    fn references(&self, path: &str) -> Vec<String> {
        let mut c = self.cranix();
        c.args(["store", "path-info", "--json", path]);
        let out: serde_json::Value = serde_json::from_slice(&c.output().unwrap().stdout).unwrap();
        let info = out.as_object().unwrap().values().next().unwrap();
        let mut names: Vec<String> = info["references"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().rsplit('/').next().unwrap()[33..].to_string())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn outputs_within_their_limits_are_registered() {
    let e = Env::new("good");
    for (attr, references) in [
        ("allowed", vec!["allowed", "mid"]),
        ("requisites", vec!["mid", "requisites"]),
        ("floatingGood", vec!["caMid", "floatingGood"]),
        ("discarded", vec![]),
        ("floatingDiscarded", vec![]),
        ("fixedDiscarded", vec![]),
    ] {
        let (path, _) = e.build(attr).unwrap();
        assert_eq!(e.references(&path), references, "{attr}");
    }
    let (_, err) = e.build("ignored").unwrap();
    for said in [
        "In a derivation named 'ignored', 'structuredAttrs' disables the effect of the derivation attribute 'allowedReferences'; use 'outputChecks.<output>.allowedReferences' instead",
        "'structuredAttrs' disables the effect of the top-level attribute 'allowedReferences'; use 'outputChecks' instead",
    ] {
        assert!(err.contains(&format!("warning: {said}\n")), "{err}");
    }
}

#[test]
fn outputs_beyond_their_limits_are_refused() {
    let e = Env::new("bad");
    for (attr, output, references) in [
        ("own", "own", vec!["own"]),
        ("deep", "deep", vec!["low"]),
        ("direct", "direct", vec!["mid"]),
        ("indirect", "indirect", vec!["low"]),
        ("other", "other-dev", vec!["low"]),
        ("floating", "floating", vec!["floating"]),
        ("structured", "structured", vec!["mid"]),
    ] {
        // A second build finds nothing registered.
        for _ in 0..2 {
            let err = e.build(attr).unwrap_err();
            let (head, bad) = err
                .split_once("' is not allowed to refer to the following paths:\n")
                .unwrap_or_else(|| panic!("{attr}: {err}"));
            assert!(head.ends_with(&format!("-{output}")), "{err}");
            let bad: Vec<&str> = bad.lines().filter(|l| l.starts_with("  ")).collect();
            assert_eq!(bad.len(), references.len(), "{err}");
            for (line, name) in bad.iter().zip(references.iter()) {
                assert!(line.ends_with(&format!("-{name}")), "{err}");
            }
        }
    }
    for (attr, error) in [
        (
            "unknown",
            "output check for 'out' contains output name 'dev', but this is not a valid output of this derivation. (Valid outputs are [out].)",
        ),
        ("size", "bytes; limit is 1 bytes"),
        ("closure", "bytes; limit is 200 bytes"),
        (
            "fixed",
            "fixed output derivation 'fixed' is not allowed to refer to other store paths.",
        ),
        (
            "text",
            "text.drv'\n\n       error: Expected JSON value to be of type 'object' but it is of type 'string': \"two\"",
        ),
        (
            "number",
            "… while parsing attribute 'outputChecks.\"out\".disallowedReferences'\n\n       error: Expected JSON value to be of type 'string' but it is of type 'number': 1",
        ),
        (
            "discardText",
            "… while parsing attribute 'unsafeDiscardReferences'\n\n       error: Expected JSON value to be of type 'boolean' but it is of type 'string': \"yes\"",
        ),
    ] {
        let err = e.build(attr).unwrap_err();
        assert!(err.contains(error), "{attr}: {err}");
    }
}

#[test]
fn a_rebuild_applies_the_limits() {
    let e = Env::new("rebuild");
    // The same path is valid by a derivation without limits.
    let (path, _) = e.build("shared").unwrap();
    for (attr, error) in [
        (
            "sharedPlain",
            "output check for 'out' contains output name 'zz'",
        ),
        ("sharedSize", "is too large at 120 bytes; limit is 1 bytes"),
    ] {
        assert_eq!(e.build(attr).unwrap().0, path);
        let err = e.build_with(attr, &["--check"]).unwrap_err();
        assert!(err.contains(error), "{attr}: {err}");
        if attr == "sharedSize" {
            assert!(err.contains("the top-level attribute 'maxSize'"), "{err}");
        }
    }
    assert_eq!(e.build_with("shared", &["--check"]).unwrap().0, path);
    let (path, _) = e.build("fixedDiscarded").unwrap();
    assert_eq!(e.build("sharedReferences").unwrap().0, path);
    let err = e.build_with("sharedReferences", &["--check"]).unwrap_err();
    let error =
        "fixed output derivation 'fixedDiscarded' is not allowed to refer to other store paths.";
    assert!(err.contains(error), "{err}");
    let (path, _) = e.build("allowed").unwrap();
    assert_eq!(e.build_with("allowed", &["--check"]).unwrap().0, path);
}

#[test]
fn resolved_derivations_are_kept_where_nix_keeps_them() {
    let e = Env::new("resolved");
    let derivations = || {
        let dir = fs::read_dir(e.root.join("store/store")).unwrap();
        let names = dir.map(|f| f.unwrap().file_name().into_string().unwrap());
        let mut names: Vec<String> = names
            .filter(|n| n.ends_with(".drv"))
            .map(|n| n[33..].to_string())
            .collect();
        names.sort();
        names
    };
    // An input-addressed derivation is built as it is.
    e.build("allowed").unwrap();
    assert_eq!(derivations(), ["allowed.drv", "low.drv", "mid.drv"]);
    let count = |name| derivations().iter().filter(|n| *n == name).count();
    let plain = ["--option", "experimental-features", ""];
    e.build_with("fixedA", &plain).unwrap();
    assert_eq!(count("fixedA.drv"), 1);
    e.build("fixedB").unwrap();
    assert_eq!(count("fixedB.drv"), 2);
}
