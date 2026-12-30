//! Which derivations this machine refuses to build, and the environment of
//! those it builds.

use std::fs;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root =
            std::env::temp_dir().join(format!("cranix-limits-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        fs::write(
            root.join("x.nix"),
            r#"let d = a: derivation ({
  system = builtins.currentSystem; builder = "/bin/sh";
  args = [ "-c" "echo > $out" ];
} // a); fixed = text: { outputHashMode = "flat"; outputHashAlgo = "sha256"; outputHash = builtins.hashString "sha256" text; };
in {
  plain = d { name = "plain"; };
  known = d { name = "known"; requiredSystemFeatures = [ "one" ]; };
  unknown = d { name = "unknown"; requiredSystemFeatures = [ "two" "one" ]; };
  structured = d { name = "structured"; __structuredAttrs = true; requiredSystemFeatures = [ "two" ]; };
  text = d { name = "text"; __structuredAttrs = true; requiredSystemFeatures = "two"; };
  number = d { name = "number"; __structuredAttrs = true; impureEnvVars = [ 1 ]; };
  floating = d { name = "floating"; requiredSystemFeatures = [ "two" ]; __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; };
  other = d { name = "other"; system = "riscv64-plan9"; requiredSystemFeatures = [ "two" ]; };
  checked = d ({ name = "checked"; impureEnvVars = [ "CX_SET" "CX_UNSET" ]; args = [ "-c" ''echo "$NIX_OUTPUT_CHECKED ''${CX_SET-none} ''${CX_UNSET-none}" > $out'' ]; } // fixed "1 set \n");
  unchecked = d { name = "unchecked"; impureEnvVars = [ "CX_SET" ]; args = [ "-c" ''echo "''${NIX_OUTPUT_CHECKED-none} ''${CX_SET-none}" > $out'' ]; };
  attrs = d { name = "attrs"; __structuredAttrs = true; foo = "bar"; passAsFile = [ "foo" ]; args = [ "-c" ''
    seen="''${out-none} ''${foo-none} ''${name-none} ''${fooPath-none} ''${__json-none}"
    json=; while read -r line || [ -n "$line" ]; do json="$json$line"; done < "$NIX_ATTRS_JSON_FILE"
    o="''${json#*\"outputs\":\{\"out\":\"}"; o="''${o%%\"*}"
    echo "$seen" > "$o"
  '' ]; };
}"#,
        )
        .unwrap();
        Env { root }
    }

    /// Builds `attr`: the contents of its output, or the error.
    fn build(&self, attr: &str, args: &[&str]) -> Result<String, String> {
        let out = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg0("nix-build")
            .arg("--no-out-link")
            .args(args)
            .arg(self.root.join("x.nix"))
            .args(["-A", attr])
            .current_dir(&self.root)
            .env("HOME", self.root.join("home"))
            .env("CRANIX_STORE", self.root.join("store"))
            .env("CX_SET", "set")
            .env_remove("CX_UNSET")
            .env(
                "NIX_CONFIG",
                "substituters =\nbuilders =\nsandbox = false\nsystem-features = one\n\
                 extra-experimental-features = ca-derivations",
            )
            .output()
            .unwrap();
        if out.status.success() {
            let path = String::from_utf8(out.stdout).unwrap();
            Ok(fs::read_to_string(path.trim()).unwrap())
        } else {
            Err(String::from_utf8(out.stderr).unwrap())
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn missing_system_features_are_refused() {
    let e = Env::new("features");
    e.build("known", &[]).unwrap();
    for (attr, required) in [
        ("unknown", "one, two"),
        ("structured", "two"),
        ("floating", "ca-derivations, two"),
    ] {
        let err = e.build(attr, &[]).unwrap_err();
        assert!(
            err.contains(&format!(
                "Reason: missing system features\n       Required features: {{{required}}}\n       \
                 Available features: {{ca-derivations, one}}"
            )),
            "{err}"
        );
        assert!(!err.contains("\nbuilding '"), "{err}");
    }
    for (attr, name, error) in [
        (
            "text",
            "requiredSystemFeatures",
            "'array' but it is of type 'string': \"two\"",
        ),
        (
            "number",
            "impureEnvVars",
            "'string' but it is of type 'number': 1",
        ),
    ] {
        let err = e.build(attr, &[]).unwrap_err();
        let want = format!(
            "… while parsing attribute \"{name}\"\n\n       error: Expected JSON value to be of type {error}"
        );
        assert!(err.contains(&want), "{err}");
        // A machine that might build it is not asked either.
        let err = e
            .build(
                attr,
                &["--option", "builders", "unix:///nonexistent - - 1 1 two"],
            )
            .unwrap_err();
        assert!(err.contains(&want), "{err}");
        assert!(!err.contains("nonexistent"), "{err}");
    }
    let err = e.build("other", &[]).unwrap_err();
    assert!(
        err.contains("Reason: platform mismatch\n       Required system: 'riscv64-plan9'"),
        "{err}"
    );
    assert!(err.contains("Required features: {two}"), "{err}");
}

#[test]
fn no_jobs_build_nothing() {
    let e = Env::new("jobs");
    let err = e.build("plain", &["-j0"]).unwrap_err();
    assert!(
        err.contains("Reason: local builds are disabled (max-jobs = 0)"),
        "{err}"
    );
    e.build("plain", &["-j1"]).unwrap();
    // It is there now, so there is nothing to build.
    e.build("plain", &["-j0"]).unwrap();
    let err = e.build("plain", &["-j0", "--check"]).unwrap_err();
    assert!(err.contains("local builds are disabled"), "{err}");
}

#[test]
fn builders_get_the_environment_of_nix() {
    let e = Env::new("env");
    assert_eq!(e.build("checked", &[]).unwrap(), "1 set \n");
    assert_eq!(e.build("unchecked", &[]).unwrap(), "none none\n");
    assert_eq!(e.build("attrs", &[]).unwrap(), "none none none none none\n");
}
