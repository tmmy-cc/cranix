//! Flake inputs given by a path relative to the flake that names them, and
//! the attributes a flake sets for itself.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Scratch(PathBuf);

impl Scratch {
    /// A Git repository of `files`, all of them added.
    fn new(name: &str, files: &[(&str, &str)]) -> Scratch {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let s = Scratch(base.join(format!("cranix-inputs-{name}-{}", std::process::id())));
        let _ = fs::remove_dir_all(&s.0);
        for (file, text) in files {
            let p = s.0.join("flake").join(file);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        s.git(&["init", "-q"]);
        s.git(&["add", "."]);
        s
    }

    fn git(&self, args: &[&str]) {
        let ok = Command::new("git")
            .args(args)
            .current_dir(self.0.join("flake"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(ok.success());
    }

    /// What `cranix ARGS` prints in the flake directory, or its errors.
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let o = Command::new(CRANIX)
            .args(["--store", self.0.join("store").to_str().unwrap()])
            .args(args)
            .current_dir(self.0.join("flake"))
            .env("NIX_CONF_DIR", self.0.join("no-conf"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_CONFIG", "substituters =\nbuilders =\nflake-registry =")
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env_remove("CRANIX_CONFIG")
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
        match o.status.success() {
            true => Ok(text(&o.stdout)),
            false => Err(text(&o.stderr)),
        }
    }

    fn lock(&self) -> Value {
        let text = fs::read_to_string(self.0.join("flake/flake.lock")).unwrap();
        serde_json::from_str(&text).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

const NESTED: &[(&str, &str)] = &[
    (
        "flake.nix",
        "{ inputs.a.url = \"path:./a\"; outputs = { self, a }: { x = a.x; }; }",
    ),
    (
        "a/flake.nix",
        "{ inputs.b.url = \"path:../b\"; outputs = { self, b }: { x = \"a-${b.x}\"; }; }",
    ),
    ("b/flake.nix", "{ outputs = _: { x = \"b\"; }; }"),
    ("c/flake.nix", "{ outputs = _: { x = \"c\"; }; }"),
];

#[test]
fn relative_inputs_are_locked_to_their_parent() {
    let s = Scratch::new("nested", NESTED);
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "a-b");
    let lock = s.lock();
    let a = &lock["nodes"]["a"];
    assert_eq!(
        a["locked"],
        serde_json::json!({"path": "./a", "type": "path"})
    );
    assert_eq!(a["parent"], serde_json::json!([]));
    let b = &lock["nodes"]["b"];
    assert_eq!(
        b["locked"],
        serde_json::json!({"path": "../b", "type": "path"})
    );
    assert_eq!(b["parent"], serde_json::json!(["a"]));

    // The lock file holds for changed contents.
    fs::write(
        s.0.join("flake/b/flake.nix"),
        "{ outputs = _: { x = \"new\"; }; }",
    )
    .unwrap();
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "a-new");
    assert_eq!(s.lock(), lock);
}

/// The path of an override is relative to the flake that overrides.
#[test]
fn overrides_are_relative_to_the_flake_that_makes_them() {
    let s = Scratch::new("override", NESTED);
    s.run(&["flake", "lock"]).unwrap();
    fs::write(
        s.0.join("flake/flake.nix"),
        "{ inputs.a.url = \"path:./a\"; inputs.a.inputs.b.url = \"path:./c\"; outputs = { self, a }: { x = a.x; }; }",
    )
    .unwrap();
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "a-c");
    let b = &s.lock()["nodes"]["b"];
    assert_eq!(b["locked"]["path"], "./c");
    assert_eq!(b["parent"], serde_json::json!([]));
}

#[test]
fn an_input_that_is_no_flake_is_a_directory_of_its_parent() {
    let s = Scratch::new(
        "source",
        &[
            (
                "flake.nix",
                "{ inputs.d = { url = \"path:./d\"; flake = false; }; outputs = { self, d }: { x = builtins.readFile (d + \"/f\"); s = d.sourceInfo.outPath == self.outPath; }; }",
            ),
            ("d/f", "text"),
        ],
    );
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "text");
    assert_eq!(s.run(&["eval", ".#s"]).unwrap(), "true");
}

#[test]
fn attributes_a_flake_sets_for_itself() {
    let flake = |attr: &str| {
        format!("{{ inputs.self.{attr} = true; outputs = {{ self }}: {{ x = \"x\"; }}; }}")
    };
    let s = Scratch::new("self", &[("flake.nix", &flake("submodules"))]);
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "x");
    fs::write(s.0.join("flake/flake.nix"), flake("foo")).unwrap();
    let e = s.run(&["eval", "--raw", ".#x"]).unwrap_err();
    assert!(e.contains("foo"), "{e}");
}

/// What an input means does not depend on who evaluates the flake.
#[test]
fn inputs_do_not_use_the_registry_of_the_user() {
    let s = Scratch::new(
        "registry",
        &[
            (
                "flake.nix",
                "{ inputs.zork.url = \"zork\"; outputs = _: { x = \"x\"; }; }",
            ),
            ("z/flake.nix", "{ outputs = _: { x = \"z\"; }; }"),
        ],
    );
    let z = format!("path:{}", s.0.join("flake/z").display());
    s.run(&["registry", "add", "zork", &z]).unwrap();
    assert_eq!(s.run(&["eval", "--raw", "zork#x"]).unwrap(), "z");
    let e = s.run(&["flake", "lock"]).unwrap_err();
    assert!(e.contains("zork"), "{e}");
}
