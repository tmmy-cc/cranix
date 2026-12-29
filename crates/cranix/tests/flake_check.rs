//! `cranix flake check` and `flake show` on outputs of every kind, and
//! `flake archive --to`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Scratch(PathBuf);

fn system() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        o => o,
    };
    format!("{}-{os}", std::env::consts::ARCH)
}

impl Scratch {
    /// A flake with `outputs`, in which `SYS` is this system.
    fn new(name: &str, outputs: &str) -> Scratch {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let s = Scratch(base.join(format!("cranix-check-{name}-{}", std::process::id())));
        s.remove();
        fs::create_dir_all(s.0.join("flake")).unwrap();
        s.outputs(outputs);
        s
    }

    fn outputs(&self, outputs: &str) {
        let text = format!(
            "{{ outputs = {{ self }}: let mk = name: script: derivation {{ inherit name; system = \"SYS\"; \
             builder = \"/bin/sh\"; args = [ \"-c\" script ]; }}; in {{ {outputs} }}; }}"
        );
        fs::write(
            self.0.join("flake/flake.nix"),
            text.replace("SYS", &system()),
        )
        .unwrap();
    }

    /// Whether `cranix flake ARGS` succeeds, what it prints and its
    /// messages.
    fn run(&self, args: &[&str]) -> (bool, String, String) {
        let o = Command::new(CRANIX)
            .args(["--store", self.0.join("store").to_str().unwrap(), "flake"])
            .args(args)
            .current_dir(self.0.join("flake"))
            .env("NIX_CONF_DIR", self.0.join("no-conf"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_CONFIG", "substituters =\nbuilders =")
            .env("NO_COLOR", "1")
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env_remove("CRANIX_CONFIG")
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
        (o.status.success(), text(&o.stdout), text(&o.stderr))
    }

    fn remove(&self) {
        if self.0.exists() {
            let _ = Command::new("chmod")
                .args(["-R", "u+w"])
                .arg(&self.0)
                .status();
            let _ = fs::remove_dir_all(&self.0);
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.remove();
    }
}

#[test]
fn outputs_of_the_wrong_form_are_refused() {
    let s = Scratch::new("forms", "");
    for (outputs, error) in [
        (
            "packages.foo.a = 1;",
            "'foo' is not a valid system type, at ",
        ),
        ("packages.SYS.a = 1;", "is not a derivation"),
        (
            "overlays.x = self: super: { };",
            "overlay does not take an argument named 'final'",
        ),
        (
            "overlays.x = builtins.map;",
            "overlay is not a function, but the built-in function 'map' instead",
        ),
        (
            "apps.SYS.x = { type = \"app\"; };",
            "lacks attribute 'program'",
        ),
        (
            "apps.SYS.x = { type = \"app\"; program = \"x\"; foo = 1; };",
            "has unsupported attribute 'foo'",
        ),
        (
            "templates.x = { path = ./.; };",
            "template 'templates.x' lacks attribute 'description'",
        ),
        (
            "templates.x = { path = ./none; description = \"d\"; };",
            "refers to a non-existent path",
        ),
        (
            "hydraJobs = mk \"x\" \"\";",
            "jobset should not be a derivation at top-level",
        ),
        ("bundlers.SYS.x = 1;", "bundler must be a function"),
        (
            "nixosConfigurations.x.config.system.build.toplevel = 1;",
            "'config.system.build.toplevel' is not a derivation",
        ),
        (
            "templates.x = { path = ./.; description = \"${mk \"d\" \"\"}\"; };",
            "is not allowed to refer to a store path",
        ),
        (
            "defaultTemplate = { path = \"/etc\"; description = \"d\"; };",
            "refers to a non-existent path '/etc'",
        ),
        (
            "packages.SYS.a = mk \"a\" \"\" // { name = throw \"no name\"; };",
            "no name",
        ),
        (
            "hydraJobs = let j = { a = j; }; in j;",
            "max-call-depth exceeded",
        ),
    ] {
        s.outputs(outputs);
        let (ok, _, e) = s.run(&["check", "--no-build"]);
        assert!(!ok && e.contains(error), "{outputs}: {e}");
    }
    s.outputs(
        "overlays.x = final: prev: { }; templates.x = { path = ./.; description = \"d\"; }; \
         packages.SYS.a = mk \"a\" \"\"; hydraJobs.a.b = mk \"b\" \"\"; lib = 1; \
         nixosConfigurations.a = { x ? 1 }: { config.system.build.toplevel = mk \"t\" \"\"; };",
    );
    let (ok, _, e) = s.run(&["check", "--no-build"]);
    assert!(ok, "{e}");
}

#[test]
fn other_systems_and_deprecated_outputs_are_told_of() {
    let s = Scratch::new(
        "told",
        "packages.foo-bar.a = 1; overlay = final: prev: { }; other = 1;",
    );
    // The second time from the evaluation cache.
    for _ in 0..2 {
        let (ok, _, e) = s.run(&["check"]);
        assert!(ok, "{e}");
        assert!(
            e.contains("omitted these incompatible systems: foo-bar"),
            "{e}"
        );
        assert!(e.contains("use 'overlays.default' instead"), "{e}");
        assert!(e.contains("unknown flake output 'other'"), "{e}");
    }
    let (ok, _, e) = s.run(&["check", "--all-systems"]);
    assert!(!ok && e.contains("packages.foo-bar.a"), "{e}");
}

#[test]
fn checks_are_built() {
    let s = Scratch::new(
        "build",
        "checks.SYS = { a = mk \"a\" \"exit 3\"; b = mk \"b\" \"echo b > $out\"; };",
    );
    let (ok, _, e) = s.run(&["check"]);
    assert!(
        !ok && e.contains("failed to build attribute 'checks."),
        "{e}"
    );
    assert_eq!(e.matches("-a.drv' (").count(), 1, "built once: {e}");
    s.outputs("checks.SYS.b = mk \"b\" \"echo b > $out\";");
    let link = s.0.join("link");
    let (ok, out, e) = s.run(&[
        "check",
        "--print-out-paths",
        "--out-link",
        link.to_str().unwrap(),
    ]);
    assert!(ok, "{e}");
    assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from(out.trim_end()));
    assert_eq!(fs::read_to_string(&link).unwrap(), "b\n");
}

#[test]
fn only_checks_that_failed_are_named() {
    let s = Scratch::new(
        "named",
        "checks.SYS = rec {
           good = mk \"good\" \"echo x > $out\";
           bad = mk \"bad\" \"echo ${good} ${toString (mk \"other\" \"echo > $out\")} >&2; exit 3\";
           needs = mk \"needs\" \"cat ${bad} > $out\";
           lost = mk \"lost\" \"cat ${mk \"away\" \"exit 4\"} > $out\";
         };",
    );
    let (ok, _, e) = s.run(&["check", "--keep-going"]);
    assert!(!ok);
    let named = |name: &str| {
        e.contains(&format!(
            "failed to build attribute 'checks.{}.{name}'",
            system()
        ))
    };
    assert!(named("bad") && named("needs") && !named("good"), "{e}");
    // The failure is told when it happens, as others wait for the build, and
    // for its check. A blocked check has only its own.
    assert_eq!(e.matches("failed with exit code 3.").count(), 2, "{e}");
    let lost = &e[e.find(".lost'").unwrap()..];
    let lost = &lost[..lost.find("failed to build").unwrap_or(lost.len())];
    assert!(lost.contains("Reason: 1 dependency failed."), "{e}");
    assert!(e.contains("failed with exit code 4."), "{e}");
    assert!(!lost.contains("failed with exit code 3."), "{e}");
}

#[test]
fn keep_going_reports_every_error() {
    let s = Scratch::new("keep", "packages.SYS = { a = 1; b = 2; }; overlay = 1;");
    let (ok, _, e) = s.run(&["check", "--no-build", "--keep-going"]);
    assert!(!ok);
    for part in [
        ".a' is not a derivation",
        ".b' is not a derivation",
        "overlay is not",
    ] {
        assert!(e.contains(part), "{part}: {e}");
    }
    assert!(e.contains("some errors were encountered"), "{e}");
}

#[test]
fn show_leaves_out_imports_from_derivations() {
    let s = Scratch::new(
        "ifd",
        "packages.SYS = { a = import (mk \"n.nix\" \"echo 1 > $out\"); b = mk \"b\" \"\"; };",
    );
    let (ok, out, e) = s.run(&["show"]);
    assert!(ok, "{e}");
    assert!(
        out.contains("a omitted due to use of import from derivation"),
        "{out}"
    );
    assert!(out.contains("b: package 'b'"), "{out}");
    let (ok, _, e) = s.run(&["show", "--json"]);
    assert!(
        ok && e.contains(".a omitted due to use of import from derivation"),
        "{e}"
    );
    let (ok, _, e) = s.run(&["check", "--no-build"]);
    assert!(
        !ok && e.contains("'allow-import-from-derivation' is disabled"),
        "{e}"
    );
}

#[test]
fn archive_copies_the_flake_and_its_inputs() {
    let s = Scratch::new("archive", "");
    let input = s.0.join("input");
    fs::create_dir(&input).unwrap();
    fs::write(input.join("file"), "text").unwrap();
    fs::write(
        s.0.join("flake/flake.nix"),
        format!(
            "{{ inputs.i = {{ url = \"path:{}\"; flake = false; }}; outputs = _: {{ }}; }}",
            input.display()
        ),
    )
    .unwrap();
    let cache = s.0.join("bin");
    let to = format!("file://{}", cache.display());
    let (ok, _, e) = s.run(&["archive", "--dry-run", "--to", &to]);
    assert!(ok && !cache.exists(), "{e}");
    let (ok, _, e) = s.run(&["archive", "--to", &to]);
    assert!(ok, "{e}");
    let infos = fs::read_dir(&cache)
        .unwrap()
        .filter(|f| {
            let name = f.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with(".narinfo")
        })
        .count();
    assert_eq!(infos, 2);
}

const IFD: &str = "import (mk \"i\" \"echo 1 > $out\")";

#[test]
fn hydra_jobs_import_from_derivations_only_when_told() {
    let s = Scratch::new(
        "hydra-ifd",
        &format!("hydraJobs.j = mk \"j-${{toString ({IFD})}}\" \"\";"),
    );
    let (ok, _, e) = s.run(&["check", "--allow-import-from-derivation"]);
    assert!(ok, "{e}");
    // The pass above is that of another setting.
    let (ok, _, e) = s.run(&["check"]);
    assert!(!ok && e.contains("'allow-import-from-derivation'"), "{e}");
}

#[test]
fn an_import_that_is_built_is_read_without_building() {
    let s = Scratch::new(
        "present-ifd",
        &format!("checks.SYS.a = mk \"a-${{toString ({IFD})}}\" \"echo > $out\";"),
    );
    let (ok, _, e) = s.run(&["check", "--no-build"]);
    assert!(!ok && e.contains("-i.drv' is not valid"), "{e}");
    let (ok, _, e) = s.run(&["check"]);
    assert!(ok, "{e}");
    let (ok, _, e) = s.run(&["check", "--no-build", "-v"]);
    assert!(ok && e.contains("all checks passed!"), "{e}");
}

#[test]
fn warnings_of_the_evaluation_are_printed_every_time() {
    let s = Scratch::new(
        "warnings",
        "checks.SYS.a = builtins.warn \"look\" (mk \"a\" \"echo > $out\");",
    );
    for _ in 0..2 {
        let (ok, _, e) = s.run(&["check"]);
        assert!(ok && e.contains("evaluation warning: look"), "{e}");
    }
}

#[test]
fn builtins_build_the_paths_they_read() {
    let s = Scratch::new(
        "read-ifd",
        "checks.SYS = let i = n: mk n \"echo hello > $out\"; in \
         assert builtins.pathExists \"${i \"p\"}\"; \
         assert builtins.stringLength (builtins.hashFile \"sha256\" \"${i \"h\"}\") == 64; \
         assert builtins.readFile (builtins.path { path = \"${i \"q\"}\"; name = \"c\"; }) == \"hello\\n\"; \
         assert builtins.readFile (builtins.filterSource (_: _: true) \"${i \"f\"}\") == \"hello\\n\"; { };",
    );
    let (ok, _, e) = s.run(&["check"]);
    assert!(ok, "{e}");
}
