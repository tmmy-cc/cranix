//! `cranix sbom` on a small built closure: components from derivations and
//! `meta`, crates and Go modules from vendored dependencies, binaries and
//! sources only on request, lock files, and identical output on every run.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

const CLOSURE: &str = r#"
let
  sh = name: script: extra: derivation ({ inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; } // extra);
  pkg = attrs: meta: (sh "${attrs.pname}-${attrs.version}" attrs.script (removeAttrs attrs [ "script" "inputs" ])) // { inherit meta; buildInputs = attrs.inputs or [ ]; };
  vendor = sh "app-vendor" ''
    /bin/mkdir -p $out/app
    printf '[[package]]\nname = "app"\nversion = "2.0.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${builtins.concatStringsSep "" (builtins.genList (_: "ab") 32)}"\n' > $out/app/Cargo.lock
  '' { };
  gomods = sh "tool-go-modules" ''/bin/mkdir $out; printf '# golang.org/x/sys v0.1.0\n## explicit\n' > $out/modules.txt'' { };
  src = builtins.toFile "src" "source";
  lib = pkg { pname = "libfoo"; version = "1.2.3"; script = "echo lib > $out"; } { license = { spdxId = "BSD-3-Clause"; }; description = "A library"; };
  tool = pkg { pname = "tool"; version = "0.9"; script = "echo ${src} > $out"; goModules = gomods; } { license = { fullName = "Custom Licence"; }; };
  app = pkg {
    pname = "app"; version = "2.0.0"; inputs = [ lib tool ];
    cargoDeps = vendor;
    script = "echo ${lib} ${tool} > $out";
  } { license = [ { spdxId = "MIT"; } { spdxId = "Apache-2.0"; } ]; homepage = "https://example.org"; };
in app
"#;

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-sbom-{name}-{}", std::process::id()));
        remove(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("app.nix"), CLOSURE).unwrap();
        Env { root }
    }

    fn run(&self, args: &[&str]) -> String {
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .env_remove("SOURCE_DATE_EPOCH")
            .arg("--store")
            .arg(self.root.join("store"))
            .args(["--option", "substituters", ""])
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "cranix {args:?} failed:\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8(o.stdout).unwrap()
    }

    fn sbom(&self, extra: &[&str]) -> serde_json::Value {
        let file = self.root.join("app.nix");
        let mut a = vec!["sbom", file.to_str().unwrap()];
        a.extend(extra);
        serde_json::from_str(&self.run(&a)).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        remove(&self.root);
    }
}

fn remove(d: &Path) {
    if d.exists() {
        let _ = Command::new("chmod").args(["-R", "u+w"]).arg(d).status();
        let _ = fs::remove_dir_all(d);
    }
}

fn names(v: &serde_json::Value) -> Vec<String> {
    let mut n: Vec<String> = v
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| c["name"].as_str().unwrap().to_string())
        .collect();
    n.sort();
    n
}

/// A cache can name a derivation as the one that made a path which the store
/// does not have. The package is a component all the same.
#[test]
fn a_deriver_that_is_not_there() {
    let env = Env::new("deriver");
    let want = env.sbom(&[]);
    let db = env.root.join("store/var/nix/db/db.sqlite");
    let db = rusqlite::Connection::open(db).unwrap();
    let other = "/00000000000000000000000000000000-libfoo-1.2.3.drv";
    let n = db.execute(
        "update ValidPaths set deriver = rtrim(path, replace(path, '/', '')) || ? where path like '%-libfoo-1.2.3'",
        [&other[1..]],
    );
    assert_eq!(n.unwrap(), 1);
    assert_eq!(env.sbom(&[]), want);
}

#[test]
fn cyclonedx_of_a_closure() {
    let env = Env::new("cdx");
    let doc = env.sbom(&[]);
    let root = &doc["metadata"]["component"];
    assert_eq!(
        (root["name"].as_str(), root["version"].as_str()),
        (Some("app"), Some("2.0.0"))
    );
    assert_eq!(root["purl"], "pkg:cargo/app@2.0.0");
    let licences: Vec<&str> = root["licenses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["license"]["id"].as_str().unwrap())
        .collect();
    assert_eq!(licences, ["Apache-2.0", "MIT"]);
    // The source is no component, having no version.
    assert_eq!(names(&doc["components"]), ["libfoo", "tool"]);
    // Crates and modules come from the vendored dependencies.
    assert_eq!(names(&root["components"]), ["serde"]);
    let tool = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "tool")
        .unwrap();
    assert_eq!(tool["licenses"][0]["license"]["name"], "Custom Licence");
    assert_eq!(
        tool["components"][0]["purl"],
        "pkg:golang/golang.org/x/sys@v0.1.0"
    );
    let deps = doc["dependencies"].as_array().unwrap();
    let app_deps = deps.iter().find(|d| d["ref"] == root["bom-ref"]).unwrap();
    assert_eq!(app_deps["dependsOn"].as_array().unwrap().len(), 2);
    assert!(
        doc["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:")
    );
    assert!(doc["metadata"].get("timestamp").is_none());
    // Two runs give the same document.
    assert_eq!(doc, env.sbom(&[]));
}

#[test]
fn spdx_and_lock_files() {
    let env = Env::new("spdx");
    let doc = env.sbom(&["--format", "spdx"]);
    assert_eq!(doc["spdxVersion"], "SPDX-2.3");
    assert_eq!(doc["creationInfo"]["created"], "1970-01-01T00:00:00Z");
    let pkgs = doc["packages"].as_array().unwrap();
    assert_eq!(
        names(&doc["packages"]),
        ["app", "libfoo", "serde", "golang.org/x/sys", "tool"]
            .iter()
            .map(|s| s.to_string())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
    );
    let app = pkgs.iter().find(|p| p["name"] == "app").unwrap();
    assert_eq!(app["licenseDeclared"], "Apache-2.0 AND MIT");
    let tool = pkgs.iter().find(|p| p["name"] == "tool").unwrap();
    assert_eq!(tool["licenseDeclared"], "LicenseRef-Custom-Licence");
    assert_eq!(
        doc["hasExtractedLicensingInfos"][0]["name"],
        "Custom Licence"
    );
    let rels: Vec<&str> = doc["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["relationshipType"].as_str().unwrap())
        .collect();
    assert!(
        rels.contains(&"DESCRIBES") && rels.contains(&"DEPENDS_ON") && rels.contains(&"CONTAINS")
    );
    assert_eq!(doc, env.sbom(&["--format", "spdx"]));

    // A lock file, merged into the SBOM of the closure.
    let lock = env.root.join("Cargo.lock");
    fs::write(&lock, "[[package]]\nname = \"web\"\nversion = \"0.1.0\"\ndependencies = [\"rand\"]\n\n[[package]]\nname = \"rand\"\nversion = \"0.8.5\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n").unwrap();
    let cdx = env.root.join("lock.cdx.json");
    env.run(&[
        "sbom",
        "lock",
        lock.to_str().unwrap(),
        "-o",
        cdx.to_str().unwrap(),
    ]);
    let lock_doc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&cdx).unwrap()).unwrap();
    assert_eq!(lock_doc["metadata"]["component"]["name"], "web");
    assert_eq!(names(&lock_doc["components"]), ["rand"]);
    let merged = env.sbom(&["--merge", cdx.to_str().unwrap()]);
    assert_eq!(
        names(&merged["components"]),
        ["libfoo", "rand", "tool", "web"]
    );
}

#[test]
fn build_time_needs_no_outputs() {
    let env = Env::new("buildtime");
    let doc = env.sbom(&["--build-time", "--no-fetch-deps"]);
    assert_eq!(doc["metadata"]["component"]["name"], "app");
    // Nothing was built.
    assert!(
        !env.root
            .join("store/store")
            .read_dir()
            .map(|mut d| d.any(|e| e
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with("-app-2.0.0")))
            .unwrap_or(false)
    );
    assert_eq!(names(&doc["components"]), ["libfoo", "tool"]);
    assert_eq!(doc, env.sbom(&["--build-time", "--no-fetch-deps"]));
}

#[test]
fn scans_of_binaries_and_sources() {
    let env = Env::new("scan");
    // An executable that names the compiler, and has no list of its crates.
    let mut elf = b"\x7fELF".to_vec();
    elf.extend([0; 200]);
    elf.extend(b"/rustc/0123456789/library/core/src/panicking.rs\0");
    fs::write(env.root.join("elf"), elf).unwrap();
    let source = env.root.join("source");
    fs::create_dir_all(source.join("node_modules/hidden")).unwrap();
    let lock = |name: &str| {
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        )
    };
    fs::write(source.join("Cargo.lock"), lock("found")).unwrap();
    fs::write(
        source.join("node_modules/hidden/Cargo.lock"),
        lock("hidden"),
    )
    .unwrap();
    fs::write(
        source.join("package-lock.json"),
        r#"{"name":"app","version":"3.0.0","lockfileVersion":3,"packages":{
            "":{"name":"app","version":"3.0.0"},
            "node_modules/left-pad":{"version":"1.3.0"}}}"#,
    )
    .unwrap();
    fs::write(
        env.root.join("app.nix"),
        r#"
let
  elf = builtins.path { path = ./elf; name = "elf"; };
  tarball = derivation {
    name = "archive.tar"; system = builtins.currentSystem; builder = "/bin/sh";
    args = [ "-c" "printf archive > $out" ];
    url = "https://example.org/archive.tar";
    outputHashAlgo = "sha256"; outputHashMode = "flat";
    outputHash = builtins.hashString "sha256" "archive";
  };
in derivation {
  name = "app-3.0.0"; pname = "app"; version = "3.0.0";
  system = builtins.currentSystem; builder = "/bin/sh";
  srcs = [ tarball (builtins.path { path = ./source; name = "source"; }) ];
  args = [ "-c" "/bin/mkdir -p $out/bin; /bin/cat ${elf} > $out/bin/app; /bin/chmod 755 $out/bin/app" ];
}
"#,
    )
    .unwrap();

    let plain = env.sbom(&[]);
    let root = &plain["metadata"]["component"];
    assert!(names(&root["components"]).is_empty(), "{root}");
    assert!(root.to_string().contains("https://example.org/archive.tar"));

    let doc = env.sbom(&["--scan-binaries", "--scan-sources"]);
    let root = &doc["metadata"]["component"];
    assert_eq!(names(&root["components"]), ["found", "left-pad"]);
    assert!(root.to_string().contains("/bin/app"), "{root}");
}

/// Packages of several languages, their downloads with each kind of hash,
/// and two of them at once.
#[test]
fn packages_of_several_languages() {
    let env = Env::new("languages");
    // The information Go puts into a program between two marks.
    let mut go = b"\x7fELF".to_vec();
    go.extend([0; 200]);
    go.extend(b"\xff Go buildinf:");
    go.extend(b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6");
    go.extend(
        b"path\texample.org/cmd\nmod\texample.org/cmd\t(devel)\n\
          dep\tgolang.org/x/text\tv0.3.0\th1:abc=\ndep\ta.org/old\tv1.0.0\n\
          =>\ta.org/new\tv1.0.1\n",
    );
    go.extend(b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2");
    fs::write(env.root.join("go"), go).unwrap();
    fs::write(
        env.root.join("app.nix"),
        r#"
let
  drv = name: script: extra: derivation ({
    inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ];
  } // extra);
  fetch = algo: drv "file-${algo}" "printf data > $out" {
    urls = "https://example.org/${algo} https://mirror.example.org/${algo}";
    outputHashAlgo = algo; outputHashMode = "flat"; outputHash = builtins.hashString algo "data";
  };
  crate = drv "crate-serde_json-1.0.120.tar.gz" "printf data > $out" {
    outputHashAlgo = "sha256"; outputHashMode = "flat"; outputHash = builtins.hashString "sha256" "data";
  };
  crates = drv "cargo-vendor-dir" "echo ${crate} > $out" { };
  helper = drv "helper" "echo ${python} > $out" { };
  python = drv "python3-My_Tool-1.0" "echo python > $out" {
    pname = "My_Tool"; version = "1.0"; format = "setuptools"; src = fetch "sha512";
  };
  node = drv "node-2.0" "echo ${helper} > $out" {
    pname = "@scope/node"; version = "2.0"; npmDeps = "none"; srcs = [ (fetch "sha1") (fetch "md5") ];
  };
  rust = drv "rust-3.0" "echo rust > $out" {
    pname = "rust"; version = "3.0"; cargoDeps = crates;
  };
  go = drv "go-4.0" "/bin/mkdir -p $out/bin; /bin/cat ${builtins.path { path = ./go; name = "go"; }} > $out/bin/go; /bin/chmod 755 $out/bin/go" {
    pname = "go"; version = "4.0";
  };
in [ node rust go helper ]
"#,
    )
    .unwrap();
    let doc = env.sbom(&["--scan-binaries"]);
    let text = doc.to_string();
    for part in [
        "pkg:pypi/my-tool@1.0",
        "pkg:npm/%40scope/node@2.0",
        "pkg:cargo/rust@3.0",
        "pkg:cargo/serde_json@1.0.120",
        "pkg:golang/example.org/cmd@4.0",
        "pkg:golang/golang.org/x/text@v0.3.0",
        "pkg:golang/a.org/new@v1.0.1",
        "SHA-512",
        "SHA-1",
        "MD5",
        "https://example.org/md5",
    ] {
        assert!(text.contains(part), "{part} is missing: {doc:#}");
    }
    assert_eq!(
        names(&doc["components"]),
        ["@scope/node", "My_Tool", "go", "rust"]
    );
    let built = env.sbom(&["--build-time", "--no-fetch-deps"]);
    let kept = names(&built["components"]);
    assert_eq!(kept, ["@scope/node", "My_Tool", "go", "rust"]);

    // The npm modules of a package cannot be listed, and the BSI profile says
    // so, where the crates of another are complete.
    let doc = env.sbom(&["--profile", "bsi", "--creator", "sbom@example.org"]);
    let of = |aggregate: &str| {
        let all = doc["compositions"].as_array().unwrap();
        let of = all.iter().find(|c| c["aggregate"] == aggregate);
        of.map(|c| c["dependencies"].to_string())
            .unwrap_or_default()
    };
    assert!(of("incomplete").contains("-node-2.0.drv"), "{doc:#}");
    let reasons = |c: &serde_json::Value| -> Vec<String> {
        let all = c["properties"].as_array().into_iter().flatten();
        all.filter(|p| p["name"] == "cranix:incomplete")
            .map(|p| p["value"].as_str().unwrap().to_string())
            .collect()
    };
    let mut all = doc["components"].as_array().unwrap().iter();
    let node = all.find(|c| c["name"] == "@scope/node").unwrap();
    assert_eq!(
        reasons(node),
        ["the dependencies in npmDeps are not listed"]
    );
    assert!(of("complete").contains("-rust-3.0.drv"), "{doc:#}");

    // A package without a version is no component, so that the product has
    // its modules.
    for (vendored, aggregate) in [("npmDeps", "incomplete"), ("other", "complete")] {
        let app = format!(
            r#"derivation {{ name = "app"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo app > $out" ]; {vendored} = "x"; }}"#
        );
        fs::write(env.root.join("app.nix"), app).unwrap();
        let doc = env.sbom(&["--profile", "bsi", "--creator", "sbom@example.org"]);
        let root = &doc["compositions"][0];
        assert_eq!(root["aggregate"], aggregate, "{doc:#}");
        assert_eq!(root["dependencies"][0], "root");
        let why = reasons(&doc["metadata"]["component"]);
        assert_eq!(why.len(), usize::from(aggregate == "incomplete"));
        let named = |w: &String| {
            w.starts_with("the dependencies in npmDeps of ") && w.ends_with("-app are not listed")
        };
        assert!(why.iter().all(named), "{why:?}");
    }
}

/// The modules in what the package managers of other languages downloaded
/// are parts of the package, which is complete if each has a name.
#[test]
fn vendored_dependencies_are_listed() {
    let env = Env::new("vendored");
    fs::write(
        env.root.join("app.nix"),
        r#"
let
  sys = builtins.currentSystem;
  drv = name: script: attrs: derivation ({
    inherit name; system = sys; builder = "/bin/sh"; args = [ "-c" script ];
  } // attrs);
  lock = builtins.toFile "lock" ''{ "lockfileVersion": 3, "packages": {
    "": { "name": "web" },
    "node_modules/@s/a": { "version": "1.2.3" },
    "node_modules/tool": { "version": "4.0.0", "dev": true } } }'';
  npm = drv "web-npm-deps" "/bin/mkdir $out; /bin/cat ${lock} > $out/package-lock.json" { };
  zig = drv "z-zig-deps" "/bin/mkdir -p $out/N-V-__8AAG $out/clap-0.11.0-oBajB-HnAQDPCKYzwF7rO3qDFwRcD39Q0DALlTSz5H7e" { };
  nupkg = n: drv "${n}.nupkg" "echo x > $out" { };
  unpacked = drv "Shell.15.0-2.0.8" "echo ${nupkg "Shell.15.0.2.0.8"} > $out" { pname = "Shell.15.0"; version = "2.0.8"; };
  hook = drv "nuget-package-hook" "echo hook > $out" { };
  sdk = drv "Sdk.Ref-8.0.1" "echo sdk > $out" { pname = "Sdk.Ref"; version = "8.0.1"; nativeBuildInputs = [ hook ]; };
  other = drv "other" "echo other > $out" { };
  modules = drv "modules" "/bin/mkdir $out" { };
  farm = drv "app-nuget-deps" "echo ${nupkg "A.B.1.0.0-rc.1"} ${unpacked} > $out" { };
  pkg = pname: attrs: drv "${pname}-1.0" "echo ${pname} > $out" ({ inherit pname; version = "1.0"; } // attrs);
in [
  (derivation {
    name = "web-1.0"; system = sys; builder = "/bin/sh"; __structuredAttrs = true; outputs = [ "out" ];
    args = [ "-c" ". $NIX_ATTRS_SH_FILE; echo web > \${outputs[out]}" ];
    pname = "web"; version = "1.0"; npmDeps = npm;
  })
  (pkg "two" { npmDeps = [ npm other ]; })
  (pkg "bundled" { node_modules = "${modules}/node_modules"; })
  (pkg "tooled" {
    dotnetBuildType = "Release"; buildInputs = [ sdk ];
    nativeBuildInputs = [ (pkg "tool" { dotnetBuildType = "Release"; buildInputs = [ farm ]; }) ];
  })
  (pkg "mixed" { dotnetBuildType = "Release"; buildInputs = [ farm sdk other ]; })
  (pkg "zigged" { zigDeps = zig; })
  (pkg "net" { dotnetBuildType = "Release"; buildInputs = [ farm sdk ]; })
]
"#,
    )
    .unwrap();
    // No output is there before the first call, which fetches the lists.
    let bsi = ["--profile", "bsi", "--creator", "sbom@example.org"];
    for args in [&["--build-time"][..], &bsi] {
        let doc = env.sbom(args);
        let parts = |name: &str| -> (Vec<String>, Vec<String>) {
            let mut all = doc["components"].as_array().unwrap().iter();
            let c = all.find(|c| c["name"] == name).unwrap();
            let all = |k: &str| c[k].as_array().cloned().unwrap_or_default();
            let inner = all("components");
            let inner = inner.iter().filter_map(|c| c["purl"].as_str());
            let why = all("properties");
            let why = why.iter().filter(|p| p["name"] == "cranix:incomplete");
            (
                inner.map(String::from).collect(),
                why.map(|p| p["value"].as_str().unwrap().into()).collect(),
            )
        };
        let listed = |p: &[&str]| (p.iter().map(|p| p.to_string()).collect(), vec![]);
        assert_eq!(parts("web"), listed(&["pkg:npm/%40s/a@1.2.3"]), "{args:?}");
        let net = [
            "pkg:nuget/A.B@1.0.0-rc.1",
            "pkg:nuget/Sdk.Ref@8.0.1",
            "pkg:nuget/Shell.15.0@2.0.8",
        ];
        assert_eq!(parts("net"), listed(&net));
        let some = "some of the dependencies in zigDeps are not listed";
        let why = vec![some.into(); usize::from(args == bsi)];
        let zigged = (vec!["pkg:generic/clap@0.11.0".into()], why);
        assert_eq!(parts("zigged"), zigged);
        let gap = |w: &str| vec![w.to_string(); usize::from(args == bsi)];
        let why = gap("some of the dependencies in npmDeps are not listed");
        assert_eq!(parts("two"), (vec!["pkg:npm/%40s/a@1.2.3".into()], why));
        let why = gap("the dependencies in node_modules are not listed");
        assert_eq!(parts("bundled"), (vec![], why));
        assert_eq!(parts("tooled"), listed(&["pkg:nuget/Sdk.Ref@8.0.1"]));
        let why = gap("some of the dependencies in nugetDeps are not listed");
        assert_eq!(parts("mixed"), (net.map(String::from).to_vec(), why));
    }
}

/// One download that fails does not keep the others from their lists, and
/// an installation is not built for a list.
#[test]
fn a_failed_download_leaves_the_other_lists() {
    let env = Env::new("failed");
    fs::write(
        env.root.join("app.nix"),
        r#"
let
  drv = name: script: attrs: derivation ({
    inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ];
  } // attrs);
  lock = builtins.toFile "lock" ''{ "lockfileVersion": 3, "packages": { "node_modules/a": { "version": "1" } } }'';
  pkg = pname: attrs: drv "${pname}-1.0" "echo x > $out" ({ inherit pname; version = "1.0"; } // attrs);
in [
  (pkg "bad" { npmDeps = drv "bad-deps" "exit 1" { }; })
  (pkg "good" { npmDeps = drv "good-deps" "/bin/mkdir $out; /bin/cat ${lock} > $out/package-lock.json" { }; })
  (pkg "installed" { node_modules = drv "modules" "/bin/mkdir -p $out/node_modules" { }; })
]
"#,
    )
    .unwrap();
    let doc = env.sbom(&["--build-time"]);
    let mut all = doc["components"].as_array().unwrap().iter();
    let good = all.find(|c| c["name"] == "good").unwrap();
    assert_eq!(good["components"][0]["purl"], "pkg:npm/a@1");
    let made = fs::read_dir(env.root.join("store")).unwrap().flatten();
    let made = made.filter(|e| e.file_name().to_string_lossy().ends_with("-modules"));
    assert_eq!(made.count(), 0);
}

/// A package that only arranges the outputs of another of its name anew
/// names it, however many steps lie between; one with a compiler does not.
#[test]
fn repackaged_outputs_name_their_origin() {
    let env = Env::new("repack");
    fs::write(
        env.root.join("app.nix"),
        r#"
let
  sh = name: from: extra: derivation ({ inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo ${toString from} > $out" ]; } // extra);
  kernel = config: sh "linux-6.18" [ ] { pname = "linux"; version = "6.18"; src = builtins.toFile "src" config; };
  a = kernel "a"; b = kernel "b";
  modules = sh "linux-6.18-modules" [ a (sh "stdenv-linux-no-cc" [ ] { }) ] { };
  shrunk = sh "linux-6.18-modules-shrunk" [ modules ] { };
  compiled = sh "linux-6.18-extra" [ a (sh "stdenv-linux" [ ] { }) ] { };
  both = sh "linux-6.18-both" [ a b ] { };
  extra = sh "linux-6.18-with-zfs" [ a (sh "zfs-kernel-2.4-6.18" [ a ] { }) ] { };
  file = sh "linux-6.18-with-file" [ a (builtins.toFile "x.ko" "x") ] { };
  newer = sh "linux-6.180-modules" [ a ] { };
  other = sh "zfs-6.18-modules" [ a ] { };
in sh "system-1" [ modules shrunk compiled both extra file newer other ] { }
"#,
    )
    .unwrap();
    for args in [&[][..], &["--build-time"]] {
        let doc = env.sbom(args);
        let of: std::collections::BTreeMap<&str, Option<&str>> = doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["version"].as_str().unwrap().contains('-'))
            .map(|c| {
                let all = c["properties"].as_array().unwrap();
                let p = all.iter().find(|p| p["name"] == "cranix:repackages");
                let of = p.map(|p| p["value"].as_str().unwrap().split_once("-linux").unwrap().1);
                (c["purl"].as_str().unwrap(), of)
            })
            .collect();
        let kernel = Some("-6.18.drv");
        let expected = [
            ("pkg:nix/linux@6.18-both", None),
            ("pkg:nix/linux@6.18-extra", None),
            ("pkg:nix/linux@6.18-modules", kernel),
            ("pkg:nix/linux@6.18-modules-shrunk", kernel),
            ("pkg:nix/linux@6.18-with-file", None),
            ("pkg:nix/linux@6.18-with-zfs", None),
            ("pkg:nix/linux@6.180-modules", None),
            ("pkg:nix/zfs@6.18-modules", None),
            ("pkg:nix/zfs-kernel@2.4-6.18", None),
        ];
        assert_eq!(of, expected.into(), "{args:?}");
    }
}

/// The profile of BSI TR-03183-2: what the document has, what the check
/// finds in it and in others, and that a scan sees the same components.
#[test]
fn bsi_profile() {
    let env = Env::new("bsi");
    fs::write(
        env.root.join("app.nix"),
        r#"
let
  drv = name: script: extra: meta: derivation ({
    inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ];
  } // extra) // { inherit meta; };
  mit = { license = { spdxId = "MIT"; }; homepage = "https://example.org/lib"; };
  script = drv "start" "printf '#!/bin/sh\n' > $out" { } { };
  lib = drv "lib-1.0" "/bin/mkdir $out; printf '!<arch>\n' > $out/lib.a; echo text > $out/README" {
    patches = [ (builtins.toFile "CVE-2026-1234.patch" "fix") ]; patchPhase = "x"; src = builtins.toFile "src" "";
  } mit;
in drv "app-2.0" "/bin/mkdir -p $out/bin; printf '#!/bin/sh\n${lib} ${script}\n' > $out/bin/app" { buildInputs = [ lib ]; } { }
  // { buildInputs = [ lib ]; }
"#,
    )
    .unwrap();
    let vex = env.root.join("vex.json");
    let bsi = ["--profile", "bsi", "--creator", "sbom@example.org"];
    let doc = env.sbom(&[&bsi[..], &["--write-vex", vex.to_str().unwrap()]].concat());
    let root = &doc["metadata"]["component"];
    let own = serde_json::json!({ "contact": [{ "email": "sbom@example.org" }] });
    assert_eq!(doc["metadata"]["manufacturer"], own);
    assert!(doc["metadata"]["timestamp"].is_string());
    // The script of no package belongs to the product.
    let of_root = names(&root["components"]);
    assert_eq!(of_root.len(), 2, "{root:#}");
    assert!(of_root.contains(&"app".to_string()));
    assert!(of_root.iter().any(|n| n.ends_with("-start")));
    // The product has no licence, and is the only one that lacks a field.
    assert_eq!(root["manufacturer"], own);
    let lib = &doc["components"][0];
    assert_eq!(lib["licenses"][0]["expression"], "MIT");
    assert_eq!(names(&lib["components"]), ["lib.a"]);
    let text = lib.to_string();
    for part in ["no archive", "non-executable", "\"structured\"", "SHA-512"] {
        assert_eq!(text.contains(part), part != "no archive", "{part}: {text}");
    }
    assert!(!doc.to_string().contains("resolves"));
    assert!(!root.to_string().contains("source-distribution"));
    let vex: serde_json::Value = serde_json::from_slice(&fs::read(&vex).unwrap()).unwrap();
    assert_eq!(
        vex["statements"][0]["vulnerability"]["name"],
        "CVE-2026-1234"
    );
    assert_eq!(vex["statements"][0]["status"], "fixed");

    let run = |args: &[&str], epoch: &str| {
        let out = Command::new(CRANIX)
            .env("XDG_DATA_HOME", env.root.join("data"))
            .env("NIX_CONF_DIR", env.root.join("etc"))
            .env("SOURCE_DATE_EPOCH", epoch)
            .env_remove("NIX_CONFIG")
            .arg("--store")
            .arg(env.root.join("store"))
            .args(["--option", "substituters", ""])
            .args(args)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].map(|t| String::from_utf8(t).unwrap());
        (out.status.code(), text)
    };
    let file = env.root.join("app.nix");
    let file = file.to_str().unwrap();
    let with = [
        "--option",
        "sbom-creator",
        "https://example.org",
        "sbom",
        file,
        "--profile",
        "bsi",
    ];
    let first = run(&with, "86400");
    assert_eq!(first.0, Some(0), "{first:?}");
    assert!(first.1[0].contains("1970-01-02T00:00:00Z"));
    assert_eq!(first, run(&with, "86400"));

    let check = |doc: &serde_json::Value| {
        let f = env.root.join("check.json");
        fs::write(&f, doc.to_string()).unwrap();
        run(&["sbom", "check", f.to_str().unwrap()], "0")
    };
    let (code, [out, _]) = check(&doc);
    assert_eq!(code, Some(2));
    assert_eq!(
        out,
        "app 2.0 lacks: licence\napp 2.0, 2 files lacks: licence\n"
    );
    // SPDX 3 has the same fields.
    let spdx = env.sbom(&[&bsi[..], &["--format", "spdx3"]].concat());
    let (code, [out, _]) = check(&spdx);
    assert_eq!(code, Some(2));
    assert_eq!(
        out,
        "app 2.0 lacks: licence\napp 2.0, 2 files lacks: licence\n"
    );
    let (code, [out, _]) = check(&env.sbom(&[]));
    assert_eq!(code, Some(2));
    assert!(
        out.starts_with("document lacks: creator of the SBOM, timestamp, executable files"),
        "{out}"
    );

    for (args, want) in [
        (&["sbom", file, "--profile", "bsi"][..], "sbom-creator"),
        (
            &["sbom", file, "--profile", "bsi", "--creator", "me"],
            "neither an email",
        ),
        (&["sbom", file, "--profile", "x"], "--profile takes 'bsi'"),
        (&["sbom", file, "--creator", "a@b"], "needs --profile"),
        (
            &[
                "sbom",
                file,
                "--profile",
                "bsi",
                "--creator",
                "a@b",
                "--build-time",
            ],
            "built files",
        ),
    ] {
        let (code, [_, err]) = run(args, "0");
        assert!(code != Some(0) && err.contains(want), "{args:?}: {err}");
    }
}
