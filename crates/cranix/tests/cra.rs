//! `cranix cra`: releases are kept with their evidence once every finding
//! is assessed, are scanned again for what is new, and give the drafts of
//! the notifications about an exploited vulnerability.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-cra-{name}-{}", std::process::id()));
        remove(&root);
        fs::create_dir_all(&root).unwrap();
        let env = Env { root };
        let key = env.ok(&["key", "generate-secret", "--key-name", "test-1"]);
        fs::write(env.root.join("key.sec"), key).unwrap();
        env
    }

    fn path(&self, name: &str) -> String {
        self.root.join(name).to_string_lossy().into_owned()
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let o = Command::new(CRANIX)
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .env_remove("NIX_REMOTE")
            .arg("--store")
            .arg(self.root.join("store"))
            .args(["--option", "substituters", ""])
            .args(["--option", "secret-key-files", &self.path("key.sec")])
            .args(args)
            .output()
            .unwrap();
        let text = |b| String::from_utf8(b).unwrap();
        (
            o.status.code().unwrap_or(-1),
            text(o.stdout),
            text(o.stderr),
        )
    }

    fn ok(&self, args: &[&str]) -> String {
        let (code, out, err) = self.run(args);
        assert_eq!(code, 0, "cranix {args:?} failed:\n{out}\n{err}");
        out
    }

    /// A database with these CVEs of openssl, and those known to be
    /// exploited.
    fn db(&self, cves: &[&str], exploited: &[&str]) {
        let nvd: Vec<Value> = cves
            .iter()
            .map(|id| {
                json!({ "cve": {
                    "id": id,
                    "descriptions": [{ "lang": "en", "value": format!("{id} reads too much") }],
                    "metrics": { "cvssMetricV31": [{ "cvssData": {
                        "baseScore": 9.8,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    } }] },
                    "configurations": [{ "nodes": [{ "cpeMatch": [{
                        "vulnerable": true,
                        "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "3.0.14",
                    }] }] }]
                }})
            })
            .collect();
        let kev: Vec<Value> = exploited
            .iter()
            .chain(&["CVE-1999-1"])
            .map(|id| json!({ "cveID": id, "dateAdded": "2026-10-01", "dueDate": "2026-10-20" }))
            .collect();
        let write = |f: &str, v: Value| fs::write(self.root.join(f), v.to_string()).unwrap();
        write("nvd.json", json!({ "vulnerabilities": nvd }));
        write(
            "kev.json",
            json!({ "catalogVersion": "1", "vulnerabilities": kev }),
        );
        let _ = fs::remove_dir_all(self.root.join("db"));
        let (db, nvd, kev) = (
            self.path("db"),
            self.path("nvd.json"),
            self.path("kev.json"),
        );
        self.ok(&[
            "vuln-db", "import", "--db", &db, "--nvd", &nvd, "--kev", &kev,
        ]);
    }

    fn release(&self, openssl: &str, version: &str, more: &[&str]) -> (i32, String, String) {
        let expr = format!(
            r#"let
              sh = name: text: derivation {{
                inherit name; system = builtins.currentSystem; builder = "/bin/sh";
                args = [ "-c" text ];
              }};
              dep = derivation {{
                name = "openssl-{openssl}"; system = builtins.currentSystem;
                builder = "/bin/sh"; src = "x"; args = [ "-c" "echo openssl > $out" ];
              }};
            in sh "gateway-{version}" "echo ${{dep}} > $out""#
        );
        let (kept, db) = (self.path("kept"), self.path("db"));
        let mut a = vec!["cra", "release", "--expr", &expr, "-o", &kept, "--db", &db];
        a.extend(more);
        self.run(&a)
    }

    fn watch(&self, more: &[&str]) -> (i32, String, String) {
        let (kept, db) = (self.path("kept"), self.path("db"));
        let mut a = vec!["cra", "watch", &kept, "--db", &db];
        a.extend(more);
        self.run(&a)
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.root.join(name)).unwrap()).unwrap()
    }

    fn kept(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.root.join("kept"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        remove(&self.root);
    }
}

fn remove(p: &std::path::Path) {
    let _ = Command::new("/bin/chmod")
        .args(["-R", "u+w"])
        .arg(p)
        .status();
    let _ = fs::remove_dir_all(p);
}

#[test]
fn a_release_is_kept_once_its_findings_are_assessed() {
    let env = Env::new("release");
    env.db(&["CVE-2026-1"], &[]);
    // One release was killed, and another still runs.
    let hidden = |name: &str| env.root.join("kept").join(name);
    let days_ago =
        |n: u64| std::time::SystemTime::now() - std::time::Duration::from_secs(n * 86400);
    let hiding = [
        (".release-1", 2),
        (".release-2", 2),
        (".release-3", 0),
        (".release-notes", 2),
    ];
    for (name, age) in hiding {
        fs::create_dir_all(hidden(name)).unwrap();
        fs::write(hidden(name).join("sbom.json"), "{}").unwrap();
        let dir = fs::File::open(hidden(name)).unwrap();
        dir.set_modified(days_ago(age)).unwrap();
    }
    let running = fs::File::open(hidden(".release-2")).unwrap();
    running.lock().unwrap();
    let (code, out, err) = env.release("3.0.13", "1.0", &[]);
    assert_eq!(code, 2, "{err}");
    assert!(
        out.contains("CVE-2026-1") && err.contains("nothing was released"),
        "{out}{err}"
    );
    assert_eq!(env.kept(), [".release-2", ".release-3", ".release-notes"]);
    for name in env.kept() {
        fs::remove_dir_all(hidden(&name)).unwrap();
    }

    // The assessment names the product by the identifier of the SBOM.
    let vex = json!({
        "@context": "https://openvex.dev/ns/v0.2.0", "@id": "x", "author": "a",
        "timestamp": "2026-12-30T00:00:00Z", "version": 1,
        "statements": [{
            "vulnerability": { "name": "CVE-2026-1" },
            "products": [{ "@id": "pkg:nix/openssl@3.0.13" }],
            "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
        }],
    });
    fs::write(env.root.join("vex.json"), vex.to_string()).unwrap();
    let vex = env.path("vex.json");
    let args = [
        "--vex",
        &vex,
        "--sign",
        "--source-archive",
        "--support-until",
        "2031-12-31",
    ];
    let (code, _, err) = env.release("3.0.13", "1.0", &args);
    assert_eq!(code, 0, "{err}");
    assert_eq!(env.kept(), ["gateway-1.0"]);
    let m = env.json("kept/gateway-1.0/release.json");
    let files: Vec<&str> = m["subject"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        files,
        [
            "provenance.json",
            "sbom.cdx.json",
            "scan.json",
            "sources.tar.gz",
            "vex/01.json"
        ]
    );
    let p = &m["predicate"];
    assert_eq!(p["product"], "gateway");
    assert_eq!(p["productVersion"], "1.0");
    assert_eq!(p["supportUntil"], "2031-12-31");
    assert_eq!(p["findings"], json!([]));
    assert!(
        p["outputs"][0].as_str().unwrap().ends_with("gateway-1.0"),
        "{p}"
    );

    // The assessment that was kept still counts, and the release stays.
    let (code, out, err) = env.watch(&[]);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let (code, _, err) = env.release("3.0.13", "1.0", &args);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("there already"), "{err}");
    assert_eq!(env.kept(), ["gateway-1.0", "watch.json"]);

    // The scan has the same result with an SBOM that lists the files.
    let bsi = [
        "--vex",
        &vex,
        "--profile",
        "bsi",
        "--creator",
        "a@example.org",
    ];
    let (code, _, err) = env.release("3.0.13", "1.1", &bsi);
    assert_eq!(code, 0, "{err}");
    let sbom = env.json("kept/gateway-1.1/sbom.cdx.json");
    assert!(sbom["compositions"].is_array() && sbom["metadata"]["timestamp"].is_string());
    let [old, new] = ["1.0", "1.1"].map(|v| {
        env.json(&format!("kept/gateway-{v}/release.json"))["predicate"]["components"].clone()
    });
    assert_eq!(old, new);
    fs::remove_dir_all(env.root.join("kept/gateway-1.1")).unwrap();

    let dir = env.path("kept/gateway-1.0");
    let (code, _, err) = env.run(&["cra", "verify", &dir]);
    assert_eq!(code, 1, "{err}");
    let o = Command::new(CRANIX)
        .args(["key", "convert-secret-to-public"])
        .stdin(fs::File::open(env.root.join("key.sec")).unwrap())
        .output()
        .unwrap();
    let key = String::from_utf8(o.stdout).unwrap();
    let verify = ["cra", "verify", &dir, "--public-key", key.trim()];
    assert!(env.ok(&verify).contains("signed by test-1"));
    fs::write(env.root.join("kept/gateway-1.0/scan.json"), "{}").unwrap();
    let (code, _, err) = env.run(&verify);
    assert_eq!(code, 1);
    assert!(err.contains("'scan.json' has changed"), "{err}");
    fs::write(env.root.join("kept/gateway-1.0/sbom.cdx.json"), "{}").unwrap();
    let (code, _, err) = env.watch(&[]);
    assert_eq!(code, 1);
    assert!(err.contains("has changed since the release"), "{err}");
}

#[test]
fn news_and_drafts() {
    let env = Env::new("watch");
    env.db(&[], &[]);
    let r = env.release("3.0.13", "1.0", &["--support-until", "2001-01-01"]);
    assert_eq!(r.0, 0, "{}", r.2);
    let r = env.release(
        "3.0.13",
        "1.1",
        &["--product", "Gate way", "--product-version", "1.1"],
    );
    assert_eq!(r.0, 0, "{}", r.2);
    let (code, out, _) = env.watch(&[]);
    assert_eq!((code, out.as_str()), (0, ""));

    env.db(&["CVE-2026-1"], &[]);
    let (code, out, err) = env.watch(&["--dry-run"]);
    assert_eq!(code, 2, "{err}");
    let news = env.path("news.json");
    let (code, again, err) = env.watch(&["--report", &news]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(out, again);
    assert!(
        out.starts_with("new: CVE-2026-1 critical 9.8 openssl 3.0.13"),
        "{out}"
    );
    assert!(
        out.contains("Gate way 1.1: openssl 3.0.13") && !out.contains("gateway 1.0"),
        "{out}"
    );
    assert!(
        err.contains("only exploited vulnerabilities count: gateway 1.0"),
        "{err}"
    );
    let n = env.json("news.json");
    assert_eq!(n["news"][0]["id"], "CVE-2026-1");
    assert_eq!(n["news"][0]["releases"][0]["version"], "1.1");
    assert_eq!(env.watch(&[]).0, 0);

    // It is news again once it is exploited, for those who ask only for that.
    env.db(&["CVE-2026-1"], &["CVE-2026-1"]);
    // A plan to fix it does not answer that.
    let vex = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": { "name": "CVE-2026-1" },
            "products": [{ "@id": "pkg:nix/openssl@3.0.13" }],
            "status": "affected", "action_statement": "update",
        }],
    });
    fs::write(env.root.join("plan.json"), vex.to_string()).unwrap();
    let plan = env.path("plan.json");
    let (code, out, err) = env.watch(&["--fail-on", "critical", "--vex", &plan]);
    assert_eq!(code, 2, "{err}");
    assert!(
        out.starts_with("now known to be exploited: CVE-2026-1"),
        "{out}"
    );
    assert_eq!(env.watch(&["--fail-on", "exploited", "--vex", &plan]).0, 0);

    std::thread::sleep(std::time::Duration::from_millis(1100));
    let r = env.release(
        "3.0.14",
        "1.2",
        &["--product", "Gate way", "--product-version", "1.2"],
    );
    assert_eq!(r.0, 0, "{}", r.2);
    let (kept, db) = (env.path("kept"), env.path("db"));
    let mut args = vec!["cra", "report", "cve-2026-1", &kept, "--db", &db];
    let text = env.ok(&args);
    for want in [
        "first noted the exploitation",
        "the first later release without the finding; check it",
        "The scan does not find it in Gate way 1.2",
        "No release of gateway that was kept after the affected ones is without it.",
        "CVE-2026-1 reads too much",
        "critical (CVSS 9.8)",
        "exploited since 2026-10-01",
        "**affected** (openssl 3.0.13)",
        "not found by the scan",
    ] {
        assert!(text.contains(want), "{want}\n{text}");
    }
    args.extend([
        "--json",
        "--aware",
        "2026-10-01T10:00:00+02:00",
        "--fix-available",
        "2026-10-02",
    ]);
    let v: Value = serde_json::from_str(&env.ok(&args)).unwrap();
    assert_eq!(
        v["deadlines"],
        json!({
            "earlyWarning": "2026-10-02T08:00:00Z",
            "notification": "2026-10-04T08:00:00Z",
            "finalReport": "2026-10-16T00:00:00Z",
        })
    );
    let status: Vec<&Value> = v["releases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["status"])
        .collect();
    assert_eq!(status, ["affected", "affected", "not_found"]);

    let unknown = env.ok(&["cra", "report", "CVE-2026-9", &kept, "--db", &db]);
    assert!(
        unknown.contains("[TO FILL IN: affected products"),
        "{unknown}"
    );

    args.extend(["--aware", "yesterday"]);
    assert!(env.run(&args).2.contains("is no time"));
    let (code, _, err) = env.run(&["cra", "watch", &kept, "--db", &env.path("none")]);
    assert_eq!(code, 3, "{err}");
}

#[test]
fn the_kept_evidence_counts_later() {
    let env = Env::new("evidence");
    env.db(&["CVE-2026-1"], &[]);
    let record = json!({
        "dataType": "CVE_RECORD", "cveMetadata": { "cveId": "CVE-2026-1" },
        "containers": { "cna": { "affected": [{ "programFiles": ["ssl/off.c"] }] } },
    });
    fs::write(env.root.join("cves.json"), record.to_string()).unwrap();
    let (db, nvd) = (env.path("db"), env.path("nvd.json"));
    let (kev, cves) = (env.path("kev.json"), env.path("cves.json"));
    env.ok(&[
        "vuln-db",
        "import",
        "--db",
        &db,
        "--kev",
        &kev,
        "--nvd",
        &nvd,
        "--cve-list",
        &cves,
    ]);
    let r = env.release("3.0.13", "1.0", &["--fail-on", "exploited"]);
    assert_eq!(r.0, 0, "{}", r.2);
    let m = env.json("kept/gateway-1.0/release.json");
    assert_eq!(m["predicate"]["findings"][0]["id"], "CVE-2026-1");
    let sbom = env.json("kept/gateway-1.0/sbom.cdx.json");
    let parts = sbom["components"].as_array().unwrap();
    let dep = parts.iter().find(|c| c["name"] == "openssl").unwrap();
    let statement = json!({
        "predicateType": "https://cranix.cc/compiled-sources/v1",
        "predicate": {
            "version": 1, "evidence": "opened-files", "derivation": dep["bom-ref"], "outputs": {},
            "compiled": [{ "path": "openssl/ssl/on.c" }], "readByOthers": [],
            "notCompiled": ["openssl/ssl/off.c"],
        }
    });
    fs::write(env.root.join("sources.json"), statement.to_string()).unwrap();
    let sources = env.path("sources.json");
    let r = env.release("3.0.13", "1.1", &["--sources", &sources]);
    assert_eq!(r.0, 0, "{}{}", r.1, r.2);
    assert!(r.2.contains("0 open findings, 1 dismissed"), "{}", r.2);
    fs::remove_file(&sources).unwrap();
    let vex = env.json("kept/gateway-1.1/not-compiled.vex.json");
    assert_eq!(vex["statements"].as_array().unwrap().len(), 1);

    // A package without a version takes the one that is given.
    let expr = r#"derivation {
      name = "tool"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo > $out" ];
    }"#;
    let other = env.path("other");
    env.ok(&[
        "cra",
        "release",
        "--expr",
        expr,
        "-o",
        &other,
        "--db",
        &db,
        "--product",
        "tool",
        "--product-version",
        "1.4",
    ]);
    let m = env.json("other/tool-1.4/release.json");
    assert!(
        m["predicate"]["outputs"][0]
            .as_str()
            .unwrap()
            .ends_with("-tool")
    );

    // It was known at the first release, and no code of the second has it.
    let (code, out, err) = env.watch(&[]);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let kept = env.path("kept");
    let v = env.ok(&["cra", "report", "CVE-2026-1", &kept, "--db", &db, "--json"]);
    let v: Value = serde_json::from_str(&v).unwrap();
    assert_eq!(v["releases"][0]["status"], "affected");
    assert_eq!(v["releases"][1]["status"], "not_affected");
    let why = v["releases"][1]["reason"].as_str().unwrap();
    assert!(why.contains("no compiler read openssl/ssl/off.c"), "{why}");
}

/// A draft tells that the scan took a component for something else.
#[test]
fn another_product_is_named() {
    let env = Env::new("other");
    env.db(&["CVE-2026-1"], &[]);
    let expr = r#"let
      sh = attrs: text: derivation ({ system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" text ]; } // attrs);
      real = sh { name = "openssl-3.0.20"; pname = "openssl"; version = "3.0.20"; } "echo openssl > $out";
      conf = sh { name = "openssl-3"; } "echo ${real} > $out";
    in sh { name = "gateway-1.0"; } "echo ${conf} > $out""#;
    let (kept, db) = (env.path("kept"), env.path("db"));
    let (code, _, err) = env.run(&["cra", "release", "--expr", expr, "-o", &kept, "--db", &db]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("1 about other products"), "{err}");
    let draft = env.ok(&["cra", "report", "CVE-2026-1", &kept, "--db", &db]);
    let want = "not affected: the scan took it for another product than openssl 3 (generated, and named after openssl 3.0.20); check it";
    assert!(draft.contains(want), "{draft}");
}

#[test]
fn shipped_files_lead_to_their_release() {
    let env = Env::new("artifact");
    env.db(&[], &[]);
    // The helper functions and the package are those of `Env::release`.
    let image = |name: &str, of: &str| {
        let text = format!(
            r#"let
              sh = name: text: derivation {{
                inherit name; system = builtins.currentSystem; builder = "/bin/sh";
                args = [ "-c" text ];
              }};
              dep = derivation {{
                name = "openssl-3.0.14"; system = builtins.currentSystem;
                builder = "/bin/sh"; src = "x"; args = [ "-c" "echo openssl > $out" ];
              }};
              gateway = sh "gateway-1.0" "echo ${{dep}} > $out";
              uboot = derivation {{
                name = "uboot-board-2026.10"; system = builtins.currentSystem;
                builder = "/bin/sh"; src = "x"; args = [ "-c" "echo boot > $out" ];
              }};
            in {of}"#
        );
        fs::write(env.root.join(name), text).unwrap();
        env.path(name)
    };
    let disk = image(
        "disk.nix",
        r#"sh "disk.raw" "echo ${gateway} ${uboot} > $out""#,
    );
    let uboot = image("uboot.nix", "uboot");
    let other = image("other.nix", r#"sh "other.raw" "echo ${uboot} > $out""#);
    fs::write(env.root.join("manual.pdf"), "read me").unwrap();
    let manual = env.path("manual.pdf");

    let (code, _, err) = env.release("3.0.14", "1.0", &["--artifact", &other]);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("is not built from what is released"), "{err}");
    assert!(env.kept().is_empty());

    let files = ["--sign", "--artifact", &disk, "--artifact", &manual];
    let (code, _, err) = env.release("3.0.14", "1.0", &files);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("takes in uboot-board 2026.10"), "{err}");
    let p = env.json("kept/gateway-1.0/release.json")["predicate"].clone();
    assert_eq!(p["artifacts"][0]["name"], "disk.raw");
    assert_eq!(p["artifacts"][0]["builtFromRelease"], true);
    assert_eq!(p["artifacts"][1]["name"], "manual.pdf");
    assert_eq!(p["artifacts"][1]["size"], 7);
    assert_eq!(p["artifacts"][1]["builtFromRelease"], Value::Null);

    // The part that the package does not refer to becomes a component, and
    // its build is recorded.
    let more = [
        &files[..],
        &["--product", "box", "--part", &uboot, "--source-archive"],
    ]
    .concat();
    let (code, _, err) = env.release("3.0.14", "1.0", &more);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("takes in uboot"), "{err}");
    let dir = env.root.join("kept/box-1.0");
    assert!(dir.join("parts/01.provenance.json").exists());
    assert!(dir.join("parts/01.sources.tar.gz").exists());
    let sbom = env.json("kept/box-1.0/sbom.cdx.json");
    let root = &sbom["metadata"]["component"]["bom-ref"];
    let of = |r: &Value| {
        let all = sbom["dependencies"].as_array().unwrap();
        all.iter().find(|d| d["ref"] == *r).unwrap()["dependsOn"].clone()
    };
    let on = of(root).to_string();
    assert!(on.contains("uboot-board") && on.contains("openssl"), "{on}");

    // From the file back to the releases.
    let built = p["artifacts"][0]["derivation"].as_str().unwrap();
    assert!(built.ends_with("-disk.raw.drv"), "{built}");
    let out = env.ok(&["build", "-f", &disk, "--no-link", "--print-out-paths"]);
    // The store directory is /nix/store below the store's root on Linux.
    let real = match std::path::Path::new(out.trim()).exists() {
        true => out.trim().to_string(),
        false => format!("{}{}", env.path("store"), out.trim()),
    };
    let kept = env.path("kept");
    let found = env.ok(&["cra", "find", &real, &kept]);
    assert_eq!(found.lines().count(), 2, "{found}");
    assert!(found.contains("gateway 1.0: disk.raw"), "{found}");
    let (code, _, err) = env.run(&["cra", "find", &disk, &kept]);
    assert_eq!(code, 1);
    assert!(err.contains("no release in"), "{err}");

    let o = Command::new(CRANIX)
        .args(["key", "convert-secret-to-public"])
        .stdin(fs::File::open(env.root.join("key.sec")).unwrap())
        .output()
        .unwrap();
    let key = String::from_utf8(o.stdout).unwrap();
    let dir = env.path("kept/gateway-1.0");
    let verify = ["cra", "verify", &dir, "--public-key", key.trim()];
    env.ok(&[&verify[..], &["--artifact", &real]].concat());
    let (code, _, err) = env.run(&[&verify[..], &["--artifact", &disk]].concat());
    assert_eq!(code, 1);
    assert!(err.contains("is no file of this release"), "{err}");
}

#[test]
fn what_changed_between_releases() {
    let env = Env::new("diff");
    env.db(&[], &[]);
    let statement = |id: &str, text: &str| {
        let file = format!("{id}-{text}.json");
        let vex = json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": id },
                "products": ["pkg:nix/openssl"],
                "status": "not_affected", "justification": text,
            }],
        });
        fs::write(env.root.join(&file), vex.to_string()).unwrap();
        env.path(&file)
    };
    let [one, other] = ["unused", "mitigated"].map(|t| statement("CVE-2026-2", t));
    let all = statement("CVE-2026-1", "unused");
    for (openssl, version, more) in [
        ("3.0.13", "1.0", &["--vex", &one][..]),
        ("3.0.14", "1.1", &[]),
        ("3.0.13", "1.2", &["--vex", &all, "--vex", &other]),
    ] {
        let r = env.release(openssl, version, more);
        assert_eq!(r.0, 0, "{}", r.2);
    }
    env.db(&["CVE-2026-1", "CVE-2026-2", "CVE-2026-3"], &["CVE-2026-3"]);
    let db = env.path("db");
    let dir = |v: &str| env.path(&format!("kept/gateway-{v}"));
    let diff = |old: &str, new: &str, more: &[&str]| {
        let (old, new) = (dir(old), dir(new));
        env.run(&[&["cra", "diff", &old, &new, "--db", &db], more].concat())
    };
    let json = |old: &str, new: &str| -> Value {
        let (code, out, err) = diff(old, new, &["--json"]);
        assert_eq!(code, 0, "{err}");
        serde_json::from_str(&out).unwrap()
    };
    let ids = |v: &Value| -> Vec<String> {
        let of = v.as_array().unwrap().iter();
        of.map(|e| e["id"].as_str().unwrap().to_string()).collect()
    };

    // The exploited one is first.
    let d = json("1.0", "1.1");
    assert_eq!(ids(&d["gone"]), ["CVE-2026-3", "CVE-2026-1"]);
    assert_eq!(d["gone"][0]["gone"]["reason"], "new_version");
    assert_eq!(d["gone"][0]["gone"]["fixed"], true);
    assert_eq!(d["added"], json!([]));
    assert_eq!(d["components"][0]["change"], "upgraded");
    assert_eq!(d["components"].as_array().unwrap().len(), 1, "{d}");
    assert_eq!(d["components"][0]["generated"], false);

    // An assessment fixes nothing.
    let d = json("1.0", "1.2");
    assert_eq!(ids(&d["gone"]), ["CVE-2026-1"]);
    assert_eq!(d["gone"][0]["gone"]["reason"], "assessment");
    assert_eq!(d["gone"][0]["gone"]["fixed"], false);
    assert_eq!(d["openInBoth"], 1);
    assert_eq!(ids(&d["reassessed"]), ["CVE-2026-2"]);
    assert_eq!(d["reassessed"][0]["new"]["justification"], "mitigated");
    assert_eq!(d["components"], json!([]));

    // Back to the vulnerable version.
    let (code, out, err) = diff("1.1", "1.0", &["--fail-on", "exploited"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("0 vulnerabilities fixed"), "{err}");
    assert!(out.contains("# gateway 1.1 to 1.0"), "{out}");
    assert!(out.contains("3.0.14 → 3.0.13 (older)"), "{out}");
    assert!(out.contains("known to be exploited**) in openssl"), "{out}");
    let (code, _, err) = diff("1.0", "1.1", &["--fail-on", "any"]);
    assert_eq!(code, 0, "{err}");
}

#[test]
fn records_give_the_times_of_the_drafts() {
    let env = Env::new("record");
    env.db(&[], &[]);
    for (openssl, version) in [("3.0.13", "1.0"), ("3.0.14", "1.1")] {
        let r = env.release(openssl, version, &[]);
        assert_eq!(r.0, 0, "{}", r.2);
    }
    env.db(&["CVE-2026-1"], &["CVE-2026-1"]);
    let (kept, db) = (env.path("kept"), env.path("db"));
    let record = |id: &str, event: &[&str]| {
        env.run(&[&["cra", "record", id, &kept, "--db", &db], event].concat())
    };
    for (event, why) in [
        (
            &["decided", "--notify", "yes", "--by", "A"][..],
            "needs --reason",
        ),
        (&["aware", "--reference", "1"], "takes no --reference"),
        (&["aware", "--at", "2999-01-01"], "in the future"),
        (&["noticed"], "unknown event"),
    ] {
        let (code, _, err) = record("CVE-2026-1", event);
        assert!(code == 1 && err.contains(why), "{err}");
    }
    let (code, _, err) = record("CVE-2026-9", &["aware"]);
    assert!(code == 1 && err.contains("with --release"), "{err}");

    fs::write(env.root.join("warning.pdf"), "x").unwrap();
    let pdf = env.path("warning.pdf");
    let decided = [
        "decided",
        "--notify",
        "yes",
        "--by",
        "A",
        "--reason",
        "it | listens",
    ];
    let submitted = [
        "submitted",
        "--notification",
        "early-warning",
        "--reference",
        "R-1",
        "--file",
        &pdf,
    ];
    for event in [
        &["aware", "--at", "2026-10-02"][..],
        &[
            "aware",
            "--at",
            "2026-10-01T12:00Z",
            "--note",
            "a mail came first",
        ],
        &decided,
        &submitted,
        &["fix-available", "--at", "2026-10-05"],
    ] {
        let (code, out, err) = record("CVE-2026-1", event);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("about gateway 1.0\n"), "{out}");
    }
    let report = |more: &[&str]| {
        env.run(&[&["cra", "report", "cve-2026-1", &kept, "--db", &db], more].concat())
    };
    let (code, out, err) = report(&["--json"]);
    assert_eq!(code, 0, "{err}");
    let j: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(j["aware"], "2026-10-01T12:00:00Z");
    assert_eq!(j["awareGuessed"], false);
    assert_eq!(j["fixAvailable"], "2026-10-05T00:00:00Z");
    assert_eq!(j["records"].as_array().unwrap().len(), 5);
    assert_eq!(j["records"][3]["files"][0]["name"], "warning.pdf");
    let digest = &j["releases"][0]["manifestSha256"];
    assert_eq!(j["records"][0]["releases"][0]["digest"]["sha256"], *digest);
    let (_, out, err) = report(&["--aware", "2026-10-03"]);
    assert!(err.contains("another time than the record"), "{err}");
    assert!(
        out.contains("A decided that a notification is due: it \\| listens"),
        "{out}"
    );

    let o = Command::new(CRANIX)
        .args(["key", "convert-secret-to-public"])
        .stdin(fs::File::open(env.root.join("key.sec")).unwrap())
        .output()
        .unwrap();
    let key = String::from_utf8(o.stdout).unwrap();
    let verify = ["cra", "verify", &kept, "--public-key", key.trim()];
    let out = env.ok(&verify);
    assert!(
        out.contains("5 records") && out.contains("signed by test-1"),
        "{out}"
    );
    assert_eq!(env.run(&verify[..3]).0, 1);
    let (code, _, err) = env.run(&[&verify[..], &["--artifact", &pdf]].concat());
    assert!(code == 1 && err.contains("is no file of these"), "{err}");
    let sbom = env.root.join("kept/gateway-1.0/sbom.cdx.json");
    let was = fs::read(&sbom).unwrap();
    fs::write(&sbom, "{}").unwrap();
    let (code, _, err) = env.run(&verify);
    assert!(
        code == 1 && err.contains("gateway-1.0: 'sbom.cdx.json' has changed"),
        "{err}"
    );
    fs::write(&sbom, was).unwrap();
    env.ok(&verify);
    // Somebody else adds a release with a file of theirs.
    let (kept, pdf) = (env.root.join("kept"), env.path("warning.pdf"));
    fs::create_dir(kept.join("evil-1")).unwrap();
    let mut evil = env.json("kept/gateway-1.0/release.json");
    let size = fs::metadata(&pdf).unwrap().len();
    let sum = |algo: &str| env.ok(&["hash", "file", "--type", algo, "--base16", &pdf]);
    evil["predicate"]["artifacts"] = json!([{
        "name": "x", "size": size, "sha256": sum("sha256").trim(), "sha512": sum("sha512").trim(),
    }]);
    fs::write(kept.join("evil-1/release.json"), evil.to_string()).unwrap();
    let (code, _, err) = env.run(&[&verify[..], &["--artifact", &pdf]].concat());
    assert!(code == 1 && err.contains("it is not signed"), "{err}");
    // Beside a signed one with the file it gets a warning.
    let more = ["--sign", "--artifact", &pdf];
    let (code, _, err) = env.release("3.0.14", "3.0", &more);
    assert_eq!(code, 0, "{err}");
    let (code, out, err) = env.run(&[&verify[..], &["--artifact", &pdf]].concat());
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("is a file of gateway 3.0"), "{out}");
    assert!(err.contains("warning: evil-1, which has"), "{err}");
    fs::remove_dir_all(kept.join("gateway-3.0")).unwrap();
    fs::remove_dir_all(kept.join("evil-1")).unwrap();
    // The directory of the records is no release.
    assert!(!env.watch(&[]).2.contains("records'"));

    fs::remove_dir_all(env.root.join("kept/gateway-1.0")).unwrap();
    let (code, _, err) = env.run(&verify);
    assert!(code == 1 && err.contains("is gone or has changed"), "{err}");
    fs::remove_file(env.root.join("kept/records/0002.dsse.json")).unwrap();
    let (code, _, err) = report(&[]);
    assert!(code == 1 && err.contains("record 2 is missing"), "{err}");
}

#[test]
fn advisories_for_users() {
    let env = Env::new("advisory");
    env.db(&[], &[]);
    fs::write(env.root.join("disk.raw"), "x").unwrap();
    let disk = env.path("disk.raw");
    let release = |openssl: &str, version: &str, more: &[&str]| {
        let r = env.release(openssl, version, more);
        assert_eq!(r.0, 0, "{}", r.2);
    };
    release("3.0.13", "1.0", &["--artifact", &disk]);
    env.db(&["CVE-2026-0001", "CVE-2026-0002"], &["CVE-2026-0001"]);
    let (kept, db) = (env.path("kept"), env.path("db"));
    let publisher = json!({
        "name": "Example", "namespace": "https://example.org",
        "contact_details": "security@example.org",
    });
    fs::write(env.root.join("publisher.json"), publisher.to_string()).unwrap();
    let publisher = env.path("publisher.json");
    let advisory = |out: &str, more: &[&str]| {
        let out = env.path(out);
        let base = [
            "cra",
            "advisory",
            "cve-2026-0001",
            "CVE-2026-0002",
            &kept,
            "--db",
            &db,
            "-o",
            &out,
        ];
        env.run(&[&base[..], more].concat())
    };
    let given = ["--publisher", &publisher];
    // The second one cannot be reached.
    let vex = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": { "name": "CVE-2026-0002" },
            "products": ["pkg:nix/openssl"],
            "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path",
        }],
    });
    fs::write(env.root.join("vex.json"), vex.to_string()).unwrap();
    let vex = env.path("vex.json");
    let given = [&given[..], &["--vex", &vex]].concat();
    let (code, _, err) = advisory("draft.json", &given);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("nobody assessed CVE-2026-0001 in gateway 1.0"),
        "{err}"
    );
    let (code, _, err) = advisory("no.json", &[&given[..], &["--final"]].concat());
    assert!(code == 1 && err.contains("/document/notes/0/text"), "{err}");
    assert!(!env.root.join("no.json").exists());

    let mut d = env.json("draft.json");
    assert_eq!(d["document"]["tracking"]["status"], "draft");
    assert_eq!(d["document"]["tracking"]["version"], "0.1.0");
    assert_eq!(d["document"]["tracking"]["id"], "CVE-2026-0001");
    let product = &d["product_tree"]["branches"][0]["branches"][0]["branches"][0]["product"];
    let helper = &product["product_identification_helper"];
    assert_eq!(helper["purl"], "pkg:nix/gateway@1.0");
    assert_eq!(helper["hashes"][1]["filename"], "disk.raw");
    let one = &d["vulnerabilities"][0];
    assert_eq!(
        one["product_status"],
        json!({ "known_affected": ["gateway-1.0"] })
    );
    assert_eq!(one["remediations"][0]["category"], "mitigation");
    assert_eq!(one["threats"][0]["category"], "exploit_status");
    assert_eq!(one["scores"][0]["cvss_v3"]["baseSeverity"], "CRITICAL");
    let two = &d["vulnerabilities"][1];
    assert_eq!(
        two["product_status"],
        json!({ "known_not_affected": ["gateway-1.0"] })
    );
    assert_eq!(
        two["flags"][0]["label"],
        "vulnerable_code_not_in_execute_path"
    );

    // A person writes the texts, and the first version is published.
    d["document"]["notes"][0]["text"] = "Update soon.".into();
    d["vulnerabilities"][0]["remediations"][0]["details"] = "Close port 443.".into();
    fs::write(env.root.join("draft.json"), d.to_string()).unwrap();
    let draft = env.path("draft.json");
    let (code, _, err) = advisory("one.json", &["--revise", &draft, "--final", "--vex", &vex]);
    assert_eq!(code, 0, "{err}");
    let d = env.json("one.json");
    assert_eq!(d["document"]["tracking"]["version"], "1.0.0");
    assert_eq!(d["document"]["publisher"]["category"], "vendor");
    assert_eq!(d["document"]["notes"][0]["text"], "Update soon.");
    assert_eq!(
        d["vulnerabilities"][0]["remediations"][0]["details"],
        "Close port 443."
    );

    // A release with the fix makes a new version of it.
    release("3.0.14", "1.1", &[]);
    let one = env.path("one.json");
    let (code, _, err) = advisory("next.json", &["--revise", &one, "--vex", &vex]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        env.json("next.json")["document"]["tracking"]["version"],
        "2.0.0-draft"
    );
    let more = [
        "--revise",
        &one,
        "--vex",
        &vex,
        "--final",
        "--summary",
        "There is a fix.",
    ];
    let (code, _, err) = advisory("two.json", &more);
    assert_eq!(code, 0, "{err}");
    let d = env.json("two.json");
    let history = d["document"]["tracking"]["revision_history"]
        .as_array()
        .unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[1]["number"], "2.0.0");
    let v = &d["vulnerabilities"][0];
    assert_eq!(v["product_status"]["fixed"], json!(["gateway-1.1"]));
    let fixes: Vec<&str> = v["remediations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["details"].as_str().unwrap())
        .collect();
    assert_eq!(fixes, ["Close port 443.", "Update to gateway 1.1."]);

    let only = [
        "cra",
        "advisory",
        "CVE-2026-0001",
        &kept,
        "--db",
        &db,
        "--revise",
        &one,
    ];
    let (code, _, err) = env.run(&only);
    assert!(
        code == 1 && err.contains("also about CVE-2026-0002"),
        "{err}"
    );
    let (code, _, err) = env.run(&[
        "cra",
        "advisory",
        "CVE-2020-0001",
        &kept,
        "--db",
        &db,
        "--publisher",
        &publisher,
    ]);
    assert!(
        code == 1 && err.contains("in none of the releases"),
        "{err}"
    );

    // What a person adds stays, and what the releases say counts.
    let mut edited = env.json("two.json");
    let v = &mut edited["vulnerabilities"][0];
    let fix = json!({
        "category": "vendor_fix", "url": "https://example.org/update",
        "details": "Ask for the update.", "group_ids": ["g"],
    });
    let fixes = v["remediations"].as_array_mut().unwrap();
    fixes.push(fix);
    let ours = fixes
        .iter_mut()
        .find(|r| r["category"] == "vendor_fix")
        .unwrap();
    ours["details"] = "Update to gateway 1.1 and replace all keys.".into();
    v["threats"].as_array_mut().unwrap().push(json!({
        "category": "target_set", "details": "Gateways.", "product_ids": ["gone-1.0"],
    }));
    v["product_status"] = json!({ "known_affected": ["gateway-1.0", "gateway-1.1"] });
    v["scores"][0]["cvss_v3"]["environmentalScore"] = 9.8.into();
    edited["product_tree"]["product_groups"] =
        json!([{ "group_id": "g", "product_ids": ["gateway-1.0", "gateway-1.1"] }]);
    edited["vulnerabilities"][1]["threats"] = json!([{
        "category": "impact", "details": "Nothing calls it.", "group_ids": ["g"],
    }]);
    edited["document"]["tracking"]["revision_history"][0]["date"] =
        "2026-12-01T00:00:00.123Z".into();
    fs::write(env.root.join("edited.json"), edited.to_string()).unwrap();
    let edited_file = env.path("edited.json");
    let (code, _, err) = advisory("three.json", &["--revise", &edited_file, "--vex", &vex]);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("CVE-2026-0001 in gateway-1.1 was known_affected and is now fixed"),
        "{err}"
    );
    let d = env.json("three.json");
    let v = &d["vulnerabilities"][0];
    let fixes = v["remediations"].as_array().unwrap();
    let details: Vec<&str> = fixes
        .iter()
        .map(|r| r["details"].as_str().unwrap())
        .collect();
    assert_eq!(
        details,
        [
            "Close port 443.",
            "Update to gateway 1.1 and replace all keys.",
            "Ask for the update."
        ]
    );
    assert_eq!(fixes[2]["product_ids"], json!(["gateway-1.0"]));
    assert!(!v.to_string().contains("gone-1.0"), "{v}");
    assert_eq!(v["scores"][0]["cvss_v3"]["environmentalScore"], 9.8);
    assert_eq!(v["product_status"]["fixed"], json!(["gateway-1.1"]));
    assert_eq!(d["product_tree"]["product_groups"][0]["group_id"], "g");
    let threat = &d["vulnerabilities"][1]["threats"][0];
    assert_eq!(threat["details"], "Nothing calls it.");

    // A release that was made again has a new date, and its text is not one
    // that a person wrote.
    let mut again = env.json("two.json");
    let fixes = &mut again["vulnerabilities"][0]["remediations"];
    for r in fixes.as_array_mut().unwrap() {
        r["date"] = "2026-01-01T00:00:00Z".into();
    }
    fs::write(env.root.join("again.json"), again.to_string()).unwrap();
    let again = env.path("again.json");
    let (code, _, err) = advisory("six.json", &["--revise", &again, "--vex", &vex]);
    assert_eq!(code, 0, "{err}");
    let (two, six) = (env.json("two.json"), env.json("six.json"));
    let fixes = |d: &Value| {
        let all = d["vulnerabilities"][0]["remediations"].as_array().unwrap();
        let ours = |r: &&Value| r["details"] == "Update to gateway 1.1.";
        all.iter().filter(ours).cloned().collect::<Vec<_>>()
    };
    assert_eq!(fixes(&six), fixes(&two));

    // A reason in words replaces the flag of the earlier one.
    let words = fs::read_to_string(&vex).unwrap();
    let words = words.replace("vulnerable_code_not_in_execute_path", "It is switched off.");
    fs::write(env.root.join("words.json"), words).unwrap();
    let words = env.path("words.json");
    let (code, _, err) = advisory("five.json", &["--revise", &one, "--vex", &words]);
    assert_eq!(code, 0, "{err}");
    let v = &env.json("five.json")["vulnerabilities"][1];
    assert_eq!(v["flags"], Value::Null, "{v}");
    assert_eq!(v["threats"][0]["details"], "It is switched off.");

    edited["document"]["tracking"]["revision_history"][0]["date"] = "yesterday".into();
    fs::write(env.root.join("edited.json"), edited.to_string()).unwrap();
    let (code, _, err) = advisory("no.json", &["--revise", &edited_file, "--vex", &vex]);
    assert!(
        code == 1 && err.contains("the revision of 'yesterday'"),
        "{err}"
    );

    // A person's `affected` counts more than the version.
    let vex = json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "statements": [{
            "vulnerability": { "name": "CVE-2026-0001" },
            "products": ["pkg:nix/openssl@3.0.14"], "status": "affected",
        }],
    });
    fs::write(env.root.join("still.json"), vex.to_string()).unwrap();
    let still = env.path("still.json");
    let (code, _, err) = advisory("four.json", &["--publisher", &publisher, "--vex", &still]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        env.json("four.json")["vulnerabilities"][0]["product_status"],
        json!({ "known_affected": ["gateway-1.0", "gateway-1.1"] })
    );

    // `tests/csaf/run.sh` has them checked by the validator of the standard.
    if let Ok(dir) = std::env::var("CRANIX_KEEP_CSAF") {
        for f in ["draft", "one", "next", "two", "three", "four", "five"] {
            let name = format!("{f}.json");
            fs::copy(env.root.join(&name), std::path::Path::new(&dir).join(&name)).unwrap();
        }
    }
}

#[test]
fn advisories_of_suppliers_assess() {
    let env = Env::new("supplier");
    env.db(&["CVE-2026-1", "CVE-2026-2"], &[]);
    let product = |id: &str, purl: Value| json!({ "name": id, "product_id": id, "product_identification_helper": purl });
    let csaf = |status: &str, tree: Value| {
        let doc = json!({
            "document": {
                "category": "csaf_vex", "csaf_version": "2.0",
                "publisher": { "name": "OpenSSL" },
                "tracking": { "status": status, "current_release_date": "2026-12-30T00:00:00Z" },
            },
            "product_tree": tree,
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-1",
                    "product_status": { "known_not_affected": ["a"] },
                    "flags": [{ "label": "vulnerable_code_not_present", "group_ids": ["g"] }],
                },
                {
                    "cve": "CVE-2026-2",
                    "product_status": { "known_affected": ["a"], "known_not_affected": ["b"] },
                },
            ],
        });
        fs::write(env.root.join("csaf.json"), doc.to_string()).unwrap();
    };
    let tree = json!({
        "full_product_names": [
            product("a", json!({ "purl": "pkg:nix/openssl@3.0.13" })),
            product("b", json!({ "purl": "pkg:nix/openssl@3.0.99" })),
        ],
        "product_groups": [{ "group_id": "g", "product_ids": ["a", "b"] }],
    });
    csaf("final", tree.clone());
    let vex = env.path("csaf.json");
    let (code, out, err) = env.release("3.0.13", "1.0", &["--vex", &vex]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("1 open findings"), "{out}{err}");
    let m = env.json("kept/gateway-1.0/release.json");
    let findings = &m["predicate"]["findings"];
    assert_eq!(findings[0]["id"], "CVE-2026-2");
    assert_eq!(findings[0]["status"], "affected");

    // The version can be that of the branch, and a range has none.
    let branch = |category: &str, name: &str| {
        let of = product("a", json!({ "purl": "pkg:nix/openssl" }));
        json!({ "branches": [{ "category": category, "name": name, "product": of }] })
    };
    for (category, name, open) in [
        ("product_version", "3.0.13", 1),
        ("product_version", "3.0.1", 2),
        ("product_name", "openssl", 1),
    ] {
        csaf("final", branch(category, name));
        let version = format!("1.{category}{name}");
        let (code, _, err) = env.release(
            "3.0.13",
            &version,
            &["--vex", &vex, "--fail-on", "exploited"],
        );
        assert_eq!(code, 0, "{err}");
        assert!(
            err.contains(&format!("{open} open findings")),
            "{category} {name}: {err}"
        );
    }
    csaf("final", branch("product_version_range", "<=3.0.13"));
    let (code, _, err) = env.release("3.0.13", "1.1", &["--vex", &vex]);
    assert!(
        code == 1 && err.contains("package URL for a version"),
        "{err}"
    );

    csaf("draft", tree);
    let (code, _, err) = env.release("3.0.13", "1.1", &["--vex", &vex]);
    assert!(code == 1 && err.contains("is a draft"), "{err}");
    csaf(
        "final",
        json!({ "full_product_names": [product("a", json!({}))] }),
    );
    let (code, _, err) = env.release("3.0.13", "1.1", &["--vex", &vex]);
    assert!(code == 1 && err.contains("has a package URL"), "{err}");
}
