//! `vuln-db import` and `vuln-scan` with a small fixture database: matching
//! by ecosystem and by CPE product, one finding per product, OpenVEX
//! assessments, severity thresholds, reports and exit codes.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::json;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir().join(format!("cranix-vuln-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("osv")).unwrap();
        let env = Env { root };
        env.fixtures();
        env
    }

    fn path(&self, p: &str) -> String {
        self.root.join(p).to_string_lossy().into_owned()
    }

    fn write(&self, p: &str, v: &serde_json::Value) {
        fs::write(self.root.join(p), v.to_string()).unwrap();
    }

    fn fixtures(&self) {
        self.write(
            "osv/GHSA-1.json",
            &json!({
                "id": "GHSA-aaaa", "aliases": ["CVE-2024-0001"], "summary": "requests leaks headers",
                "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" }],
                "affected": [{ "package": { "ecosystem": "PyPI", "name": "Requests" }, "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }, { "fixed": "2.31.0" }] }] }]
            }),
        );
        self.write(
            "osv/RUSTSEC-1.json",
            &json!({
                "id": "RUSTSEC-2024-0002", "summary": "serde panic", "database_specific": { "severity": "LOW" },
                "affected": [{ "package": { "ecosystem": "crates.io", "name": "serde" }, "versions": ["1.0.200"] }]
            }),
        );
        self.write(
            "osv/GHSA-2.json",
            &json!({
                "id": "GHSA-bbbb", "summary": "a duplicate", "withdrawn": "2024-02-01T00:00:00Z",
                "affected": [{ "package": { "ecosystem": "PyPI", "name": "requests" }, "ranges": [{ "type": "ECOSYSTEM", "events": [{ "introduced": "0" }] }] }]
            }),
        );
        let cve = |id: &str, score: f64, criteria: &str, extra: serde_json::Value| {
            let mut m = json!({ "vulnerable": true, "criteria": criteria });
            m.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "cve": {
                "id": id,
                "descriptions": [{ "lang": "en", "value": format!("{id} description") }],
                "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": score } }] },
                "configurations": [{ "nodes": [{ "cpeMatch": [m] }] }]
            }})
        };
        self.write(
            "nvd.json",
            &json!({ "vulnerabilities": [
                cve("CVE-2024-1000", 9.8, "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", json!({ "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.14" })),
                cve("CVE-2024-2000", 5.3, "cpe:2.3:a:gnu:bash:5.2:*:*:*:*:*:*:*", json!({})),
                cve("CVE-2024-3000", 7.5, "cpe:2.3:a:other:zlib:1.3:*:*:*:*:*:*:*", json!({})),
            ]}),
        );
        let comp = |r: &str, name: &str, version: &str, purl: &str, cpe: Option<&str>| {
            let mut c = json!({ "type": "library", "bom-ref": r, "name": name, "version": version, "purl": purl });
            if let Some(cpe) = cpe {
                c["cpe"] = cpe.into();
            }
            c
        };
        self.write(
            "sbom.cdx.json",
            &json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "metadata": { "component": {
                    "type": "application", "bom-ref": "/nix/store/a-app-1.0.drv", "name": "app", "version": "1.0", "purl": "pkg:nix/app@1.0",
                    "components": [comp("/nix/store/a-app-1.0.drv#pkg:cargo/serde@1.0.200", "serde", "1.0.200", "pkg:cargo/serde@1.0.200", None)]
                }},
                "components": [
                    comp("/nix/store/b-openssl-3.0.13.drv", "openssl", "3.0.13", "pkg:nix/openssl@3.0.13", Some("cpe:2.3:a:*:openssl:3.0.13:*:*:*:*:*:*:*")),
                    comp("/nix/store/c-openssl-3.0.13.drv", "openssl", "3.0.13", "pkg:nix/openssl@3.0.13", Some("cpe:2.3:a:*:openssl:3.0.13:*:*:*:*:*:*:*")),
                    comp("/nix/store/d-bash-5.2p37.drv", "bash", "5.2p37", "pkg:nix/bash@5.2p37", None),
                    comp("/nix/store/e-zlib-1.3.drv", "zlib", "1.3", "pkg:nix/zlib@1.3", Some("cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*")),
                    comp("/nix/store/f-requests-2.30.0.drv", "requests", "2.30.0", "pkg:pypi/requests@2.30.0", None),
                    comp("/nix/store/g-openssh-9.0.drv", "openssh", "9.0", "pkg:nix/openssh@9.0", None),
                ],
                "dependencies": []
            }),
        );
    }

    fn run(&self, args: &[&str]) -> (i32, String, String) {
        let path = std::env::var("PATH").unwrap_or_default();
        let o = Command::new(CRANIX)
            .args(args)
            .env("PATH", format!("{}:{path}", self.path("bin")))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .output()
            .unwrap();
        (
            o.status.code().unwrap_or(-1),
            String::from_utf8(o.stdout).unwrap(),
            String::from_utf8(o.stderr).unwrap(),
        )
    }

    fn import(&self) {
        let (code, _, err) = self.run(&[
            "vuln-db",
            "import",
            "--db",
            &self.path("db"),
            "--osv",
            &self.path("osv"),
            "--nvd",
            &self.path("nvd.json"),
        ]);
        assert_eq!(code, 0, "{err}");
    }

    fn scan(&self, extra: &[&str]) -> (i32, String, String) {
        let sbom = self.path("sbom.cdx.json");
        let db = self.path("db");
        let mut a = vec!["vuln-scan", sbom.as_str(), "--db", db.as_str()];
        a.extend(extra);
        self.run(&a)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn ids(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out
        .lines()
        .map(|l| l.split_whitespace().next().unwrap().to_string())
        .collect();
    v.sort();
    v
}

#[test]
fn matching_and_exit_codes() {
    let env = Env::new("match");
    // Without a database, the scan cannot run.
    assert_eq!(env.scan(&[]).0, 3);
    env.import();

    let report = env.path("report.json");
    let (code, out, err) = env.scan(&["--report", &report]);
    assert_eq!(code, 2, "{err}");
    // openssl by product and version range, bash by the release part of
    // its version, requests and serde by their ecosystems; zlib has a
    // vendor in its CPE that the CVE does not name.
    assert_eq!(
        ids(&out),
        [
            "CVE-2024-1000",
            "CVE-2024-2000",
            "GHSA-aaaa",
            "RUSTSEC-2024-0002"
        ]
    );
    let r: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    let openssl = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "CVE-2024-1000")
        .unwrap();
    // Two components of the same product are one finding.
    assert_eq!(openssl["components"].as_array().unwrap().len(), 2);
    assert_eq!(
        (openssl["severity"].as_str(), openssl["status"].as_str()),
        (Some("critical"), Some("unassessed"))
    );
    let ghsa = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "GHSA-aaaa")
        .unwrap();
    assert_eq!(
        (ghsa["severity"].as_str(), ghsa["score"].as_f64()),
        (Some("medium"), Some(6.1))
    );

    // Thresholds.
    assert_eq!(env.scan(&["--fail-on", "critical"]).0, 2);
    let (code, out, _) = env.scan(&["--fail-on", "high"]);
    assert_eq!(code, 2);
    assert_eq!(ids(&out).len(), 4);

    // The database age.
    rusqlite::Connection::open(env.root.join("db/db.sqlite"))
        .unwrap()
        .execute("UPDATE meta SET updated = 1000000000", [])
        .unwrap();
    assert_eq!(env.scan(&["--max-db-age", "7d"]).0, 3);
    let (_, _, err) = env.scan(&[]);
    assert!(err.contains("days old"), "{err}");
    assert_eq!(env.scan(&["--max-db-age", "100000d"]).0, 2);

    // Wrong arguments.
    assert_eq!(env.scan(&["--fail-on", "severe"]).0, 64);
    assert_eq!(env.scan(&["--bogus"]).0, 64);
    assert_eq!(env.run(&["vuln-scan"]).0, 64);
}

#[test]
fn vex_assessments() {
    let env = Env::new("vex");
    env.import();
    let stmt = |vuln: &str, products: serde_json::Value, status: &str, extra: serde_json::Value| {
        let mut s =
            json!({ "vulnerability": { "name": vuln }, "products": products, "status": status });
        s.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        s
    };
    env.write(
        "vex.json",
        &json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.org/vex/1",
            "author": "Release team",
            "timestamp": "2026-01-01T00:00:00Z",
            "version": 1,
            "statements": [
                // A versionless purl names every version, and both openssl
                // components share it.
                stmt("CVE-2024-1000", json!([{ "@id": "pkg:nix/openssl" }]), "not_affected", json!({ "justification": "vulnerable_code_not_in_execute_path" })),
                // By alias.
                stmt("CVE-2024-0001", json!(["pkg:pypi/requests@2.30.0"]), "fixed", json!({})),
                stmt("RUSTSEC-2024-0002", json!([{ "@id": "/nix/store/a-app-1.0.drv#pkg:cargo/serde@1.0.200" }]), "under_investigation", json!({})),
            ]
        }),
    );
    let report = env.path("report.json");
    let (code, out, err) = env.scan(&["--vex", &env.path("vex.json"), "--report", &report]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(ids(&out), ["CVE-2024-2000", "RUSTSEC-2024-0002"]);
    let r: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(r["suppressed"], 2);
    let serde = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "RUSTSEC-2024-0002")
        .unwrap();
    assert_eq!(serde["status"], "under_investigation");

    // Assessing the last unassessed finding lets the scan pass, also when
    // an assessed finding remains.
    env.write(
        "vex2.json",
        &json!({ "@context": "https://openvex.dev/ns/v0.2.0", "statements": [
            stmt("CVE-2024-2000", json!(["pkg:nix/bash@5.2p37"]), "affected", json!({ "action_statement": "update bash" })),
        ]}),
    );
    let (code, out, err) = env.scan(&[
        "--vex",
        &env.path("vex.json"),
        "--vex",
        &env.path("vex2.json"),
    ]);
    assert_eq!(code, 0, "{out}{err}");

    // A not_affected statement needs a justification.
    env.write(
        "bad.json",
        &json!({ "@context": "https://openvex.dev/ns/v0.2.0", "statements": [stmt("CVE-2024-2000", json!(["pkg:nix/bash"]), "not_affected", json!({}))] }),
    );
    let (code, _, err) = env.scan(&["--vex", &env.path("bad.json")]);
    assert_eq!(code, 64);
    assert!(err.contains("justification"), "{err}");
}

#[test]
fn durations_and_osv_zip() {
    let env = Env::new("zip");
    let st = Command::new("zip")
        .arg("-q")
        .arg("-j")
        .arg(env.root.join("osv.zip"))
        .arg(env.root.join("osv/GHSA-1.json"))
        .status();
    if !st.is_ok_and(|s| s.success()) {
        return;
    }
    let (code, _, err) = env.run(&[
        "vuln-db",
        "import",
        "--db",
        &env.path("db"),
        "--osv",
        &env.path("osv.zip"),
    ]);
    assert_eq!(code, 0, "{err}");
    let (code, out, _) = env.scan(&["--max-db-age", "1h"]);
    assert_eq!(code, 2);
    assert_eq!(ids(&out), ["GHSA-aaaa"]);
}

#[test]
fn updates_replace_complete_databases() {
    let env = Env::new("replace");
    let db = env.root.join("db");
    fs::create_dir_all(&db).unwrap();
    // The indexes of an earlier version, and what interrupted updates left.
    for f in [
        "osv.json",
        "nvd.json",
        "meta.json",
        ".db.sqlite.1",
        ".db.sqlite.2",
    ] {
        fs::write(db.join(f), "{}").unwrap();
    }
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 24 * 60 * 60);
    fs::File::options()
        .write(true)
        .open(db.join(".db.sqlite.1"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    env.import();
    let files = || {
        let mut v: Vec<String> = fs::read_dir(&db)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    };
    assert_eq!(files(), [".db.sqlite.2", "db.sqlite"]);

    // An import that fails leaves the database as it was.
    let before = env.scan(&[]);
    fs::write(env.root.join("bad.json"), r#"{"vulnerabilities": [{}, "#).unwrap();
    let (code, _, err) = env.run(&[
        "vuln-db",
        "import",
        "--db",
        &env.path("db"),
        "--osv",
        &env.path("osv"),
        "--nvd",
        &env.path("bad.json"),
    ]);
    assert_ne!(code, 0);
    assert!(err.contains("bad.json"), "{err}");
    assert_eq!(files(), [".db.sqlite.2", "db.sqlite"]);
    assert_eq!(env.scan(&[]), before);

    // A broken database cannot be scanned, whatever the SBOM holds.
    let file = db.join("db.sqlite");
    let whole = fs::read(&file).unwrap();
    env.write(
        "empty.cdx.json",
        &json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [] }),
    );
    let empty = env.path("empty.cdx.json");
    let scan_empty = || env.run(&["vuln-scan", &empty, "--db", &env.path("db")]);
    assert_eq!(scan_empty().0, 0);
    for broken in [&whole[..0], b"garbage", &whole[..whole.len() / 2]] {
        fs::write(&file, broken).unwrap();
        for (code, _, err) in [env.scan(&[]), scan_empty()] {
            assert_eq!(code, 3, "{err}");
            assert!(err.contains("run 'cranix vuln-db update'"), "{err}");
        }
    }
}

/// The records of the kernel developers clear what the stable series has
/// fixed, add what the NVD lacks, and leave a series that they do not name.
#[test]
fn the_kernel_has_its_own_records() {
    let env = Env::new("kernel");
    let nvd = |id: &str, start: &str, end: &str, criteria: &str| {
        json!({ "cve": {
            "id": id,
            "metrics": {},
            "configurations": [{ "nodes": [{ "cpeMatch": [{
                "vulnerable": true, "criteria": criteria,
                "versionStartIncluding": start, "versionEndExcluding": end,
            }] }] }]
        }})
    };
    let kernel = "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*";
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [
            nvd("CVE-2025-1", "5.15", "6.19.6", kernel),
            nvd("CVE-2025-2", "2.6.35", "6.19", kernel),
            nvd("CVE-2025-5", "6.17.11", "6.19.6", kernel),
            nvd("CVE-2025-3", "5.0", "7.0", "cpe:2.3:o:redhat:linux:*:*:*:*:*:*:*:*"),
        ]}),
    );
    let osv = |id: &str, ranges: &[(&str, &str)]| {
        let ranges: Vec<_> = ranges
            .iter()
            .map(|(i, f)| json!({ "type": "ECOSYSTEM", "events": [{ "introduced": i }, { "fixed": f }] }))
            .collect();
        let record = json!({
            "id": id,
            "affected": [{ "package": { "ecosystem": "Linux", "name": "Kernel" }, "ranges": ranges }]
        });
        env.write(&format!("osv/{id}.json"), &record);
    };
    osv("CVE-2025-1", &[("6.13.0", "6.18.34"), ("6.19.0", "6.19.6")]);
    osv("CVE-2025-5", &[("6.17.11", "6.18"), ("6.18.0", "6.18.16")]);
    osv("CVE-2025-2", &[("6.7.0", "6.12.114")]);
    osv("CVE-2025-4", &[("6.13.0", "6.18.80")]);
    let comp = |version: &str, cpe: &str| {
        json!({ "type": "library", "bom-ref": version, "name": "linux", "version": version,
                "purl": format!("pkg:nix/linux@{version}"), "cpe": cpe })
    };
    env.write(
        "sbom.cdx.json",
        &json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [
                comp("6.18.70", "cpe:2.3:o:linux:linux_kernel:6.18.70:*:*:*:*:*:*:*"),
                comp("6.18", "cpe:2.3:o:linux:linux_kernel:6.18:*:*:*:*:*:*:*"),
                comp("6.18.70-modules", "cpe:2.3:a:*:linux:6.18.70-modules:*:*:*:*:*:*:*"),
            ],
        }),
    );
    env.import();
    let report = env.path("report.json");
    let (code, _, err) = env.scan(&["--report", &report]);
    assert_eq!(code, 2, "{err}");
    let r: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    let found: Vec<_> = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let n = f["components"].as_array().unwrap().len();
            let s = |k: &str| f[k].as_str().unwrap();
            (s("id"), s("version"), s("matchedBy"), n)
        })
        .collect();
    assert_eq!(
        found,
        [
            ("CVE-2025-1", "6.18", "nvd:linux_kernel", 1),
            ("CVE-2025-2", "6.18", "nvd:linux_kernel", 1),
            ("CVE-2025-2", "6.18.70", "nvd:linux_kernel", 2),
            ("CVE-2025-4", "6.18", "osv:Linux/Kernel", 1),
            ("CVE-2025-4", "6.18.70", "osv:Linux/Kernel", 2),
            ("CVE-2025-5", "6.18", "nvd:linux_kernel", 1),
        ]
    );
    assert_eq!(
        r["fixedInSeries"],
        json!([
            { "id": "CVE-2025-1", "name": "linux", "version": "6.18.70", "fixed": "6.18.34", "source": "osv:Linux/Kernel" },
            { "id": "CVE-2025-5", "name": "linux", "version": "6.18.70", "fixed": "6.18.16", "source": "osv:Linux/Kernel" },
        ])
    );
}

/// Patches clear what they fix, and the exploited findings come first.
#[test]
fn patches_and_exploitation() {
    let env = Env::new("patches");
    let fix = "0e1dce62e27f79be9d6552487787a19b7f95cfbf";
    let nvd = |id: &str, score: f64, tags: &[&str]| {
        json!({ "cve": {
            "id": id,
            "metrics": { "cvssMetricV31": [{ "cvssData": { "baseScore": score } }] },
            "references": [{ "url": format!("https://github.com/a/unzip/commit/{fix}"), "tags": tags }],
            "configurations": [{ "nodes": [{ "cpeMatch": [{
                "vulnerable": true, "criteria": "cpe:2.3:a:a:unzip:6.0:*:*:*:*:*:*:*",
            }] }] }]
        }})
    };
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [
            nvd("CVE-2022-0001", 9.8, &[]),
            nvd("CVE-2022-0002", 9.8, &["Patch"]),
            nvd("CVE-2022-0003", 9.8, &["Third Party Advisory"]),
            nvd("CVE-2022-0004", 5.0, &[]),
            nvd("CVE-2022-0005", 7.0, &[]),
        ]}),
    );
    let patch = |url: &str, cves: &[&str]| {
        let resolves: Vec<_> = cves
            .iter()
            .map(|c| json!({ "type": "security", "id": c }))
            .collect();
        json!({ "type": "backport", "diff": { "url": url }, "resolves": resolves })
    };
    env.write(
        "sbom.cdx.json",
        &json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{
                "type": "library", "bom-ref": "u", "name": "unzip", "version": "6.0", "purl": "pkg:nix/unzip@6.0",
                "pedigree": { "patches": [
                    patch("CVE-2022-0001.patch", &["CVE-2022-0001"]),
                    patch(&format!("https://github.com/a/unzip/commit/{fix}.patch"), &[]),
                ]}
            }],
        }),
    );
    env.import();
    let (code, _, err) = env.scan(&["--fail-on", "exploited"]);
    assert_eq!(code, 3, "{err}");

    env.write(
        "kev.json",
        &json!({ "vulnerabilities": [
            { "cveID": "CVE-2022-0004", "dateAdded": "2022-03-01", "dueDate": "2022-03-22", "knownRansomwareCampaignUse": "Known" }
        ]}),
    );
    fs::write(
        env.root.join("epss.csv"),
        "#model_version:v1\ncve,epss,percentile\nCVE-2022-0003,0.001,0.1\nCVE-2022-0005,0.25,0.9\n",
    )
    .unwrap();
    let import = |epss: &str| {
        env.run(&[
            "vuln-db",
            "import",
            "--db",
            &env.path("db"),
            "--nvd",
            &env.path("nvd.json"),
            "--kev",
            &env.path("kev.json"),
            "--epss",
            &env.path(epss),
        ])
    };
    assert_eq!(import("nvd.json").0, 1);
    let (code, _, err) = import("epss.csv");
    assert_eq!(code, 0, "{err}");
    let report = env.path("report.json");
    let (code, out, err) = env.scan(&["--fail-on", "exploited", "--report", &report]);
    assert_eq!(code, 2, "{err}");
    assert!(
        err.contains("2 fixed by a patch") && err.contains("1 failing"),
        "{err}"
    );
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(
        lines[0],
        "CVE-2022-0004 medium 5.0 unzip 6.0 (unassessed, nvd:unzip, known to be exploited since 2022-03-01)"
    );
    assert_eq!(
        lines[1],
        "CVE-2022-0005 high 7.0 unzip 6.0 (unassessed, nvd:unzip, EPSS 25.0 %)"
    );
    assert!(lines[2].starts_with("CVE-2022-0003 critical"), "{out}");
    let r: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    assert_eq!(
        r["fixedByPatch"],
        json!([
            { "id": "CVE-2022-0001", "name": "unzip", "version": "6.0", "patches": ["CVE-2022-0001.patch"] },
            { "id": "CVE-2022-0002", "name": "unzip", "version": "6.0",
              "patches": [format!("https://github.com/a/unzip/commit/{fix}.patch")] },
        ])
    );
    assert_eq!(r["findings"][0]["exploited"]["ransomware"], true);
    assert_eq!(r["findings"][1]["epss"]["percentile"], 0.9);
}

/// A part of a fix clears nothing, and a statement keeps what a patch clears.
#[test]
fn incomplete_patches_clear_nothing() {
    let env = Env::new("partial");
    let (a, b) = ("a".repeat(40), "b".repeat(40));
    let at = |c: &str| format!("https://github.com/a/unzip/commit/{c}");
    let nvd = |id: &str, commits: &[&str]| {
        let refs: Vec<_> = commits
            .iter()
            .map(|c| json!({ "url": at(c), "tags": ["Patch"] }))
            .collect();
        json!({ "cve": {
            "id": id, "metrics": {}, "references": refs,
            "configurations": [{ "nodes": [{ "cpeMatch": [{
                "vulnerable": true, "criteria": "cpe:2.3:a:a:unzip:6.0:*:*:*:*:*:*:*",
            }] }] }]
        }})
    };
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [
            nvd("CVE-2022-0001", &[&a]),
            nvd("CVE-2022-0002", &[&a, &b]),
            nvd("CVE-2022-0003", &[]),
        ]}),
    );
    env.write(
        "osv/multi.json",
        &json!({
            "id": "GHSA-multi", "aliases": ["CVE-2021-1000", "CVE-2021-1001"],
            "affected": [{ "package": { "ecosystem": "PyPI", "name": "multi" }, "versions": ["1.0"] }]
        }),
    );
    let named = |c: &str| json!({ "diff": { "url": format!("{c}.patch") }, "resolves": [{ "type": "security", "id": c }] });
    let scan = |unzip: &[&str], partial: bool, multi: &[&str], extra: &[&str]| -> Vec<String> {
        let commits: Vec<_> = unzip
            .iter()
            .map(|c| json!({ "diff": { "url": at(c) } }))
            .collect();
        let mut patches = commits;
        patches.push(named("CVE-2022-0003"));
        let props = match partial {
            true => json!([{ "name": "cranix:partial-patch", "value": at(unzip[0]) }]),
            false => json!([]),
        };
        let multi: Vec<_> = multi.iter().map(|c| named(c)).collect();
        env.write(
            "sbom.cdx.json",
            &json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [
                    { "bom-ref": "u", "name": "unzip", "version": "6.0", "purl": "pkg:nix/unzip@6.0",
                      "properties": props, "pedigree": { "patches": patches } },
                    { "bom-ref": "m", "name": "multi", "version": "1.0", "purl": "pkg:pypi/multi@1.0",
                      "pedigree": { "patches": multi } },
                ],
            }),
        );
        let (_, out, _) = env.scan(extra);
        out.lines()
            .map(|l| l.split(' ').next().unwrap().to_string())
            .collect()
    };
    env.import();
    assert_eq!(
        scan(&[&a], false, &["CVE-2021-1000"], &[]),
        ["CVE-2022-0002", "GHSA-multi"]
    );
    assert!(scan(&[&a, &b], false, &["CVE-2021-1000", "CVE-2021-1001"], &[]).is_empty());
    assert_eq!(
        scan(&[&a, &b], true, &["CVE-2021-1000", "CVE-2021-1001"], &[]),
        ["CVE-2022-0001", "CVE-2022-0002"]
    );
    env.write(
        "vex.json",
        &json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{ "vulnerability": { "name": "CVE-2022-0003" }, "products": ["pkg:nix/unzip"], "status": "affected" }]
        }),
    );
    let vex = env.path("vex.json");
    let all = ["CVE-2021-1000", "CVE-2021-1001"];
    assert_eq!(
        scan(&[&a, &b], false, &all, &["--vex", &vex]),
        ["CVE-2022-0003"]
    );
}

/// Findings in code that no compiler read are dismissed, by the files of CVE
/// records and of fixing commits, and by the packages of Go advisories.
#[test]
fn code_that_was_not_compiled() {
    let env = Env::new("sources");
    // A server for the patches of commits, which counts what it answers.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("https://{}", l.local_addr().unwrap());
    // Patches are downloaded with TLS, which this server does not speak. curl
    // reads the address from its standard input.
    fs::create_dir_all(env.path("bin")).unwrap();
    let path = std::env::var("PATH").unwrap();
    let script = format!(
        "#!/bin/sh\nPATH='{path}'\nsed 's|https://127.0.0.1|http://127.0.0.1|' | curl \"$@\"\n"
    );
    fs::write(env.path("bin/curl"), script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(env.path("bin/curl"), fs::Permissions::from_mode(0o755)).unwrap();
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = asked.clone();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        for mut s in l.incoming().flatten() {
            let mut head = String::new();
            let mut r = BufReader::new(s.try_clone().unwrap());
            while r.read_line(&mut head).unwrap_or(0) > 2 {}
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (status, body) = match head.contains(&"a".repeat(40)) {
                true => ("200 OK", "diff --git a/lib/off.c b/lib/off.c\n"),
                false => ("404 Not Found", "diff --git a/lib/off.c b/lib/off.c\n"),
            };
            let n = body.len();
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n{body}"
            );
        }
    });
    let cve = |id: &str, commit: Option<char>| {
        let commit = commit.map(|c| {
            let c = c.to_string().repeat(40);
            json!({ "url": format!("{base}/cgit/p.git/commit/?id={c}"), "tags": ["Patch"] })
        });
        json!({ "cve": {
            "id": id,
            "references": commit.into_iter().collect::<Vec<_>>(),
            "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": "cpe:2.3:a:v:prog:1.0:*:*:*:*:*:*:*" }] }] }]
        }})
    };
    // One of its two fixes cannot be read.
    let mut unreadable = cve("CVE-2025-0007", Some('a'));
    unreadable["cve"]["references"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "url": "https://example.org/merge_requests/1", "tags": ["Patch"] }));
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [
            cve("CVE-2025-0001", None), cve("CVE-2025-0002", None), cve("CVE-2025-0003", None),
            cve("CVE-2025-0004", Some('a')), cve("CVE-2025-0005", Some('b')), cve("CVE-2025-0006", None),
            unreadable,
        ]}),
    );
    let record = |id: &str, affected: serde_json::Value| json!({ "dataType": "CVE_RECORD", "cveMetadata": { "cveId": id }, "containers": { "cna": { "affected": affected } } });
    let records = [
        record(
            "CVE-2025-0001",
            json!([{ "programFiles": ["drivers/off.c"], "programRoutines": [{ "name": "off_probe" }] }]),
        ),
        record(
            "CVE-2025-0002",
            json!([{ "programFiles": ["drivers/off.c", "main.c"] }]),
        ),
        record(
            "CVE-2025-0003",
            json!([{ "programFiles": ["drivers/off.c"] }, { "product": "p" }]),
        ),
        record(
            "CVE-2025-0006",
            json!([{ "programFiles": ["drivers/off.c"] }]),
        ),
    ];
    fs::write(
        env.path("cves.json"),
        records.map(|r| r.to_string()).join("\n"),
    )
    .unwrap();
    let go = |id: &str, aliases: &[&str], specific: serde_json::Value| {
        env.write(
            &format!("osv/{id}.json"),
            &json!({ "id": id, "aliases": aliases, "affected": [{
                "package": { "ecosystem": "Go", "name": "example.org/m" }, "ecosystem_specific": specific,
                "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }] }]
            }]}),
        );
    };
    let import = |p: &str| json!({ "imports": [{ "path": p, "symbols": ["F"] }] });
    go(
        "GO-2025-1",
        &["CVE-2025-1111"],
        import("example.org/m/unused"),
    );
    go("GHSA-cccc", &["CVE-2025-1111"], json!(null));
    go("GO-2025-2", &[], import("example.org/m/used"));
    // Go says of one vulnerability that a package has it, and then that the
    // whole module does.
    go(
        "GO-2025-3",
        &["CVE-2025-3333"],
        import("example.org/m/unused"),
    );
    go("GO-2025-4", &["CVE-2025-3333"], json!(null));
    go("GHSA-dddd", &["CVE-2025-3333"], json!(null));
    let drv = "/nix/store/p-prog-1.0.drv";
    let module = "pkg:golang/example.org/m@v1.0.0";
    env.write(
        "sbom.cdx.json",
        &json!({ "bomFormat": "CycloneDX", "components": [{
            "bom-ref": drv, "name": "prog", "version": "1.0", "purl": "pkg:nix/prog@1.0",
            "components": [{ "bom-ref": format!("{drv}#{module}"), "name": "example.org/m", "version": "v1.0.0", "purl": module }]
        }]}),
    );
    let mut statement = json!({
        "predicateType": "https://cranix.cc/compiled-sources/v1",
        "predicate": {
            "version": 1, "evidence": "opened-files", "derivation": drv, "outputs": {},
            "compiled": [
                { "path": "prog/main.c" },
                { "path": "/nix/store/g/src/runtime/a.go" },
                { "path": "/nix/store/g/src/internal/cpu/a.go" },
                { "path": "prog/vendor/example.org/m/used/a.go" },
            ],
            "readByOthers": [],
            "notCompiled": ["prog/drivers/off.c", "prog/lib/off.c"],
        }
    });
    env.write("sources.json", &statement);
    let import = |extra: &[&str]| {
        let paths = [env.path("db"), env.path("osv"), env.path("nvd.json")];
        let mut a = vec![
            "vuln-db", "import", "--db", &paths[0], "--osv", &paths[1], "--nvd", &paths[2],
        ];
        a.extend(extra);
        let (code, _, err) = env.run(&a);
        assert_eq!(code, 0, "{err}");
    };
    let sources = env.path("sources.json");
    import(&[]);
    let (_, _, err) = env.scan(&["--sources", &sources]);
    assert!(err.contains("vuln-db update --cve-list"), "{err}");
    import(&["--cve-list", &env.path("cves.json")]);

    let all = env.scan(&[]).1;
    assert_eq!(ids(&all).len(), 13, "{all}");
    // A person's assessment stands.
    env.write(
        "people.json",
        &json!({ "@context": "https://openvex.dev/ns/v0.2.0", "statements": [
            { "vulnerability": { "name": "CVE-2025-0006" }, "products": [{ "@id": drv }], "status": "affected" }
        ]}),
    );
    let (people, vex, report) = (
        env.path("people.json"),
        env.path("vex.json"),
        env.path("report.json"),
    );
    let args = [
        "--sources",
        &sources,
        "--fetch-fixes",
        "--vex",
        &people,
        "--write-vex",
        &vex,
        "--report",
        &report,
    ];
    let (code, out, err) = env.scan(&args);
    assert_eq!(code, 2, "{err}");
    let left = [
        "CVE-2025-0002",
        "CVE-2025-0003",
        "CVE-2025-0005",
        "CVE-2025-0006",
        "CVE-2025-0007",
        "GHSA-dddd",
        "GO-2025-2",
        "GO-2025-3",
        "GO-2025-4",
    ];
    let mut found = ids(&out);
    found.sort();
    assert_eq!(found, left, "{err}");
    assert!(err.contains("4 dismissed"), "{err}");
    let read = |p: &str| {
        serde_json::from_str::<serde_json::Value>(&fs::read_to_string(p).unwrap()).unwrap()
    };
    let r = read(&report);
    assert_eq!(r["withoutFiles"], 5);
    let by = |id: &str| {
        r["notCompiled"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        by("CVE-2025-0001")["affected"],
        json!({ "source": "cve-record", "files": ["drivers/off.c"] })
    );
    assert_eq!(
        by("CVE-2025-0001")["notCompiled"],
        json!(["prog/drivers/off.c"])
    );
    assert_eq!(by("CVE-2025-0004")["affected"]["source"], "fixing-commits");
    assert_eq!(
        by("GHSA-cccc")["affected"],
        json!({ "source": "advisory", "packages": ["example.org/m/unused"] })
    );
    let used = r["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "GO-2025-2")
        .unwrap();
    assert_eq!(used["routines"], json!(["example.org/m/used.F"]));

    // The document says the same to a scan without evidence.
    let v = read(&vex);
    assert_eq!(
        v["statements"][0]["justification"],
        "vulnerable_code_not_present"
    );
    let product = |p: &str| {
        let all = v["statements"].as_array().unwrap().iter();
        let mut of = all.map(|s| &s["products"][0]);
        of.any(|q| q["@id"] == drv && q["identifiers"]["purl"] == p)
    };
    assert!(product("pkg:nix/prog@1.0"), "{v}");
    let (_, out, err) = env.scan(&["--vex", &vex]);
    let mut found = ids(&out);
    found.sort();
    assert_eq!(found, left, "{err}");
    // A commit is downloaded once, and a failed download is tried again.
    let before = asked.load(std::sync::atomic::Ordering::SeqCst);
    env.scan(&args);
    let after = asked.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(after - before, 1);

    statement["predicate"]["rebuild"] = json!({ "identical": false });
    env.write("sources.json", &statement);
    let (_, out, err) = env.scan(&["--sources", &sources]);
    assert_eq!(ids(&out).len(), 13);
    assert!(err.contains("rebuild with other outputs"), "{err}");
    assert_eq!(env.scan(&["--write-vex", &vex]).0, 64);
}

/// A statement about one of two builds leaves the finding unassessed.
#[test]
fn an_assessment_of_one_build() {
    let env = Env::new("partly");
    env.fixtures();
    env.import();
    let of = |builds: &[&str]| {
        let statements = builds.iter().map(|b| {
            json!({
                "vulnerability": { "name": "CVE-2024-1000" },
                "products": [{ "@id": format!("/nix/store/{b}-openssl-3.0.13.drv") }],
                "status": "affected", "action_statement": "update",
            })
        });
        let statements: Vec<_> = statements.collect();
        env.write(
            "one.json",
            &json!({ "@context": "https://openvex.dev/ns/v0.2.0", "statements": statements }),
        );
        let report = env.path("one-report.json");
        env.scan(&["--vex", &env.path("one.json"), "--report", &report]);
        let r: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
        let all = r["findings"].as_array().unwrap().iter();
        let mut all = all.filter(|f| f["id"] == "CVE-2024-1000");
        let f = all.next().unwrap();
        assert_eq!(f["components"].as_array().unwrap().len(), 2);
        f["status"].clone()
    };
    assert_eq!(of(&["b"]), "unassessed");
    assert_eq!(of(&["b", "c"]), "affected");
}

/// The status is that of the components that stay when the record of a build
/// dismisses the others.
#[test]
fn an_assessment_of_the_build_that_stays() {
    let env = Env::new("stays");
    let cpe = "cpe:2.3:a:v:prog:1.0:*:*:*:*:*:*:*";
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [{ "cve": {
            "id": "CVE-2025-0001",
            "configurations": [{ "nodes": [{ "cpeMatch": [{ "vulnerable": true, "criteria": cpe }] }] }]
        }}]}),
    );
    env.write(
        "cves.json",
        &json!({
            "dataType": "CVE_RECORD", "cveMetadata": { "cveId": "CVE-2025-0001" },
            "containers": { "cna": { "affected": [{ "programFiles": ["drivers/off.c"] }] } },
        }),
    );
    let (one, two) = ("/nix/store/p-prog-1.0.drv", "/nix/store/q-prog-1.0.drv");
    let comp = |r: &str| json!({ "bom-ref": r, "name": "prog", "version": "1.0", "purl": "pkg:nix/prog@1.0" });
    env.write(
        "sbom.cdx.json",
        &json!({ "bomFormat": "CycloneDX", "components": [comp(one), comp(two)] }),
    );
    env.write(
        "sources.json",
        &json!({
            "predicateType": "https://cranix.cc/compiled-sources/v1",
            "predicate": {
                "version": 1, "evidence": "opened-files", "derivation": two, "outputs": {},
                "compiled": [{ "path": "prog/main.c" }], "readByOthers": [],
                "notCompiled": ["prog/drivers/off.c"],
            }
        }),
    );
    env.write(
        "people.json",
        &json!({ "@context": "https://openvex.dev/ns/v0.2.0", "statements": [
            { "vulnerability": { "name": "CVE-2025-0001" }, "products": [{ "@id": one }], "status": "affected" }
        ]}),
    );
    let (db, nvd, cves) = (env.path("db"), env.path("nvd.json"), env.path("cves.json"));
    let args = [
        "vuln-db",
        "import",
        "--db",
        &db,
        "--nvd",
        &nvd,
        "--cve-list",
        &cves,
    ];
    let (code, _, err) = env.run(&args);
    assert_eq!(code, 0, "{err}");
    let (people, sources) = (env.path("people.json"), env.path("sources.json"));
    let status = |more: &[&str]| {
        let report = env.path("report.json");
        env.scan(&[&["--vex", &people, "--report", &report], more].concat());
        let r: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
        r["findings"][0]["status"].clone()
    };
    assert_eq!(status(&[]), "unassessed");
    assert_eq!(status(&["--sources", &sources]), "affected");
}

/// The NVD has the library of curl and the Python interpreter under names that
/// are not those of the packages.
#[test]
fn products_under_another_name() {
    let env = Env::new("names");
    let cve = |id: &str, vendor: &str, product: &str| {
        json!({ "cve": { "id": id, "configurations": [{ "nodes": [{ "cpeMatch": [{
            "vulnerable": true, "versionEndIncluding": "9.0",
            "criteria": format!("cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"),
        }] }] }] } })
    };
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [
            cve("CVE-2025-1", "haxx", "curl"),
            cve("CVE-2025-2", "haxx", "libcurl"),
            cve("CVE-2025-3", "google", "libcurl"),
            cve("CVE-2025-4", "python", "python"),
            cve("CVE-2025-5", "microsoft", "python"),
            cve("CVE-2025-6", "nodejs", "node.js"),
        ]}),
    );
    env.import();
    let comp = |name: &str| {
        json!({
            "bom-ref": format!("/nix/store/{name}.drv"), "name": name, "version": "3.1",
            "purl": format!("pkg:nix/{name}@3.1"),
            "cpe": format!("cpe:2.3:a:*:{name}:3.1:*:*:*:*:*:*:*"),
        })
    };
    env.write(
        "sbom.cdx.json",
        &json!({
            "bomFormat": "CycloneDX",
            "components": [comp("curl"), comp("python3"), comp("nodejs-slim"), {
                "bom-ref": "/nix/store/env.drv", "name": "python3", "version": "3.1-env",
                "purl": "pkg:nix/python3@3.1-env",
                "properties": [{ "name": "cranix:generated", "value": "true" }],
            }],
        }),
    );
    let report = env.path("report.json");
    let (_, out, err) = env.scan(&["--report", &report]);
    let mut found = ids(&out);
    found.sort();
    let all = ["CVE-2025-1", "CVE-2025-2", "CVE-2025-4", "CVE-2025-6"];
    assert_eq!(found, all, "{err}");
    // The environment of the interpreter is not another one.
    let r: serde_json::Value = serde_json::from_str(&fs::read_to_string(&report).unwrap()).unwrap();
    let python = r["findings"].as_array().unwrap().iter();
    let python = python.clone().find(|f| f["id"] == "CVE-2025-4").unwrap();
    assert_eq!(python["components"].as_array().unwrap().len(), 1);

    env.write(
        "sbom.cdx.json",
        &json!({ "bomFormat": "CycloneDX", "components": [comp("python3-minimal")] }),
    );
    assert_eq!(ids(&env.scan(&[]).1), ["CVE-2025-4"]);
}

/// Products of the same name for something else are no findings, and those
/// that may be meant stay.
#[test]
fn other_products_of_the_name() {
    let env = Env::new("platform");
    let cve = |id: &str, product: &str, sw: &str| {
        json!({ "cve": { "id": id, "configurations": [{ "nodes": [{ "cpeMatch": [{
            "vulnerable": true, "versionEndIncluding": "9.0",
            "criteria": format!("cpe:2.3:a:v:{product}:*:*:*:*:*:{sw}:*:*"),
        }] }] }] } })
    };
    env.write(
        "nvd.json",
        &json!({ "vulnerabilities": [
            cve("CVE-2025-1", "clone", "wordpress"),
            cve("CVE-2025-2", "clone", "node.js"),
            cve("CVE-2025-3", "clone", "perl"),
            cve("CVE-2025-4", "clone", "*"),
            cve("CVE-2025-5", "clone", "windows"),
            cve("CVE-2025-6", "tool", "node.js"),
            cve("CVE-2025-7", "wordpress-seo", "wordpress"),
            cve("CVE-2025-8", "tool", "joomla\\!"),
            cve("CVE-2025-9", "bus", "*"),
        ]}),
    );
    env.import();
    let comp = |name: &str, version: &str, props: serde_json::Value| {
        json!({
            "type": "library", "bom-ref": format!("/nix/store/{name}-{version}.drv"), "name": name,
            "version": version, "purl": format!("pkg:nix/{name}@{version}"), "properties": props,
        })
    };
    let scan = |comps: Vec<serde_json::Value>| {
        env.write(
            "sbom.cdx.json",
            &json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": comps }),
        );
        let report = env.path("report.json");
        let found = ids(&env.scan(&["--report", &report]).1);
        let report: serde_json::Value = serde_json::from_slice(&fs::read(report).unwrap()).unwrap();
        let others = report["otherProducts"].as_array().unwrap().iter();
        let others: Vec<String> = others
            .map(|o| o["id"].as_str().unwrap().to_string())
            .collect();
        (found, others)
    };
    let cpan = json!([{ "name": "cranix:purl", "value": "pkg:cpan/GARU/Clone@0.46" }]);
    let clone = comp("Clone", "0.46", cpan);
    let (found, others) = scan(vec![clone.clone(), comp("tool", "1.0", json!([]))]);
    // The language of `tool` is not known, so that it may be for Node.js.
    assert_eq!(
        found,
        ["CVE-2025-3", "CVE-2025-4", "CVE-2025-5", "CVE-2025-6"]
    );
    assert_eq!(others, ["CVE-2025-1", "CVE-2025-2", "CVE-2025-8"]);
    // An SBOM with WordPress may have its extensions.
    let (found, _) = scan(vec![clone.clone(), comp("wordpress", "10.0", json!([]))]);
    assert!(found.contains(&"CVE-2025-1".to_string()), "{found:?}");

    let mark = || json!([{ "name": "cranix:generated", "value": "true" }]);
    let bus = |version: &str| comp("bus", version, json!([]));
    let (found, others) = scan(vec![comp("bus", "1", mark()), bus("1.10")]);
    assert_eq!(found, ["CVE-2025-9"]);
    assert_eq!(others, ["CVE-2025-9"]);
    // Nothing else stands for the package: another version, or a crate.
    let mut krate = bus("1.10");
    krate["purl"] = "pkg:cargo/bus@1.10".into();
    let others = [bus("2.10"), bus("10.2"), krate, clone.clone()];
    let releases = [("1.0", bus("1.0.5")), ("1.9.17", bus("1.9.17p1"))];
    let releases = releases.into_iter().chain(others.map(|o| ("1", o)));
    for (version, other) in releases {
        let (_, others) = scan(vec![comp("bus", version, mark()), other]);
        assert!(!others.contains(&"CVE-2025-9".to_string()), "{others:?}");
    }

    // An assessment counts more.
    scan(vec![clone]);
    env.write(
        "vex.json",
        &json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [{
                "vulnerability": { "name": "CVE-2025-1" }, "status": "affected",
                "products": [{ "@id": "pkg:nix/Clone@0.46" }],
            }],
        }),
    );
    let found = ids(&env.scan(&["--vex", &env.path("vex.json")]).1);
    assert!(found.contains(&"CVE-2025-1".to_string()), "{found:?}");
}
