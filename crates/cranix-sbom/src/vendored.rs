//! The modules in the vendored dependencies of a package: the output of a
//! fixed-output derivation that holds the downloads of a package manager.
//!
//! The lists are those of the package managers, so that they have what a
//! package only needs to be built as well, unless the lock file marks it.

use std::collections::BTreeSet;
use std::io::{BufReader, Read};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use regex::Regex;
use serde_json::Value;

use crate::binaries::Embedded;

/// The modules that were found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Modules {
    pub found: BTreeSet<Embedded>,
    /// Whether there are more, of which nothing tells the name and version.
    pub partial: bool,
}

impl Modules {
    fn add(&mut self, ecosystem: &'static str, name: &str, version: &str) {
        if name.is_empty() || version.is_empty() {
            self.partial = true;
            return;
        }
        self.found.insert(Embedded {
            ecosystem,
            name: name.into(),
            version: version.into(),
            checksum: None,
            found_in: "derivation",
        });
    }
}

/// The modules in the directory `dir` that the attribute `attr` of a package
/// names. `None` where it has no known form.
pub fn read(dir: &Path, attr: &str) -> Option<Modules> {
    let text = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
    if let Some(t) = text("package-lock.json") {
        return npm(&t);
    }
    // What was installed, which has the packages for development only when
    // the package asks for them.
    if let Some(t) = text("vendor/composer/installed.json") {
        return composer(&t);
    }
    if let Some(t) = text("composer.lock") {
        return composer(&t);
    }
    if let Some(t) = text("yarn.lock") {
        return Some(yarn(&t));
    }
    if let Ok(f) = std::fs::File::open(dir.join("pnpm-store.tar.zst")) {
        return pnpm(zstd::stream::read::Decoder::new(f).ok()?);
    }
    let found = match attr {
        "mvnDeps" | "fetchedMavenDeps" | "mitmCache" | "gradleDeps" => maven(dir),
        "mixFodDeps" => mix(dir),
        "zigDeps" => zig(dir),
        "node_modules" | "nodeModules" | "bunDeps" => node_modules(dir),
        _ => return None,
    };
    (found != Modules::default()).then_some(found)
}

fn regex(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).unwrap())
}

/// The names in `dir`, sorted, with their paths.
fn entries(dir: &Path) -> Vec<(String, PathBuf)> {
    let all = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let mut out: Vec<_> = all
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    out.sort();
    out
}

fn is_real_dir(p: &Path) -> bool {
    p.symlink_metadata().is_ok_and(|m| m.is_dir())
}

/// The packages of an npm lock file, without those that are only for
/// development.
fn npm(text: &str) -> Option<Modules> {
    let lock: Value = serde_json::from_str(text).ok()?;
    let mut out = Modules::default();
    if let Some(all) = lock["packages"].as_object() {
        for (path, p) in all {
            // Others are the package itself and its workspaces.
            let Some((_, last)) = path.rsplit_once("node_modules/") else {
                continue;
            };
            if p["link"] == true || p["dev"] == true {
                continue;
            }
            let name = p["name"].as_str().unwrap_or(last);
            out.add("npm", name, p["version"].as_str().unwrap_or(""));
        }
        return Some(out);
    }
    // Version 1 has them as a tree.
    fn tree(all: &Value, out: &mut Modules) {
        for (name, p) in all.as_object().into_iter().flatten() {
            if p["dev"] == true {
                continue;
            }
            let version = p["version"].as_str().unwrap_or("");
            match version.strip_prefix("npm:").and_then(|a| split_at(a)) {
                Some((name, version)) => out.add("npm", name, version),
                None => out.add("npm", name, version),
            }
            tree(&p["dependencies"], out);
        }
    }
    (lock["lockfileVersion"].is_number() || lock["dependencies"].is_object()).then(|| {
        tree(&lock["dependencies"], &mut out);
        out
    })
}

/// A name, which can start with an `@`, and what follows the next one.
fn split_at(s: &str) -> Option<(&str, &str)> {
    let i = s.get(1..)?.find('@')? + 1;
    Some((&s[..i], &s[i + 1..]))
}

/// The packages of a `yarn.lock`, of version 1 and of Yarn Berry.
fn yarn(text: &str) -> Modules {
    let mut out = Modules::default();
    let berry = text.contains("\n__metadata:");
    let (mut name, mut version) = (String::new(), String::new());
    for l in text.lines().chain(["end:"]) {
        let value = |key: &str| {
            let v = l.strip_prefix("  ")?.strip_prefix(key)?;
            Some(v.trim_start_matches(':').trim().trim_matches('"'))
        };
        if let Some(v) = value("version") {
            version = v.into();
        } else if let Some(v) = value("resolution").filter(|_| berry) {
            // Workspaces are parts of the package itself.
            let of = split_at(v);
            let own = |at: &str| {
                let local = ["workspace:", "link:", "portal:"];
                local.iter().any(|p| at.starts_with(p))
            };
            name = of.filter(|(_, at)| !own(at)).map_or("", |(n, _)| n).into();
        } else if let Some(key) = l.strip_suffix(':').filter(|k| !k.starts_with([' ', '#'])) {
            if !name.is_empty() {
                out.add("npm", &name, &version);
            }
            version.clear();
            name.clear();
            if !berry && key != "end" {
                let first = key
                    .split(',')
                    .next()
                    .unwrap_or(key)
                    .trim()
                    .trim_matches('"');
                let of = split_at(first).unwrap_or((first, ""));
                let alias = of.1.strip_prefix("npm:").and_then(split_at);
                name = alias.unwrap_or(of).0.into();
            }
        }
    }
    out
}

/// The packages in the tar archive of a pnpm store: pnpm 10 has a file for
/// each of them, pnpm 11 a dump of a database.
fn pnpm(tar: impl Read) -> Option<Modules> {
    static FILE: OnceLock<Regex> = OnceLock::new();
    static ROW: OnceLock<Regex> = OnceLock::new();
    let file = regex(
        &FILE,
        r"(?:^|/)v\d+/index/[0-9a-f]{2}/[0-9a-f]+-(.+)\.json$",
    );
    let row = regex(
        &ROW,
        r"(?m)^INSERT INTO package_index VALUES\((?:unistr\()?'[^'\t\\]+(?:\t|\\u0009)([^']+)'",
    );
    let mut out = Modules::default();
    let mut known = false;
    let add = |id: &str, out: &mut Modules| {
        // A package from another place than a registry has its address.
        match split_at(id).filter(|(_, v)| v.starts_with(|c: char| c.is_ascii_digit())) {
            Some((n, v)) => out.add("npm", n, v.split('(').next().unwrap_or(v)),
            None => out.partial = true,
        }
    };
    let whole = crate::tar_members(BufReader::new(tar), |name, body| {
        if let Some(c) = file.captures(name) {
            known = true;
            // The `/` of a scope is a `+` there.
            let id = match c[1].starts_with('@') {
                true => c[1].replacen('+', "/", 1),
                false => c[1].to_string(),
            };
            add(&id, &mut out);
        } else if name.ends_with("/index.db.sql") {
            known = true;
            let mut dump = Vec::new();
            out.partial |= body.read_to_end(&mut dump).is_err();
            for c in row.captures_iter(&String::from_utf8_lossy(&dump)) {
                add(&c[1], &mut out);
            }
        }
        ControlFlow::Continue(())
    });
    out.partial |= !whole;
    known.then_some(out)
}

/// The packages installed in `node_modules` directories, as Bun and others
/// leave them.
fn node_modules(dir: &Path) -> Modules {
    fn package(p: &Path, out: &mut Modules) {
        if !is_real_dir(p) {
            return;
        }
        if let Ok(t) = std::fs::read_to_string(p.join("package.json")) {
            let v: Value = serde_json::from_str(&t).unwrap_or_default();
            let of = |k: &str| v[k].as_str().unwrap_or("");
            out.add("npm", of("name"), of("version"));
        }
        installed(&p.join("node_modules"), out);
    }
    fn installed(dir: &Path, out: &mut Modules) {
        for (name, p) in entries(dir) {
            if name == ".bun" || name == ".pnpm" {
                for (_, p) in entries(&p) {
                    installed(&p.join("node_modules"), out);
                }
            } else if name.starts_with('@') {
                entries(&p).iter().for_each(|(_, p)| package(p, out));
            } else if !name.starts_with('.') {
                package(&p, out);
            }
        }
    }
    fn find(dir: &Path, out: &mut Modules) -> bool {
        let mut any = false;
        for (name, p) in entries(dir).into_iter().filter(|(_, p)| is_real_dir(p)) {
            if name == "node_modules" {
                installed(&p, out);
                any = true;
            } else {
                any |= find(&p, out);
            }
        }
        any
    }
    let mut out = Modules::default();
    // The directory can be one itself, whose packages have some inside.
    let itself = entries(dir).iter().any(|(n, p)| {
        n != "node_modules"
            && p.join("package.json").is_file()
            && !dir.join("node_modules").exists()
            || n.starts_with('@')
    });
    if itself || !find(dir, &mut out) {
        out = Modules::default();
        installed(dir, &mut out);
    }
    out
}

/// The artifacts of a Maven repository, and those that Gradle downloaded,
/// by their addresses: `…/group/artifact/version/artifact-version.jar`.
/// Those with only a description are the parents of others.
fn maven(dir: &Path) -> Modules {
    let mut out = Modules::default();
    let mut todo = vec![(dir.to_path_buf(), Vec::new())];
    while let Some((d, at)) = todo.pop() {
        for (name, p) in entries(&d) {
            if is_real_dir(&p) {
                let at = [at.clone(), vec![name]].concat();
                todo.push((p, at));
                continue;
            }
            let Some((stem, ext)) = name.rsplit_once('.') else {
                continue;
            };
            let extra = ["-sources", "-javadoc"].iter().any(|e| stem.ends_with(e));
            if extra || !matches!(ext, "jar" | "aar" | "war" | "klib") {
                continue;
            }
            match at.as_slice() {
                [before @ .., artifact, version] if name.starts_with(&format!("{artifact}-")) => {
                    let group = group(before, &d, artifact, version);
                    match group.is_empty() {
                        true => out.partial = true,
                        false => out.add("maven", &format!("{group}/{artifact}"), version),
                    }
                }
                _ => out.partial = true,
            }
        }
    }
    out
}

/// The group of an artifact in `dir`, below the directories `before`. The
/// address of a repository can have directories of its own.
fn group(before: &[String], dir: &Path, artifact: &str, version: &str) -> String {
    static GROUP: OnceLock<Regex> = OnceLock::new();
    if let Some(i) = before.iter().position(|d| d == ".m2") {
        return before[i + 1..].join(".");
    }
    // The description names it, or that of its parent, which is often the same.
    let pom = std::fs::read_to_string(dir.join(format!("{artifact}-{version}.pom")));
    let re = regex(&GROUP, r"<groupId>\s*([^<\s]+)\s*</groupId>");
    let whole = format!(".{}", before.join("."));
    let named = pom.as_deref().unwrap_or("");
    let named = re.captures_iter(named).map(|c| c[1].to_string());
    let named = named.filter(|g| whole.ends_with(&format!(".{g}")));
    if let Some(g) = named.max_by_key(String::len) {
        return g;
    }
    // `https/host/…`
    let path = before.get(2..).unwrap_or(&[]);
    let root = |names: &[&str]| path.iter().position(|d| names.contains(&d.as_str()));
    let start = root(&["maven2", "m2"]).or_else(|| {
        let all = ["maven", "releases", "snapshots", "public", "repository"];
        let n = path
            .iter()
            .take_while(|d| all.contains(&d.as_str()))
            .count();
        n.checked_sub(1)
    });
    path[start.map_or(0, |i| i + 1)..].join(".")
}

/// The packages of an `installed.json`, and those of a `composer.lock`
/// that are not for development.
fn composer(text: &str) -> Option<Modules> {
    let lock: Value = serde_json::from_str(text).ok()?;
    let mut out = Modules::default();
    for p in lock["packages"].as_array()? {
        let of = |k: &str| p[k].as_str().unwrap_or("");
        out.add("composer", of("name"), of("version"));
    }
    Some(out)
}

/// The packages that Mix downloaded, each in a directory. Those of Hex have
/// its metadata, and others only what they say of themselves.
fn mix(dir: &Path) -> Modules {
    static HEX: OnceLock<Regex> = OnceLock::new();
    static OWN: OnceLock<Regex> = OnceLock::new();
    let hex = regex(&HEX, r#"(?m)^\{<<"(name|version)">>,\s*<<"([^"]+)">>\}\."#);
    let own = regex(&OWN, r#"(?m)(?:^\s*@version\s+|\bversion:\s*)"([^"]+)""#);
    let mut out = Modules::default();
    for (name, p) in entries(dir).into_iter().filter(|(_, p)| is_real_dir(p)) {
        if let Ok(t) = std::fs::read_to_string(p.join("hex_metadata.config")) {
            let of = |k: &str| {
                let c = hex.captures_iter(&t).find(|c| &c[1] == k);
                c.map_or(String::new(), |c| c[2].to_string())
            };
            out.add("hex", &of("name"), &of("version"));
        } else {
            let t = std::fs::read_to_string(p.join("mix.exs")).unwrap_or_default();
            let version = own.captures(&t).map_or(String::new(), |c| c[1].to_string());
            out.add("generic", &name, &version);
        }
    }
    out
}

/// The packages in a cache of Zig, whose names have the version and the
/// hash. Older ones have only the hash, and a description inside.
fn zig(dir: &Path) -> Modules {
    static NAME: OnceLock<Regex> = OnceLock::new();
    static ZON: OnceLock<Regex> = OnceLock::new();
    let named = regex(&NAME, r"^(.+)-(\d+\.\d+\.\d+.*)-[A-Za-z0-9_-]{44}$");
    let zon = regex(
        &ZON,
        r#"(?m)^\s*\.(name|version)\s*=\s*(?:\.@)?[".]([^",\s]+)"?\s*,"#,
    );
    let mut out = Modules::default();
    for (name, p) in entries(dir) {
        let base = name.strip_suffix(".tar.gz").unwrap_or(&name);
        if let Some(c) = named.captures(base) {
            out.add("generic", &c[1], &c[2]);
            continue;
        }
        let t = std::fs::read_to_string(p.join("build.zig.zon")).unwrap_or_default();
        let of = |k: &str| {
            let c = zon.captures_iter(&t).find(|c| &c[1] == k);
            c.map_or(String::new(), |c| c[2].to_string())
        };
        out.add("generic", &of("name"), &of("version"));
    }
    out
}

/// The name and version of a NuGet package by the name of its download, such
/// as `Newtonsoft.Json.13.0.3.nupkg`.
pub fn nupkg(file: &str) -> Option<(String, String)> {
    static NUPKG: OnceLock<Regex> = OnceLock::new();
    let re = regex(&NUPKG, r"^(.+?)\.(\d+\.\d+.*)\.nupkg$");
    let c = re.captures(file)?;
    Some((c[1].to_string(), c[2].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(m: &Modules) -> Vec<String> {
        m.found.iter().map(Embedded::purl).collect()
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str, files: &[(&str, &str)]) -> Dir {
            let d =
                std::env::temp_dir().join(format!("cranix-vendored-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            for (f, text) in files {
                let f = d.join(f);
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::fs::write(f, text).unwrap();
            }
            Dir(d)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn npm_lock_files() {
        let v3 = r#"{ "lockfileVersion": 3, "packages": {
            "": { "name": "app", "version": "1.0.0" },
            "packages/own": { "version": "1.0.0" },
            "node_modules/own": { "resolved": "packages/own", "link": true },
            "node_modules/@s/a": { "version": "1.2.3" },
            "node_modules/@s/a/node_modules/b": { "version": "2.0.0" },
            "node_modules/alias": { "name": "real", "version": "3.0.0" },
            "node_modules/tool": { "version": "4.0.0", "dev": true }
        } }"#;
        let m = npm(v3).unwrap();
        assert_eq!(
            list(&m),
            [
                "pkg:npm/%40s/a@1.2.3",
                "pkg:npm/b@2.0.0",
                "pkg:npm/real@3.0.0"
            ]
        );
        assert!(!m.partial);
        let v1 = r#"{ "lockfileVersion": 1, "dependencies": {
            "a": { "version": "1.0.0", "dependencies": { "b": { "version": "npm:c@2.0.0" } } },
            "tool": { "version": "4.0.0", "dev": true }
        } }"#;
        assert_eq!(
            list(&npm(v1).unwrap()),
            ["pkg:npm/a@1.0.0", "pkg:npm/c@2.0.0"]
        );
        // No dependencies are a complete list, and another file is none.
        assert_eq!(npm(r#"{ "packages": {} }"#), Some(Modules::default()));
        assert_eq!(npm("{}"), None);
    }

    #[test]
    fn yarn_lock_files() {
        let v1 = "# yarn lockfile v1\n\n\n\"@s/a@^1.0\", \"@s/a@^1.1\":\n  version \"1.2.3\"\n  \
                  resolved \"https://x\"\n  dependencies:\n    version \"^9\"\n\nalias@npm:real@^2:\n  version \"2.0.0\"\n";
        assert_eq!(
            list(&yarn(v1)),
            ["pkg:npm/%40s/a@1.2.3", "pkg:npm/real@2.0.0"]
        );
        let berry = "__metadata:\n  version: 6\n\n\"@s/a@npm:^1.0\":\n  version: 1.2.3\n  \
                     resolution: \"@s/a@npm:1.2.3\"\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  \
                     resolution: \"app@workspace:.\"\n\n\"b@https://x/b.git\":\n  version: 3.0.0\n  \
                     resolution: \"b@https://x/b.git#commit=1\"\n";
        let berry = format!("# generated\n\n{berry}");
        let m = yarn(&berry);
        assert_eq!(list(&m), ["pkg:npm/%40s/a@1.2.3", "pkg:npm/b@3.0.0"]);
        assert!(!m.partial);
    }

    #[test]
    fn pnpm_stores() {
        // Members with the names as `ustar`, and a long one as a PAX header.
        let member = |name: &str, kind: u8, body: &str| {
            let mut h = [0u8; 512];
            h[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{:011o}", body.len());
            h[124..135].copy_from_slice(size.as_bytes());
            h[156] = kind;
            let mut out = h.to_vec();
            out.extend(body.as_bytes());
            out.resize(out.len().div_ceil(512) * 512, 0);
            out
        };
        let hash = "5debecfe5d5b12fc331c884d132539140d68e036224005693af893b054ba68";
        let long = format!("./v10/index/00/{hash}-@s+a@1.2.3.json");
        let pax = format!("{} path={long}\n", long.len() + 10);
        assert_eq!(pax.len(), long.len() + 10);
        let tar = [
            member("./v10/index/00/", b'5', ""),
            member("x", b'x', &pax),
            member("cut", b'0', "{}"),
            member("./v10/index/01/ab-b@2.0.0.json", b'0', "{}"),
            member("./v10/files/00/ab", b'0', "text"),
            vec![0; 1024],
        ];
        let m = pnpm(&tar.concat()[..]).unwrap();
        assert_eq!(list(&m), ["pkg:npm/%40s/a@1.2.3", "pkg:npm/b@2.0.0"]);
        let sql = "BEGIN;\nINSERT INTO package_index VALUES(unistr('sha512-a+/=\\u0009@s/a@1.2.3'),X'00');\n\
                   INSERT INTO package_index VALUES('sha512-b\tb@2.0.0',X'00');\n\
                   INSERT INTO package_index VALUES('sha512-c\thttps://x/c.tgz',X'00');\n";
        let tar = [member("./v11/index.db.sql", b'0', sql), vec![0; 1024]].concat();
        let m = pnpm(&tar[..]).unwrap();
        assert_eq!(list(&m), ["pkg:npm/%40s/a@1.2.3", "pkg:npm/b@2.0.0"]);
        assert!(m.partial);
        assert_eq!(pnpm(&[0u8; 1024][..]), None);
    }

    #[test]
    fn installed_node_modules() {
        let p = |n: &str, v: &str| format!(r#"{{ "name": "{n}", "version": "{v}" }}"#);
        let (a, b, c) = (p("@s/a", "1.0.0"), p("b", "2.0.0"), p("c", "3.0.0"));
        let files = [
            ("@s/a/package.json", a.as_str()),
            ("@s/a/node_modules/b/package.json", &b),
            (".bun/c@3.0.0/node_modules/c/package.json", &c),
            // The fixture of a test is no dependency.
            (
                "@s/a/test/node_modules/d/package.json",
                &c.replace('c', "d"),
            ),
        ];
        let want = ["pkg:npm/%40s/a@1.0.0", "pkg:npm/b@2.0.0", "pkg:npm/c@3.0.0"];
        for (name, prefix) in [
            ("top", ""),
            ("below", "node_modules/"),
            ("work", "x/y/node_modules/"),
        ] {
            let at: Vec<_> = files
                .iter()
                .map(|(f, t)| (format!("{prefix}{f}"), *t))
                .collect();
            let at: Vec<_> = at.iter().map(|(f, t)| (f.as_str(), *t)).collect();
            let d = Dir::new(name, &at);
            assert_eq!(list(&read(&d.0, "node_modules").unwrap()), want, "{name}");
        }
    }

    #[test]
    fn maven_repositories() {
        let d = Dir::new(
            "m2",
            &[
                (".m2/org/x/lib/1.0/lib-1.0.jar", ""),
                (".m2/org/x/lib/1.0/lib-1.0-sources.jar", ""),
                (".m2/org/x/parent/1/parent-1.pom", ""),
            ],
        );
        let m = read(&d.0, "fetchedMavenDeps").unwrap();
        assert_eq!(
            (list(&m), m.partial),
            (vec!["pkg:maven/org.x/lib@1.0".into()], false)
        );
        let d = Dir::new(
            "gradle",
            &[
                (
                    "https/repo.maven.apache.org/maven2/org/apache/maven/core/3/core-3.jar",
                    "",
                ),
                ("https/jitpack.io/com/github/y/z/1/z-1.aar", ""),
                ("https/h.org/some/place/org/w/v/2/v-2.jar", ""),
                (
                    "https/h.org/some/place/org/w/v/2/v-2.pom",
                    "<groupId>w</groupId><groupId>org.w</groupId>",
                ),
            ],
        );
        let m = read(&d.0, "mitmCache").unwrap();
        let want = [
            "pkg:maven/com.github.y/z@1",
            "pkg:maven/org.apache.maven/core@3",
            "pkg:maven/org.w/v@2",
        ];
        assert_eq!(
            (list(&m), m.partial),
            (want.map(String::from).to_vec(), false)
        );
        let d = Dir::new("ivy", &[("https/h.org/tool.jar", "")]);
        assert!(read(&d.0, "mitmCache").unwrap().partial);
    }

    #[test]
    fn others() {
        let lock = r#"{ "packages": [{ "name": "psr/log", "version": "3.0.2" }], "packages-dev": [{ "name": "x/y", "version": "1" }] }"#;
        let d = Dir::new("php", &[("composer.lock", lock)]);
        let m = read(&d.0, "composerVendor").unwrap();
        assert_eq!(list(&m), ["pkg:composer/psr/log@3.0.2"]);
        let all = r#"{ "packages": [{ "name": "x/y", "version": "1" }], "dev": true }"#;
        let files = [
            ("composer.lock", lock),
            ("vendor/composer/installed.json", all),
        ];
        let d = Dir::new("installed", &files);
        let m = read(&d.0, "composerVendor").unwrap();
        assert_eq!(list(&m), ["pkg:composer/x/y@1"]);

        let hex = "{<<\"name\">>,<<\"jason\">>}.\n{<<\"version\">>,<<\"1.4.4\">>}.\n{<<\"requirements\">>,\n [[{<<\"name\">>,<<\"decimal\">>}]]}.\n";
        let d = Dir::new(
            "mix",
            &[
                ("jason/hex_metadata.config", hex),
                ("fork/mix.exs", "  @version \"0.3.0\"\n"),
                ("none/README", ""),
            ],
        );
        let m = read(&d.0, "mixFodDeps").unwrap();
        assert_eq!(list(&m), ["pkg:generic/fork@0.3.0", "pkg:hex/jason@1.4.4"]);
        assert!(m.partial);

        let d = Dir::new(
            "zig",
            &[
                (
                    "clap-0.11.0-oBajB-HnAQDPCKYzwF7rO3qDFwRcD39Q0DALlTSz5H7e/x",
                    "",
                ),
                (
                    "re-0.0.1-dev.2-ZOxajZ17AADmYCpHFqqoGfaXQiRkXM8B5lYJfir9tqsz.tar.gz",
                    "",
                ),
                (
                    "1220ab/build.zig.zon",
                    ".{\n    .name = \"old\",\n    .version = \"0.2.0\",\n}",
                ),
            ],
        );
        let m = read(&d.0, "zigDeps").unwrap();
        let want = [
            "pkg:generic/clap@0.11.0",
            "pkg:generic/old@0.2.0",
            "pkg:generic/re@0.0.1-dev.2",
        ];
        assert_eq!(list(&m), want);
        assert!(!m.partial);

        let of = |f: &str| nupkg(f).unwrap();
        assert_eq!(of("A.B.13.0.3.nupkg"), ("A.B".into(), "13.0.3".into()));
        assert_eq!(
            of("Log4Net.2.0.8-rc.1.nupkg"),
            ("Log4Net".into(), "2.0.8-rc.1".into())
        );
        assert_eq!(nupkg("x.tar.gz"), None);
    }
}
