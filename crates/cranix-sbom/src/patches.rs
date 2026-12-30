//! The patches of a package, and the vulnerabilities they fix.
//!
//! A patch fixes a CVE when its name or address has the CVE's name, or when
//! its address is a commit that the advisory gives as the fix. Patches that
//! only touch tests, and patches that take a commit back, fix none.

use std::collections::{BTreeMap, BTreeSet};

use cranix_core::derivation::Derivation;
use cranix_store::Store;
use serde_json::Value;

/// A patch that a derivation applies.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Patch {
    pub name: String,
    /// Where it was downloaded from.
    pub url: Option<String>,
    /// The SHA-256 of the file, in hexadecimal.
    pub sha256: Option<String>,
    /// The CVEs that its name or address has.
    pub cves: Vec<String>,
}

/// The CVEs that `text` names, in upper case.
fn cves(text: &str) -> Vec<String> {
    static CVE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = CVE.get_or_init(|| regex::Regex::new(r"(?i)CVE[-_](\d{4})[-_](\d{4,})").unwrap());
    let found: BTreeSet<String> = re
        .captures_iter(text)
        .map(|c| format!("CVE-{}-{}", &c[1], &c[2]))
        .collect();
    found.into_iter().collect()
}

/// Whether the name of a patch says that it does something else than to fix
/// what it names.
fn no_fix(name: &str) -> bool {
    name.to_lowercase()
        .split(|c: char| !c.is_ascii_alphabetic())
        .any(|w| {
            matches!(
                w,
                "revert" | "reverts" | "reverted" | "regression" | "test" | "tests"
            )
        })
}

/// The commit that an address shows. A comparison of two commits shows
/// neither, and the revision that a file is taken from is no commit shown.
pub fn commit(url: &str) -> Option<String> {
    static COMMIT: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = COMMIT.get_or_init(|| {
        regex::Regex::new(
            r"(?:/commits?/|/(?:commit|patch)/?\?(?:[^#]*[&;])?id=|a=(?:commit|commitdiff|patch|commitdiff_plain)[;&](?:[^#]*[;&])?h=|/c/)([0-9a-fA-F]{40})(?:[^0-9a-zA-Z]|$)",
        )
        .unwrap()
    });
    if ["..", "/plain/", "/raw/", "/blob/"]
        .iter()
        .any(|w| url.contains(w))
    {
        return None;
    }
    Some(re.captures(url)?[1].to_lowercase())
}

/// The words of an attribute of `drv`, from its environment or its structured
/// attributes.
pub fn attr(drv: &Derivation, name: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Some(v) = drv.env.get(name) {
        out.extend(v.split_whitespace().map(str::to_string));
    }
    if let Some(attrs) = drv
        .env
        .get("__json")
        .and_then(|j| serde_json::from_str::<Value>(j).ok())
    {
        match &attrs[name] {
            Value::String(v) => out.extend(v.split_whitespace().map(str::to_string)),
            Value::Array(l) => out.extend(l.iter().filter_map(|v| v.as_str().map(str::to_string))),
            _ => {}
        }
    }
    out
}

/// The address of a download.
pub fn url(drv: &Derivation) -> Option<String> {
    ["url", "urls"]
        .iter()
        .flat_map(|k| attr(drv, k))
        .find(|u| !u.is_empty())
}

/// The `patches` of `drv` in order.
pub fn of(store: &Store, drv: &Derivation) -> Vec<Patch> {
    let paths = attr(drv, "patches");
    if paths.is_empty() {
        return Vec::new();
    }
    let mut downloads: BTreeMap<String, Derivation> = BTreeMap::new();
    for d in drv.input_drvs.keys() {
        if let Ok(i) = store.read_derivation(d)
            && i.is_fixed_output()
            && let Some(p) = i.outputs.get("out").and_then(|o| o.path.as_ref())
        {
            downloads.insert(store.dir.print(p), i);
        }
    }
    paths
        .iter()
        .filter_map(|p| {
            let path = store.dir.parse(p).ok()?;
            let mut out = Patch {
                name: path.name().to_string(),
                ..Default::default()
            };
            let mut taken_back = false;
            if let Some(d) = downloads.get(p) {
                // `fetchpatch` with `revert = true` turns the patch around.
                taken_back = attr(d, "postFetch")
                    .windows(3)
                    .any(|w| w == ["interdiff", "\"$out\"", "/dev/null"]);
                out.url = url(d).filter(|_| !taken_back);
                let o = &d.outputs["out"];
                if o.hash_algo == "sha256" && !o.hash.is_empty() {
                    out.sha256 = Some(o.hash.clone());
                }
            }
            if out.sha256.is_none()
                && let Ok(data) = std::fs::read(store.resolve(p))
            {
                out.sha256 = Some(cranix_core::hash::Hash::sha256(&data).to_base16());
            }
            if !taken_back && !no_fix(&out.name) {
                out.cves = cves(&format!(
                    "{} {}",
                    out.name,
                    out.url.as_deref().unwrap_or("")
                ));
            }
            Some(out)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0e1dce62e27f79be9d6552487787a19b7f95cfbf";

    #[test]
    fn names() {
        assert_eq!(
            cves("28-cve-2022-0529-and-CVE_2022_0530.patch"),
            ["CVE-2022-0529", "CVE-2022-0530"]
        );
        assert!(cves("CVE-2022-12.patch").is_empty());
        assert!(no_fix("revert-CVE-2022-0529.patch") && no_fix("CVE-2022-0529_tests.patch"));
        assert!(!no_fix("CVE-2022-0529-latest.patch"));
    }

    #[test]
    fn commits() {
        for u in [
            "https://github.com/a/b/commit/@.patch?full_index=1",
            "https://github.com/a/b/pull/1/commits/@.patch",
            "https://gitlab.com/a/b/-/commit/@.diff",
            "https://git.example.org/b.git/patch/?id=@",
            "https://git.example.org/b.git/commit/?h=main&id=@",
            "https://example.org/gitweb/?p=glibc.git;a=commitdiff_plain;h=@",
            "https://git.kernel.org/stable/c/@",
        ] {
            assert_eq!(commit(&u.replace('@', A)).as_deref(), Some(A), "{u}");
        }
        for u in [
            "https://raw.githubusercontent.com/a/b/@/x.patch",
            "https://github.com/a/b/raw/@/commit.patch",
            "https://github.com/a/b/compare/@...main.patch",
            "https://github.com/a/b/commit/@f.patch",
            "https://git.example.org/b.git/plain/patch?id=@",
        ] {
            assert_eq!(commit(&u.replace('@', A)), None, "{u}");
        }
    }
}
