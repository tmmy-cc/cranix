//! The patches of a package, and the vulnerabilities they fix.
//!
//! A patch fixes a CVE when its name or address has the CVE's name, or when
//! its address is a commit that the advisory gives as the fix. Patches that
//! only touch tests, that are one part of a fix, and that take a commit back,
//! fix none.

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
    /// The algorithm and the hexadecimal digest of the file, such as
    /// `("sha256", …)`.
    pub hash: Option<(String, String)>,
    /// The CVEs that its name or address has.
    pub cves: Vec<String>,
    /// Whether it has only a part of the commit at its address, or its name
    /// says that it is no complete fix.
    pub partial: bool,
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
                "revert"
                    | "reverts"
                    | "reverted"
                    | "backout"
                    | "regression"
                    | "test"
                    | "tests"
                    | "testsuite"
                    | "part"
                    | "partial"
                    | "prereq"
                    | "prerequisite"
                    | "prerequisites"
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

/// The address of a commit in the repository at `repo`, for the hosts whose
/// addresses are known.
pub fn commit_url(repo: &str, commit: &str) -> Option<String> {
    let repo = repo.trim_end_matches('/');
    let host = repo.strip_prefix("https://")?.split('/').next()?;
    if host == "git.kernel.org" {
        return Some(format!("{repo}/commit/?id={commit}"));
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if host == "github.com" {
        Some(format!("{repo}/commit/{commit}"))
    } else if host.starts_with("gitlab.") {
        Some(format!("{repo}/-/commit/{commit}"))
    } else {
        None
    }
}

/// A name for the pull request on GitHub that `url` shows, and the address of
/// its patch.
pub fn pull_request(url: &str) -> Option<(String, String)> {
    let path = url.strip_prefix("https://github.com/")?;
    let path = path.split(['?', '#']).next()?;
    let parts: Vec<&str> = path.split('/').collect();
    let [owner, repo, "pull", n, ..] = parts[..] else {
        return None;
    };
    n.parse::<u64>().ok()?;
    Some((
        format!("{owner}-{repo}-pull-{n}"),
        format!("https://github.com/{owner}/{repo}/pull/{n}.patch"),
    ))
}

/// The address of the patch of the commit that `url` shows.
pub fn patch_url(url: &str) -> Option<String> {
    let commit = commit(url)?;
    let url = url.split('#').next()?;
    let (scheme, rest) = url.split_once("://")?;
    if !matches!(scheme, "https" | "http") {
        return None;
    }
    // A patch that somebody changed on the way could hide a vulnerability.
    // Only a server on this machine needs no TLS.
    let scheme = match rest.starts_with("127.0.0.1:") {
        true => scheme,
        false => "https",
    };
    let base = |mark: &str| rest.split_once(mark).map(|(b, _)| b);
    if let Some(b) = rest.strip_prefix("git.kernel.org/").and(base("/c/")) {
        // `git.kernel.org/stable/c/…` and `git.kernel.org/linus/c/…`.
        let repo = match b {
            "git.kernel.org/stable" => "stable/linux.git",
            "git.kernel.org/linus" => "torvalds/linux.git",
            _ => return None,
        };
        return Some(format!(
            "https://git.kernel.org/pub/scm/linux/kernel/git/{repo}/patch/?id={commit}"
        ));
    }
    if let Some(b) = base("/-/commit/") {
        return Some(format!("https://{b}/-/commit/{commit}.patch"));
    }
    if rest.starts_with("github.com/") {
        // A commit of a pull request is one of the repository.
        let repo: Vec<&str> = rest.split('/').take(3).collect();
        return Some(format!("https://{}/commit/{commit}.patch", repo.join("/")));
    }
    let shown = base("/commit/?").or(base("/commit?")).or(base("/patch/?"));
    if let Some(b) = shown {
        return Some(format!("{scheme}://{b}/patch/?id={commit}"));
    }
    let b = base("a=commit").or(base("a=patch"))?;
    Some(format!("{scheme}://{b}a=patch;h={commit}"))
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

/// Whether `fetchpatch` leaves out files or hunks, by the words of its
/// `postFetch`.
fn selects(post_fetch: &[String]) -> bool {
    // `relative` is an option of `lsdiff`, and `includes` and `excludes` are
    // options of the last `filterdiff`.
    let files = post_fetch
        .iter()
        .skip_while(|w| *w != "lsdiff")
        .take_while(|w| *w != "\"$out\"")
        .any(|w| w.starts_with('-'));
    files
        || post_fetch.iter().any(|w| {
            matches!(w.as_str(), "-i" | "-x") || w.starts_with("--hunks") || w.starts_with("-#")
        })
}

/// Whether `drv` applies its patches as they are.
fn applies(drv: &Derivation) -> bool {
    let set = |v: &Value| !matches!(v, Value::Null | Value::Bool(false)) && *v != "";
    let skipped = drv.env.get("dontPatch").is_some_and(|v| !v.is_empty())
        || drv
            .env
            .get("__json")
            .and_then(|j| serde_json::from_str::<Value>(j).ok())
            .is_some_and(|j| set(&j["dontPatch"]));
    let reverse = |f: &String| f == "-R" || f == "--reverse";
    !skipped && !attr(drv, "patchFlags").iter().any(reverse)
}

/// The `patches` of `drv` in order.
pub fn of(store: &Store, drv: &Derivation) -> Vec<Patch> {
    let paths = attr(drv, "patches");
    if paths.is_empty() || !applies(drv) {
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
                let post = attr(d, "postFetch");
                taken_back = post
                    .windows(3)
                    .any(|w| w == ["interdiff", "\"$out\"", "/dev/null"]);
                out.partial = selects(&post);
                out.url = url(d).filter(|_| !taken_back);
                let o = &d.outputs["out"];
                if !o.hash_algo.starts_with("r:") && !o.hash.is_empty() {
                    out.hash = Some((o.hash_algo.clone(), o.hash.clone()));
                }
            } else if drv.input_srcs.contains(&path)
                && let Ok(data) = std::fs::read(store.resolve(p))
            {
                let hash = cranix_core::hash::Hash::sha256(&data).to_base16();
                out.hash = Some(("sha256".into(), hash));
            }
            if no_fix(&out.name) {
                out.partial = true;
            } else if !taken_back {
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
    fn addresses_of_patches() {
        let c = "0123456789abcdef0123456789abcdef01234567";
        for (url, want) in [
            (
                "https://github.com/o/r/commit/C",
                "https://github.com/o/r/commit/C.patch",
            ),
            (
                "https://github.com/o/r/pull/7/commits/C",
                "https://github.com/o/r/commit/C.patch",
            ),
            (
                "https://gitlab.gnome.org/G/x/-/commit/C",
                "https://gitlab.gnome.org/G/x/-/commit/C.patch",
            ),
            (
                "https://git.kernel.org/stable/c/C",
                "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/patch/?id=C",
            ),
            (
                "https://git.example.org/cgit/x.git/commit/?h=v1&id=C",
                "https://git.example.org/cgit/x.git/patch/?id=C",
            ),
            (
                "https://git.example.org/gitweb/?p=x.git;a=commitdiff;h=C",
                "https://git.example.org/gitweb/?p=x.git;a=patch;h=C",
            ),
        ] {
            let got = patch_url(&url.replace('C', c));
            assert_eq!(got, Some(want.replace('C', c)), "{url}");
        }
        assert_eq!(patch_url("https://github.com/o/r/pull/7"), None);
        for url in [
            "https://github.com/o/r/pull/7",
            "https://github.com/o/r/pull/7/files#x",
        ] {
            let patch = "https://github.com/o/r/pull/7.patch".to_string();
            assert_eq!(pull_request(url), Some(("o-r-pull-7".into(), patch)));
        }
        assert_eq!(pull_request("https://github.com/o/r/issues/7"), None);
        for (repo, want) in [
            (
                "https://github.com/o/r.git",
                Some("https://github.com/o/r/commit/c"),
            ),
            (
                "https://gitlab.com/o/r",
                Some("https://gitlab.com/o/r/-/commit/c"),
            ),
            (
                "https://git.kernel.org/x/linux.git",
                Some("https://git.kernel.org/x/linux.git/commit/?id=c"),
            ),
            ("https://example.org/r.git", None),
        ] {
            assert_eq!(commit_url(repo, "c").as_deref(), want);
        }
    }

    #[test]
    fn names() {
        assert_eq!(
            cves("28-cve-2022-0529-and-CVE_2022_0530.patch"),
            ["CVE-2022-0529", "CVE-2022-0530"]
        );
        assert!(cves("CVE-2022-12.patch").is_empty());
        assert!(no_fix("revert-CVE-2022-0529.patch") && no_fix("CVE-2022-0529_tests.patch"));
        assert!(
            no_fix("CVE-2023-25826.prerequisite.0.patch") && no_fix("CVE-2021-27815-part-1.patch")
        );
        assert!(!no_fix("CVE-2022-0529-latest.patch"));
    }

    #[test]
    fn selections() {
        let words = |s: &str| s.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        let all = r#"lsdiff \ \ "$out" \ | xargs -I{} filterdiff \ --include={} \ --clean "$out""#;
        assert!(!selects(&words(all)));
        assert!(selects(&words(&all.replacen(
            "lsdiff",
            "lsdiff -p1 -i include/'*'",
            1
        ))));
        assert!(selects(&words(&all.replacen(
            "--clean",
            "--hunks=1,2 --clean",
            1
        ))));
        for option in ["-x 'CHANGES'", "-i 'src/*'"] {
            let last = format!(
                r#"{all} > "$tmpfile" filterdiff \\ -p1 \\ {option} \\ "$tmpfile" > "$out""#
            );
            assert!(selects(&words(&last)), "{option}");
        }
        let last = format!(r#"{all} > "$tmpfile" filterdiff \\ -p1 \\ \\ "$tmpfile" > "$out""#);
        assert!(!selects(&words(&last)));
        assert!(!selects(&words("mv a b")));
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
