//! `github:`, `gitlab:` and `sourcehut:` inputs: refs are resolved through
//! the forge's API and revisions are fetched as tarball archives.

use cranix_store::Store;

use crate::attrs::{Attr, Attrs, get_int, get_str, req_str};
use crate::input::{Input, Tree, parse_rev};
use crate::url::{self, ParsedUrl};
use crate::{Result, TempDir, cache, storeutil};

pub fn from_url(u: &ParsedUrl) -> Result<Input> {
    // `owner%2Fgroup` is one part, so the parts are decoded on their own.
    let raw = u.base.split_once(':').map_or("", |(_, p)| p);
    let raw = match &u.authority {
        Some(a) => &raw[2 + a.len()..],
        None => raw,
    };
    let mut parts = Vec::new();
    for p in raw.split('/').filter(|p| !p.is_empty()) {
        parts.push(url::percent_decode(p)?);
    }
    let mut a = Attrs::new();
    match parts.len() {
        0 | 1 => return Err(format!("URL '{}' is invalid", u.url)),
        2 => {}
        3 if url::rev_regex().is_match(&parts[2]) => {
            a.insert("rev".into(), Attr::Str(parse_rev(&parts[2])?));
        }
        _ => {
            a.insert("ref".into(), Attr::Str(parts[2..].join("/")));
        }
    }
    for (k, v) in &u.query {
        let what = match k.as_str() {
            "rev" => "commit hashes",
            "ref" => "branch/tag names",
            "host" | "narHash" => "",
            _ => {
                return Err(format!("URL '{}' contains unknown parameter '{k}'", u.url));
            }
        };
        if a.contains_key(k) {
            return Err(format!("URL '{}' contains multiple {what}", u.url));
        }
        let v = match k.as_str() {
            "rev" => parse_rev(v)?,
            _ => v.clone(),
        };
        a.insert(k.clone(), Attr::Str(v));
    }
    a.insert("type".into(), Attr::Str(u.scheme.clone()));
    a.insert("owner".into(), Attr::Str(parts[0].clone()));
    a.insert("repo".into(), Attr::Str(parts[1].clone()));
    Input::from_attrs(a)
}

/// Fails for attributes that name no repository, branch or host.
pub fn check(a: &Attrs) -> Result<()> {
    req_str(a, "owner")?;
    req_str(a, "repo")?;
    let (r, rev) = (get_str(a, "ref")?, get_str(a, "rev")?);
    let json = || crate::attrs::to_json_string(a);
    if let (Some(r), Some(rev)) = (&r, &rev) {
        return Err(format!(
            "input {} contains both a commit hash ('{rev}') and a branch/tag name ('{r}')",
            json()
        ));
    }
    if r.is_some_and(|r| url::is_bad_git_ref(&r)) {
        return Err(format!(
            "input {} contains an invalid branch/tag name",
            json()
        ));
    }
    let bad = |c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-';
    if get_str(a, "host")?.is_some_and(|h| h.contains(bad)) {
        return Err(format!(
            "input {} contains an invalid instance host",
            json()
        ));
    }
    Ok(())
}

fn host(i: &Input) -> String {
    let default = match i.ty().as_str() {
        "gitlab" => "gitlab.com",
        "sourcehut" => "git.sr.ht",
        _ => "github.com",
    };
    get_str(&i.attrs, "host")
        .ok()
        .flatten()
        .unwrap_or_else(|| default.into())
}

/// The token for the longest of `HOST/OWNER/REPO`, `HOST/OWNER` and `HOST`
/// that has one.
fn access_token<'a>(
    tokens: impl IntoIterator<Item = (&'a String, &'a String)>,
    i: &Input,
    host: &str,
) -> Option<String> {
    let part = |k| get_str(&i.attrs, k).ok().flatten().unwrap_or_default();
    let whole = format!("{host}/{}/{}", part("owner"), part("repo"));
    tokens
        .into_iter()
        .filter(|(k, _)| {
            whole
                .strip_prefix(k.as_str())
                .is_some_and(|r| r.is_empty() || r.starts_with('/'))
        })
        .max_by_key(|(k, _)| k.len())
        .map(|(_, t)| t.clone())
}

fn auth_headers(i: &Input, host: &str) -> Vec<(String, String)> {
    let Some(tok) = access_token(&crate::settings().access_tokens, i, host) else {
        return Vec::new();
    };
    match i.ty().as_str() {
        "github" => vec![("Authorization".into(), format!("token {tok}"))],
        "gitlab" => match tok.split_once(':') {
            Some(("OAuth2", t)) => vec![("Authorization".into(), format!("Bearer {t}"))],
            Some(("PAT", t)) => vec![("PRIVATE-TOKEN".into(), t.to_string())],
            _ => {
                crate::warn(format!("Unrecognized access token for host '{host}'"));
                Vec::new()
            }
        },
        _ => vec![("Authorization".into(), format!("Bearer {tok}"))],
    }
}

fn read_json(store: &Store, url: &str, headers: &[(String, String)]) -> Result<serde_json::Value> {
    let f = crate::download::download_file(store, url, "source", &headers.to_vec())?;
    let text = std::fs::read_to_string(storeutil::real_path(store, &f.store_path))
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&text).map_err(|e| format!("parsing response of '{url}': {e}"))
}

fn rev_from_ref(store: &Store, i: &Input) -> Result<String> {
    let h = host(i);
    let owner = req_str(&i.attrs, "owner")?;
    let repo = req_str(&i.attrs, "repo")?;
    let r = i.get_ref()?.unwrap_or_else(|| "HEAD".into());
    let headers = auth_headers(i, &h);
    let encoded = url::percent_encode(&r, "/");
    match i.ty().as_str() {
        "github" => {
            let u = if h == "github.com" {
                format!("https://api.{h}/repos/{owner}/{repo}/commits/{encoded}")
            } else {
                format!("https://{h}/api/v3/repos/{owner}/{repo}/commits/{encoded}")
            };
            let j = read_json(store, &u, &headers)?;
            let sha = j
                .get("sha")
                .and_then(|s| s.as_str())
                .ok_or_else(|| format!("unexpected response from '{u}'"))?;
            parse_rev(sha)
        }
        "gitlab" => {
            let project = project(&owner, &repo);
            let u = format!(
                "https://{h}/api/v4/projects/{project}/repository/commits?ref_name={encoded}"
            );
            let j = read_json(store, &u, &headers)?;
            let sha = j
                .get(0)
                .and_then(|c| c.get("id"))
                .and_then(|s| s.as_str())
                .ok_or_else(|| format!("No commits returned by GitLab API -- '{u}'"))?;
            parse_rev(sha)
        }
        _ => {
            let base = format!("https://{h}/{owner}/{repo}");
            let mut r = r;
            if r == "HEAD" {
                let f = crate::download::download_file(
                    store,
                    &format!("{base}/HEAD"),
                    "source",
                    &headers,
                )?;
                let s = std::fs::read_to_string(storeutil::real_path(store, &f.store_path))
                    .map_err(|e| e.to_string())?;
                let line = s.lines().next().unwrap_or("");
                r = line
                    .strip_prefix("ref: ")
                    .ok_or_else(|| {
                        format!("unable to resolve HEAD ref for SourceHut repo '{base}'")
                    })?
                    .trim()
                    .to_string();
            }
            let f = crate::download::download_file(
                store,
                &format!("{base}/info/refs"),
                "source",
                &headers,
            )?;
            let s = std::fs::read_to_string(storeutil::real_path(store, &f.store_path))
                .map_err(|e| e.to_string())?;
            let want: Vec<String> = if r.starts_with("refs/") {
                vec![r.clone()]
            } else {
                vec![format!("refs/heads/{r}"), format!("refs/tags/{r}")]
            };
            for line in s.lines() {
                if let Some((sha, name)) = line.split_once('\t')
                    && want.iter().any(|w| w == name)
                {
                    return parse_rev(sha);
                }
            }
            Err(format!(
                "unable to resolve ref '{r}' for SourceHut repo '{base}'"
            ))
        }
    }
}

/// A project of the GitLab API; the owner may be a group in a group.
fn project(owner: &str, repo: &str) -> String {
    url::percent_encode(&format!("{owner}/{repo}"), "")
}

fn archive_url(i: &Input, rev: &str) -> Result<(String, Vec<(String, String)>)> {
    let h = host(i);
    let owner = req_str(&i.attrs, "owner")?;
    let repo = req_str(&i.attrs, "repo")?;
    let headers = auth_headers(i, &h);
    let project = project(&owner, &repo);
    let u = match i.ty().as_str() {
        "github" if h != "github.com" => {
            format!("https://{h}/api/v3/repos/{owner}/{repo}/tarball/{rev}")
        }
        "github" if headers.is_empty() => {
            format!("https://{h}/{owner}/{repo}/archive/{rev}.tar.gz")
        }
        "github" => format!("https://api.{h}/repos/{owner}/{repo}/tarball/{rev}"),
        "gitlab" => {
            format!("https://{h}/api/v4/projects/{project}/repository/archive.tar.gz?sha={rev}")
        }
        _ => format!("https://{h}/{owner}/{repo}/archive/{rev}.tar.gz"),
    };
    Ok((u, headers))
}

pub fn fetch(store: &Store, input: &Input) -> Result<(Tree, Input)> {
    let mut i = input.clone();
    if i.get_ref()?.is_none() {
        i.set("ref", "HEAD");
    }
    let rev = match i.get_rev()? {
        Some(r) => r,
        None => rev_from_ref(store, &i)?,
    };
    i.attrs.remove("ref");
    i.set("rev", rev.clone());
    // An archive does not prove its revision, so that only the host it came
    // from can vouch for it.
    let key: Attrs = [
        ("host".to_string(), Attr::Str(host(&i))),
        ("rev".to_string(), Attr::Str(rev.clone())),
    ]
    .into();
    if let Some((v, sp, _)) = cache::lookup_path(store, "gitRevToSource", &key)
        && let Ok(Some(lm)) = get_int(&v, "lastModified")
    {
        i.set("lastModified", lm);
        return Ok((Tree::Store(sp), i));
    }
    let (u, headers) = archive_url(&i, &rev)?;
    crate::say(crate::LEVEL_TALKATIVE, &format!("downloading '{u}'"));
    let tmp = TempDir::new_in(&store.state_dir().join("tmp"), "forge")?;
    let file = tmp.path().join("archive");
    crate::download::download(&u, &headers, None, &file)?;
    let dest = tmp.path().join("unpacked");
    std::fs::create_dir(&dest).map_err(|e| e.to_string())?;
    let lm = crate::tar::unpack(&file, &dest)?;
    let root = crate::tar::singleton_root(&dest);
    let sp = storeutil::move_to_store(store, &root, "source")?;
    cache::upsert_path(
        store,
        "gitRevToSource",
        &key,
        &[("lastModified".to_string(), Attr::Int(lm))].into(),
        &sp,
    );
    i.set("lastModified", lm);
    Ok((Tree::Store(sp), i))
}
