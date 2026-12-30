//! Nix's URL of a local store: `local`, `local?PARAMS` or
//! `local://ROOT?PARAMS`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cranix_fetchers::url::{percent_decode, percent_encode};
use cranix_store::Store;

/// The root and the parameters, not decoded.
fn split(s: &str) -> Option<(&str, &str)> {
    let (base, query) = s.split_once('?').unwrap_or((s, ""));
    let root = match base {
        "local" => "",
        _ => base.strip_prefix("local://")?,
    };
    Some((root, query))
}

pub fn is_local(s: &str) -> bool {
    split(s).is_some()
}

/// The parameters of a local store URL; `None` for anything else. `local`
/// alone is the system store at `/nix`.
pub fn parse(s: &str) -> Result<Option<BTreeMap<String, String>>, String> {
    let Some((root, query)) = split(s) else {
        return Ok(None);
    };
    if s.contains('#') {
        return Err(format!("store URL '{s}' has a fragment"));
    }
    let decode = |part| percent_decode(part).map_err(|e| format!("store URL '{s}': {e}"));
    let mut params = BTreeMap::new();
    for kv in query.split('&').filter(|kv| !kv.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        // The first of several counts.
        params.entry(decode(k)?).or_insert(decode(v)?);
    }
    if !root.is_empty() {
        params.entry("root".into()).or_insert(decode(root)?);
    }
    Ok(Some(params))
}

/// Opens the store that `params` of [`parse`] describe.
pub fn open(params: &BTreeMap<String, String>) -> Result<Store, String> {
    let path = |name| params.get(name).map(Path::new);
    Store::open_local(path("root"), path("store"), path("real"), path("state"))
}

/// The URL with the parameters `params`, as Nix prints it.
pub fn print(params: &BTreeMap<String, String>) -> String {
    let query: Vec<String> = params
        .iter()
        .map(|(k, v)| format!("{k}={}", percent_encode(v, "/:")))
        .collect();
    match query.is_empty() {
        true => "local".into(),
        false => format!("local://?{}", query.join("&")),
    }
}

/// The URL of the store below `root`. The separator at its end tells it from
/// one that the user wrote, see [`name`].
pub fn of_root(root: &Path) -> String {
    let root = percent_encode(&root.to_string_lossy(), "/:");
    format!("local?root={root}&")
}

/// What Nix calls the store `url`: one given by its path is `local`.
pub fn name(url: &str) -> &'static str {
    match is_local(url) && url.contains('?') && !url.ends_with('&') {
        true => "local://",
        false => "local",
    }
}

/// The directory that `uri` names, the root of a store: a word with a slash
/// that is no URL.
pub fn directory(uri: &str) -> Option<PathBuf> {
    let is_path = uri.contains('/') && !uri.contains("://") && !is_local(uri);
    is_path.then(|| std::path::absolute(uri).unwrap_or_else(|_| uri.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        for s in ["local", "local://", "local?"] {
            assert_eq!(parse(s).unwrap(), Some(BTreeMap::new()), "{s}");
        }
        for s in ["/nix", "localhost", "daemon", "ssh://local?root=/r"] {
            assert_eq!(parse(s).unwrap(), None, "{s}");
        }
        let p = parse("local?root=/r&use-roots-daemon=true")
            .unwrap()
            .unwrap();
        assert_eq!((&*p["root"], &*p["use-roots-daemon"]), ("/r", "true"));
        for (value, root) in [
            ("/a%20b", "/a b"),
            ("/a b", "/a b"),
            ("/a+b", "/a+b"),
            ("/a%2525", "/a%25"),
            ("/a=b", "/a=b"),
            ("/a&root=/b", "/a"),
        ] {
            let p = parse(&format!("local://?ro%6ft={value}")).unwrap().unwrap();
            assert_eq!(p["root"], root, "{value}");
        }
        assert!(parse("local?root=/a%zz").is_err());
        assert!(parse("local?root=/a%2").is_err());
        assert!(parse("local?root=/a#b").is_err());
        let p = parse("local:///a%20b?state=/s").unwrap().unwrap();
        assert_eq!((&*p["root"], &*p["state"]), ("/a b", "/s"));
        assert_eq!(parse("local:///a?root=/b").unwrap().unwrap()["root"], "/b");
    }

    #[test]
    fn a_root_round_trips() {
        for root in ["/a b", "/50%20&x=y", "/é+", "/"] {
            let p = parse(&of_root(Path::new(root))).unwrap().unwrap();
            assert_eq!(p["root"], root);
        }
    }
}
