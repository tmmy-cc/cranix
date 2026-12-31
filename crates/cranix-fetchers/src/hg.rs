//! Mercurial inputs through the `hg` command line tool, as in Nix: local
//! working trees with uncommitted changes copy their tracked files, and
//! everything else is pulled into a clone in the store's state directory
//! and exported with `hg archive`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cranix_core::hash::Hash;
use cranix_store::Store;

use crate::attrs::{Attr, Attrs, get_int, get_str, req_str};
use crate::input::{Input, Tree};
use crate::url::parse_url;
use crate::{Result, TempDir, cache};

fn hg(args: &[&str]) -> Result<String> {
    let out = Command::new("hg")
        .args(args)
        .env("HGPLAIN", "")
        // The configuration of a repository can name hooks and extensions.
        .env("HGRCSKIPREPO", "1")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("running hg: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "program 'hg' failed ({}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Whether the URL names a local repository, and the path or URL `hg`
/// is given.
fn actual_url(input: &Input) -> Result<(bool, String)> {
    let u = parse_url(&req_str(&input.attrs, "url")?)?;
    let local = u.scheme == "file";
    Ok((local, if local { u.path } else { u.base }))
}

pub fn local_path(input: &Input) -> Option<String> {
    let (local, url) = actual_url(input).ok()?;
    let unlocked = input.get_ref().ok()?.is_none() && input.get_rev().ok()?.is_none();
    (local && unlocked).then_some(url)
}

pub fn put_file(input: &Input, rel: &str, contents: &str) -> Result<()> {
    let dir = local_path(input).ok_or_else(|| {
        format!(
            "cannot commit '{rel}' to Mercurial repository '{}' because it's not a working tree",
            input
        )
    })?;
    let p = Path::new(&dir).join(rel);
    crate::storeutil::write_below(Path::new(&dir), rel, contents)?;
    hg(&["add", "-R", &dir, &p.to_string_lossy()])?;
    Ok(())
}

fn cache_dir(store: &Store, url: &str) -> PathBuf {
    store
        .state_dir()
        .join("hg")
        .join(Hash::sha256(url.as_bytes()).to_nix32())
}

pub fn fetch(store: &Store, orig: &Input) -> Result<(Tree, Input)> {
    let mut input = orig.clone();
    let name = input.get_name();
    let (local, url) = actual_url(&input)?;
    if input.get_ref()?.is_none()
        && input.get_rev()?.is_none()
        && local
        && Path::new(&url).join(".hg").exists()
    {
        let clean = hg(&["status", "-R", &url, "--modified", "--added", "--removed"])?.is_empty();
        if !clean {
            let s = crate::settings();
            if !s.allow_dirty {
                return Err(format!("Mercurial tree '{url}' is unclean"));
            }
            if s.warn_dirty {
                crate::warn(format!("Mercurial tree '{url}' is unclean"));
            }
            input.set("ref", hg(&["branch", "-R", &url])?.trim_end().to_string());
            let files = hg(&[
                "status",
                "-R",
                &url,
                "--clean",
                "--modified",
                "--added",
                "--no-status",
                "--print0",
            ])?;
            let mut keep: BTreeSet<String> = BTreeSet::new();
            for f in files.split('\0').filter(|f| !f.is_empty()) {
                let mut p = f;
                keep.insert(p.to_string());
                while let Some(i) = p.rfind('/') {
                    p = &p[..i];
                    keep.insert(p.to_string());
                }
            }
            let tree = Tree::Dir {
                path: PathBuf::from(&url),
                keep: Some(Box::new(move |r: &str| keep.contains(r))),
                tmp: None,
            };
            return Ok((tree, input));
        }
    }
    if input.get_ref()?.is_none() {
        input.set("ref", "default");
    }
    let r#ref = input.get_ref()?.unwrap_or_default();
    let rev_key = |rev: &str| -> Attrs {
        [
            (
                "store".to_string(),
                Attr::Str(store.dir.as_str().to_string()),
            ),
            ("name".to_string(), Attr::Str(name.clone())),
            ("rev".to_string(), Attr::Str(rev.to_string())),
        ]
        .into()
    };
    let result = |mut input: Input, info: &Attrs, tree: Tree| -> Result<(Tree, Input)> {
        input.set("revCount", get_int(info, "revCount")?.unwrap_or(0));
        Ok((tree, input))
    };
    let ref_key: Attrs = [
        ("url".to_string(), Attr::Str(url.clone())),
        ("ref".to_string(), Attr::Str(r#ref.clone())),
    ]
    .into();
    if input.get_rev()?.is_none()
        && let Some(v) = cache::lookup_fresh(store, "hgRefToRev", &ref_key)
        && let Some(rev) = get_str(&v, "rev")?
    {
        input.set("rev", crate::input::parse_rev(&rev)?);
    }
    if let Some(rev) = input.get_rev()?
        && let Some((info, sp, _)) = cache::lookup_path(store, "hgRev", &rev_key(&rev))
    {
        return result(input, &info, Tree::Store(sp));
    }
    let dir = cache_dir(store, &url);
    let d = dir.to_string_lossy().into_owned();
    let have = match input.get_rev()? {
        Some(rev) => {
            dir.exists()
                && hg(&["log", "-R", &d, "-r", &rev, "--template", "1"]).is_ok_and(|s| s == "1")
        }
        None => false,
    };
    if !have {
        if dir.exists() {
            hg(&["pull", "-R", &d, "--", &url])?;
        } else {
            std::fs::create_dir_all(dir.parent().unwrap()).map_err(|e| e.to_string())?;
            hg(&["clone", "--noupdate", "--", &url, &d])?;
        }
    }
    let want = input.get_rev()?.unwrap_or_else(|| r#ref.clone());
    let out = hg(&[
        "log",
        "-R",
        &d,
        "-r",
        &want,
        "--template",
        "{node} {rev} {branch}",
    ])?;
    let t: Vec<&str> = out.split_whitespace().collect();
    if t.len() != 3 {
        return Err(format!("unexpected output of 'hg log': {out}"));
    }
    let rev = crate::input::parse_rev(t[0])?;
    input.set("rev", rev.clone());
    input.set("ref", t[2]);
    let info: Attrs = [(
        "revCount".to_string(),
        Attr::Int(
            t[1].parse()
                .map_err(|_| format!("bad revision number '{}'", t[1]))?,
        ),
    )]
    .into();
    if let Some((info, sp, _)) = cache::lookup_path(store, "hgRev", &rev_key(&rev)) {
        return result(input, &info, Tree::Store(sp));
    }
    let tmp = TempDir::new_in(&store.state_dir().join("tmp"), "hg")?;
    let dest = tmp.path().join("archive");
    hg(&["archive", "-R", &d, "-r", &rev, &dest.to_string_lossy()])?;
    let _ = std::fs::remove_file(dest.join(".hg_archival.txt"));
    let sp = crate::storeutil::move_to_store(store, &dest, &name)?;
    if orig.get_rev()?.is_none() {
        cache::upsert(
            store,
            "hgRefToRev",
            &ref_key,
            &[("rev".to_string(), Attr::Str(rev.clone()))].into(),
        );
    }
    cache::upsert_path(store, "hgRev", &rev_key(&rev), &info, &sp);
    result(input, &info, Tree::Store(sp))
}
