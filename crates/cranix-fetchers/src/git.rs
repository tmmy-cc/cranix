//! Git inputs through the `git` command line tool: local working trees
//! (including uncommitted changes to tracked files), commits of local
//! repositories, and remote repositories mirrored into bare clones in the
//! store's state directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use cranix_core::wire::WriteExt;
use cranix_store::Store;

use crate::attrs::{Attr, Attrs, get_bool, req_str};
use crate::input::{Input, Tree};
use crate::url::parse_url;
use crate::{Result, TempDir, cache};

const NULL_REV: &str = "0000000000000000000000000000000000000000";

/// The settings of a local repository that git gets to see: how its files are
/// stored and compared.
const HARMLESS: [&str; 12] = [
    "core.repositoryformatversion",
    "core.filemode",
    "core.ignorecase",
    "core.precomposeunicode",
    "core.symlinks",
    "core.autocrlf",
    "core.eol",
    "core.safecrlf",
    "core.checkstat",
    "core.trustctime",
    "extensions.objectformat",
    "extensions.refstorage",
];

/// A repository to run git in.
struct Repo {
    dir: PathBuf,
    /// For one of the user: a directory in place of its `.git`.
    git_dir: Option<TempDir>,
}

impl Repo {
    /// A clone that cranix made.
    fn own(dir: &Path) -> Repo {
        Repo {
            dir: dir.to_path_buf(),
            git_dir: None,
        }
    }

    /// The working tree `dir`. Its repository can have come in an archive of
    /// someone else, and its configuration and hooks can name programs in
    /// many ways: filters, monitors, pagers, signature checks, transports.
    /// So git gets a directory with everything but these. Nix uses libgit2,
    /// which runs none of them.
    fn of_user(dir: &Path) -> Result<Repo> {
        let args = ["rev-parse", "--path-format=absolute", "--git-dir"];
        // Fails for a repository of another user.
        let dirs = run(plain(dir), &[&args[..], &["--git-common-dir"]].concat())?;
        let (own, common) = dirs
            .trim_end_matches('\n')
            .split_once('\n')
            .ok_or("unexpected output of 'git rev-parse'")?;
        let (own, common) = (Path::new(own), Path::new(common));
        let tmp = TempDir::new_in(&std::env::temp_dir(), "cranix-git")?;
        let error = |e: std::io::Error| format!("creating '{}': {e}", tmp.path().display());
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).map_err(error)?;
        let link = |from: &Path, name: &str| match fs::symlink_metadata(from.join(name)) {
            Ok(_) => std::os::unix::fs::symlink(from.join(name), tmp.path().join(name)),
            Err(_) => Ok(()),
        };

        let mut settings = harmless_settings(dir)?;
        let reftable =
            settings.get("extensions.refstorage").map(String::as_str) == Some("reftable");
        // The refs of a linked working tree are in two tables then, which one
        // directory cannot hold.
        let head = if reftable && own != common {
            settings.remove("extensions.refstorage");
            let refs = ["for-each-ref", "--format=%(objectname) %(refname)"];
            let refs = run(plain(dir), &refs)?;
            fs::write(tmp.path().join("packed-refs"), refs).map_err(error)?;
            fs::create_dir(tmp.path().join("refs")).map_err(error)?;
            match run(plain(dir), &["symbolic-ref", "--quiet", "HEAD"]) {
                Ok(to) => format!("ref: {to}").into_bytes(),
                Err(_) => run(plain(dir), &["rev-parse", "HEAD"])?.into_bytes(),
            }
        } else {
            for name in ["refs", "packed-refs", "reftable"] {
                link(common, name).map_err(error)?;
            }
            let head = own.join("HEAD");
            match fs::read_link(&head) {
                // The old form of a symbolic ref.
                Ok(to) if to.starts_with("refs") => format!("ref: {}\n", to.display()).into_bytes(),
                _ => fs::read(&head).map_err(|e| format!("reading '{}': {e}", head.display()))?,
            }
        };
        fs::write(tmp.path().join("HEAD"), head).map_err(error)?;
        for name in ["objects", "info", "shallow"] {
            link(common, name).map_err(error)?;
        }
        // Git makes the first index where a link leads, too.
        std::os::unix::fs::symlink(own.join("index"), tmp.path().join("index")).map_err(error)?;
        for e in fs::read_dir(own).map_err(|e| format!("reading '{}': {e}", own.display()))? {
            let name = e.map_err(error)?.file_name();
            let name = name.to_string_lossy();
            let hash = name.strip_prefix("sharedindex.");
            if hash.is_some_and(|h| h.bytes().all(|c| c.is_ascii_hexdigit())) {
                link(own, &name).map_err(error)?;
            }
        }
        // The other part of a split index would be written to this directory.
        let mut config = String::from("[core]\n\tsplitIndex = false\n");
        for (key, v) in settings {
            let (section, name) = key.split_once('.').unwrap_or_default();
            config.push_str(&format!("[{section}]\n\t{name} = {v}\n"));
        }
        fs::write(tmp.path().join("config"), config).map_err(error)?;
        Ok(Repo {
            dir: dir.to_path_buf(),
            git_dir: Some(tmp),
        })
    }

    fn command(&self) -> Command {
        let mut cmd = plain(&self.dir);
        if let Some(d) = &self.git_dir {
            cmd.env("GIT_DIR", d.path())
                .env("GIT_WORK_TREE", &self.dir)
                .env("GIT_OPTIONAL_LOCKS", "0");
        }
        cmd
    }
}

fn plain(dir: &Path) -> Command {
    let mut cmd = Command::new("git");
    // A monitor would stay behind for each directory.
    cmd.args(["--no-pager", "-c", "core.fsmonitor=false"]);
    cmd.args(["-c", "core.hooksPath=/dev/null", "-C"]).arg(dir);
    // A hook that runs cranix has these for a repository of its own.
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(name);
    }
    // A repository can name the program that fetches what it lacks.
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    cmd
}

/// The [`HARMLESS`] settings of the repository `dir` that have a plain value.
fn harmless_settings(dir: &Path) -> Result<BTreeMap<String, String>> {
    let args = ["config", "-z", "--get-regexp", "^(core|extensions)\\."];
    let out = plain(dir)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("running git: {e}"))?;
    // It fails when there is none.
    let mut all = BTreeMap::new();
    for record in String::from_utf8_lossy(&out.stdout).split('\0') {
        let (key, value) = record.split_once('\n').unwrap_or((record, "true"));
        // Words and numbers all of them.
        if HARMLESS.contains(&key) && value.bytes().all(|c| c.is_ascii_alphanumeric()) {
            all.insert(key.to_string(), value.to_string());
        }
    }
    Ok(all)
}

/// Lets the repository with the working tree `dir` know the new files
/// `paths`, without their contents.
pub fn track(dir: &Path, paths: &[String]) -> Result<()> {
    let args = ["add", "--intent-to-add", "--force", "--"];
    let paths = paths.iter().map(String::as_str);
    git(
        &Repo::of_user(dir)?,
        &args.into_iter().chain(paths).collect::<Vec<_>>(),
    )
    .map(drop)
}

/// The value of `key` in the configuration of the repository `dir`. Reading
/// it runs nothing.
pub(crate) fn config_of(dir: &Path, key: &str) -> Option<String> {
    let value = run(plain(dir), &["config", "--get", key]).ok()?;
    Some(value.trim().to_string()).filter(|v| !v.is_empty())
}

fn git(repo: &Repo, args: &[&str]) -> Result<String> {
    run(repo.command(), args)
}

fn run(mut cmd: Command, args: &[&str]) -> Result<String> {
    let out = cmd
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("running git: {e}"))?;
    if !out.status.success() {
        cranix_store::interrupt::after(out.status);
        return Err(format!(
            "program 'git' failed ({}): {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn git_ok(repo: &Repo, args: &[&str]) -> Option<String> {
    git(repo, args).ok()
}

struct RepoInfo {
    is_local: bool,
    /// The working tree path for local repositories, the URL otherwise.
    url: String,
}

fn repo_info(input: &Input) -> Result<RepoInfo> {
    let u = parse_url(&req_str(&input.attrs, "url")?)?;
    let force_http = std::env::var("_NIX_FORCE_HTTP").as_deref() == Ok("1");
    let is_bare = u.scheme == "file" && !Path::new(&u.path).join(".git").exists();
    let is_local = u.scheme == "file" && !force_http && !is_bare;
    if u.scheme == "file" && !force_http && !Path::new(&u.path).exists() {
        return Err(format!("Git repository '{}' does not exist.", u.path));
    }
    Ok(RepoInfo {
        is_local,
        url: if is_local { u.path } else { u.base },
    })
}

pub fn local_path(input: &Input) -> Option<String> {
    repo_info(input).ok().filter(|r| r.is_local).map(|r| r.url)
}

/// The files of a working tree that differ from its last commit, and those
/// that are gone, in the order Nix has them in.
fn changed_files(repo: &Repo) -> Result<(Vec<String>, Vec<String>)> {
    let args = [
        "status",
        "--porcelain=v1",
        "-z",
        "--no-renames",
        "--untracked-files=no",
        "--ignore-submodules=all",
    ];
    let (mut there, mut gone) = (Vec::new(), Vec::new());
    for record in git(repo, &args)?.split('\0').filter(|r| r.len() > 3) {
        let (status, path) = (&record[..2], record[3..].to_string());
        // In a merge conflict `D` says what one side did.
        let conflict = matches!(status, "AU" | "UD" | "UA" | "DU" | "AA" | "UU");
        match status.contains('D') && !conflict {
            true => gone.push(path),
            false => there.push(path),
        }
    }
    // The separator comes before every other character.
    let key = |p: &String| -> Vec<libc::c_char> {
        p.bytes()
            .map(|b| if b == b'/' { 0 } else { b as libc::c_char })
            .collect()
    };
    there.sort_by_key(key);
    gone.sort_by_key(key);
    Ok((there, gone))
}

/// What identifies the contents of the working tree of `input`: the commit
/// it is based on, and a hash of what was changed since. `None` for one
/// with submodules.
pub fn workdir_fingerprint(input: &Input) -> Option<(String, String)> {
    let dir = PathBuf::from(local_path(input)?);
    let repo = Repo::of_user(&dir).ok()?;
    let staged = git(&repo, &["ls-files", "-z", "--cached", "--stage"]).ok()?;
    if staged.split('\0').any(|r| r.starts_with("160000")) {
        return None;
    }
    let head = git_ok(&repo, &["rev-parse", "--verify", "--quiet", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let (there, gone) = changed_files(&repo).ok()?;
    let mut sink = HashSink::new(HashAlgo::Sha512);
    for path in &there {
        sink.write_str("modified:").ok()?;
        sink.write_str(&format!("/{path}")).ok()?;
        cranix_core::nar::dump(&dir.join(path), &mut sink).ok()?;
    }
    for path in &gone {
        sink.write_str("deleted:").ok()?;
        sink.write_str(&format!("/{path}")).ok()?;
    }
    let changes = format!(";d={}", sink.finish().0.to_base16());
    Some((head.unwrap_or_else(|| NULL_REV.into()), changes))
}

pub fn put_file(input: &Input, rel: &str, contents: &str) -> Result<()> {
    let r = repo_info(input)?;
    if !r.is_local {
        return Err(format!(
            "cannot commit '{rel}' to Git repository '{}' because it's not a working tree",
            input
        ));
    }
    let dir = Path::new(&r.url);
    crate::storeutil::write_below(dir, rel, contents)?;
    let repo = Repo::of_user(dir)?;
    let ignored = repo
        .command()
        .args(["check-ignore", "--quiet", rel])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ignored {
        git(&repo, &["add", "--intent-to-add", "--", rel])?;
    }
    Ok(())
}

fn flag(input: &Input, k: &str) -> Result<bool> {
    Ok(get_bool(&input.attrs, k)?.unwrap_or(false))
}

fn cache_path(store: &Store, url: &str, shallow: bool) -> PathBuf {
    let h = Hash::sha256(url.as_bytes()).to_nix32();
    store
        .state_dir()
        .join("gitv3")
        .join(if shallow { format!("{h}-shallow") } else { h })
}

fn read_head(url_or_path: &str) -> Option<String> {
    // The repository of the working directory has no say in this.
    let out = Command::new("git")
        .env_remove("GIT_DIR")
        .args(["-C", "/", "ls-remote", "--symref", "--", url_or_path])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        cranix_store::interrupt::after(out.status);
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let line = s.lines().next()?;
    let head = line.strip_prefix("ref: ").unwrap_or(line);
    let head = head.split('\t').next()?.trim();
    // It becomes part of paths and arguments.
    (!crate::url::is_bad_git_ref(head)).then(|| head.to_string())
}

fn within_ttl(p: &Path) -> bool {
    let Ok(md) = fs::metadata(p) else {
        return false;
    };
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());
    mtime + crate::settings().tarball_ttl > crate::now()
}

fn read_head_cached(store: &Store, url: &str) -> Option<String> {
    let dir = cache_path(store, url, false);
    let head = dir.join("HEAD");
    let mut cached = None;
    if head.exists() {
        cached = read_head(&dir.to_string_lossy());
        if let Some(c) = &cached
            && c != "__nix_dummy_branch"
            && !c.ends_with("/__nix_dummy_branch")
            && within_ttl(&head)
        {
            return cached;
        }
    }
    if let Some(r) = read_head(url) {
        return Some(r);
    }
    if let Some(c) = &cached {
        crate::warn(format!(
            "could not get HEAD ref for repository '{url}'; using expired cached ref '{c}'"
        ));
    }
    cached
}

fn workdir_ref(repo: &Repo) -> Option<String> {
    git_ok(repo, &["symbolic-ref", "-q", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn last_modified(store: &Store, repo: &Repo, rev: &str) -> Result<u64> {
    let key: Attrs = [("rev".to_string(), Attr::from(rev))].into();
    if let Some((v, _)) = cache::lookup(store, "gitLastModified", &key)
        && let Ok(Some(n)) = crate::attrs::get_int(&v, "lastModified")
    {
        return Ok(n);
    }
    if !has_object(repo, rev) {
        return Err(format!("getting Git object '{rev}': object not found"));
    }
    let n: u64 = git(repo, &["log", "-1", "--format=%ct", rev])?
        .trim()
        .parse()
        .map_err(|_| "cannot parse commit time")?;
    cache::upsert(
        store,
        "gitLastModified",
        &key,
        &[("lastModified".to_string(), Attr::Int(n))].into(),
    );
    Ok(n)
}

fn rev_count(store: &Store, repo: &Repo, rev: &str) -> Result<u64> {
    let key: Attrs = [("rev".to_string(), Attr::from(rev))].into();
    if let Some((v, _)) = cache::lookup(store, "gitRevCount", &key)
        && let Ok(Some(n)) = crate::attrs::get_int(&v, "revCount")
    {
        return Ok(n);
    }
    let n: u64 = git(repo, &["rev-list", "--count", rev])?
        .trim()
        .parse()
        .map_err(|_| "cannot parse revision count")?;
    cache::upsert(
        store,
        "gitRevCount",
        &key,
        &[("revCount".to_string(), Attr::Int(n))].into(),
    );
    Ok(n)
}

fn has_object(repo: &Repo, rev: &str) -> bool {
    repo.command()
        .args(["cat-file", "-e", &format!("{rev}^{{commit}}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn resolve_ref(repo: &Repo, r: &str) -> Result<String> {
    git(repo, &["rev-parse", "--verify", "--quiet", r])
        .map(|s| s.trim().to_string())
        .map_err(|_| format!("resolving Git reference '{r}': reference not found"))
}

pub fn fetch(store: &Store, input: &Input) -> Result<(Tree, Input)> {
    let info = repo_info(input)?;
    if flag(input, "exportIgnore")? && flag(input, "submodules")? {
        return Err("exportIgnore and submodules are not supported together yet".into());
    }
    if input.get_ref()?.is_some() || input.get_rev()?.is_some() || !info.is_local {
        from_commit(store, &info, input.clone())
    } else {
        from_workdir(store, &info, input.clone())
    }
}

fn from_commit(store: &Store, info: &RepoInfo, mut input: Input) -> Result<(Tree, Input)> {
    let orig_ref = input.get_ref()?;
    let shallow = flag(&input, "shallow")?;
    let all_refs = flag(&input, "allRefs")?;
    let r = match &orig_ref {
        Some(r) => r.clone(),
        None => {
            let head = if info.is_local {
                workdir_ref(&Repo::of_user(Path::new(&info.url))?)
            } else {
                read_head_cached(store, &info.url)
            };
            cranix_store::interrupt::check()?;
            head.unwrap_or_else(|| {
                crate::warn(format!(
                    "could not read HEAD ref from repo at '{}', using 'master'",
                    info.url
                ));
                "master".into()
            })
        }
    };
    input.set("ref", r.clone());
    let repo: Repo;
    if info.is_local {
        repo = Repo::of_user(Path::new(&info.url))?;
        if input.get_rev()?.is_none() {
            input.set("rev", resolve_ref(&repo, &r)?);
        }
    } else {
        let repo_dir = cache_path(store, &info.url, shallow);
        repo = Repo::own(&repo_dir);
        if !repo_dir.join("HEAD").exists() {
            fs::create_dir_all(&repo_dir).map_err(|e| e.to_string())?;
            git(
                &repo,
                &[
                    "-c",
                    "init.defaultBranch=__nix_dummy_branch",
                    "init",
                    "--bare",
                    "--quiet",
                ],
            )?;
        }
        git(&repo, &["config", "remote.origin.url", &info.url])?;
        let local_ref = if r.starts_with("refs/") {
            repo_dir.join(&r)
        } else {
            repo_dir.join("refs/heads").join(&r)
        };
        let do_fetch = match input.get_rev()? {
            Some(rev) => !has_object(&repo, &rev),
            None => all_refs || !within_ttl(&local_ref),
        };
        if do_fetch {
            let fetch_ref = if all_refs {
                "refs/*".to_string()
            } else if let Some(rev) = input.get_rev()? {
                rev
            } else if r.starts_with("refs/") || r == "HEAD" {
                r.clone()
            } else {
                format!("refs/heads/{r}")
            };
            let refspec = if input.get_rev()?.is_some() && !all_refs {
                fetch_ref.clone()
            } else {
                format!("{fetch_ref}:{fetch_ref}")
            };
            let mut args = vec!["fetch", "--quiet", "--force"];
            if shallow {
                args.push("--depth=1");
            }
            args.extend(["--", info.url.as_str(), refspec.as_str()]);
            let text = format!("fetching Git repository '{}'", info.url);
            crate::say(crate::LEVEL_TALKATIVE, &text);
            let fetched = {
                let _pause = cranix_store::activity::pause();
                git(&repo, &args)
            };
            cranix_store::interrupt::check()?;
            if let Err(e) = fetched {
                if !local_ref.exists() {
                    return Err(e);
                }
                crate::say(crate::LEVEL_ERROR, &format!("error: {e}"));
                crate::warn(format!(
                    "could not update local clone of Git repository '{}'; continuing with the most recent version",
                    info.url
                ));
            }
            if input.get_rev()?.is_none()
                && let Ok(f) = fs::File::options().write(true).open(&local_ref)
            {
                let _ = f.set_modified(std::time::SystemTime::now());
            }
            if orig_ref.is_none() && git(&repo, &["symbolic-ref", "--", "HEAD", &r]).is_err() {
                crate::warn(format!(
                    "could not update cached head '{r}' for '{}'",
                    info.url
                ));
            }
        }
        match input.get_rev()? {
            Some(rev) => {
                if !has_object(&repo, &rev) {
                    return Err(format!(
                        "Cannot find Git revision '{rev}' in ref '{r}' of repository '{}'! Please make sure that the rev exists on the ref you've specified or add allRefs = true; to fetchGit.",
                        info.url
                    ));
                }
            }
            None => input.set("rev", resolve_ref(&repo, &r)?),
        }
    }
    let is_shallow = git(&repo, &["rev-parse", "--is-shallow-repository"])
        .map(|s| s.trim() == "true")
        .unwrap_or(false);
    if is_shallow && !shallow {
        return Err(format!(
            "'{}' is a shallow Git repository, but shallow repositories are only allowed when `shallow = true;` is specified",
            info.url
        ));
    }
    let rev = input.get_rev()?.unwrap();
    let lm = last_modified(store, &repo, &rev)?;
    if !shallow {
        input.set("revCount", rev_count(store, &repo, &rev)?);
    }
    input.set("lastModified", lm);

    // A tree already copied for this revision needs no export.
    let tmp = TempDir::new_in(&store.state_dir().join("tmp"), "git")?;
    let dest = tmp.path().join("tree");
    let export_ignore = flag(&input, "exportIgnore")?;
    let subs = flag(&input, "submodules")?;
    let lfs = flag(&input, "lfs")?;
    let fp = format!(
        "{rev}{}{}{}",
        if subs { ";s" } else { "" },
        if export_ignore { ";e" } else { "" },
        if lfs { ";l" } else { "" }
    );
    let key: Attrs = [
        ("name".to_string(), Attr::Str(input.get_name())),
        ("fingerprint".to_string(), Attr::Str(fp)),
        ("method".to_string(), Attr::from("nar")),
        ("path".to_string(), Attr::from("/")),
    ]
    .into();
    if let Some((_, sp, _)) = cache::lookup_path(store, "fetchToStore", &key) {
        return Ok((Tree::Store(sp), input));
    }
    let options = ExportOptions {
        export_ignore,
        submodules: subs,
        lfs,
    };
    export_commit(store, &repo, &rev, &dest, options)?;
    Ok((
        Tree::Dir {
            path: dest,
            keep: None,
            tmp: Some(tmp),
        },
        input,
    ))
}

struct Entry {
    mode: String,
    sha: String,
    path: String,
}

fn ls_tree(repo: &Repo, rev: &str) -> Result<Vec<Entry>> {
    let out = git(repo, &["ls-tree", "-r", "-z", "--full-tree", rev])?;
    let mut v = Vec::new();
    let mut seen = BTreeSet::new();
    for rec in out.split('\0').filter(|s| !s.is_empty()) {
        let Some((meta, path)) = rec.split_once('\t') else {
            continue;
        };
        let mut it = meta.split(' ');
        let mode = it.next().unwrap_or("").to_string();
        let _ty = it.next();
        let sha = it.next().unwrap_or("").to_string();
        // Git makes no such trees, but a repository may hold them.
        if path.split('/').any(|c| matches!(c, "" | "." | "..")) {
            return Err(format!("invalid file name '{path}' in Git commit '{rev}'"));
        }
        if !seen.insert(path) {
            let why = match path.contains('\u{fffd}') {
                true => "is not valid UTF-8 and like another one",
                false => "is there twice",
            };
            return Err(format!(
                "the file name '{path}' in Git commit '{rev}' {why}"
            ));
        }
        v.push(Entry {
            mode,
            sha,
            path: path.to_string(),
        });
    }
    for p in &seen {
        let mut parents = p.match_indices('/').map(|(i, _)| &p[..i]);
        if let Some(d) = parents.find(|d| seen.contains(d)) {
            return Err(format!(
                "'{d}' is a file and a directory in Git commit '{rev}'"
            ));
        }
    }
    Ok(v)
}

/// Paths (files and their ancestor directories) carrying the
/// `export-ignore` attribute, read from `rev` or from the working tree.
fn export_ignored(repo: &Repo, rev: Option<&str>, files: &[String]) -> Result<BTreeSet<String>> {
    let mut all: BTreeSet<String> = BTreeSet::new();
    for f in files {
        let mut p = f.as_str();
        all.insert(p.to_string());
        while let Some(i) = p.rfind('/') {
            p = &p[..i];
            all.insert(p.to_string());
        }
    }
    let all: Vec<String> = all.into_iter().collect();
    with_attribute(repo, rev, &all, ("export-ignore", "set"))
}

/// Those of `paths` whose attribute `name` is `value`, by the
/// `.gitattributes` of `rev` or of the working tree.
fn with_attribute(
    repo: &Repo,
    rev: Option<&str>,
    paths: &[String],
    (name, value): (&str, &str),
) -> Result<BTreeSet<String>> {
    if paths.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut cmd = repo.command();
    cmd.args(["check-attr", "-z", "--stdin"]);
    if let Some(r) = rev {
        cmd.arg(format!("--source={r}"));
    }
    cmd.arg(name);
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut stdin = child.stdin.take().unwrap();
    let input: Vec<u8> = paths.iter().flat_map(|p| p.bytes().chain([0])).collect();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let _ = writer.join();
    if !out.status.success() {
        return Err(format!(
            "git check-attr failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let f: Vec<&str> = s.split('\0').collect();
    let mut set = BTreeSet::new();
    for c in f.chunks(3) {
        if c.len() == 3 && c[2] == value {
            set.insert(c[0].to_string());
        }
    }
    Ok(set)
}

fn is_ignored(ignored: &BTreeSet<String>, path: &str) -> bool {
    if ignored.is_empty() {
        return false;
    }
    let mut p = path;
    loop {
        if ignored.contains(p) {
            return true;
        }
        match p.rfind('/') {
            Some(i) => p = &p[..i],
            None => return false,
        }
    }
}

struct ExportOptions {
    export_ignore: bool,
    submodules: bool,
    /// Whether Git LFS files take the place of their pointers.
    lfs: bool,
}

/// Writes the tree of `rev` into `dest` from the raw blobs.
fn export_commit(
    store: &Store,
    repo: &Repo,
    rev: &str,
    dest: &Path,
    options: ExportOptions,
) -> Result<()> {
    let ExportOptions {
        export_ignore,
        submodules,
        lfs,
    } = options;
    fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let entries = ls_tree(repo, rev)?;
    let ignored = if export_ignore {
        export_ignored(
            repo,
            Some(rev),
            &entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>(),
        )?
    } else {
        BTreeSet::new()
    };
    let entries: Vec<Entry> = entries
        .into_iter()
        .filter(|e| !is_ignored(&ignored, &e.path))
        .collect();
    let mut blobs = Vec::new();
    let mut gitlinks = BTreeMap::new();
    for e in &entries {
        let p = dest.join(&e.path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        if e.mode == "160000" {
            // Submodules appear as empty directories unless fetched.
            fs::create_dir_all(&p).map_err(|e| e.to_string())?;
            gitlinks.insert(e.path.clone(), e.sha.clone());
        } else {
            blobs.push(e);
        }
    }
    write_blobs(repo, &blobs, dest)?;
    if lfs {
        let files: Vec<String> = blobs
            .iter()
            .filter(|e| e.mode != "120000")
            .map(|e| e.path.clone())
            .collect();
        let tracked = with_attribute(repo, Some(rev), &files, ("filter", "lfs"))?;
        let tracked: Vec<&str> = tracked.iter().map(String::as_str).collect();
        crate::lfs::smudge(store, &repo.dir, dest, &tracked)?;
    }
    if submodules && !gitlinks.is_empty() {
        let modules = dest.join(".gitmodules");
        if let Ok(md) = fs::symlink_metadata(&modules) {
            if !md.is_file() {
                return Err("'/.gitmodules' is not a regular file".into());
            }
            let base_url = config_of(&repo.dir, "remote.origin.url")
                .unwrap_or_else(|| repo.dir.to_string_lossy().into_owned());
            for sm in parse_gitmodules(&modules)? {
                let Some(sub_rev) = gitlinks.get(&sm.path) else {
                    continue;
                };
                let resolved = resolve_submodule_url(&base_url, &sm.url);
                let mut a: Attrs = Attrs::new();
                a.insert("type".into(), "git".into());
                a.insert("url".into(), Attr::Str(resolved));
                if !sm.branch.is_empty() {
                    a.insert("ref".into(), Attr::Str(sm.branch.clone()));
                }
                a.insert("rev".into(), Attr::Str(sub_rev.clone()));
                a.insert("exportIgnore".into(), Attr::Bool(export_ignore));
                a.insert("submodules".into(), Attr::Bool(true));
                a.insert("lfs".into(), Attr::Bool(lfs));
                a.insert("allRefs".into(), Attr::Bool(true));
                let sub = Input::from_attrs(a)?;
                let (tree, _) = sub.fetch_checked(store)?;
                put_submodule(store, tree, dest, &sm.path)?;
            }
        }
    }
    Ok(())
}

/// Copies the submodule `tree` to `path` below `dest`. The tree or another
/// submodule may have a link on the way, where names that differ in case
/// are one.
fn put_submodule(store: &Store, tree: Tree, dest: &Path, path: &str) -> Result<()> {
    let mut target = dest.to_path_buf();
    for c in path.split('/') {
        if matches!(c, "" | "." | "..") {
            return Err(format!("invalid submodule path '{path}'"));
        }
        match fs::symlink_metadata(&target) {
            Ok(m) if m.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&target).map_err(|e| format!("{}: {e}", target.display()))?;
            }
            _ => {
                return Err(format!(
                    "the submodule '{path}' is below a file that is not a directory"
                ));
            }
        }
        target.push(c);
    }
    crate::storeutil::remove_tree(&target);
    copy_tree_out(store, tree, &target)
}

fn copy_tree_out(store: &Store, tree: Tree, target: &Path) -> Result<()> {
    let (src, keep) = match &tree {
        Tree::Dir { path, keep, .. } => (path.clone(), keep.as_deref()),
        Tree::Store(sp) => (crate::storeutil::real_path(store, sp), None),
    };
    copy_filtered(&src, target, &src, keep)
}

fn copy_filtered(
    src: &Path,
    dst: &Path,
    root: &Path,
    keep: Option<&dyn Fn(&str) -> bool>,
) -> Result<()> {
    let err = |e: std::io::Error| format!("copying '{}': {e}", src.display());
    let md = fs::symlink_metadata(src).map_err(err)?;
    if md.is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(src).map_err(err)?, dst).map_err(err)?;
    } else if md.is_dir() {
        fs::create_dir_all(dst).map_err(err)?;
        for e in fs::read_dir(src).map_err(err)? {
            let e = e.map_err(err)?;
            let child = e.path();
            if let Some(k) = keep {
                let rel = child
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if !k(&rel) {
                    continue;
                }
            }
            copy_filtered(&child, &dst.join(e.file_name()), root, keep)?;
        }
    } else {
        cranix_store::copy_new(src, dst).map_err(err)?;
        let exec = md.permissions().mode() & 0o100 != 0;
        fs::set_permissions(
            dst,
            fs::Permissions::from_mode(if exec { 0o755 } else { 0o644 }),
        )
        .map_err(err)?;
    }
    Ok(())
}

fn write_blobs(repo: &Repo, blobs: &[&Entry], dest: &Path) -> Result<()> {
    if blobs.is_empty() {
        return Ok(());
    }
    let mut child = repo
        .command()
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("running git: {e}"))?;
    let mut stdin = child.stdin.take().unwrap();
    let shas: Vec<u8> = blobs
        .iter()
        .flat_map(|e| e.sha.bytes().chain([b'\n']))
        .collect();
    let writer = std::thread::spawn(move || stdin.write_all(&shas));
    let mut out = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
    for e in blobs {
        let mut line = String::new();
        out.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.ends_with(" missing\n") {
            return Err(format!(
                "the repository lacks the object {} of '{}'; a partial clone gets it with 'git fetch --refetch --no-filter'",
                e.sha, e.path
            ));
        }
        let size: u64 = line
            .trim_end()
            .rsplit(' ')
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("unexpected git cat-file output '{line}'"))?;
        let p = dest.join(&e.path);
        // A file system that ignores case has one file for `A` and `a`.
        if fs::symlink_metadata(&p).is_ok_and(|m| !m.is_dir()) {
            fs::remove_file(&p).map_err(|er| format!("removing '{}': {er}", p.display()))?;
        }
        if e.mode == "120000" {
            let mut t = vec![0u8; size as usize];
            out.read_exact(&mut t).map_err(|e| e.to_string())?;
            std::os::unix::fs::symlink(String::from_utf8_lossy(&t).as_ref(), &p)
                .map_err(|e| e.to_string())?;
        } else {
            let mut f = fs::File::create_new(&p)
                .map_err(|er| format!("creating '{}': {er}", p.display()))?;
            std::io::copy(&mut (&mut out).take(size), &mut f).map_err(|e| e.to_string())?;
            let mode = if e.mode == "100755" { 0o755 } else { 0o644 };
            fs::set_permissions(&p, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
        }
        let mut nl = [0u8; 1];
        out.read_exact(&mut nl).map_err(|e| e.to_string())?;
    }
    let _ = writer.join();
    let st = child.wait().map_err(|e| e.to_string())?;
    if !st.success() {
        return Err("git cat-file failed".into());
    }
    Ok(())
}

struct Submodule {
    path: String,
    url: String,
    branch: String,
}

fn parse_gitmodules(file: &Path) -> Result<Vec<Submodule>> {
    let out = Command::new("git")
        .arg("config")
        .arg("--file")
        .arg(file)
        .args(["--get-regexp", r"^submodule\..*\.(path|url|branch)$"])
        .output()
        .map_err(|e| e.to_string())?;
    let s = String::from_utf8_lossy(&out.stdout);
    let mut m: BTreeMap<String, Submodule> = BTreeMap::new();
    for line in s.lines() {
        let Some((k, v)) = line.split_once(' ') else {
            continue;
        };
        let Some(rest) = k.strip_prefix("submodule.") else {
            continue;
        };
        let Some((name, key)) = rest.rsplit_once('.') else {
            continue;
        };
        let e = m.entry(name.to_string()).or_insert(Submodule {
            path: String::new(),
            url: String::new(),
            branch: String::new(),
        });
        match key {
            "path" => e.path = v.to_string(),
            "url" => e.url = v.to_string(),
            "branch" => e.branch = v.to_string(),
            _ => {}
        }
    }
    Ok(m.into_values()
        .filter(|s| !s.path.is_empty() && !s.url.is_empty())
        .collect())
}

/// Resolves `./` and `../` submodule URLs against the parent's URL.
fn resolve_submodule_url(base: &str, url: &str) -> String {
    if !(url.starts_with("./") || url.starts_with("../")) {
        return url.to_string();
    }
    let mut base = base.trim_end_matches('/').to_string();
    let mut rest = url;
    loop {
        if let Some(r) = rest.strip_prefix("./") {
            rest = r;
        } else if let Some(r) = rest.strip_prefix("../") {
            if let Some(i) = base.rfind('/') {
                base.truncate(i);
            }
            rest = r;
        } else {
            break;
        }
    }
    format!("{base}/{rest}")
}

fn from_workdir(store: &Store, info: &RepoInfo, mut input: Input) -> Result<(Tree, Input)> {
    let dir = PathBuf::from(&info.url);
    let repo = Repo::of_user(&dir)?;
    let head = git_ok(&repo, &["rev-parse", "--verify", "--quiet", "HEAD"])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let status = git(
        &repo,
        &[
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=all",
        ],
    )?;
    let mut dirty = !status.is_empty();
    let staged = git(&repo, &["ls-files", "-z", "--cached", "--stage"])?;
    let deleted: BTreeSet<String> = git(&repo, &["ls-files", "-z", "--deleted"])?
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let mut files = Vec::new();
    let mut sub_paths = Vec::new();
    for rec in staged.split('\0').filter(|s| !s.is_empty()) {
        let Some((meta, path)) = rec.split_once('\t') else {
            continue;
        };
        if meta.starts_with("160000") {
            sub_paths.push(path.to_string());
            continue;
        }
        if !deleted.contains(path) {
            files.push(path.to_string());
        }
    }
    files.dedup();
    let export_ignore = flag(&input, "exportIgnore")?;
    if export_ignore && !files.is_empty() {
        let ign = export_ignored(&repo, None, &files)?;
        files.retain(|f| !is_ignored(&ign, f));
    }
    let mut keep_set: BTreeSet<String> = BTreeSet::new();
    for f in &files {
        let mut p = f.as_str();
        keep_set.insert(p.to_string());
        while let Some(i) = p.rfind('/') {
            p = &p[..i];
            keep_set.insert(p.to_string());
        }
    }
    let submodules = flag(&input, "submodules")?;
    let tree = if submodules && !sub_paths.is_empty() {
        let tmp = TempDir::new_in(&store.state_dir().join("tmp"), "git-wd")?;
        let dest = tmp.path().join("tree");
        let ks = keep_set.clone();
        copy_filtered(&dir, &dest, &dir, Some(&move |r: &str| ks.contains(r)))?;
        for sp in &sub_paths {
            let mut a = Attrs::new();
            a.insert("type".into(), "git".into());
            a.insert("url".into(), Attr::Str(format!("{}/{sp}", info.url)));
            a.insert("exportIgnore".into(), Attr::Bool(export_ignore));
            a.insert("submodules".into(), Attr::Bool(true));
            let sub = Input::from_attrs(a)?;
            let (t, si) = sub.fetch_checked(store)?;
            if si.get_rev()?.is_none() {
                dirty = true;
            }
            put_submodule(store, t, &dest, sp)?;
        }
        Tree::Dir {
            path: dest,
            keep: None,
            tmp: Some(tmp),
        }
    } else {
        Tree::Dir {
            path: dir.clone(),
            keep: Some(Box::new(move |r: &str| keep_set.contains(r))),
            tmp: None,
        }
    };
    let s = crate::settings();
    if !dirty {
        if let Some(r) = workdir_ref(&repo) {
            input.set("ref", r);
        }
        let rev = head.clone().unwrap_or_else(|| NULL_REV.to_string());
        input.set("rev", rev.clone());
        // As for remote repositories, a shallow fetch (the default of
        // fetchTree since Nix 2.35) has no revision count.
        if !flag(&input, "shallow")? {
            let rc = if rev == NULL_REV {
                0
            } else {
                rev_count(store, &repo, &rev)?
            };
            input.set("revCount", rc);
        }
    } else {
        if !s.allow_dirty {
            return Err(format!("Git tree '{}' is dirty", info.url));
        }
        if s.warn_dirty {
            crate::warn(format!("Git tree '{}' is dirty", info.url));
        }
        if let Some(h) = &head {
            input.set("dirtyRev", format!("{h}-dirty"));
            input.set("dirtyShortRev", format!("{}-dirty", &h[..7]));
        }
    }
    let lm = match &head {
        Some(h) => last_modified(store, &repo, h)?,
        None => 0,
    };
    input.set("lastModified", lm);
    Ok((tree, input))
}
