//! Profiles: generations of user environments behind a symlink, with
//! Nix's `profile-N-link` layout, and the user environments themselves,
//! built by `builtin:buildenv`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use cranix_core::StorePath;
use cranix_core::derivation::{Derivation, Output};
use cranix_eval::Eval;
use cranix_store::Store;
use cranix_store::buildenv::Package;
use cranix_store::fsutil::read_link;
use cranix_store::settings::Settings;

use crate::{Cli, build_options, remote};

/// One `profile-N-link`.
#[derive(Clone, Debug)]
pub struct Generation {
    pub number: u64,
    pub path: PathBuf,
    /// Seconds since the epoch at which the link was made.
    pub created: i64,
}

fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub fn home() -> PathBuf {
    env_path("HOME").unwrap_or_else(|| PathBuf::from("/"))
}

/// `$NIX_STATE_HOME`, `$XDG_STATE_HOME/nix`, or `~/.local/state/nix`.
pub fn nix_user_state_dir() -> PathBuf {
    cranix_store::dirs::nix_state()
}

/// Nix's state directory: `NIX_STATE_DIR` or `/nix/var/nix`, whatever
/// store `--store` names.
pub fn nix_state_dir() -> PathBuf {
    cranix_store::nix_state_dir().unwrap_or_else(|| PathBuf::from("/nix/var/nix"))
}

fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

pub fn use_xdg(settings: &Settings) -> bool {
    settings.use_xdg_base_directories
}

/// The directory of the user's profiles, created if missing:
/// `$XDG_STATE_HOME/nix/profiles`, or `per-user/root` in Nix's state
/// directory for root.
pub fn profiles_dir() -> Result<PathBuf, String> {
    let dir = if is_root() {
        nix_state_dir().join("profiles/per-user/root")
    } else {
        nix_user_state_dir().join("profiles")
    };
    fs::create_dir_all(&dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    Ok(dir)
}

/// Points `link` at `target` (as given) by renaming a new link over it.
pub fn force_link(target: &Path, link: &Path) -> Result<(), String> {
    let tmp = link.with_file_name(format!(
        ".{}-tmp-{}",
        link.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)
        .map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, link).map_err(|e| format!("replacing '{}': {e}", link.display()))
}

/// `p` with `.` and `..` components removed lexically.
fn canon(p: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(n) => out.push(n),
            _ => {}
        }
    }
    out
}

/// The profile used when none is given, as Nix 2.35.6 chooses it: the
/// target of `~/.nix-profile` (or `$XDG_STATE_HOME/nix/profile` with
/// `use-xdg-base-directories`), which is first made to point at
/// `profile` in the user's profiles directory when it does not exist.
/// Root's profile is also linked as `profiles/default`.
pub fn default_profile(settings: &Settings) -> PathBuf {
    let link = if use_xdg(settings) {
        nix_user_state_dir().join("profile")
    } else {
        home().join(".nix-profile")
    };
    let resolve = || -> Result<PathBuf, String> {
        let profile = profiles_dir()?.join("profile");
        if fs::symlink_metadata(&link).is_err() {
            if let Some(dir) = link.parent() {
                fs::create_dir_all(dir)
                    .map_err(|e| format!("creating '{}': {e}", dir.display()))?;
            }
            force_link(&profile, &link)?;
        }
        let global = nix_state_dir().join("profiles/default");
        if is_root() && fs::symlink_metadata(&global).is_err() {
            force_link(&profile, &global)?;
        }
        let target = read_link(&link).map_err(|e| format!("reading '{}': {e}", link.display()))?;
        Ok(canon(&link.parent().unwrap_or(Path::new("/")).join(target)))
    };
    resolve().unwrap_or(link)
}

/// Makes `profile` the default profile of the user.
pub fn switch_profile(settings: &Settings, profile: &Path) -> Result<(), String> {
    let link = match use_xdg(settings) {
        true => nix_user_state_dir().join("profile"),
        false => home().join(".nix-profile"),
    };
    if let Some(dir) = link.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))?;
    }
    force_link(profile, &link)
}

/// The profile `nix-env` uses without `-p`: `NIX_PROFILE`, or the default
/// profile.
pub fn default_env_profile(settings: &Settings) -> PathBuf {
    env_path("NIX_PROFILE").unwrap_or_else(|| default_profile(settings))
}

/// The entries at the end of every lookup path: the channels of the user and
/// those of root.
pub fn default_search(settings: &Settings) -> Vec<(String, String)> {
    let root = nix_state_dir().join("profiles/per-user/root/channels");
    let entries = [
        ("", defexpr_dir(settings).join("channels")),
        ("nixpkgs", root.join("nixpkgs")),
        ("", root),
    ];
    let there = entries.into_iter().filter(|(_, p)| p.exists());
    there
        .map(|(prefix, p)| (prefix.to_string(), p.to_string_lossy().into_owned()))
        .collect()
}

fn defexpr_dir(settings: &Settings) -> PathBuf {
    match use_xdg(settings) {
        true => nix_user_state_dir().join("defexpr"),
        false => home().join(".nix-defexpr"),
    }
}

/// `nix-env`'s default expression, `~/.nix-defexpr` (or
/// `$XDG_STATE_HOME/nix/defexpr`). Like Nix, this creates it when it is
/// missing, with `channels` (and `channels_root` for other users than
/// root) linking to the channel profiles.
pub fn default_defexpr(settings: &Settings) -> PathBuf {
    let dir = defexpr_dir(settings);
    if fs::symlink_metadata(&dir).is_err() && fs::create_dir_all(&dir).is_ok() {
        let root_channels = nix_state_dir().join("profiles/per-user/root/channels");
        if let Ok(p) = profiles_dir() {
            let _ = force_link(&p.join("channels"), &dir.join("channels"));
        }
        if !is_root() {
            let _ = force_link(&root_channels, &dir.join("channels_root"));
        }
    }
    dir
}

/// Makes the store path `out` itself the newest generation of `profile`
/// (`nix-env --set`).
pub fn set_generation(cli: &Cli, store: &Store, profile: &Path, out: &str) -> Result<u64, String> {
    let session = match &cli.remote {
        Some(u) => Some(remote::Session::open(u)?),
        None => None,
    };
    add_generation(&mut Roots { store, session }, profile, out)
}

/// Makes `p` absolute, keeping its last component a link name.
pub fn absolute(p: &Path) -> Result<PathBuf, String> {
    std::path::absolute(p).map_err(|e| format!("resolving '{}': {e}", p.display()))
}

fn link_name(profile: &Path, n: u64) -> PathBuf {
    let base = profile
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    profile.with_file_name(format!("{base}-{n}-link"))
}

fn parse_number(profile_base: &str, link: &str) -> Option<u64> {
    let n = link
        .strip_prefix(profile_base)?
        .strip_prefix('-')?
        .strip_suffix("-link")?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// The generations of `profile`, oldest first.
pub fn generations(profile: &Path) -> Result<Vec<Generation>, String> {
    let dir = profile.parent().unwrap_or(Path::new("/"));
    let base = profile
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut out = Vec::new();
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(format!("reading '{}': {e}", dir.display())),
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(number) = parse_number(&base, &name) else {
            continue;
        };
        let path = dir.join(&name);
        let created = fs::symlink_metadata(&path).map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.mtime()
        });
        out.push(Generation {
            number,
            path,
            created: created.unwrap_or(0),
        });
    }
    out.sort_by_key(|g| g.number);
    Ok(out)
}

/// The number of the generation `profile` points at.
pub fn current(profile: &Path) -> Option<u64> {
    let target = read_link(profile).ok()?;
    let base = profile.file_name()?.to_string_lossy().into_owned();
    parse_number(&base, &target.file_name()?.to_string_lossy())
}

/// Replaces the symlink `link` with one to `target` atomically; targets
/// in the same directory are written relative to it, as Nix does.
fn replace_link(target: &Path, link: &Path) -> Result<(), String> {
    let target = if target.parent() == link.parent() {
        PathBuf::from(target.file_name().unwrap())
    } else {
        target.to_path_buf()
    };
    let tmp = link.with_file_name(format!(
        ".{}-tmp-{}",
        link.file_name().unwrap().to_string_lossy(),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(&target, &tmp)
        .map_err(|e| format!("creating '{}': {e}", tmp.display()))?;
    fs::rename(&tmp, link).map_err(|e| format!("replacing '{}': {e}", link.display()))
}

/// The lock of a profile, in the file `PROFILE.lock` as Nix has it, which
/// goes when the lock is given up.
struct Lock {
    file: fs::File,
    path: PathBuf,
}

impl Lock {
    fn of(profile: &Path) -> Result<Lock, String> {
        let mut path = profile.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        let err = |e| format!("locking '{}': {e}", path.display());
        loop {
            let file = fs::File::options()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&path)
                .map_err(err)?;
            if file.try_lock().is_err() {
                crate::progress::info(&format!(
                    "waiting for lock on profile \"{}\"",
                    profile.display()
                ));
                file.lock().map_err(err)?;
            }
            // One that has text was removed by the one who had it before.
            if file.metadata().map_err(err)?.len() == 0 {
                return Ok(Lock { file, path });
            }
        }
    }

    /// The lock for a change, which a dry run does not make.
    fn unless(dry_run: bool, profile: &Path) -> Result<Option<Lock>, String> {
        match dry_run || generations(profile)?.is_empty() {
            true => Ok(None),
            false => Lock::of(profile).map(Some),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = std::io::Write::write_all(&mut self.file, b"d");
    }
}

/// What `profile` points at, by which a change of it shows.
pub fn seen(profile: &Path) -> Option<PathBuf> {
    read_link(profile).ok()
}

/// Makes `out` the newest generation of `profile` (reusing the newest one
/// when it already points there) and switches the profile to it.
pub fn add_generation(roots: &mut Roots<'_>, profile: &Path, out: &str) -> Result<u64, String> {
    make_parent(profile)?;
    let _lock = Lock::of(profile)?;
    add_locked(roots, profile, out)
}

/// [`add_generation`] if the profile still points at `before`, else false.
fn add_to_unchanged(
    roots: &mut Roots<'_>,
    profile: &Path,
    out: &str,
    before: Option<&Path>,
) -> Result<bool, String> {
    make_parent(profile)?;
    let _lock = Lock::of(profile)?;
    if seen(profile).as_deref() != before {
        eprintln!(
            "profile \"{}\" changed while we were busy; restarting",
            profile.display()
        );
        return Ok(false);
    }
    add_locked(roots, profile, out)?;
    Ok(true)
}

fn make_parent(profile: &Path) -> Result<(), String> {
    match profile.parent() {
        Some(dir) => {
            fs::create_dir_all(dir).map_err(|e| format!("creating '{}': {e}", dir.display()))
        }
        None => Ok(()),
    }
}

fn add_locked(roots: &mut Roots<'_>, profile: &Path, out: &str) -> Result<u64, String> {
    let gens = generations(profile)?;
    let reuse = gens
        .last()
        .filter(|g| read_link(&g.path).is_ok_and(|t| t == Path::new(out)));
    let number = match reuse {
        Some(g) => g.number,
        None => {
            let n = gens.last().map_or(1, |g| g.number + 1);
            let link = link_name(profile, n);
            std::os::unix::fs::symlink(out, &link)
                .map_err(|e| format!("creating '{}': {e}", link.display()))?;
            roots.add(&link)?;
            n
        }
    };
    replace_link(&link_name(profile, number), profile)?;
    Ok(number)
}

/// Switches `profile` to generation `to`, or to the one before the current
/// one, printing what it does as Nix does.
pub fn switch_generation(profile: &Path, to: Option<u64>, dry_run: bool) -> Result<(), String> {
    let _lock = Lock::unless(dry_run, profile)?;
    let gens = generations(profile)?;
    let cur = current(profile);
    let dst = match to {
        Some(n) => gens
            .iter()
            .find(|g| g.number == n)
            .ok_or_else(|| format!("profile version {n} does not exist"))?,
        None => {
            let cur = cur.unwrap_or(0);
            gens.iter().rev().find(|g| g.number < cur).ok_or_else(|| {
                format!("no profile version older than the current ({cur}) exists")
            })?
        }
    };
    notice!(
        "switching profile from version {} to {}",
        cur.unwrap_or(0),
        dst.number
    );
    if dry_run {
        return Ok(());
    }
    replace_link(&dst.path, profile)
}

fn delete_generation(g: &Generation, dry_run: bool) -> Result<(), String> {
    notice!(
        "{} profile version {}",
        if dry_run { "would remove" } else { "removing" },
        g.number
    );
    if !dry_run {
        fs::remove_file(&g.path).map_err(|e| format!("removing '{}': {e}", g.path.display()))?;
    }
    Ok(())
}

/// Deletes the given generations.
pub fn delete_generations(
    profile: &Path,
    numbers: &BTreeSet<u64>,
    dry_run: bool,
) -> Result<(), String> {
    let _lock = Lock::unless(dry_run, profile)?;
    if current(profile).is_some_and(|c| numbers.contains(&c)) {
        return Err(format!(
            "cannot delete current version of profile \"{}\"",
            profile.display()
        ));
    }
    for g in generations(profile)? {
        if numbers.contains(&g.number) {
            delete_generation(&g, dry_run)?;
        }
    }
    Ok(())
}

/// Deletes the generations before the current one but for the last ones,
/// so that `keep` are left with it.
pub fn keep_generations(profile: &Path, keep: usize, dry_run: bool) -> Result<(), String> {
    if keep == 0 {
        return Err(
            "Must keep at least one generation, otherwise the current one would be deleted".into(),
        );
    }
    let _lock = Lock::unless(dry_run, profile)?;
    let cur = current(profile);
    let gens = generations(profile)?;
    let before = gens.iter().rev().skip_while(|g| Some(g.number) != cur);
    before
        .skip(keep)
        .try_for_each(|g| delete_generation(g, dry_run))
}

/// Deletes every generation but the current one.
pub fn delete_old_generations(profile: &Path, dry_run: bool) -> Result<(), String> {
    let _lock = Lock::unless(dry_run, profile)?;
    let cur = current(profile);
    for g in generations(profile)?
        .iter()
        .filter(|g| Some(g.number) != cur)
    {
        delete_generation(g, dry_run)?;
    }
    Ok(())
}

/// Deletes the generations older than `cutoff` (seconds since the epoch),
/// keeping the newest of them, which was active at the cutoff.
pub fn delete_generations_older_than(
    profile: &Path,
    cutoff: i64,
    dry_run: bool,
) -> Result<(), String> {
    let _lock = Lock::unless(dry_run, profile)?;
    let cur = current(profile);
    let gens = generations(profile)?;
    let mut kept_one = false;
    for g in gens.iter().rev() {
        if g.created >= cutoff {
            continue;
        }
        if !kept_one {
            kept_one = true;
            continue;
        }
        if Some(g.number) != cur {
            delete_generation(g, dry_run)?;
        }
    }
    Ok(())
}

/// Parses `Nd`, the `--older-than` argument, into a cutoff time.
pub fn parse_older_than(s: &str) -> Result<i64, String> {
    let days: i32 = s
        .strip_suffix('d')
        .and_then(|d| d.parse().ok())
        .filter(|d| *d > 0)
        .ok_or_else(|| match s.ends_with('d') {
            true => crate::wrong_usage(format!("invalid number of days specifier '{s}'")),
            false => crate::wrong_usage(format!(
                "invalid number of days specifier '{s}', expected something like '14d'"
            )),
        })?;
    Ok(now() - i64::from(days) * 24 * 3600)
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `t` as `YYYY-MM-DD HH:MM:SS`, in local time or UTC.
pub fn format_time(t: i64, local: bool) -> String {
    // SAFETY: localtime_r and gmtime_r only write into `tm`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let tt = t as libc::time_t;
    unsafe {
        if local {
            libc::localtime_r(&tt, &mut tm);
        } else {
            libc::gmtime_r(&tt, &mut tm);
        }
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Where generation links are registered as GC roots: the local store, or
/// the daemon that `--store` names.
pub struct Roots<'a> {
    store: &'a Store,
    session: Option<remote::Session>,
}

impl Roots<'_> {
    pub fn add(&mut self, link: &Path) -> Result<(), String> {
        match &mut self.session {
            Some(s) => s.add_indirect_root(link),
            None => self.store.add_indirect_root(link),
        }
    }
}

/// A derivation name split into name and version at the first dash that
/// is not followed by a letter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrvName {
    pub name: String,
    pub version: String,
}

impl DrvName {
    pub fn parse(s: &str) -> DrvName {
        let (name, version) = split_name(s);
        DrvName {
            name: name.to_string(),
            version: version.to_string(),
        }
    }
}

/// The name and the version in a derivation name.
pub fn split_name(s: &str) -> (&str, &str) {
    let b = s.as_bytes();
    let dash = (0..b.len())
        .find(|&i| b[i] == b'-' && b.get(i + 1).is_some_and(|c| !c.is_ascii_alphabetic()));
    dash.map_or((s, ""), |i| (&s[..i], &s[i + 1..]))
}

/// What an argument such as `hello`, `hello-2.12` or `python.*` selects.
pub struct Selector {
    name: Pattern,
    version: String,
}

enum Pattern {
    Any,
    Name(String),
    Regex(regex::Regex),
}

impl Selector {
    pub fn parse(s: &str) -> Selector {
        let DrvName { name, version } = DrvName::parse(s);
        let plain = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
        let name = match name.as_str() {
            "*" => Pattern::Any,
            n if n.bytes().all(plain) => Pattern::Name(name),
            // A name that is no regular expression selects itself.
            n => regex::Regex::new(&format!("^(?:{n})$"))
                .map_or_else(|_| Pattern::Name(n.to_string()), Pattern::Regex),
        };
        Selector { name, version }
    }

    /// Whether the package named `full` is selected: the name of the
    /// selector matches all of its name, and the version is the same if
    /// the selector has one.
    pub fn matches(&self, full: &str) -> bool {
        let (name, version) = split_name(full);
        let named = match &self.name {
            Pattern::Any => true,
            Pattern::Name(n) => n == name,
            Pattern::Regex(r) => r.is_match(name),
        };
        named && (self.version.is_empty() || self.version == version)
    }
}

fn next_component(s: &str) -> (&str, &str) {
    let s = s.trim_start_matches(['.', '-']);
    let Some(first) = s.chars().next() else {
        return ("", "");
    };
    let end = if first.is_ascii_digit() {
        s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len())
    } else {
        s.find(|c: char| c.is_ascii_digit() || c == '.' || c == '-')
            .unwrap_or(s.len())
    };
    (&s[..end], &s[end..])
}

fn component_lt(a: &str, b: &str) -> bool {
    let an = (!a.is_empty() && a.bytes().all(|c| c.is_ascii_digit()))
        .then(|| a.parse::<u128>().unwrap_or(u128::MAX));
    let bn = (!b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()))
        .then(|| b.parse::<u128>().unwrap_or(u128::MAX));
    match (an, bn) {
        (Some(x), Some(y)) => x < y,
        _ if a.is_empty() && bn.is_some() => true,
        _ if a == "pre" && b != "pre" => true,
        _ if b == "pre" => false,
        (_, Some(_)) => true,
        (Some(_), _) => false,
        _ => a < b,
    }
}

/// `builtins.compareVersions`.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a, b);
    while !a.is_empty() || !b.is_empty() {
        let (ca, ra) = next_component(a);
        let (cb, rb) = next_component(b);
        if component_lt(ca, cb) {
            return Ordering::Less;
        }
        if component_lt(cb, ca) {
            return Ordering::Greater;
        }
        a = ra;
        b = rb;
    }
    Ordering::Equal
}

/// The name of a store path without its hash part.
pub fn path_name(p: &str) -> String {
    let base = Path::new(p)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    base.split_once('-')
        .map(|(_, n)| n.to_string())
        .unwrap_or(base)
}

/// Copies the closure of `refs` from the daemon of `--store` into the
/// evaluation store, so that a manifest referring to packages built there
/// can be registered next to the derivations that use it.
pub fn fetch_from_remote(
    cli: &Cli,
    store: &cranix_store::Store,
    refs: &BTreeSet<StorePath>,
) -> Result<(), String> {
    match &cli.remote {
        Some(u) => {
            let roots: Vec<StorePath> = refs.iter().cloned().collect();
            crate::copy_cmd::copy_from_ssh(store, &roots, u, None)
        }
        None => Ok(()),
    }
}

/// Builds a user environment holding `packages` (store paths with their
/// priorities) and `manifest`, linked as `manifest.nix`, and makes it the
/// new generation of `profile`. Returns the environment's path.
pub fn build_user_env(
    cli: &Cli,
    ev: &Eval,
    profile: &Path,
    name: &str,
    packages: &[(Vec<String>, bool, i64)],
    manifest: StorePath,
    before: Option<&Path>,
) -> Result<bool, String> {
    let store = &ev.store;
    let mut drv = Derivation {
        name: name.into(),
        platform: "builtin".into(),
        builder: "builtin:buildenv".into(),
        ..Default::default()
    };
    let mut groups = Vec::new();
    for (paths, active, priority) in packages {
        groups.push(format!("{active} {priority} {}", paths.len()));
        groups.extend(paths.iter().cloned());
    }
    // As in Nix, the packages are inputs through the manifest's references.
    drv.input_srcs.insert(manifest.clone());
    drv.env.insert("allowSubstitutes".into(), String::new());
    drv.env.insert("builder".into(), drv.builder.clone());
    drv.env.insert("derivations".into(), groups.join(" "));
    drv.env
        .insert("manifest".into(), store.dir.print(&manifest));
    drv.env.insert("name".into(), name.into());
    drv.env.insert("preferLocalBuild".into(), "1".into());
    drv.env.insert("system".into(), drv.platform.clone());
    drv.outputs.insert("out".into(), Output::default());
    drv.fill_output_paths(&store.dir, &mut |p| {
        Err(format!("unexpected input derivation '{p}'"))
    })?;
    let drv_path = store.add_text(
        &format!("{name}.drv"),
        drv.to_aterm(&store.dir).as_bytes(),
        &drv.references(),
    )?;
    let mut opts = build_options(cli);
    // The commands of Nix show what the builder warns about.
    opts.print_logs |= crate::multicall::program().is_some();
    let (built, session) = match &cli.remote {
        Some(u) => {
            let mut s = remote::Session::open(u)?;
            (
                s.realise(
                    store,
                    &cranix_store::wanted::Wanted::all(std::slice::from_ref(&drv_path)),
                    &opts,
                )?,
                Some(s),
            )
        }
        None => {
            let mut opts = opts;
            remote::configure_builders(&mut opts, &cli.settings.builders)?;
            (store.realise(std::slice::from_ref(&drv_path), &opts)?, None)
        }
    };
    let out = built
        .get(&drv_path)
        .and_then(|o| o.get("out"))
        .ok_or("the user environment has no output")?;
    let out = store.dir.print(out);
    let mut roots = Roots { store, session };
    add_to_unchanged(&mut roots, profile, &out, before)
}

/// Why a profile could not be made: two of its packages have the same file,
/// or anything else.
pub use cranix_store::buildenv::EnvError;

/// Adds the environment of `packages`, which refers to `refs`, with
/// `manifest` as its `manifest.json` to the store and makes it the new
/// generation of `profile`.
pub fn write_profile(
    cli: &Cli,
    store: &Store,
    profile: &Path,
    packages: &[Package],
    refs: BTreeSet<StorePath>,
    manifest: &str,
) -> Result<(), EnvError> {
    let there: BTreeSet<StorePath> = refs
        .iter()
        .filter(|p| !store.is_readable(p))
        .cloned()
        .collect();
    fetch_from_remote(cli, store, &there)?;
    let tmp = std::env::temp_dir().join(format!("cranix-profile-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let made =
        cranix_store::buildenv::build_env_in(store, &tmp, packages, &|w| cranix_fetchers::warn(w))
            .and_then(|()| {
                fs::write(tmp.join("manifest.json"), manifest)
                    .map_err(|e| format!("writing manifest.json: {e}"))?;
                let mut nar = Vec::new();
                cranix_core::nar::dump(&tmp, &mut nar)
                    .map_err(|e| format!("archiving the profile: {e}"))?;
                Ok(nar)
            });
    let _ = fs::remove_dir_all(&tmp);
    let nar = made?;
    let nar_hash = cranix_core::hash::Hash::sha256(&nar);
    let path = store.dir.make_fixed_output_path(
        cranix_core::FileIngestion::Recursive,
        &nar_hash,
        "profile",
        &refs,
        false,
    )?;
    let info = cranix_store::PathInfo {
        path: path.clone(),
        nar_hash: nar_hash.clone(),
        nar_size: nar.len() as u64,
        references: refs,
        deriver: None,
        ca: Some(format!("fixed:r:sha256:{}", nar_hash.to_nix32())),
    };
    let mut session = match &cli.remote {
        Some(u) => Some(remote::Session::open(u)?),
        None => None,
    };
    match &mut session {
        Some(s) => s.add_nar(&info, &nar)?,
        None => store.import_nar(&info, &nar[..])?,
    }
    add_generation(
        &mut Roots { store, session },
        profile,
        &store.dir.print(&path),
    )?;
    Ok(())
}

/// Escapes `s` as a Nix string literal.
pub fn nix_string(s: &str) -> String {
    let mut out = String::from("\"");
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '$' if chars.peek() == Some(&'{') => out.push_str("\\$"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn is_ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'' || c == '-')
        && !matches!(
            s,
            "if" | "then" | "else" | "assert" | "with" | "let" | "in" | "rec" | "inherit" | "or"
        )
}

/// Prints a JSON value as a Nix expression, in the layout of
/// `printAmbiguous`.
pub fn json_to_nix(v: &serde_json::Value, out: &mut String) {
    use serde_json::Value as J;
    match v {
        J::Null => out.push_str("null"),
        J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        J::Number(n) => out.push_str(&n.to_string()),
        J::String(s) => out.push_str(&nix_string(s)),
        J::Array(a) => {
            out.push_str("[ ");
            for x in a {
                json_to_nix(x, out);
                out.push(' ');
            }
            out.push(']');
        }
        J::Object(o) => {
            out.push_str("{ ");
            let sorted: BTreeMap<&String, &J> = o.iter().collect();
            for (k, x) in sorted {
                if is_ident(k) {
                    out.push_str(k);
                } else {
                    out.push_str(&nix_string(k));
                }
                out.push_str(" = ");
                json_to_nix(x, out);
                out.push_str("; ");
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drv_names() {
        assert_eq!(
            DrvName::parse("hello-2.12.1"),
            DrvName {
                name: "hello".into(),
                version: "2.12.1".into()
            }
        );
        assert_eq!(
            DrvName::parse("xorg-server-21.1"),
            DrvName {
                name: "xorg-server".into(),
                version: "21.1".into()
            }
        );
        assert_eq!(
            DrvName::parse("profile"),
            DrvName {
                name: "profile".into(),
                version: String::new()
            }
        );
        assert!(Selector::parse("hello").matches("hello-1.0"));
        assert!(!Selector::parse("hello").matches("hello-wayland-1.0"));
        assert!(Selector::parse("*").matches("hello-1.0"));
        assert!(Selector::parse("c[").matches("c["));
        assert!(Selector::parse("hel.*").matches("hello-1.0"));
        assert!(!Selector::parse("hello-2.0").matches("hello-1.0"));
    }

    #[test]
    fn versions() {
        assert_eq!(compare_versions("1.0", "2.3"), Ordering::Less);
        assert_eq!(compare_versions("2.1", "2.3"), Ordering::Less);
        assert_eq!(compare_versions("2.3", "2.3"), Ordering::Equal);
        assert_eq!(compare_versions("2.5", "2.3"), Ordering::Greater);
        assert_eq!(compare_versions("3.1", "2.3"), Ordering::Greater);
        assert_eq!(compare_versions("2.3.1", "2.3"), Ordering::Greater);
        assert_eq!(compare_versions("2.3.1", "2.3a"), Ordering::Greater);
        assert_eq!(compare_versions("2.3pre1", "2.3"), Ordering::Less);
        assert_eq!(compare_versions("2.3", "2.3pre1"), Ordering::Greater);
        assert_eq!(compare_versions("2.3pre3", "2.3pre12"), Ordering::Less);
        assert_eq!(compare_versions("2.3a", "2.3c"), Ordering::Less);
        assert_eq!(compare_versions("2.3pre1", "2.3c"), Ordering::Less);
    }

    #[test]
    fn generation_links() {
        let d = std::env::temp_dir().join(format!("cranix-gens-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let profile = d.join("p");
        let store = Store::open_at(&d.join("root")).unwrap();
        let mut roots = Roots {
            store: &store,
            session: None,
        };
        assert_eq!(add_generation(&mut roots, &profile, "/x/a").unwrap(), 1);
        assert_eq!(add_generation(&mut roots, &profile, "/x/a").unwrap(), 1);
        assert_eq!(add_generation(&mut roots, &profile, "/x/b").unwrap(), 2);
        assert_eq!(fs::read_link(&profile).unwrap(), Path::new("p-2-link"));
        assert_eq!(
            fs::read_link(d.join("p-1-link")).unwrap(),
            Path::new("/x/a")
        );
        switch_generation(&profile, None, false).unwrap();
        assert_eq!(current(&profile), Some(1));
        assert!(switch_generation(&profile, None, false).is_err());
        assert!(delete_generations(&profile, &[1].into(), false).is_err());
        delete_old_generations(&profile, false).unwrap();
        assert_eq!(
            generations(&profile)
                .unwrap()
                .iter()
                .map(|g| g.number)
                .collect::<Vec<_>>(),
            [1]
        );
        assert_eq!(add_generation(&mut roots, &profile, "/x/c").unwrap(), 2);
        fs::remove_dir_all(&d).unwrap();
    }
}
