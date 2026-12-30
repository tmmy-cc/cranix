//! `builtin:buildenv`: the user environment builder behind `nix-env` and
//! `nix profile`, with Nix's link layout and collision rules.
//!
//! The derivation passes `derivations` as a flat list of
//! `active priority n path1 .. pathn` groups and `manifest` as a store
//! path that is linked into the output as `manifest.nix`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};

use cranix_core::derivation::Derivation;

use crate::Store;

/// A package directory and its priority; lower numbers win collisions.
#[derive(Clone)]
pub struct Package {
    pub path: String,
    pub active: bool,
    pub priority: i64,
}

/// Parses the `derivations` attribute of a `builtin:buildenv` derivation.
pub fn parse_packages(s: &str) -> Result<Vec<Package>, String> {
    let bad = || format!("malformed 'derivations' attribute of builtin:buildenv: '{s}'");
    let mut it = s.split_whitespace();
    let mut pkgs = Vec::new();
    while let Some(active) = it.next() {
        let priority: i64 = it.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        let n: usize = it.next().and_then(|p| p.parse().ok()).ok_or_else(bad)?;
        for _ in 0..n {
            let path = it.next().ok_or_else(bad)?;
            pkgs.push(Package {
                path: path.to_string(),
                active: active != "false",
                priority,
            });
        }
    }
    Ok(pkgs)
}

/// Files that stay out of user environments.
fn is_ignored(path: &Path) -> bool {
    let s = path.to_string_lossy();
    [
        "/propagated-build-inputs",
        "/nix-support",
        "/perllocal.pod",
        "/info/dir",
        "/log",
        "/manifest.nix",
        "/manifest.json",
    ]
    .iter()
    .any(|suffix| s.ends_with(suffix))
}

/// Why an environment could not be made.
#[derive(Debug)]
pub enum EnvError {
    /// Two packages of one priority have the same file.
    Conflict {
        a: String,
        b: String,
        priority: i64,
    },
    Other(String),
}

impl From<String> for EnvError {
    fn from(e: String) -> EnvError {
        EnvError::Other(e)
    }
}

impl std::fmt::Display for EnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EnvError::Conflict { a, b, .. } => write!(
                f,
                "Unable to build profile. There is a conflict for the following files:\n\n  \"{a}\"\n  \"{b}\""
            ),
            EnvError::Other(e) => f.write_str(e),
        }
    }
}

/// Where a path of the store can be read.
type Place<'a> = &'a dyn Fn(&Path) -> PathBuf;

struct Env<'a> {
    priorities: BTreeMap<PathBuf, i64>,
    /// For a store whose files are elsewhere. Links name its directory.
    place: Option<Place<'a>>,
    warn: &'a dyn Fn(&str),
}

impl Env<'_> {
    fn at(&self, path: &Path) -> PathBuf {
        self.place.map_or_else(|| path.to_path_buf(), |f| f(path))
    }

    /// Where the file that `path` leads to can be read.
    fn real(&self, path: &Path) -> PathBuf {
        match self.place {
            Some(_) => self.at(&self.canon(path)),
            None => path.to_path_buf(),
        }
    }

    /// What `path` leads to, without links on the way.
    fn canon(&self, path: &Path) -> PathBuf {
        // Each directory on the way can be a link that names the store.
        let mut left: Vec<PathBuf> = vec![path.to_path_buf()];
        let (mut done, mut links) = (PathBuf::new(), 0);
        while let Some(next) = left.pop() {
            let mut parts = next.components();
            let Some(part) = parts.next() else { continue };
            left.push(parts.as_path().to_path_buf());
            match part {
                Component::ParentDir => {
                    done.pop();
                }
                part => done.push(part),
            }
            if matches!(part, Component::Normal(_))
                && links < 40
                && let Ok(target) = fs::read_link(self.at(&done))
            {
                links += 1;
                done.pop();
                left.push(target);
            }
        }
        done
    }

    fn link_tree(&mut self, src: &Path, dst: &Path, priority: i64) -> Result<(), EnvError> {
        let mut entries: Vec<_> = fs::read_dir(self.real(src))
            .map_err(|e| format!("reading '{}': {e}", src.display()))?
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        entries.sort();
        for name in entries {
            if name.as_encoded_bytes().first() == Some(&b'.') {
                continue;
            }
            let src_file = src.join(&name);
            let dst_file = dst.join(&name);
            let Ok(st) = fs::metadata(self.real(&src_file)) else {
                let shown = dst_file.display();
                (self.warn)(&format!("skipping dangling symlink '{shown}'"));
                continue;
            };
            if is_ignored(&src_file) {
                continue;
            }
            if st.is_dir() {
                if let Ok(dst_st) = fs::symlink_metadata(&dst_file) {
                    if dst_st.is_dir() {
                        self.link_tree(&src_file, &dst_file, priority)?;
                        continue;
                    }
                    if dst_st.is_symlink() {
                        // Two packages provide this directory: replace the
                        // link by a directory holding links to both.
                        let target = self.canon(&dst_file);
                        if !self.at(&target).is_dir() {
                            return Err(format!(
                                "collision between \"{}\" and non-directory \"{}\"",
                                src_file.display(),
                                target.display()
                            )
                            .into());
                        }
                        let prev = self.priorities.get(&dst_file).copied().unwrap_or(priority);
                        fs::remove_file(&dst_file)
                            .map_err(|e| format!("removing '{}': {e}", dst_file.display()))?;
                        fs::create_dir(&dst_file)
                            .map_err(|e| format!("creating '{}': {e}", dst_file.display()))?;
                        self.link_tree(&target, &dst_file, prev)?;
                        self.link_tree(&src_file, &dst_file, priority)?;
                        continue;
                    }
                }
            } else if let Ok(dst_st) = fs::symlink_metadata(&dst_file) {
                if dst_st.is_symlink() {
                    let prev = self.priorities.get(&dst_file).copied().unwrap_or(priority);
                    if prev == priority {
                        let existing = fs::read_link(&dst_file).unwrap_or_default();
                        return Err(EnvError::Conflict {
                            a: existing.to_string_lossy().into_owned(),
                            b: src_file.to_string_lossy().into_owned(),
                            priority,
                        });
                    }
                    if prev < priority {
                        continue;
                    }
                    fs::remove_file(&dst_file)
                        .map_err(|e| format!("removing '{}': {e}", dst_file.display()))?;
                } else if dst_st.is_dir() {
                    return Err(format!(
                        "collision between non-directory '{}' and directory '{}'",
                        src_file.display(),
                        dst_file.display()
                    )
                    .into());
                }
            }
            symlink(&src_file, &dst_file)
                .map_err(|e| format!("creating '{}': {e}", dst_file.display()))?;
            self.priorities.insert(dst_file, priority);
        }
        Ok(())
    }
}

/// Links the active packages, and the packages they list in
/// `nix-support/propagated-user-env-packages`, into `out`.
pub fn build_env(out: &Path, packages: &[Package]) -> Result<(), EnvError> {
    build_env_of(out, packages, None, &|_| {})
}

/// [`build_env`] of packages in `store`. `warn` gets what is left out.
pub fn build_env_in(
    store: &Store,
    out: &Path,
    packages: &[Package],
    warn: &dyn Fn(&str),
) -> Result<(), EnvError> {
    let elsewhere = store.real != Path::new(store.dir.as_str());
    let place = |p: &Path| store.resolve(&p.to_string_lossy());
    build_env_of(out, packages, elsewhere.then_some(&place), warn)
}

fn build_env_of(
    out: &Path,
    packages: &[Package],
    place: Option<Place<'_>>,
    warn: &dyn Fn(&str),
) -> Result<(), EnvError> {
    fs::create_dir_all(out).map_err(|e| format!("creating '{}': {e}", out.display()))?;
    let mut pkgs: Vec<&Package> = packages.iter().filter(|p| p.active).collect();
    // Higher priorities (lower numbers) first.
    pkgs.sort_by(|a, b| (a.priority, &a.path).cmp(&(b.priority, &b.path)));
    let mut env = Env {
        priorities: BTreeMap::new(),
        place,
        warn,
    };
    let mut done = BTreeSet::new();
    // What the packages want installed with them.
    let mut postponed: BTreeSet<String> = BTreeSet::new();
    let mut add = |path: &str, priority: i64, postponed: &mut BTreeSet<String>| {
        if !done.insert(path.to_string()) {
            return Ok(());
        }
        let dir = Path::new(path);
        let real = env.real(dir);
        match fs::metadata(&real) {
            Ok(m) if !m.is_dir() => {
                (env.warn)(&format!(
                    "not including \"{path}\" in the user environment because it's not a directory"
                ));
                return Ok(());
            }
            _ => env.link_tree(dir, out, priority)?,
        }
        if let Ok(s) = fs::read_to_string(real.join("nix-support/propagated-user-env-packages")) {
            postponed.extend(s.split_whitespace().map(String::from));
        }
        Ok::<_, EnvError>(())
    };
    for p in pkgs {
        add(&p.path, p.priority, &mut postponed)?;
    }
    // These lose every collision with the packages above.
    let mut priority = 1000;
    while !postponed.is_empty() {
        for p in std::mem::take(&mut postponed) {
            add(&p, priority, &mut postponed)?;
            priority += 1;
        }
    }
    Ok(())
}

/// Runs a `builtin:buildenv` derivation of `store` into `out`.
pub fn run(drv: &Derivation, store: &Store, out: &Path, warn: &dyn Fn(&str)) -> Result<(), String> {
    let packages = parse_packages(drv.env.get("derivations").map(String::as_str).unwrap_or(""))?;
    build_env_in(store, out, &packages, warn).map_err(|e| e.to_string())?;
    if let Some(manifest) = drv.env.get("manifest").filter(|m| !m.is_empty()) {
        let dst = out.join("manifest.nix");
        symlink(manifest, &dst).map_err(|e| format!("creating '{}': {e}", dst.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cranix-buildenv-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }

    fn pkg(root: &Path, name: &str, files: &[&str]) -> String {
        let p = root.join(name);
        for f in files {
            let f = p.join(f);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(&f, name).unwrap();
        }
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn parses_groups() {
        let p = parse_packages("true 5 1 /s/a false 3 2 /s/b /s/c").unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(
            (p[1].path.as_str(), p[1].active, p[1].priority),
            ("/s/b", false, 3)
        );
        assert!(parse_packages("true 5 2 /s/a").is_err());
    }

    #[test]
    fn merges_directories_and_resolves_priorities() {
        let d = tmp("merge");
        let a = pkg(&d, "a", &["bin/a", "bin/same", "share/x/a"]);
        let b = pkg(
            &d,
            "b",
            &["bin/b", "bin/same", "nix-support/propagated-build-inputs"],
        );
        let out = d.join("out");
        build_env(
            &out,
            &[
                Package {
                    path: a.clone(),
                    active: true,
                    priority: 5,
                },
                Package {
                    path: b.clone(),
                    active: true,
                    priority: 4,
                },
            ],
        )
        .unwrap();
        assert!(fs::symlink_metadata(out.join("bin")).unwrap().is_dir());
        assert_eq!(
            fs::read_link(out.join("bin/same")).unwrap(),
            Path::new(&b).join("bin/same")
        );
        assert_eq!(
            fs::read_link(out.join("bin/a")).unwrap(),
            Path::new(&a).join("bin/a")
        );
        assert_eq!(
            fs::read_link(out.join("share")).unwrap(),
            Path::new(&a).join("share")
        );
        assert!(fs::symlink_metadata(out.join("nix-support")).is_err());

        let out2 = d.join("out2");
        let err = build_env(
            &out2,
            &[
                Package {
                    path: a,
                    active: true,
                    priority: 5,
                },
                Package {
                    path: b,
                    active: true,
                    priority: 5,
                },
            ],
        );
        assert!(matches!(err, Err(EnvError::Conflict { priority: 5, .. })));
        fs::remove_dir_all(&d).unwrap();
    }

    /// Links name the store directory, wherever the store has its files.
    #[test]
    fn links_name_the_store_directory() {
        let root = tmp("elsewhere");
        let real = root.join("real");
        pkg(&real, "a", &["bin/a", "share/x/1"]);
        pkg(&real, "b", &["share/x/2", "lib/linked/x/3"]);
        fs::create_dir_all(real.join("a/lib")).unwrap();
        symlink("/s/store/b/share", real.join("a/lib/linked")).unwrap();
        let of = |name: &str, priority| Package {
            path: format!("/s/store/{name}"),
            active: true,
            priority,
        };
        let out = root.join("out");
        let place = |p: &Path| match p.strip_prefix("/s/store") {
            Ok(rest) => real.join(rest),
            Err(_) => p.to_path_buf(),
        };
        build_env_of(&out, &[of("a", 5), of("b", 6)], Some(&place), &|_| {}).unwrap();
        let link = |p: &str| fs::read_link(out.join(p)).unwrap();
        assert_eq!(link("bin"), Path::new("/s/store/a/bin"));
        // `lib/linked/x` of the first one is behind a link, which is followed.
        let behind = Path::new("/s/store/b/share/x/2");
        assert_eq!(link("lib/linked/x/2"), behind);
        assert_eq!(
            link("lib/linked/x/3"),
            Path::new("/s/store/b/lib/linked/x/3")
        );
        assert_eq!(link("share/x/1"), Path::new("/s/store/a/share/x/1"));
        assert_eq!(link("share/x/2"), Path::new("/s/store/b/share/x/2"));
        fs::remove_dir_all(&root).unwrap();
    }
}
