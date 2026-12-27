//! Repositories with trees that Git would not make.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .arg("-R")
            .arg("u+w")
            .arg(&self.0)
            .output();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn git(repo: &Path, args: &[&str], input: &[u8]) -> String {
    let mut c = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "a")
        .env("GIT_AUTHOR_EMAIL", "a@example.org")
        .env("GIT_COMMITTER_NAME", "a")
        .env("GIT_COMMITTER_EMAIL", "a@example.org")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(input).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "git {args:?}");
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}

/// A repository of raw objects.
struct Repo(PathBuf);

impl Repo {
    fn new(path: PathBuf) -> Repo {
        std::fs::create_dir_all(&path).unwrap();
        git(&path, &["init", "-q"], b"");
        Repo(path)
    }

    fn blob(&self, text: &str) -> String {
        git(&self.0, &["hash-object", "-w", "--stdin"], text.as_bytes())
    }

    /// A tree of modes, names and objects.
    fn tree(&self, entries: &[(&str, &str, &str)]) -> String {
        let mut data = Vec::new();
        for (mode, name, sha) in entries {
            data.extend(format!("{mode} {name}\0").bytes());
            data.extend(
                (0..sha.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&sha[i..i + 2], 16).unwrap()),
            );
        }
        let make = ["hash-object", "-t", "tree", "-w", "--literally", "--stdin"];
        git(&self.0, &make, &data)
    }

    fn commit(&self, tree: &str) -> String {
        let commit = git(&self.0, &["commit-tree", tree, "-m", "x"], b"");
        git(&self.0, &["update-ref", "refs/heads/evil", &commit], b"");
        commit
    }

    fn url(&self) -> String {
        format!("file://{}", self.0.display())
    }
}

/// Reads `file` of the tree that `call`, the start of a call of a fetcher,
/// returns for `rev`.
fn read(s: &Scratch, call: &str, repo: &Repo, rev: &str, file: &str) -> Result<String, String> {
    let expr = format!(
        "builtins.readFile ((builtins.{call} url = \"{}\"; ref = \"evil\"; rev = \"{rev}\"; }}) + \"/{file}\")",
        repo.url()
    );
    eval(s, &expr)
}

fn eval(s: &Scratch, expr: &str) -> Result<String, String> {
    let o = cranix(s)
        .args(["eval", "--impure", "--raw", "--expr", expr])
        .output()
        .unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim_end().to_string();
    match o.status.success() {
        true => Ok(text(&o.stdout)),
        false => Err(text(&o.stderr)),
    }
}

fn cranix(s: &Scratch) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
    c.args(["--store", s.0.join("store").to_str().unwrap()])
        .env("HOME", s.0.join("home"))
        .env("XDG_CACHE_HOME", s.0.join("cache"))
        .env("NIX_CONF_DIR", s.0.join("etc"))
        .env(
            "NIX_CONFIG",
            "experimental-features = nix-command flakes fetch-tree",
        );
    c
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().canonicalize().unwrap();
    let s = Scratch(dir.join(format!("cranix-git-{name}-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&s.0);
    s
}

#[test]
fn files_stay_below_the_tree() {
    let s = scratch("export");
    let repo = Repo::new(s.0.join("repo"));
    let out = s.0.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let victim = out.join("victim");
    let link = repo.blob(victim.to_str().unwrap());
    let to_dir = repo.blob(out.to_str().unwrap());
    let file = repo.blob("evil");
    let sub = repo.tree(&[("100644", "victim", &file)]);
    let up = repo.tree(&[("40000", "..", &sub)]);
    let file = ("100644", "a", file.as_str());
    let cases = [
        // Each tree, and whether it is refused.
        (repo.tree(&[("120000", "a", &link), file]), true),
        (
            repo.tree(&[("120000", "a", &to_dir), ("40000", "a", &sub)]),
            true,
        ),
        (repo.tree(&[("40000", "..", &sub)]), true),
        (repo.tree(&[("40000", "d", &up)]), true),
        (repo.tree(&[("120000", "A", &link), file]), false),
    ];
    for (n, (tree, bad)) in cases.iter().enumerate() {
        let commit = repo.commit(tree);
        for call in ["fetchGit {", "fetchTree { type = \"git\";"] {
            let r = read(&s, call, &repo, &commit, "a");
            assert!(!victim.exists(), "case {n} wrote the file");
            match bad {
                true => assert!(r.is_err(), "case {n}"),
                false => assert_eq!(r.as_deref(), Ok("evil"), "case {n}"),
            }
        }
    }
}

/// A submodule brings a link, and another one is below it.
#[test]
fn submodules_stay_below_the_tree() {
    let s = scratch("submodules");
    let out = s.0.join("out");
    std::fs::create_dir_all(out.join("c")).unwrap();
    std::fs::write(out.join("c/keep"), "").unwrap();
    let (one, two) = (Repo::new(s.0.join("one")), Repo::new(s.0.join("two")));
    let link = one.blob(out.to_str().unwrap());
    let one_rev = one.commit(&one.tree(&[("120000", "b", &link)]));
    let two_rev = two.commit(&two.tree(&[("100644", "new", &two.blob("x"))]));
    let top = Repo::new(s.0.join("top"));
    let c = top.tree(&[("160000", "c", &two_rev)]);
    let b = top.tree(&[("40000", "b", &c)]);
    let file = top.blob("text");
    // The second pair is one name where case does not matter.
    for (first, second) in [("x", "x"), ("X", "x")] {
        let modules = format!(
            "[submodule \"1\"]\npath = {first}\nurl = {}\n[submodule \"2\"]\npath = {second}/b/c\nurl = {}\n",
            one.url(),
            two.url()
        );
        let commit = top.commit(&top.tree(&[
            ("100644", ".gitmodules", &top.blob(&modules)),
            ("160000", first, &one_rev),
            ("100644", "f", &file),
            ("40000", second, &b),
        ]));
        let r = read(&s, "fetchGit { submodules = true;", &top, &commit, "f");
        assert!(out.join("c/keep").exists(), "{r:?}");
        assert!(!out.join("c/new").exists(), "{r:?}");
        if first == second {
            assert!(r.is_err());
        }
    }
}

/// The same in a checkout, whose files are taken as they are.
#[test]
fn submodules_of_a_checkout_stay_below_the_tree() {
    let s = scratch("checkout");
    let out = s.0.join("out");
    let victim = Repo::new(out.join("c"));
    let rev = victim.commit(&victim.tree(&[("100644", "keep", &victim.blob("x"))]));
    git(&victim.0, &["reset", "-q", "--hard", &rev], b"");
    let top = Repo::new(s.0.join("top"));
    let link = top.blob(out.to_str().unwrap());
    let l = top.tree(&[("160000", "c", &rev)]);
    let commit = top.commit(&top.tree(&[("120000", "L", &link), ("40000", "l", &l)]));
    git(&top.0, &["read-tree", &commit], b"");
    std::os::unix::fs::symlink(&out, top.0.join("L")).unwrap();
    let expr = format!(
        "(builtins.fetchTree {{ type = \"git\"; url = \"{}\"; submodules = true; }}).narHash",
        top.url()
    );
    let r = eval(&s, &expr);
    assert!(out.join("c/keep").exists(), "{r:?}");
    assert!(out.join("c/.git").exists(), "{r:?}");
}

#[test]
fn lock_files_are_not_written_through_links() {
    let s = scratch("lock");
    let (flake, dep) = (s.0.join("flake"), s.0.join("dep"));
    std::fs::create_dir_all(&flake).unwrap();
    std::fs::create_dir_all(&dep).unwrap();
    std::fs::write(dep.join("flake.nix"), "{ outputs = _: { }; }").unwrap();
    let text = format!(
        "{{ inputs.dep.url = \"path:{}\"; outputs = _: {{ v = \"v\"; }}; }}",
        dep.display()
    );
    std::fs::write(flake.join("flake.nix"), text).unwrap();
    std::os::unix::fs::symlink(s.0.join("victim"), flake.join("flake.lock")).unwrap();
    git(&flake, &["init", "-q"], b"");
    git(&flake, &["add", "."], b"");
    for ty in ["path:", "git+file://"] {
        let o = cranix(&s)
            .args(["eval", "--raw", &format!("{ty}{}#v", flake.display())])
            .output()
            .unwrap();
        assert!(!o.status.success(), "{ty}");
        assert!(!s.0.join("victim").exists(), "{ty}");
    }
}

/// Files whose names differ only in case, with a filter that takes some.
#[test]
fn filters_see_the_names_of_the_archive() {
    let s = scratch("filter");
    let dir = s.0.join("d");
    std::fs::create_dir_all(&dir).unwrap();
    for name in ["AB", "aB~nix~case~hack~1", "ab~nix~case~hack~2"] {
        std::fs::write(dir.join(name), name).unwrap();
    }
    for test in ["!= \"aB\"", "== \"ab\"", "!= \"ab~nix~case~hack~2\""] {
        let expr = format!(
            "\"${{builtins.path {{ path = {}; name = \"f\"; filter = p: t: baseNameOf p {test}; }}}}\"",
            dir.display()
        );
        let path = eval(&s, &expr).unwrap();
        let o = cranix(&s)
            .args(["store", "verify", "--no-trust", &path])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
}

/// Git has the names of a checkout as they are.
#[test]
fn tracked_files_with_the_suffix_are_kept() {
    let s = scratch("tracked");
    let d = s.0.join("d");
    std::fs::create_dir_all(d.join("e~nix~case~hack~1")).unwrap();
    std::fs::write(d.join("a~nix~case~hack~1"), "one").unwrap();
    std::fs::write(d.join("e~nix~case~hack~1/f"), "two").unwrap();
    git(&d, &["init", "-q"], b"");
    git(&d, &["add", "."], b"");
    let expr = format!(
        "let t = builtins.fetchTree {{ type = \"git\"; url = \"file://{}\"; }}; names = d: toString (builtins.attrNames (builtins.readDir d)); in names t.outPath",
        d.display()
    );
    let names = match cfg!(target_os = "macos") {
        true => "a e",
        false => "a~nix~case~hack~1 e~nix~case~hack~1",
    };
    assert_eq!(eval(&s, &expr).as_deref(), Ok(names));
}

/// Names that are one for the file system only without the suffix.
#[test]
fn copies_do_not_write_through_links() {
    let s = scratch("copy");
    let victim = s.0.join("victim");
    for link in [true, false] {
        let dir = s.0.join(format!("d-{link}"));
        std::fs::create_dir_all(&dir).unwrap();
        match link {
            true => std::os::unix::fs::symlink(&victim, dir.join("É")).unwrap(),
            false => std::fs::write(dir.join("É"), "one").unwrap(),
        }
        std::fs::write(dir.join("é~nix~case~hack~1"), "two").unwrap();
        let expr = format!("\"${{builtins.path {{ path = {}; }}}}\"", dir.display());
        let r = eval(&s, &expr);
        assert!(!victim.exists(), "{r:?}");
        assert_eq!(r.is_err(), cfg!(target_os = "macos"), "{r:?}");
    }
}
