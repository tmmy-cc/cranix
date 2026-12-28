//! `fetchGit` from a repository that is read as a remote one: the cached
//! clone, branches, revisions, shallow clones, submodules and errors; and
//! `profile` with packages of a flake in a repository.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .args(["-c", "protocol.file.allow=always", "-C"])
        .arg(repo)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null")
        .env("GIT_AUTHOR_NAME", "a")
        .env("GIT_AUTHOR_EMAIL", "a@example.org")
        .env("GIT_COMMITTER_NAME", "a")
        .env("GIT_COMMITTER_EMAIL", "a@example.org")
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {o:?}");
    String::from_utf8(o.stdout).unwrap().trim().to_string()
}

impl Scratch {
    fn new(name: &str) -> Scratch {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-git-{name}-{}", std::process::id()));
        let s = Scratch(root);
        fs::create_dir_all(s.0.join("home")).unwrap();
        s
    }

    /// A repository with `files` in its first commit on the branch `main`.
    fn repo(&self, name: &str, files: &[(&str, &str)]) -> PathBuf {
        let repo = self.0.join(name);
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        self.commit(&repo, files);
        repo
    }

    /// Commits `files` to `repo` and returns the revision.
    fn commit(&self, repo: &Path, files: &[(&str, &str)]) -> String {
        for (file, text) in files {
            fs::write(repo.join(file), text).unwrap();
        }
        git(repo, &["add", "-A"]);
        git(repo, &["commit", "-q", "-m", "c"]);
        git(repo, &["rev-parse", "HEAD"])
    }

    fn run(&self, args: &[&str], config: &str) -> Result<String, String> {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg("--store")
            .arg(self.0.join("store"))
            .args(args)
            // Reads `file://` like any other remote.
            .env("_NIX_FORCE_HTTP", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "protocol.file.allow")
            .env("GIT_CONFIG_VALUE_0", "always")
            .env("HOME", self.0.join("home"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("NIX_CONF_DIR", self.0.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env(
                "NIX_CONFIG",
                format!("substituters =\nflake-registry =\nbuilders =\n{config}"),
            )
            .env_remove("CRANIX_CONFIG")
            .output()
            .unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap()),
            false => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
        }
    }

    fn eval(&self, expr: &str, config: &str) -> Result<String, String> {
        self.run(&["eval", "--impure", "--raw", "--expr", expr], config)
    }
}

#[test]
fn remote_repositories_are_cached() {
    let s = Scratch::new("remote");
    let repo = s.repo("origin", &[("f", "one")]);
    let first = git(&repo, &["rev-parse", "HEAD"]);
    let url = format!("file://{}", repo.display());
    let read = |attrs: &str, config: &str| {
        let expr = format!(
            "builtins.readFile ((builtins.fetchGit {{ url = \"{url}\"; {attrs} }}) + \"/f\")"
        );
        s.eval(&expr, config)
    };
    assert_eq!(read("", "").unwrap(), "one");
    let second = s.commit(&repo, &[("f", "two")]);
    // The clone is used until `tarball-ttl` has passed.
    assert_eq!(read("", "").unwrap(), "one");
    assert_eq!(read("", "tarball-ttl = 0").unwrap(), "two");
    assert_eq!(read(&format!("rev = \"{first}\";"), "").unwrap(), "one");

    git(&repo, &["checkout", "-q", "-b", "topic"]);
    let third = s.commit(&repo, &[("f", "three")]);
    assert_eq!(read("ref = \"topic\";", "").unwrap(), "three");
    assert_eq!(read("ref = \"refs/heads/topic\";", "").unwrap(), "three");
    let shallow = read("ref = \"topic\"; shallow = true;", "");
    assert_eq!(shallow.unwrap(), "three");
    let all = format!("rev = \"{third}\"; allRefs = true;");
    assert_eq!(read(&all, "").unwrap(), "three");
    let count =
        format!("toString (builtins.fetchGit {{ url = \"{url}\"; rev = \"{second}\"; }}).revCount");
    assert_eq!(s.eval(&count, "").unwrap(), "2");

    // Without the remote, the last state of a branch still answers.
    fs::rename(&repo, s.0.join("gone")).unwrap();
    assert_eq!(
        read("ref = \"topic\";", "tarball-ttl = 0").unwrap(),
        "three"
    );
    assert!(read("ref = \"other\";", "").is_err());
}

#[test]
fn submodules_have_urls_next_to_their_repository() {
    let s = Scratch::new("submodules");
    s.repo("part", &[("p", "a part")]);
    let whole = s.repo("whole", &[("f", "whole")]);
    git(
        &whole,
        &["submodule", "--quiet", "add", "../part", "sub/part"],
    );
    s.commit(&whole, &[]);
    for (url, submodules, want) in [
        ("file://", true, "a part"),
        ("file://", false, "none"),
        ("", true, "a part"),
    ] {
        let expr = format!(
            "let t = builtins.fetchGit {{ url = \"{url}{}\"; submodules = {submodules}; }}; \
             in if builtins.pathExists (t + \"/sub/part/p\") then builtins.readFile (t + \"/sub/part/p\") else \"none\"",
            whole.display()
        );
        assert_eq!(s.eval(&expr, "").unwrap(), want, "{url} {submodules}");
    }
}

const FLAKE: &str = r#"{ outputs = _: let
  systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
  tool = system: derivation {
    name = "tool-1"; inherit system; builder = "/bin/sh";
    args = [ "-c" "/bin/mkdir -p $out/bin; echo VERSION > $out/bin/tool" ];
  };
in { packages = builtins.listToAttrs (map (s: { name = s; value.default = tool s; value.tool = tool s; }) systems); }; }"#;

#[test]
fn packages_of_a_flake_are_upgraded() {
    let s = Scratch::new("profile");
    let repo = s.repo("flake", &[("flake.nix", &FLAKE.replace("VERSION", "one"))]);
    let url = format!("git+file://{}", repo.display());
    let profile = s.0.join("profile");
    let p = profile.to_str().unwrap();
    let run = |args: &[&str]| {
        let args = [&["profile", args[0], "--profile", p], &args[1..]].concat();
        s.run(&args, "tarball-ttl = 0")
    };
    // The program in the profile, whose links name paths of the store.
    let tool = || {
        let stored = |link: PathBuf| match link.strip_prefix("/nix/store") {
            Ok(rest) => s.0.join("store").join(rest),
            Err(_) => link,
        };
        let generation = profile.with_file_name(fs::read_link(&profile).unwrap());
        let mut path = stored(fs::read_link(generation).unwrap());
        for part in ["bin", "tool"] {
            path = path.join(part);
            if let Ok(link) = fs::read_link(&path) {
                path = stored(link);
            }
        }
        fs::read_to_string(path).unwrap()
    };
    run(&["add", &format!("{url}#tool")]).unwrap();
    assert_eq!(tool(), "one\n");
    let list = run(&["list"]).unwrap();
    assert!(
        list.contains(&format!("Original flake URL: {url}")),
        "{list}"
    );

    s.commit(&repo, &[("flake.nix", &FLAKE.replace("VERSION", "two"))]);
    run(&["upgrade", "--all"]).unwrap();
    assert_eq!(tool(), "two\n");
    let json: serde_json::Value = serde_json::from_str(&run(&["list", "--json"]).unwrap()).unwrap();
    assert_eq!(json["elements"]["tool"]["originalUrl"], url.as_str());
    let history = run(&["history"]).unwrap();
    assert!(history.contains("Version 2"), "{history}");
    run(&["rollback"]).unwrap();
    assert_eq!(tool(), "one\n");
    run(&["remove", "tool"]).unwrap();
    assert!(!run(&["list"]).unwrap().contains("tool"));
}
