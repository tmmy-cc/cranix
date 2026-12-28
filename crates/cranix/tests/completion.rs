//! The completion scripts of `cranix completion bash|zsh|fish`, driven
//! through each shell. A shell that is not installed skips its test.

use std::path::{Path, PathBuf};
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn have(shell: &str) -> bool {
    Command::new(shell)
        .arg("-c")
        .arg("true")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// A directory with the script and a `cranix` on `PATH`.
fn setup(shell: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("cranix-completion-{shell}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    for name in ["cranix", "cx"] {
        std::os::unix::fs::symlink(CRANIX, dir.join("bin").join(name)).unwrap();
    }
    let out = Command::new(CRANIX)
        .args(["completion", shell])
        .output()
        .unwrap();
    assert!(out.status.success());
    std::fs::write(dir.join("script"), out.stdout).unwrap();
    dir
}

fn run(dir: &Path, shell: &str, script: &str) -> Vec<String> {
    let path = format!(
        "{}:{}",
        dir.join("bin").display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = Command::new(shell)
        .arg("-c")
        .arg(script)
        .env("PATH", path)
        .env("HOME", dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("NIX_CONF_DIR", dir)
        .env("NIX_USER_CONF_FILES", "")
        .env_remove("NIX_CONFIG")
        .env_remove("CRANIX_CONFIG")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{shell}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| l.split('\t').next().unwrap().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Checks the candidates for commands, subcommands, options, setting names
/// and setting values; `complete` gives the candidates for a line.
fn check(complete: impl Fn(&str) -> Vec<String>) {
    let has = |line: &str, want: &[&str]| {
        let got = complete(line);
        for w in want {
            assert!(got.iter().any(|g| g == w), "{line:?}: {w} not in {got:?}");
        }
        got
    };
    assert_eq!(has("cranix fla", &["flake"]), ["flake"]);
    assert_eq!(has("cx fla", &["flake"]), ["flake"]);
    has("cranix flake ", &["lock", "show", "update"]);
    assert_eq!(has("cranix store path-i", &["path-info"]), ["path-info"]);
    has(
        "cranix key ",
        &["generate-secret", "convert-secret-to-public"],
    );
    has("cranix build --no-li", &["--no-link"]);
    has("cranix eval --show-tr", &["--show-trace"]);
    has("cranix --st", &["--store"]);
    has("cranix --option sandbox-f", &["sandbox-fallback"]);
    assert_eq!(
        has("cranix --option sandbox ", &["true", "false", "relaxed"]).len(),
        3
    );
    assert!(complete("cranix frobnicate --").is_empty());
}

#[test]
fn bash() {
    if !have("bash") {
        eprintln!("bash not installed; skipped");
        return;
    }
    let dir = setup("bash");
    check(|line| {
        let script = format!(
            r#"source ./script
COMP_LINE='{line}'; COMP_POINT=${{#COMP_LINE}}
read -ra COMP_WORDS <<< "$COMP_LINE"; [[ $COMP_LINE == *' ' ]] && COMP_WORDS+=('')
COMP_CWORD=$((${{#COMP_WORDS[@]}} - 1))
_cranix_complete
printf '%s\n' "${{COMPREPLY[@]}}""#
        );
        run(&dir, "bash", &format!("cd {} && {script}", dir.display()))
    });
}

#[test]
fn zsh() {
    if !have("zsh") {
        eprintln!("zsh not installed; skipped");
        return;
    }
    let dir = setup("zsh");
    check(|line| {
        // compadd and _files only work inside the completion system; stand
        // in for them and print what the function offers.
        let script = r#"compadd() { while [[ $1 == -* && $1 != -- ]]; do [[ $1 == -S ]] && shift; shift; done; [[ $1 == -- ]] && shift; printf '%s\n' "$@"; }
_files() { :; }
source ./script
words=(${(z)LINE}); [[ $LINE == *' ' ]] && words+=('')
CURRENT=${#words}
_cranix"#.to_string();
        run(
            &dir,
            "zsh",
            &format!("cd {} && LINE='{line}' && {script}", dir.display()),
        )
    });
}

#[test]
fn fish() {
    if !have("fish") {
        eprintln!("fish not installed; skipped");
        return;
    }
    let dir = setup("fish");
    check(|line| {
        run(
            &dir,
            "fish",
            &format!(
                "cd {}; source ./script; complete -C '{line}'",
                dir.display()
            ),
        )
    });
}

/// The kind and the words that cranix itself offers for the last of `words`.
fn offered(dir: &Path, words: &[&str]) -> Vec<String> {
    let out = Command::new(CRANIX)
        .args(words)
        .current_dir(dir)
        .env("NIX_GET_COMPLETIONS", words.len().to_string())
        .env("HOME", dir)
        .env("XDG_CACHE_HOME", dir.join("cache"))
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("CRANIX_STORE", dir.join("store"))
        .env("NIX_CONF_DIR", dir)
        .env("NIX_USER_CONF_FILES", "")
        .env("NIX_CONFIG", "flake-registry =\nsubstituters =\nbuilders =")
        .env_remove("CRANIX_CONFIG")
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines().map(str::to_string).collect()
}

#[test]
fn attributes_of_flakes() {
    let dir = std::env::temp_dir().join(format!("cranix-completion-attrs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("f")).unwrap();
    std::fs::write(
        dir.join("f/flake.nix"),
        r#"{ outputs = _: let
  systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
  each = v: builtins.listToAttrs (map (name: { inherit name; value = v; }) systems);
in {
  packages = each { hello = 1; help = 2; "a b" = 3; };
  apps = each { serve = 1; };
  devShells = each { work = 1; };
  lib.version.major = 1;
}; }"#,
    )
    .unwrap();
    let words = |args: &[&str]| offered(&dir, args)[1..].to_vec();
    // The second request answers from the cache of the first.
    for _ in 0..2 {
        let mut got = words(&["build", "./f#hel"]);
        got.sort();
        assert_eq!(got, ["./f#hello", "./f#help"]);
    }
    assert_eq!(words(&["run", "./f#se"]), ["./f#serve"]);
    assert_eq!(words(&["develop", "./f#w"]), ["./f#work"]);
    assert_eq!(words(&["eval", "./f#lib.v"]), ["./f#lib.version"]);
    assert_eq!(words(&["build", "./f#a"]), ["./f#\"a b\"", "./f#apps"]);
    assert!(words(&["eval", "./f#.lib.version.m"]).len() == 1);
    assert_eq!(
        words(&["--option", "cores", "1", "build", "./f#help"]).len(),
        1
    );
    assert_eq!(words(&["--cores", "1", "build", "./f#help"]).len(), 1);
    assert!(words(&["build", "./missing#x"]).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
