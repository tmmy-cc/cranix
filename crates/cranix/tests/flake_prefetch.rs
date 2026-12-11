//! `flake prefetch`, `flake prefetch-inputs` and `flake clone`.

use std::path::Path;
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn git(dir: &Path, args: &[&str]) {
    let o = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@t"])
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn prefetch_prints_and_links_clone_clones() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-flake-prefetch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("flake.nix"), "{ outputs = _: { }; }\n").unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "one"]);
    let run = |args: &[&str]| {
        Command::new(CRANIX)
            .env("XDG_DATA_HOME", root.join("data"))
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .current_dir(&root)
            .arg("--store")
            .arg(root.join("store"))
            .args(["--extra-experimental-features", "nix-command flakes"])
            .args(args)
            .output()
            .unwrap()
    };
    let url = format!("git+file://{}", repo.display());
    let link = root.join("link");
    let o = run(&[
        "flake",
        "prefetch",
        "--out-link",
        link.to_str().unwrap(),
        &url,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // Nix says it on standard error.
    assert!(o.stdout.is_empty());
    // Other warnings may come first, such as the one about the global
    // registry in a sandbox without network.
    let all = String::from_utf8(o.stderr).unwrap();
    let text = all
        .lines()
        .find(|l| l.starts_with("Downloaded '"))
        .unwrap_or_else(|| panic!("{all}"))
        .to_string();
    assert!(
        text.starts_with(&format!("Downloaded '{url}?ref=refs/heads/main&rev=")),
        "{text}"
    );
    assert!(text.contains("-source' (hash 'sha256-"), "{text}");
    assert!(!text.contains("narHash"), "{text}");
    assert!(link.join("flake.nix").exists());

    let o = run(&["flake", "prefetch", "--json", &url]);
    let json: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(json["hash"].as_str().unwrap().starts_with("sha256-"));
    assert_eq!(json["locked"]["type"], "git");
    assert!(json["locked"].get("narHash").is_none());
    assert_eq!(
        json["original"]["url"],
        format!("file://{}", repo.display())
    );
    assert!(json["storePath"].as_str().unwrap().ends_with("-source"));

    // The inputs of a flake are fetched, with nothing printed.
    let o = run(&["flake", "prefetch-inputs", repo.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(o.stdout.is_empty());

    let dest = root.join("clone");
    let o = run(&["flake", "clone", &url, "--dest", dest.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(dest.join("flake.nix").exists() && dest.join(".git").exists());
    let o = run(&["flake", "clone", &url]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("missing flag '--dest'"));
    // A revision cannot be cloned, an existing directory is not cloned into,
    // and what the command does not take is rejected.
    let o = run(&[
        "flake",
        "clone",
        &format!("{url}?rev={}", "0".repeat(40)),
        "-f",
        "x",
    ]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("cloning a specific revision"));
    let o = run(&[
        "flake",
        "clone",
        &format!("path:{}", repo.display()),
        "-f",
        dest.to_str().unwrap(),
    ]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("cannot clone into existing path"));
    let o = run(&["flake", "prefetch", "--bogus", &url]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("unrecognised flag '--bogus'"));
    let o = run(&["flake", "prefetch", &url, &url]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("unexpected argument"));
    let _ = std::fs::remove_dir_all(&root);
}
