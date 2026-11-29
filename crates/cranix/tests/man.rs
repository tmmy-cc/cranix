//! `cranix man`: every page renders without warnings, and the output does
//! not depend on the environment.

use std::path::{Path, PathBuf};
use std::process::Command;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

fn write_pages(dir: &Path, env: &[(&str, &str)]) -> Vec<PathBuf> {
    let _ = std::fs::remove_dir_all(dir);
    let mut c = Command::new(CRANIX);
    c.arg("man")
        .arg("--out")
        .arg(dir)
        .env_remove("NIX_CONFIG")
        .env_remove("SOURCE_DATE_EPOCH");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut pages = Vec::new();
    for sec in ["man1", "man5"] {
        for e in std::fs::read_dir(dir.join(sec)).unwrap() {
            pages.push(e.unwrap().path());
        }
    }
    pages.sort();
    pages
}

fn tmp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("cranix-man-{name}-{}", std::process::id()))
}

#[test]
fn pages_exist() {
    let dir = tmp("exist");
    let pages = write_pages(&dir, &[]);
    let names: Vec<String> = pages
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    for n in [
        "cranix.1",
        "cranix-build.1",
        "cranix-flake-lock.1",
        "cranix-store-path-info.1",
        "cranix-key-generate-secret.1",
        "cranix-conf.5",
    ] {
        assert!(names.iter().any(|x| x == n), "{n} missing from {names:?}");
    }
    let conf = std::fs::read_to_string(dir.join("man5/cranix-conf.5")).unwrap();
    assert!(conf.contains("\\fBsandbox\\fR\nValues: true, false or relaxed."));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deterministic() {
    let (a, b) = (tmp("a"), tmp("b"));
    let pa = write_pages(&a, &[]);
    let pb = write_pages(
        &b,
        &[
            ("HOME", "/nonexistent"),
            ("NIX_CONF_DIR", "/nonexistent"),
            ("NIX_CONFIG", "cores = 3\nmax-jobs = 7"),
        ],
    );
    assert_eq!(pa.len(), pb.len());
    for (x, y) in pa.iter().zip(&pb) {
        assert_eq!(
            std::fs::read(x).unwrap(),
            std::fs::read(y).unwrap(),
            "{} differs",
            x.display()
        );
    }
    let _ = std::fs::remove_dir_all(&a);
    let _ = std::fs::remove_dir_all(&b);
}

/// Lints with `mandoc -T lint` when it is installed, else renders with
/// `groff -ww -z`; a page with any warning fails.
#[test]
fn pages_lint_clean() {
    let dir = tmp("lint");
    let pages = write_pages(&dir, &[]);
    let mandoc = Command::new("mandoc").arg("-V").output().is_ok();
    let groff = Command::new("groff").arg("-v").output().is_ok();
    if !mandoc && !groff {
        eprintln!("neither mandoc nor groff installed; skipped");
        return;
    }
    for p in &pages {
        let out = if mandoc {
            Command::new("mandoc")
                .args(["-T", "lint", "-W", "warning"])
                .arg(p)
                .output()
                .unwrap()
        } else {
            Command::new("groff")
                .args(["-man", "-ww", "-z"])
                .arg(p)
                .output()
                .unwrap()
        };
        let msgs = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.status.success() && msgs.trim().is_empty(),
            "{}: {msgs}",
            p.display()
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
