//! The arguments of `nix-instantiate --parse`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs `nix-instantiate --parse` in `dir` with `7` on standard input.
fn parse(dir: &Path, args: &[&str]) -> Result<String, String> {
    let mut child = Command::new(dir.join("nix-instantiate"))
        .arg("--parse")
        .args(args)
        .current_dir(dir)
        .env("HOME", dir)
        .env("CRANIX_STORE", dir.join("store"))
        .env("NIX_CONFIG", "substituters =")
        .env("NIX_PATH", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A call that fails early does not read it.
    let _ = child.stdin.take().unwrap().write_all(b"7");
    let o = child.wait_with_output().unwrap();
    match o.status.success() {
        true => Ok(String::from_utf8(o.stdout).unwrap()),
        false => Err(String::from_utf8(o.stderr).unwrap()),
    }
}

#[test]
fn arguments_are_read_as_nix_reads_them() {
    let dir = std::env::temp_dir().join(format!("cranix-parse-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("q")).unwrap();
    let dir = Dir(dir);
    let dir = &dir.0;
    fs::write(dir.join("a.nix"), "1 + 2").unwrap();
    fs::write(dir.join("q/default.nix"), "3").unwrap();
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_cranix"), dir.join("nix-instantiate")).unwrap();
    for (args, want) in [
        (&["a.nix"][..], "(1 + 2)\n"),
        (&["-E", "4", "-Q"], "4\n"),
        (&["-vv", "-j2", "-E", "4", "5"], "4\n5\n"),
        (&["a.nix", "-", "-"], "7\n(1 + 2)\n"),
        (&["-I", "q=q", "<q>"], "3\n"),
    ] {
        assert_eq!(parse(dir, args).as_deref(), Ok(want), "{args:?}");
    }
    for (args, want) in [
        (&["--foo", "a.nix"][..], "unrecognised flag '--foo'"),
        (&["--", "-x.nix"], "unexpected argument '-x.nix'"),
        (&["<nosuch>"], "file 'nosuch' was not found"),
        (&["-E", "1.0e400"], "invalid float '1.0e400'"),
    ] {
        let err = parse(dir, args).unwrap_err();
        assert!(err.contains(want), "{args:?}: {err}");
    }
}
