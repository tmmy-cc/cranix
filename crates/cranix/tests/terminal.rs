//! What cranix shows and asks on a terminal: the tree of the builds that
//! run, the session of `repl`, and the question about a flake's settings.

use std::fs;
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

struct Env {
    root: PathBuf,
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("cranix-terminal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Env { root }
    }

    fn file(&self, name: &str, text: &str) -> String {
        let p = self.root.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// Runs cranix on a terminal of 100 columns and 30 rows. Types each
    /// answer of `talk` once the text before it is shown. Returns whether
    /// it worked and all that the terminal got.
    fn run(&self, args: &[&str], talk: &[(&str, &str)]) -> (bool, String) {
        let (mut ours, mut theirs) = (0, 0);
        let mut size = libc::winsize {
            ws_row: 30,
            ws_col: 100,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let null = std::ptr::null_mut();
        // SAFETY: the pointers are to live values, or null where that is
        // allowed.
        #[allow(
            clippy::unnecessary_mut_passed,
            reason = "only macOS asks for mutable pointers"
        )]
        let r = unsafe { libc::openpty(&mut ours, &mut theirs, null, null.cast(), &mut size) };
        assert_eq!(r, 0);
        // SAFETY: openpty made both descriptors for this function.
        let (ours, theirs) = unsafe { (fs::File::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs)) };
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.env("HOME", self.root.join("home"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env("TERM", "xterm-256color")
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env_remove("NIX_CONFIG")
            .env_remove("CRANIX_CONFIG")
            .env_remove("NO_COLOR")
            .current_dir(&self.root)
            .arg("--store")
            .arg(self.root.join("store"))
            .args(["--option", "substituters", ""])
            .args(["--extra-experimental-features", "nix-command flakes"])
            .args(args)
            .stdin(theirs.try_clone().unwrap())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs);
        // SAFETY: both calls are async-signal-safe.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            })
        };
        let mut child = c.spawn().unwrap();
        // The command holds the other end of the terminal.
        drop(c);
        let mut input = ours.try_clone().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut ours = ours;
            let mut buf = [0; 4096];
            // Linux ends the reading with an error, and macOS with nothing.
            while let Ok(n @ 1..) = ours.read(&mut buf) {
                if tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
        let end = Instant::now() + Duration::from_secs(60);
        let (mut shown, mut from) = (Vec::new(), 0);
        let mut talk = talk.iter();
        let mut next = talk.next();
        loop {
            if let Some((before, answer)) = next {
                let before = before.as_bytes();
                let at = shown[from..]
                    .windows(before.len())
                    .position(|w| w == before);
                if let Some(at) = at {
                    from += at + before.len();
                    input.write_all(answer.as_bytes()).unwrap();
                    next = talk.next();
                    continue;
                }
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(b) => shown.extend(b),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if child.try_wait().unwrap().is_some() {
                        break;
                    }
                    if Instant::now() > end {
                        let _ = child.kill();
                        panic!("no end: {}", String::from_utf8_lossy(&shown));
                    }
                }
            }
        }
        let ok = child.wait().unwrap().success();
        let text = String::from_utf8_lossy(&shown).into_owned();
        assert!(next.is_none(), "{next:?} did not come: {text}");
        (ok, text)
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.root)
            .status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn builds_are_shown_as_a_tree() {
    let env = Env::new("tree");
    let file = env.file(
        "x.nix",
        r#"
let
  drv = name: script: derivation {
    inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ];
  };
  slow = drv "slow" "echo started; /bin/sleep 1; echo slow > $out";
in {
  good = drv "good" "echo from ${slow}; echo good > $out";
  bad = drv "bad" "echo from ${slow}; echo it broke; exit 3";
}
"#,
    );
    let (ok, text) = env.run(
        &[
            "build",
            "--log-format",
            "tree",
            "--no-link",
            "-f",
            &file,
            "good",
        ],
        &[],
    );
    assert!(ok, "{text}");
    for part in ["┏━", "slow", "good", "\x1b[J"] {
        assert!(text.contains(part), "{part:?} is missing: {text}");
    }
    let (ok, text) = env.run(
        &[
            "build",
            "--log-format",
            "tree",
            "--no-link",
            "-f",
            &file,
            "bad",
        ],
        &[],
    );
    assert!(!ok);
    assert!(
        text.contains("it broke") && text.contains("exit code 3"),
        "{text}"
    );
}

#[test]
fn a_session_of_repl() {
    let env = Env::new("repl");
    // Lines that are edited, completed, continued and taken from the
    // history.
    let talk = [
        ("nix-repl>", "1 + 1\r"),
        ("m2\x1b", "x = { apple = 5; }\r"),
        ("5; }\x1b[K", "x.app\t\r"),
        ("m5\x1b", "let a = 1;\r"),
        ("        >", "in a + 6\r"),
        ("m7\x1b", "0 + 199\x7f\x7f3\x1b[H1\r"),
        ("m23\x1b", "\x1b[A\r"),
        ("m23\x1b", "throw \"oops\"\r"),
        ("error:", ":doc map\r"),
        ("is evaluated.", ""),
        // The end of the input counts once the line is read again.
        ("nix-repl> \x1b[K", "\x04"),
    ];
    let (ok, text) = env.run(&["repl"], &talk);
    assert!(ok, "{text}");
}

#[test]
fn a_flake_asks_for_its_settings() {
    let env = Env::new("settings");
    env.file(
        "flake/flake.nix",
        r#"{ nixConfig.sandbox-paths = "/one"; outputs = _: { x = 7; }; }"#,
    );
    let at = format!("path:{}#x", env.root.join("flake").display());
    let ask = "to be set to '/one' (y/N)?";
    let mark = "mark this value as";
    let args = ["eval", at.as_str()];
    let (ok, text) = env.run(&args, &[(ask, "n\n"), (mark, "n\n")]);
    assert!(ok && text.contains("ignoring untrusted"), "{text}");
    let (ok, text) = env.run(&args, &[(ask, "y\n"), (mark, "y\n")]);
    assert!(ok && text.contains('7'), "{text}");
    let (ok, text) = env.run(&args, &[]);
    assert!(ok && text.contains("Using saved setting"), "{text}");
}

/// A builder has a session of its own, and so not the terminal of the
/// caller, whatever program starts it.
#[test]
fn a_builder_has_no_terminal() {
    let e = Env::new("tty");
    let script = "if (: < /dev/tty) 2> /dev/null; then echo a; else echo no; fi > $out";
    let f = e.file(
        "t.nix",
        &format!(
            r#"derivation {{ name = "t"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "{script}" ]; }}"#
        ),
    );
    for sandbox in ["false", "true"] {
        if sandbox == "true" && cfg!(target_os = "linux") {
            continue; // It has no /bin/sh here.
        }
        let store = e.root.join(format!("store-{sandbox}"));
        let link = e.root.join(format!("result-{sandbox}"));
        let (store, link) = (store.to_str().unwrap(), link.to_str().unwrap());
        let args = ["--store", store, "--option", "sandbox", sandbox];
        let paths = [
            "--option",
            "sandbox-paths",
            "/bin /usr /dev /private/var/select",
        ];
        let (ok, shown) = e.run(
            &[&args[..], &paths, &["build", "-f", &f, "-o", link]].concat(),
            &[],
        );
        // A sandbox of macOS allows none inside, as where Nix runs the tests.
        if sandbox == "true" && !ok && shown.contains("sandbox_apply:") {
            continue;
        }
        assert!(ok, "{shown}");
        assert_eq!(fs::read_to_string(link).unwrap(), "no\n", "{shown}");
    }
}
