//! `github`, `gitlab` and `sourcehut` inputs, from a server of the test's
//! own that answers for every host.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};

const REVS: [&str; 5] = [
    "1111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222",
    "3333333333333333333333333333333333333333",
    "4444444444444444444444444444444444444444",
    "5555555555555555555555555555555555555555",
];

/// The requests, as `URL` or `URL HEADER` for one with a token.
type Requests = Arc<Mutex<Vec<String>>>;

struct Forge {
    root: PathBuf,
    path: String,
    requests: Requests,
}

impl Forge {
    /// Answers `https://KEY` with the value, and with a tarball where the
    /// value is `None`.
    fn new(name: &str, answers: &[(&str, Option<String>)]) -> Forge {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let root = base.join(format!("cranix-forge-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("src/repo-1")).unwrap();
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("src/repo-1/file"), "from the forge\n").unwrap();
        let tar = Command::new("tar")
            .args(["-czf", "../archive.tar.gz", "repo-1"])
            .current_dir(root.join("src"))
            .status();
        assert!(tar.unwrap().success());
        let archive = fs::read(root.join("archive.tar.gz")).unwrap();
        let answers: HashMap<String, Vec<u8>> = answers
            .iter()
            .map(|(url, text)| {
                let body = text.clone().map_or(archive.clone(), String::into_bytes);
                (url.to_string(), body)
            })
            .collect();

        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let requests = Requests::default();
        let seen = requests.clone();
        std::thread::spawn(move || {
            for client in server.incoming() {
                let mut client = client.unwrap();
                let mut head = Vec::new();
                let mut buf = [0; 4096];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match client.read(&mut buf) {
                        Ok(n) if n > 0 => head.extend(&buf[..n]),
                        _ => break,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let url = head.split(' ').nth(1).unwrap_or("/")[1..].to_string();
                let token = head.lines().find(|l| {
                    let l = l.to_lowercase();
                    l.starts_with("authorization:") || l.starts_with("private-token:")
                });
                let token = token.map(|t| format!(" {t}")).unwrap_or_default();
                seen.lock().unwrap().push(format!("{url}{token}"));
                let (status, body) = match answers.get(&url) {
                    Some(b) => ("200 OK", b.as_slice()),
                    None => ("404 Not Found", &b""[..]),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = client.write_all(head.as_bytes());
                let _ = client.write_all(body);
            }
        });

        // A curl that asks the server above for the files of any host.
        let path = std::env::var("PATH").unwrap();
        let curl = std::env::split_paths(&path)
            .map(|d| d.join("curl"))
            .find(|p| p.exists())
            .expect("curl is on PATH");
        // The URL comes on its standard input.
        let script = format!(
            "#!/bin/sh\nsed 's|^url = \"https://|url = \"http://{address}/|' | {} \"$@\"\n",
            curl.display()
        );
        fs::write(root.join("bin/curl"), script).unwrap();
        fs::set_permissions(root.join("bin/curl"), fs::Permissions::from_mode(0o755)).unwrap();
        Forge {
            path: format!("{}:{path}", root.join("bin").display()),
            root,
            requests,
        }
    }

    /// The value of `expr`, or its error.
    fn eval(&self, tokens: &str, expr: &str) -> Result<String, String> {
        let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
            .arg("--store")
            .arg(self.root.join("store"))
            .args(["eval", "--impure", "--raw", "--expr", expr])
            .env("PATH", &self.path)
            .env("HOME", self.root.join("home"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("NIX_CONF_DIR", self.root.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env(
                "NIX_CONFIG",
                format!(
                    "substituters =\nflake-registry =\ndownload-attempts = 1\naccess-tokens = {tokens}"
                ),
            )
            .env_remove("CRANIX_CONFIG")
            .output()
            .unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap()),
            false => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
        }
    }

    /// Fetches the flake reference `url`, checks that it is at `rev`, and
    /// returns what was asked for.
    fn fetch(&self, tokens: &str, url: &str, rev: &str) -> Vec<String> {
        self.requests.lock().unwrap().clear();
        let expr = format!(
            "let t = builtins.fetchTree (builtins.parseFlakeRef \"{url}\"); in \"${{t.rev}} ${{builtins.readFile \"${{t}}/file\"}}\""
        );
        let got = self.eval(tokens, &expr).unwrap();
        assert_eq!(got, format!("{rev} from the forge\n"), "{url}");
        std::mem::take(&mut self.requests.lock().unwrap())
    }
}

impl Drop for Forge {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.root)
            .status();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn github_branches_and_archives() {
    let sha = |n: usize| Some(format!("{{\"sha\": \"{}\"}}", REVS[n]));
    let github = "api.github.com/repos/o/r";
    let own = "git.example.org/api/v3/repos/o/r";
    let f = Forge::new(
        "github",
        &[
            (&format!("{github}/commits/HEAD"), sha(0)),
            (&format!("github.com/o/r/archive/{}.tar.gz", REVS[0]), None),
            (&format!("{github}/commits/next"), sha(1)),
            (&format!("{github}/tarball/{}", REVS[1]), None),
            (&format!("{own}/commits/HEAD"), sha(2)),
            (&format!("{own}/tarball/{}", REVS[2]), None),
            (&format!("{own}/tarball/{}", REVS[0]), None),
        ],
    );
    let asked = f.fetch("", "github:o/r", REVS[0]);
    assert_eq!(
        asked,
        [
            format!("{github}/commits/HEAD"),
            format!("github.com/o/r/archive/{}.tar.gz", REVS[0])
        ]
    );
    // The archive of a revision that was fetched is not fetched again.
    let asked = f.fetch("", &format!("github:o/r/{}", REVS[0]), REVS[0]);
    assert!(asked.is_empty(), "{asked:?}");
    // Another host cannot stand in for it, nor the other way round.
    let elsewhere = format!("github:o/r/{}?host=git.example.org", REVS[0]);
    let asked = f.fetch("", &elsewhere, REVS[0]);
    assert_eq!(asked, [format!("{own}/tarball/{}", REVS[0])]);

    // The token of the repository comes before that of the host.
    let tokens = "github.com=host github.com/o/r=repository";
    let asked = f.fetch(tokens, "github:o/r/next", REVS[1]);
    assert_eq!(
        asked,
        [
            format!("{github}/commits/next Authorization: token repository"),
            format!(
                "{github}/tarball/{} Authorization: token repository",
                REVS[1]
            )
        ]
    );
    let asked = f.fetch("", "github:o/r?host=git.example.org", REVS[2]);
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|a| a.starts_with(own)), "{asked:?}");
}

#[test]
fn gitlab_projects_and_tokens() {
    let id = |n: usize| Some(format!("[{{\"id\": \"{}\"}}]", REVS[n]));
    let api = "gitlab.com/api/v4/projects/g%2Fsub%2Fp/repository";
    let f = Forge::new(
        "gitlab",
        &[
            (&format!("{api}/commits?ref_name=main"), id(0)),
            (&format!("{api}/archive.tar.gz?sha={}", REVS[0]), None),
            (&format!("{api}/commits?ref_name=two"), id(1)),
            (&format!("{api}/archive.tar.gz?sha={}", REVS[1]), None),
            (&format!("{api}/commits?ref_name=none"), Some("[]".into())),
        ],
    );
    let asked = f.fetch("gitlab.com=PAT:one", "gitlab:g%2Fsub/p/main", REVS[0]);
    assert_eq!(asked.len(), 2);
    assert!(
        asked.iter().all(|a| a.ends_with(" PRIVATE-TOKEN: one")),
        "{asked:?}"
    );
    let asked = f.fetch("gitlab.com=OAuth2:two", "gitlab:g%2Fsub/p/two", REVS[1]);
    assert!(
        asked
            .iter()
            .all(|a| a.ends_with(" Authorization: Bearer two")),
        "{asked:?}"
    );
    let e = f
        .eval(
            "gitlab.com=unknown",
            "(builtins.fetchTree (builtins.parseFlakeRef \"gitlab:g%2Fsub/p/none\")).rev",
        )
        .unwrap_err();
    assert!(e.contains("No commits returned by GitLab API"), "{e}");
    assert!(
        e.contains("Unrecognized access token for host 'gitlab.com'"),
        "{e}"
    );
}

#[test]
fn sourcehut_refs() {
    let repo = "git.sr.ht/~o/r";
    let refs = format!("{}\trefs/heads/main\n{}\trefs/tags/v1\n", REVS[3], REVS[4]);
    let f = Forge::new(
        "sourcehut",
        &[
            (
                &format!("{repo}/HEAD"),
                Some("ref: refs/heads/main\n".into()),
            ),
            (&format!("{repo}/info/refs"), Some(refs)),
            (&format!("{repo}/archive/{}.tar.gz", REVS[3]), None),
            (&format!("{repo}/archive/{}.tar.gz", REVS[4]), None),
        ],
    );
    let asked = f.fetch("", "sourcehut:~o/r", REVS[3]);
    assert_eq!(asked.len(), 3, "{asked:?}");
    let asked = f.fetch("git.sr.ht=three", "sourcehut:~o/r/v1", REVS[4]);
    assert!(
        asked
            .iter()
            .all(|a| a.ends_with(" Authorization: Bearer three")),
        "{asked:?}"
    );
    let e = f
        .eval(
            "",
            "(builtins.fetchTree (builtins.parseFlakeRef \"sourcehut:~o/r/gone\")).rev",
        )
        .unwrap_err();
    assert!(e.contains("unable to resolve ref 'gone'"), "{e}");
}

#[test]
fn references_that_name_no_repository() {
    let f = Forge::new("bad", &[]);
    let fetch = |attrs: &str| {
        let e = f.eval("", &format!("(builtins.fetchTree {{ {attrs} }}).rev"));
        e.unwrap_err()
    };
    let repo = "type = \"github\"; owner = \"o\"; repo = \"r\";";
    let e = fetch(&format!("{repo} host = \"a/b\";"));
    assert!(e.contains("contains an invalid instance host"), "{e}");
    let e = fetch(&format!("{repo} ref = \"a..b\";"));
    assert!(e.contains("contains an invalid branch/tag name"), "{e}");
    let e = fetch(&format!("{repo} ref = \"a\"; rev = \"{}\";", REVS[0]));
    assert!(e.contains("contains both a commit hash"), "{e}");
    let parse = |url: &str| {
        let e = f.eval("", &format!("(builtins.parseFlakeRef \"{url}\").owner"));
        e.unwrap_err()
    };
    assert!(parse("github:o").contains("is invalid"));
    assert!(parse("github:o/r?x=1").contains("unknown parameter 'x'"));
    assert!(parse("github:o/r/main?ref=a").contains("multiple branch/tag names"));
}
