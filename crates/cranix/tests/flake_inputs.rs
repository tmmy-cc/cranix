//! Flake inputs given by a path relative to the flake that names them, and
//! the attributes a flake sets for itself.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::UNIX_EPOCH;

use serde_json::Value;

const CRANIX: &str = env!("CARGO_BIN_EXE_cranix");

struct Scratch(PathBuf);

impl Scratch {
    /// A Git repository of `files`, all of them added.
    fn new(name: &str, files: &[(&str, &str)]) -> Scratch {
        let base = std::env::temp_dir().canonicalize().unwrap();
        let s = Scratch(base.join(format!("cranix-inputs-{name}-{}", std::process::id())));
        let _ = fs::remove_dir_all(&s.0);
        for (file, text) in files {
            let p = s.0.join("flake").join(file);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, text).unwrap();
        }
        s.git(&["init", "-q"]);
        s.git(&["add", "."]);
        s
    }

    fn git(&self, args: &[&str]) {
        self.git_in("flake", args);
    }

    fn git_in(&self, dir: &str, args: &[&str]) {
        let ok = Command::new("git")
            .args(args)
            .current_dir(self.0.join(dir))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.org")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.org")
            .stdin(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(ok.success());
    }

    /// What `cranix ARGS` prints in the flake directory, or its errors.
    fn run(&self, args: &[&str]) -> Result<String, String> {
        let o = Command::new(CRANIX)
            .args(["--store", self.0.join("store").to_str().unwrap()])
            .args(args)
            .current_dir(self.0.join("flake"))
            .env("NIX_CONF_DIR", self.0.join("no-conf"))
            .env("NIX_USER_CONF_FILES", "")
            .env("NIX_CONFIG", "substituters =\nbuilders =\nflake-registry =")
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env_remove("CRANIX_CONFIG")
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
        match o.status.success() {
            true => Ok(text(&o.stdout)),
            false => Err(text(&o.stderr)),
        }
    }

    fn lock(&self) -> Value {
        let text = fs::read_to_string(self.0.join("flake/flake.lock")).unwrap();
        serde_json::from_str(&text).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

const NESTED: &[(&str, &str)] = &[
    (
        "flake.nix",
        "{ inputs.a.url = \"path:./a\"; outputs = { self, a }: { x = a.x; }; }",
    ),
    (
        "a/flake.nix",
        "{ inputs.b.url = \"path:../b\"; outputs = { self, b }: { x = \"a-${b.x}\"; }; }",
    ),
    ("b/flake.nix", "{ outputs = _: { x = \"b\"; }; }"),
    ("c/flake.nix", "{ outputs = _: { x = \"c\"; }; }"),
];

#[test]
fn relative_inputs_are_locked_to_their_parent() {
    let s = Scratch::new("nested", NESTED);
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "a-b");
    let lock = s.lock();
    let a = &lock["nodes"]["a"];
    assert_eq!(
        a["locked"],
        serde_json::json!({"path": "./a", "type": "path"})
    );
    assert_eq!(a["parent"], serde_json::json!([]));
    let b = &lock["nodes"]["b"];
    assert_eq!(
        b["locked"],
        serde_json::json!({"path": "../b", "type": "path"})
    );
    assert_eq!(b["parent"], serde_json::json!(["a"]));

    // The lock file holds for changed contents.
    fs::write(
        s.0.join("flake/b/flake.nix"),
        "{ outputs = _: { x = \"new\"; }; }",
    )
    .unwrap();
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "a-new");
    assert_eq!(s.lock(), lock);
}

/// The path of an override is relative to the flake that overrides.
#[test]
fn overrides_are_relative_to_the_flake_that_makes_them() {
    let s = Scratch::new("override", NESTED);
    s.run(&["flake", "lock"]).unwrap();
    fs::write(
        s.0.join("flake/flake.nix"),
        "{ inputs.a.url = \"path:./a\"; inputs.a.inputs.b.url = \"path:./c\"; outputs = { self, a }: { x = a.x; }; }",
    )
    .unwrap();
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "a-c");
    let b = &s.lock()["nodes"]["b"];
    assert_eq!(b["locked"]["path"], "./c");
    assert_eq!(b["parent"], serde_json::json!([]));
}

#[test]
fn an_input_that_is_no_flake_is_a_directory_of_its_parent() {
    let s = Scratch::new(
        "source",
        &[
            (
                "flake.nix",
                "{ inputs.d = { url = \"path:./d\"; flake = false; }; outputs = { self, d }: { x = builtins.readFile (d + \"/f\"); s = d.sourceInfo.outPath == self.outPath; }; }",
            ),
            ("d/f", "text"),
        ],
    );
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "text");
    assert_eq!(s.run(&["eval", ".#s"]).unwrap(), "true");
}

#[test]
fn attributes_a_flake_sets_for_itself() {
    let flake = |attr: &str| {
        format!("{{ inputs.self.{attr} = true; outputs = {{ self }}: {{ x = \"x\"; }}; }}")
    };
    let s = Scratch::new("self", &[("flake.nix", &flake("submodules"))]);
    assert_eq!(s.run(&["eval", "--raw", ".#x"]).unwrap(), "x");
    fs::write(s.0.join("flake/flake.nix"), flake("foo")).unwrap();
    let e = s.run(&["eval", "--raw", ".#x"]).unwrap_err();
    assert!(e.contains("foo"), "{e}");
}

/// What an input means does not depend on who evaluates the flake.
#[test]
fn inputs_do_not_use_the_registry_of_the_user() {
    let s = Scratch::new(
        "registry",
        &[
            (
                "flake.nix",
                "{ inputs.zork.url = \"zork\"; outputs = _: { x = \"x\"; }; }",
            ),
            ("z/flake.nix", "{ outputs = _: { x = \"z\"; }; }"),
        ],
    );
    let z = format!("path:{}", s.0.join("flake/z").display());
    s.run(&["registry", "add", "zork", &z]).unwrap();
    assert_eq!(s.run(&["eval", "--raw", "zork#x"]).unwrap(), "z");
    let e = s.run(&["flake", "lock"]).unwrap_err();
    assert!(e.contains("zork"), "{e}");
}

/// The URL of a second repository with `files`, beside the flake of `s`.
fn with_dependency(s: &Scratch, files: &[(&str, &str)]) -> String {
    let dir = s.0.join("dep");
    for (file, text) in files {
        let p = dir.join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    s.git_in("dep", &["init", "-q"]);
    s.git_in("dep", &["add", "."]);
    s.git_in("dep", &["commit", "-q", "-m", "init"]);
    format!("git+file://{}", dir.display())
}

#[test]
fn a_relative_path_out_of_a_dependency_is_locked() {
    let s = Scratch::new("transitive", &[("flake.nix", "{ outputs = _: { }; }")]);
    let url = with_dependency(
        &s,
        &[
            (
                "flake.nix",
                "{ inputs.x.url = \"path:./s\"; outputs = { self, x }: { x = x.x; }; }",
            ),
            (
                "s/flake.nix",
                "{ inputs.c = { url = \"path:../../c\"; flake = false; }; outputs = _: { x = 1; }; }",
            ),
        ],
    );
    fs::write(
        s.0.join("flake/flake.nix"),
        format!("{{ inputs.g.url = \"{url}\"; outputs = {{ self, g }}: {{ x = g.x; }}; }}"),
    )
    .unwrap();
    s.run(&["flake", "lock"]).unwrap();
    assert_eq!(
        s.lock()["nodes"]["c"]["parent"],
        serde_json::json!(["g", "x"])
    );
    assert_eq!(s.run(&["eval", "--json", ".#x"]).unwrap(), "1");
    s.run(&["flake", "metadata"]).unwrap();
    s.run(&["flake", "update"]).unwrap();
}

#[test]
fn a_dirty_input_is_checked_by_its_hash() {
    let s = Scratch::new("dirty", &[("flake.nix", "{ outputs = _: { }; }")]);
    let dep = "{ outputs = _: { x = 1; }; }";
    let url = with_dependency(&s, &[("flake.nix", dep)]);
    fs::write(s.0.join("dep/flake.nix"), format!("{dep}\n")).unwrap();
    fs::write(
        s.0.join("flake/flake.nix"),
        format!("{{ inputs.g.url = \"{url}\"; outputs = {{ self, g }}: {{ x = g.x; }}; }}"),
    )
    .unwrap();
    s.run(&["--option", "allow-dirty-locks", "true", "flake", "lock"])
        .unwrap();
    assert_eq!(s.run(&["eval", "--json", ".#x"]).unwrap(), "1");
    // The locked source stays in the store, so later changes have no effect
    // until the store is empty.
    fs::write(s.0.join("dep/flake.nix"), format!("{dep}\n\n")).unwrap();
    assert_eq!(s.run(&["eval", "--json", ".#x"]).unwrap(), "1");
    let other = s.0.join("other");
    let e = s
        .run(&["--store", other.to_str().unwrap(), "eval", "--json", ".#x"])
        .unwrap_err();
    assert!(e.contains("mismatch"), "{e}");
}

#[test]
fn relative_inputs_stay_in_the_source_tree() {
    let s = Scratch::new("symlink", NESTED);
    let dir = s.0.join("flake");
    let outside = s.0.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("flake.nix"), "{ outputs = _: { x = 1; }; }").unwrap();
    std::os::unix::fs::symlink(&outside, dir.join("out")).unwrap();
    std::os::unix::fs::symlink("b", dir.join("in")).unwrap();
    for link in ["out", "in"] {
        fs::write(
            dir.join("flake.nix"),
            format!(
                "{{ inputs.a.url = \"path:./{link}\"; outputs = {{ self, a }}: {{ x = a.x; }}; }}"
            ),
        )
        .unwrap();
        s.git(&["add", "."]);
        let e = s.run(&["eval", "--json", ".#x"]).unwrap_err();
        assert!(e.contains("(or its ancestor) is a symlink"), "{e}");
    }

    // A `flake.nix` may point at a file of the tree.
    fs::write(
        dir.join("flake.nix"),
        "{ inputs.a.url = \"path:./l\"; outputs = { self, a }: { x = a.x; }; }",
    )
    .unwrap();
    fs::write(dir.join("x.nix"), "{ outputs = _: { x = 2; }; }").unwrap();
    fs::create_dir(dir.join("l")).unwrap();
    let link = dir.join("l/flake.nix");
    std::os::unix::fs::symlink("../x.nix", &link).unwrap();
    s.git(&["add", "."]);
    assert_eq!(s.run(&["eval", "--json", ".#x"]).unwrap(), "2");
    fs::remove_file(dir.join("flake.lock")).unwrap();
    fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(outside.join("flake.nix"), &link).unwrap();
    s.git(&["add", "."]);
    let e = s.run(&["eval", "--json", ".#x"]).unwrap_err();
    assert!(e.contains("forbidden in pure evaluation mode"), "{e}");
    assert_eq!(s.run(&["eval", "--impure", "--json", ".#x"]).unwrap(), "1");
}

#[test]
fn paths_are_locked_without_empty_parts() {
    let s = Scratch::new("slashes", NESTED);
    fs::write(
        s.0.join("flake/flake.nix"),
        "{ inputs.a.url = \"path:.//a\"; outputs = { self, a }: { x = a.x; }; }",
    )
    .unwrap();
    s.run(&["flake", "lock"]).unwrap();
    assert_eq!(s.lock()["nodes"]["a"]["locked"]["path"], "./a");
}

#[test]
fn a_flake_is_read_without_computing() {
    let s = Scratch::new("trivial", NESTED);
    for (text, error) in [
        (
            "{ nixConfig.x = \"a\" + \"b\"; outputs = _: { }; }",
            "flake configuration setting 'x' is a thunk",
        ),
        (
            "{ nixConfig.x = [ [ ] ]; outputs = _: { }; }",
            "list element in flake configuration setting 'x' is a list while a string is expected",
        ),
        (
            "{ inputs.a.url = ./. + \"/a\"; outputs = _: { }; }",
            "expected a string or a path but got a thunk",
        ),
        (
            "{ outputs = import ./x.nix; }",
            "expected a function but got a thunk",
        ),
        (
            "let a = 1; in { outputs = _: { }; }",
            "must be an attribute set",
        ),
    ] {
        fs::write(s.0.join("flake/flake.nix"), text).unwrap();
        let e = s.run(&["flake", "metadata"]).unwrap_err();
        assert!(e.contains(error), "{text}: {e}");
    }
    let ok = "rec { description = \"d\"; nixConfig = { a = true; b = (1); c = [ \"x\" ]; d = description; }; outputs = { self }: { }; }";
    fs::write(s.0.join("flake/flake.nix"), ok).unwrap();
    s.run(&["flake", "metadata"]).unwrap();
}

#[test]
fn flags_that_make_no_sense_are_refused() {
    let s = Scratch::new("flags", NESTED);
    for sub in ["lock", "update"] {
        let e = s.run(&["flake", sub, "--no-write-lock-file"]).unwrap_err();
        assert!(
            e.contains("unrecognised flag '--no-write-lock-file'"),
            "{e}"
        );
    }
    let e = s
        .run(&["flake", "metadata", "--override-input", "/", "path:./c"])
        .unwrap_err();
    assert!(e.contains("a zero-length input path"), "{e}");
    let e = s
        .run(&["flake", "update", "--no-update-lock-file"])
        .unwrap_err();
    assert!(
        e.contains("unrecognised flag '--no-update-lock-file'"),
        "{e}"
    );
    let e = s.run(&["flake", "update", "/"]).unwrap_err();
    assert!(e.contains("cannot be zero-length"), "{e}");
}

const TEXT: &str = "the text of the file\n";
/// The SHA-256 of [`TEXT`].
const OID: &str = "70ec2dbd808680c4abdf1d94fa3d93d7fd26b5f4cd1ee890a8f0e48a987d11d0";

/// A Git LFS server that has [`TEXT`] for clients which send back the
/// header it hands out. Returns its URL.
fn lfs_server() -> String {
    use std::io::{BufRead, BufReader, Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let base = url.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                if lines.read_line(&mut head).unwrap() == 0 {
                    break;
                }
            }
            let length = head
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .map_or(0, |n| n.parse().unwrap());
            let mut body = vec![0; length];
            lines.read_exact(&mut body).unwrap();
            let (status, answer) = if head.starts_with("POST /api/objects/batch ") {
                let request: Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(request["operation"], "download");
                let objects: Vec<Value> = request["objects"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|o| {
                        serde_json::json!({
                            "oid": o["oid"], "size": o["size"],
                            "actions": { "download": {
                                "href": format!("{base}/file?secret=1"),
                                "header": { "Authorization": "Basic Zm9vOmJhcg==" },
                            } },
                        })
                    })
                    .collect();
                let answer = serde_json::json!({ "transfer": "basic", "objects": objects });
                ("200 OK", answer.to_string())
            } else if head.starts_with("GET /file?secret=1 ")
                && head.contains("Authorization: Basic Zm9vOmJhcg==")
            {
                ("200 OK", TEXT.to_string())
            } else {
                ("403 Forbidden", String::new())
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        }
    });
    url
}

fn pointer(oid: &str, size: usize) -> String {
    format!("version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n")
}

#[test]
fn files_of_git_lfs() {
    let s = Scratch::new("lfs", &[("flake.nix", "{ outputs = _: { }; }")]);
    let good = pointer(OID, TEXT.len());
    let large = "x".repeat(2000);
    with_dependency(
        &s,
        &[
            (".gitattributes", "*.bin filter=lfs\n"),
            ("a.bin", &good),
            ("sub/b.bin", &good),
            ("plain.txt", &good),
            ("large.bin", &large),
            ("invalid.bin", "hello"),
        ],
    );
    s.git_in(
        "dep",
        &["config", "lfs.url", &format!("{}/api", lfs_server())],
    );
    let read = |s: &Scratch, lfs: &str, file: &str| {
        let rev = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(s.0.join("dep"))
            .output()
            .unwrap();
        let rev = String::from_utf8(rev.stdout).unwrap();
        let expr = format!(
            "builtins.readFile ((fetchTree {{ type = \"git\"; url = \"file://{}\"; rev = \"{}\"; {lfs} }}) + \"/{file}\")",
            s.0.join("dep").display(),
            rev.trim()
        );
        s.run(&["eval", "--raw", "--impure", "--expr", &expr])
    };
    assert_eq!(read(&s, "", "a.bin").unwrap(), good.trim_end());
    let on = "lfs = true;";
    for (file, want) in [
        ("a.bin", TEXT.trim_end()),
        ("sub/b.bin", TEXT.trim_end()),
        ("plain.txt", good.trim_end()),
        ("large.bin", &large),
        ("invalid.bin", "hello"),
    ] {
        assert_eq!(read(&s, on, file).unwrap().trim_end(), want, "{file}");
    }

    // The server answers with TEXT for this one too.
    let other = "0".repeat(64);
    for (oid, size, why) in [
        (other.as_str(), TEXT.len(), "hash mismatch"),
        (&"1".repeat(64), 3, "size mismatch"),
    ] {
        fs::write(s.0.join("dep/a.bin"), pointer(oid, size)).unwrap();
        s.git_in("dep", &["commit", "-qam", "other"]);
        let e = read(&s, on, "a.bin").unwrap_err();
        assert!(e.contains(why), "{e}");
        assert!(e.contains("while smudging git-lfs file '/a.bin'"), "{e}");
        assert!(!e.contains("secret"), "{e}");
    }
}

#[test]
fn git_lfs_in_urls() {
    let s = Scratch::new("lfs-url", &[("flake.nix", "{ outputs = _: { }; }")]);
    let expr = "builtins.flakeRefToString (builtins.parseFlakeRef \"git+https://h/r?lfs=1\")";
    let url = s.run(&["eval", "--raw", "--expr", expr]).unwrap();
    assert_eq!(url, "git+https://h/r?lfs=1");
}

#[test]
fn a_locked_path_keeps_its_time() {
    let s = Scratch::new("path-time", &[("flake.nix", "{ outputs = _: { }; }")]);
    let expr = format!(
        "toString (fetchTree {{ type = \"path\"; path = \"{}\"; lastModified = 5; }}).lastModified",
        s.0.join("flake").display()
    );
    let time = s.run(&["eval", "--raw", "--impure", "--expr", &expr]);
    assert_eq!(time.unwrap(), "5");
}

/// Git runs what the configuration of a repository names; one that came in an
/// archive is not the user's own.
#[test]
fn a_repository_names_no_programs() {
    let flake = "{ inputs.a.url = \"path:./a\"; outputs = _: { x = builtins.readFile ./f.txt; }; }";
    let files = [
        ("flake.nix", flake),
        ("a/flake.nix", "{ outputs = _: { }; }"),
        ("f.txt", "x"),
    ];
    let s = Scratch::new("programs", &files);
    // Names need not be UTF-8.
    let attributes = b"*.txt filter=a=b\n*.nix filter=a\xffb\n";
    fs::write(s.0.join("flake/.gitattributes"), attributes).unwrap();
    s.git(&["add", "."]);
    s.git(&["commit", "-qm", "x"]);
    // A commit with a signature, which git can be told to check.
    let object = Command::new("git")
        .args(["cat-file", "commit", "HEAD"])
        .current_dir(s.0.join("flake"))
        .output()
        .unwrap();
    let text = String::from_utf8(object.stdout).unwrap();
    let signature = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----";
    let signed = text.replacen("\n\n", &format!("\n{signature}\n\n"), 1);
    fs::write(s.0.join("commit"), signed).unwrap();
    let made = Command::new("git")
        .args(["hash-object", "-t", "commit", "-w", "../commit"])
        .current_dir(s.0.join("flake"))
        .output()
        .unwrap();
    let id = String::from_utf8(made.stdout).unwrap();
    s.git(&["update-ref", "HEAD", id.trim()]);

    // Git writes both files of a split index anew once a fifth is new.
    s.git(&["update-index", "--split-index"]);
    fs::write(s.0.join("flake/new"), "").unwrap();
    s.git(&["add", "new"]);

    let ran = s.0.join("ran");
    let script = s.0.join("script");
    let text = format!("#!/bin/sh\necho $0 $* >> '{}'\ncat\n", ran.display());
    // Some file systems take the Kelvin sign for a `k`.
    for p in [
        &script,
        &s.0.join("flake/.git/hooks/post-index-change"),
        &s.0.join("flake/.git/hoo\u{212a}s/post-index-change"),
    ] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, &text).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let config = s.0.join("flake/.git/config");
    let mut text = fs::read(&config).unwrap();
    let p = script.display();
    let named = format!(
        "[core]\n\tfsmonitor = {p}\n\tpager = {p}\n\tsshCommand = {p}\n[gpg]\n\tprogram = {p}\n\
         [log]\n\tshowSignature = true\n\
         [filter \"a=b\"]\n\tclean = {p}\n\tprocess = {p}\n\trequired = true\n[filter \"a"
    );
    text.extend(named.bytes());
    text.extend(b"\xffb\"]\n\trequired = true\n\tclean = ");
    text.extend(format!("{p}\n").bytes());
    fs::write(&config, text).unwrap();
    let ran = || fs::read_to_string(&ran).unwrap_or_default();
    // Git compares the contents of a file with a new time, and of all files
    // that seem to be newer than its index.
    let future = UNIX_EPOCH + std::time::Duration::from_secs(4_000_000_000);
    for time in [UNIX_EPOCH, future] {
        for file in ["f.txt", "flake.nix"] {
            let f = fs::File::options()
                .write(true)
                .open(s.0.join("flake").join(file));
            f.unwrap().set_modified(time).unwrap();
        }
        // This one adds a lock file.
        let _ = fs::remove_file(s.0.join("flake/flake.lock"));
        assert_eq!(s.run(&["eval", ".#x"]).unwrap(), "\"x\"");
        assert!(s.0.join("flake/flake.lock").exists());
        assert_eq!(ran(), "");
        s.run(&["flake", "metadata"]).unwrap();
        assert_eq!(ran(), "");
    }
    // The index is whole, with the second file that git writes for it.
    s.git(&["ls-files"]);
    // It does name them.
    let mut status = Command::new("git");
    status.args(["status", "--short"]);
    status.current_dir(s.0.join("flake"));
    status.stdin(std::process::Stdio::null()).output().unwrap();
    assert_ne!(ran(), "");
}

/// A new repository has no index yet.
#[test]
fn templates_are_tracked_in_a_new_repository() {
    let flake =
        "{ outputs = _: { x = 1; templates.default = { path = ./t; description = \"\"; }; }; }";
    let files = [
        ("flake.nix", flake),
        ("t/flake.nix", "{ outputs = _: { x = 2; }; }"),
    ];
    let s = Scratch::new("template", &files);
    s.git(&["init", "-q", "../new"]);
    let new = s.0.join("new");
    let made = Command::new(CRANIX)
        .args(["--store", s.0.join("store").to_str().unwrap()])
        .args(["flake", "init", "-t", "../flake"])
        .current_dir(&new)
        .env("NIX_CONF_DIR", s.0.join("no-conf"))
        .env("NIX_CONFIG", "substituters =\nflake-registry =")
        .env("XDG_CONFIG_HOME", s.0.join("config"))
        .env("XDG_CACHE_HOME", s.0.join("cache"))
        .env_remove("NIX_REMOTE")
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    s.git_in("new", &["ls-files", "--error-unmatch", "flake.nix"]);
    assert_eq!(s.run(&["eval", "../new#x"]).unwrap(), "2");
}

/// The files of a linked working tree are in two places, and a repository
/// can have hashes of another kind.
#[test]
fn linked_working_trees_and_sha256() {
    let files = [(
        "flake.nix",
        "{ outputs = s: { x = s.self.rev or \"dirty\"; }; }",
    )];
    let s = Scratch::new("linked", &files);
    s.git(&["commit", "-qm", "x"]);
    s.git(&["worktree", "add", "-q", "-b", "other", "../linked"]);
    let link = format!("git+file://{}#x", s.0.join("linked").display());
    let main = s.run(&["eval", ".#x"]).unwrap();
    assert_eq!(main.len(), 42, "{main}");
    assert_eq!(s.run(&["eval", &link]).unwrap(), main);
    fs::write(s.0.join("linked/new"), "x").unwrap();
    s.git_in("linked", &["add", "new"]);
    assert_eq!(s.run(&["eval", &link]).unwrap(), "\"dirty\"");
    assert_eq!(s.run(&["eval", ".#x"]).unwrap(), main);

    // Its refs are in one file, and a linked tree has a file of its own.
    fs::remove_dir_all(s.0.join("flake/.git")).unwrap();
    fs::remove_dir_all(s.0.join("linked")).unwrap();
    s.git(&["init", "-q", "--ref-format=reftable", "-b", "main"]);
    s.git(&["add", "."]);
    s.git(&["commit", "-qm", "x"]);
    s.git(&["worktree", "add", "-q", "-b", "other", "../linked"]);
    s.git_in("linked", &["commit", "-q", "--allow-empty", "-m", "y"]);
    let main = s.run(&["eval", ".#x"]).unwrap();
    let other = s.run(&["eval", &link]).unwrap();
    assert!(main.len() == 42 && other.len() == 42, "{main} {other}");
    assert_ne!(main, other);
    let of_main = link.replace("#x", "?ref=main#x");
    assert_eq!(s.run(&["eval", &of_main]).unwrap(), main);

    fs::remove_dir_all(s.0.join("flake/.git")).unwrap();
    s.git(&["init", "-q", "--object-format=sha256"]);
    s.git(&["add", "."]);
    assert_eq!(s.run(&["eval", ".#x"]).unwrap(), "\"dirty\"");
}
