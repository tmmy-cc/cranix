//! Commands for working on a project: templates, development shells,
//! channels, build traces and the older Nix names.

use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::Command;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        // Short enough for the path of a socket.
        let base = fs::canonicalize("/tmp").unwrap();
        let s = Scratch(base.join(format!("cranix-dev-{name}-{}", std::process::id())));
        let _ = fs::remove_dir_all(&s.0);
        for dir in ["bin", "work", "home"] {
            fs::create_dir_all(s.0.join(dir)).unwrap();
        }
        s
    }

    fn write(&self, file: &str, text: &str) {
        let p = self.0.join(file);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn read(&self, file: &str) -> String {
        fs::read_to_string(self.0.join(file)).unwrap()
    }

    /// `name ARGS` in the directory `work`, where `name` is cranix.
    fn command(&self, name: &str, args: &[&str]) -> Command {
        let program = self.0.join("bin").join(name);
        let _ = std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_cranix"), &program);
        let mut c = Command::new(program);
        c.arg("--store")
            .arg(self.0.join("store"))
            .args(args)
            .current_dir(self.0.join("work"))
            .env("HOME", self.0.join("home"))
            .env("NIX_CONF_DIR", self.0.join("etc"))
            .env("NIX_USER_CONF_FILES", "")
            .env(
                "NIX_CONFIG",
                "substituters =\nflake-registry =\nsandbox = false",
            )
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_CACHE_HOME", self.0.join("cache"))
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env_remove("NIX_REMOTE")
            .env_remove("NIX_PATH")
            .env_remove("CRANIX_CONFIG");
        c
    }

    /// What `name ARGS` prints, or its errors.
    fn call(&self, name: &str, args: &[&str]) -> Result<String, String> {
        let o = self.command(name, args).output().unwrap();
        match o.status.success() {
            true => Ok(String::from_utf8(o.stdout).unwrap()),
            false => Err(String::from_utf8_lossy(&o.stderr).into_owned()),
        }
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        self.call("cranix", args)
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

#[test]
fn templates_are_copied() {
    let s = Scratch::new("templates");
    s.write(
        "templates/flake.nix",
        "{ outputs = _: { templates = { default = { path = ./one; description = \"one\"; welcomeText = \"Welcome\"; }; \
         two = { path = ./two; description = \"two\"; }; }; }; }",
    );
    s.write("templates/one/flake.nix", "{ outputs = _: { }; }\n");
    s.write("templates/one/src/main", "main\n");
    std::os::unix::fs::symlink("src/main", s.0.join("templates/one/link")).unwrap();
    s.write("templates/two/flake.nix", "{ }\n");
    let url = format!("path:{}", s.0.join("templates").display());
    let two = format!("{url}#two");

    let o = s
        .command("cranix", &["flake", "new", "project", "-t", &url])
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{said}");
    assert!(said.contains("Welcome"), "{said}");
    assert_eq!(said.matches("wrote: ").count(), 4, "{said}");
    assert_eq!(s.read("work/project/link"), "main\n");
    assert!(s.0.join("work/project/link").is_symlink());

    // Again over the same files, and over one that differs.
    s.run(&["flake", "new", "project", "-t", &url]).unwrap();
    s.write("work/flake.nix", "mine\n");
    let e = s.run(&["flake", "init", "-t", &two]).unwrap_err();
    assert!(e.contains("refusing to overwrite existing file"), "{e}");
    assert_eq!(s.read("work/flake.nix"), "mine\n");
    fs::remove_file(s.0.join("work/flake.nix")).unwrap();
    s.run(&["flake", "init", "--template", &two]).unwrap();
    assert_eq!(s.read("work/flake.nix"), "{ }\n");
    let none = format!("{url}#three");
    let e = s.run(&["flake", "init", "-t", &none]).unwrap_err();
    assert!(
        e.contains("does not provide attribute 'templates.three' or 'three'"),
        "{e}"
    );
}

/// A derivation with a shell hook that sets a variable and a function.
const SHELL: &str = r##"
derivation {
  name = "dev";
  system = builtins.currentSystem;
  builder = "@bash@";
  args = [ "-c" "echo $GREETING > $out" ];
  outputs = [ "out" ];
  GREETING = "hello from the shell";
  shellHook = "HOOKED=yes; genericBuild() { echo generic; }";
}
"##;

fn bash() -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|d| d.join("bash"))
        .find(|p| p.starts_with("/nix/store") && p.exists())
}

#[test]
fn development_shells_have_the_variables_of_the_derivation() {
    let Some(bash) = bash() else { return };
    let s = Scratch::new("develop");
    let bash = bash.canonicalize().unwrap();
    s.write(
        "work/shell.nix",
        &SHELL.replace("@bash@", bash.to_str().unwrap()),
    );
    let script = "echo $GREETING";
    let out = s.run(&["develop", "-f", "shell.nix", "-c", "sh", "-c", script]);
    assert_eq!(out.unwrap(), "hello from the shell\n");
    let env = s.run(&["print-dev-env", "-f", "shell.nix"]).unwrap();
    assert!(env.contains("GREETING='hello from the shell'"), "{env}");
    assert!(env.contains("HOOKED=yes"), "{env}");
    // A profile keeps the environment.
    let profile = s.0.join("dev-profile");
    let profile = profile.to_str().unwrap();
    let develop = ["develop", "--profile", profile];
    s.run(&[&develop[..], &["-f", "shell.nix", "-c", "true"]].concat())
        .unwrap();
    assert!(fs::read_link(profile).is_ok());

    let run = ["--run", "echo $GREETING; echo $HOOKED"];
    let out = s.call("nix-shell", &run).unwrap();
    assert_eq!(out, "hello from the shell\nyes\n");
    let out = s.call("nix-shell", &["shell.nix", "--command", "genericBuild"]);
    assert_eq!(out.unwrap(), "generic\n");
    let status = s.command("nix-shell", &["--run", "exit 3"]).status();
    assert_eq!(status.unwrap().code(), Some(3));
}

/// A list that cannot be read is not replaced by one with the new channel.
#[test]
fn an_unreadable_list_of_channels_stays() {
    let s = Scratch::new("chan-bad");
    let list = s.0.join("home/.nix-channels");
    let bytes = b"https://example.org/\xff one\n";
    fs::write(&list, bytes).unwrap();
    for args in [
        &["--add", "https://example.org/two"][..],
        &["--remove", "one"],
        &["--list"],
    ] {
        let e = s.call("nix-channel", args).unwrap_err();
        assert!(e.contains(".nix-channels"), "{e}");
        assert_eq!(fs::read(&list).unwrap(), bytes);
    }
}

#[test]
fn channels_are_unpacked_into_a_profile() {
    let s = Scratch::new("channels");
    s.write("src/one-1/default.nix", "\"from the channel\"\n");
    let tar = Command::new("tar")
        .args(["-czf", "../one.tar.gz", "one-1"])
        .current_dir(s.0.join("src"))
        .status();
    assert!(tar.unwrap().success());
    let url = format!("file://{}/one.tar.gz", s.0.display());
    let channel = |args: &[&str]| s.call("nix-channel", args);
    channel(&["--add", &url, "one"]).unwrap();
    channel(&["--add", "https://example.org/two"]).unwrap();
    let list = channel(&["--list"]).unwrap();
    assert!(list.contains(&format!("one {url}\n")), "{list}");
    assert!(list.contains("two https://example.org/two\n"), "{list}");
    channel(&["--remove", "two"]).unwrap();
    assert_eq!(channel(&["--list"]).unwrap(), format!("one {url}\n"));
    channel(&["--update"]).unwrap();
    channel(&["--update", "one"]).unwrap();

    let profile = s.0.join("state/nix/profiles/channels");
    let profile = match profile.exists() {
        true => profile,
        // Tests in a sandbox may run as root.
        false => return,
    };
    let text = fs::read_to_string(profile.join("one/default.nix")).unwrap();
    assert_eq!(text, "\"from the channel\"\n");

    let hash = s.call("nix-prefetch-url", &[&url]).unwrap();
    assert_eq!(hash.trim().len(), 52, "{hash}");
}

#[test]
fn hashes_of_files_and_trees() {
    let s = Scratch::new("hash");
    s.write("work/f", "hello\n");
    let sha256 = "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03";
    let flat = ["--flat", "--type", "sha256", "f"];
    let hash = |args: &[&str]| s.call("nix-hash", args).unwrap().trim().to_string();
    assert_eq!(hash(&flat), sha256);
    let sri = hash(&[&["--sri"][..], &flat].concat());
    assert_eq!(sri, "sha256-WJG1tSLV3whtD/CxEPvZ0hu0/HFjrzTQgoai6Eb2vgM=");
    let base32 = hash(&[&["--base32"][..], &flat].concat());
    for (to, want) in [("base16", sha256), ("nix32", &base32), ("sri", &sri)] {
        let out = s
            .run(&["hash", "convert", "--hash-algo", "sha256", "--to", to, &sri])
            .unwrap();
        assert_eq!(out.trim(), want);
    }
    assert_eq!(s.run(&["hash", "file", "f"]).unwrap().trim(), sri);
    let tree = s.run(&["hash", "path", "f"]).unwrap();
    assert_ne!(tree.trim(), sri);
    // The values are those of Nix 2.35.6.
    assert_eq!(hash(&["--flat", "f"]), "b1946ac92492d2347c6235b4d2611184");
    fs::create_dir(s.0.join("work/dir")).unwrap();
    s.write("work/dir/f", "hello\n");
    assert_eq!(hash(&["dir"]), "8fb9e35e440d452f040fe533c084126c");
    let short = hash(&["--truncate", "--type", "sha256", "dir"]);
    assert_eq!(short, "3b6882505b815870b1488df7f398463cf8668df9");
    assert_eq!(hash(&["--to-sri", "--type", "sha256", sha256]), sri);
    assert_eq!(hash(&["--to-base16", &sri]), sha256);
    assert_eq!(hash(&["--to-base32", &sri]), base32);
    let from = ["hash", "convert", "--from", "base32", "--to", "sri"];
    let typed = format!("sha256:{base32}");
    assert_eq!(s.run(&[&from[..], &[&typed]].concat()).unwrap().trim(), sri);
    let convert = ["hash", "convert", "--hash-algo", "sha256", "--from"];
    let from = |format: &str| s.run(&[&convert[..], &[format, sha256]].concat());
    assert_eq!(from("base16").unwrap().trim(), sri);
    let e = from("sri").unwrap_err();
    assert!(e.contains("has format 'base16', but '--from sri'"), "{e}");
    let e = s.run(&["hash", "path", "--bogus", "f"]).unwrap_err();
    assert!(e.contains("unrecognised flag '--bogus'"), "{e}");
}

#[test]
fn the_build_trace_of_content_addressed_derivations() {
    let s = Scratch::new("trace");
    s.write(
        "work/ca.nix",
        "let d = name: text: derivation { inherit name; system = builtins.currentSystem; builder = \"/bin/sh\"; \
         args = [ \"-c\" \"echo ${text} > $out\" ]; __contentAddressed = true; outputHashMode = \"recursive\"; \
         outputHashAlgo = \"sha256\"; }; in d \"two\" \"after ${d \"one\" \"first\"}\"",
    );
    let feature = ["--extra-experimental-features", "ca-derivations"];
    let info = |more: &[&str]| s.run(&[&feature[..], &["realisation", "info"], more].concat());
    let text = info(&["ca.nix"]).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.last().unwrap().ends_with("-two"), "{text}");
    assert!(lines.iter().any(|l| l.contains("^out ")), "{text}");
    let json = info(&["ca.nix", "--json"]).unwrap();
    let json: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert!(json.iter().any(|e| e.get("opaquePath").is_some()));
    let key = &json.iter().find(|e| e.get("key").is_some()).unwrap()["key"];
    assert_eq!(key["outputName"], "out");
    let args = ["instantiate", "ca.nix"];
    let drv = s.run(&[&feature[..], &args].concat()).unwrap();
    let all = format!("{}^*", drv.lines().next().unwrap());
    assert_eq!(info(&[&all]).unwrap(), text);

    for args in [&["realisation"][..], &["realisation", "list"]] {
        let e = s.run(args).unwrap_err();
        assert!(e.contains("usage: cranix realisation info"), "{e}");
    }
}

#[test]
fn a_roots_daemon_answers_with_paths() {
    let s = Scratch::new("roots");
    let e = s.run(&["store", "roots-daemon"]).unwrap_err();
    assert!(e.contains("'local-overlay-store' is disabled"), "{e}");
    let missing =
        s.0.join("store/store/00000000000000000000000000000000-missing")
            .display()
            .to_string();
    let e = s.run(&["store", "closure", &missing]).unwrap_err();
    assert!(e.contains("is not valid"), "{e}");
    let feature = ["--extra-experimental-features", "local-overlay-store"];
    s.run(&["store", "add", "/dev/null"]).ok();
    let mut daemon = s
        .command(
            "cranix",
            &[&feature[..], &["store", "roots-daemon"]].concat(),
        )
        .spawn()
        .unwrap();
    let socket = s.0.join("store/var/nix/gc-roots-socket/socket");
    let mut client = None;
    for _ in 0..500 {
        client = std::os::unix::net::UnixStream::connect(&socket).ok();
        if client.is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut roots = Vec::new();
    let read = client.map(|mut c| c.read_to_end(&mut roots));
    // SAFETY: the process is a child that has not been waited for.
    unsafe { libc::kill(daemon.id() as i32, libc::SIGTERM) };
    daemon.wait().unwrap();
    read.expect("the daemon listens").unwrap();
    assert!(roots.is_empty() || roots.ends_with(b"\0"));
}

#[test]
fn the_environment_of_a_build_is_printed_as_json() {
    let Some(bash) = bash() else { return };
    let s = Scratch::new("env-json");
    let bash = bash.canonicalize().unwrap();
    s.write(
        "work/setup/setup",
        "set -C\nlist=(a 'b c')\ndeclare -A map=([k]='v 1')\nplain=yes\ngreet() { echo \"$1\"; }\n",
    );
    let nix = r##"let d = x: derivation ({
  name = "dev"; system = builtins.currentSystem; builder = "@bash@"; outputs = [ "out" "doc" ];
  stdenv = "@setup@"; allowedReferences = [ ];
} // x); in {
  plain = d { odd = builtins.fromJSON ''"q\" b\\ n\n t\t \u0001"''; line = "mine"; };
  structured = d { __structuredAttrs = true; n = 3; outputChecks.out.maxSize = 1; };
  floating = d { __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; };
  sh = derivation { name = "sh"; system = builtins.currentSystem; builder = "/bin/sh"; };
}"##;
    let setup = s.0.join("work/setup");
    let nix = nix
        .replace("@bash@", bash.to_str().unwrap())
        .replace("@setup@", setup.to_str().unwrap());
    s.write("work/env.nix", &nix);
    let print = [
        "--option",
        "sandbox",
        "false",
        "print-dev-env",
        "--json",
        "-f",
        "env.nix",
    ];
    let env = |attr: &str| -> Result<serde_json::Value, String> {
        let out = s.run(&[&print[..], &[attr]].concat())?;
        Ok(serde_json::from_str(&out).unwrap())
    };
    let plain = env("plain").unwrap();
    let vars = &plain["variables"];
    let var =
        |kind: &str, value: serde_json::Value| serde_json::json!({ "type": kind, "value": value });
    assert_eq!(vars["odd"], var("exported", "q\" b\\ n\n t\t \u{1}".into()));
    assert_eq!(vars["line"], var("exported", "mine".into()));
    assert_eq!(vars["name"], var("exported", "dev-env".into()));
    assert_eq!(vars["plain"], var("var", "yes".into()));
    assert_eq!(vars["list"], var("array", serde_json::json!(["a", "b c"])));
    assert_eq!(
        vars["map"],
        var("associative", serde_json::json!({ "k": "v 1" }))
    );
    assert!(vars.get("allowedReferences").is_none() && vars.get("PWD").is_none());
    let own = |k: &String| k.starts_with("_dump");
    assert!(!vars.as_object().unwrap().keys().any(own));
    let greet = plain["bashFunctions"]["greet"].as_str().unwrap();
    assert_eq!(greet.trim(), "echo \"$1\"");

    let structured = env("structured").unwrap();
    assert_eq!(structured["variables"]["n"], var("var", "3".into()));
    let files = &structured["structuredAttrs"];
    assert!(
        files[".attrs.sh"]
            .as_str()
            .unwrap()
            .contains("declare n=3\n")
    );
    assert!(!files[".attrs.json"].as_str().unwrap().contains("maxSize"));

    let ca = ["--extra-experimental-features", "ca-derivations"];
    let out = s.run(&[&ca[..], &print, &["floating"]].concat()).unwrap();
    assert!(out.contains("dev-env"), "{out}");

    // An output that a killed build left behind is built again.
    let built = vars["out"]["value"].as_str().unwrap();
    let store = s.0.join("store/store");
    let left = store.join(built.rsplit('/').next().unwrap());
    fs::set_permissions(&left, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    fs::write(&left, "").unwrap();
    s.run(&["store", "delete", built]).unwrap();
    fs::write(&left, "").unwrap();
    let again = env("plain").unwrap();
    assert_eq!(again["variables"]["list"], vars["list"]);

    let e = env("sh").unwrap_err();
    assert!(
        e.contains("only works on derivations that use 'bash'"),
        "{e}"
    );
}
