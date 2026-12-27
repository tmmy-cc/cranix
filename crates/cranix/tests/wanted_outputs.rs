//! Only the outputs that are wanted of a derivation have to be there: a
//! cache may hold some of them.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

#[test]
fn outputs_that_are_not_wanted_are_not_built() {
    check("plain", "sandbox = false");
}

/// On Linux a sandboxed build makes its outputs in a store of its own. Where
/// that is not possible the build falls back to none.
#[test]
fn outputs_that_are_not_wanted_are_not_built_in_a_sandbox() {
    let paths = if cfg!(target_os = "macos") {
        "/bin/sh /bin/bash"
    } else {
        "/bin /usr /lib /lib64? /lib32?"
    };
    check(
        "sandbox",
        &format!("sandbox = true\nsandbox-fallback = true\nsandbox-paths = {paths}"),
    );
}

fn check(name: &str, settings: &str) {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cranix-wanted-{name}-{}", std::process::id()));
    let remove = || {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&root)
            .status();
        let _ = fs::remove_dir_all(&root);
    };
    remove();
    fs::create_dir_all(root.join("home")).unwrap();
    fs::write(
        root.join("x.nix"),
        r#"let d = a: derivation ({ system = builtins.currentSystem; builder = "/bin/sh"; } // a);
in rec {
  m = d { name = "m"; outputs = [ "out" "dev" ]; args = [ "-c" "echo o > $out; echo $out > $dev" ]; };
  user = d { name = "user"; args = [ "-c" "read x < ${m}; echo $x > $out" ]; };
  half = d { name = "half"; outputs = [ "out" "dev" ]; args = [ "-c" "echo h > $out; echo h > $dev; test ! -e ${toString ./fail}" ]; };
  half-user = d { name = "half-user"; args = [ "-c" "read x < ${half}; echo $x > $out" ]; };
  both = d { name = "both"; args = [ "-c" "read x < ${user}; read y < ${m.dev}; echo $x $y > $out" ]; };
}"#,
    )
    .unwrap();
    let cache = root.join("cache");
    fs::create_dir(&cache).unwrap();
    let info = format!("StoreDir: {}\n", root.join("s/store").display());
    fs::write(cache.join("nix-cache-info"), info).unwrap();
    let cranix = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_cranix"));
        c.arg("--store")
            .arg(root.join("s"))
            .args(args)
            .current_dir(&root)
            .env("HOME", root.join("home"))
            .env("NIX_CONF_DIR", root.join("etc"))
            .env(
                "NIX_CONFIG",
                format!(
                    "substituters = file://{}\nrequire-sigs = false\nnarinfo-cache-negative-ttl = 0\nnarinfo-cache-positive-ttl = 0\nbuilders =\n{settings}",
                    cache.display()
                ),
            );
        c
    };
    let run = |args: &[&str]| {
        let o = cranix(args).output().unwrap();
        let err = String::from_utf8(o.stderr).unwrap();
        assert!(o.status.success(), "{err}");
        (String::from_utf8(o.stdout).unwrap().trim().to_string(), err)
    };
    let real = |path: &str| {
        let name = Path::new(path).file_name().unwrap();
        root.join("s/store").join(name)
    };

    let url = format!("file://{}", cache.display());
    let (dev, _) = run(&["eval", "--raw", "x.nix", "-A", "m.dev.outPath"]);
    let build = ["build", "--no-link", "x.nix", "-A"];
    run(&[&build[..], &["m", "--upload-to", &url]].concat());
    let hash = &Path::new(&dev).file_name().unwrap().to_str().unwrap()[..32];
    fs::remove_file(cache.join(format!("{hash}.narinfo"))).unwrap();
    let forget = || run(&["store", "gc"]);
    forget();

    // The cache has `out`, which is all that is wanted.
    let (_, err) = run(&[&build[..], &["m", "--dry-run"]].concat());
    assert!(err.contains("this path will be fetched"), "{err}");
    assert!(!err.contains("will be built"), "{err}");
    let (out, err) = run(&[&build[..], &["m"]].concat());
    assert!(!err.contains("building '"), "{err}");
    let before = fs::metadata(real(&out)).unwrap().ino();

    // `dev` has to be built. `out` stays as it is, and `dev` refers to it.
    let (got, err) = run(&[&build[..], &["m.dev"]].concat());
    assert_eq!(got, dev);
    assert!(err.contains("-m.drv'"), "{err}");
    assert_eq!(fs::metadata(real(&out)).unwrap().ino(), before);
    assert_eq!(fs::read_to_string(real(&dev)).unwrap().trim(), out);
    let (refs, _) = run(&["store", "path-info", "--json", "--json-format", "1", &dev]);
    assert!(refs.contains(&out), "{refs}");
    let left = fs::read_dir(root.join("s/store"))
        .unwrap()
        .filter(|e| {
            let n = e.as_ref().unwrap().file_name().into_string().unwrap();
            n.ends_with("-m") || n.ends_with("-m-dev")
        })
        .count();
    assert_eq!(left, 2);
    run(&["store", "verify", "--all", "--no-trust"]);

    // An output the derivation lacks is refused, as in Nix.
    let (drv, _) = run(&["eval", "--raw", "x.nix", "-A", "m.drvPath"]);
    let o = cranix(&["build", "--no-link", &format!("{drv}^bad")])
        .output()
        .unwrap();
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    let want = format!("derivation '{drv}' does not have wanted outputs 'bad'");
    assert!(err.contains(&want), "{err}");

    // A build that needs `out` alone fetches it, one that needs `dev` too
    // builds both.
    forget();
    let (_, err) = run(&[&build[..], &["user"]].concat());
    assert!(err.contains("-user.drv'"), "{err}");
    assert!(!err.contains("-m.drv"), "{err}");
    forget();
    let (got, err) = run(&[&build[..], &["both"]].concat());
    assert!(
        err.contains("-m.drv'") && err.contains("-user.drv'"),
        "{err}"
    );
    let text = fs::read_to_string(real(&got)).unwrap();
    assert_eq!(text.trim(), format!("o {out}"));

    // What a cache has is fetched even when the derivation has to be built
    // for another output, and what needs only that does not wait for it.
    run(&[&build[..], &["half", "--upload-to", &url]].concat());
    let (dev, _) = run(&["eval", "--raw", "x.nix", "-A", "half.dev.outPath"]);
    let hash = &Path::new(&dev).file_name().unwrap().to_str().unwrap()[..32];
    fs::remove_file(cache.join(format!("{hash}.narinfo"))).unwrap();
    forget();
    fs::write(root.join("fail"), "").unwrap();
    let both = [&build[..], &["half-user", "-A", "half.dev"]].concat();
    let (_, err) = run(&[&both[..], &["--dry-run"]].concat());
    assert!(err.contains("these 2 derivations will be built"), "{err}");
    assert!(err.contains("this path will be fetched"), "{err}");
    let o = cranix(&[&both[..], &["--keep-going"]].concat())
        .output()
        .unwrap();
    assert!(!o.status.success());
    let (user, _) = run(&["eval", "--raw", "x.nix", "-A", "half-user.outPath"]);
    assert_eq!(fs::read_to_string(real(&user)).unwrap().trim(), "h");
    let o = cranix(&["store", "path-info", &dev]).output().unwrap();
    assert!(!o.status.success());
    fs::remove_file(root.join("fail")).unwrap();
    run(&both);
    assert_eq!(fs::read_to_string(real(&dev)).unwrap().trim(), "h");
    remove();
}
