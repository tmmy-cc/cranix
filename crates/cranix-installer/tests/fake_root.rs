//! Install, upgrade and uninstall in fake roots: every path is below a
//! temporary directory and host commands are only logged, so these tests
//! change nothing outside it.

use std::collections::BTreeMap;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

const PKG: &str = "/nix/store/0c7rvvdbp0aq6ypqmqnfsyf6bx1dnrxa-cranix-0.1.0";
/// A package named after the Nix release the installer replaces.
const OLD_NIX: &str = "/nix/store/1bn6c0x0xlbn3jn4g6qkbrckkgsw5cbq-nix-2.35.6";

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cranix-installer-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("etc")).unwrap();
    std::fs::canonicalize(d).unwrap()
}

/// Every entry below `root` with its kind, mode and contents or target.
fn snapshot(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            if rel == "cranix-installer-commands.log" {
                continue;
            }
            let md = std::fs::symlink_metadata(&p).unwrap();
            let mode = md.permissions().mode() & 0o7777;
            let v = if md.file_type().is_symlink() {
                format!("link {}", std::fs::read_link(&p).unwrap().display())
            } else if md.is_dir() {
                todo.push(p);
                format!("dir {mode:o}")
            } else {
                format!(
                    "file {mode:o} {}",
                    std::fs::read_to_string(&p).unwrap_or_default()
                )
            };
            out.insert(rel, v);
        }
    }
    out
}

fn installer(root: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_cranix-installer"))
        .args(args)
        .arg("--root")
        .arg(root)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// A closure directory with a fake cranix package in `store/`.
fn closure(root: &Path) -> PathBuf {
    let c = root.with_extension("closure");
    if c.exists() {
        Command::new("chmod")
            .arg("-R")
            .arg("u+w")
            .arg(&c)
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(&c);
    }
    let pkg = c.join("store").join(PKG.rsplit('/').next().unwrap());
    std::fs::create_dir_all(pkg.join("bin")).unwrap();
    std::fs::write(pkg.join("bin/cranix"), "#!/bin/sh\n").unwrap();
    symlink("cranix", pkg.join("bin/nix")).unwrap();
    // Read-only, as store paths are.
    std::fs::set_permissions(pkg.join("bin"), std::fs::Permissions::from_mode(0o555)).unwrap();
    std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o555)).unwrap();
    c
}

fn read(root: &Path, p: &str) -> String {
    std::fs::read_to_string(root.join(p.trim_start_matches('/'))).unwrap_or_default()
}

fn link(root: &Path, p: &str) -> String {
    std::fs::read_link(root.join(p.trim_start_matches('/')))
        .map(|t| t.display().to_string())
        .unwrap_or_default()
}

#[test]
fn linux_install_and_uninstall() {
    let root = tmp("linux");
    std::fs::write(root.join("etc/group"), "root:x:0:\n").unwrap();
    std::fs::write(root.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").unwrap();
    let before = snapshot(&root);
    let c = closure(&root);
    let base = [
        "--platform",
        "linux",
        "--package",
        PKG,
        "--closure",
        c.to_str().unwrap(),
        "--build-users",
        "4",
    ];

    let (ok, out) = installer(&root, &[&["install", "--dry-run"][..], &base].concat());
    assert!(ok, "{out}");
    assert!(
        out.contains("create build user nixbld4 (uid 30004)"),
        "{out}"
    );
    assert!(
        out.contains("systemctl enable --now nix-daemon.socket"),
        "{out}"
    );
    assert_eq!(snapshot(&root), before, "a dry run changed the root");

    let (ok, out) = installer(&root, &[&["install"][..], &base].concat());
    assert!(ok, "{out}");
    assert!(read(&root, "/etc/group").contains("nixbld:x:30000:"));
    assert!(read(&root, "/etc/passwd").contains("nixbld4:x:30004:30000:"));
    assert!(read(&root, "/etc/nix/nix.conf").contains("build-users-group = nixbld"));
    assert_eq!(
        link(&root, "/nix/var/nix/profiles/default"),
        "default-1-link"
    );
    assert_eq!(link(&root, "/nix/var/nix/profiles/default-1-link"), PKG);
    assert!(root.join(&PKG[1..]).join("bin/cranix").exists());
    assert_eq!(
        link(&root, "/etc/systemd/system/nix-daemon.socket"),
        "/nix/var/nix/profiles/default/lib/systemd/system/nix-daemon.socket"
    );
    assert!(read(&root, "/etc/profile.d/cranix.sh").contains("/nix/var/nix/profiles/default/bin"));
    let mode = std::fs::metadata(root.join("nix/store"))
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o1775);
    let log = read(&root, "/cranix-installer-commands.log");
    assert!(log.contains("chown root:nixbld /nix/store"), "{log}");
    assert!(
        log.contains("systemctl enable --now nix-daemon.socket"),
        "{log}"
    );
    let receipt = read(&root, "/nix/var/cranix/receipt.json");
    assert!(receipt.contains("\"kind\": \"install\""), "{receipt}");

    let (ok, out) = installer(&root, &["install", "--platform", "linux", "--package", PKG]);
    assert!(!ok && out.contains("installed already"), "{out}");

    let (ok, out) = installer(&root, &["uninstall", "--dry-run", "--platform", "linux"]);
    assert!(
        ok && out.contains("undo: create build user nixbld1"),
        "{out}"
    );
    let (ok, out) = installer(&root, &["uninstall", "--platform", "linux"]);
    assert!(ok, "{out}");
    assert_eq!(snapshot(&root), before, "uninstall left a trace");
    assert!(
        read(&root, "/cranix-installer-commands.log")
            .contains("systemctl disable --now nix-daemon.socket")
    );
}

#[test]
fn macos_install_and_uninstall() {
    let root = tmp("macos");
    std::fs::write(root.join("etc/zshrc"), "# system zshrc\n").unwrap();
    std::fs::write(root.join("etc/bashrc"), "# system bashrc").unwrap();
    let before = snapshot(&root);
    let c = closure(&root);
    let base = [
        "--platform",
        "macos",
        "--package",
        PKG,
        "--closure",
        c.to_str().unwrap(),
        "--build-users",
        "2",
        "--apfs-container",
        "disk3",
    ];

    let (ok, out) = installer(&root, &[&["install"][..], &base].concat());
    assert!(ok, "{out}");
    assert_eq!(read(&root, "/etc/synthetic.conf"), "nix\n");
    assert!(read(&root, "/etc/fstab").contains("LABEL=Nix\\040Store /nix apfs"));
    assert!(read(&root, "/etc/zshrc").ends_with(". /etc/cranix-shell-hook.sh\n"));
    assert!(
        read(&root, "/Library/LaunchDaemons/org.nixos.nix-daemon.plist")
            .contains("<string>org.nixos.nix-daemon</string>")
    );
    assert!(read(&root, "/etc/passwd").contains("_nixbld2:x:352:350:"));
    let log = read(&root, "/cranix-installer-commands.log");
    assert!(
        log.contains("diskutil apfs addVolume disk3 APFS Nix Store -mountpoint /nix"),
        "{log}"
    );
    // Spotlight indexes a fresh volume and then holds it open, which makes
    // deleting it fail on uninstall, so the store is excluded from indexing.
    assert!(log.contains("mdutil -i off /nix"), "{log}");
    assert!(
        log.contains(
            "launchctl bootstrap system /Library/LaunchDaemons/org.nixos.nix-daemon.plist"
        ),
        "{log}"
    );

    let (ok, out) = installer(&root, &["uninstall", "--platform", "macos"]);
    assert!(ok, "{out}");
    assert_eq!(snapshot(&root), before, "uninstall left a trace");
    let log = read(&root, "/cranix-installer-commands.log");
    assert!(log.contains("diskutil apfs deleteVolume /nix"), "{log}");
    assert!(
        log.contains("launchctl bootout system/org.nixos.nix-daemon"),
        "{log}"
    );
}

/// A multi-user Nix install as Nix's installer leaves it.
fn fake_nix(root: &Path) {
    let r = |p: &str| root.join(p.trim_start_matches('/'));
    for d in [
        "/nix/var/nix/db",
        "/nix/var/nix/gcroots/auto",
        "/nix/var/nix/profiles/per-user/alice",
        "/etc/nix",
        "/etc/systemd/system",
        "/etc/profile.d",
    ] {
        std::fs::create_dir_all(r(d)).unwrap();
    }
    std::fs::create_dir_all(r(OLD_NIX).join("bin")).unwrap();
    std::fs::create_dir_all(r(PKG).join("bin")).unwrap();
    std::fs::write(r("/nix/var/nix/db/db.sqlite"), "SQLite format 3\0").unwrap();
    symlink(
        "/home/alice/project/result",
        r("/nix/var/nix/gcroots/auto/abc"),
    )
    .unwrap();
    symlink(OLD_NIX, r("/nix/var/nix/profiles/default-1-link")).unwrap();
    symlink("default-1-link", r("/nix/var/nix/profiles/default")).unwrap();
    symlink(
        "/nix/store/x-user-env",
        r("/nix/var/nix/profiles/per-user/alice/profile-3-link"),
    )
    .unwrap();
    std::fs::write(
        r("/etc/nix/nix.conf"),
        "build-users-group = nixbld\nsubstituters = https://cache.example.org\n",
    )
    .unwrap();
    symlink(
        "/nix/var/nix/profiles/default/lib/systemd/system/nix-daemon.socket",
        r("/etc/systemd/system/nix-daemon.socket"),
    )
    .unwrap();
    std::fs::write(
        r("/etc/systemd/system/nix-daemon.service"),
        "[Service]\nExecStart=@/nix/store/old/bin/nix-daemon\n",
    )
    .unwrap();
    std::fs::write(r("/etc/profile.d/nix-daemon.sh"), "# Nix\n").unwrap();
    let mut group = String::from("root:x:0:\nnixbld:x:30000:nixbld1,nixbld2\n");
    let mut passwd = String::from("root:x:0:0::/root:/bin/sh\n");
    for i in 1..=2 {
        passwd.push_str(&format!(
            "nixbld{i}:x:{}:30000::/var/empty:/sbin/nologin\n",
            30000 + i
        ));
    }
    group.push('\n');
    std::fs::write(r("/etc/group"), group.trim_end().to_string() + "\n").unwrap();
    std::fs::write(r("/etc/passwd"), passwd).unwrap();
}

#[test]
fn linux_upgrade_keeps_nix_and_reverts() {
    let root = tmp("upgrade");
    fake_nix(&root);
    // The cranix package is in the store already, as after `nix copy`.
    let before = snapshot(&root);
    let base = [
        "--platform",
        "linux",
        "--package",
        PKG,
        "--build-users",
        "2",
    ];

    let (ok, out) = installer(&root, &[&["install"][..], &base].concat());
    assert!(!ok && out.contains("cranix-installer upgrade"), "{out}");

    let (ok, out) = installer(&root, &[&["upgrade"][..], &base].concat());
    assert!(ok, "{out}");
    assert!(!out.contains("create build user"), "{out}");
    assert!(!out.contains("write /etc/nix/nix.conf"), "{out}");
    assert_eq!(
        link(&root, "/nix/var/nix/profiles/default"),
        "default-2-link"
    );
    assert_eq!(link(&root, "/nix/var/nix/profiles/default-2-link"), PKG);
    assert_eq!(link(&root, "/nix/var/nix/profiles/default-1-link"), OLD_NIX);
    assert_eq!(
        read(&root, "/nix/var/nix/db/db.sqlite"),
        "SQLite format 3\0"
    );
    assert_eq!(
        link(&root, "/nix/var/nix/gcroots/auto/abc"),
        "/home/alice/project/result"
    );
    assert!(read(&root, "/etc/nix/nix.conf").contains("cache.example.org"));
    assert_eq!(
        link(&root, "/etc/systemd/system/nix-daemon.service"),
        "/nix/var/nix/profiles/default/lib/systemd/system/nix-daemon.service"
    );
    assert!(
        read(
            &root,
            "/etc/systemd/system/nix-daemon.service.before-cranix"
        )
        .contains("/nix/store/old")
    );
    assert!(!root.join("etc/profile.d/cranix.sh").exists());
    let log = read(&root, "/cranix-installer-commands.log");
    assert!(log.contains("systemctl restart nix-daemon.socket"), "{log}");
    // The running daemon stops before its socket is replaced.
    let stop = log
        .find("systemctl stop nix-daemon.socket nix-daemon.service")
        .expect("no stop");
    assert!(
        stop < log.find("systemctl restart nix-daemon.socket").unwrap(),
        "{log}"
    );

    let (ok, out) = installer(&root, &["uninstall", "--platform", "linux"]);
    assert!(ok, "{out}");
    assert_eq!(
        snapshot(&root),
        before,
        "uninstall did not restore the Nix install"
    );
}

/// A newer cranix over an installed one keeps the store, and an uninstall
/// goes back to what was there before the first.
#[test]
fn upgrades_an_installed_cranix() {
    const NEWER: &str = "/nix/store/1c7rvvdbp0aq6ypqmqnfsyf6bx1dnrxa-cranix-0.2.0";
    for (platform, on_nix) in [("linux", false), ("linux", true), ("macos", false)] {
        let root = tmp(&format!("newer-{platform}-{on_nix}"));
        if on_nix {
            fake_nix(&root);
        }
        let before = snapshot(&root);
        let run = |cmd: &str, package: &str| {
            let args = ["--platform", platform, "--package", package];
            installer(&root, &[&[cmd, "--build-users", "2"][..], &args].concat())
        };
        let first = if on_nix { "upgrade" } else { "install" };
        let (ok, out) = run(first, PKG);
        assert!(ok, "{out}");
        let users = read(&root, "/etc/passwd");
        let nix_conf = root.join("etc/nix/nix.conf");
        std::fs::write(&nix_conf, "# mine\n").unwrap();
        std::fs::write(root.join("nix/store/kept"), "kept").unwrap();

        // The files of an older version, one of them changed since.
        let receipt = root.join("nix/var/cranix/receipt.json");
        let mut old: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&receipt).unwrap()).unwrap();
        let mut replaced = Vec::new();
        for s in old["steps"].as_array_mut().unwrap() {
            let path = s["step"]["path"].as_str().unwrap_or_default().to_string();
            if path.ends_with(".plist") || path.ends_with("hook.sh") {
                s["step"]["contents"] = "# old\n".into();
                let mine = path.ends_with("hook.sh");
                let now = if mine { "# mine\n" } else { "# old\n" };
                std::fs::write(root.join(&path[1..]), now).unwrap();
                replaced.push((path, mine));
            }
        }
        assert_eq!(replaced.len(), if platform == "macos" { 2 } else { 0 });
        std::fs::write(&receipt, old.to_string()).unwrap();

        let (ok, out) = run("install", NEWER);
        assert!(!ok && out.contains("cranix-installer upgrade"), "{out}");
        let (ok, out) = run("upgrade", PKG);
        assert!(ok && out.contains("already"), "{out}");

        // An install that never got to the daemon has to be reverted.
        let mut cut: serde_json::Value =
            serde_json::from_str(&read(&root, "/nix/var/cranix/receipt.json")).unwrap();
        cut["steps"].as_array_mut().unwrap().truncate(3);
        std::fs::write(&receipt, cut.to_string()).unwrap();
        let (ok, out) = run("upgrade", NEWER);
        assert!(!ok && out.contains("cut off before the daemon"), "{out}");
        std::fs::write(&receipt, old.to_string()).unwrap();

        // One that was cut off after the switch is completed by the next.
        let mut cut: serde_json::Value =
            serde_json::from_str(&read(&root, "/nix/var/cranix/receipt.json")).unwrap();
        let steps = cut["steps"].as_array_mut().unwrap();
        let kept = steps.len();
        let undo = serde_json::json!([["-", "never"]]);
        let step = serde_json::json!({"type": "command", "what": "x", "run": [], "undo": undo});
        steps.push(serde_json::json!({"step": step, "done": {}}));
        cut["unfinishedUpgrade"] = kept.into();
        std::fs::write(&receipt, cut.to_string()).unwrap();
        let commands = root.join("cranix-installer-commands.log");
        let _ = std::fs::remove_file(&commands);
        let (ok, out) = run("upgrade", PKG);
        assert!(ok && out.contains("cut off"), "{out}");
        assert!(read(&root, "/cranix-installer-commands.log").contains("daemon"));
        let done: serde_json::Value =
            serde_json::from_str(&read(&root, "/nix/var/cranix/receipt.json")).unwrap();
        assert!(done["unfinishedUpgrade"].is_null(), "{done}");
        assert!(!done.to_string().contains("never"));
        if platform == "macos" {
            // It wrote the plist as well: back to the old one.
            std::fs::write(&receipt, old.to_string()).unwrap();
            let plist = root.join("Library/LaunchDaemons/org.nixos.nix-daemon.plist");
            std::fs::write(&plist, "# old\n").unwrap();
            std::fs::remove_file(plist.with_file_name("org.nixos.nix-daemon.plist.before-cranix"))
                .unwrap();
        }
        let installed = snapshot(&root);

        // One that fails leaves the installed one as it was.
        let c = closure(&root);
        std::fs::write(c.join("registration"), "not a registration\n").unwrap();
        let args = ["upgrade", "--platform", platform, "--package", NEWER];
        let bad = ["--closure", c.to_str().unwrap(), "--cranix", "/nonexistent"];
        let (ok, out) = installer(&root, &[&args[..], &bad].concat());
        assert!(!ok && out.contains("reverting what was done"), "{out}");
        let mut now = snapshot(&root);
        for s in [&installed, &now] {
            assert!(s["nix/var/cranix/receipt.json"].contains(PKG));
        }
        let mut then = installed.clone();
        for s in [&mut then, &mut now] {
            s.remove("nix/var/cranix/receipt.json");
            s.retain(|p, _| !p.contains(&PKG["/nix/store/".len()..]));
        }
        assert_eq!(now, then);

        let _ = std::fs::remove_file(root.join("cranix-installer-commands.log"));
        let (ok, out) = run("upgrade", NEWER);
        assert!(ok, "{out}");
        let current = link(&root, "/nix/var/nix/profiles/default");
        let current = format!("/nix/var/nix/profiles/{current}");
        assert_eq!(link(&root, &current), NEWER);
        assert_eq!(read(&root, "/etc/passwd"), users);
        assert_eq!(read(&root, "/etc/nix/nix.conf"), "# mine\n");
        assert_eq!(read(&root, "/nix/store/kept"), "kept");
        for (path, mine) in &replaced {
            let now = read(&root, path);
            assert_eq!(now == "# mine\n", *mine, "{path}: {now}");
            assert_ne!(now, "# old\n");
        }
        let log = read(&root, "/cranix-installer-commands.log");
        let (stop, start) = match platform {
            "linux" => ("systemctl stop nix-daemon", "restart nix-daemon.socket"),
            _ => ("launchctl bootout", "launchctl bootstrap"),
        };
        assert!(log.find(stop).unwrap() < log.find(start).unwrap(), "{log}");

        std::fs::remove_file(root.join("nix/store/kept")).unwrap();
        if on_nix {
            std::fs::write(&nix_conf, &before["etc/nix/nix.conf"]["file 644 ".len()..]).unwrap();
            // Without the generation of Nix there is no way back.
            let nix = root.join("nix/var/nix/profiles/default-1-link");
            std::fs::remove_file(&nix).unwrap();
            let (ok, out) = installer(&root, &["uninstall", "--platform", platform]);
            assert!(!ok && out.contains("default-1-link"), "{out}");
            assert_eq!(link(&root, &current), NEWER);
            symlink(OLD_NIX, &nix).unwrap();
        }
        // A garbage collection took the generation of the older cranix.
        if platform == "linux" && !on_nix {
            std::fs::remove_file(root.join("nix/var/nix/profiles/default-1-link")).unwrap();
        }
        let (ok, out) = installer(&root, &["uninstall", "--platform", platform]);
        assert!(ok, "{out}");
        assert_eq!(snapshot(&root), before);
    }
}

/// A copy that was cut off is made again, and never registered.
#[test]
fn incomplete_paths_are_copied_again() {
    let root = tmp("incomplete");
    let c = closure(&root);
    let name = &PKG["/nix/store/".len()..];
    let store = root.join("nix/store");
    std::fs::create_dir_all(store.join(name).join("bin")).unwrap();
    std::fs::create_dir_all(store.join(format!(".cranix-installer-{name}"))).unwrap();
    let c = c.to_str().unwrap();
    let args = ["--platform", "linux", "--package", PKG, "--closure", c];
    let (ok, out) = installer(&root, &[&["install"][..], &args].concat());
    assert!(ok, "{out}");
    assert_eq!(read(&root, &format!("{PKG}/bin/cranix")), "#!/bin/sh\n");
    assert!(!store.join(format!(".cranix-installer-{name}")).exists());
}

#[test]
fn refusals() {
    let root = tmp("refuse");
    let (ok, out) = installer(&root, &["upgrade", "--platform", "linux", "--package", PKG]);
    assert!(!ok && out.contains("no Nix install"), "{out}");
    let (ok, out) = installer(&root, &["uninstall", "--platform", "linux"]);
    assert!(!ok && out.contains("no cranix-installer receipt"), "{out}");
    let (ok, out) = installer(
        &root,
        &["install", "--platform", "linux", "--package", "/usr/local"],
    );
    assert!(!ok && out.contains("not in /nix/store"), "{out}");
}

/// A failing step reverts the ones before it.
#[test]
fn failed_install_rolls_back() {
    let root = tmp("rollback");
    let before = snapshot(&root);
    // A closure whose registration cannot be loaded.
    let c = closure(&root);
    std::fs::write(c.join("registration"), "not a registration\n").unwrap();
    let (ok, out) = installer(
        &root,
        &[
            "install",
            "--platform",
            "linux",
            "--package",
            PKG,
            "--closure",
            c.to_str().unwrap(),
            "--cranix",
            "/nonexistent/cranix",
        ],
    );
    assert!(!ok && out.contains("reverting what was done"), "{out}");
    assert_eq!(snapshot(&root), before);
}

/// The closure's registration goes into the store's database, with the
/// cranix binary of this workspace when it is built.
#[test]
fn closure_is_registered() {
    let cranix = Path::new(env!("CARGO_BIN_EXE_cranix-installer")).with_file_name("cranix");
    if !cranix.exists() {
        eprintln!("skipped: {} is not built", cranix.display());
        return;
    }
    let root = tmp("register");
    let before = snapshot(&root);
    let c = closure(&root);
    let pkg = c.join("store").join(&PKG["/nix/store/".len()..]);
    let out = |args: &[&str]| {
        let o = Command::new(&cranix).args(args).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        o.stdout
    };
    let hash = String::from_utf8(out(&[
        "hash",
        "path",
        "--type",
        "sha256",
        "--base32",
        pkg.to_str().unwrap(),
    ]))
    .unwrap();
    let size = out(&["nar", "dump", pkg.to_str().unwrap()]).len();
    std::fs::write(
        c.join("registration"),
        format!("{PKG}\nsha256:{}\n{size}\n\n0\n", hash.trim()),
    )
    .unwrap();
    let (ok, o) = installer(
        &root,
        &[
            "install",
            "--platform",
            "linux",
            "--package",
            PKG,
            "--closure",
            c.to_str().unwrap(),
            "--cranix",
            cranix.to_str().unwrap(),
        ],
    );
    assert!(ok, "{o}");
    let info = String::from_utf8(out(&[
        "--store",
        &format!("local?root={}", root.display()),
        "store",
        "path-info",
        "-s",
        PKG,
    ]))
    .unwrap();
    assert!(info.contains(&format!("\t{size:11}")), "{info}");

    // A valid path keeps its contents, also where they differ from those of
    // the bundle; one that nothing registered is replaced.
    let newer = "1c7rvvdbp0aq6ypqmqnfsyf6bx1dnrxa-cranix-0.2.0";
    std::fs::create_dir(c.join("store").join(newer)).unwrap();
    std::fs::write(c.join("store").join(newer).join("whole"), "").unwrap();
    std::fs::create_dir(root.join("nix/store").join(newer)).unwrap();
    let mine = root.join(&PKG[1..]).join("bin/cranix");
    std::fs::set_permissions(&mine, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&mine, "mine").unwrap();
    let package = format!("/nix/store/{newer}");
    let c = c.to_str().unwrap();
    let args = ["upgrade", "--platform", "linux", "--package", &package];
    let closure = ["--closure", c, "--cranix"];
    let (ok, o) = installer(&root, &[&args[..], &closure, &["/usr/bin/false"]].concat());
    assert!(!ok && o.contains("is valid"), "{o}");
    assert!(!root.join("nix/store").join(newer).join("whole").exists());
    let args = [&args[..], &closure, &[cranix.to_str().unwrap()]].concat();
    let (ok, o) = installer(&root, &args);
    assert!(ok, "{o}");
    assert_eq!(std::fs::read_to_string(&mine).unwrap(), "mine");
    assert!(root.join("nix/store").join(newer).join("whole").exists());
    let (ok, o) = installer(&root, &["uninstall", "--platform", "linux"]);
    assert!(ok, "{o}");
    assert_eq!(snapshot(&root), before);
}
