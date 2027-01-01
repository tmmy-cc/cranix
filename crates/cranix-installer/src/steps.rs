//! The changes the installer makes, one [`Step`] each. Applying a step
//! returns what reverting it needs (the file it replaced, the generation a
//! profile pointed at), and the receipt keeps both, so `uninstall` undoes
//! exactly what was done, in reverse order.

use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use serde_json::{Map, Value, json};

use crate::system::{Platform, System, db_add, db_remove};

#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// A directory that did not exist; reverting removes it with all it
    /// holds by then.
    Dir { path: String, mode: u32 },
    /// A file with these contents. A file already there is kept beside it
    /// and put back on revert.
    File {
        path: String,
        contents: String,
        mode: u32,
    },
    /// A symbolic link, with a file already there kept as for `File`.
    Link { path: String, target: String },
    /// A line appended to a file; reverting removes that line.
    Line { path: String, line: String },
    /// A group of build users.
    Group { name: String, gid: u32 },
    /// A build user in `group`.
    User {
        name: String,
        uid: u32,
        group: String,
        gid: u32,
    },
    /// The cranix closure put into the store: the paths of `dir/store` not
    /// yet in the store are copied, and the registration file is loaded
    /// into the store's database. The paths stay on revert: on a fresh
    /// install they go with the store, on an upgrade the GC collects them.
    Closure { dir: String },
    /// A new generation of a profile pointing at `target`.
    Profile { profile: String, target: String },
    /// Host commands: `run` when applied, `undo` when reverted.
    Command {
        what: String,
        run: Vec<Vec<String>>,
        undo: Vec<Vec<String>>,
    },
}

fn quote(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if a.is_empty() || a.contains([' ', '"', '\'']) {
                format!("'{a}'")
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

impl Step {
    /// One line for the plan.
    pub fn describe(&self) -> String {
        match self {
            Step::Dir { path, mode } => format!("create directory {path} (mode {mode:o})"),
            Step::File { path, .. } => format!("write {path}"),
            Step::Link { path, target } => format!("link {path} -> {target}"),
            Step::Line { path, line } => format!("add '{line}' to {path}"),
            Step::Group { name, gid } => format!("create group {name} (gid {gid})"),
            Step::User {
                name, uid, group, ..
            } => format!("create build user {name} (uid {uid}) in {group}"),
            Step::Closure { dir } => {
                format!("copy the cranix closure from {dir} into /nix/store and register it")
            }
            Step::Profile { profile, target } => {
                format!("point {profile} at {target} (a new generation)")
            }
            Step::Command { what, run, undo } => {
                let mut s = what.clone();
                for r in run {
                    s.push_str(&format!("\n      run: {}", quote(r)));
                }
                for u in undo {
                    s.push_str(&format!("\n      on uninstall: {}", quote(u)));
                }
                s
            }
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Step::Dir { path, mode } => json!({"type": "dir", "path": path, "mode": mode}),
            Step::File {
                path,
                contents,
                mode,
            } => json!({"type": "file", "path": path, "contents": contents, "mode": mode}),
            Step::Link { path, target } => json!({"type": "link", "path": path, "target": target}),
            Step::Line { path, line } => json!({"type": "line", "path": path, "line": line}),
            Step::Group { name, gid } => json!({"type": "group", "name": name, "gid": gid}),
            Step::User {
                name,
                uid,
                group,
                gid,
            } => json!({"type": "user", "name": name, "uid": uid, "group": group, "gid": gid}),
            Step::Closure { dir } => json!({"type": "closure", "dir": dir}),
            Step::Profile { profile, target } => {
                json!({"type": "profile", "profile": profile, "target": target})
            }
            Step::Command { what, run, undo } => {
                json!({"type": "command", "what": what, "run": run, "undo": undo})
            }
        }
    }

    pub fn from_json(v: &Value) -> Result<Step, String> {
        let s = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("receipt step lacks '{k}'"))
        };
        let n = |k: &str| {
            v.get(k)
                .and_then(Value::as_u64)
                .map(|x| x as u32)
                .ok_or_else(|| format!("receipt step lacks '{k}'"))
        };
        let cmds = |k: &str| -> Result<Vec<Vec<String>>, String> {
            serde_json::from_value(v.get(k).cloned().unwrap_or(Value::Array(vec![])))
                .map_err(|e| e.to_string())
        };
        Ok(match s("type")?.as_str() {
            "dir" => Step::Dir {
                path: s("path")?,
                mode: n("mode")?,
            },
            "file" => Step::File {
                path: s("path")?,
                contents: s("contents")?,
                mode: n("mode")?,
            },
            "link" => Step::Link {
                path: s("path")?,
                target: s("target")?,
            },
            "line" => Step::Line {
                path: s("path")?,
                line: s("line")?,
            },
            "group" => Step::Group {
                name: s("name")?,
                gid: n("gid")?,
            },
            "user" => Step::User {
                name: s("name")?,
                uid: n("uid")?,
                group: s("group")?,
                gid: n("gid")?,
            },
            "closure" => Step::Closure { dir: s("dir")? },
            "profile" => Step::Profile {
                profile: s("profile")?,
                target: s("target")?,
            },
            "command" => Step::Command {
                what: s("what")?,
                run: cmds("run")?,
                undo: cmds("undo")?,
            },
            t => return Err(format!("unknown receipt step '{t}'")),
        })
    }

    /// Makes the change and returns what reverting it needs.
    pub fn apply(&self, sys: &System) -> Result<Map<String, Value>, String> {
        let mut done = Map::new();
        match self {
            Step::Dir { path, mode } => {
                let p = sys.path(path);
                std::fs::create_dir(&p).map_err(|e| format!("creating {}: {e}", p.display()))?;
                set_mode(&p, *mode)?;
            }
            Step::File {
                path,
                contents,
                mode,
            } => {
                let p = sys.path(path);
                // Whole on the disk before it takes the place of the old one.
                let tmp = p.with_file_name(format!(".cranix-installer-{}", std::process::id()));
                std::fs::File::create(&tmp)
                    .and_then(|mut f| {
                        std::io::Write::write_all(&mut f, contents.as_bytes())?;
                        f.sync_all()
                    })
                    .map_err(|e| format!("writing {}: {e}", tmp.display()))?;
                set_mode(&tmp, *mode)?;
                if let Some(b) = backup(sys, path)? {
                    done.insert("backup".into(), b.into());
                }
                std::fs::rename(&tmp, &p).map_err(|e| format!("writing {}: {e}", p.display()))?;
            }
            Step::Link { path, target } => {
                let p = sys.path(path);
                if let Some(b) = backup(sys, path)? {
                    done.insert("backup".into(), b.into());
                    let _ = std::fs::remove_file(&p);
                }
                symlink(target, &p).map_err(|e| format!("linking {}: {e}", p.display()))?;
            }
            Step::Line { path, line } => {
                let p = sys.path(path);
                let existed = p.exists();
                let mut text = std::fs::read_to_string(&p).unwrap_or_default();
                if !text.is_empty() && !text.ends_with('\n') {
                    text.push('\n');
                    done.insert("added_newline".into(), true.into());
                }
                text.push_str(line);
                text.push('\n');
                std::fs::write(&p, text).map_err(|e| format!("writing {}: {e}", p.display()))?;
                if !existed {
                    done.insert("created".into(), true.into());
                }
            }
            Step::Group { name, gid } => {
                if sys.is_fake() {
                    db_add(&sys.path("/etc/group"), &format!("{name}:x:{gid}:"))?;
                } else {
                    for c in group_add(sys.platform, name, *gid) {
                        sys.run(&c)?;
                    }
                }
            }
            Step::User {
                name,
                uid,
                group,
                gid,
            } => {
                if sys.is_fake() {
                    db_add(
                        &sys.path("/etc/passwd"),
                        &format!("{name}:x:{uid}:{gid}:Nix build user:/var/empty:/sbin/nologin"),
                    )?;
                } else {
                    for c in user_add(sys.platform, name, *uid, group, *gid) {
                        sys.run(&c)?;
                    }
                }
            }
            Step::Closure { dir } => load_closure(sys, Path::new(dir))?,
            Step::Profile { profile, target } => {
                let p = sys.path(profile);
                let base = p
                    .file_name()
                    .ok_or("invalid profile")?
                    .to_string_lossy()
                    .into_owned();
                let previous = std::fs::read_link(&p).ok();
                let n = next_generation(&p)?;
                let r#gen = format!("{base}-{n}-link");
                symlink(target, p.with_file_name(&r#gen))
                    .map_err(|e| format!("linking {gen}: {e}"))?;
                let tmp = p.with_file_name(format!(".{base}.cranix-installer"));
                let _ = std::fs::remove_file(&tmp);
                symlink(&r#gen, &tmp).map_err(|e| e.to_string())?;
                std::fs::rename(&tmp, &p).map_err(|e| format!("switching {}: {e}", p.display()))?;
                done.insert("generation".into(), r#gen.into());
                if let Some(prev) = previous {
                    done.insert(
                        "previous".into(),
                        prev.to_string_lossy().into_owned().into(),
                    );
                }
            }
            Step::Command { run, .. } => {
                for c in run {
                    sys.run(c)?;
                }
            }
        }
        Ok(done)
    }

    /// Undoes [`Step::apply`], given what it returned.
    pub fn revert(&self, sys: &System, done: &Map<String, Value>) -> Result<(), String> {
        let get = |k: &str| done.get(k).and_then(Value::as_str);
        match self {
            Step::Dir { path, .. } => {
                let p = sys.path(path);
                if p.exists() && std::fs::remove_dir_all(&p).is_err() {
                    // Store paths are read-only; root removes them anyway,
                    // other users of a fake root make them writable first.
                    make_writable(&p);
                    std::fs::remove_dir_all(&p)
                        .map_err(|e| format!("removing {}: {e}", p.display()))?;
                }
            }
            Step::File { path, .. } | Step::Link { path, .. } => {
                let p = sys.path(path);
                // Put back already, by a revert that was cut off.
                if get("backup").is_some_and(|b| std::fs::symlink_metadata(sys.path(b)).is_err()) {
                    return Ok(());
                }
                if std::fs::symlink_metadata(&p).is_ok() {
                    std::fs::remove_file(&p)
                        .map_err(|e| format!("removing {}: {e}", p.display()))?;
                }
                if let Some(b) = get("backup") {
                    std::fs::rename(sys.path(b), &p)
                        .map_err(|e| format!("restoring {}: {e}", p.display()))?;
                }
            }
            Step::Line { path, line } => {
                let p = sys.path(path);
                let Ok(text) = std::fs::read_to_string(&p) else {
                    return Ok(());
                };
                let mut lines: Vec<&str> = text.split_inclusive('\n').collect();
                if let Some(i) = lines.iter().rposition(|l| l.trim_end_matches('\n') == line) {
                    lines.remove(i);
                }
                let mut text: String = lines.concat();
                if done.get("added_newline").and_then(Value::as_bool) == Some(true)
                    && text.ends_with('\n')
                {
                    text.pop();
                }
                if text.is_empty() && done.get("created").and_then(Value::as_bool) == Some(true) {
                    std::fs::remove_file(&p)
                        .map_err(|e| format!("removing {}: {e}", p.display()))?;
                } else {
                    std::fs::write(&p, text)
                        .map_err(|e| format!("writing {}: {e}", p.display()))?;
                }
            }
            Step::Group { name, .. } => {
                if sys.is_fake() {
                    db_remove(&sys.path("/etc/group"), name)?;
                } else {
                    sys.run(&group_del(sys.platform, name))?;
                }
            }
            Step::User { name, group, .. } => {
                if sys.is_fake() {
                    db_remove(&sys.path("/etc/passwd"), name)?;
                } else {
                    for c in user_del(sys.platform, name, group) {
                        sys.run(&c)?;
                    }
                }
            }
            Step::Closure { .. } => {}
            Step::Profile { profile, .. } => {
                let p = sys.path(profile);
                // A garbage collection may have deleted the generation of an
                // older cranix. The profile then stays, since the daemon is
                // still stopped with its units.
                if get("previous")
                    .is_some_and(|prev| std::fs::symlink_metadata(p.with_file_name(prev)).is_err())
                {
                    return Ok(());
                }
                match get("previous") {
                    Some(prev) => {
                        let tmp = p.with_file_name(".cranix-installer-revert");
                        let _ = std::fs::remove_file(&tmp);
                        symlink(prev, &tmp).map_err(|e| e.to_string())?;
                        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
                    }
                    None => {
                        let _ = std::fs::remove_file(&p);
                    }
                }
                if let Some(g) = get("generation") {
                    let _ = std::fs::remove_file(p.with_file_name(g));
                }
            }
            Step::Command { undo, .. } => {
                for c in undo {
                    sys.run(c)?;
                }
            }
        }
        Ok(())
    }
}

fn make_writable(p: &Path) {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return;
    };
    if md.is_dir() {
        let _ = std::fs::set_permissions(
            p,
            std::fs::Permissions::from_mode(md.permissions().mode() | 0o700),
        );
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                make_writable(&e.path());
            }
        }
    }
}

fn set_mode(p: &Path, mode: u32) -> Result<(), String> {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", p.display()))
}

/// Keeps a file at `path` under another name, which is returned.
fn backup(sys: &System, path: &str) -> Result<Option<String>, String> {
    let p = sys.path(path);
    let Ok(md) = std::fs::symlink_metadata(&p) else {
        return Ok(None);
    };
    let mut b = format!("{path}.before-cranix");
    let mut n = 1;
    while std::fs::symlink_metadata(sys.path(&b)).is_ok() {
        n += 1;
        b = format!("{path}.before-cranix-{n}");
    }
    // With a hard link the path never lacks a file.
    if md.is_file() && std::fs::hard_link(&p, sys.path(&b)).is_ok() {
        return Ok(Some(b));
    }
    std::fs::rename(&p, sys.path(&b)).map_err(|e| format!("moving {} aside: {e}", p.display()))?;
    Ok(Some(b))
}

fn next_generation(profile: &Path) -> Result<u64, String> {
    let base = profile
        .file_name()
        .ok_or("invalid profile")?
        .to_string_lossy()
        .into_owned();
    let dir = profile.parent().ok_or("invalid profile")?;
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(g) = name
                .strip_prefix(&format!("{base}-"))
                .and_then(|r| r.strip_suffix("-link"))
                .and_then(|g| g.parse::<u64>().ok())
            {
                n = n.max(g);
            }
        }
    }
    Ok(n + 1)
}

/// A fake root is a chroot store: /nix/store paths kept below the root.
fn store_arg(sys: &System) -> String {
    if !sys.is_fake() {
        return "/nix".to_string();
    }
    let root = sys.root.display().to_string();
    let root = root.replace('%', "%25").replace('&', "%26");
    format!("local?root={}", root.replace('#', "%23"))
}

/// Whether the database has this path. An interrupted copy of an installer
/// before 0.5 left a path that is not whole and that nothing registered.
fn is_valid(sys: &System, name: &std::ffi::OsStr) -> Result<bool, String> {
    let db = sys.path("/nix/var/nix/db/db.sqlite");
    if !db.exists() {
        return Ok(false);
    }
    let path = Path::new("/nix/store").join(name);
    // The bundle's cranix may be the path in question; the installed one
    // is whole.
    let installed = Path::new("/nix/var/nix/profiles/default/bin/nix-store");
    let mut c = if sys.is_fake() {
        let mut c = std::process::Command::new(&sys.cranix);
        c.args(["--store", &store_arg(sys), "--option", "substituters", ""]);
        c.args(["store", "path-info"]);
        c
    } else {
        let mut c = std::process::Command::new(installed);
        c.env_remove("NIX_REMOTE");
        c.args(["--store", "local", "--check-validity"]);
        c
    };
    let out = c.arg(&path).output();
    let out = out.map_err(|e| format!("asking whether {} is valid: {e}", path.display()))?;
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && !err.contains("is not valid") {
        let path = path.display();
        return Err(format!("asking whether {path} is valid: {}", err.trim()));
    }
    Ok(out.status.success())
}

fn same_contents(a: &Path, b: &Path) -> bool {
    let same =
        || -> std::io::Result<bool> {
            let (ma, mb) = (std::fs::symlink_metadata(a)?, std::fs::symlink_metadata(b)?);
            if ma.file_type() != mb.file_type() {
                return Ok(false);
            }
            if ma.is_symlink() {
                return Ok(std::fs::read_link(a)? == std::fs::read_link(b)?);
            }
            if ma.is_dir() {
                let names = |d| -> std::io::Result<std::collections::BTreeSet<_>> {
                    std::fs::read_dir(d)?.map(|e| Ok(e?.file_name())).collect()
                };
                let all = names(a)?;
                return Ok(
                    all == names(b)? && all.iter().all(|n| same_contents(&a.join(n), &b.join(n)))
                );
            }
            let exec = |m: &std::fs::Metadata| m.permissions().mode() & 0o100 != 0;
            Ok(ma.len() == mb.len()
                && exec(&ma) == exec(&mb)
                && std::fs::read(a)? == std::fs::read(b)?)
        };
    same().unwrap_or(false)
}

/// macOS lets only root rename a directory that it cannot write to.
fn rename(from: &Path, to: &Path) -> Result<(), String> {
    let md = std::fs::symlink_metadata(from).map_err(|e| e.to_string())?;
    let mode = md.permissions().mode();
    if md.is_dir() {
        set_mode(from, mode | 0o200)?;
    }
    std::fs::rename(from, to).map_err(|e| format!("renaming {}: {e}", from.display()))?;
    if md.is_dir() {
        set_mode(to, mode)?;
    }
    Ok(())
}

fn remove_path(p: &Path) -> Result<(), String> {
    let Ok(md) = std::fs::symlink_metadata(p) else {
        return Ok(());
    };
    let removed = if md.is_dir() {
        make_writable(p);
        std::fs::remove_dir_all(p)
    } else {
        std::fs::remove_file(p)
    };
    removed.map_err(|e| format!("removing {}: {e}", p.display()))
}

fn load_closure(sys: &System, dir: &Path) -> Result<(), String> {
    let src = dir.join("store");
    let store = sys.path("/nix/store");
    if let Ok(rd) = std::fs::read_dir(&src) {
        for e in rd.flatten() {
            let to = store.join(e.file_name());
            let there = std::fs::symlink_metadata(&to).is_ok();
            if there && (same_contents(&e.path(), &to) || is_valid(sys, &e.file_name())?) {
                continue;
            }
            // Under its own name only once it is whole.
            let mut tmp = std::ffi::OsString::from(".cranix-installer-");
            tmp.push(e.file_name());
            let tmp = store.join(tmp);
            remove_path(&tmp)?;
            let st = std::process::Command::new("cp")
                .arg("-RP")
                .arg(e.path())
                .arg(&tmp)
                .status()
                .map_err(|e| format!("running cp: {e}"))?;
            if !st.success() {
                return Err(format!(
                    "copying {} into the store failed",
                    e.path().display()
                ));
            }
            remove_path(&to)?;
            rename(&tmp, &to)?;
        }
    }
    let reg = ["registration", ".reginfo"]
        .iter()
        .map(|f| dir.join(f))
        .find(|p| p.exists());
    let Some(reg) = reg else { return Ok(()) };
    let input = std::fs::File::open(&reg).map_err(|e| format!("{}: {e}", reg.display()))?;
    let store_arg = store_arg(sys);
    let st = std::process::Command::new(&sys.cranix)
        .arg("--store")
        .arg(store_arg)
        .args(["store", "load-db"])
        .stdin(input)
        .status()
        .map_err(|e| format!("running {}: {e}", sys.cranix.display()))?;
    if !st.success() {
        return Err(format!(
            "registering the closure from {} failed",
            reg.display()
        ));
    }
    Ok(())
}

fn v(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

fn group_add(p: Platform, name: &str, gid: u32) -> Vec<Vec<String>> {
    let gid = gid.to_string();
    match p {
        Platform::Linux => vec![v(&["groupadd", "--system", "--gid", &gid, name])],
        Platform::MacOs => {
            let g = format!("/Groups/{name}");
            vec![
                v(&["dscl", ".", "-create", &g]),
                v(&["dscl", ".", "-create", &g, "PrimaryGroupID", &gid]),
                v(&["dscl", ".", "-create", &g, "RealName", "Nix build group"]),
                v(&["dscl", ".", "-create", &g, "Password", "*"]),
            ]
        }
    }
}

fn group_del(p: Platform, name: &str) -> Vec<String> {
    match p {
        Platform::Linux => v(&["groupdel", name]),
        Platform::MacOs => v(&["dscl", ".", "-delete", &format!("/Groups/{name}")]),
    }
}

fn user_add(p: Platform, name: &str, uid: u32, group: &str, gid: u32) -> Vec<Vec<String>> {
    let uid = uid.to_string();
    match p {
        Platform::Linux => vec![v(&[
            "useradd",
            "--system",
            "--no-create-home",
            "--home-dir",
            "/var/empty",
            "--shell",
            "/sbin/nologin",
            "--comment",
            "Nix build user",
            "--uid",
            &uid,
            "--gid",
            group,
            "--groups",
            group,
            name,
        ])],
        Platform::MacOs => {
            let u = format!("/Users/{name}");
            let gid = gid.to_string();
            vec![
                v(&["dscl", ".", "-create", &u]),
                v(&["dscl", ".", "-create", &u, "UniqueID", &uid]),
                v(&["dscl", ".", "-create", &u, "PrimaryGroupID", &gid]),
                v(&["dscl", ".", "-create", &u, "RealName", "Nix build user"]),
                v(&["dscl", ".", "-create", &u, "NFSHomeDirectory", "/var/empty"]),
                v(&["dscl", ".", "-create", &u, "UserShell", "/sbin/nologin"]),
                v(&["dscl", ".", "-create", &u, "IsHidden", "1"]),
                v(&[
                    "dscl",
                    ".",
                    "-append",
                    &format!("/Groups/{group}"),
                    "GroupMembership",
                    name,
                ]),
            ]
        }
    }
}

fn user_del(p: Platform, name: &str, group: &str) -> Vec<Vec<String>> {
    match p {
        Platform::Linux => vec![v(&["userdel", name])],
        Platform::MacOs => vec![
            v(&[
                "-",
                "dscl",
                ".",
                "-delete",
                &format!("/Groups/{group}"),
                "GroupMembership",
                name,
            ]),
            v(&["dscl", ".", "-delete", &format!("/Users/{name}")]),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_for_users_and_groups() {
        let shown =
            |c: Vec<Vec<String>>| c.iter().map(|c| c.join(" ")).collect::<Vec<_>>().join("\n");
        let (l, m) = (Platform::Linux, Platform::MacOs);
        assert_eq!(
            shown(group_add(l, "nixbld", 30000)),
            "groupadd --system --gid 30000 nixbld"
        );
        let c = shown(group_add(m, "nixbld", 350));
        assert!(
            c.contains("dscl . -create /Groups/nixbld PrimaryGroupID 350"),
            "{c}"
        );
        let c = shown(user_add(l, "nixbld1", 30001, "nixbld", 30000));
        assert!(c.starts_with("useradd --system --no-create-home"), "{c}");
        assert!(
            c.ends_with("--uid 30001 --gid nixbld --groups nixbld nixbld1"),
            "{c}"
        );
        let c = shown(user_add(m, "_nixbld1", 351, "nixbld", 350));
        for part in [
            "-create /Users/_nixbld1 UniqueID 351",
            "-create /Users/_nixbld1 PrimaryGroupID 350",
            "-append /Groups/nixbld GroupMembership _nixbld1",
        ] {
            assert!(c.contains(part), "{c}");
        }
        assert_eq!(group_del(l, "nixbld").join(" "), "groupdel nixbld");
        assert_eq!(
            group_del(m, "nixbld").join(" "),
            "dscl . -delete /Groups/nixbld"
        );
        assert_eq!(shown(user_del(l, "nixbld1", "nixbld")), "userdel nixbld1");
        // The user may be out of the group already.
        let c = shown(user_del(m, "_nixbld1", "nixbld"));
        assert!(c.starts_with("- dscl . -delete /Groups/nixbld"), "{c}");
        assert!(c.ends_with("dscl . -delete /Users/_nixbld1"), "{c}");
    }
}
