//! A full collection removes store entries that no row describes, and
//! keeps registered ones that are alive.

use std::collections::BTreeSet;

use cranix_store::Store;
use cranix_store::gc_roots::GcAction;

#[test]
fn unregistered_entries_are_collected() {
    let root = std::env::temp_dir().join(format!("cranix-gc-unreg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = Store::open_chroot(&root).unwrap();
    let dead = store
        .add_text("dead", b"garbage", &BTreeSet::new())
        .unwrap();
    // A leftover: files in the store that no row describes.
    let stray = store
        .real_dir()
        .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-stray");
    std::fs::create_dir_all(&stray).unwrap();
    std::fs::write(stray.join("f"), vec![0u8; 5000]).unwrap();
    // What Nix may be writing is left alone: lock files and their output.
    let lock = store
        .real_dir()
        .join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-busy.lock");
    std::fs::write(&lock, "").unwrap();
    let busy = store
        .real_dir()
        .join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-busy");
    std::fs::create_dir_all(&busy).unwrap();
    // A dry run changes nothing, and reports the leftover.
    let (dry, _) = store.collect_garbage(true).unwrap();
    assert!(dry.iter().any(|p| p.name() == "stray"));
    assert!(stray.exists());

    let (removed, freed) = store.collect_garbage(false).unwrap();
    let names: Vec<String> = removed.iter().map(|p| p.name().to_string()).collect();
    assert!(names.contains(&"stray".to_string()), "{names:?}");
    assert!(names.contains(&"dead".to_string()));
    assert!(freed >= 5000);
    assert!(!stray.exists());
    assert!(busy.exists() && lock.exists());
    assert!(!store.is_valid(&dead));
    let _ = std::fs::remove_dir_all(&root);
}

/// Deleting a path whatever its roots are leaves the paths in use by
/// builds and clients.
#[test]
fn paths_in_use_stay_whatever_the_roots_are() {
    let root = std::env::temp_dir().join(format!("cranix-gc-use-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let store = Store::open_chroot(&root).unwrap();
    let add = |name: &str| store.add_text(name, b"x", &BTreeSet::new()).unwrap();
    let both = BTreeSet::from([add("kept"), add("used")]);
    for p in &both {
        let link = store.state_dir().join("gcroots").join(p.name());
        std::os::unix::fs::symlink(store.dir.print(p), link).unwrap();
    }
    let used: BTreeSet<_> = both
        .iter()
        .filter(|p| p.name() == "used")
        .cloned()
        .collect();
    let none = BTreeSet::new();
    let delete = |action, paths, used| store.collect_garbage_with(action, paths, used, u64::MAX);
    assert!(delete(GcAction::DeleteSpecific, &both, &none).is_err());
    assert!(delete(GcAction::DeleteDespiteRoots, &both, &used).is_err());
    let kept = both.difference(&used).cloned().collect();
    delete(GcAction::DeleteDespiteRoots, &kept, &used).unwrap();
    assert!(used.iter().all(|p| store.is_valid(p)));
    assert!(!kept.iter().any(|p| store.is_valid(p)));
    let _ = std::fs::remove_dir_all(&root);
}

/// What a killed process left goes, and what one may be writing stays.
#[test]
fn temporary_objects_are_collected() {
    let root = std::env::temp_dir().join(format!("cranix-gc-tmp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let mut store = Store::open_chroot(&root).unwrap();
    // Valid objects may have such names as well.
    let add = |name: &str| {
        let p = store.add_text(name, b"x", &BTreeSet::new()).unwrap();
        let link = store.state_dir().join("gcroots").join(name);
        std::os::unix::fs::symlink(store.dir.print(&p), link).unwrap();
        p
    };
    let (used, valid) = (add("used"), [add("x.chroot"), add("x.drv.chroot")]);
    // A process that is gone, and this one.
    let mut child = std::process::Command::new("true").spawn().unwrap();
    child.wait().unwrap();
    let (gone, me) = (child.id(), std::process::id());
    let (free, used) = ("a".repeat(32), used.hash_part().to_string());
    let make = |name: String| {
        let p = store.real_dir().join(name);
        std::fs::create_dir(&p).unwrap();
        std::fs::write(p.join("f"), vec![0u8; 5000]).unwrap();
        p
    };
    let removed = [
        make(format!(".tmp-{gone}-{free}")),
        make(format!(".tmp-subst-{gone}-{free}")),
        make(format!(".tmp-import-{gone}-0-{free}")),
        make(format!(".tmp-repair-{gone}-{used}")),
        make(format!(".old-{gone}-{used}")),
        make(format!("{free}-x.drv.chroot")),
    ];
    let kept = [
        make(format!(".tmp-subst-{gone}-{used}")),
        make(format!(".tmp-subst-{me}-{free}")),
        make(format!(".tmp-repair-{me}-{used}")),
        make(format!("{used}-used.drv.chroot")),
        make(format!("{free}-x.chroot")),
        make(".tmp-other".into()),
    ];
    let all = || removed.iter().chain(&kept).all(|p| p.exists());
    // They are too new.
    store.collect_garbage(false).unwrap();
    assert!(all());
    store.set_temporary_age(std::time::Duration::ZERO);
    store.collect_garbage(true).unwrap();
    assert!(all());
    let (_, freed) = store.collect_garbage(false).unwrap();
    for p in &removed {
        assert!(!p.exists(), "{}", p.display());
    }
    for p in &kept {
        assert!(p.exists(), "{}", p.display());
    }
    for p in &valid {
        assert!(store.is_valid(p) && store.real_path(p).exists());
    }
    assert!(freed >= 6 * 5000, "{freed}");
    let _ = std::fs::remove_dir_all(&root);
}
