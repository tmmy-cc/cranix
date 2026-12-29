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
