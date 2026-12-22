//! A full collection removes store entries that no row describes, and
//! keeps registered ones that are alive.

use std::collections::BTreeSet;

use cranix_store::Store;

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
