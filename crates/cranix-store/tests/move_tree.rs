//! A tree that is moved into the store is the same object as its copy.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use cranix_store::Store;

fn make(dir: &Path) {
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/run"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(dir.join("sub/run"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(dir.join("text"), "text").unwrap();
    symlink("text", dir.join("link")).unwrap();
}

#[test]
fn a_moved_tree_is_sealed_and_verifies() {
    let root = std::env::temp_dir().join(format!("cranix-move-tree-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let store = Store::open_at(&root).unwrap();
    let src = root.join("src");
    make(&src);
    let copy = store.compute_path(&src, "tree", None).unwrap();
    let moved = store.move_hashed(&src, copy.clone()).unwrap();
    assert_eq!(moved, copy.0);
    assert!(!src.exists());
    let real = store.real_path(&moved);
    assert_eq!(Store::nar_hash(&real).unwrap(), (copy.1, copy.2));
    for (file, mode) in [
        ("", 0o555),
        ("sub", 0o555),
        ("sub/run", 0o555),
        ("text", 0o444),
    ] {
        let md = fs::metadata(real.join(file)).unwrap();
        assert_eq!((md.mode() & 0o7777, md.mtime()), (mode, 1), "{file}");
    }

    // A path that is there already leaves the tree alone.
    make(&src);
    let again = store.compute_path(&src, "tree", None).unwrap();
    assert_eq!(store.move_hashed(&src, again).unwrap(), moved);
    assert!(src.join("text").exists());

    // A lone file is copied, as only directories are moved.
    let file = store.compute_path(&src.join("text"), "text", None).unwrap();
    let file = store.move_hashed(&src.join("text"), file).unwrap();
    assert_eq!(fs::read_to_string(store.real_path(&file)).unwrap(), "text");
    cranix_store::fsutil::remove_all(&root).unwrap();
}
