//! Dropping a store releases what it holds: its database handle and the
//! locks on it, so a process that opens many stores does not run out of
//! file descriptors, and others can take the locks it held.

use std::fs::File;

use cranix_store::Store;

/// Whether the exclusive lock of the file `path` can be taken at once,
/// which no open handle on the store's database allows.
fn lock_is_free(path: &std::path::Path) -> bool {
    use std::os::fd::AsRawFd;
    let f = File::options().write(true).open(path).unwrap();
    // SAFETY: flock only reads the descriptor, which `f` keeps open.
    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

#[test]
fn a_dropped_store_lets_go_of_its_locks() {
    let root = std::env::temp_dir().join(format!("cranix-drop-store-{}", std::process::id()));
    let store = Store::open_at(&root).unwrap();
    let big = root.join("var/nix/db/big-lock");
    let gc = root.join("var/gc.lock");
    assert!(!lock_is_free(&big), "an open store holds the database lock");
    drop(store);
    assert!(lock_is_free(&big), "the database lock stays after the drop");
    assert!(
        !gc.exists() || lock_is_free(&gc),
        "the collector lock stays after the drop"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn opening_many_stores_does_not_leak_descriptors() {
    let root = std::env::temp_dir().join(format!("cranix-many-stores-{}", std::process::id()));
    for i in 0..300 {
        drop(Store::open_at(&root.join(i.to_string())).unwrap());
    }
    let open = std::fs::read_dir("/dev/fd").unwrap().count();
    assert!(open < 100, "{open} descriptors are still open");
    let _ = std::fs::remove_dir_all(&root);
}
