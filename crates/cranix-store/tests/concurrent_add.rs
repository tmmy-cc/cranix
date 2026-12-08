//! Writers adding the same object at once must not take it away from each
//! other: once an add has returned, the object is there to read.

use std::collections::BTreeSet;
use std::sync::Barrier;

use cranix_store::Store;

#[test]
fn an_added_object_stays_while_others_add_it() {
    let root = std::env::temp_dir().join(format!("cranix-concurrent-add-{}", std::process::id()));
    let store = Store::open_at(&root).expect("opening a temporary store");
    let src = root.join("src");
    std::fs::write(&src, "contents").unwrap();
    const THREADS: usize = 8;
    let barrier = Barrier::new(THREADS);
    std::thread::scope(|s| {
        for _ in 0..THREADS {
            s.spawn(|| {
                for i in 0..100 {
                    // Everyone starts on the same new object at once.
                    barrier.wait();
                    let text = store.add_text(&format!("text-{i}"), b"text", &BTreeSet::new());
                    let read = text.as_ref().map(|p| std::fs::read(store.real_path(p)));
                    let copy = store.add_path(
                        &src,
                        &format!("copy-{i}"),
                        cranix_core::FileIngestion::Recursive,
                        None,
                    );
                    let copied = copy.as_ref().map(|p| std::fs::read(store.real_path(p)));
                    // Collected, not asserted here, so that no thread
                    // leaves the others waiting at the barrier.
                    assert!(matches!(read, Ok(Ok(_))) || record(i, format!("text: {read:?}")));
                    assert!(matches!(copied, Ok(Ok(_))) || record(i, format!("path: {copied:?}")));
                }
            });
        }
    });
    let failures = FAILURES.lock().unwrap();
    assert!(
        failures.is_empty(),
        "{} failures: {:?}",
        failures.len(),
        &failures[..1]
    );
    let _ = std::fs::remove_dir_all(&root);
}

static FAILURES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn record(i: usize, what: String) -> bool {
    FAILURES.lock().unwrap().push(format!("object {i}: {what}"));
    true
}
