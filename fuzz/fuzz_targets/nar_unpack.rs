//! NAR unpacking into a scratch directory: whatever the input, nothing
//! may appear outside the destination, unpacked files cannot be larger
//! than the input, and an accepted NAR dumps back to the bytes `copy_nar` reads.
#![no_main]

use std::io::{Cursor, Read};
use std::path::Path;

use cranix_core::nar;
use libfuzzer_sys::fuzz_target;

/// Bytes of regular files below `p`; panics on anything outside `top`.
fn check(top: &Path, p: &Path) -> u64 {
    let md = std::fs::symlink_metadata(p).unwrap();
    assert!(
        p.starts_with(top),
        "{} is outside {}",
        p.display(),
        top.display()
    );
    if md.is_dir() {
        std::fs::read_dir(p)
            .unwrap()
            .map(|e| check(top, &e.unwrap().path()))
            .sum()
    } else {
        md.len()
    }
}

fuzz_target!(|data: &[u8]| {
    let dir = cranix_fuzz::fresh_dir("nar");
    let sentinel = dir.join("sentinel");
    std::fs::create_dir(&sentinel).unwrap();
    let dest = dir.join("out");

    // The skimming parser and the unpacker must agree on validity.
    let mut skimmed = Cursor::new(data);
    let skim = cranix_core::wire::copy_nar(&mut skimmed, &mut std::io::sink()).is_ok();
    let mut cur = Cursor::new(data);
    let res = nar::restore(&mut cur, &dest);

    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        names.iter().all(|n| n == "out" || n == "sentinel"),
        "unpacking created {names:?}"
    );
    assert_eq!(std::fs::read_dir(&sentinel).unwrap().count(), 0);
    if dest.exists() || std::fs::symlink_metadata(&dest).is_ok() {
        let size = check(&dest, &dest);
        assert!(size <= data.len() as u64);
    }
    if res.is_ok() {
        assert!(skim, "restore accepted a NAR that copy_nar rejects");
        // restore reads ahead, copy_nar reads exactly the NAR.
        let used = skimmed.position() as usize;
        let mut again = Vec::new();
        nar::dump(&dest, &mut again).unwrap();
        assert_eq!(again, data[..used], "the NAR does not dump back to itself");
    }
    let mut rest = Vec::new();
    let _ = cur.read_to_end(&mut rest);
    cranix_fuzz::remove_tree(&dir);
});
