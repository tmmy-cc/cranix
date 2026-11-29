//! `flake.lock` parsing; an accepted lock file prints back to JSON that
//! parses to the same lock file.
#![no_main]

use cranix_eval::flake::lockfile::LockFile;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    cranix_fuzz::init();
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(l) = LockFile::parse(text, "fuzz.lock") {
        let _ = l.check();
        let _ = l.all_inputs();
        let printed = l.to_string();
        let again = LockFile::parse(&printed, "fuzz.lock").expect("a printed lock file parses");
        assert_eq!(again.to_string(), printed);
    }
});
