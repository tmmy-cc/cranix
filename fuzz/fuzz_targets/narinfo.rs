//! `.narinfo` and `nix-cache-info` parsing; an accepted narinfo must
//! survive printing and parsing again.
#![no_main]

use cranix_core::{NarInfo, StoreDir};
use cranix_store::binary_cache::CacheInfo;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = CacheInfo::parse(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let sd = StoreDir::default();
    if let Ok(ni) = NarInfo::parse(&sd, text, "fuzz") {
        let printed = ni.to_text(&sd);
        let again = NarInfo::parse(&sd, &printed, "fuzz").expect("a printed narinfo parses");
        assert_eq!(again.to_text(&sd), printed);
        let _ = ni.fingerprint(&sd);
    }
});
