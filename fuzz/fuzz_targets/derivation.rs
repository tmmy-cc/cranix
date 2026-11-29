//! ATerm `.drv` parsing; an accepted derivation prints back to ATerm that
//! parses to the same derivation.
#![no_main]

use cranix_core::{Derivation, StoreDir};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let sd = StoreDir::default();
    if let Ok(d) = Derivation::parse(&sd, "fuzz", text) {
        let printed = d.to_aterm(&sd);
        let again = Derivation::parse(&sd, "fuzz", &printed).expect("a printed derivation parses");
        assert_eq!(again.to_aterm(&sd), printed);
        let _ = d.references();
    }
});
