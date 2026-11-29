//! The OCI registry answers the registry cache reads: image manifests,
//! token answers and error bodies.
#![no_main]

use cranix_store::registry;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = registry::manifest_layer(data);
    let _ = registry::token_answer(data);
    let _ = registry::error_message(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = registry::validate_rel(s);
        let _ = registry::place(s, |x| x.to_string());
    }
});
