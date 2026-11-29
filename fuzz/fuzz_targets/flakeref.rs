//! Flake references, URLs and the flake registry format. Path references
//! resolve below an empty scratch directory.
#![no_main]

use cranix_eval::flake::flakeref;
use cranix_fetchers::registry::Registry;
use cranix_fetchers::url;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let root = cranix_fuzz::init();
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let base = root.join("home");
    let base = base.to_str().unwrap();
    let _ = url::parse_url(text);
    let _ = url::percent_decode(text);
    let _ = url::decode_query(text);
    if let Ok((r, _frag)) = flakeref::parse_with_fragment(text, Some(base), true, true) {
        let s = r.to_string();
        let _ = r.to_attrs();
        // A printed reference parses again.
        flakeref::parse(&s, Some(base), true, true)
            .unwrap_or_else(|e| panic!("'{s}' (from '{text}') does not parse: {e}"));
    }
    if text.trim_start().starts_with('{') {
        let reg = Registry::parse(text, "fuzz-registry.json");
        let _ = reg.to_json_string();
    }
});
