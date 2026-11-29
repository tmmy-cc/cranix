//! The Nix expression parser.
#![no_main]

use cranix_eval::parser::Parser;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(src) = std::str::from_utf8(data) else {
        return;
    };
    let src = src.to_string();
    cranix_fuzz::on_big_stack(move || {
        let _ = Parser::new(&src, 0, "/fuzz").parse_file();
    });
});
