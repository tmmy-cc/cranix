//! The JSON, TOML and XML builtins: `fromJSON` and `fromTOML` on the
//! input, and `toJSON` and `toXML` on what they return.
#![no_main]

use std::rc::Rc;

use cranix_eval::{Eval, Options, print, toml, xml};
use cranix_store::Store;
use libfuzzer_sys::fuzz_target;

thread_local! {
    static EV: Rc<Eval> = {
        let root = cranix_fuzz::fresh_dir("formats");
        Eval::new(Store::open_at(&root).unwrap(), Options { search_path: Vec::new(), system: "x86_64-linux".into(), pure: true, trace_verbose: false, experimental_features: Default::default(), resolve_search: None, deprecations: Default::default(), literal_lints: Default::default(), max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH })
    };
}

fuzz_target!(|data: &[u8]| {
    cranix_fuzz::init();
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    EV.with(|ev| {
        let json = print::from_json(text);
        let toml = toml::from_toml(text);
        for v in [json, toml].into_iter().flatten() {
            let mut out = String::new();
            let mut ctx = Default::default();
            if print::to_json(ev, &v, &mut out, &mut ctx).is_ok() {
                let again = match print::from_json(&out) {
                    Ok(v) => v,
                    // fromJSON's nesting bound, below which every value parses.
                    Err(e) if format!("{e:?}").contains("nested deeper than") => continue,
                    Err(e) => panic!("toJSON output {out:?} does not parse: {e:?}"),
                };
                let mut out2 = String::new();
                print::to_json(ev, &again, &mut out2, &mut Default::default()).unwrap();
                assert_eq!(out, out2);
            }
            let _ = xml::to_xml(ev, &v);
        }
    });
});
