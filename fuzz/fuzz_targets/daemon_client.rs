//! The client side of the worker protocol: the input's first bytes pick
//! the requests, the rest is everything the "daemon" answers.
#![no_main]

use std::collections::BTreeSet;
use std::io::Cursor;
use std::sync::Arc;

use cranix_core::{StoreDir, StorePath};
use cranix_daemon::client::Connection;
use cranix_daemon::proto::DerivedPath;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    cranix_fuzz::init();
    if data.len() < 4 {
        return;
    }
    let (ops, replies) = data.split_at(4);
    let sd = StoreDir::default();
    let Ok(mut c) = Connection::from_streams(
        Box::new(Cursor::new(replies.to_vec())),
        Box::new(std::io::sink()),
        sd,
    ) else {
        return;
    };
    c.log.sink = Some(Arc::new(|_| {}));
    let p = StorePath::from_base_name("00000000000000000000000000000000-fuzz").unwrap();
    let drv = StorePath::from_base_name("00000000000000000000000000000000-fuzz.drv").unwrap();
    let targets = [
        DerivedPath::Opaque(p.clone()),
        DerivedPath::Built {
            drv: drv.clone(),
            outputs: None,
        },
    ];
    for op in ops {
        let ok = match op % 14 {
            0 => c.set_options(&Default::default()).is_ok(),
            1 => c.is_valid_path(&p).is_ok(),
            2 => c.query_valid_paths(&[p.clone()].into()).is_ok(),
            3 => c.query_path_info(&p).is_ok(),
            4 => c.query_referrers(&p).is_ok(),
            5 => c.query_derivation_output_map(&drv).is_ok(),
            6 => c.query_missing(&targets).is_ok(),
            7 => c.find_roots().is_ok(),
            8 => c.collect_garbage(1, &BTreeSet::new(), 0).is_ok(),
            9 => c.build_paths(&targets, 0).is_ok(),
            10 => c.build_paths_with_results(&targets).is_ok(),
            11 => c.nar_from_path(&p, &mut std::io::sink()).is_ok(),
            12 => c.add_temp_root(&p).is_ok(),
            _ => c.ensure_path(&p).is_ok(),
        };
        if !ok {
            break;
        }
    }
});
