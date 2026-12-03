//! The daemon side of the worker protocol, serving an untrusted client
//! whose whole byte stream is the input. The store is a scratch store;
//! the operations that build or substitute are refused.
#![no_main]

use std::io::Cursor;
use std::sync::{Arc, OnceLock};

use cranix_daemon::proto::{self, Op};
use cranix_daemon::server::{Daemon, DaemonConfig};
use cranix_store::Store;
use libfuzzer_sys::fuzz_target;

fn daemon() -> &'static Arc<Daemon> {
    static D: OnceLock<Arc<Daemon>> = OnceLock::new();
    D.get_or_init(|| {
        let root = cranix_fuzz::fresh_dir("daemon-server");
        let store = Store::open_at(&root).unwrap();
        let mut config = DaemonConfig::default();
        config.trusted_users.clear();
        config.trust_own_user = false;
        config.build.system = "fuzz-none".into();
        config.refused_ops = vec![
            Op::BuildPaths,
            Op::BuildPathsWithResults,
            Op::BuildDerivation,
            Op::EnsurePath,
            Op::AddPermRoot,
            Op::ImportPaths,
        ];
        Arc::new(Daemon::new(store, config))
    })
}

fuzz_target!(|data: &[u8]| {
    let d = daemon();
    // Most inputs get a valid handshake in front so the fuzzer spends its
    // time on the operations; the rest exercise the handshake itself.
    let mut input = Vec::with_capacity(data.len() + 32);
    if data.first().is_some_and(|b| b & 0x80 == 0) {
        // No features, no CPU affinity, no reserveSpace.
        for n in [proto::WORKER_MAGIC_1, proto::PROTOCOL_VERSION, 0, 0, 0] {
            input.extend_from_slice(&n.to_le_bytes());
        }
        input.extend_from_slice(&data[1..]);
    } else {
        input.extend_from_slice(data);
    }
    let _ = d.serve(
        Box::new(Cursor::new(input)),
        Box::new(std::io::sink()),
        false,
    );
});
