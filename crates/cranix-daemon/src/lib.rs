//! The Nix worker protocol: an `cranix daemon` serving a store to Nix
//! clients, a client for `nix-daemon` (local socket or `ssh-ng://`), and
//! remote builders on top of that client.

pub mod client;
pub mod machines;
pub mod proto;
pub mod remote_build;
pub mod remote_store;
pub mod serve;
pub mod server;
pub use cranix_core::wire;
