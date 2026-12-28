//! Content addressing primitives shared by the store and the evaluator.

pub mod base32;
pub mod derivation;
pub mod git;
pub mod hash;
pub mod nar;
pub mod narinfo;
pub mod seal;
pub mod signing;
pub mod store_path;
pub mod text;
pub mod units;
pub mod version;
pub mod wire;

pub use derivation::{CaMethod, Derivation, DrvHash, Output, OutputKind};
pub use hash::{Hash, HashAlgo};
pub use narinfo::NarInfo;
pub use store_path::{FileIngestion, StoreDir, StorePath};
pub use version::NIX_VERSION;
