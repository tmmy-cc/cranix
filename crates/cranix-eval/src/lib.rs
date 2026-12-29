//! The Nix language: parser, scope-resolving compiler and lazy evaluator.

mod access;
pub mod ast;
pub mod astcache;
mod attrs;
mod block;
pub mod builtins;
pub mod compile;
pub mod debug;
pub mod derivation;
pub mod error;
pub mod eval;
pub mod fetch;
pub mod flake;
mod hash;
pub mod parser;
pub(crate) mod place;
pub mod print;
pub mod profiler;
pub mod scope;
mod show;
pub mod stack;
pub mod toml;
pub mod value;
pub mod vm;
pub mod xml;

pub use error::RenderOptions;
pub use eval::{Eval, EvalError, Options, R};
pub use value::Value;
