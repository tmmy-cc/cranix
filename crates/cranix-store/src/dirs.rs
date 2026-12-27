//! The directories of the user that Nix keeps its files in: those the
//! `NIX_*_HOME` variables name, else `nix` in the XDG directories.

use std::path::PathBuf;

fn var(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn dir(own: &str, xdg: &str, default: &str) -> PathBuf {
    var(own).unwrap_or_else(|| {
        let base = var(xdg).unwrap_or_else(|| home().join(default));
        base.join("nix")
    })
}

fn home() -> PathBuf {
    var("HOME").unwrap_or_else(|| "/".into())
}

/// Where `nix.conf` and `registry.json` of the user are.
pub fn nix_config() -> PathBuf {
    dir("NIX_CONFIG_HOME", "XDG_CONFIG_HOME", ".config")
}

/// Where the profiles and channels of the user are.
pub fn nix_state() -> PathBuf {
    dir("NIX_STATE_HOME", "XDG_STATE_HOME", ".local/state")
}

/// Where cranix keeps what it can make again: `cranix` in the cache
/// directory. `None` without a home directory.
pub fn cache() -> Option<PathBuf> {
    let base = var("NIX_CACHE_HOME").or_else(|| var("XDG_CACHE_HOME"));
    let base = base.or_else(|| Some(var("HOME")?.join(".cache")))?;
    Some(base.join("cranix"))
}
