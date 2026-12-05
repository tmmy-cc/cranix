//! The release of Nix whose behaviour cranix follows.

/// The Nix release cranix targets. Every version string cranix prints
/// comes from here: `nix --version` and the other Nix names, the daemon
/// handshake, `builtins.nixVersion`, the REPL banner and the user agent
/// of the downloader.
///
/// Other places carry their own copy because they cannot read Rust:
/// `nixVersion` in `nix/package.nix`, `tests/dropin.sh`,
/// `tests/macos-install.sh` and the installer tests' fake Nix package in
/// `crates/cranix-installer/tests/fake_root.rs`, and the reference
/// release `tests/reference-nix-version`. Two checks in `nix/checks.nix`
/// hold them to this constant: `nix-version` compares `nixVersion` in
/// `nix/package.nix` with `tests/reference-nix-version`, and `compat`
/// greps the `builtins.nixVersion` this binary prints.
pub const NIX_VERSION: &str = "2.35.6";

/// `NIX_VERSION` in the form `nix --version` names it as a compatibility
/// target: the first two components, such as `2.35`.
pub fn nix_version_line() -> &'static str {
    let last = NIX_VERSION.rfind('.').unwrap_or(NIX_VERSION.len());
    &NIX_VERSION[..last]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_is_the_first_two_components() {
        let parts: Vec<&str> = NIX_VERSION.split('.').collect();
        assert!(parts.len() >= 2, "{NIX_VERSION}");
        assert_eq!(
            nix_version_line(),
            parts[..2].join("."),
            "{NIX_VERSION} has no two-component line"
        );
        assert!(NIX_VERSION.starts_with(nix_version_line()));
    }
}
