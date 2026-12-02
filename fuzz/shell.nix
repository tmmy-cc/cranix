# The fuzz shell: nixpkgs' Rust with nightly features unlocked, cargo-fuzz
# and a clang to build libFuzzer. Nightly features stay inside this shell.
{
  pkgs ? import <nixpkgs> { },
}:
pkgs.mkShell.override { stdenv = pkgs.clangStdenv; } {
  packages = [
    pkgs.cargo
    pkgs.rustc
    pkgs.cargo-fuzz
    pkgs.python3
  ];
  RUSTC_BOOTSTRAP = "1";
  shellHook = ''
    export CC=clang CXX=clang++
  '';
}
