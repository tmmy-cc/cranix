#!/usr/bin/env bash
# Compares cranix's peak memory and wall time with Nix 2.35.6 on the
# workloads of issue #220, using the method README's Profiling section
# describes: peak footprint from /usr/bin/time -l, and the same expression
# given to both tools.
#
#   scripts/bench-parity.sh NIXPKGS [CRANIX] [NIX_INSTANTIATE]
#
# NIXPKGS is a nixpkgs checkout or store path, for example the one
# flake.lock pins. Build cranix first: nix develop -c cargo build --release
set -uo pipefail

nixpkgs=${1:-}
cranix=${2:-target/release/cranix}
nix=${3:-/nix/store/7qzb8sfy3g49fza1qvrsf5gqqhh6bibh-nix-2.35.6/bin/nix-instantiate}

[ -d "${nixpkgs:-}" ] || {
    echo "usage: $0 NIXPKGS [CRANIX] [NIX_INSTANTIATE]" >&2
    echo "NIXPKGS is a nixpkgs checkout, e.g. the one flake.lock pins" >&2
    exit 2
}
[ -x "$cranix" ] || { echo "cranix binary not found: $cranix" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

row() { # label, tool, command...
    local label=$1 tool=$2; shift 2
    /usr/bin/time -l "$@" >"$tmp/out" 2>"$tmp/err"
    local rss wall result
    rss=$(awk '/maximum resident set size/{printf "%d", $1/1048576}' "$tmp/err")
    wall=$(awk '/ real/{printf "%s", $1}' "$tmp/err")
    result=$(tr -d '\n' <"$tmp/out" | cut -c1-30)
    printf '| %-32s | %-6s | %5s MB | %6s s | %s\n' \
        "$label" "$tool" "${rss:-?}" "${wall:-?}" "${result:-<error>}"
}

printf 'nixpkgs: %s\n\n' "$nixpkgs"
printf '| workload | tool | peak | wall | result |\n|---|---|---:|---:|---|\n'

for attr in hello python3 git stdenv; do
    expr="(import $nixpkgs {}).$attr.drvPath"
    row "$attr.drvPath" cranix "$cranix" eval --strict --readonly-mode -E "$expr"
    row "$attr.drvPath" nix "$nix" --eval --strict --readonly-mode -E "$expr"
done

for set in haskellPackages python3Packages; do
    expr="builtins.length (builtins.attrNames (import $nixpkgs {}).$set)"
    row "$set attrNames" cranix "$cranix" eval --strict --readonly-mode -E "$expr"
    row "$set attrNames" nix "$nix" --eval --strict --readonly-mode -E "$expr"
done

expr="builtins.length (builtins.attrNames (import $nixpkgs {}))"
row "all-packages attrNames" cranix "$cranix" eval --strict --readonly-mode -E "$expr"
row "all-packages attrNames" nix "$nix" --eval --strict --readonly-mode -E "$expr"

expr="builtins.isAttrs (import $nixpkgs {}).haskell.packages.ghc96"
row "haskell.packages.ghc96 (force)" cranix "$cranix" eval --strict --readonly-mode -E "$expr"
row "haskell.packages.ghc96 (force)" nix "$nix" --eval --strict --readonly-mode -E "$expr"
