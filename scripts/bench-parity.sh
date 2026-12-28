#!/usr/bin/env bash
# Compares the peak memory and wall time of cranix with Nix, and with Lix
# or any other `nix-instantiate` given, on the workloads that README's
# Profiling section describes. Each tool gets the same expressions, an
# empty configuration and a HOME of its own.
#
#   scripts/bench-parity.sh NIXPKGS [NAME=NIX_INSTANTIATE]...
#
# NIXPKGS is a nixpkgs checkout or store path, for example the one
# flake.lock pins. Without tools, target/release/cranix is compared with the
# `nix-instantiate` on PATH. WORKLOADS selects some of the workloads and RUNS
# is how often each runs (3); the table has the best time and the smallest
# footprint. One more run before them fills the caches of parsed files.
# Build cranix first: nix develop -c cargo build --release
set -uo pipefail

nixpkgs=${1:-}
[ -d "$nixpkgs" ] || {
  echo "usage: $0 NIXPKGS [NAME=NIX_INSTANTIATE]..." >&2
  exit 2
}
shift
tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
if [ $# = 0 ]; then
  set -- "cranix=$PWD/target/release/cranix" "Nix=$(command -v nix-instantiate)"
fi

expression() {
  case $1 in
    hello | python3 | git) echo "(import $nixpkgs {}).$1.drvPath" ;;
    nixos)
      echo "(import $nixpkgs/nixos { system = \"x86_64-linux\"; configuration = {
        fileSystems.\"/\" = { device = \"/dev/sda1\"; fsType = \"ext4\"; };
        boot.loader.grub.enable = false; documentation.enable = false;
        system.stateVersion = \"26.11\"; }; }).config.system.build.toplevel.drvPath"
      ;;
    release.nix)
      echo "builtins.length (builtins.attrNames (import $nixpkgs/pkgs/top-level/release.nix {
        supportedSystems = [ \"x86_64-linux\" ]; }))"
      ;;
    haskellPackages)
      echo "let h = (import $nixpkgs {}).haskellPackages;
        in builtins.length (builtins.filter
          (n: (builtins.tryEval (h.\${n}.drvPath or null)).success) (builtins.attrNames h))"
      ;;
    *) echo "throw \"unknown workload $1\"" ;;
  esac
}

# Runs one workload and prints the seconds and the MiB of its footprint.
measure() { # NAME PROGRAM WORKLOAD
  local home=$tmp/home-$1 cmd=("$2" --eval)
  mkdir -p "$home/etc"
  # cranix is nix-instantiate under that name.
  case ${2##*/} in
    cranix*)
      ln -sf "$(realpath "$2")" "$home/nix-instantiate"
      cmd=("$home/nix-instantiate" --eval)
      ;;
  esac
  env -i HOME="$home" PATH=/usr/bin:/bin NIX_CONF_DIR="$home/etc" NIX_CONFIG="substituters =" \
    NIXPKGS_ALLOW_UNFREE=1 /usr/bin/time -l "${cmd[@]}" --strict --readonly-mode \
    -E "$(expression "$3")" > "$tmp/out" 2> "$tmp/err" || { tail -3 "$tmp/err" >&2; return 1; }
  awk '/ real/ { t = $1 } /peak memory footprint/ { m = $1 / 1048576 } END { print t, m }' "$tmp/err"
}

printf '| Workload | Tool | Peak footprint | Wall time | Result |\n|---|---|---:|---:|---|\n'
for w in ${WORKLOADS:-hello python3 git nixos release.nix haskellPackages}; do
  for tool; do
    name=${tool%%=*}
    measure "$name" "${tool#*=}" "$w" > /dev/null || continue
    result=$(tr -d '\n' < "$tmp/out" | sed 's/.*\/store\///' | cut -c1-40)
    for _ in $(seq "${RUNS:-3}"); do measure "$name" "${tool#*=}" "$w"; done |
      awk -v w="$w" -v n="$name" -v r="$result" '
        NR == 1 || $1 < t { t = $1 } NR == 1 || $2 < m { m = $2 }
        END { printf "| %s | %s | %d MiB | %.2f s | %s |\n", w, n, m, t, r }'
  done
done
