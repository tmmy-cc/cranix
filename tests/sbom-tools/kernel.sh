#!/usr/bin/env bash
# Builds the kernel of kernel.nix, of the nixpkgs of examples/nixos, with a
# record of the files that its compilers open, and compares which CVEs are
# dismissed with that record and with the files that the debug information
# names, as Yocto lists them:
#   tests/sbom-tools/kernel.sh STORE OUT-DIR
# Needs Linux, jq and sbom-cve-check in PATH, the cranix in $CRANIX, its
# database with `--cve-list`, and that of sbom-cve-check in
# $SBOM_CVE_CHECK_DATABASES_DIR.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
store=$1 out=$2
cranix=("${CRANIX:-cranix}" --store "local?root=$store" --option substituters https://cache.nixos.org
  --option record-sources true)
mkdir -p "$out"
expr="(import $here/kernel.nix { nixpkgs = (builtins.getFlake \"$(cd "$here/../../examples/nixos" && pwd)\").inputs.nixpkgs; })"

"${cranix[@]}" build --impure --expr "$expr.dev" --no-link --print-out-paths >"$out/dev"
"${cranix[@]}" compiled-sources --impure --expr "$expr" -o "$out/opened.json"
vmlinux=$store$(cat "$out/dev")/vmlinux
# The link is one from the store directory, which is below $store here.
if [ -L "$vmlinux" ] && [[ $(readlink "$vmlinux") = /* ]]; then
  vmlinux=$store$(readlink "$vmlinux")
fi
"${cranix[@]}" compiled-sources --debug-info "$vmlinux" -o "$out/debug-info.json"
# The record with the files of the debug information in place of its own, so
# that only the lists differ.
jq -c --slurpfile d "$out/debug-info.json" \
  '.predicate.compiled = $d[0].predicate.compiled | .predicate.readByOthers = []' "$out/opened.json" >"$out/debug.json"
for kind in opened debug; do
  jq '.predicate.compiled + .predicate.readByOthers | length' "$out/$kind.json" >"$out/$kind-count.json"
done

check() { # NAME [OPTION...]
  "${cranix[@]}" sbom --impure --expr "$expr" --format spdx3 "${@:2}" -o "$out/$1.spdx.json"
  sbom-cve-check --ignore-default-config --config "$here/databases.toml" \
    --disable-auto-updates --sbom-path "$out/$1.spdx.json" \
    --export-type csv --export-path "$out/kernel-$1.csv"
}
check plain
check opened --sources "$out/opened.json"
check debug --sources "$out/debug.json"

"${cranix[@]}" sbom --impure --expr "$expr" -o "$out/sbom.cdx.json"
"${cranix[@]}" vuln-scan "$out/sbom.cdx.json" --sources "$out/opened.json" \
  --report "$out/cranix.json" >"$out/cranix.txt" || [ $? = 2 ]
python3 "$here/compare.py" kernel "$out" | tee "$out/result.md"
