#!/usr/bin/env bash
# Has the SBOM of an installable read by cranix, grype and sbom-cve-check, and
# compares what they find:
#   tests/sbom-tools/scan.sh INSTALLABLE OUT-DIR [EXPECTED]
# Needs these tools, syft and jq in PATH, the cranix in $CRANIX, its database in
# the default place and that of sbom-cve-check in $SBOM_CVE_CHECK_DATABASES_DIR.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
target=$1 out=$2 expected=${3:-}
cranix=("${CRANIX:-cranix}" --store "${CRANIX_STORE:-daemon}")
mkdir -p "$out"

check() { # NAME SBOM [OPTION...]
  sbom-cve-check --ignore-default-config --config "$here/databases.toml" \
    --disable-auto-updates --sbom-path "$2" "${@:3}" \
    --export-type csv --export-path "$out/$1.csv" || return
  # Its exports name only components with findings.
  jq -n --argjson n "$(jq '[.["@graph"][]? | select(.type == "build_Build")] | length' "$2")" \
    '{builds: $n}' >"$out/$1.json"
}

"${cranix[@]}" sbom "$target" -o "$out/sbom.cdx.json"
"${cranix[@]}" sbom "$target" --format spdx -o "$out/sbom.spdx.json"
"${cranix[@]}" sbom "$target" --format spdx3 -o "$out/sbom3.spdx.json"
"${cranix[@]}" vuln-scan "$out/sbom.cdx.json" --report "$out/cranix.json" >"$out/cranix.txt" ||
  [ $? = 2 ]

for kind in cdx spdx spdx3; do
  case $kind in
  cdx) doc=$out/sbom.cdx.json ;;
  spdx) doc=$out/sbom.spdx.json ;;
  spdx3) doc=$out/sbom3.spdx.json ;;
  esac
  # A tool that refuses a format is a result as well.
  syft convert "$doc" -o syft-json="$out/syft-$kind.json" || rm -f "$out/syft-$kind.json"
  grype "sbom:$doc" -o json --file "$out/grype-$kind.json" || rm -f "$out/grype-$kind.json"
done
# It reads SPDX 3, and SPDX 2 only as Yocto writes it.
check check-spdx3 "$out/sbom3.spdx.json"

python3 "$here/compare.py" findings "$out" ${expected:+--expect "$expected"} | tee "$out/result.md"
[ -n "$expected" ] || exit 0

# A statement in the form that `cranix vuln-scan --write-vex` gives it, about a
# CVE that all of them find.
cve=$(jq -r '.["sbom-cve-check, spdx3"].cves[0]' "$expected")
jq --arg cve "$cve" '
  (.findings | map(select(.id == $cve or (.aliases | index($cve))))[0].components[0]) as $c
  | { "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex",
      author: "test", timestamp: "2027-01-01T00:00:00Z", version: 1,
      statements: [{
        vulnerability: { name: $cve },
        products: [{ "@id": $c["bom-ref"], identifiers: { purl: $c.purl } }],
        status: "not_affected", justification: "vulnerable_code_not_present"
      }] }' "$out/cranix.json" >"$out/statement.vex.json"
grype "sbom:$out/sbom.cdx.json" --vex "$out/statement.vex.json" -o json --file "$out/grype-vex.json"
check check-vex "$out/sbom3.spdx.json" --add-db openvex-file "$out/statement.vex.json"
python3 "$here/compare.py" vex "$out" | tee -a "$out/result.md"
