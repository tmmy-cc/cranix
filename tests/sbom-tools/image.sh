#!/usr/bin/env bash
# Keeps a release of examples/nixos with its disk image, goes from the image
# back to the release, and measures the documents of the system:
#   tests/sbom-tools/image.sh OUT-DIR
# Needs jq in PATH and the cranix in $CRANIX with its database.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
cranix=("${CRANIX:-cranix}" --store "${CRANIX_STORE:-daemon}")
system=$here/../../examples/nixos#nixosConfigurations.example
mkdir -p "$out"
image=$(nix build "$system.config.system.build.image" --no-link --print-out-paths --print-build-logs)

{
  echo "| Document | Seconds | MB | Components |"
  echo "|---|---:|---:|---:|"
} >"$out/result.md"
measure() { # NAME COUNT [OPTION...]
  local start=$SECONDS
  "${cranix[@]}" sbom "$system" "${@:3}" -o "$out/$1.json"
  echo "| $1 | $((SECONDS - start)) | $(($(stat -c %s "$out/$1.json") / 1000000)) | $(jq "$2" "$out/$1.json") |" >>"$out/result.md"
}
cdx='[.components[] | select(.type != "file")] | length'
spdx='[.["@graph"][] | select(.type == "software_Package")] | length'
bsi=(--profile bsi --creator sbom@example.org)
measure system.cdx "$cdx"
measure system-bsi.cdx "$cdx" "${bsi[@]}"
measure system.spdx "$spdx" --format spdx3
measure system-bsi.spdx "$spdx" --format spdx3 "${bsi[@]}"

# Nobody assessed the findings of this system, and a release needs that.
"${cranix[@]}" vuln-scan "$out/system.cdx.json" --report "$out/scan.json" >/dev/null || [ $? = 2 ]
jq '{ "@context": "https://openvex.dev/ns/v0.2.0", "@id": "https://example.org/vex",
  author: "test", timestamp: "2027-01-01T00:00:00Z", version: 1,
  statements: [.findings[] | {
    vulnerability: { name: .id },
    products: [.components[] | { "@id": .["bom-ref"] }],
    status: "under_investigation"
  }] }' "$out/scan.json" >"$out/open.vex.json"
"${cranix[@]}" key generate-secret --key-name test-1 >"$out/key.sec"
key=$("${cranix[@]}" key convert-secret-to-public <"$out/key.sec")
"${cranix[@]}" --option secret-key-files "$(realpath "$out/key.sec")" \
  cra release "$system" --sign -o "$out/releases" --vex "$out/open.vex.json" \
  --artifact "$system.config.system.build.image" 2>&1 | tee "$out/release.txt"
disk=$(find -L "$image" -name '*.raw*' -type f | head -1)
found=$("${cranix[@]}" cra find "$disk" "$out/releases")
"${cranix[@]}" cra verify "$out"/releases/*/ --public-key "$key" --artifact "$disk" || {
  echo "the image does not verify" >&2
  exit 1
}
rm "$out/key.sec"
kept=$(echo "$out"/releases/*/)
{
  echo
  echo "From the image to its SBOM: \`$(basename "$disk")\` → $(basename "$kept") → $(jq "$cdx" "$kept/sbom.cdx.json") components"
  echo
  echo '```'
  cat "$out/release.txt"
  echo "$found"
  echo '```'
} >>"$out/result.md"
