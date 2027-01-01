#!/usr/bin/env bash
# Fetches the databases of databases.toml at their commits into
# $SBOM_CVE_CHECK_DATABASES_DIR and indexes them. sbom-cve-check clones
# branches and tags only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$SBOM_CVE_CHECK_DATABASES_DIR

fetch() { # NAME URL
  local rev
  rev=$(sed -n "/^\[databases\.$1\]/,/^\$/s/^git_ref = \"\(.*\)\"/\1/p" "$here/databases.toml")
  git init -q "$dir/$1"
  git -C "$dir/$1" remote add origin "$2" 2>/dev/null || true
  git -C "$dir/$1" fetch -q --depth 1 origin "$rev"
  git -C "$dir/$1" -c advice.detachedHead=false checkout -q "$rev"
}
fetch nvd-fkie https://github.com/fkie-cad/nvd-json-data-feeds.git &
nvd=$!
fetch cvelist https://github.com/CVEProject/cvelistV5.git
wait "$nvd"
sbom-cve-check --ignore-default-config --config "$here/databases.toml" \
  --disable-auto-updates init-databases
