#!/usr/bin/env bash
# Has the advisories that the tests of `cranix cra advisory` write checked by
# the validator of Secvisogram. Needs npm, and the network for its packages.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
docs=$(mktemp -d)
trap 'rm -rf "$docs"' EXIT
cd "$here/../.."
CRANIX_KEEP_CSAF=$docs cargo test -q -p cranix --test cra advisories_for_users
cd "$here"
npm ci --ignore-scripts --no-audit --no-fund
node check.js "$docs"/*.json
