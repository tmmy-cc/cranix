#!/bin/sh
# Runs the cgroup tests of cranix-daemon as root in a cgroup of their own,
# where they are not skipped.
#
#   sudo env PATH="$PATH" tests/cgroups.sh TEST_BINARY
set -eu
[ "$(uname)" = Linux ] && [ "$(id -u)" = 0 ] || { echo "cgroups: needs root on Linux" >&2; exit 1; }
[ -x "${1:-}" ] || { echo "cgroups: no test binary '${1:-}'" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
systemd-run --quiet --scope -p Delegate=yes env TMPDIR="$tmp" CRANIX_TEST_CGROUPS=1 "$1"
