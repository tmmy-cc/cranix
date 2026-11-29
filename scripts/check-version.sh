#!/bin/sh
# Checks that a release is consistent: the workspace version in
# Cargo.toml is the newest release in CHANGELOG.md, that entry has a date,
# and, when a tag is given, the tag is `v` and that version.
#
#   scripts/check-version.sh [TAG]
#
# Prints the version on success.

set -eu

cd "$(dirname "$0")/.."

die() { printf 'check-version: %s\n' "$*" >&2; exit 1; }

version=$(sed -n '/^\[workspace\.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
[ -n "$version" ] || die "no version in [workspace.package] of Cargo.toml"

# The first `## [X]` heading other than Unreleased.
entry=$(grep -E '^## \[[^]]+\]' CHANGELOG.md | grep -v '^## \[Unreleased\]' | head -n 1)
[ -n "$entry" ] || die "CHANGELOG.md has no release entry"
logged=$(printf '%s\n' "$entry" | sed 's/^## \[\([^]]*\)\].*/\1/')
[ "$logged" = "$version" ] ||
    die "Cargo.toml has $version, the newest CHANGELOG.md entry is $logged"
printf '%s\n' "$entry" | grep -Eq " - [0-9]{4}-[0-9]{2}-[0-9]{2}\$" ||
    die "the CHANGELOG.md entry for $version has no date: '$entry'"
grep -q "^\[$version\]: " CHANGELOG.md ||
    die "CHANGELOG.md has no link for [$version]"

if [ $# -gt 0 ] && [ -n "$1" ]; then
    [ "$1" = "v$version" ] || die "tag $1 does not match version $version (expected v$version)"
fi

printf '%s\n' "$version"
