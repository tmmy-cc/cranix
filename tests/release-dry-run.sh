#!/bin/sh
# A local dry run of .github/workflows/release.yml for this machine's
# system: checks the version, builds cranix and the installer bundle,
# makes the SBOMs and provenance with cranix, writes SHA256SUMS, signs it
# with a throwaway minisign key when minisign is installed, lays the
# assets out as a release and runs site/install.sh against them with
# `install --dry-run --root DIR`, which changes nothing. Then it checks that
# install.sh refuses a tampered bundle and a bad signature.
#
#   tests/release-dry-run.sh [DIR]     (default: a temporary directory)
#
# Needs Nix with flakes and a daemon; minisign is optional, e.g.
#   nix shell nixpkgs#minisign -c tests/release-dry-run.sh

set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
work=${1:-$(mktemp -d "${TMPDIR:-/tmp}/cranix-release.XXXXXX")}
mkdir -p "$work"
say() { printf 'release-dry-run: %s\n' "$*" >&2; }
fail() { say "FAIL: $*"; exit 1; }

version=$(scripts/check-version.sh "v$(scripts/check-version.sh)")
system=$(nix eval --impure --raw --expr builtins.currentSystem)
say "cranix $version on $system, in $work"

nix build ".#packages.$system.cranix" -o "$work/cranix"
nix build ".#packages.$system.installer-bundle" -o "$work/bundle"
dist=$work/releases/download/v$version
rm -rf "$dist"
mkdir -p "$dist"
cp "$work/bundle/cranix-$version-$system.tar.xz" "$dist/"
chmod u+w "$dist"/*

cranix=$work/cranix/bin/cranix
"$cranix" --version | grep -qx "cranix $version (compatible with Nix 2\.24\.[0-9]*)" ||
    fail "cranix --version: $("$cranix" --version)"
base=$dist/cranix-$version-$system
pkg=".#packages.$system.cranix"
"$cranix" --store daemon sbom "$pkg" --format cyclonedx -o "$base.cdx.json"
"$cranix" --store daemon sbom "$pkg" --format spdx -o "$base.spdx.json"
"$cranix" --store daemon provenance "$pkg" -o "$base.provenance.json"

if command -v sha256sum > /dev/null 2>&1; then sum='sha256sum'; else sum='shasum -a 256'; fi
# shellcheck disable=SC2086 # $sum is a command and its options
(cd "$dist" && $sum cranix-* > SHA256SUMS)
cat "$dist/SHA256SUMS" >&2

key=
if command -v minisign > /dev/null 2>&1; then
    rm -f "$work/minisign.key" "$work/minisign.pub"
    minisign -G -W -s "$work/minisign.key" -p "$work/minisign.pub" > /dev/null
    minisign -S -s "$work/minisign.key" -m "$dist/SHA256SUMS" -t "cranix $version" < /dev/null > /dev/null
    key=$(tail -n 1 "$work/minisign.pub")
fi
ls -l "$dist" >&2

# A fake root: the installer plans against it and never sees the system.
rm -rf "$work/root"
mkdir -p "$work/root/etc"
run() {
    CRANIX_RELEASE_URL=file://$work/releases CRANIX_VERSION=$version CRANIX_MINISIGN_KEY=$key \
        sh site/install.sh install --dry-run --root "$work/root" < /dev/null > "$work/out" 2>&1
}

run || { cat "$work/out" >&2; fail "install.sh --dry-run"; }
cat "$work/out" >&2
if [ -n "$key" ]; then
    grep -q 'checked the minisign signature' "$work/out" || fail "the signature was not checked"
fi
grep -q 'checked its SHA-256' "$work/out" || fail "the SHA-256 was not checked"

# A bundle that does not match SHA256SUMS.
cp "$base.tar.xz" "$work/good.tar.xz"
printf x >> "$base.tar.xz"
! run || fail "install.sh took a tampered bundle"
grep -q 'does not match its SHA-256' "$work/out" || { cat "$work/out" >&2; fail "tampered bundle: wrong error"; }
mv "$work/good.tar.xz" "$base.tar.xz"

if [ -n "$key" ]; then
    # SHA256SUMS changed after it was signed.
    cp "$dist/SHA256SUMS" "$work/SHA256SUMS"
    echo "0000000000000000000000000000000000000000000000000000000000000000  cranix-x" >> "$dist/SHA256SUMS"
    ! run || fail "install.sh took a SHA256SUMS that does not match its signature"
    grep -q 'minisign signature of SHA256SUMS does not verify' "$work/out" ||
        { cat "$work/out" >&2; fail "bad signature: wrong error"; }
    mv "$work/SHA256SUMS" "$dist/SHA256SUMS"
fi

say "ok: the assets are in $dist"
