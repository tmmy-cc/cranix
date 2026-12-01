#!/bin/sh
# Installs cranix from its GitHub release:
#
#   curl -sSfL https://cranix.cc/install.sh | sh -s -- install
#
# Downloads the installer bundle for this system, checks the signature of
# the release's SHA256SUMS when cosign (2.6.5 or newer) or minisign is
# installed (and says how to check it by hand when neither is), checks the bundle against
# SHA256SUMS, unpacks it into a temporary directory and runs its
# `install` with this script's arguments (`install`, `upgrade`,
# `uninstall`, `--dry-run`, `--yes`, ...; see docs/install.md). The
# installer changes the system, so it runs as root: through sudo, after
# saying why, when this script isn't root already.
#
#   CRANIX_VERSION      the release to install, e.g. 0.1.0 (default: latest)
#   CRANIX_RELEASE_URL  where releases are (default: the GitHub releases)
#   CRANIX_REQUIRE_SIGNATURE=1  stop unless a signature was checked
#   CRANIX_COSIGN_IDENTITY  the signer cosign accepts (default: the
#                       release workflow on a v* tag; a regular expression)
#   CRANIX_MINISIGN_KEY the minisign public key (default: MINISIGN_KEY below)
#
# Everything is in functions, called on the last line, so a download cut
# short runs nothing.

set -eu

# The release workflow's identity in its cosign certificates.
COSIGN_IDENTITY='^https://github\.com/tmmy-cc/cranix/\.github/workflows/release\.yml@refs/tags/v[0-9]'
COSIGN_ISSUER=https://token.actions.githubusercontent.com
# The public key of the MINISIGN_SECRET_KEY secret, empty until the
# releases are signed with minisign.
MINISIGN_KEY=

say() { printf 'cranix: %s\n' "$*" >&2; }
die() { say "error: $*"; exit 1; }

detect_system() {
    os=$(uname -s)
    arch=$(uname -m)
    case $arch in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) die "unsupported architecture '$arch': there are bundles for x86_64 and aarch64" ;;
    esac
    case $os in
        Linux) os=linux ;;
        Darwin)
            os=darwin
            # Under Rosetta, uname reports x86_64 on an Apple silicon Mac.
            if [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
                arch=aarch64
            fi
            ;;
        *) die "unsupported system '$os': there are bundles for Linux and macOS" ;;
    esac
    echo "$arch-$os"
}

need() {
    command -v "$1" > /dev/null 2>&1 || die "$1 is needed: $2"
}

# fetch URL FILE
fetch() {
    if command -v curl > /dev/null 2>&1; then
        curl --proto "$protos" --tlsv1.2 -sSfL -o "$2" "$1"
    elif command -v wget > /dev/null 2>&1; then
        case $1 in
            file://*) cp "${1#file://}" "$2" ;;
            *) wget -q -O "$2" "$1" ;;
        esac
    else
        die "curl or wget is needed to download cranix"
    fi || die "could not download $1"
}

# try_fetch URL FILE: like fetch, but a missing file is not an error.
try_fetch() {
    if command -v curl > /dev/null 2>&1; then
        curl --proto "$protos" --tlsv1.2 -sSfL -o "$2" "$1" 2> /dev/null
    elif command -v wget > /dev/null 2>&1; then
        case $1 in
            file://*) cp "${1#file://}" "$2" 2> /dev/null ;;
            *) wget -q -O "$2" "$1" ;;
        esac
    else
        false
    fi || { rm -f "$2"; return 1; }
}

# verify DIR URL: checks the signature of DIR/SHA256SUMS with what is
# installed, or says how to.
verify() {
    identity=${CRANIX_COSIGN_IDENTITY:-$COSIGN_IDENTITY}
    mkey=${CRANIX_MINISIGN_KEY:-$MINISIGN_KEY}
    try_fetch "$2/SHA256SUMS.cosign.bundle" "$1/SHA256SUMS.cosign.bundle" || true
    if [ -n "$mkey" ]; then
        try_fetch "$2/SHA256SUMS.minisig" "$1/SHA256SUMS.minisig" || true
    fi
    if [ -f "$1/SHA256SUMS.cosign.bundle" ] && command -v cosign > /dev/null 2>&1; then
        cosign verify-blob --bundle "$1/SHA256SUMS.cosign.bundle" \
            --certificate-identity-regexp "$identity" \
            --certificate-oidc-issuer "$COSIGN_ISSUER" "$1/SHA256SUMS" > /dev/null 2>&1 ||
            die "the cosign signature of SHA256SUMS does not verify: the release was not signed by cranix's release workflow, or cosign is older than 2.6.5"
        say "checked the cosign signature of SHA256SUMS"
        return
    fi
    if [ -f "$1/SHA256SUMS.minisig" ] && command -v minisign > /dev/null 2>&1; then
        minisign -V -q -P "$mkey" -m "$1/SHA256SUMS" -x "$1/SHA256SUMS.minisig" ||
            die "the minisign signature of SHA256SUMS does not verify"
        say "checked the minisign signature of SHA256SUMS"
        return
    fi
    [ "${CRANIX_REQUIRE_SIGNATURE:-}" != 1 ] ||
        die "no signature could be checked: install cosign or minisign, or unset CRANIX_REQUIRE_SIGNATURE"
    if [ -f "$1/SHA256SUMS.cosign.bundle" ] || [ -f "$1/SHA256SUMS.minisig" ]; then
        say "neither cosign nor minisign is installed, so the signature is not checked;"
        say "to check it by hand, download SHA256SUMS and its signature from $2 and run"
        if [ -f "$1/SHA256SUMS.cosign.bundle" ]; then
            say "  cosign verify-blob --bundle SHA256SUMS.cosign.bundle \\"
            say "    --certificate-identity-regexp '$identity' \\"
            say "    --certificate-oidc-issuer $COSIGN_ISSUER SHA256SUMS"
        fi
        if [ -f "$1/SHA256SUMS.minisig" ]; then
            say "  minisign -V -P $mkey -m SHA256SUMS"
        fi
    else
        say "the release has no signature to check"
    fi
}

sha256() {
    if command -v sha256sum > /dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum > /dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        die "sha256sum or shasum is needed to check the download"
    fi
}

main() {
    system=$(detect_system)
    need tar "to unpack the bundle"
    if [ "${system#*-}" = linux ]; then
        need xz "to unpack the bundle (install the xz or xz-utils package)"
    fi

    base=${CRANIX_RELEASE_URL:-https://github.com/tmmy-cc/cranix/releases}
    base=${base%/}
    # Plain HTTP only for a test server on this machine.
    protos='=https,file'
    case $base in
        http://127.0.0.1[:/]* | http://localhost[:/]*) protos=$protos,http ;;
    esac
    if [ -n "${CRANIX_VERSION:-}" ]; then
        url=$base/download/v${CRANIX_VERSION#v}
    else
        url=$base/latest/download
    fi

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/cranix-install.XXXXXX")
    # The bundle's store paths are read-only.
    trap 'chmod -R u+w "$tmp" 2>/dev/null; rm -rf "$tmp"' EXIT
    trap 'exit 130' INT TERM

    fetch "$url/SHA256SUMS" "$tmp/SHA256SUMS"
    verify "$tmp" "$url"
    line=$(grep -E "^[0-9a-f]{64}  cranix-[^ /]+-$system\.tar\.xz\$" "$tmp/SHA256SUMS" | head -n 1)
    [ -n "$line" ] || die "the release at $url has no bundle for $system"
    sum=${line%% *}
    file=${line##* }

    say "downloading $file"
    fetch "$url/$file" "$tmp/$file"
    [ "$(sha256 "$tmp/$file")" = "$sum" ] || die "$file does not match its SHA-256 in SHA256SUMS"
    say "checked its SHA-256"

    mkdir "$tmp/bundle"
    tar -xJf "$tmp/$file" -C "$tmp/bundle"
    install=$tmp/bundle/${file%.tar.xz}/install
    [ -x "$install" ] || die "$file has no ${file%.tar.xz}/install"

    [ $# -gt 0 ] || set -- install
    # The script itself came through stdin; the installer's prompt reads
    # the terminal.
    if [ ! -t 0 ] && (: < /dev/tty) 2> /dev/null; then
        exec < /dev/tty
    fi
    # A dry run, or a run against a fake root (--root), changes nothing
    # on the system.
    as_root=yes
    for a in "$@"; do
        case $a in --dry-run | --root | --root=*) as_root= ;; esac
    done
    if [ -z "$as_root" ] || [ "$(id -u)" -eq 0 ]; then
        "$install" "$@"
    else
        need sudo "the installer runs as root; run this script as root instead"
        say "the installer sets up /nix, build users, a daemon and a shell hook,"
        say "so it runs as root: sudo may ask for your password"
        sudo "$install" "$@"
    fi
}

main "$@"
