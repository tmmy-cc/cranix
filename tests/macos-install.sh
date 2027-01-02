#!/bin/sh
# Installs cranix with cranix-installer from its release bundle on a macOS
# host, builds through the daemon as the calling user and uninstalls it
# again, comparing users, groups, volumes, launchd jobs and /etc with the
# state before, and checks that cranix builds as a _nixbld build user.
# `upgrade` installs Nix 2.35.6 with its official installer first, switches
# it to cranix and uninstalls back to Nix. `release` installs the last
# release of cranix first and moves it to this version.
#
#   tests/macos-install.sh install|upgrade|release BUNDLE_DIR
#
# BUNDLE_DIR is the unpacked release bundle (cranix-VERSION-SYSTEM/). The
# script changes the host and needs passwordless sudo, so it runs only on
# a CI runner: the macOS installer job of ci.yml.
set -eu

fail() {
    echo "macos-install: $*" >&2
    exit 1
}

[ $# -eq 2 ] || fail "usage: tests/macos-install.sh install|upgrade|release BUNDLE_DIR"
mode=$1
bundle=$(cd "$2" && pwd)
[ "$(uname -s)" = Darwin ] || fail "runs on macOS only"
[ "${GITHUB_ACTIONS:-}" = true ] || fail "changes the host: runs only on a CI runner"
[ -x "$bundle/install" ] || fail "$bundle/install: not a release bundle"

nix_version=2.35.6
release=0.5.0
release_sha256=d66864d2d9f136c734f9920dc8f8fadc2f215956c5130641e1bce6cf90b34a13
daemon_label=org.nixos.nix-daemon
tmp=$(mktemp -d /tmp/cxmacos.XXXXXX)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT

cat > "$tmp/build.nix" <<'NIX'
{ tag }:
derivation {
  name = "built-${tag}";
  system = builtins.currentSystem;
  builder = "/bin/sh";
  args = [ "-c" "echo built > $out" ];
}
NIX

cat > "$tmp/whoami.nix" <<'NIX'
{ tag }:
derivation {
  name = "whoami-${tag}";
  system = builtins.currentSystem;
  builder = "/bin/sh";
  args = [ "-c" "/usr/bin/id -un > $out" ];
}
NIX

# What an install may change. After uninstall /nix stays an empty mount
# point until the next reboot, so its listing is compared and its
# existence is not.
snapshot() {
    echo "== users"
    dscl . -list /Users UniqueID | sort
    echo "== groups"
    dscl . -list /Groups PrimaryGroupID | sort
    echo "== volumes"
    # Without the lines of the tree, which vary for the same volumes.
    diskutil apfs list | sed -nE 's/^[| ]*(Name:|.*Mount Point:)/\1/p' | sort
    echo "== /nix"
    ls -A /nix 2> /dev/null || true
    echo "== launchd jobs"
    sudo launchctl list | awk 'NR > 1 && $3 ~ /nix/ { print $3 }' | sort
    echo "== /Library/LaunchDaemons"
    ls -A /Library/LaunchDaemons
    sudo find /Library/LaunchDaemons -name '*nix*' -type f -exec shasum -a 256 {} + | sort
    echo "== /etc"
    ls -A /private/etc
    sudo find /private/etc -maxdepth 1 -type f -exec shasum -a 256 {} + | sort
    if [ -d /etc/nix ]; then
        sudo find /etc/nix -type f -exec shasum -a 256 {} + | sort
    fi
}

same_as() {
    snapshot > "$tmp/after"
    if ! diff -u "$1" "$tmp/after"; then
        fail "$2: the system differs from before"
    fi
}

# An interactive zsh of the calling user, which reads the shell hook from
# /etc/zshrc as a new terminal does.
user_sh() {
    zsh -i -c "$1" < /dev/null
}

# Waits until the daemon answers on its socket.
wait_for_daemon() {
    i=0
    probe="NIX_REMOTE=daemon nix-store -q -R \$(readlink -f /nix/var/nix/profiles/default)"
    until user_sh "$probe" > /dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -gt 60 ]; then
            user_sh "$probe" >&2 || true
            sudo launchctl print "system/$daemon_label" >&2 || true
            sudo tail -50 /var/log/nix-daemon.log >&2 || true
            fail "the daemon does not answer after 60 s"
        fi
        sleep 1
    done
}

# Builds through the daemon and prints the output path.
build() {
    out=$(user_sh "NIX_REMOTE=daemon nix-build $tmp/build.nix --argstr tag $1 --no-out-link" | tail -1)
    [ "$(cat "$out")" = built ] || fail "build $1: $out"
    echo "$out"
}

installer() {
    sudo "$bundle/install" "$@"
}

# The daemon started by launchd builds for an untrusted user as one of the
# _nixbld users, and the output belongs to root in a store owned by
# root:nixbld with mode 1775.
check_build_users() {
    sudo launchctl print "system/$daemon_label" | grep -q 'state = running' || fail "launchd does not run the daemon"
    store=$(stat -f '%Su:%Sg %Mp%Lp' /nix/store)
    [ "$store" = "root:nixbld 1775" ] || fail "/nix/store: $store"
    out=$(user_sh "NIX_REMOTE=daemon nix-build $tmp/whoami.nix --argstr tag $1 --no-out-link" | tail -1)
    builder=$(cat "$out")
    case $builder in
        _nixbld[0-9]*) ;;
        *) fail "the build ran as '$builder'" ;;
    esac
    [ "$(stat -f %Su "$out")" = root ] || fail "$out belongs to $(stat -f %Su "$out")"
    echo "built $out as $builder"
}

test_install() {
    snapshot > "$tmp/before"

    echo "== dry run"
    installer install --dry-run > "$tmp/plan"
    grep -q 'create build user _nixbld32' "$tmp/plan" || fail "dry run: $(cat "$tmp/plan")"
    same_as "$tmp/before" "the dry run"

    echo "== install"
    installer install --yes
    diskutil info /nix | grep -q 'Volume Name: *Nix Store' || fail "/nix is not the Nix Store volume"
    dscl . -read /Groups/nixbld > /dev/null
    dscl . -read /Users/_nixbld32 > /dev/null
    sudo launchctl print "system/$daemon_label" > /dev/null
    [ -f /nix/var/cranix/receipt.json ] || fail "no receipt"
    wait_for_daemon
    [ "$(user_sh 'command -v nix')" = /nix/var/nix/profiles/default/bin/nix ] || fail "the shell hook does not put nix on PATH"
    user_sh 'nix --version' | grep -q 'compatible with Nix 2.35' || fail "nix is not cranix"
    build after-install > /dev/null

    echo "== build users"
    check_build_users after-install

    echo "== a second install refuses"
    if installer install --yes 2> /dev/null; then
        fail "a second install succeeded"
    fi

    echo "== uninstall"
    installer uninstall --yes
    if sudo launchctl print "system/$daemon_label" > /dev/null 2>&1; then
        fail "the daemon still runs"
    fi
    same_as "$tmp/before" "uninstall"
}

test_upgrade() {
    echo "== Nix $nix_version"
    curl -fsSL "https://releases.nixos.org/nix/nix-$nix_version/install" -o "$tmp/install-nix"
    sh "$tmp/install-nix" --daemon --yes
    wait_for_daemon
    user_sh 'nix --version' | grep -q "(Nix) $nix_version" || fail "nix is not Nix $nix_version"
    on_nix=$(build on-nix)
    profile=$(readlink /nix/var/nix/profiles/default)
    snapshot > "$tmp/before"

    echo "== upgrade"
    installer upgrade --yes
    wait_for_daemon
    user_sh 'nix --version' | grep -q 'compatible with Nix 2.35' || fail "nix is not cranix"
    build on-cranix > /dev/null
    check_build_users on-cranix
    [ -e "$on_nix" ] || fail "the upgrade lost $on_nix"

    echo "== uninstall"
    installer uninstall --yes
    wait_for_daemon
    user_sh 'nix --version' | grep -q "(Nix) $nix_version" || fail "uninstall did not go back to Nix $nix_version"
    [ "$(readlink /nix/var/nix/profiles/default)" = "$profile" ] || fail "the default profile is not Nix's"
    build back-on-nix > /dev/null
    same_as "$tmp/before" "uninstall"
}

test_release() {
    snapshot > "$tmp/before"

    echo "== cranix $release"
    name=cranix-$release-aarch64-darwin.tar.xz
    curl -fsSL "https://github.com/tmmy-cc/cranix/releases/download/v$release/$name" -o "$tmp/$name"
    echo "$release_sha256  $tmp/$name" | shasum -a 256 -c -
    mkdir "$tmp/release"
    tar -xJf "$tmp/$name" -C "$tmp/release"
    sudo "$tmp/release"/cranix-*/install install --yes
    wait_for_daemon
    cranix=/nix/var/nix/profiles/default/bin/cranix
    $cranix --version | grep -qF "$release" || fail "cranix is not $release: $($cranix --version)"
    old=$(readlink -f /nix/var/nix/profiles/default)
    on_release=$(build on-release)
    sudo ln -s "$on_release" /nix/var/nix/gcroots/kept

    echo "== upgrade"
    installer upgrade --yes
    wait_for_daemon
    new=$(readlink -f /nix/var/nix/profiles/default)
    [ "$new" != "$old" ] || fail "the default profile is still $old"
    build on-this-version > /dev/null
    check_build_users on-this-version
    # The package wraps the program, which then has this name.
    running=$(sudo lsof -a -c .cranix-wrapped -d txt -Fn || true)
    echo "$running" | grep -qF "$new/" || fail "the daemon is not of $new: $running"
    sudo $cranix store gc > /dev/null
    [ "$(cat "$on_release")" = built ] || fail "the upgrade lost $on_release"
    [ -e "$old" ] || fail "the generation of $release is gone"
    sudo $cranix store verify --check-contents --no-trust

    echo "== uninstall"
    installer uninstall --yes
    same_as "$tmp/before" "uninstall"
}

case $mode in
    install) test_install ;;
    upgrade) test_upgrade ;;
    release) test_release ;;
    *) fail "unknown mode '$mode'" ;;
esac
echo "macos-install: $mode passed"
