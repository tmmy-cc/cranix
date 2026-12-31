#!/bin/sh
# Installs cranix with cranix-installer from its release bundle on a macOS
# host and switches a real nix-darwin configuration with darwin-rebuild,
# which finds cranix under the Nix names in the default profile. Checks
# the switch to a first and a second generation, `darwin-rebuild
# --rollback` back to the first, then uninstalls nix-darwin and cranix and
# compares users, groups, volumes, launchd jobs and /etc with the state
# before.
#
#   tests/darwin-switch.sh BUNDLE_DIR
#
# BUNDLE_DIR is the unpacked release bundle (cranix-VERSION-SYSTEM/). The
# nixpkgs and nix-darwin revisions are the ones flake.lock pins. The
# script changes the host and needs passwordless sudo, so it runs only on
# a CI runner: the nix-darwin job of ci.yml.
set -eu

fail() {
    echo "darwin-switch: $*" >&2
    exit 1
}

[ $# -eq 1 ] || fail "usage: tests/darwin-switch.sh BUNDLE_DIR"
bundle=$(cd "$1" && pwd)
repo=$(cd "$(dirname "$0")/.." && pwd)
[ "$(uname -s)" = Darwin ] || fail "runs on macOS only"
[ "${GITHUB_ACTIONS:-}" = true ] || fail "changes the host: runs only on a CI runner"
[ -x "$bundle/install" ] || fail "$bundle/install: not a release bundle"

daemon_label=org.nixos.nix-daemon
marker=/var/tmp/cranix-darwin-activated
tmp=$(mktemp -d /tmp/cxdarwin.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

case $(uname -m) in
    arm64) system=aarch64-darwin ;;
    x86_64) system=x86_64-darwin ;;
    *) fail "unknown machine $(uname -m)" ;;
esac
nixpkgs_rev=$(jq -r '.nodes.nixpkgs.locked.rev' "$repo/flake.lock")
darwin_rev=$(jq -r '.nodes["nix-darwin"].locked.rev' "$repo/flake.lock")

# The configuration flake. generation.nix is rewritten for each switch.
cfg=$tmp/config
mkdir "$cfg"
cat > "$cfg/flake.nix" <<NIX
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/$nixpkgs_rev";
  inputs.nix-darwin.url = "github:nix-darwin/nix-darwin/$darwin_rev";
  inputs.nix-darwin.inputs.nixpkgs.follows = "nixpkgs";
  outputs = { nix-darwin, ... }: {
    darwinConfigurations.ci = nix-darwin.lib.darwinSystem {
      modules = [ ./configuration.nix ];
    };
  };
}
NIX
cat > "$cfg/configuration.nix" <<NIX
{ pkgs, ... }:
let
  generation = import ./generation.nix;
in
{
  nixpkgs.hostPlatform = "$system";
  system.stateVersion = 6;
  # cranix-installer manages the daemon, nix.conf and the shell hooks.
  nix.enable = false;
  programs.bash.enable = false;
  programs.zsh.enable = false;
  environment.systemPackages = [ pkgs.hello ];
  environment.etc."cranix-darwin-test".text = "generation \${toString generation}\n";
  system.activationScripts.postActivation.text = ''
    echo \${toString generation} > $marker
  '';
}
NIX

# What an install and the nix-darwin switches may change. After uninstall
# /nix stays an empty mount point and /run a synthetic symlink until the
# next reboot, so their listings are compared and their existence is not.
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
    sudo launchctl list | awk 'NR > 1 && $3 ~ /nix|darwin/ { print $3 }' | sort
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

# Checks that generation $1 of the system profile is active and that it
# runs the configuration of generation $2.
check_generation() {
    link=$(readlink /nix/var/nix/profiles/system)
    [ "$link" = "system-$1-link" ] || fail "the system profile is $link, not generation $1"
    sys=$(readlink /nix/var/nix/profiles/system-"$1"-link)
    current=$(readlink /run/current-system)
    [ "$current" = "$sys" ] || fail "/run/current-system is $current, not $sys"
    [ "$(cat /etc/cranix-darwin-test)" = "generation $2" ] || fail "/etc/cranix-darwin-test: $(cat /etc/cranix-darwin-test)"
    [ "$(cat "$marker")" = "$2" ] || fail "$marker: $(cat "$marker")"
    [ "$(/run/current-system/sw/bin/hello)" = "Hello, world!" ] || fail "hello is not in the system path"
}

# Builds the configuration as the calling user and switches to it with
# the darwin-rebuild it contains.
switch() {
    echo "$1" > "$cfg/generation.nix"
    sys=$(user_sh "nix --extra-experimental-features 'nix-command flakes' build -L --no-link --print-out-paths $cfg#darwinConfigurations.ci.system" | tail -1)
    [ -x "$sys/sw/bin/darwin-rebuild" ] || fail "generation $1: no darwin-rebuild in $sys"
    sudo "$sys/sw/bin/darwin-rebuild" switch --flake "$cfg#ci"
}

snapshot > "$tmp/before"
sudo rm -f "$marker"

echo "== install"
sudo "$bundle/install" install --yes
wait_for_daemon
user_sh 'nix --version' | grep -q 'compatible with Nix 2.35' || fail "nix is not cranix"

echo "== switch to generation 1"
switch 1
check_generation 1 1

echo "== switch to generation 2"
switch 2
check_generation 2 2

echo "== rollback"
sudo /run/current-system/sw/bin/darwin-rebuild --rollback
check_generation 1 1

echo "== uninstall nix-darwin"
sudo /run/current-system/sw/bin/darwin-uninstaller < /dev/null
# The uninstaller edits /etc/synthetic.conf with `sed -i -E`, which the
# system's BSD sed reads as the backup suffix -E: the backup is its own.
sudo rm -f /etc/synthetic.conf-E
[ ! -e /etc/cranix-darwin-test ] || fail "/etc/cranix-darwin-test is still there"
[ ! -e /etc/static ] || fail "/etc/static is still there"
sudo rm -f "$marker"

echo "== uninstall cranix"
# The volume has just been written by the switches. Spotlight indexes it when
# it is mounted and can still hold it when the uninstall unmounts it to delete
# the volume; the installer retries that, and this gives it a head start.
sleep 5
sudo mdutil -i off /nix > /dev/null 2>&1 || true
sudo "$bundle/install" uninstall --yes
if sudo launchctl print "system/$daemon_label" > /dev/null 2>&1; then
    fail "the daemon still runs"
fi
snapshot > "$tmp/after"
diff -u "$tmp/before" "$tmp/after" || fail "uninstall: the system differs from before"
echo "darwin-switch: passed"
