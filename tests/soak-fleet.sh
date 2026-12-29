#!/bin/sh
# One node's part of the fleet soak (nix/soak-fleet-vm-test.nix), run as
# root on a NixOS machine whose Nix is cranix. The test driver calls it
# once per step; every operation prints `op NAME SECONDS` so the driver
# can report how long each took.
#
#   tests/soak-fleet.sh build TAG          build TAG on this machine
#   tests/soak-fleet.sh remote TAG         build TAG on the remote builder
#   tests/soak-fleet.sh publish TAG        copy TAG's output to the cache
#   tests/soak-fleet.sh substitute TAG     fetch TAG's output from the cache
#   tests/soak-fleet.sh switch BASE ALT    switch the system between two
#                                          toplevels, as nixos-rebuild does
#   tests/soak-fleet.sh gc                 drop old generations, collect
#   tests/soak-fleet.sh sample             rss_kib fds gc_lock_ms db_lock_ms
#                                          root_kib root_inodes var_kib
#                                          var_inodes
#   tests/soak-fleet.sh disk               KiB and inodes per directory
#                                          of /nix/var, one per line
#   tests/soak-fleet.sh verify             store verify --check-contents
#
# Settings (environment):
#   SOAK_CACHE_HOST   the cache machine, reached over ssh, default cache
#   SOAK_CACHE_DIR    its file:// cache, served over HTTP, default
#                     /var/cache/fleet
set -eu

cache_host=${SOAK_CACHE_HOST:-cache}
cache_dir=${SOAK_CACHE_DIR:-/var/cache/fleet}
state=/var/lib/soak-fleet
system_profile=/nix/var/nix/profiles/system
mkdir -p "$state"

# The derivation every step builds: two dependencies and a top, named after
# TAG, so each TAG is a new build and a TAG another machine published is a
# path this one can only substitute.
expr="$state/build.nix"
[ -e "$expr" ] || cat > "$expr" <<'NIX'
{ tag }:
let
  sh = name: script: derivation {
    inherit name;
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" script ];
  };
  dep = i: sh "fleet-${tag}-dep-${toString i}" "echo ${tag} ${toString i} > $out";
in
sh "fleet-${tag}" "cat ${toString (builtins.genList dep 2)} > $out; echo ${tag} >> $out"
NIX

now_ms() {
    date +%s%3N
}

# Runs one operation and prints its duration; its output goes to stderr so
# the driver logs it with the failure.
timed() {
    name=$1
    shift
    t0=$(now_ms)
    "$@" >&2
    printf 'op %s %s\n' "$name" "$(awk -v ms="$(($(now_ms) - t0))" 'BEGIN { printf "%.3f", ms / 1000 }')"
}

out_path() {
    nix-instantiate --eval --strict --expr "(import $expr { tag = \"$1\"; }).outPath" | tr -d '"'
}

# A build, kept by a GC root until the next gc step of this machine.
build() {
    tag=$1
    shift
    nix-build "$expr" --argstr tag "$tag" -o "$state/root-$tag" "$@"
}

publish() {
    out=$(out_path "$1")
    nix copy --to "ssh-ng://$cache_host" "$out"
    # shellcheck disable=SC2029 # $out and $cache_dir expand on this side
    ssh "$cache_host" "nix copy --to file://$cache_dir $out"
}

# nixos-rebuild switch: a generation of the system profile, then its
# activation; alternates between BASE and ALT.
switch() {
    target=$1
    [ "$(readlink -f "$system_profile")" = "$(readlink -f "$1")" ] && target=$2
    nix-env -p "$system_profile" --set "$target"
    "$system_profile/bin/switch-to-configuration" switch
}

gc() {
    nix-env -p "$system_profile" --delete-generations +3
    rm -f "$state"/root-*
    nix-collect-garbage
}

# Milliseconds spent waiting for Nix's GC lock (held exclusively while a
# collection deletes) and for the database's write lock.
lock_wait_ms() {
    t0=$(now_ms)
    "$@" > /dev/null
    echo $(($(now_ms) - t0))
}

sample() {
    pid=$(systemctl show -P MainPID nix-daemon.service)
    if [ "$pid" != 0 ] && [ -d "/proc/$pid" ]; then
        rss=$(awk '/^VmRSS:/ { print $2 }' "/proc/$pid/status")
        fds=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 | wc -l)
    else
        rss=0
        fds=0
    fi
    gc_ms=$(lock_wait_ms flock -s -w 600 /nix/var/nix/gc.lock true)
    db_ms=$(lock_wait_ms sqlite3 -cmd '.timeout 600000' /nix/var/nix/db/db.sqlite 'BEGIN IMMEDIATE; ROLLBACK;')
    # The disk the store's state, the logs and /tmp share: used KiB and
    # inodes of /, then of /nix/var.
    root=$(df -k --output=used / | tail -n 1 | tr -d ' ')
    root_inodes=$(df --output=iused / | tail -n 1 | tr -d ' ')
    var=$(du -sxk /nix/var | cut -f 1)
    var_inodes=$(du -sx --inodes /nix/var | cut -f 1)
    printf '%s %s %s %s %s %s %s %s\n' "$rss" "$fds" "$gc_ms" "$db_ms" \
        "$root" "$root_inodes" "$var" "$var_inodes"
}

# Where /nix/var's space goes: `PATH KIB INODES` for each directory two
# levels down.
disk() {
    export LC_ALL=C
    du -xk -d 2 /nix/var | sort -k 2 > "$state/du-kib"
    du -x --inodes -d 2 /nix/var | sort -k 2 > "$state/du-inodes"
    join -1 2 -2 2 "$state/du-kib" "$state/du-inodes"
}

case ${1:-} in
    build)
        timed build build "$2"
        ;;
    remote)
        # No local build slot: the build has to go to the builder.
        timed remote build "$2" --max-jobs 0
        ;;
    publish)
        timed publish publish "$2"
        ;;
    substitute)
        # No builders and no local build slot: only the cache can provide it.
        timed substitute build "$2" --max-jobs 0 --builders ''
        ;;
    switch)
        timed switch switch "$2" "$3"
        ;;
    gc)
        timed gc gc
        ;;
    sample)
        sample
        ;;
    disk)
        disk
        ;;
    verify)
        # Root opens /nix directly.
        NIX_REMOTE='' CRANIX_STORE='' cranix store verify --check-contents --no-trust
        ;;
    *)
        echo "usage: $0 build|remote|publish|substitute TAG | switch BASE ALT | gc | sample | disk | verify" >&2
        exit 2
        ;;
esac
