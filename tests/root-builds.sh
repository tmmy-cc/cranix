#!/usr/bin/env bash
# Builds that need root, on Linux: as users of the build group, as uids that
# are picked for the build, in cgroups, and with 65536 uids. Makes a group
# and two users for the time it runs, and a store in a temporary directory.
#
#   sudo tests/root-builds.sh [CRANIX]
set -uo pipefail

cranix=$(realpath "${1:-${CRANIX:-target/release/cranix}}")
[ "$(uname)" = Linux ] && [ "$(id -u)" = 0 ] || { echo "root-builds: needs root on Linux" >&2; exit 1; }
# Every check runs, so that one run shows all that is wrong.
failed=0
fail() { echo "root-builds: $*" >&2; failed=1; }

# A cgroup of its own, below which the builds get theirs.
if [ -z "${ROOT_BUILDS_SCOPE:-}" ] && command -v systemd-run > /dev/null; then
  export ROOT_BUILDS_SCOPE=1
  exec systemd-run --quiet --scope -p Delegate=yes "$0" "$cranix"
fi

# Only root may write to the directories above the builds of root.
tmp=$(mktemp -d /var/cxroot.XXXXXX) || exit 1
chmod 755 "$tmp"
daemon=
cleanup() {
  [ -z "$daemon" ] || kill "$daemon" 2> /dev/null || true
  userdel cxbuild1 2> /dev/null || true
  userdel cxbuild2 2> /dev/null || true
  groupdel cxbuild 2> /dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
groupadd --system cxbuild
for n in 1 2; do useradd --system --no-create-home --shell /bin/false -g cxbuild -G cxbuild cxbuild$n; done

mkdir "$tmp/home"
export HOME=$tmp/home NIX_CONF_DIR=$tmp/etc NIX_USER_CONF_FILES='' NIX_REMOTE=''
export NIX_CONFIG="substituters =
experimental-features = nix-command flakes auto-allocate-uids cgroups
build-users-group = cxbuild
sandbox = true
sandbox-paths = /bin /usr /lib /lib64?
extra-system-features = uid-range
"
store="local?store=$tmp/nix/store&real=$tmp/nix/store&state=$tmp/nix/var/nix"
build() {
  local attr=$1; shift
  "$cranix" --store "$store" "$@" build -f "$tmp/b.nix" "$attr" --no-link --print-out-paths
}

cat > "$tmp/b.nix" << 'N'
let
  sh = name: attrs: script: derivation ({
    inherit name;
    system = builtins.currentSystem;
    builder = "/bin/bash";
    PATH = "/usr/bin:/bin";
    args = [ "-c" script ];
  } // attrs);
  # The uid of the builder outside of its user namespace.
  uid = "read inside host count < /proc/self/uid_map; echo $((host + UID - inside)) > $out";
in {
  user = sh "user" { } uid;
  plain = sh "plain" { } "echo; ${uid}";
  chroot = sh "chroot" { } "mkdir $out; echo $UID $$ > $out/ids; cat /proc/self/uid_map > $out/map; ! touch /etc/x /x 2> /dev/null; touch $out/file; chmod 600 $out/file";
  auto = sh "auto" { } "echo; echo; ${uid}";
  failing = sh "failing" { } "echo partial > note; exit 1";
  leftover = sh "leftover" { } "setsid sleep 7771 < /dev/null > /dev/null 2>&1 & read c < /proc/self/cgroup; echo $c > $out";
  range = sh "range" { requiredSystemFeatures = [ "uid-range" ]; } "mkdir $out; id -u > $out/uid; cat /proc/self/uid_map > $out/map; cat /proc/self/cgroup > $out/cgroup; touch $out/other; chown 1000:1000 $out/other";
  rangeFailing = sh "range-failing" { requiredSystemFeatures = [ "uid-range" ]; } "echo partial > note; chown 1000:1000 note; exit 1";
  viaDaemon = sh "via-daemon" { } "echo; echo; echo; ${uid}";
}
N

owners() { find "$@" -printf '%u:%g\n' | sort -u; }
is_build_user() { case $(getent passwd "$1" | cut -d: -f1) in cxbuild[12]) ;; *) fail "the build ran as uid $1" ;; esac; }

out=$(build user) || fail "'user' was not built"
is_build_user "$(cat "$out")"
[ "$(owners "$out")" = root:root ] || fail "$out belongs to $(owners "$out")"
[ "$(stat -c %U:%G:%a "$tmp/nix/store")" = root:cxbuild:1775 ] || fail "the store is $(stat -c %U:%G:%a "$tmp/nix/store")"

out=$(build plain --option sandbox false) || fail "'plain' was not built"
is_build_user "$(cat "$out")"

# The kernel refuses user namespaces in a chroot, such as that of nixos-enter.
mkdir "$tmp/root"
out=$(unshare --mount bash -c 'mount --rbind / "$1" && exec chroot "$@"' - \
  "$tmp/root" "$cranix" --store "$store" build -f "$tmp/b.nix" chroot --no-link --print-out-paths \
  --option sandbox-fallback false) || fail "'chroot' was not built"
read -r uid pid < "$out/ids"
is_build_user "$uid"
[ "$pid" = 1 ] || fail "the builder in a chroot is process $pid"
read -r inside host ids < "$out/map"
[ "$inside $host $ids" = "0 0 4294967295" ] || fail "the build in a chroot has the uids $inside $host $ids"
[ "$(owners "$out")" = root:root ] || fail "$out belongs to $(owners "$out")"

for attr in failing rangeFailing; do
  set -- --option use-cgroups true
  [ $attr = failing ] || set -- "$@" --option auto-allocate-uids true
  ! build $attr "$@" --option keep-failed true 2> "$tmp/err" || fail "'$attr' did not fail"
  kept=$(sed -n 's/.*keeping build directory "\([^"]*\)".*/\1/p' "$tmp/err")
  [ -n "$kept" ] || { fail "no build directory was kept: $(cat "$tmp/err")"; continue; }
  [ "$(owners "$kept")" = root:root ] || fail "$kept belongs to $(owners "$kept")"
  grep -q partial "$kept/note" || fail "$kept lacks its file"
  rm -rf "$kept"
done

out=$(build leftover --option use-cgroups true) || fail "'leftover' was not built"
grep -q nix-build "$out" || fail "the build ran in the cgroup $(cat "$out")"
[ ! -e "/sys/fs/cgroup$(cut -c4- "$out")" ] || fail "the cgroup of the build is still there"
! pgrep -f 'sleep 777[1]' || fail "a process of the build is still there"

auto() { build "$1" --option auto-allocate-uids true --option use-cgroups true; }
start=$("$cranix" config show start-id) count=$("$cranix" config show id-count)
in_range() { [ "$1" -ge "$start" ] && [ "$1" -lt $((start + count)) ] || fail "the build ran as uid $1"; }
out=$(auto auto) || fail "'auto' was not built"
in_range "$(cat "$out")"
out=$(auto range) || fail "'range' was not built"
[ "$(cat "$out/uid")" = 0 ] || fail "the uid is $(cat "$out/uid")"
read -r inside host ids < "$out/map"
[ "$inside $ids" = "0 65536" ] || fail "the uids are $inside $host $ids"
in_range "$host"
[ "$(cat "$out/cgroup")" = 0::/ ] || fail "the cgroup is $(cat "$out/cgroup")"
[ "$(owners "$out")" = root:root ] || fail "$out belongs to $(owners "$out")"
! build range 2> "$tmp/err" --option use-cgroups true --rebuild || fail "'range' was built without auto-allocate-uids"

# A client that is not root gets its builds from the daemon.
"$cranix" --store "$store" daemon --socket "$tmp/sock" 2> "$tmp/daemon.log" &
daemon=$!
for _ in $(seq 100); do [ -S "$tmp/sock" ] && break; sleep 0.1; done
cp "$cranix" "$tmp/cranix"
mkdir "$tmp/client"
chown cxbuild2 "$tmp/client"
out=$(cd "$tmp" && setpriv --reuid cxbuild2 --regid cxbuild --clear-groups env HOME="$tmp/client" \
  "$tmp/cranix" --store "unix://$tmp/sock?store=$tmp/nix/store" build -f "$tmp/b.nix" viaDaemon --no-link --print-out-paths) \
  || fail "the daemon did not build: $(cat "$tmp/daemon.log")"
is_build_user "$(cat "$out")"
[ "$(owners "$out")" = root:root ] || fail "$out belongs to $(owners "$out")"

[ $failed = 0 ] && echo "root-builds: all passed"
