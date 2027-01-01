#!/bin/sh
# Runs builds, substitutions, imports, copies and collections on a file
# system that has too little room for them, by the client and through the
# daemon. Each has to end with an error that names the reason and leave a
# valid store, and has to succeed once there is room.
#
#   tests/disk-full.sh [ROUNDS]  (from the repository root)
#
# Every round leaves a different amount of space; DISK_SEED fixes them.
# Linux mounts a tmpfs, in a user namespace or else with sudo, and macOS a
# disk image. Builders run outside the sandbox.
set -eu

tools=$(dirname "$(readlink -f "$(command -v mkdir)")")
rounds=${1:-5}
seed=${DISK_SEED:-$$}

if [ -z "${DISK_FULL_NS:-}" ]; then
  cargo build --release --quiet --bin cranix
  if [ "$(uname)" = Linux ] && unshare -rm true 2> /dev/null; then
    DISK_FULL_NS=1 exec unshare -rm "$0" "$@"
  fi
fi
cranix=${CARGO_TARGET_DIR:-$PWD/target}/release/cranix
tmp=$(cd "$(mktemp -d /tmp/df.XXXX)" && pwd -P)
disk=$tmp/disk
mkdir "$disk"
daemon=
if [ "$(uname)" = Darwin ]; then
  hdiutil create -quiet -size 64m -fs APFS -volname cranix-full "$tmp/disk.dmg"
  hdiutil attach -quiet -nobrowse -mountpoint "$disk" "$tmp/disk.dmg"
  detach() { hdiutil detach -quiet -force "$disk"; }
elif [ -n "${DISK_FULL_NS:-}" ]; then
  mount -t tmpfs -o size=64m tmpfs "$disk"
  detach() { umount -l "$disk"; }
else
  sudo mount -t tmpfs -o "size=64m,uid=$(id -u),mode=0755" tmpfs "$disk"
  detach() { sudo umount -l "$disk"; }
fi
cleanup() {
  [ -z "$daemon" ] || kill -9 "$daemon" 2> /dev/null || true
  detach || true
  chmod -R u+w "$tmp" 2> /dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
export XDG_DATA_HOME="$tmp/data" XDG_CONFIG_HOME="$tmp/config" XDG_CACHE_HOME="$tmp/cache"
export NIX_CONF_DIR="$tmp/no-conf" NIX_USER_CONF_FILES=
s=$disk/s
cache=$tmp/bincache

fail() { echo "disk full: $* (seed $seed)" >&2; [ -f "$tmp/daemon.log" ] && tail -20 "$tmp/daemon.log" >&2; exit 1; }
mkdir "$tmp/bin"
ln -s "$cranix" "$tmp/bin/nix-store"
cx() { "$cranix" --store "$s" --option substituters "" --option sandbox false "$@"; }
via() {
  case $side in
    local) cx "$@" ;;
    daemon) "$cranix" --store "unix://$tmp/d.sock?store=$s/store" --option substituters "" --option sandbox false "$@" ;;
  esac
}

start_daemon() {
  rm -f "$tmp/d.sock"
  "$cranix" --store "$s" --option substituters "" --option sandbox false daemon --socket "$tmp/d.sock" >> "$tmp/daemon.log" 2>&1 &
  daemon=$!
  tries=0
  while [ ! -S "$tmp/d.sock" ]; do
    [ $tries -lt 200 ] || fail "the daemon did not start"
    sleep 0.05
    tries=$((tries + 1))
  done
}

n=0
# The random number $n below $1.
random() {
  awk -v s="$seed" -v n="$n" -v m="$1" 'BEGIN { srand(s * 7919 + n); printf "%d", rand() * m }'
}

# Leaves about $1 KiB of the disk.
fill() {
  room=$(df -k "$disk" | awk 'END { print $4 }')
  take=$((room - $1))
  [ $take -le 0 ] || dd if=/dev/zero of="$disk/ballast" bs=1024 count=$take 2> /dev/null || true
}

expression() {
  cat > "$tmp/x.nix" <<NIX
let
  sh = name: script: derivation { inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; PATH = "$tools"; nonce = "$1"; };
  files = "set -e; mkdir \$out; i=0; while [ \$i -lt 40 ]; do echo \$i\$nonce > \$out/f\$i; dd if=/dev/zero of=\$out/z\$i bs=16384 count=4 2>/dev/null; i=\$((i+1)); done";
  a = sh "a" files;
  b = sh "b" "\${files}; echo \${a} > \$out/ref";
in sh "c" "\${files}; echo \${b} > \$out/ref"
NIX
}

check_store() {
  cx store verify --all --check-contents --no-trust > /dev/null 2> "$tmp/verify.err" \
    || fail "store verify after $1: $(cat "$tmp/verify.err")"
  for p in $(cx store ls); do
    [ -e "$p" ] || fail "registered path $p is missing after $1"
  done
  cx store closure $(cx store ls) > /dev/null || fail "broken references after $1"
}

full=0
fitted=0
# Runs one operation with little room, then with enough.
squeeze() {
  op=$1
  need=$2
  shift 2
  n=$((n + 1))
  left=$(random "$need")
  # In the first round nothing fits.
  [ "$round" -gt 1 ] || left=$((left / 20))
  fill "$left"
  rc=0
  "$@" > "$tmp/out" 2>&1 || rc=$?
  if [ $rc = 0 ]; then
    fitted=$((fitted + 1))
  else
    [ $rc -lt 128 ] || fail "$op through $side with $left KiB died with status $rc: $(cat "$tmp/out")"
    grep -qiE 'no space left|disk is full|os error 28|disk i/o error|builder failed' "$tmp/out" \
      || fail "$op through $side with $left KiB does not name the reason: $(cat "$tmp/out")"
    full=$((full + 1))
  fi
  rm -f "$disk/ballast"
  check_store "$op through $side with $left KiB"
  "$@" > "$tmp/out" 2>&1 || fail "$op through $side failed with room: $(cat "$tmp/out")"
  check_store "$op through $side with room"
}

store_command() {
  NIX_STORE_DIR=$s/store NIX_STATE_DIR=$s/var/nix NIX_CONFIG="substituters =" \
    "$tmp/bin/nix-store" "$@"
}
import_archive() {
  to=local
  [ $side = local ] || to="unix://$tmp/d.sock?store=$s/store"
  store_command --store "$to" --import < "$tmp/archive"
}

expression seed
top=$(cx build --no-link --print-out-paths "$tmp/x.nix")
cached=$(cx store closure "$top")
cx copy --to "file://$cache" $cached > /dev/null 2>&1
store_command --store local --export $cached > "$tmp/archive"
cx store gc > /dev/null 2>&1

for side in local daemon; do
  [ $side = local ] || start_daemon
  round=0
  while [ $round -lt "$rounds" ]; do
    round=$((round + 1))
    expression "$side-$round"
    squeeze build 9000 via build --no-link "$tmp/x.nix"
    # A collection has to work where nothing else does.
    fill 0
    via store gc > "$tmp/out" 2>&1 || fail "no collection through $side on a full disk: $(cat "$tmp/out")"
    rm -f "$disk/ballast"
    [ -z "$(cx store ls)" ] || fail "garbage left through $side"
    squeeze substitution 9000 via --option require-sigs false copy --from "file://$cache" $cached
    cx store gc > /dev/null 2>&1
    squeeze import 9000 import_archive
    cx store gc > /dev/null 2>&1
  done
done
[ $full -gt 0 ] || fail "nothing ran out of space"
echo "disk full: $full operations ran out of space, $fitted fitted, the store stayed valid (seed $seed)"
