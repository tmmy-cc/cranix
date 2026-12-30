#!/bin/sh
# Collects garbage through the daemon and directly, over and over, while
# clients build chains of derivations through the daemon and others build
# without it: no input or output of a running build may go, so every build
# succeeds and reads what its inputs wrote.
#
#   tests/gc-while-building.sh [ROUNDS]  (from the repository root)
#
# ROUNDS (or GC_STRESS_ROUNDS) is the number of rounds of parallel builds,
# 5 by default.
set -eu

# mkdir, dd and sleep for the builders, from /bin or, on NixOS, coreutils.
tools=$(dirname "$(readlink -f "$(command -v mkdir)")")

rounds=${1:-${GC_STRESS_ROUNDS:-5}}
builds=4

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
# Short, so that the daemon's socket path fits.
tmp=$(cd "$(mktemp -d /tmp/gs.XXXX)" && pwd -P)
daemon=
collector=
cleanup() {
  touch "$tmp/stop"
  [ -z "$collector" ] || wait "$collector" 2> /dev/null || true
  [ -z "$daemon" ] || kill -9 "$daemon" 2> /dev/null || true
  chmod -R u+w "$tmp" 2> /dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
s=$tmp/s
fail() { echo "gc while building: $*" >&2; exit 1; }
cx() { "$cranix" --store "$s" --option substituters "" --option sandbox false "$@"; }
dx() { "$cranix" --store "unix://$tmp/d.sock?store=$s/store" --option substituters "" --option sandbox false "$@"; }

cx store ls > /dev/null
"$cranix" --store "$s" --option substituters "" --option sandbox false daemon --socket "$tmp/d.sock" > "$tmp/daemon.log" 2>&1 &
daemon=$!
i=0
while [ ! -S "$tmp/d.sock" ]; do
  [ $i -lt 200 ] || fail "the daemon did not start"
  sleep 0.05
  i=$((i + 1))
done

# Collects until told to stop.
( while [ ! -e "$tmp/stop" ]; do
  for via in dx cx; do $via store gc > /dev/null 2>> "$tmp/gc.err" || echo failed >> "$tmp/gc.failed"; done
done ) &
collector=$!

# Each step reads every file of the step before it, after a pause in
# which the collector runs; a source file added for the build is an input
# too.
r=0
while [ "$r" -lt "$rounds" ]; do
  r=$((r + 1))
  pids=
  b=0
  while [ "$b" -lt "$builds" ]; do
    b=$((b + 1))
    echo "source $r $b" > "$tmp/src-$r-$b"
    cat > "$tmp/chain-$r-$b.nix" <<NIX
let
  sh = name: script: derivation { inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; PATH = "$tools"; };
  step = name: prev: sh name "mkdir \$out; sleep 0.5; i=0; while [ \$i -lt 20 ]; do read l < \${prev}/f\$i || exit 1; echo \$l > \$out/f\$i; i=\$((i+1)); done";
  first = sh "first-$r-$b" "mkdir \$out; read l < \${./src-$r-$b}; i=0; while [ \$i -lt 20 ]; do echo \$l > \$out/f\$i; i=\$((i+1)); done";
in step "s3" (step "s2" (step "s1" first))
NIX
    via=dx
    [ $((b % 2)) = 0 ] || via=cx
    $via build -o "$tmp/result-$r-$b" "$tmp/chain-$r-$b.nix" > "$tmp/out-$r-$b" 2> "$tmp/err-$r-$b" &
    pids="$pids $!"
  done
  b=0
  for p in $pids; do
    b=$((b + 1))
    wait "$p" || fail "build $r/$b failed while collecting: $(cat "$tmp/err-$r-$b")"
    [ "$(cat "$tmp/result-$r-$b/f19")" = "source $r $b" ] || fail "build $r/$b read the wrong input"
  done
done
touch "$tmp/stop"
wait "$collector"
collector=
[ ! -e "$tmp/gc.failed" ] || fail "a collection failed: $(cat "$tmp/gc.err")"
kill "$daemon"
wait "$daemon" 2> /dev/null || true
daemon=
cx store verify --all --check-contents --no-trust
echo "gc while building: $((rounds * builds)) builds survived collection"
