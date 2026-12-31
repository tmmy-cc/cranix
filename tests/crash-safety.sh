#!/bin/sh
# Kills the client or the daemon with SIGKILL at random points while they
# build, substitute from a file:// cache, copy to one and collect garbage,
# then checks the store: every registered path is complete and hashes as
# recorded, nothing left behind blocks the next operation, and the
# operation succeeds when it is run again.
#
#   tests/crash-safety.sh [ITERATIONS]  (from the repository root)
#
# ITERATIONS (or CRASH_ITERATIONS) is the number of kills per operation and
# side, 10 by default. CRASH_SEED fixes the random fractions of the time that
# each operation takes, which adapts to the machine.
# Builders run outside the sandbox, which on Linux has no /bin/sh.
set -eu

# mkdir, dd and sleep for the builders, from /bin or, on NixOS, coreutils.
tools=$(dirname "$(readlink -f "$(command -v mkdir)")")

iterations=${1:-${CRASH_ITERATIONS:-10}}
seed=${CRASH_SEED:-$$}

cargo build --release --quiet --bin cranix
cranix=${CARGO_TARGET_DIR:-$PWD/target}/release/cranix
# Short, so that the daemon's socket path fits.
tmp=$(cd "$(mktemp -d /tmp/cs.XXXX)" && pwd -P)
daemon=
cleanup() {
  [ -n "$daemon" ] && kill -9 "$daemon" 2> /dev/null
  chmod -R u+w "$tmp" 2> /dev/null
  rm -rf "$tmp"
}
trap cleanup EXIT
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
s=$tmp/s
cache=$tmp/cache
fail() { echo "crash safety: $*" >&2; [ -f "$tmp/daemon.log" ] && tail -20 "$tmp/daemon.log" >&2; exit 1; }

cx() { "$cranix" --store "$s" --option substituters "" --option sandbox false "$@"; }
# These two are for the background: with `exec` the process of the job is
# cranix, where a kill would else end only the shell around it.
cx_job() { exec "$cranix" --store "$s" --option substituters "" --option sandbox false "$@"; }
via() {
  if [ "$side" = local ]; then
    cx_job "$@"
  else
    exec "$cranix" --store "unix://$tmp/d.sock?store=$s/store" --option substituters "" --option sandbox false "$@"
  fi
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

stop_daemon() {
  [ -n "$daemon" ] || return 0
  kill -9 "$daemon" 2> /dev/null || true
  wait "$daemon" 2> /dev/null || true
  daemon=
}

# Runs "$@" and fails when it takes longer than $limit seconds, which is
# how a stale lock shows.
limit=120
bounded() {
  "$@" &
  pid=$!
  (
    left=$limit
    while [ "$left" -gt 0 ] && kill -0 "$pid" 2> /dev/null; do
      sleep 1
      left=$((left - 1))
    done
    kill -9 "$pid" 2> /dev/null
  ) > /dev/null 2>&1 &
  watchdog=$!
  rc=0
  wait "$pid" || rc=$?
  kill "$watchdog" 2> /dev/null || true
  wait "$watchdog" 2> /dev/null || true
  return $rc
}

# Sets `wait` to a random delay in seconds below $1, from the seed and the
# number of the kill. In a subshell the number would not count on.
n=0
delay() {
  n=$((n + 1))
  wait=$(awk -v s="$seed" -v n="$n" -v m="$1" 'BEGIN { srand(s * 7919 + n); rand(); printf "%.3f", rand() * m }')
}

# Each derivation writes many files, slowly enough to be killed in the
# middle; the nonce makes every iteration build new paths.
chain() {
  cat > "$tmp/chain.nix" <<NIX
let
  sh = name: script: derivation { inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; PATH = "$tools"; nonce = "$1"; };
  files = n: "mkdir \$out; i=0; while [ \$i -lt \${toString n} ]; do echo \$i\$nonce > \$out/f\$i; dd if=/dev/zero of=\$out/z\$i bs=4096 count=4 2>/dev/null; i=\$((i+1)); done";
  a = sh "a" (files 150);
  b = sh "b" "\${files 150}; echo \${a} > \$out/ref";
  c = sh "c" "\${files 150}; echo \${b} > \$out/ref";
in sh "d" "\${files 50}; echo \${c} > \$out/ref"
NIX
}

check_store() {
  bounded cx_job store verify --all --check-contents --no-trust > /dev/null 2> "$tmp/verify.err" \
    || fail "store verify after $1: $(cat "$tmp/verify.err")"
  # A registered path exists, with every path it refers to registered.
  for p in $(cx store ls); do
    [ -e "$p" ] || fail "registered path $p is missing after $1"
  done
  cx store closure $(cx store ls) > /dev/null || fail "broken references after $1"
}

# Runs one operation, kills it after a random delay, then checks the store
# and runs the operation to its end.
crash() {
  op=$1
  shift
  # As the machine is faster or slower, so that most kills hit work.
  eval "max=\$max_$op"
  [ "$side" = daemon ] && start_daemon
  via "$@" > /dev/null 2>&1 &
  client=$!
  delay "$max"
  sleep "$wait"
  # Gone already, or else cranix itself, once the shell has started it.
  tries=0
  while :; do
    running=$(ps -ww -o command= -p "$client" 2> /dev/null || true)
    case $running in
      "$cranix "*)
        hits=$((hits + 1))
        eval "hits_${side}_$op=\$((hits_${side}_$op + 1))"
        max=$(awk -v m="$max" 'BEGIN { printf "%.3f", m * 1.05 }')
        break
        ;;
      '' | *defunct* | '('*)
        max=$(awk -v m="$max" 'BEGIN { printf "%.3f", m * 0.7 + 0.005 }')
        break
        ;;
    esac
    [ $tries -lt 40 ] || fail "the process to kill is '$running'"
    sleep 0.05
    tries=$((tries + 1))
  done
  eval "max_$op=$max"
  # Every other time the daemon goes on without its client for a moment.
  if [ "$side" = daemon ] && [ $((n % 2)) = 0 ]; then
    kill -9 "$client" 2> /dev/null || true
    sleep 0.1
    kill -0 "$daemon" 2> /dev/null || fail "the daemon ended with its client"
  fi
  if [ "$side" = daemon ]; then
    stop_daemon
  fi
  kill -9 "$client" 2> /dev/null || true
  wait "$client" 2> /dev/null || true
  check_store "killing $side $op"
  [ "$side" = daemon ] && start_daemon
  bounded via "$@" > "$tmp/retry.out" 2>&1 || fail "$op through $side failed when retried: $(cat "$tmp/retry.out")"
  stop_daemon
  check_store "retrying $side $op"
  kills=$((kills + 1))
}

# A cache to substitute from, filled from the store under test and then
# collected away again.
chain seed
cx build --no-link "$tmp/chain.nix" > /dev/null
cached=$(cx store ls)
cx copy --to "file://$cache" $cached > /dev/null 2>&1
cx store gc > /dev/null 2>&1

command -v ps > /dev/null || fail "ps is needed"
kills=0
hits=0
for op in build substitution copy gc; do eval "hits_local_$op=0 hits_daemon_$op=0"; done
# Up to how many seconds after its start each operation is killed.
max_build=4 max_substitution=1.5 max_copy=1.5 max_gc=0.2
for side in local daemon; do
  round=0
  while [ "$round" -lt "$iterations" ]; do
    round=$((round + 1))
    echo "crash safety: $side round $round of $iterations"
    chain "$side-$round"
    crash build build --no-link "$tmp/chain.nix"

    crash substitution --option require-sigs false copy --from "file://$cache" $cached

    rm -rf "$tmp/out-cache"
    # The development shell exports `out`, and a path in the
    # environment of a process is a root on Linux.
    built=$(cx build --no-link "$tmp/chain.nix")
    crash copy copy --to "file://$tmp/out-cache" "$built"

    # Garbage: everything just built and substituted is unrooted.
    crash gc store gc
    [ -z "$(cx store ls)" ] || fail "garbage left after gc through $side: $(cx store ls; ls -l "$s/var/nix/temproots"; ps -ax -o pid,ppid,command | grep -F "$tmp" | grep -v grep | cut -c1-150)"
  done
done

# Nothing is left behind once nothing runs: no temporary roots of dead
# processes after a collection, no lock files. The temporary objects of killed
# processes stay for a day, and are counted here.
cx store gc > /dev/null
left=$(find "$s/var/nix/temproots" -type f 2> /dev/null; find "$s/store" -maxdepth 1 \( -name '.*' ! -name .links ! -name '.tmp-*' -o -name '*.lock' \))
[ -z "$left" ] || fail "leftovers: $left"
echo "crash safety: $(find "$s/store" -maxdepth 1 -name '.tmp-*' | wc -l | tr -d ' ') temporary objects of killed processes"
[ "$hits" -gt 0 ] || fail "every client had ended before its kill"
for side in local daemon; do
  for op in build substitution copy gc; do
    eval "of=\$hits_${side}_$op"
    echo "crash safety: $side $op was killed at work $of times"
    [ "$of" -gt 0 ] || [ "$iterations" -lt 10 ] || fail "no kill hit $side $op"
  done
done
echo "crash safety: $kills kills survived, $hits of them of a client at work (seed $seed)"
