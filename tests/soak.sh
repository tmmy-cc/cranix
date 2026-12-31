#!/bin/sh
# Soak test: for a set time, several concurrent clients keep a cranix
# daemon busy with builds, profile switches in the way of
# `nixos-rebuild switch` (a generation, now and then a rollback and
# deleting old generations), substitution from a local file:// cache and
# garbage collection. Meanwhile it samples the daemon's RSS, open file
# descriptors and threads. At the end it fails on:
#
#   - a client operation that failed or ran past SOAK_OP_TIMEOUT (a stuck
#     lock or a hang);
#   - RSS or fd growth between the warm-up and the end;
#   - temporary roots left after the clients disconnected, or build
#     directories left behind;
#   - store corruption: `store verify --check-contents`, and Nix's own
#     check when the reference Nix is on PATH.
#
#   tests/soak.sh [SECONDS]            (from the repository root)
#
# Settings (environment):
#   SOAK_SECONDS      run time, default 300; hours by hand
#   SOAK_CLIENTS      concurrent clients, default 4
#   SOAK_OP_TIMEOUT   seconds one operation may take, default 300
#   SOAK_INTERVAL     seconds between samples, default 5
#   SOAK_REPORT       directory for samples.csv, disk.csv, summary.txt and logs
#   CRANIX            the cranix binary (default: build target/release)
#   SOAK_SH           the shell builders run, default /bin/sh
#
# By default it runs its own daemon on a scratch store. SOAK_SYSTEM=1 uses
# the machine's daemon and /nix instead (the NixOS VM variant): then the
# daemon's substituters must include file://$SOAK_CACHE with require-sigs
# off, and SOAK_BUILD_DIR is the daemon's build-dir.
set -eu

duration=${1:-${SOAK_SECONDS:-300}}
clients=${SOAK_CLIENTS:-4}
op_timeout=${SOAK_OP_TIMEOUT:-300}
interval=${SOAK_INTERVAL:-5}
system=${SOAK_SYSTEM:-}
# The store in system mode, for a test that serves it below a root.

if [ -z "${CRANIX:-}" ]; then
  cargo build --release --quiet --bin cranix
  CRANIX=$PWD/target/release/cranix
fi
tmp=$(cd "$(mktemp -d)" && pwd -P)
report=${SOAK_REPORT:-$tmp/report}
mkdir -p "$report" "$tmp/bin" "$tmp/roots" "$tmp/fail"
report=$(cd "$report" && pwd -P)
# Socket paths must be short.
short=/tmp
t=${TMPDIR:-}
[ -n "$t" ] && [ "${#t}" -lt 40 ] && short=$t
sock_dir=$(mktemp -d "$short/soak.XXXXXX")
daemon=
monitor=
watchdog=
cleanup() {
  [ -n "$watchdog" ] && kill "$watchdog" 2> /dev/null || true
  [ -n "$monitor" ] && kill "$monitor" 2> /dev/null || true
  [ -n "$daemon" ] && [ -z "$system" ] && kill "$daemon" 2> /dev/null || true
  chmod -R u+w "$tmp" 2> /dev/null || true
  rm -rf "$tmp" "$sock_dir"
}
trap cleanup EXIT INT TERM

# A hang outside one bounded operation (setup, the daemon itself, the end)
# still ends the run, saying what was running.
limit=$((duration + 2 * op_timeout + 600))
main=$$
(
  # Its sleep goes with it, so nothing keeps the output open afterwards.
  sleep "$limit" &
  trap 'kill $! 2> /dev/null; exit 0' TERM
  wait $!
  {
    echo "soak: still running after ${limit}s; processes:"
    ps -axo pid,ppid,etime,stat,args 2> /dev/null | grep -e '[c]ranix' -e '[n]ix-' | cut -c1-200
    echo "daemon log:"
    tail -30 "$report/daemon.log" 2> /dev/null
  } >&2
  kill -TERM "$main"
) &
watchdog=$!

# The Nix command names over this cranix, so clients speak Nix's protocol
# the way nixos-rebuild and nix-build do.
for n in nix nix-build nix-env nix-store nix-collect-garbage; do
  ln -s "$CRANIX" "$tmp/bin/$n"
done
real_nix=$(command -v nix-store || true)
PATH=$tmp/bin:$PATH

if [ -n "$system" ]; then
  s=/nix
  store=/nix/store
  cache=${SOAK_CACHE:?SOAK_SYSTEM needs SOAK_CACHE}
  build_dir=${SOAK_BUILD_DIR:?SOAK_SYSTEM needs SOAK_BUILD_DIR}
  profiles=/nix/var/nix/profiles/soak
  mkdir -p "$profiles" "$cache" "$build_dir"
  export NIX_REMOTE=daemon CRANIX_STORE=daemon
  # Root opens the system store itself, as Nix does with no store named;
  # its GC falls back to the daemon's.
  direct() { NIX_REMOTE=local CRANIX_STORE= "$CRANIX" "$@"; }
else
  s=$tmp/s
  store=$s/store
  cache=$tmp/cache
  build_dir=$tmp/build
  profiles=$tmp/profiles
  mkdir -p "$profiles" "$build_dir" "$tmp/etc"
  # Nothing of the machine's configuration, its substituters least of all.
  export NIX_CONF_DIR=$tmp/etc XDG_CONFIG_HOME=$tmp/config XDG_DATA_HOME=$tmp/data \
    XDG_STATE_HOME=$tmp/state XDG_CACHE_HOME=$tmp/xdg-cache
  printf 'substituters =\nsandbox = false\n' > "$tmp/etc/nix.conf"
  direct() { "$CRANIX" --store "$s" "$@"; }
  export CRANIX_STORE=$s NIX_REMOTE=$s
fi

cat > "$tmp/build.nix" <<'NIX'
{ tag, deps ? 3 }:
let
  sh = name: script: derivation {
    inherit name;
    system = builtins.currentSystem;
    builder = "@sh@";
    args = [ "-c" script ];
  };
  dep = i: sh "soak-${tag}-dep-${toString i}" "echo ${tag} ${toString i} > $out";
  deps' = builtins.genList dep deps;
in
sh "soak-${tag}" "cat ${toString deps'} > $out; echo ${tag} >> $out"
NIX
cat > "$tmp/sub.nix" <<'NIX'
{ i }:
derivation {
  name = "soak-substituted-${i}";
  system = builtins.currentSystem;
  builder = "@sh@";
  args = [ "-c" "echo substituted ${i} > $out" ];
}
NIX
# SOAK_SH: the builders' shell where there is no /bin/sh (a build sandbox).
sed -i.bak "s|@sh@|${SOAK_SH:-/bin/sh}|" "$tmp/build.nix" "$tmp/sub.nix"

# The cache: outputs built once, copied to file://$cache, then collected,
# so that building them again substitutes.
subs=8
i=0
while [ $i -lt $subs ]; do
  path=$(nix-build "$tmp/sub.nix" --argstr i "$i" --no-out-link 2> "$tmp/prep.err" | tail -1)
  [ -n "$path" ] || {
    echo "soak: building the cache failed:" >&2
    cat "$tmp/prep.err" >&2
    exit 1
  }
  direct --option require-sigs false copy --to "file://$cache" "$path" > /dev/null
  i=$((i + 1))
done
direct store gc > /dev/null 2>&1

if [ -z "$system" ]; then
  printf 'substituters = file://%s\nrequire-sigs = false\n' "$cache" >> "$tmp/etc/nix.conf"
  NIX_CONFIG="build-dir = $build_dir" TMPDIR=$build_dir "$CRANIX" --store "$s" daemon --socket "$sock_dir/d" > "$report/daemon.log" 2>&1 &
  daemon=$!
  i=0
  while [ ! -S "$sock_dir/d" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
  export NIX_REMOTE="unix://$sock_dir/d?store=$store" CRANIX_STORE="unix://$sock_dir/d?store=$store"
else
  daemon=$(systemctl show -P MainPID nix-daemon.service)
  if [ "$daemon" = 0 ]; then
    nix-store -q -R "$CRANIX" > /dev/null 2>&1 || true
    daemon=$(systemctl show -P MainPID nix-daemon.service)
  fi
fi
[ -n "$daemon" ] && [ "$daemon" != 0 ] && kill -0 "$daemon" || {
  echo "soak: no daemon"
  exit 1
}
echo "$daemon" > "$report/daemon.pid"

fds() {
  if [ -d "/proc/$1/fd" ]; then ls "/proc/$1/fd" | wc -l; else lsof -p "$1" 2> /dev/null | tail -n +2 | wc -l; fi
}
threads() {
  if [ -r "/proc/$1/status" ]; then awk '/^Threads:/ { print $2 }' "/proc/$1/status"; else ps -M -p "$1" | tail -n +2 | wc -l; fi
}
temproots() { find "$s/var/nix/temproots" -type f -size +0 2> /dev/null | wc -l; }
builddirs() { find "$build_dir" -mindepth 1 -maxdepth 1 2> /dev/null | wc -l; }
storepaths() { ls "$store" 2> /dev/null | wc -l; }
# Free space of the filesystems the run writes to and what it puts there,
# so that a full disk is named rather than guessed.
avail() { df -Pk "$1" 2> /dev/null | awk 'NR == 2 { print $4 }'; }
kib() { du -sk "$1" 2> /dev/null | awk '{ print $1 }'; }
disk() {
  # elapsed,avail_tmp_kib,avail_build_kib,avail_cache_kib,avail_store_kib,report_kib,tmp_kib,build_kib,cache_kib
  echo "$(($(date +%s) - start)),$(avail "$tmp"),$(avail "$build_dir"),$(avail "$cache"),$(avail "$store"),$(kib "$report"),$(kib "$tmp"),$(kib "$build_dir"),$(kib "$cache")"
}
sample() {
  # elapsed,rss_kib,fds,threads,temproots,builddirs,ops,store_paths
  echo "$(($(date +%s) - start)),$(ps -o rss= -p "$daemon" | tr -d ' '),$(fds "$daemon" | tr -d ' '),$(threads "$daemon" | tr -d ' '),$(temproots | tr -d ' '),$(builddirs | tr -d ' '),$(cat "$tmp"/ops.* 2> /dev/null | wc -l | tr -d ' '),$(storepaths | tr -d ' ')"
}

start=$(date +%s)
deadline=$((start + duration))
echo "elapsed,rss_kib,fds,threads,temproots,builddirs,ops,store_paths" > "$report/samples.csv"
echo "elapsed,avail_tmp_kib,avail_build_kib,avail_cache_kib,avail_store_kib,report_kib,tmp_kib,build_kib,cache_kib" > "$report/disk.csv"
(while :; do
  sample >> "$report/samples.csv"
  disk >> "$report/disk.csv"
  sleep "$interval"
done) &
monitor=$!

# One operation, bounded: a timeout is a hang or a stuck lock.
op() {
  name=$1
  shift
  if timeout "$op_timeout" "$@" > "$tmp/out.$w" 2>&1; then
    echo "$name" >> "$tmp/ops.$w"
  else
    rc=$?
    what=failed
    [ $rc = 124 ] && what="timed out after ${op_timeout}s"
    {
      echo "client $w: $name $what (status $rc): $*"
      tail -20 "$tmp/out.$w"
    } > "$tmp/fail/$w.$n"
    cat "$tmp/fail/$w.$n" >&2
    # Written straight to stderr too: with a full disk the file above is lost.
    echo "client $w: $name $what; disk: $(disk)" >&2
  fi
}

client() {
  w=$1
  n=0
  last=
  while [ "$(date +%s)" -lt $deadline ]; do
    n=$((n + 1))
    case $((n % 6)) in
      0 | 1)
        # A build, every other one kept by an indirect root (`-o`).
        if [ $((n % 2)) = 0 ]; then link="$tmp/roots/w$w-$((n % 5))"; else link=; fi
        op build sh -c "nix-build '$tmp/build.nix' --argstr tag w$w-$n ${link:+-o '$link'} ${link:---no-out-link} | tail -1 > '$tmp/last.$w'"
        last=$(cat "$tmp/last.$w" 2> /dev/null || true)
        ;;
      2)
        # nixos-rebuild switch: a generation; a rollback now and then and
        # old generations deleted.
        p=$profiles/system-$w
        if [ -n "$last" ] && [ -e "$last" ]; then
          # Nothing holds an unlinked build: a collection may have taken it
          # since, and a profile of it is refused.
          op switch sh -c 'nix-env -p "$1" --set "$2" || ! nix-store --check-validity "$2"' sh "$p" "$last"
        fi
        cur=$(readlink "$p" 2> /dev/null | sed 's/.*-\([0-9]*\)-link$/\1/')
        older=$(ls -d "$p"-*-link 2> /dev/null | sed 's/.*-\([0-9]*\)-link$/\1/' | awk -v c="${cur:-0}" '$1 < c' | wc -l)
        if [ $((n % 4)) = 2 ] && [ "$older" -ge 1 ]; then
          op rollback nix-env -p "$p" --rollback
          op delete-generations nix-env -p "$p" --delete-generations +3
        fi
        ;;
      3)
        op substitute nix-build "$tmp/sub.nix" --argstr i "$(((n + w) % subs))" --no-out-link
        ;;
      4)
        op gc nix-collect-garbage
        ;;
      5)
        # A path added and read back through the daemon. Nothing holds it
        # between the two: when a collection took it, it is added again.
        echo "w$w $n $(date +%s)" > "$tmp/add.$w"
        op add sh -c "for i in 1 2 3 4 5 6 7 8; do
            p=\$(nix-store --add '$tmp/add.$w') || exit
            e=\$(nix-store -q -R \"\$p\" 2>&1 > /dev/null) && exit
            case \$e in *' is not valid') ;; *) break ;; esac
          done; echo \"\$e\"; exit 1"
        ;;
    esac
  done
}

w=0
pids=
while [ $w -lt "$clients" ]; do
  client "$w" &
  pids="$pids $!"
  w=$((w + 1))
done
for p in $pids; do wait "$p"; done

# After the clients: the daemon still answers at once (no stuck lock),
# and has dropped what it held for them.
w=final
n=0
op final-gc nix-collect-garbage
op final-build nix-build "$tmp/build.nix" --argstr tag final --no-out-link
sleep "$interval"
sample >> "$report/samples.csv"
disk >> "$report/disk.csv"
kill "$monitor" 2> /dev/null || true
monitor=

failed=0
fail() {
  echo "soak: $*" | tee -a "$report/summary.txt"
  failed=1
}
: > "$report/summary.txt"
ops=$(cat "$tmp"/ops.* | wc -l | tr -d ' ')
nfail=$(find "$tmp/fail" -type f | wc -l | tr -d ' ')
[ "$nfail" = 0 ] || {
  cat "$tmp"/fail/* > "$report/failures.txt"
  fail "$nfail operations failed or hung (failures.txt)"
}

# Trends: the warm-up is the first fifth of the run; the end is the last
# sample, taken with no client connected. The RSS to compare with is the
# highest of the first half: a single sample may come before the daemon
# has filled its caches, while a leak keeps growing in the second half.
awk -F, -v out="$report/trend.txt" '
  NR == 1 { next }
  { n++; t[n] = $1; r[n] = $2; f[n] = $3; th[n] = $4; if ($2 > maxr) maxr = $2; if ($3 > maxf) maxf = $3 }
  END {
    b = int(n / 5); if (b < 1) b = 1
    for (i = 1; i <= int((n + 1) / 2); i++) if (r[i] > wr) wr = r[i]
    printf "samples %d, duration %ds\n", n, t[n] > out
    printf "rss_kib warmup %d end %d max %d\n", wr, r[n], maxr > out
    printf "fds warmup %d end %d max %d\n", f[b], f[n], maxf > out
    printf "threads warmup %d end %d\n", th[b], th[n] > out
    # Least-squares slope of RSS over the run after the warm-up, KiB/hour.
    for (i = b; i <= n; i++) { sx += t[i]; sy += r[i]; sxx += t[i] * t[i]; sxy += t[i] * r[i]; m++ }
    d = m * sxx - sx * sx
    printf "rss_slope_kib_per_hour %d\n", (d > 0 ? (m * sxy - sx * sy) / d * 3600 : 0) > out
  }' "$report/samples.csv"
cat "$report/trend.txt"
set -- $(sed -n 's/^rss_kib warmup \([0-9]*\) end \([0-9]*\).*/\1 \2/p' "$report/trend.txt")
# More than half again and 16 MiB over the warm-up is a leak. The daemon
# settles at 60 to 80 MiB, which a run of minutes may still be climbing to,
# so growth counts from 96 MiB on.
limit=$(($1 * 3 / 2 + 16384))
[ $limit -ge 98304 ] || limit=98304
[ "$2" -le $limit ] || fail "daemon RSS grew from $1 KiB to $2 KiB"
set -- $(sed -n 's/^fds warmup \([0-9]*\) end \([0-9]*\).*/\1 \2/p' "$report/trend.txt")
[ "$2" -le $(($1 + 4)) ] || fail "daemon fds grew from $1 to $2"
set -- $(sed -n 's/^threads warmup \([0-9]*\) end \([0-9]*\).*/\1 \2/p' "$report/trend.txt")
[ "$2" -le $(($1 + 4)) ] || fail "daemon threads grew from $1 to $2"

[ "$(temproots)" = 0 ] || fail "temporary roots left: $(find "$s/var/nix/temproots" -type f -size +0)"
[ "$(builddirs)" = 0 ] || fail "build directories left: $(ls "$build_dir")"
kill -0 "$daemon" 2> /dev/null || fail "the daemon died"

if [ -z "$system" ]; then
  kill "$daemon"
  wait "$daemon" 2> /dev/null || true
  daemon=
fi
# What verification has to reconcile, when it fails: the paths of `$store`
# on disk and those the database records, the recorded fields, and, for a
# few of them, the hash of the path on disk beside the one recorded.
deltas() {
  db=$1
  (cd "$store" && ls -A) | grep -v '^\.' | sort > "$tmp/on-disk" || :
  if command -v sqlite3 > /dev/null; then
    sqlite3 "$db" 'select path from ValidPaths' | sed 's|.*/||' > "$tmp/recorded" ||
      { echo "cannot read $db"; return 0; }
  elif [ -n "$system" ]; then
    # The rows are the daemon's: `--store /nix` would open a chroot store
    # whose var/nix is empty, and compare against nothing.
    "$CRANIX" --store daemon store ls | sed 's|.*/||' > "$tmp/recorded"
  else
    "$CRANIX" --store "$s" store ls | sed 's|.*/||' > "$tmp/recorded"
  fi
  sort -o "$tmp/recorded" "$tmp/recorded"
  echo "on disk but not recorded: $(comm -23 "$tmp/on-disk" "$tmp/recorded" | wc -l | tr -d ' ')"
  comm -23 "$tmp/on-disk" "$tmp/recorded" | head -40
  echo "recorded but not on disk: $(comm -13 "$tmp/on-disk" "$tmp/recorded" | wc -l | tr -d ' ')"
  comm -13 "$tmp/on-disk" "$tmp/recorded" | head -40
  command -v sqlite3 > /dev/null || return 0
  echo "rows of the first paths:"
  sqlite3 "$db" 'select path, hash, narSize, ultimate, deriver from ValidPaths order by path' | head -40
}
direct store verify --check-contents --no-trust > "$report/verify.txt" 2>&1 || {
  fail "store verify --check-contents failed (verify.txt)"
  # The rows go to a second file: appending to verify.txt while it is being
  # read would truncate it ("input file is output file") and lose the report.
  {
    echo "store verify --check-contents said:"
    cat "$report/verify.txt"
    echo "the database rows of the first paths:"
    # In system mode `s` is /nix, a chroot whose var/nix is empty; the rows
    # are the daemon's, so ask it through the store it serves.
    if [ -n "$system" ]; then
      deltas "/nix/var/nix/db/db.sqlite"
    else
      deltas "$s/var/nix/db/db.sqlite"
    fi
    echo "what each command opens:"
    echo "-- direct store info"; direct store info --paths 2>&1 | head -6
    echo "-- daemon store info"; "$CRANIX" --store daemon store info 2>&1 | head -6
    echo "the first failing path, recorded against what is on disk:"
    one=$(sed -n "s/^path '\([^']*\)' \(was modified\|is missing from the store\).*/\1/p" "$report/verify.txt" | head -1)
    if [ -n "$one" ]; then
      echo "path $one"
      stat -c "on disk: mode %a size %s uid %u gid %g mtime %Y" "$one" 2>&1
      echo "-- is it in the daemon's rows?"
      "$CRANIX" --store daemon store ls 2>/dev/null | grep -c "${one##*/}" 2>&1
    fi
  } > "$report/verify-db.txt" 2>&1
}
if [ -n "$real_nix" ] && "$real_nix" --version | grep -qF " $(cat "$(dirname "$0")/reference-nix-version")"; then
  if [ -n "$system" ]; then
    # The system store: root opens it. Nix reads a bare path as a chroot
    # store below it, `/nix/nix/store`, so `local` names the store itself.
    url="--store local"
  else
    url="--store local?store=$store&state=$s/var/nix"
  fi
  # shellcheck disable=SC2086
  NIX_REMOTE= "$real_nix" $url --verify --check-contents >> "$report/verify.txt" 2>&1 ||
    fail "nix-store --verify --check-contents failed (verify.txt)"
fi

{
  echo "duration ${duration}s, $clients clients, $ops operations, $nfail failures"
  for o in build switch rollback delete-generations substitute gc add; do
    printf '  %s %s\n' "$o" "$(cat "$tmp"/ops.* | grep -cx "$o" || true)"
  done
  cat "$report/trend.txt"
} | tee -a "$report/summary.txt"
[ $failed = 0 ] && echo "soak: ok"
exit $failed
