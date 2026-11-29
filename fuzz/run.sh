#!/bin/sh
# Runs one fuzz target: fuzz/run.sh TARGET SECONDS [libFuzzer options...]
#
# FUZZ_SANITIZER picks the sanitizer (default: none, since the nixpkgs Rust
# toolchain ships no sanitizer runtimes; CI uses address on rustup nightly).
# With the nixpkgs toolchain, nightly features are unlocked with
# RUSTC_BOOTSTRAP; see docs/fuzzing.md.
set -eu
cd "$(dirname "$0")"
t=$1 secs=$2
shift 2
mkdir -p corpus/"$t" artifacts/"$t"
# The evaluator keeps compiled code and thunk cycles for the life of the
# process on purpose, so leaks are not findings in the targets using it.
case $t in expr_eval | formats | lockfile)
  set -- -detect_leaks=0 "$@"
  export ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0" ;;
esac
exec env RUSTC_BOOTSTRAP=1 cargo fuzz run -s "${FUZZ_SANITIZER:-none}" -O "$t" corpus/"$t" -- \
  -max_total_time="$secs" -timeout=10 -rss_limit_mb=2048 -malloc_limit_mb=1024 -max_len=65536 \
  -artifact_prefix=artifacts/"$t"/ -print_final_stats=1 "$@"
