#!/usr/bin/env bash
# Measures which lines the tests run: the workspace tests and the scripts of
# tests/ that CI runs with the release binary. Writes an HTML report to
# DIR/html and a summary for each file to DIR/summary.json. Run it in the
# dev shell with the reference Nix first on PATH.
#
#   scripts/coverage.sh DIR
set -euo pipefail

dir=${1:?usage: scripts/coverage.sh DIR}
mkdir -p "$dir"
. <(cargo llvm-cov show-env --sh)
# One profile for the tests and the binary, so that one report covers both;
# it is built for a quick start and not for speed.
export CARGO_PROFILE_RELEASE_LTO=off CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
export CARGO_PROFILE_RELEASE_OPT_LEVEL=1
# The processes share a few files, which the runtime merges.
export LLVM_PROFILE_FILE=$PWD/target/coverage-%16m.profraw
export CRANIX=$PWD/target/release/cranix
cargo llvm-cov clean --workspace

cargo test --release --workspace --locked --no-fail-fast
cargo build --release --locked --bin cranix

# CI runs the scripts as tests of their own. Here one that fails, as for
# want of time, leaves its lines out of the report.
suite() {
  echo "::group::$*"
  "$@" </dev/null || echo "warning: '$*' failed, so the report may lack some of its lines"
  echo "::endgroup::"
}
python3 tests/langtest.py --fetch
suite python3 tests/langtest.py
suite env CRANIX_EVAL=vm python3 tests/langtest.py
for t in difftest jsontest flaketest catest profiles profile-defaults git-hashing store-query develop commands; do
  suite python3 "tests/$t.py"
done
for t in http-cache s3-cache registry-cache upload-while-building nix-db pkcs11 remote-signer log-format dropin; do
  suite "tests/$t.sh"
done

cargo llvm-cov report --release --html --output-dir "$dir"
cargo llvm-cov report --release --json --summary-only --output-path "$dir/summary.json"
