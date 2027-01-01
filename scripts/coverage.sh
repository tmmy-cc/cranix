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
# The processes share a few files, which the runtime merges. With %c they
# count in the files themselves, so that a process that is killed or runs
# another program counts too. On macOS that needs sections of whole pages.
export LLVM_PROFILE_FILE=$PWD/target/coverage-%16m.profraw
if [ "$(uname)" = Linux ]; then
  export LLVM_PROFILE_FILE=$PWD/target/coverage-%c%16m.profraw
  export RUSTFLAGS="${RUSTFLAGS:-} -C llvm-args=-runtime-counter-relocation"
fi
# No script is to reach the daemon of the machine.
unset NIX_REMOTE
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
for t in difftest jsontest flaketest catest profiles profile-defaults git-hashing store-query commands; do
  suite python3 "tests/$t.py"
done
for t in http-cache s3-cache registry-cache upload-while-building nix-db pkcs11 remote-signer log-format remote-builder dropin; do
  suite "tests/$t.sh"
done
suite tests/crash-safety.sh 1
suite tests/gc-while-building.sh 1
# What only root can do, on machines that let us become it. This comes last,
# as the files it counts in then belong to root.
if [ "$(uname)" = Linux ] && sudo -n true 2> /dev/null; then
  # Ubuntu keeps user namespaces from programs without a profile, and the
  # tests above run their builds without a sandbox then.
  userns=kernel.apparmor_restrict_unprivileged_userns
  sudo sysctl -w $userns=0 || true
  suite python3 tests/develop.py
  suite cargo test --release --locked -p cranix --test sandbox
  suite cargo test --release --locked -p cranix-store --lib
  sudo sysctl -w $userns=1 || true
  suite sudo env PATH="$PATH" LLVM_PROFILE_FILE="$LLVM_PROFILE_FILE" tests/root-builds.sh "$CRANIX"
  for t in target/release/deps/cgroups-*[0-9a-f]; do
    suite sudo systemd-run --quiet --scope -p Delegate=yes env PATH="$PATH" \
      LLVM_PROFILE_FILE="$LLVM_PROFILE_FILE" CRANIX_TEST_CGROUPS=1 "$t"
  done
  sudo chown -R "$(id -u)" target
fi

# A process that was killed may leave a file that is of no use.
cargo llvm-cov report --release --failure-mode all --html --output-dir "$dir"
cargo llvm-cov report --release --failure-mode all --json --summary-only --output-path "$dir/summary.json"
