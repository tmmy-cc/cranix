#!/bin/sh
# Builds through a real remote builder over SSH: with ssh-ng:// and with
# the older ssh:// protocol, checking that the build log is streamed back
# and that the outputs come back with the builder's signatures. Then
# checks that a build falls back to the local machine when its only
# builder cannot be reached.
#
#   CRANIX_TEST_BUILDER='ssh-ng://user@builder.example x86_64-linux /path/to/key' \
#     tests/remote-builder.sh
#
# CRANIX_TEST_BUILDER is one line in the format of /etc/nix/machines (the
# URI may use either protocol; both are tried), or `@FILE` to take the
# first entry of a machines file. The key must be readable by the user
# running the test. Without CRANIX_TEST_BUILDER only the fallback check
# runs. Only small derivations are built on the builder, and nothing is
# deleted there. The builder's name is never printed.
set -eu

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
tmp=$(cd "$(mktemp -d)" && pwd -P)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
# Only this test's settings: no substituters, keys or builders of the machine.
mkdir -p "$tmp/etc"
printf 'substituters =\n' > "$tmp/etc/nix.conf"
export NIX_CONF_DIR=$tmp/etc NIX_USER_CONF_FILES=$tmp/etc/nix.conf
unset NIX_CONFIG CRANIX_CONFIG NIX_REMOTE CRANIX_STORE || true
export NIX_SSHOPTS="${NIX_SSHOPTS:-} -o BatchMode=yes -o ConnectTimeout=10"
fail() { echo "remote builder: $*" >&2; exit 1; }
nonce=$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')

# A derivation that logs a marker and depends on another one, so that an
# input closure has to be copied to the builder.
cat > "$tmp/test.nix" <<'NIX'
{ system, tag }:
let
  sh = name: script: derivation { inherit name system; builder = "/bin/sh"; args = [ "-c" script ]; };
  dep = sh "dep-${tag}" "echo dep > $out";
in sh "top-${tag}" "echo log-marker-${tag} >&2; read x < ${dep}; echo \"$x top\" > $out"
NIX

# Hides the builder's name in anything this test prints.
host=
redact() { if [ -n "$host" ]; then sed "s#$host#<builder>#g"; else cat; fi; }

local_system=$("$cranix" eval --raw --expr builtins.currentSystem)

# The fallback: an unreachable builder, with a store that can build here.
tag=fallback-$nonce
# On Linux a store in another place builds in the sandbox, which has a shell of
# its own only in packages of cranix.
set --
[ "$(uname)" != Linux ] || set -- --option sandbox-paths "/bin /usr /lib /lib64?"
"$cranix" --store "$tmp/local" --option builders "ssh-ng://nobody@unreachable.invalid $local_system" "$@" \
  build "$tmp/test.nix" --argstr system "$local_system" --argstr tag "$tag" --no-link -L > "$tmp/out" 2> "$tmp/log" \
  || { cat "$tmp/log"; fail "no local fallback"; }
grep -q "remote builder 'ssh-ng://nobody@unreachable.invalid' failed, trying elsewhere" "$tmp/log" || { cat "$tmp/log"; fail "no fallback warning"; }
grep -q "log-marker-$tag" "$tmp/log" || fail "no log from the local build"
[ "$(cat "$(cat "$tmp/out")")" = "dep top" ] || fail "wrong fallback output"
echo "ok: falls back to a local build"

# Without a fallback the failure names the builder. The system is one
# that this machine cannot build for.
other=x86_64-linux
[ "$local_system" != "$other" ] || other=aarch64-linux
if "$cranix" --option builders "ssh-ng://nobody@unreachable.invalid $other" \
  build "$tmp/test.nix" --argstr system "$other" --argstr tag "$tag" --no-link 2> "$tmp/log" > /dev/null; then
  fail "built with no reachable builder"
fi
grep -q "cannot build .* on any remote machine" "$tmp/log" || { cat "$tmp/log"; fail "unclear error"; }
echo "ok: reports an unreachable builder"

spec=${CRANIX_TEST_BUILDER:-}
case "$spec" in
  @*) spec=$(grep -v '^[[:space:]]*\(#\|$\)' "${spec#@}" | head -n 1 || true) ;;
esac
if [ -z "$spec" ]; then
  echo "skipping the remote builds: CRANIX_TEST_BUILDER is not set"
  exit 0
fi
set -f
# shellcheck disable=SC2086
set -- $spec
set +f
uri=$1
system=$(printf '%s' "${2:--}" | cut -d, -f1)
[ "$system" != - ] || system=$local_system
shift
rest=$*
key=${2:--}
host=${uri#*://}
host=${host%%\?*}
bare=$host portopt=
case "$host" in
  *:*) bare=${host%:*} portopt="-p ${host##*:}" ;;
esac
keyparam=
[ "$key" = - ] || keyparam="?ssh-key=$key"
if [ "$key" != - ] && [ ! -r "$key" ]; then
  echo "skipping the remote builds: the builder's SSH key is not readable by $(id -un)"
  exit 0
fi

for proto in ssh-ng ssh; do
  machine="$proto://$host $rest"
  tag=$proto-$nonce
  "$cranix" --option builders "$machine" --max-jobs 0 \
    build "$tmp/test.nix" --argstr system "$system" --argstr tag "$tag" --no-link -L > "$tmp/out" 2> "$tmp/log" \
    || { redact < "$tmp/log"; fail "$proto: build failed"; }
  out=$(cat "$tmp/out")
  grep -q "log-marker-$tag" "$tmp/log" || { redact < "$tmp/log"; fail "$proto: build log not streamed back"; }
  grep -q "on '$proto://" "$tmp/log" || { redact < "$tmp/log"; fail "$proto: not built remotely"; }
  [ "$(cat "$XDG_DATA_HOME/cranix$out")" = "dep top" ] || fail "$proto: wrong output"
  "$cranix" store verify --no-trust > /dev/null 2>&1 || fail "$proto: the local store does not verify"

  # The output's NAR hash and signatures are the builder's (asked with real Nix).
  sigs() { python3 -c 'import json,sys; d=json.load(sys.stdin); d=list(d.values()) if isinstance(d,dict) else d; i=d[0]; print(i["narHash"], " ".join(sorted(i.get("signatures") or [])))'; }
  here=$("$cranix" store path-info --json "$out" | sigs)
  # Older Nix takes no port in the URI, so it goes in NIX_SSHOPTS.
  there=$(NIX_SSHOPTS="$NIX_SSHOPTS $portopt" nix --extra-experimental-features nix-command path-info --json \
    --store "ssh-ng://$bare$keyparam" "$out" 2> /dev/null | sigs) \
    || fail "$proto: cannot query the builder"
  [ "$here" = "$there" ] || fail "$proto: NAR hash or signatures differ from the builder's"
  n=$(($(printf '%s' "$here" | wc -w) - 1))
  echo "ok: $proto:// builds remotely, streams its log and copies the output back with its $n signature(s)"
done
