#!/bin/sh
# Checks `--log-format`: that the internal-json stream of a two-step
# build has the field names and action sequence of real Nix's, that
# nix-output-monitor reads it, that a daemon forwards the same
# activities, and that `tree` falls back to plain lines off a terminal.
#
#   tests/log-format.sh
#
# Real Nix and `nom` are used when they are on PATH (or NOM names nom);
# their checks are skipped otherwise. Nix builds with no substituters.
set -eu

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
here=$PWD/tests
# Short, so that the daemon's socket path fits.
tmp=$(mktemp -d /tmp/cxlog.XXXXXX)
trap 'kill "${daemon:-}" 2> /dev/null || true; chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd -P)
mkdir -p "$tmp/etc"
printf 'substituters =\n' > "$tmp/etc/nix.conf"
export NIX_CONF_DIR=$tmp/etc NIX_USER_CONF_FILES=$tmp/etc/nix.conf
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config
unset NIX_CONFIG CRANIX_CONFIG || true
fail() { echo "log format: $*" >&2; exit 1; }
NONCE=$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')
export NONCE

cat > "$tmp/graph.nix" <<'NIX'
let
  nonce = builtins.getEnv "NONCE";
  mk = name: deps: derivation {
    inherit name deps;
    system = builtins.currentSystem;
    builder = "/bin/sh";
    args = [ "-c" "echo building ${name}; echo second line; echo ${nonce} > $out" ];
  };
in mk "b" [ (mk "a" [ ]) ]
NIX

cx() { "$cranix" --option substituters "" "$@"; }
cx --store "$tmp/s" build --no-link "$tmp/graph.nix" --log-format internal-json > /dev/null 2> "$tmp/cranix.json"
grep -q '"type":105' "$tmp/cranix.json" || fail "no build activities: $(cat "$tmp/cranix.json")"
grep -v '^@nix ' "$tmp/cranix.json" && fail "lines outside the format"

if command -v nix-build > /dev/null; then
  # Nix keeps the daemon's settings; these only turn substitution off.
  NIX_CONF_DIR=/etc/nix NIX_USER_CONF_FILES= nix-build --no-out-link "$tmp/graph.nix" \
    --option substituters "" --log-format internal-json > /dev/null 2> "$tmp/nix.json" ||
    fail "nix-build failed: $(tail -n 5 "$tmp/nix.json")"
  python3 -I "$here/log-format-compare.py" "$tmp/nix.json" "$tmp/cranix.json" || fail "stream differs from Nix's"
else
  echo "log format: no nix-build, skipping the comparison"
fi

nom=${NOM:-$(command -v nom || true)}
if [ -n "$nom" ] && [ -f "$tmp/nix.json" ]; then
  # nom reads the derivations it is told about from /nix/store, so the
  # stream names the ones Nix wrote for the same graph.
  cp "$tmp/cranix.json" "$tmp/nom.json"
  for n in a b; do
    ours=$(grep -o "$tmp/s/store/[a-z0-9]*-$n\.drv" "$tmp/cranix.json" | head -n 1)
    theirs=$(grep -o "/nix/store/[a-z0-9]*-$n\.drv" "$tmp/nix.json" | head -n 1)
    sed -i.bak "s|$ours|$theirs|g" "$tmp/nom.json"
  done
  "$nom" --json < "$tmp/nom.json" > "$tmp/nom.raw" 2>&1 || fail "nom failed: $(cat "$tmp/nom.raw")"
  # Without its colours.
  tr -d '\033' < "$tmp/nom.raw" | sed 's/\[[0-9;]*[mKGAJ]//g' > "$tmp/nom.out"
  grep -q 'Dependency Graph' "$tmp/nom.out" || fail "nom shows no graph: $(cat "$tmp/nom.out")"
  grep -q '✔ 2' "$tmp/nom.out" || fail "nom does not count two builds: $(cat "$tmp/nom.out")"
  grep -q 'error' "$tmp/nom.out" && fail "nom reports errors: $(cat "$tmp/nom.out")"
else
  echo "log format: no nom or no Nix stream, skipping the nom check"
fi

# Through a daemon the client sees the daemon's build activities.
"$cranix" --option substituters "" --store "$tmp/d" daemon --socket "$tmp/d.sock" > "$tmp/daemon.log" 2>&1 &
daemon=$!
i=0
while [ ! -S "$tmp/d.sock" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
cx --store "unix://$tmp/d.sock?store=$tmp/d/store" build --no-link "$tmp/graph.nix" \
  --log-format internal-json > /dev/null 2> "$tmp/daemon.json" || fail "daemon build failed: $(cat "$tmp/daemon.json" "$tmp/daemon.log")"
python3 -I "$here/log-format-compare.py" "$tmp/cranix.json" "$tmp/daemon.json" > /dev/null || fail "daemon stream differs"
kill "$daemon"
wait "$daemon" 2> /dev/null || true
daemon=

# Off a terminal the tree is plain lines.
NONCE=tree-$NONCE cx --store "$tmp/s" build --no-link "$tmp/graph.nix" --log-format tree > /dev/null 2> "$tmp/tree.out"
grep -q "^building '" "$tmp/tree.out" || fail "tree did not fall back to raw: $(cat "$tmp/tree.out")"
cx --store "$tmp/s" build --log-format fancy "$tmp/graph.nix" 2> /dev/null && fail "accepted an unknown format"
echo "log format: ok"
