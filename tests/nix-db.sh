#!/bin/sh
# Shares a scratch Nix store, database included, between cranix and real
# Nix: paths either tool adds or builds are valid in the other, GC roots and
# temporary roots of each keep paths alive in the other's collector, and
# both can write at once.
#
#   tests/nix-db.sh  (from the repository root, Nix on PATH)
set -eu

cargo build --release --quiet --bin cranix
cranix=$PWD/target/release/cranix
tmp=$(cd "$(mktemp -d)" && pwd -P)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
export XDG_DATA_HOME=$tmp/data XDG_CONFIG_HOME=$tmp/config XDG_CACHE_HOME=$tmp/cache
s=$tmp/s

# Nix keeps state in $s/var/nix and objects in $s/store, the layout cranix
# opens with `--store $s`; the logical store directory is $s/store so both
# can build into it.
url="local?store=$s/store&state=$s/var/nix&log=$s/var/log/nix"
nixx() { nix --extra-experimental-features nix-command --store "$url" --option substituters "" --option sandbox false "$@"; }
cx() { "$cranix" --store "$s" --option substituters "" "$@"; }
valid_in_nix() { nixx path-info "$@" > /dev/null; }
valid_in_cranix() { cx store path-info "$@" > /dev/null; }

echo from-nix > "$tmp/a"
a=$(nixx store add-file "$tmp/a")
[ -f "$s/var/nix/db/db.sqlite" ]

# Paths added by either tool are valid in the other.
valid_in_cranix "$a"
echo from-cranix > "$tmp/b"
b=$(cx store add "$tmp/b")
valid_in_nix "$b"
[ "$(nixx path-info --json "$b" | grep -c '"ultimate":false')" = 1 ]

sh_drv='let sh = name: script: derivation { inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ]; }; in'
cat > "$tmp/chain.nix" <<NIX
$sh_drv
let
  a = sh "a" "echo a > \$out";
  b = sh "b" "echo \${a} > \$out";
in sh "c" "echo \${b} > \$out"
NIX

# A cranix build: Nix sees its closure with references and derivers, and
# the store passes Nix's own check.
out=$(cx build -o "$tmp/result" "$tmp/chain.nix")
[ "$(nixx path-info -r "$out" | wc -l | tr -d ' ')" = 3 ]
deriver=$(nixx path-info --json "$out" | sed -n 's/.*"deriver":"\([^"]*\)".*/\1/p')
case $deriver in *-c.drv) ;; *) echo "no deriver recorded: $deriver"; exit 1 ;; esac
[ "$(nixx derivation show "$deriver" | grep -c "$out")" -ge 1 ]
nix-store --store "$url" --verify --check-contents

# A Nix build: cranix sees it and does not build it again.
cat > "$tmp/nix-built.nix" <<NIX
$sh_drv
sh "built-by-nix" "echo nix > \$out"
NIX
nout=$(nixx build --no-link --print-out-paths -f "$tmp/nix-built.nix")
valid_in_cranix "$nout"
[ "$(cx build --no-link "$tmp/nix-built.nix" 2>&1 | grep -c building || true)" = 0 ]

# Roots of either tool hold in the other's collector: cranix's `result`
# link and Nix's `--add-root` survive both; unrooted paths go.
nixx build -o "$tmp/nix-result" -f "$tmp/nix-built.nix"
echo garbage-1 > "$tmp/g1"
g1=$(cx store add "$tmp/g1")
nix-store --store "$url" --gc > /dev/null 2>&1
valid_in_nix "$out" && valid_in_nix "$nout"
! valid_in_nix "$g1"
echo garbage-2 > "$tmp/g2"
g2=$(nixx store add-file "$tmp/g2")
cx store gc > /dev/null
valid_in_cranix "$out" && valid_in_cranix "$nout"
! valid_in_cranix "$g2"
[ ! -e "$s/store/${g2#"$s/store/"}" ]
nix-store --store "$url" --verify --check-contents

# Temporary roots: a Nix collection during a cranix build leaves the
# build's derivation and outputs alone.
cat > "$tmp/slow.nix" <<NIX
$sh_drv
let dep = sh "slow-dep" "echo dep > \$out";
in sh "slow" "/bin/sleep 3; /bin/cat \${dep} > \$out"
NIX
cx build --no-link "$tmp/slow.nix" > "$tmp/slow.out" 2>&1 &
pid=$!
sleep 1.5
nix-store --store "$url" --gc > /dev/null 2>&1
wait "$pid" || { cat "$tmp/slow.out"; exit 1; }
slow=$(tail -1 "$tmp/slow.out")
valid_in_nix "$slow"
[ "$(cat "$s/store/${slow#"$s/store/"}")" = dep ]

# And a cranix collection during a Nix build.
cat > "$tmp/slow-nix.nix" <<NIX
$sh_drv
let dep = sh "slow-nix-dep" "echo nixdep > \$out";
in sh "slow-nix" "/bin/sleep 3; /bin/cat \${dep} > \$out"
NIX
nixx build --no-link --print-out-paths -f "$tmp/slow-nix.nix" > "$tmp/slow-nix.out" 2>&1 &
pid=$!
sleep 1.5
cx store gc > /dev/null
wait "$pid" || { cat "$tmp/slow-nix.out"; exit 1; }
slow=$(tail -1 "$tmp/slow-nix.out")
valid_in_cranix "$slow"
[ "$(cat "$s/store/${slow#"$s/store/"}")" = nixdep ]

# A cranix daemon roots what its clients add until they disconnect, then
# Nix's collector may take it.
"$cranix" --store "$s" --option substituters "" daemon --socket "$tmp/d.sock" > "$tmp/daemon.log" 2>&1 &
daemon=$!
i=0
while [ ! -S "$tmp/d.sock" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
echo via-daemon > "$tmp/d"
d=$(nix --extra-experimental-features nix-command --store "unix://$tmp/d.sock?store=$s/store" store add-file "$tmp/d") || { cat "$tmp/daemon.log"; exit 1; }
valid_in_nix "$d"
nix-store --store "$url" --gc > /dev/null 2>&1
! valid_in_nix "$d"
grep -q . "$s/var/nix/temproots/$daemon" 2>/dev/null && { echo "daemon kept temporary roots"; exit 1; }
kill "$daemon"
wait "$daemon" 2> /dev/null || true

# Both tools writing at once.
i=0
while [ $i -lt 20 ]; do
  echo "cranix $i" > "$tmp/c$i"
  echo "nix $i" > "$tmp/n$i"
  i=$((i + 1))
done
(i=0; while [ $i -lt 20 ]; do cx store add "$tmp/c$i" >> "$tmp/c.paths"; i=$((i + 1)); done) &
p1=$!
(i=0; while [ $i -lt 20 ]; do nixx store add-file "$tmp/n$i" >> "$tmp/n.paths"; i=$((i + 1)); done) &
p2=$!
wait "$p1"
wait "$p2"
# shellcheck disable=SC2046
valid_in_nix $(cat "$tmp/c.paths")
# shellcheck disable=SC2046
valid_in_cranix $(cat "$tmp/n.paths")
nix-store --store "$url" --verify --check-contents

# A database cranix creates is the one `nix-store --init` of the reference
# Nix (tests/reference-nix-version) creates: the same schema text, the same
# files, and no CA tables until a realisation.
ref=$(cat tests/reference-nix-version)
case $(nix --version) in *" $ref") ;; *) echo "nix database: ok (schema not compared: not Nix $ref)"; exit 0 ;; esac
echo f > "$tmp/f"
"$cranix" --store "local?root=$tmp/cr" store add "$tmp/f" > /dev/null
nix-store --store "local?root=$tmp/nr" --init
for r in cr nr; do sqlite3 "$tmp/$r/nix/var/nix/db/db.sqlite" .schema > "$tmp/$r.schema"; done
# Known differences (#186): Nix 2.35 adds a SchemaMigrations table and drops
# the IndexReferrer index.
grep -v '^CREATE TABLE SchemaMigrations ' "$tmp/nr.schema" > "$tmp/nr.known"
grep -v '^CREATE INDEX IndexReferrer ' "$tmp/cr.schema" > "$tmp/cr.known"
diff "$tmp/nr.known" "$tmp/cr.known"
[ "$(cat "$tmp/cr/nix/var/nix/db/schema")" = 10 ]
[ ! -e "$tmp/cr/nix/var/nix/db/ca-schema" ]
echo "nix database: ok"
