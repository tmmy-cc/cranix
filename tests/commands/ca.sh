# Derivations with content-addressed outputs, on the store and through its
# daemon.
export NIX_CONFIG="$NIX_CONFIG
extra-experimental-features = ca-derivations impure-derivations"
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > c.nix <<X
let
  d = name: script: extra: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" script ]; __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; } // extra);
in rec {
  a = d "a" "echo same > \$out" { };
  # Another derivation with the same output.
  a2 = d "a" "echo same > \$out; : other" { };
  b = d "b" "echo \${a} > \$out" { };
  b2 = d "b" "echo \${a2} > \$out" { };
  two = d "two" "echo \$out > \$out; echo \$out \$dev > \$dev" { outputs = [ "out" "dev" ]; };
  self = d "self" "echo \$out > \$out" { };
  flat = d "flat" "echo flat > \$out" { outputHashMode = "flat"; };
  text = d "text" "echo text > \$out" { outputHashMode = "text"; };
  plain = derivation { name = "plain"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \${b} > \$out" ]; };
  impure = derivation { name = "impure"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo x > \$out" ]; __impure = true; };
  onimpure = derivation { name = "onimpure"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \${impure} > \$out" ]; };
  pure = derivation { name = "pure"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \${impure} > \$out" ]; };
  bad = d "bad" "exit 1" { };
  nohash = d "nohash" "echo x > \$out" { outputHashAlgo = null; };
}
X
# The place of an output that is not known yet, which depends on the store.
PLACE="sed -E 's,/[0-9a-z]{52},/P,g'"
all() {
  for i in a a2 b b2 two "two^dev" self flat text plain impure onimpure pure bad nohash; do
    r nix build -f c.nix "$i" --no-link --print-out-paths
  done
  # Nix looks b and plain up by the path they had before their inputs were
  # known, and says that they are not built.
  for i in a two; do
    r nix path-info -f c.nix $i
    s "nix path-info --json --json-format 1 -f c.nix $i | tr '{' '\n' | sed 's/,\"$NIX_STORE_DIR.*//'"
    r nix build -f c.nix $i --no-link --rebuild
    r nix store build-trace info -f c.nix $i
    s "nix store build-trace info -f c.nix $i --json | tr '{' '\n' | tr -d ,]"
  done
  r nix realisation info -f c.nix a
  for i in a b two plain; do
    r nix-build c.nix -A $i --no-out-link
    D=$(nix path-info --derivation -f c.nix $i)
    r nix-store -r $D
    r nix-store -q --outputs $D
    r nix-store -q --references $D
    s "nix derivation show $D | $PLACE"
  done
  s "nix eval -f c.nix a.outPath | $PLACE"
  r nix eval --raw -f c.nix b.drvPath
  r nix eval --impure --expr 'builtins.readFile (import ./c.nix).a'
  r nix log -f c.nix a
  r nix-store -q --deriver $(nix path-info -f c.nix a)
  # The daemon of cranix announces b, whose resolved form is built.
  s "nix copy -f c.nix b --to $T/c$1 --no-check-sigs 2>&1 | grep -v 'will be built\\|b.drv'"
  r nix path-info --store $T/c$1 -f c.nix a
  s "nix copy -f c.nix b --to file://$T/f$1 2>&1 | grep -v 'will be built\\|b.drv'"
  s "cd $T/f$1; find . -type f | grep -v 'nar\$' | sed 's/[0-9a-z]\{52\}/H/' | grep -v 'a.drv/' | sort"
  r nix store verify --no-trust -f c.nix a
  r nix store delete -f c.nix two
  s 'nix-store --gc > /dev/null 2>&1'
  r nix build -f c.nix b --dry-run
}
all 1
export NIX_DAEMON_SOCKET_PATH=$T/sock
NIX_REMOTE= ; [ "$TOOL" = nix ] || NIX_REMOTE="local?store=$NIX_STORE_DIR&real=$NIX_STORE_DIR&state=$NIX_STATE_DIR"
nix-daemon --daemon > daemon.log 2>&1 &
daemon=$!
trap 'kill $daemon' EXIT
for _ in $(seq 100); do [ -S "$NIX_DAEMON_SOCKET_PATH" ] && break; sleep .1; done
export NIX_REMOTE=daemon
all 2
