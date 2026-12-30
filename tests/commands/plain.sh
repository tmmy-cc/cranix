# Store paths that are given as such and that only a cache has, or nothing.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > d.nix <<X
let d = n: s: derivation { name = n; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" s ]; }; in rec { a = d "a" "echo > \$out"; b = d "b" "echo \${a} > \$out"; }
X
B=$(nix-build d.nix -A b --no-out-link 2> /dev/null)
A=$(nix-build d.nix -A a --no-out-link 2> /dev/null)
nix copy --to file://$T/c $B 2> /dev/null
X=$NIX_STORE_DIR/00000000000000000000000000000000-x
C="--option substituters file://$T/c --option require-sigs false --option substitute true"
clean() { nix-store --gc > /dev/null 2>&1; }
none() {
  r nix build $B $X --no-link
  r nix why-depends $X $A
  r nix run $B
  r nix shell $B -c true
  r nix develop $B
  r nix print-dev-env $B
  r nix copy $B --to $T/z
  r nix-store -r $B
  r nix-store -r $B $X
  r nix-build $B --no-out-link
}
clean
r nix why-depends $B $A $C
clean
r nix build $B --no-link $C
clean
r nix-store -r $B $C
clean
r nix shell $B $C -c true
clean
r nix copy $B --to file://$T/c3 $C
clean
r nix build -f d.nix a $B --no-link $C
clean
r nix build -f d.nix a --no-link $C
r nix eval --impure --expr "builtins.readFile (builtins.storePath $B)" $C
clean
none
D=$(nix-instantiate d.nix -A b 2> /dev/null)
r nix copy --derivation $B --to file://$T/c5
export NIX_DAEMON_SOCKET_PATH=$T/sock
NIX_REMOTE= ; [ "$TOOL" = nix ] || NIX_REMOTE="local?store=$NIX_STORE_DIR&real=$NIX_STORE_DIR&state=$NIX_STATE_DIR"
export NIX_CONFIG="$NIX_CONFIG
trusted-users = *
require-sigs = false"
nix-daemon --daemon > daemon.log 2>&1 &
daemon=$!
trap 'kill $daemon' EXIT
for _ in $(seq 100); do [ -S "$NIX_DAEMON_SOCKET_PATH" ] && break; sleep .1; done
export NIX_REMOTE=daemon
none
# Settings go to the daemon with the first request.
r nix copy $B --to file://$T/c4 $C
r nix build $A $B --no-link $C
