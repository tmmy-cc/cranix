# Expressions that read what derivations build, on the store and through its
# daemon.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > c.nix <<X
let
  d = name: script: derivation { inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" script ]; };
in rec {
  a = d "a" "echo log a; echo '\"text\"' > \$out";
  b = d "b" "echo \${import a} \${a} > \$out";
  read = builtins.readFile a;
  text = "\${b}: \${builtins.readFile b}";
  bad = d "bad" "echo no; exit 3";
  readbad = builtins.readFile bad;
  onbad = builtins.readFile (d "onbad" "echo \${bad} > \$out");
  none = builtins.readFile (d "none" "exit 0");
  dir = d "dir" "PATH=/bin; mkdir \$out; echo 1 > \$out/default.nix; echo x > \$out/y";
  list = builtins.readDir dir;
  number = import dir;
  link = builtins.readFile (d "link" "/bin/ln -s \${a} \$out");
  exists = builtins.pathExists "\${dir}/y";
  hash = builtins.hashFile "sha256" "\${dir}/y";
  copy = builtins.path { path = "\${dir}/y"; name = "copy"; };
  gone = builtins.storePath "$NIX_STORE_DIR/00000000000000000000000000000000-x";
}
X
mkdir fl
cat > fl/flake.nix <<X
{ outputs = _: { x = import ../c.nix; packages.$SYS = let c = import ./c.nix; in { inherit (c) b; default = c.b; }; inherit (import ./c.nix) read link; }; }
X
cp c.nix fl/
all() {
  for i in read text readbad onbad none list number exists hash copy gone link; do
    s "nix eval --impure -f c.nix $i 2>&1 | grep -v '^ *[0-9]*|\\|^ *|'"
    s 'nix-store --gc > /dev/null 2>&1'
  done
  r nix build -f c.nix b --no-link --print-out-paths
  s 'nix-store --gc > /dev/null 2>&1'
  r nix build -f c.nix b --no-link --dry-run
  r nix-build c.nix -A b --no-out-link
  s 'nix-store --gc > /dev/null 2>&1'
  r nix-instantiate c.nix -A b
  r nix-instantiate --eval c.nix -A read
  r nix path-info -f c.nix a
  # What was evaluated before is known without building.
  rm -rf $HOME/.cache
  r nix build $T/fl --no-link --print-out-paths
  s 'nix-store --gc > /dev/null 2>&1'
  rm -rf $HOME/.cache
  r nix eval $T/fl#read
  r nix eval $T/fl#link
  s "nix eval --option allow-import-from-derivation false -f c.nix read 2>&1 | tail -1"
  s 'nix-store --gc > /dev/null 2>&1'
  r nix eval --option trace-import-from-derivation true -f c.nix read
  s 'nix-store --gc > /dev/null 2>&1'
  r nix derivation show -f c.nix b --option max-jobs 0
}
all
export NIX_DAEMON_SOCKET_PATH=$T/sock
NIX_REMOTE= ; [ "$TOOL" = nix ] || NIX_REMOTE="local?store=$NIX_STORE_DIR&real=$NIX_STORE_DIR&state=$NIX_STATE_DIR"
nix-daemon --daemon > daemon.log 2>&1 &
daemon=$!
trap 'kill $daemon' EXIT
for _ in $(seq 100); do [ -S "$NIX_DAEMON_SOCKET_PATH" ] && break; sleep .1; done
export NIX_REMOTE=daemon
all
