# What the clients of the daemon do with its store. The daemon and the
# client are of the same kind.
cat > d.nix <<'N'
let d = n: s: derivation { name = n; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" s ]; };
in rec { a = d "a" "echo log a; echo a > $out"; b = d "b" "echo log b; echo ${a} > $out"; f = d "f" "echo no; exit 3"; }
N
export NIX_DAEMON_SOCKET_PATH=$T/sock
NIX_REMOTE= ; [ "$TOOL" = nix ] || NIX_REMOTE="local?store=$NIX_STORE_DIR&real=$NIX_STORE_DIR&state=$NIX_STATE_DIR"
nix-daemon --daemon > daemon.log 2>&1 &
daemon=$!
trap 'kill $daemon' EXIT
for _ in $(seq 100); do [ -S "$NIX_DAEMON_SOCKET_PATH" ] && break; sleep .1; done
export NIX_REMOTE=daemon
r nix store info --json
r nix build -f d.nix b --print-out-paths --no-link
B=$(nix path-info -f d.nix b) A=$(nix path-info -f d.nix a)
break_it() { chmod u+w $B; echo x >> $B; }
r nix log $B
s 'nix build -f d.nix f 2>/dev/null'
s 'nix-store -r --check $(nix path-info --derivation -f d.nix b) 2>/dev/null'
break_it
r nix-store --verify --check-contents
r nix-store --verify --check-contents --repair
r nix-store --verify-path $B
nix-store --export $A $B > e.nar
r nix-store --delete $B
s 'nix-store --import < e.nar'
r nix store verify --all
r nix-store -q --roots $B
s 'nix-store --gc --print-dead 2>&1 | grep -v "[.]lock$"'
s 'nix-store --gc 2>&1 | grep -v "[.]lock\|paths deleted"'
r nix store add-file d.nix
r nix store add-path d.nix
r nix-store --add-fixed sha1 d.nix
s 'nix path-info --all --json --json-format 1 | tr ,{} "\n" | sort'
r nix copy --to local?root=$T/z --all
s 'nix-store --add-root $T/rr -r $(nix-instantiate d.nix -A a) 2>&1 | grep -v "^log"'
r nix-store --gc --print-roots
r nix store copy-log --from file://$T/none $B
nix store copy-log --to file://$T/logs $B
s 'nix log --store file://$T/logs $B'
rm -rf $NIX_LOG_DIR/drvs $NIX_STATE_DIR/log $T/nix/var/log
s 'nix store copy-log --from file://$T/logs $B; nix log $B'
