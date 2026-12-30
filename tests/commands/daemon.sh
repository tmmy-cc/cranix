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
r nix build -f d.nix f
r nix-build d.nix -A f --no-out-link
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
# The daemon by its URL, for commands that take the paths of a store.
U=unix://$T/sock
r nix path-info --store "$U" $B
r nix why-depends --store "$U" $B $A
r nix why-depends --store "$U" $A $B
r nix copy --from "$U" --to $T/c1 --no-check-sigs $B
r nix copy --from "$U" --to file://$T/c2 $B
r nix store make-content-addressed --store "$U" $B
r nix-store --store "$U" -q --graph $B
r nix store delete --store "$U" --recursive --skip-alive $B
nix build -f d.nix b --no-link
r nix path-info --store "$U" $A
r nix path-info --store "$U" -rS $B
r nix path-info --store "$U" --json --json-format 1 $T/absent
r nix why-depends --store "$U" $B $A
r nix why-depends --store "$U" $A $B
r nix store path-from-hash-part --store "$U" $(basename $A | cut -c1-32)
r nix store path-from-hash-part --store "$U" 00000000000000000000000000000000
r nix store ls --store "$U" -l $A
r nix store cat --store "$U" $A
r nix store dump-path --store "$U" $A
r nix store verify --store "$U" --no-trust -r $B
r nix store make-content-addressed --store "$U" $B
r nix-store --store "$U" -q --referrers $A
r nix-store --store "$U" -q --referrers-closure $A
r nix-store --store "$U" -q --requisites $B
r nix-store --store "$U" -q --deriver $A
r nix-store --store "$U" -q --outputs $(nix-store -q --deriver $A)
r nix-store --store "$U" -q --size --hash $A
r nix-store --store "$U" -q --graph $B
r nix-store --store "$U" -q --tree $B
r nix-store --store "$U" -q --valid-derivers $A
r nix-store --store "$U" --check-validity $A $B
r nix-store --store "$U" --check-validity ${A}x
r nix-store --store "$U" --dump $A
r nix-store --store "$U" --read-log $A
nix-store --generate-binary-cache-key k1 $T/sk $T/pk 2>/dev/null
r nix store sign --store "$U" -k $T/sk $A
s "nix path-info --store '$U' --sigs $A"
r nix store verify --store "$U" --trusted-public-keys "$(cat $T/pk 2>/dev/null)" $A
r nix store verify --store "$U" $B
# From the daemon to other stores and back.
r nix copy --from "$U" --to $T/c1 --no-check-sigs $B
r nix copy --to "$U" --from $T/c1 --no-check-sigs $B
r nix copy --from "$U" --to file://$T/c2 $B
r nix copy --to "$U" --from file://$T/c2 --no-check-sigs $B
r nix copy --to "$U" --from file://$T/c2 $B
r nix copy --to "$U" --from file://$T/absent $B
s "ls $T/c2 | grep -Ev '^(log|build-trace.*)$' | sort"
r nix build --store "$U" -f d.nix b --no-link --print-out-paths
r nix build --store "$U" -f d.nix b --no-link --rebuild
r nix build --store "$U" $A --no-link --print-out-paths
r nix build --store "$U" $T/absent2 --no-link
r nix-build --store "$U" d.nix -A a --no-out-link
r nix-store --store "$U" -r $A
r nix-store --store "$U" --add d.nix
s "nix derivation show --store '$U' -f d.nix a | wc -l"
s "nix derivation show --store '$U' -f d.nix a | nix derivation add --store '$U' 2>&1 | grep -c error"
r nix store delete --store "$U" $A
r nix store delete --store "$U" $B
r nix store delete --store "$U" --recursive --skip-alive $B
s "nix store gc --store '$U' --dry-run 2>&1 | grep -c would"
s "nix store gc --store '$U' --max 1 2>&1 | grep -c '1 store paths deleted'"
s "nix store optimise --store '$U' 2>&1 | wc -l"
s "nix store gc --store '$U' 2>&1 | grep -c 'paths deleted'"
r nix path-info --store "$U" $B
r nix path-info --store unix://$T/nosock $B
s "nix config check --store '$U' 2>&1 | grep -v 'profile\|target/'"
s "nix config check --store file://$T/c2 2>&1 | grep -v '^Client\|profile\|target/'"
s "PATH=/usr/bin:/bin:$(dirname $(command -v nix)) nix config check 2>&1 | head -3"
