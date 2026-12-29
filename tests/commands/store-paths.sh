# Commands for paths of the store: signatures, copies and deletions.
cat > d.nix <<'N'
let mk = n: extra: derivation ({ name = n; system = builtins.currentSystem; builder = "/bin/sh"; outputs = ["out" "dev"]; args = ["-c" "echo ${n} $dep > $out; echo dev $out > $dev"]; } // extra); in rec { a = mk "a" {}; b = mk "b" { dep = a; }; }
N
nix build -f d.nix a b --no-link 2>/dev/null
B=$(nix path-info -f d.nix b); A=$(nix path-info -f d.nix a)
nix key generate-secret --key-name k1 > k1; nix key convert-secret-to-public < k1 > k1.pub
r nix store verify -f d.nix b
r nix store verify -r -f d.nix b
r nix store verify --option require-sigs true -n 1 -f d.nix b
r nix store sign -k k1 -f d.nix b
r nix store sign -k k1 -r -f d.nix b
r nix store verify -n 1 -r --trusted-public-keys "$(cat k1.pub)" -f d.nix b
r nix store verify -n 2 --trusted-public-keys "$(cat k1.pub)" $B
r nix store verify /nope
r nix store verify --all --no-contents $B
r nix copy --to file://$T/c1 -f d.nix a
r nix copy --to file://$T/c1 -f d.nix b --no-recursive
r nix store verify --store file://$T/c1 -r $B
r nix store verify --store file://$T/c1 --trusted-public-keys "$(cat k1.pub)" -r $B
r nix path-info --store file://$T/c1 --all
r nix copy --from file://$T/c1 --to file://$T/c2 $B
r nix path-info --store file://$T/c2 --all
r nix copy --derivation --to file://$T/c3 -f d.nix a
r nix path-info --store file://$T/c3 --all
r nix copy --to file://$T/c4 --all
s 'nix path-info --store file://$T/c4 --all | wc -l'
r nix copy $B
r nix copy --to file://$T/c5 -f d.nix a b^out,dev
r ls -1
r nix store copy-sigs -f d.nix b
r nix store copy-sigs -s file://$T/c1 -f d.nix b
r nix store dump-path -f d.nix a
r nix store dump-path $A $B
r nix store make-content-addressed -f d.nix a
r nix store make-content-addressed --to file://$T/c6 -f d.nix b
r nix path-info --store file://$T/c6 --all
s 'nix store make-content-addressed --from file://$T/c1 --to file://$T/c7 --json $B | tr {}, "\n"'
r nix store make-content-addressed --derivation -f d.nix a
r nix store delete -f d.nix b
r nix store delete --all $B
r nix store delete -f d.nix a^dev
r nix store delete
r nix store ls --store file://$T/c1 -lR $B
# From a cache to a store below a directory.
C=$(nix store add-file --name copied $T/a.nix 2>/dev/null || nix-store --add $T/*.nix | head -1)
nix copy --to file://$T/cache2 $C 2>/dev/null
r nix copy --from file://$T/cache2 --to $T/root2 $C
s 'nix path-info --store $T/root2 $C'
s 'find $T/root2 -name "*-copied*" | sort'
r nix copy --from ./root2 --to ./root3 $C
r nix copy --from file://$T/cache2 --to ./root4 $C
s 'find root3 root4 -name "*-d.nix" | sort'
r nix copy --to ./root5 $C
r nix copy --to "local?root=$T/root6" $C
