# Options and errors of commands that the other scripts pass over.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > d.nix <<X
let
  d = name: meta: extra: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \$name > \$out" ]; } // extra) // { inherit meta; };
in rec {
  a = d "a-1.0" { description = "An a"; priority = 3; broken = false; f = 1.5; l = [ "x" "y" ]; s = { u = "v"; w = "z"; }; n = null; } { };
  b = d "b-2.1" { description = "B <&\"'>"; outputsToInstall = [ "out" ]; long = [ { x = 1; } ]; } { };
  c = d "c-3" { fun = x: x; nested = { l = [ 1 2 ]; }; drv = a; } { };
  two = derivation { name = "two"; system = "$SYS"; builder = "/bin/sh"; outputs = [ "out" "dev" ]; args = [ "-c" "echo o > \$out; echo d > \$dev" ]; };
  uses = d "uses" { } { x = "\${a}"; };
  rec1 = { recurseForDerivations = true; inherit a; };
  str = "\${a}/x"; plain = "\${a}"; text = "hello"; path = ./file; list = [ a b ]; set = { inherit a b; };
  ctx2 = "\${a}\${b}"; drvp = a.drvPath; dev = two.dev; fn = { }: a;
}
X
echo hello > file; mkdir -p tree/bin; echo t > tree/bin/t; ln -s t tree/bin/l; chmod +x tree/bin/t
# Queries of the packages of a file.
r nix-env -f d.nix -qa --json --meta
r nix-env -f d.nix -qa --xml --meta --out-path --drv-path --description
r nix-env -f d.nix -qaP --description --system
r nix-env -f d.nix -qa --json --out-path
for a in a b c two; do r nix-env -f d.nix -iA $a; done
r nix-env -q --json --out-path
r nix-env -q --xml --meta
r nix-env -qP
r nix-env -f d.nix -qac
r nix-env --list-generations
r nix-env --delete-generations 99
r nix-env --delete-generations x
r nix-env --delete-generations +x
r nix-env --delete-generations +3 --dry-run
r nix-env --delete-generations +3
r nix-env --delete-generations 1000d
r nix-env --list-generations
r nix-env --delete-generations 2
r nix-env --delete-generations old
s 'nix-env --list-generations | wc -l'
r nix-env --set-flag priority
r nix-env --set-flag priority 7 a
r nix-env --set-flag nope 7 a
r nix-env -q --json --meta a
r nix-env -e a c
r nix-env -e nope
r nix-env -p $T/prof --set $(nix-build --no-out-link d.nix -A a)
s 'readlink -f prof'
r nix-env -p $T/prof --set
r nix-env -i $(nix-build --no-out-link d.nix -A b)
r nix-env -q
r nix-env --frob
r nix-env
# What an installable can be.
for i in a str plain text path list set ctx2 drvp dev fn nope two two^dev two^nope 'two^*' rec1.a; do
  r nix build --impure -f d.nix "$i" --no-link --print-out-paths
  r nix path-info -f d.nix "$i"
  s "nix derivation show -f d.nix '$i' | python3 -c 'import json, sys; print(sorted(d[\"name\"] for d in json.load(sys.stdin)[\"derivations\"].values()))' 2>/dev/null"
done
r nix build -f d.nix --expr 1
r nix build --file
r nix build --expr '"x"' --no-link
r nix build $T/file --no-link
r nix build --no-link --print-out-paths $(nix-instantiate d.nix -A a)
r nix build --no-link --print-out-paths "$(nix-instantiate d.nix -A two)^dev"
r nix build --no-link --print-out-paths "$(nix-instantiate d.nix -A two)^out,dev"
r nix build --no-link --json $(nix-instantiate d.nix -A two)'^*'
s 'nix-instantiate d.nix -A a | nix build --no-link --print-out-paths --stdin'
s 'cat d.nix | nix build --no-link --print-out-paths -f - a'
r nix build -f d.nix a b two -o res
s 'ls -d res*'
r nix build -f d.nix a --profile $T/prof2
s 'readlink -f prof2'
r nix build -f d.nix a b --profile $T/prof2
r nix path-info --json -f d.nix a
r nix path-info -rsSh -f d.nix uses
r nix path-info --all --json-format 1
r nix path-info --store file://$T/none $(nix-build --no-out-link d.nix -A a)
r nix path-info /nix/store/00000000000000000000000000000000-x
r nix path-info $T/nope
# Copies between stores.
A=$(nix-build --no-out-link d.nix -A uses); B=$(nix-build --no-out-link d.nix -A b)
r nix copy --to file://$T/cache $A
r nix copy --to file://$T/cache --derivation -f d.nix a
s 'ls cache | grep -c narinfo'
r nix copy --to $T/root $A
r nix copy --to $T/root --no-check-sigs $A
r nix copy --from file://$T/cache --to $T/root2 --no-check-sigs $A
r nix copy --from file://$T/cache --to $T/root3 $A
r nix path-info -r --store $T/root2 $A
r nix copy --from $T/root2 --to file://$T/cache2 --all
r nix copy $A
r nix copy --to file://$T/cache3 $T/nope
r nix copy --from file://$T/cache --no-check-sigs $B
r nix copy --from file://$T/nocache $B
r nix copy --to $T/root4 --no-check-sigs --no-recursive $A
r nix copy --to $T/root5 --no-check-sigs -f d.nix a --out-link lnk
r nix copy --to $T/root5 --no-check-sigs -f d.nix a --profile $T/prof3
# Over SSH, with a program in its place that runs the command here.
cat > $T/../bin/ssh <<'X'
#!/bin/bash
# ssh [options] HOST [--] COMMAND...
opts() { while [ $# -gt 0 ]; do case $1 in -*[opli]) shift 2;; --) shift;; -*) shift;; *) break;; esac; done; rest=("$@"); }
case $* in *LocalCommand*) echo started;; esac
opts "$@"; opts "${rest[@]:1}"
exec bash -c "${rest[*]}"
X
chmod +x $T/../bin/ssh
for p in ssh ssh-ng; do
  U="$p://host?remote-store=$T/$p"
  r nix copy --to "$U" --no-check-sigs $A
  r nix path-info -r --store "$U" $A
  r nix store info --store "$U"
  r nix copy --from "$U" --to $T/from-$p --no-check-sigs $A
  s "nix path-info --store '$U' $B 2>&1 | grep error"
  r nix-store --store "$U" -q --references $A
  # Nix reads files over ssh-ng only.
  [ $p = ssh ] || r nix store cat --store "$U" $A
  r nix store verify --no-trust --store "$U" $A
done
r nix-copy-closure --to host $B
r nix-copy-closure --from host $B
r nix-copy-closure host
r nix-copy-closure --frob
# Hashes and objects.
for f in base16 nix32 base32 base64 sri nope; do
  r nix hash convert --to $f --hash-algo sha256 $(nix-hash --type sha256 --flat file)
  r nix hash file --type sha512 --base64 file
done
for m in flat nar git text nope; do
  case $m in flat) ;; *) r nix hash path --mode $m tree;; esac
  r nix hash path --mode $m --algo sha1 file
  r nix store add --mode $m file -n f-$m
  case $m in flat | text) ;; *) r nix store add --mode $m tree -n t-$m;; esac
done
for h in md5 sha1 sha256 sha512 blake3 nope; do r nix-hash --type $h file; r nix-hash --type $h --flat --base32 file; r nix hash path --algo $h file; r nix-store --add-fixed $h file; r nix-store --add-fixed --recursive $h tree; done
r nix-hash --to-base16 sha256:zz
r nix-hash --type sha256 --to-sri $(nix-hash --type sha256 --flat file)
r nix-hash --type sha256 --to-base32 $(nix-hash --type sha256 --flat file)
r nix-hash --type sha256 --to-base64 $(nix-hash --type sha256 --flat file)
r nix-hash --truncate --type sha256 file
r nix hash convert --from sri --to nix32 zz
r nix hash convert --hash-algo sha1 $(nix-hash --type sha256 --flat file)
r nix hash convert
# Derivations in JSON.
nix derivation show -f d.nix a > a.json 2>/dev/null
one() { s "nix derivation show -f d.nix two | python3 -c 'import json,sys; d=json.load(sys.stdin); d=d.get(\"derivations\",d); x=list(d.values())[0]; $1; print(json.dumps(x))' | nix derivation add"; }
one pass
one 'x["name"]=3'
one 'del x["name"]'
one 'x["version"]="z"'
one 'x["version"]=99'
one 'x["outputs"]={}'
one 'x["outputs"]=[]'
one 'x["outputs"]={"out":{"method":"nar","hashAlgo":"sha256"}}'
one 'x["outputs"]={"out":{"method":"nope","hash":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}}'
one 'x["outputs"]={"out":{"method":"nar","hash":"zz"}}'
one 'x["outputs"]={"out":{"method":"flat","hash":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}}'
one 'x["outputs"]={"foo":{"method":"flat","hash":"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="}}'
one 'x["args"]="x"'
one 'x["env"]=3'
one 'x["system"]=None'
s 'echo nope | nix derivation add'
s 'echo 3 | nix derivation add'
r nix derivation
r nix derivation frob
# The rest of the store.
s 'nix-store --dump-db | wc -l'
r nix-store --print-env $(nix-instantiate d.nix -A a)
r nix-store -q --binding name $(nix-instantiate d.nix -A a)
r nix-store -q --binding nope $(nix-instantiate d.nix -A a)
r nix-store -q --hash --size $A
r nix-store -q --tree $A
r nix-store -q --graph $A
r nix-store -q --graphml $A
r nix-store -q --roots $A
r nix-store -q --deriver $A
r nix-store -q --valid-derivers $A
r nix-store -q --outputs $(nix-instantiate d.nix -A two)
r nix-store -q --requisites --include-outputs $(nix-instantiate d.nix -A uses)
r nix-store -q --referrers-closure $(nix-build --no-out-link d.nix -A a)
r nix-store -q --frob $A
r nix-store --frob
r nix-store -q
r nix-store --read-log $A
r nix-store --read-log $T/file
r nix-store --verify --check-contents
r nix-store --verify-path $A
r nix-store --dump $A $A
r nix-store --add-fixed
r nix-store --gc --print-dead --max-freed 1
r nix-store --gc --max-freed 1x
r nix-store --optimise
r nix store make-content-addressed $A
r nix store make-content-addressed --json $A
r nix store ping
r nix store delete $A --ignore-liveness
r nix-collect-garbage --dry-run -d
r nix-collect-garbage --delete-older-than
r nix-collect-garbage --delete-older-than 3x
r nix-collect-garbage --delete-older-than 30d
s 'nix-collect-garbage -d 2>/dev/null; nix-env --list-generations | wc -l'

# BLAKE3 is experimental.
OLD=$NIX_CONFIG; export NIX_CONFIG="$NIX_CONFIG
extra-experimental-features = blake3-hashes"
printf 'some contents\n' > b3
r nix-hash --type blake3 --flat b3
r nix hash path --algo blake3 b3
r nix-store --add-fixed blake3 b3
r nix store add --hash-algo blake3 b3
r nix-store -q --binding hash $(nix-instantiate --expr 'derivation { name = "b"; system = "x"; builder = "b"; outputHash = "blake3-"; outputHashAlgo = "blake3"; }')
r nix eval --expr 'builtins.hashString "blake3" "x"'
r nix eval --impure --expr "builtins.hashFile \"blake3\" $T/b3"
r nix hash convert --hash-algo blake3 --to sri $(nix-hash --type blake3 --flat b3)
export NIX_CONFIG=$OLD
r nix eval --expr 'builtins.hashString "blake3" "x"'
r nix eval --expr 'builtins.hashString "nope" "x"'
r nix eval --expr 'builtins.convertHash { hash = "zz"; hashAlgo = "nope"; toHashFormat = "sri"; }'
r nix eval --expr '(derivation { name = "b"; system = "x"; builder = "b"; outputHash = ""; outputHashAlgo = "nope"; }).outPath'
r nix eval --expr '(derivation { name = "b"; system = "x"; builder = "b"; outputHash = "zz"; outputHashAlgo = "sha256"; }).outPath'
