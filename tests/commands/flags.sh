# The options that commands take, and those that they refuse.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > d.nix <<X
{ x ? "none" }: rec {
  a = derivation { name = "a-1"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo a > \$out" ]; };
  b = derivation { name = "b-2"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \$a > \$out; echo noise" ]; inherit a; };
  given = x;
}
X
echo hello > file; mkdir -p tree/sub; echo t > tree/sub/t
A=$(nix-build --no-out-link d.nix -A a) B=$(nix-build --no-out-link d.nix -A b)
nix nar pack tree > tree.nar
mkdir flake empty
cat > flake/flake.nix <<X
{
  outputs = { self }: {
    formatter.$SYS = derivation { name = "f"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir -p \$out/bin; echo '#!/bin/sh' > \$out/bin/f; echo 'echo formats \"\$@\"' >> \$out/bin/f; /bin/chmod +x \$out/bin/f" ]; };
    packages.$SYS.default = self.formatter.$SYS;
  };
}
X
# Nothing runs with an option that the command does not have.
for c in "build" "bundle" "config check" "config show" "copy" "derivation add" "derivation show" "develop" "edit" "env shell" "shell" \
  "eval" "flake archive" "flake check" "flake clone" "flake info" "flake init" "flake lock" "flake metadata" "flake new" "flake prefetch" \
  "flake prefetch-inputs" "flake show" "flake update" "fmt" "formatter build" "formatter run" "hash convert" "hash file" "hash path" \
  "hash to-base16" "hash to-base32" "hash to-base64" "hash to-sri" "key convert-secret-to-public" "key generate-secret" "log" "nar cat" \
  "nar dump-path" "nar ls" "nar pack" "path-info" "print-dev-env" "profile add" "profile diff-closures" "profile history" "profile list" \
  "registry add" "registry list" "registry pin" "registry remove" "registry resolve" "repl" "run" "search" "store add" "store add-file" \
  "store add-path" "store build-trace info" "store cat" "store copy-log" "store copy-sigs" "store diff-closures" "store dump-path" \
  "store info" "store ls" "store make-content-addressed" "store path-from-hash-part" "store prefetch-file" "store sign" "store verify" \
  "why-depends" "daemon"; do
  r nix $c --frob
  r nix -L --refresh $c --debug --no-net -vv --frob
  r nix $c -Lz
  r nix $c --option cores
done
s 'ls -A empty; cd empty && nix flake init --frob; ls -A'
r nix --impure eval --expr 1
r nix store --json info
r nix flake --frob
r nix frob --frob
r nix store frob --frob
r nix eval --expr
r nix eval --arg x
r nix eval --expr=1
r nix registry list -- --frob
r nix hash file -- --frob
# The old names of commands.
r nix hash-file file
r nix hash-path tree
r nix to-base16 --type sha256 "$(nix hash file --base32 file)"
r nix cat-nar tree.nar /sub/t
r nix ls-nar tree.nar /sub
r nix cat-store $A
r nix ls-store -l $A
r nix add-to-store file
r nix show-derivation $A
r nix show-config --frob
r nix copy-sigs --frob
r nix sign-paths --frob
r nix diff-closures $A $B
r nix verify --no-trust $A
r nix ping-store
s 'nix dump-path $A | nix hash file --base16 /dev/stdin | wc -c'
r nix install --frob
# Options that the commands had not all had.
r nix --debug --refresh --print-build-logs eval --expr 1
r nix -L eval -Lv --expr 1
r nix eval --repair --expr 1
r nix -j 4 eval -j2 --expr 1
r nix -j4 hash file file
r nix --cores 2 path-info /nix/store/none
r nix hash file -j 1 file
r nix path-info --repair $A
r nix path-info --pretty $A
r nix nar ls --json --pretty -R tree.nar /
r nix nar ls --json --no-pretty tree.nar /
r nix store ls --json --pretty $A
r nix derivation show --pretty $A
r nix derivation show --no-pretty $A
s 'nix derivation show $A | python3 -c "import json, sys; print(json.dumps(list(json.load(sys.stdin)[\"derivations\"].values())[0]))" > a.json; nix derivation add --dry-run < a.json; nix derivation add < a.json'
s 'nix key generate-secret --key-name k1 --quiet | cut -d: -f1'
r nix key generate-secret
r nix store add --dry-run tree
r nix store add-path --dry-run tree --name other
r nix store add-file --dry-run file
r nix store add --dry-run --mode flat --hash-algo sha1 file
r nix store add --dry-run --mode text file
s 'nix path-info $(nix store add --dry-run tree)'
s 'echo $A | nix profile add --stdin; nix profile list'
s 'nix profile add --stdin < /dev/null; nix profile list'
s 'echo "d.nix" | nix repl --stdin --frob'
r nix why-depends $B $A
r nix why-depends --derivation $B $A
r nix why-depends --derivation -f d.nix b a
r nix store diff-closures -f d.nix a b
r nix store diff-closures --derivation -f d.nix a b
r nix store diff-closures --expr '"${builtins.storeDir}"' a
r nix store diff-closures $A
r nix store diff-closures $A $B $A
r nix store diff-closures $A $(dirname $A)/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-none
r nix store diff-closures $(nix-instantiate d.nix -A a) $B
r nix store repair --recursive $B
s "nix store repair --all 2>&1 | grep error | cut -d\\' -f1"
r nix store repair --all $A
r nix store repair --derivation -f d.nix a
for o in "" --all --derivation -r --json; do
  r nix store build-trace info $o
  r nix store build-trace info $o -f d.nix a
  r nix --extra-experimental-features ca-derivations store build-trace info $o -f d.nix b
done
r nix --extra-experimental-features ca-derivations store build-trace info --all
r nix eval -f d.nix given --arg-from-file x $T/file
r nix eval -f d.nix given --arg-from-file x $T/none
r nix eval --expr 1 --arg-from-file x $T/none
r nix hash file file --offline
cd flake
r nix fmt -- a b
r nix fmt --pretty --repair a
r nix fmt --override-flake a b
r nix fmt --override-input a b
r nix formatter build --no-link
r nix formatter build --impure --no-link --expr '(import ../d.nix {}).a'
r nix run . -L -- --frob -x
r nix shell . -L -c f --frob --pretty -Lz
s 'nix shell . --command f --pretty'
r nix bundle -B $T/none
r nix develop --frob -c true
r nix daemon --force-trusted --frob
r nix daemon --default-trust --stdio
r nix daemon --process-ops --stdio
r nix daemon --stdio --socket-path $T/sock
r nix-daemon --force-trusted --stdio
r nix-daemon --default-trust --stdio
r nix-daemon --process-ops --stdio
