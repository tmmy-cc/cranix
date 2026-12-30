# `nix build`, `nix eval`, `nix derivation` and `nix-build`, `nix-instantiate`.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > x.nix <<N
{ n ? "d", big ? false }: let
  mk = name: attrs: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \$name > \$out" ]; } // attrs);
in rec {
  one = mk n { };
  multi = mk "multi" { outputs = [ "out" "dev" "doc" ]; args = [ "-c" "echo o > \$out; echo v > \$dev; echo c > \$doc" ]; };
  chosen = multi // { meta.outputsToInstall = [ "dev" ]; };
  spec = multi // { outputSpecified = true; outputName = "doc"; };
  nested.x = mk "nested" { };
  list = [ one nested.x ];
  num = 5; str = "s"; path = ./x.nix; ctx = "\${one}"; ctxfile = "\${multi.dev}"; two = "\${one}\${multi}";
  fails = mk "fails" { args = [ "-c" "echo oops >&2; exit 3" ]; };
  dependent = mk "dependent" { x = fails; };
  noout = mk "noout" { args = [ "-c" ":" ]; };
  fixed = mk "fixed" { outputHash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; };
  func = { a }: mk "f-\${a}" { };
  thrown = throw "no";
  refs = mk "refs" { inherit one; allowedReferences = [ ]; args = [ "-c" "echo \$one > \$out" ]; };
  sys = mk "sys" { system = "sparc-solaris"; };
  attrs = mk "attrs" { __structuredAttrs = true; list = [ 1 2 ]; args = [ "-c" ". \$NIX_ATTRS_SH_FILE; echo \$name > \\\${outputs[out]}" ]; };
}
N
for a in one multi chosen spec nested nested.x list num str path ctx ctxfile two fails dependent noout fixed func thrown refs sys attrs nope list.1; do
  r nix build -f x.nix $a --no-link --print-out-paths
  r nix-build x.nix -A $a --no-out-link
done
r nix build -f x.nix
r nix build -f x.nix one multi^dev --print-out-paths
s 'ls -d result*'; rm -f result*
r nix build -f x.nix 'multi^*' --print-out-paths --out-link o
s 'ls -d o*'
r nix build -f x.nix 'multi^nope' --no-link
r nix build -f x.nix one --json --no-link
r nix build -f x.nix one --argstr n other --no-link --print-out-paths
r nix build -f x.nix one --arg n '"b" + "c"' --no-link --print-out-paths
r nix build -f x.nix one --argstr zz 1 --no-link
r nix build -f x.nix fails one --keep-going --no-link
r nix build -f x.nix func --argstr a z --no-link --print-out-paths
r nix build --expr '(import '$T'/x.nix { }).one' --impure --no-link --print-out-paths
r nix build --expr '1 +'
r nix build -f nope.nix
r nix build -f x.nix one --nope
r nix build $T/x.nix
r nix build --dry-run -f x.nix one --argstr n dry
r nix-build x.nix -A one -A multi -o oo
s 'ls -d oo*'
r nix-build x.nix -A one --argstr n zz --dry-run
r nix-build x.nix -A one --check --no-out-link
r nix-build -E '(import ./x.nix { }).one' --no-out-link
r nix-build x.nix -A nested --no-out-link
r nix-build nope.nix
r nix-build x.nix -A

r nix-instantiate x.nix -A one
r nix-instantiate x.nix -A multi.dev
r nix-instantiate x.nix -A list
r nix-instantiate x.nix -A num
r nix-instantiate --eval x.nix -A num
r nix-instantiate --eval x.nix -A str --raw
r nix-instantiate --eval x.nix -A one.name --json
r nix-instantiate --eval --strict -E '{ a = [ 1 { b = 2; } ]; f = x: x; }'
r nix-instantiate --eval --xml --strict -E '{ a = [ 1 null 1.5 true ./x.nix ]; f = x: x; g = { a, b ? 1, ... }@c: a; }'
r nix-instantiate --eval -E '{ a = 1 + 1; }'
r nix-instantiate --eval --json -E 'x: x'
r nix-instantiate --parse -E 'let a = 1; in { inherit a; b.c = "x${toString a}"; }'
r nix-instantiate --find-file nope
r nix-instantiate --find-file nixpkgs -I nixpkgs=$T
r nix-instantiate x.nix -A one --add-root rt
s 'ls -d rt*'

r nix eval -f x.nix num
r nix eval -f x.nix str --raw
r nix eval -f x.nix one.drvPath
r nix eval -f x.nix one --json
r nix eval -f x.nix one
r nix eval -f x.nix list
r nix eval -f x.nix num --apply 'x: x * 2'
r nix eval -f x.nix num --apply 'x: y'
r nix eval -f x.nix thrown
r nix eval -f x.nix nested --apply builtins.attrNames --json
r nix eval -f x.nix path --json
r nix eval --expr '{ a = 1; b.c = "x"; }' --write-to wr
r nix eval --expr '{ a = "x"; b.c = "y"; }' --write-to wr
s 'cat wr/a wr/b/c; find wr | sort'
r nix eval --expr '{ a = "x"; }' --write-to wr
r nix eval --expr '{ ".." = "x"; }' --write-to wr2
r nix eval --expr '1' --raw
r nix eval --expr '"a" + 1'
r nix eval --expr '{ a = 1; }' a
r nix eval --expr '{ a = 1; }' b
r nix eval --expr 'builtins.currentSystem'
r nix eval --expr '[ 1 (throw "x") ]'
r nix eval --expr '{ x = throw "x"; }' --json
s 'echo "1 + 1" | nix eval --file -'
s 'echo "1 + 1" | nix eval --expr - '

r nix derivation show -f x.nix one
s "nix derivation show -f x.nix dependent -r | python3 -c 'import json, sys; print(sorted(d[\"name\"] for d in json.load(sys.stdin)[\"derivations\"].values()))'"
r nix derivation show -f x.nix attrs
r nix derivation show -f x.nix fixed
r nix derivation show -f x.nix num
r nix derivation show $(nix-instantiate x.nix -A multi)
r nix derivation show $(nix-build x.nix -A one --no-out-link)
r nix derivation show /nope
nix derivation show -f x.nix one > d.json
s 'nix derivation add < d.json'
s 'python3 -c "import json; d=json.load(open(\"d.json\")); print(json.dumps(list(d[\"derivations\"].values())[0]))" > e.json; nix derivation add < e.json'
s 'sed s/sh/bash/ e.json | nix derivation add'
s 'echo "{}" | nix derivation add'
s 'echo "[" | nix derivation add'
for k in name version outputs inputs system builder args env; do
  s "python3 -c \"import json; d=json.load(open('e.json')); d.pop('$k', None); print(json.dumps(d))\" | nix derivation add"
  s "python3 -c \"import json; d=json.load(open('e.json')); d['$k']=7; print(json.dumps(d))\" | nix derivation add"
done
r nix derivation nope
# Sets that contain themselves, derivations that show up twice, several
# failed builds and options that only some commands take.
cat > walk.nix <<X
let
  d = name: script: derivation { inherit name; system = "$(nix eval --impure --raw --expr builtins.currentSystem)"; builder = "/bin/sh"; args = [ "-c" script ]; };
  ok = d "ok" "echo > \$out"; ok2 = d "ok2" "echo > \$out"; bad = d "bad" "exit 1"; bad2 = d "bad2" "exit 1";
in {
  loop = let x = { recurseForDerivations = true; y = x; }; in x;
  dup = [ ok ok ]; same = { a = ok; b = ok; c = ok2; }; fail = [ bad ok bad2 ];
  l = [ ];
}
X
s 'nix-instantiate walk.nix -A loop --option max-call-depth 200 2>&1 | grep -c "max-call-depth exceeded"'
r nix-instantiate walk.nix -A dup
r nix-instantiate walk.nix -A same --add-root $T/rt
s 'ls -d rt*'
# Several are listed by their hashes.
s "nix-build walk.nix -A fail -k --no-out-link 2>&1 | sed 's/build of .* failed/build of several failed/'; exit \${PIPESTATUS[0]}"
r nix-build walk.nix -A dup --add-root $T/zz --no-out-link
# Several are listed by their hashes.
s "nix build -f walk.nix fail --no-link --log-lines 1 --keep-going 2>&1 | sed 's/build of .* failed/build of several failed/'; exit \${PIPESTATUS[0]}"
r nix eval -f walk.nix l --write-to $T/written
r nix-build walk.nix -A dup --frob
r nix-instantiate walk.nix -A dup --frob
# Options that change nothing, and short ones written together.
for f in --no-gc-warning -kK -KQ --readonly-mode --add-drv-link --pure '--drv-link x' '--exclude x' '-kj 1'; do
  s "nix-build walk.nix -A dup --no-out-link $f"
done
for f in --no-gc-warning -kK -KQ --no-location --raw --json --xml '-kj 1'; do
  s "nix-instantiate walk.nix -A dup $f"
done
# The name a builder is started by.
cat > zero.nix <<X
derivation { name = "zero"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \$0; echo > \$out" ]; }
X
r nix-build zero.nix --no-out-link
