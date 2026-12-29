# Errors of evaluations with their positions and traces.
cat > a.nix <<'N'
let
  x = 1;
  f = y: { z, w ? 2 }: with { v = 5; }; assert y != 3; if y > 3 then throw "too much: ${toString y}" else y + z + v;
  set = { a.b = 1; c = { d = throw "deep"; }; };
in
{
  bad = f 4 { z = 2; };
  worse = f 3 { z = 2; };
  missing = { a.b = 1; }.a.c;
  missing2 = set.a.b.c;
  deep = set.c.d;
  viaset = (import ./c.nix).p.q;
  type = 1 + "a";
  type2 = "a" + 1;
  type3 = [ ] + 1;
  type4 = 1 < "a";
  type5 = { } // 1;
  type6 = [ ] ++ 1;
  type7 = !1;
  type8 = -"a";
  type9 = 1 && true;
  type10 = if 1 then 2 else 3;
  type11 = 1 * "b";
  arg = f 1 { };
  arg2 = f 1 { z = 1; u = 2; };
  arg3 = f 1 2;
  notfun = 1 2;
  head = builtins.head [ ];
  elem = builtins.elemAt [ 1 ] 4;
  loop = let l = l + 1; in l;
  loop2 = let l = l; in l;
  loop3 = let l = { a = l.a; }; in l.a;
  loop4 = rec { a = b; b = a; }.a;
  undef = with { }; nothing;
  abort = abort "stop";
  imp = import ./b.nix;
  imp2 = import ./none.nix;
  assert1 = assert false; 1;
  assert2 = assert { a = 1; } == { a = 2; }; 1;
  assert3 = assert builtins.elem 1 [ 2 ] || (x: x) false; 1;
  assert4 = assert x == 2 && true; 1;
  map1 = builtins.map (n: n.foo) [ { } ];
  sort = builtins.sort (a: b: a) [ 1 2 ];
  str = "a${{ }}";
  str2 = "a${1}";
  div = 1 / 0;
  drv = (derivation { name = "x"; }).outPath;
  drv2 = (derivation { name = "x"; system = "s"; builder = throw "b"; }).outPath;
  json = builtins.fromJSON "{";
  toml = builtins.fromTOML "a = ";
  attr = builtins.getAttr "a" { };
  dyn = { ${null} = 1; ${1} = 2; };
  has = { a = 1; } ? "${1}";
  str3 = builtins.substring (-1) 2 "a";
  int = builtins.add 1 "a";
  cat = builtins.concatStringsSep "," [ 1 ];
  fold = builtins.foldl' (a: b: a + b) 0 [ 1 "x" ];
  gen = builtins.genList (i: throw "g") 1;
  lst = builtins.listToAttrs [ { name = "a"; } ];
  seq = builtins.seq (throw "s") 1;
  dseq = builtins.deepSeq { a.b = throw "s"; } 1;
}
N
echo 'let k = 3; in throw "in a file ${toString k}"' > b.nix
echo '{ p = { q = throw "q"; }; }' > c.nix
for a in bad worse missing missing2 deep viaset type type2 type3 type4 type5 type6 type7 type8 type9 type10 type11 \
  arg arg2 arg3 notfun head elem loop loop2 loop3 loop4 undef abort imp imp2 assert1 assert2 assert3 assert4 map1 \
  sort str str2 div drv drv2 json toml attr dyn has str3 int cat fold gen lst seq dseq; do
  r nix eval -f a.nix $a
  r nix eval --show-trace -f a.nix $a
done
# What messages may be, and strings with a context.
for e in 'throw 1' 'builtins.tryEval (throw null)' 'abort 1' 'builtins.tryEval (throw ./missing)' \
  'builtins.addErrorContext 1 (throw "x")' 'builtins.addErrorContext "c" (throw "x")' 'assert ./a == ./b; 1' \
  'let d = builtins.toFile "f" "y"; in builtins.replaceStrings [ "${d}" ] [ "@" ] "path ${d}/bin"'; do
  r nix-instantiate --eval --strict -E "$e"
done
