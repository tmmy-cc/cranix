# The debugger: where it stops, what it shows and how it goes on.
d() { echo "--- debug $*"; printf '%s\n' "${INPUT[@]}" | nix eval --impure --debugger "$@" 2>&1; echo "status $?"; }
cat > a.nix <<'N'
let
  x = 1;
  f = y: { z, w ? 2 }: with { v = 5; }; assert y != 3; if y > 3 then throw "too much: ${toString y}" else y + z + v;
in
{
  ok = f 1 { z = 2; };
  bad = f 4 { z = 2; };
  worse = f 3 { z = 2; };
  missing = { a.b = 1; }.a.c;
  type = 1 + "a";
  brk = let q = builtins.break { p = 7; }; in q.p + x;
  try = builtins.tryEval (throw "caught");
  tr = builtins.trace "said" x;
  wn = builtins.warn "careful" x;
  arg = f 1 { };
  head = builtins.head [ ];
  loop = let l = l + 1; in l;
  undef = with { }; nothing;
  abort = abort "stop";
  imp = import ./b.nix;
}
N
echo 'let k = 3; in throw "in a file ${toString k}"' > b.nix
INPUT=(":?")
d -f a.nix brk
INPUT=(":bt" ":env" ":st" "q.p" ":c")
d -f a.nix brk
INPUT=(":st 1" "x" ":st 2" ":q")
d -f a.nix brk
INPUT=("y" "z" "w" ":bt" ":env" ":st 1" ":st 9" ":c")
d -f a.nix bad
INPUT=(":q")
d -f a.nix bad
INPUT=("y" ":env" ":c")
d -f a.nix worse
INPUT=(":bt" ":c")
# Nix has a frame "for debugging purposes" at `missing`, and no position for
# `loop`.
for a in ok type arg head undef abort imp; do d -f a.nix $a; done
INPUT=(":bt" ":c")
d -f a.nix try
d -f a.nix try --ignore-try
d -f a.nix tr
d -f a.nix tr --option debugger-on-trace true
d -f a.nix wn --option debugger-on-trace true
d -f a.nix wn --option debugger-on-warn true
INPUT=(":s" ":s" ":st" ":s" ":s" ":s" ":c")
d -f a.nix ok
INPUT=("throw \"nested\"" "1 +" "2" "n = 5" "n" ":t n" ":c")
d -f a.nix brk
INPUT=()
d -f a.nix brk
INPUT=(":bt" ":c")
d --expr 'let a = 1; in builtins.map (b: builtins.break (a + b)) [ 1 2 ]'
d --expr 'nope'
s 'printf "x = 1\nbuiltins.break x\n:bt\n:c\n1 + 1\n" | nix repl --debugger 2>&1'
s 'printf ":bt\n:env\n" | nix repl 2>&1'
s 'printf ":c\n" | nix build -f a.nix brk --debugger --dry-run 2>&1'
