# What the commands show on a terminal: the progress bar, colours and the
# messages that are hidden there.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > x.nix <<N
let
  mk = name: script: attrs: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" script ]; PATH = "/bin:/usr/bin"; } // attrs);
in rec {
  quick = mk "quick-1.0" "echo hello; echo made > \$out" { };
  slow = mk "slow-1.0" "echo first line; sleep 1; echo second line; sleep 1; echo made > \$out" { };
  phases = mk "phases-2" "echo '@nix { \"action\": \"setPhase\", \"phase\": \"buildPhase\" }' >&\$NIX_LOG_FD; echo compiling; sleep 1; echo made > \$out" { };
  top = mk "top-1.0" "echo top; sleep 1; echo made > \$out" { inherit slow; };
  fails = mk "fails-1.0" "echo oops; echo again; exit 3" { };
  dependent = mk "dependent-1.0" "echo no > \$out" { x = fails; };
  coloured = mk "coloured" "printf '\\\\033[31mred\\\\033[0m\\\\ttab\\\\n'; sleep 1; echo made > \$out" { };
  wide = mk "wide" "echo 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890; sleep 1; echo made > \$out" { };
  warns = builtins.warn "careful" (mk "warns" "echo made > \$out" { });
  traces = builtins.trace "a trace" 1;
  bad = quick.nope;
  thrown = throw "no";
  deep = map (x: x + 1) [ "a" ];
}
N
r nix build -f x.nix quick --no-link
r nix build -f x.nix top --no-link
r nix build -f x.nix phases --no-link
r nix build -f x.nix coloured --no-link
r nix build -f x.nix wide --no-link
r nix store gc --dry-run
r nix build -f x.nix fails --no-link
r nix build -f x.nix dependent --no-link
r nix build -f x.nix fails quick dependent --no-link --keep-going
r nix build -f x.nix fails --no-link -L
r nix build -f x.nix warns --no-link
r nix build -f x.nix bad
r nix build -f nope.nix
r nix eval -f x.nix traces
r nix eval -f x.nix thrown
r nix eval -f x.nix deep
r nix eval -f x.nix deep --show-trace
r nix eval --expr '1 +'
r nix eval --expr 'let a = 1; in b'
r nix-build x.nix -A fails --no-out-link
r nix-build x.nix -A dependent --no-out-link
r nix-build x.nix -A bad
r nix-build x.nix -A nope
r nix-instantiate --eval x.nix -A traces
r nix-store --realise nope
r nix path-info nope
r nix nope
r nix store add x.nix
r nix copy --to file://$T/cache -f x.nix quick
