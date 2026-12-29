# The exit statuses of failures.
cat > d.nix <<'N'
let d = n: s: derivation { name = n; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" s ]; }; in rec {
  f = d "f" "exit 1";
  g = derivation { name = "g"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ f ]; };
  h = derivation { name = "h"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo x > $out" ]; outputHash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; outputHashAlgo = "sha256"; };
  ok = d "ok" "echo ok > $out";
  r = d "r" "echo $$ > $out";
  i = import f;
  t = d "t" "sleep 10";
  q = d "q" "sleep 9";
}
N
q() { echo "--- $*"; "$@" >/dev/null 2>&1; echo "status $?"; }
q nix build -f d.nix f
q nix build -f d.nix g
q nix build -f d.nix h
q nix-build d.nix -A f
q nix-build d.nix -A h
q nix build -k -f d.nix f ok h
q nix-build d.nix -A ok --no-out-link
q nix-build d.nix -A r --no-out-link
q nix-build --check d.nix -A r --no-out-link
q nix build --rebuild -f d.nix r
q nix shell -f d.nix f -c true
q nix run -f d.nix f
q nix copy --to file://$T/c -f d.nix f
q nix eval -f d.nix nope
q nix-store -r $(nix-instantiate d.nix -A f 2>/dev/null)
q nix-store -r $(nix-instantiate d.nix -A h 2>/dev/null)
q nix-store -r --check $(nix-instantiate d.nix -A r 2>/dev/null)
q nix nope
q nix-env -f d.nix -iA f
q nix-env -f d.nix -iA h
q nix profile add -f d.nix f
q nix flake check /nope
q nix eval -f d.nix i
q nix-instantiate d.nix -A i
q nix build -f d.nix i
q nix-build d.nix -A i
q nix-build d.nix -A t --timeout 1
q nix-build d.nix -A q --max-silent-time 1
q nix-build d.nix -A f -A t --timeout 1 -k
q nix-build d.nix -A f -A h -k -j1
q nix-shell -p 1
q nix develop -f d.nix --timeout 1 t
q nix-build d.nix -A nope
q nix store repair /nope
