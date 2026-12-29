# Profiles that `nix-env` makes from expressions and other profiles.
mkdir np
cat > np/default.nix <<'X'
args: let
  r = name: attrs: cmd: derivation ({ inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir -p $out/bin; echo echo hi from ${name} > $out/bin/${name}; /bin/chmod +x $out/bin/${name}" ]; buildCommand = cmd; } // attrs);
  stdenv = derivation { name = "stdenv"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir $out; cat ${./setup.sh} > $out/setup" ]; PATH = "/bin"; };
  me = { runCommand = n: a: c: r n (a // { inherit stdenv; }) c; hello = r "hello" { } ""; pkgs = me; overrideIt = x: x; };
in me
X
echo > np/setup.sh
export NIX_PATH=nixpkgs=$PWD/np
r nix-env -p $T/prof -i -E 'x: (x { }).hello' -f '<nixpkgs>'
r nix-env -p $T/prof -q
r nix-env -p $T/prof2 -i --from-profile $T/prof hello --priority 3
r nix-env -p $T/prof2 -q
s 'nix-env --switch-profile $T/prof; readlink $HOME/.nix-profile'
r nix-env -q
s 'nix-env -S 2>&1 | head -1'
