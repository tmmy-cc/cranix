# Development shells, which need a bash from the store.
B=$(readlink -f "$(command -v bash)")
mkdir -p sd; cat > sd/setup <<'N'
export PATH=/usr/bin:/bin
arr=("a b" c); declare -A map=([k]="v w")
runHook() { eval "${!1}"; }
greet() { echo "hi $1"; }
N
cat > d.nix <<N
rec { std = builtins.path { path = ./sd; name = "std"; };
  dep = derivation { name = "dep"; system = builtins.currentSystem; builder = "/bin/sh"; args = ["-c" "echo dep > \$out"]; };
  a = derivation { name = "a"; system = builtins.currentSystem; builder = "$B"; args = ["-c" "exit 1"]; stdenv = std; outputs = ["out" "dev"]; inherit dep; shellHook = "echo hooked"; odd = "q' \"x\" \\n
 y"; buildPhase = "echo building \$name"; };
  s = derivation { name = "s"; system = builtins.currentSystem; builder = "$B"; args = ["-c" "exit 1"]; stdenv = std; __structuredAttrs = true; list = [1 "a b"]; m = { a = "b"; }; outputs = ["out"]; }; }
N
cat > flake.nix <<'N'
{ nixConfig.bash-prompt = "P>"; outputs = _: { packages.aarch64-darwin.default = (import ./d.nix2).a; }; }
N
r nix print-dev-env -f d.nix a
r nix print-dev-env -f d.nix s
r nix develop -f d.nix a -c env
r nix develop -f d.nix a -c sh -c 'echo $odd $out $dev $name; echo $PATH'
r nix develop -f d.nix a --build
r nix develop -f d.nix a --phase build -c x
r nix develop -f d.nix s -c sh -c 'cat $NIX_ATTRS_JSON_FILE'
D=$(nix eval --raw -f d.nix dep.outPath)
r nix develop -f d.nix a --redirect dep ./rd -c sh -c 'echo $dep'
s 'nix print-dev-env -f d.nix a --redirect std ./rd --redirect s ./rs --json | tr , "\n" | grep -v "/bin\|/builds/\|:.[0-9]"'
r nix develop --profile ./prof -f d.nix a -c true
r nix develop ./prof -c sh -c 'echo $name'
r nix develop $(nix path-info --derivation -f d.nix a) -c sh -c 'echo $name'
r nix develop -f d.nix dep -c sh -c 'echo $name'
s 'nix path-info --derivation -f d.nix a | nix derivation show --stdin'
nix derivation show -f d.nix dep > j; python3 -c 'import json;j=json.load(open("j"));print(json.dumps(list(j["derivations"].values())[0]))' > j1
s 'nix derivation add --dry-run < j1'
mkdir es
r nix build -f d.nix dep --eval-store $T/es --print-out-paths --no-link
r nix eval --eval-store $T/es -f d.nix dep.drvPath
