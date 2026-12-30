# Settings that change what is evaluated, built, fetched and kept.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > b.nix <<X
let d = name: extra: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \$name > \$out" ]; } // extra);
in rec {
  a = d "a" { };
  uses = d "uses" { x = a; };
  local = d "local" { allowSubstitutes = false; };
  time = d "time" { args = [ "-c" "echo \$PWD \$\$ \$RANDOM > \$out" ]; };
  env = d "env" { impureEnvVars = [ "SOME_VALUE" ]; args = [ "-c" "echo \$SOME_VALUE >&2; echo -n \$SOME_VALUE > \$out" ];
    outputHashAlgo = "sha256"; outputHashMode = "flat"; outputHash = builtins.hashString "sha256" "given"; };
}
X
mkdir -p tree; echo contents > tree/f
# Evaluation.
r nix eval --option eval-system x86_64-linux --impure --expr builtins.currentSystem
r nix eval --eval-system x86_64-linux --impure --expr builtins.currentSystem
r nix eval --option warn-short-path-literals true --impure --expr 'tree/f'
r nix eval --option trace-verbose true --expr 'builtins.traceVerbose "x" 1'
r nix eval --option warn-large-path-threshold 10 --impure --expr '"${./tree}"'
r nix eval --option warn-large-path-threshold 10000 --impure --expr '"${./tree}"'
r nix eval --option impure-env A=b --expr 1
r nix eval --option auto-allocate-uids true --expr 1
# The configuration of flakes.
mkdir fl; cat > fl/flake.nix <<X
{
  outputs = _: { x = 1; packages.$SYS.default = derivation { name = "p"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo > \$out" ]; }; };
  nixConfig = { max-jobs = 0; bash-prompt = "x"; substituters = [ ]; cores = 3; keep-going = true; };
}
X
r nix eval path:$T/fl#x
r nix build --no-link path:$T/fl
r nix build --no-link --accept-flake-config path:$T/fl
r nix flake lock path:$T/fl
q nix flake metadata path:$T/fl
q nix flake show path:$T/fl
mkdir -p $HOME/.local/share/nix
echo '{"max-jobs":{"0":true},"cores":{"3":false}}' > $HOME/.local/share/nix/trusted-settings.json
r nix build --no-link path:$T/fl
rm $HOME/.local/share/nix/trusted-settings.json
r nix build --no-link --no-print-missing path:$T/fl
# Which paths a collection keeps.
r nix-build b.nix -A uses
r nix-store --gc --print-dead
r nix-store --gc --print-live
r nix-store --gc --print-dead --option keep-derivations false
r nix-store --gc --print-live --option keep-outputs true
r nix-store --gc
r nix-collect-garbage --option keep-derivations false
r nix-store --gc --print-live
# Substitution.
r nix-build b.nix -A local -A a --no-out-link
r nix copy --to file://$T/cache --no-check-sigs -f b.nix local a
r nix-store --gc --option keep-derivations false
C="--option substituters file://$T/cache --option require-sigs false"
r nix-build b.nix -A a --no-out-link --dry-run $C
r nix-build b.nix -A local --no-out-link --dry-run $C
r nix-build b.nix -A local --no-out-link --dry-run $C --option always-allow-substitutes true
r nix-build b.nix -A local --no-out-link $C
r nix-store --delete $(nix-instantiate --eval --raw b.nix -A local)
r nix-build b.nix -A local --no-out-link $C --option always-allow-substitutes true
# The values of impure variables.
OLD=$NIX_CONFIG; export NIX_CONFIG="$NIX_CONFIG
extra-experimental-features = configurable-impure-env"
r nix-build b.nix -A env --no-out-link --option impure-env SOME_VALUE=given
# The features a setting needs count where it is set.
export NIX_CONFIG="$NIX_CONFIG
impure-env = SOME_VALUE=given"
r nix --option experimental-features nix-command eval --expr 1
export NIX_CONFIG="$OLD
impure-env = SOME_VALUE=given"
r nix eval --expr 1
export NIX_CONFIG=$OLD
# A rebuild that differs.
r nix-build b.nix -A time --no-out-link
r nix-build b.nix -A time --no-out-link --check --option run-diff-hook false --option diff-hook $T/none.sh
# Mirrors of downloads by hash.
mkdir -p mirror/sha256; h=$(printf mirrored | shasum -a 256 | cut -d' ' -f1); printf mirrored > mirror/sha256/$h
cat > f.nix <<X
derivation { name = "dl"; system = "builtin"; builder = "builtin:fetchurl"; url = "file://$T/nowhere"; outputHashMode = "flat"; outputHashAlgo = "sha256"; outputHash = "$h"; }
X
r nix-build f.nix --no-out-link --option hashed-mirrors file://$T/mirror
# Links between files with the same contents.
r nix-build b.nix -A a --no-out-link --option auto-optimise-store true
r nix store add --option auto-optimise-store true tree
r nix store add --option auto-optimise-store true --name other tree
s 'for f in $(nix eval --impure --raw --expr "\"\${./tree}\""); do ls -l $f/f | cut -d" " -f2-3; done; ls $T/../store/.links 2>/dev/null | wc -l'
# Collections that start when space is short.
echo 1000 > free
export _NIX_TEST_FREE_SPACE_FILE=$T/free
s 'nix store add --name more tree --option min-free 2000 --option max-free 3000 2>&1 | grep -E "^(running|deleted)"'
unset _NIX_TEST_FREE_SPACE_FILE
# The file of nix-shell.
mkdir sh; cat > sh/shell.nix <<X
(import ../b.nix).a // { }
X
echo 'throw "default"' > sh/default.nix
cd sh
q nix-shell --run true --option nix-shell-always-looks-for-shell-nix false
q nix-shell $T/sh --run true --option nix-shell-always-looks-for-shell-nix false
cd ..
