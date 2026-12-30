# `nix upgrade-nix` with a release and a profile of the test's own.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > d.nix <<X
let
  d = name: says: derivation { inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir -p \$out/bin; printf '%s\\n' '#!/bin/sh' '\${says}' > \$out/bin/nix-env; /bin/chmod +x \$out/bin/nix-env" ]; };
in {
  old = d "nix-1.0" "echo nix-env (Nix) 1.0";
  new = d "nix-9.9pre1" "echo \"nix-env (Nix) 9.9\"";
  other = d "nix-9.8" "echo something else";
  fails = d "nix-9.7" "exit 3";
}
X
OLD=$(nix-build --no-out-link d.nix -A old) NEW=$(nix-build --no-out-link d.nix -A new)
OTHER=$(nix-build --no-out-link d.nix -A other) FAILS=$(nix-build --no-out-link d.nix -A fails)
for n in NEW OTHER FAILS; do eval "echo \"{ $SYS = \\\"\$$n\\\"; }\"" > $n.nix; done
echo "{ $SYS = \"$(dirname $NEW)/eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee-nix-9.6\"; }" > MISSING.nix
echo '{ }' > none.nix; echo "{ $SYS = 1; }" > number.nix; echo '{' > broken.nix; echo "{ $SYS = \"/x\"; }" > outside.nix
mkdir -p state/profiles; P=$T/state/profiles/p
nix-env -p $P -i $OLD
u() { r nix upgrade-nix --nix-store-paths-url "file://$T/$1.nix" "${@:2}"; }
u NEW -p $P --dry-run
u NEW --profile $P
r $P/bin/nix-env --version
s "nix-env -p $P --list-generations | wc -l"
u NEW -p $P
for f in OTHER FAILS MISSING none number broken outside; do u $f -p $P; done
s "nix-env -p $P -q"
r nix upgrade-nix --option upgrade-nix-store-path-url file://$T/NEW.nix -p $P --dry-run
r nix upgrade-nix --frob
r nix upgrade-nix frob
r nix upgrade-nix -p
# The profile is that of the nix-env in PATH.
NIX=$(command -v nix)
w() { echo "--- PATH=$1 $2"; PATH=$1:/usr/bin:/bin "$NIX" upgrade-nix --nix-store-paths-url file://$T/$2.nix "${@:3}" 2>&1; echo "status $?"; }
w $T/none NEW --dry-run
w $P/bin NEW --dry-run
ln -s state/profiles/p here
w $T/here/bin NEW --dry-run
w $T/here/bin NEW
mkdir -p plain/bin json/bin made/bin
for d in plain json made; do cp $NEW/bin/nix-env $d/bin/; done
echo '{}' > json/manifest.json; echo '[ ]' > made/manifest.nix
for d in plain json made; do w $T/$d/bin NEW --dry-run; done
