# `nix-env` and `nix profile`: installing, listing, upgrading and generations.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > p.nix <<N
let mk = name: attrs: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh";
  args = [ "-c" "/bin/mkdir -p \$out/bin; echo \$name > \$out/bin/\${builtins.head (builtins.split "-" name)}" ]; } // attrs);
  two = mk "two-1.0" { outputs = [ "out" "dev" ]; args = [ "-c" "/bin/mkdir -p \$out/bin \$dev/include; echo two > \$out/bin/two; echo h > \$dev/include/h" ]; };
in {
  a = mk "a-1.0" { } // { meta = { description = "the a"; priority = 3; license = [ "x" "y" ]; broken = false; n = 1; f = 1.5; deep = { a = "1"; }; }; };
  a2 = mk "a-2.0" { } // { meta.description = "a newer"; };
  b = mk "b-1.0" { };
  b2 = mk "b-1.1" { };
  clash = mk "clash-1" { args = [ "-c" "/bin/mkdir -p \$out/bin; echo clash > \$out/bin/a" ]; };
  two = two // { meta.outputsToInstall = [ "out" "dev" ]; };
  set = { inner = mk "inner-3" { }; recurseForDerivations = true; };
  other = mk "other-1" { } // { system = "sparc-solaris"; };
}
N
E=$T/envprof
r nix-env -p $E -q
r nix-env -p $E -f p.nix -i a-1.0
r nix-env -p $E -f p.nix -iA b two
r nix-env -p $E -q
r nix-env -p $E -q --out-path
r nix-env -p $E -q --drv-path --system
r nix-env -p $E -q --json
r nix-env -p $E -q --xml --meta
r nix-env -p $E -q --description
r nix-env -p $E -q 'a.*'
r nix-env -p $E -f p.nix -q --compare-versions
r nix-env -p $E -f p.nix -qa
r nix-env -p $E -f p.nix -qaP --description
r nix-env -p $E -f p.nix -qa --json --meta
r nix-env -p $E -f p.nix -qa --xml --meta --out-path
r nix-env -p $E -f p.nix -qa --compare-versions
r nix-env -p $E -f p.nix -qa nothing
r nix-env -p $E -f p.nix -u --dry-run
r nix-env -p $E -f p.nix -u a
r nix-env -p $E -f p.nix -u --leq
r nix-env -p $E -f p.nix -u --eq b
r nix-env -p $E -f p.nix -u --always
r nix-env -p $E -f p.nix -i nothing
r nix-env -p $E -f p.nix -i other
r nix-env -p $E -f p.nix -iA clash
r nix-env -p $E --set-flag priority 1 a
r nix-env -p $E -f p.nix -iA clash
r nix-env -p $E --set-flag active false a
r nix-env -p $E -q
s 'ls envprof/bin'
r nix-env -p $E --set-flag keep true b
r nix-env -p $E --set-flag active maybe a
r nix-env -p $E --set-flag foo
r nix-env -p $E -e b
r nix-env -p $E -e nothing
s 'nix-env -p $E --list-generations | wc -l'
r nix-env -p $E --rollback
r nix-env -p $E --switch-generation 2
r nix-env -p $E -G 99
r nix-env -p $E --delete-generations 3 4
r nix-env -p $E --delete-generations +3 --dry-run
r nix-env -p $E --delete-generations +3
r nix-env -p $E --delete-generations 30d
r nix-env -p $E --delete-generations 99
r nix-env -p $E --delete-generations x
r nix-env -p $E --delete-generations +x
r nix-env -p $E --delete-generations old
s 'nix-env -p $E --list-generations | wc -l'
r nix-env -p $E -f p.nix -irA b2
r nix-env -p $E -q
r nix-env -p $E --set $(nix-build p.nix -A a --no-out-link)
s 'ls envprof/'
r nix-env -p $E -f p.nix --set -A b
r nix-env
r nix-env -p $E -q -i
r nix-env -p $E --nope

P=$T/prof
r nix profile list --profile $P
mkdir fl
cat > fl/flake.nix <<N
{ outputs = _: let p = import ./p.nix; in { packages.$SYS = { default = p.a; inherit (p) b two clash; lib = p.a2; }; }; }
N
cp p.nix fl/p.nix
find fl -exec touch -t 202001010000 {} +
r nix profile add --profile $P path:$T/fl
r nix profile install --profile $P path:$T/fl#b
r nix profile add --profile $P path:$T/fl#b
r nix profile add --profile $P path:$T/fl#two^dev
r nix profile add --profile $P path:$T/fl#two^\*
r nix profile add --profile $P path:$T/fl#clash
r nix profile add --profile $P path:$T/fl#clash --priority 1
r nix profile add --profile $P -f p.nix b2
r nix profile add --profile $P $(nix-build p.nix -A a2 --no-out-link)
r nix profile add --profile $P $(nix-instantiate p.nix -A set.inner)^out
r nix profile add --profile $P --expr '(import '$T'/p.nix).b' --impure
r nix profile add --profile $P path:$T/fl#nope
r nix profile add --profile $P
r nix profile list --profile $P
r nix profile list --profile $P --json
s 'ls prof/bin'
r nix profile upgrade --profile $P b
sed -i.bak 's/b-1.0/b-1.5/' fl/p.nix; rm fl/p.nix.bak
find fl -exec touch -t 202001020000 {} +
r nix profile upgrade --profile $P b
r nix profile upgrade --profile $P --all
r nix profile upgrade --profile $P --regex 'f.*'
r nix profile upgrade --profile $P nothing
r nix profile upgrade --profile $P
r nix profile remove --profile $P clash
r nix profile remove --profile $P nothing
r nix profile remove --profile $P --regex 'b.*'
r nix profile remove --profile $P 0
r nix profile remove --profile $P
r nix profile list --profile $P
s 'nix profile history --profile $P | sed "s/(....-..-..)/DATE/"'
r nix profile diff-closures --profile $P
r nix profile rollback --profile $P
r nix profile rollback --profile $P --to 2
r nix profile rollback --profile $P --to 99
r nix profile list --profile $P
r nix profile wipe-history --profile $P --older-than 1d
r nix profile wipe-history --profile $P --dry-run
r nix profile wipe-history --profile $P
r nix profile wipe-history --profile $P --older-than x
s 'nix profile history --profile $P | sed "s/(....-..-..)/DATE/"'
r nix profile nope
r nix profile
r nix-env -p $P -q
r nix profile list --profile $E
r nix profile add --profile $E path:$T/fl
# Numbers that are none, and too large ones.
r nix profile rollback --to -3
r nix-env --delete-generations 200000000000000d
r nix profile wipe-history --older-than 200000000000000d
# What stays keeps the order that Nix gives it.
for a in a b clash two; do r nix-env -p $T/order -f p.nix -iA $a; done
r nix-env -p $T/order -e two
s "tr '{' '\n' < $T/order/manifest.nix | grep -o ' name = [^;]*'"
