# Builds that fail or that ask for something unusual.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
cat > b.nix <<X
let
  d = name: script: extra: derivation ({ inherit name; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" script ]; } // extra);
in rec {
  a = d "a" "echo a > \$out" { };
  u = d "u" "echo \${a} > \$out" { };
  nobuilder = d "nobuilder" "" { builder = "/no/such/builder"; };
  builtin = d "builtin" "" { builder = "builtin:nope"; };
  killed = d "killed" "echo before; kill -9 \$\$" { };
  term = d "term" "kill -TERM \$\$" { };
  nothing = d "nothing" "echo done" { };
  status = d "status" "echo one; echo two; exit 7" { };
  dir = d "dir" "echo x > \$out; echo y > \$TMPDIR/left; exit 1" { };
  odd = d "odd" "" { exportReferencesGraph = [ "one" ]; };
  badname = d "badname" "" { exportReferencesGraph = [ "a/b" a ]; };
  outside = d "outside" "" { exportReferencesGraph = [ "g" "/tmp" ]; };
  graph = d "graph" "while read -r l; do echo \$l; done < g > \$out" { exportReferencesGraph = [ "g" u ]; };
  system = d "system" "" { system = "vax-vms"; };
  features = d "features" "" { requiredSystemFeatures = [ "quantum" ]; };
  fixed = d "fixed" "echo wrong > \$out" { outputHash = builtins.hashString "sha256" "right"; outputHashAlgo = "sha256"; outputHashMode = "flat"; };
  fixeddir = d "fixeddir" "echo x > \$out; /bin/chmod 755 \$out" { outputHash = builtins.hashString "sha256" "x\n"; outputHashAlgo = "sha256"; outputHashMode = "flat"; };
  fixedref = d "fixedref" "echo \${a} > \$out" { outputHash = builtins.hashString "sha256" "x"; outputHashAlgo = "sha256"; outputHashMode = "recursive"; };
  allowed = d "allowed" "echo \${a} > \$out" { allowedReferences = [ ]; };
  requisites = d "requisites" "echo \${u} > \$out" { allowedRequisites = [ u ]; };
  disallowed = d "disallowed" "echo \${a} > \$out" { disallowedReferences = [ a ]; };
  disallowedr = d "disallowedr" "echo \${u} > \$out" { disallowedRequisites = [ a ]; };
  self = d "self" "echo \$out > \$out" { allowedReferences = [ "out" ]; };
  size = d "size" "echo 0123456789 > \$out" { __structuredAttrs = true; outputChecks.out.maxSize = 5; args = [ "-c" ". \$NIX_ATTRS_SH_FILE; echo 0123456789 > \\\${outputs[out]}" ]; builder = "$(command -v bash)"; };
  file = d "file" "echo \$text; read -r l < \$textPath; echo \$l > \$out" { passAsFile = [ "text" ]; text = "some text"; };
  imp = d "imp" "echo \$FROM_OUTSIDE > \$out" { impureEnvVars = [ "FROM_OUTSIDE" ]; outputHash = builtins.hashString "sha256" "here\n"; outputHashAlgo = "sha256"; outputHashMode = "flat"; };
  slow = d "slow" "echo start; /bin/sleep 30" { };
  loud = d "loud" "i=0; while [ \$i -lt 2000 ]; do echo 0123456789 0123456789; i=\$((i+1)); done; echo > \$out" { };
  wide = d "wide" "i=0; while [ \$i -lt 2000 ]; do printf 0123456789; i=\$((i+1)); done; /bin/sleep 5; echo late >&2; echo > \$out" { };
  all = [ status nothing a ];
}
X
# Nix has no errno to show here on macOS, and hashes a flat output at a
# temporary path.
cat > fix <<'X'
s/nix-[0-9]*-[0-9]*/N/
s/Undefined error: 0/No such file or directory/
s,output path .* should be a,output path should be a,
X
FIX="sed -f fix"
for a in nobuilder builtin killed term nothing status odd badname outside graph system features \
  fixed fixeddir fixedref allowed requisites disallowed disallowedr self size file; do
  s "nix-build b.nix -A $a --no-out-link 2>&1 | $FIX"
  s "nix build -f b.nix $a --no-link --print-out-paths 2>&1 | $FIX"
done
s 'cat $(nix-build b.nix -A graph --no-out-link 2>/dev/null) | sort'
s 'FROM_OUTSIDE=here nix-build b.nix -A imp --no-out-link'
r nix-build b.nix -A slow --no-out-link --timeout 1
r nix-build b.nix -A slow --no-out-link --max-silent-time 1
r nix-build b.nix -A loud --no-out-link --option max-build-log-size 10
s 'nix-build b.nix -A wide --no-out-link --option max-build-log-size 10 2>&1 | grep -v 0123'
s 'nix-build b.nix -A all --no-out-link -k 2>&1 | grep -v "^log\|will be built\|^error: build of" | sort'
s 'nix-build b.nix -A dir --no-out-link -K 2>&1 | sed "s/nix-[0-9]*-[0-9]*/N/"'
r nix-build b.nix -A a --no-out-link --max-jobs 0 --option fallback true
s "nix-build b.nix -A nobuilder --no-out-link -Q 2>&1 | $FIX"
r nix build -f b.nix status --no-link -L
r nix build -f b.nix a u nothing --no-link --keep-going
r nix log -f b.nix status
r nix-store -r --dry-run $(nix-instantiate b.nix -A u)
