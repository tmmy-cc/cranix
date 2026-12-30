# Flakes: inputs and their locks, what they show, and what runs from them.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
export GIT_AUTHOR_NAME=a GIT_AUTHOR_EMAIL=a@example.org GIT_COMMITTER_NAME=a GIT_COMMITTER_EMAIL=a@example.org
export GIT_AUTHOR_DATE='2020-01-01T00:00:00Z' GIT_COMMITTER_DATE='2020-01-01T00:00:00Z' GIT_CONFIG_NOSYSTEM=1
mkdir base mid top other sub sub/dir
echo '{ description = "base"; outputs = _: { v = 1; lib.f = x: x; }; }' > base/flake.nix
echo '{ outputs = _: { v = 2; }; }' > other/flake.nix
echo '{ outputs = _: { v = 3; }; }' > sub/dir/flake.nix
cat > mid/flake.nix <<N
{ inputs.base.url = "path:$T/base"; inputs.extra.url = "path:$T/other"; outputs = { self, base, extra }: { v = [ base.v extra.v ]; }; }
N
cat > top/flake.nix <<N
{
  description = "the top";
  inputs = {
    base.url = "path:$T/base";
    mid = { url = "path:$T/mid"; inputs.base.follows = "base"; };
    raw = { url = "path:$T/other"; flake = false; };
    sub.url = "path:$T/sub?dir=dir";
  };
  outputs = { self, base, mid, raw, sub }: let
    mk = n: s: derivation { name = n; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" s ]; };
    prog = n: s: mk n "/bin/mkdir -p \$out/bin; echo '#!/bin/sh' > \$out/bin/\${n}; echo '\${s}' >> \$out/bin/\${n}; /bin/chmod +x \$out/bin/\${n}";
  in {
    v = [ base.v mid.v sub.v (builtins.readFile "\${raw}/flake.nix") ];
    packages.$SYS = { default = prog "main" "echo main \"\$@\"; exit \''\${CODE:-0}"; env = prog "envy" "echo A=\\\$A B=\\\$B HOME=\\\${HOME-none}"; kill = prog "kill" "kill -9 \\\$\\\$"; };
    apps.$SYS = { tool = { type = "app"; program = "\${self.packages.$SYS.default}/bin/main"; meta.description = "a tool"; }; };
    odd = { bad = { program = "x"; }; app = { type = "app"; }; };
    checks.$SYS.ok = mk "ok" "echo ok > \$out";
    devShells.$SYS.default = mk "shell" "";
    formatter.$SYS = self.packages.$SYS.default;
    hydraJobs = { a.$SYS = mk "job" ""; nest.b = mk "job2" ""; };
    legacyPackages.$SYS.old = mk "old" "";
    overlays.default = final: prev: { };
    nixosModules.m = { };
    nixosConfigurations.host.config.system.build.toplevel = mk "nixos-1" "";
    templates.t = { path = ./.; description = "a template"; };
    lib = 1;
    defaultPackage.$SYS = mk "dp" "";
  };
}
N
find . -exec touch -t 202001010000 {} +
F=path:$T/top
r nix flake metadata $F --no-write-lock-file
r nix flake metadata $F --no-write-lock-file --json
s '[ -e top/flake.lock ] && echo lock'
r nix flake lock $F
r cat top/flake.lock
r nix flake lock $F
r nix flake info $F
r nix flake show $F
r nix flake show $F --all-systems --json
r nix flake show $F --legacy
r nix flake show path:$T/base
r nix eval $F#v
r nix eval $F#v --override-input base path:$T/other
r nix eval $F#v --override-input base/none path:$T/other
r nix eval $F#v --override-flake path:$T/base path:$T/other
r nix eval $F#v --no-update-lock-file --override-input mid/extra path:$T/base
r nix eval base#v --inputs-from $F
echo '{ description = "newer"; outputs = _: { v = 10; }; }' > base/flake.nix
r nix flake update --flake $F raw
r nix flake update --flake $F base
r nix flake update --flake $F nope
r nix eval $F#v
echo '{ outputs = _: { v = 20; }; }' > other/flake.nix
r nix flake lock $F --update-input raw
r nix flake update --flake $F
r nix flake update $F
r nix flake lock $F --output-lock-file $T/out.lock --override-input sub path:$T/base
s 'cmp out.lock top/flake.lock'
r nix flake lock $F --reference-lock-file $T/out.lock --output-lock-file $T/out2.lock
r cmp out.lock out2.lock
r nix flake check $F --no-build
r nix flake check path:$T/mid
mkdir checks
cat > checks/flake.nix <<N
{ outputs = _: let d = n: s: a: derivation ({ name = n; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" s ]; } // a); in {
  checks.$SYS = { good = d "good" "echo no; exit 1" { }; bad = d "bad" "echo > \$out" { exportReferencesGraph = "x"; }; };
}; }
N
r nix flake check path:$T/checks
r nix flake prefetch path:$T/base
r nix flake prefetch path:$T/base --json --out-link pre
r cat pre/flake.nix
r nix flake prefetch-inputs $F
r nix flake archive $F --dry-run
r nix flake archive $F --json --no-check-sigs --to file://$T/arch
r nix flake clone path:$T/base --dest cl
r cat cl/flake.nix
r nix flake clone path:$T/base --dest cl
r nix flake clone path:$T/base

r nix run $F
r nix run $F a b
r nix run $F -- a b
s 'CODE=3 nix run $F'
r nix run $F#tool
r nix run $F#odd.bad
r nix run $F#odd.app
r nix run $F#nope
r nix run $F#v
s 'A=1 HOME=/h nix run $F#env --ignore-env --set-env-var B 2'
s 'A=1 B=1 nix run $F#env --ignore-env --keep-env-var A'
s 'A=1 B=1 HOME=/h nix run $F#env --unset-env-var B'
r nix run $F#env --set-env-var B 2 --set-env-var B 3
r nix run $F#env --ignore-env --unset-env-var B
r nix run $F#env --set-env-var B
r nix shell $F -c main x
r nix shell $F -c nope
r nix shell $F -c
r nix shell $F#v -c true
s 'SHELL=/usr/bin/env nix shell $F | grep -c "^PATH=.*-main/bin"'
r nix build $F $F#env --print-out-paths
s 'ls -d result*'
r nix build $F#env --out-link rr
r nix build $F --profile $T/prof --no-link
s 'ls prof prof/bin'
r nix build $F --dry-run --json
r nix build $F#nope
r nix build $F#v
r nix build "$F#default^nope"
r nix build $F#default --offline --no-link --rebuild
echo x > plain
r nix build $F --out-link plain
s 'echo "$F#env" | nix build --stdin --print-out-paths --no-link'

# A repository, with the commits that lock files make.
mkdir git
cat > git/flake.nix <<N
{ inputs.base.url = "path:$T/base"; outputs = { self, base }: { v = base.v; r = self.rev or self.dirtyRev or "none"; c = self.revCount or 0; }; }
N
git -C git init -q -b main
git -C git add .
r nix flake metadata git+file://$T/git
r nix eval git+file://$T/git#r
git -C git commit -qm one 2>/dev/null
r nix flake lock git+file://$T/git --commit-lock-file
s 'git -C git log --format=%s%n%b'
r nix flake metadata git+file://$T/git
r nix flake metadata git+file://$T/git --json
r nix eval git+file://$T/git#c
echo '# x' >> git/flake.nix
r nix flake metadata git+file://$T/git --json
r nix eval git+file://$T/git#r --no-warn-dirty
mkdir git/lib; echo 1 > git/lib/a; echo 1 > git/lib-x; echo 1 > git/ü; git -C git add .; git -C git rm -qf --cached flake.lock
r nix flake metadata git+file://$T/git
r nix flake clone git+file://$T/git --dest gitcl
s 'ls -A gitcl'
s 'cd git && nix flake metadata --no-warn-dirty && nix eval .#v'

# Templates.
mkdir -p tpls/one/deep new
echo a > tpls/one/a
echo b > tpls/one/deep/b
cat > tpls/flake.nix <<'N'
{ outputs = _: { templates = { default = { path = ./one; description = "one"; }; bad = { path = ./one; extra = 1; description = "x"; }; }; defaultTemplate = { path = ./one; description = "old"; }; }; }
N
r nix flake new made -t path:$T/tpls
s 'find made | sort'
r nix flake new made -t path:$T/tpls
echo other > new/a
s 'cd new && nix flake init -t path:$T/tpls'
r nix flake new made2 -t path:$T/tpls#bad
r nix flake new made3 -t path:$T/tpls#nope
r nix flake new
r nix flake nope
r nix flake
