# Commands that look into flakes, packages, archives and stores.
SYS=$(nix eval --impure --raw --expr builtins.currentSystem)
mkdir fl
cat > fl/flake.nix <<N
{ description = "d"; outputs = { self }: let
  mk = n: d: derivation { name = n; version = "1"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir -p \$out/bin; echo '#!/bin/sh' > \$out/bin/\${n}; echo echo hi >> \$out/bin/\${n}; /bin/chmod +x \$out/bin/\${n}; echo built \${n}" ]; } // { meta = { description = d; position = "\${self}/flake.nix:3"; }; };
in {
  legacyPackages.$SYS = { hello = mk "hello-1.0" "a friendly greeter"; sub = { recurseForDerivations = true; cat = mk "cat-2" "a purring thing"; }; hidden = { dog = mk "dog-3" "barks"; }; bad = throw "bad"; };
  packages.$SYS = { default = mk "def-1" "the default friend"; };
  bundlers.$SYS = { default = d: d; wrap = d: derivation { name = "bundled"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "echo \${d} > \$out" ]; }; str = d: "x"; };
}; }
N
F=path:$T/fl
r nix search $F '^'
r nix search $F friend
r nix search $F 'fri|purr' 'a '
r nix search $F ^ -e hello
r nix search --json $F cat
r nix search $F zzz
r nix search $F
r nix search "$F#sub" '^'
r nix bundle --bundler $F $F
s 'readlink def-1; ls'
r nix bundle --bundler "$F#wrap" $F -o bb
r nix bundle --bundler "$F#wrap" $F
r ls
r nix bundle --bundler "$F#str" $F
r nix bundle --bundler "$F#nope" $F
r nix registry add --registry $T/reg.json foo $F
r nix registry list --flake-registry ''
r nix registry pin --registry $T/reg.json foo
r cat reg.json
r nix registry pin --registry $T/reg.json foo path:$T/fl
r nix registry pin nope
r nix registry remove --registry $T/reg.json foo
r nix registry pin
nix build $F --no-link
O=$(nix path-info $F)
r nix log $O
r nix store copy-log --to file://$T/c $F
r ls c/log
r nix log --store file://$T/c $O
r nix log /nope
r nix store copy-log $O
r nix store ls $O
r nix store ls -lR $O
r nix store ls --json $O
r nix store ls -d $O
r nix store ls $O/bin/def-1
r nix store ls $O/nope
r nix store ls --json -R $O
r nix store cat $O/bin/def-1
r nix store cat $O
r nix store cat /etc/hosts
nix store dump-path $O > n.nar
r nix nar ls n.nar /
r nix nar ls -lR n.nar /
r nix nar ls --json n.nar /bin
r nix nar ls n.nar /x
r nix nar cat n.nar /bin/def-1
r nix nar cat n.nar /bin
r nix nar cat n.nar /x
r nix nar ls n.nar bin
r nix nar ls nofile /
r nix nar ls n.nar
r nix why-depends $F $F
export EDITOR=echo
r nix edit $F
r nix-copy-closure --to
r nix-copy-closure
r nix-copy-closure --foo x
r nix-copy-closure --from
r nix store info --json --store file://$T/c
r nix store ping --store dummy://
r nix store optimise
r nix store diff-closures $O $O
break_it() { chmod u+w $O/bin $O/bin/def-1; echo x >> $O/bin/def-1; }
r nix store repair $O
break_it
r nix store repair $O
r nix store verify $O
break_it
r nix build --repair $F --no-link
r nix store verify $O
name=${O##*/}
r nix store path-from-hash-part ${name%%-*}
r nix store path-from-hash-part 00000000000000000000000000000000
r nix store path-from-hash-part 0
# Texts of a flake that name store paths.
mkdir ctx tpl
cat > ctx/flake.nix <<N
{ outputs = { self }: let f = builtins.toFile "f" "y"; in {
  apps.$SYS.default = { type = "app"; program = "\${self}/x"; meta.description = "app \${f}"; };
  packages.$SYS.default = derivation { name = "d-1"; system = "$SYS"; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir -p \$out/bin; echo '#!/bin/sh' > \$out/bin/m; echo echo ran >> \$out/bin/m; /bin/chmod +x \$out/bin/m" ]; } // { meta = { mainProgram = builtins.substring 0 1 "m\${f}"; description = "pkg \${f}"; }; };
  templates.default = { path = ./.; description = "tpl \${f}"; welcomeText = "# Welcome\n\nRun *this* with \`x\`, a_b_c and -_d_.\n\n* \${f}"; };
}; }
N
r nix flake show path:$T/ctx
r nix flake show --json path:$T/ctx
r nix run path:$T/ctx#packages.$SYS.default
s 'cd tpl; nix flake init -t path:$T/ctx'
