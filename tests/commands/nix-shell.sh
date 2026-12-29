# `nix-shell` with packages, files and scripts.
export NIX_BUILD_SHELL=/bin/bash
mkdir np
cat > np/default.nix <<'X'
args: let
  r = name: attrs: cmd: derivation ({ inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir -p $out/bin; echo echo hi from ${name} > $out/bin/${name}; /bin/chmod +x $out/bin/${name}" ]; buildCommand = cmd; } // attrs);
  stdenv = derivation { name = "stdenv"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "/bin/mkdir $out; cat ${./setup.sh} > $out/setup" ]; PATH = "/bin"; };
  me = { runCommand = n: a: c: r n (a // { inherit stdenv; }) c; hello = r "hello" { } ""; pkgs = me; overrideIt = x: x; };
in me
X
cat > np/setup.sh <<'X'
runHook() { eval "${!1}"; }
PATH=/bin:/usr/bin
for i in $buildInputs; do PATH=$i/bin:$PATH; done
X
export NIX_PATH=nixpkgs=$PWD/np
r nix-shell -p hello --run 'hello; echo $buildInputs $IN_NIX_SHELL ${FOO-none} $name'
export FOO=foo BAR=bar
r nix-shell --pure --keep BAR -p 'overrideIt hello' --run 'hello; echo ${FOO-none} ${BAR-none} $IN_NIX_SHELL $HOME; env | cut -d= -f1 | grep -v "^__CF\|^SHLVL\|^LS_COLORS" | sort | tr "\n" " "'
s "echo 'echo unreached' | nix-shell -p hello --command 'hello; exit 3'"
s "echo 'echo reached; hello' | nix-shell -p hello --command return 2>&1 | grep -v '/rc: line'"
cat > shell.nix <<'X'
{ inNixShell ? false, x ? "d" }: with import <nixpkgs> { }; runCommand "sh" { inherit inNixShell x; buildInputs = [ hello ]; shellHook = "echo hook $x"; big = "a b"; passAsFile = [ "big" ]; } ""
X
r nix-shell --run 'echo in=$inNixShell $x; cat $bigPath; echo; pwd'
r nix-shell --argstr x 'q r' shell.nix --run 'echo $x'
mkdir sub
echo '{ a = import ../shell.nix { x = builtins.getEnv "IN_NIX_SHELL"; }; }' > sub/shell.nix
r nix-shell sub -A a --run 'echo $x'
r nix-shell --pure sub -A a --run 'echo $x'
r nix-shell $(nix-instantiate shell.nix 2>/dev/null) --run 'echo drv $x'
r nix-shell --dry-run -E 'with import <nixpkgs> { }; runCommand "z" { b = runCommand "zz" { } ""; } ""'
s 'nix-shell --exclude "hel+o" -E "with import <nixpkgs> { }; runCommand \"z\" { b = runCommand \"hello3\" { args = [ \"-c\" \"echo built; false\" ]; } \"\"; } \"\"" --run "echo no\$b" 2>&1 | grep -c "failed\|Cannot build"'
mkdir s
cat > s/x.sh <<'X'
#!/usr/bin/env nix-shell
#! nix-shell -i "bash -e" -p hello
#! nix-shell --arg q '"a b"'
hello; echo "args: $# $1|$2" ; echo $0
X
r nix-shell s/x.sh 'a  b' --pure
cat > s/y.sh <<'X'
#! /usr/bin/env nix-shell
#!nix-shell ../shell.nix -i bash
echo y $x $inNixShell
X
r nix-shell s/y.sh -- c
cat > st.nix <<'X'
with import <nixpkgs> { }; runCommand "st" { __structuredAttrs = true; list = [ 1 2 ]; m = { a = "b"; }; outputs = [ "out" ]; } ""
X
export NIX_BUILD_SHELL=$(readlink -f "$(command -v bash)")
r nix-shell st.nix --run 'echo ${list[1]}; grep -c . $NIX_ATTRS_SH_FILE'
s 'nix-shell -p -E x 2>&1 | head -2'
s 'nix-shell --bogus 2>&1 | head -2'
s 'cd s; nix-shell'
s 'cd s; nix-shell .'
s 'nix-shell -E "[ (import ./shell.nix { }) (import ./shell.nix { }) ]"'
echo '{ x ? "no", y ? "no" }: derivation { name = "x"; system = builtins.currentSystem; builder = "/bin/sh"; inherit x y; }' > arg.nix
r nix-shell arg.nix --run 'echo $x $y' --argstr x yes --arg y '"also"'
s "echo | nix-shell arg.nix --command 'echo \$x --store; exit' --argstr x yes"
