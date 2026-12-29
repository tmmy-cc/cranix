# Channels, the archives they come in, and `nix-prefetch-url`.
mkdir -p c/ch np/pkgs/build-support/fetchurl
echo '{ }' > np/default.nix
echo '{ }: { hello = derivation { name = "hello-1"; system = builtins.currentSystem; builder = "/bin/sh"; }; }' > c/ch/default.nix
echo 1 > c/ch/v
plain=
case $(uname) in Darwin) plain="--no-xattrs --no-mac-metadata" ;; esac
(cd c && COPYFILE_DISABLE=1 tar $plain -cJf nixexprs.tar.xz ch 2>/dev/null || COPYFILE_DISABLE=1 tar -cJf nixexprs.tar.xz ch)
mkdir -p site/foo-unstable site/nixos-25.05
cp c/nixexprs.tar.xz site/foo-unstable
cp c/nixexprs.tar.xz site/nixos-25.05
P=$HOME/.local/state/nix/profiles/channels
update() { nix-channel --update "$@" 2>&1 | grep -v '^building\|^this deriv\|^these\|drv'; ls $P/; }
r nix-channel --add file://$T/site/foo-unstable
r nix-channel --add file://$T/site/nixos-25.05/
r nix-channel --add ftp://x
r nix-channel --add file://$T/c/nixexprs.tar.xz bar
r nix-channel --add file:///x 'a b'
r nix-channel --list
r cat $HOME/.nix-channels
r update
s 'ls -l $HOME/.nix-defexpr | awk "{print \$9,\$10,\$11}"; ls $P/bar'
r update foo
r nix-env -p $P -q
s 'nix-channel --remove bar; ls $P/'
s 'nix-channel --list-generations | sed "s/20..-[^ ]* [^ ]*/T/"'
s 'nix-channel --rollback; ls $P/'
r nix-channel --rollback 1
s 'nix-channel --rollback 9 2>&1 | head -1'
s 'nix-channel 2>&1 | head -2'
s 'nix-channel --foo 2>&1 | head -2'
s 'nix-channel --list x 2>&1 | head -1'
s 'nix-channel --remove 2>&1 | head -1'
s 'nix-channel --add 2>&1 | head -1'
r nix-instantiate --eval -E 'builtins.pathExists <foo/v>'

export NIX_PATH=nixpkgs=$PWD/np
r nix-env -f file://$T/c/nixexprs.tar.xz -qaP
U=file://$T/c/nixexprs.tar.xz
echo hi > hi
H=file://$T/hi
r nix-prefetch-url $H
r nix-prefetch-url --type sha1 --print-path $H
r nix-prefetch-url --type md5 $H
s 'nix-prefetch-url --unpack $U --name nn 2>&1 | grep -c .'
r nix-prefetch-url --executable $H
s 'nix-prefetch-url $H 1111111111111111111111111111111111111111111111111111 2>/dev/null'
r nix-prefetch-url $H $(nix-prefetch-url $H 2>/dev/null)
echo "{ s = { urls = [ \"$H\" ]; name = \"other\"; outputHashMode = \"flat\"; }; }" > f.nix
echo "{ m = [ \"file://$PWD/\" ]; }" > np/pkgs/build-support/fetchurl/mirrors.nix
r nix-prefetch-url -A s f.nix
r nix-prefetch-url mirror://zz/x
r nix-prefetch-url mirror://m/hi
r nix-prefetch-url mirror://m
s 'nix-prefetch-url 2>&1 | head -1'
s 'nix-prefetch-url a b c 2>&1 | head -1'
r nix store prefetch-file --json --unpack --hash-type sha512 $U
s 'nix store prefetch-file --hash-type foo $U 2>&1 | head -1'
