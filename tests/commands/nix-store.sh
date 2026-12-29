# The operations of `nix-store`.
echo hi > f
mkdir -p d/e
echo x > d/e/y
cat > x.nix <<'X'
let a = derivation { name = "a"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo a > $out" ]; q = "it's"; };
in derivation { name = "b"; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" "echo log b; echo ${a} > $out" ]; outputs = [ "out" ]; }
X
none=$NIX_STORE_DIR/00000000000000000000000000000000-zz
break_it() { chmod u+w "$1"; echo broken >> "$1"; }

r nix-store --add-fixed sha256 f
r nix-store --add-fixed --recursive sha1 d
r nix-store -A f
F=$(nix-store --add-fixed sha256 f) D=$(nix-store --add-fixed --recursive sha1 d) A=$(nix-store -A f)
s 'nix-store --print-fixed-path sha256 $(nix-hash --type sha256 --flat f) f'
s 'nix-store --print-fixed-path --recursive sha1 $(nix-hash --type sha1 d) d'
s '[ $(nix-store --print-fixed-path sha256 $(nix-hash --type sha256 --flat f) f) = $F ]'
drv=$(nix-instantiate x.nix 2>/dev/null)
r nix-store -r --dry-run $drv
s 'nix-store -r $drv --add-root r 2>/dev/null; readlink r'
b=$(readlink r)
r nix-store --no-output -r $drv
r nix-store -r --ignore-unknown $drv $none
r nix-store --print-env $drv
s 'nix-store --export $(nix-store -qR $b) | wc -c'
s 'nix-store --export $b | nix-store --import'
r nix-store --check-validity $b
r nix-store --check-validity --print-invalid $b $none
r nix-store --check-validity $none
r nix-store --verify
r nix-store --verify-path $b
break_it $b
r nix-store --verify-path $b
s 'nix-store --export $b 2>&1 >/dev/null'
r nix-store --verify --check-contents
r nix-store --verify --check-contents --repair
r nix-store --verify-path $b
break_it $b
r nix-store --repair-path $b
r nix-store --verify-path $b
break_it $b
r nix-store -r --repair $drv
r nix-store --verify-path $b
r nix-store -r --check $drv
r nix-store --repair-path $F
r nix-store --delete
r nix-store --delete $b
rm r
r nix-store --delete $b
r nix-store --check-validity --print-invalid $b
r nix-store --delete $D --add-root zz
ln -s $A r2
s 'nix-store -r $A --add-root r3'
r nix-store --delete $A
r nix-store --delete --ignore-liveness $A
r nix-store --generate-binary-cache-key k-1 sec pub
s 'cut -d: -f1 sec pub; ls -l sec | cut -c1-10'
s 'echo $F | nix-store --stdin --check-validity'
r nix-store --init
s 'nix-store -r -q 2>&1 | head -1'
s 'nix-store 2>&1 | head -1'
s 'nix-store -r --foo x 2>&1 | head -1'
s 'nix-store --dump f | nix-store --restore g; cat g'
# Paths that something else put into the store.
G=$NIX_STORE_DIR/11111111111111111111111111111111-reg
echo zz > $G
s 'printf "%s\n\n0\n" $G | nix-store --register-validity; nix-store -q --hash $G'
s 'printf "%s\n%s\n77\n\n0\n" $G sha256:$(nix-hash --type sha256 --flat f) | nix-store --register-validity --hash-given --reregister; nix-store -q --size $G'
chmod 757 $G
s 'printf "%s\n\n0\n" $G | nix-store --register-validity --reregister; nix-store -q --hash $G; ls -l $G | cut -c1-10'
G2=$NIX_STORE_DIR/22222222222222222222222222222222-given
echo hi > $G2; chmod 777 $G2
s 'printf "%s\n%s\n112\n\n0\n" $G2 sha256:$(nix-hash --type sha256 $G2) | nix-store --register-validity --hash-given; ls -l $G2 | cut -c1-10'
rm -f $G $G2
r nix-store --verify
s 'nix-store --optimize >/dev/null 2>&1'
