# Flake references, the inputs of `fetchTree` and archives of many formats.
git init -q g && cd g && git config user.email a@b.c && git config user.name n
echo 1 > a; mkdir sub; echo 2 > sub/b; git add . ; GIT_AUTHOR_DATE='@1700000000 +0000' GIT_COMMITTER_DATE='@1700000000 +0000' git commit -qm x; git branch other; git tag v1; REV=$(git rev-parse HEAD); cd ..
NAR=sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
O40=0123456789012345678901234567890123456789
for u in nixpkgs nixpkgs/v1 nixpkgs/$O40 nixpkgs/v1/$O40 nixpkgs/v1/zz nixpkgs/v1/$O40/x 'nixpkgs/a..b' '9x' flake:a flake:a/b \
  github:o/r github:o/r/v1 github:o/r/$O40 github:o/r/v1/x 'github:o/r?ref=x' "github:o/r?rev=$O40" 'github:o/r?host=h.example' 'github:o/r?dir=d' "github:o/r?narHash=$NAR" \
  gitlab:o/r gitlab:g%2Fs/r/v1 sourcehut:~o/r sourcehut:~o/r/v1 \
  git+https://h.example/r 'git+https://h.example/r?ref=v1' "git+https://h.example/r?rev=$O40" "git+https://h.example/r?ref=v1&rev=$O40&shallow=1" 'git+ssh://git@h.example/r?submodules=1&lfs=1' 'git+https://h.example/r?dir=x&allRefs=1' git@h.example:o/r 'git+file:///x?exportIgnore=1' \
  hg+https://h.example/r 'hg+https://h.example/r?ref=v1' "hg+https://h.example/r?rev=$O40" 'hg+https://h.example/r?ref=a..b' \
  https://h.example/x.tar.gz 'https://h.example/x.tar.gz?dir=d&a=b' 'tarball+https://h.example/x' 'file+https://h.example/x' 'file+https://h.example/x.tar.gz' "https://h.example/x.tar.gz?narHash=$NAR" "https://h.example/x.tar.gz?rev=$O40&revCount=3&lastModified=4" 'https://h.example/x.tar.gz?revCount=z' https://h.example/x \
  path:/x "path:/x?rev=$O40&revCount=3&lastModified=4&narHash=$NAR" 'path:/x?revCount=z' 'path:/x?nope=1' path://h/x path:x path:../x ./x ../x /x '/x?dir=y' '/x#f' \
  nope:x 's3+https://x' 'http:' 'a b' '' '?dir=x'; do
  r nix eval --json --expr "builtins.parseFlakeRef \"$u\""
done
for a in '{ type = "github"; owner = "o"; repo = "r"; }' '{ type = "github"; owner = "o"; }' '{ type = "github"; owner = "o"; repo = "r"; ref = "v1"; }' "{ type = \"github\"; owner = \"o\"; repo = \"r\"; ref = \"v1\"; rev = \"$O40\"; }" '{ type = "github"; owner = "o"; repo = "r"; host = "h.example"; }' '{ type = "github"; owner = "o"; repo = "r"; nope = 1; }' \
  '{ type = "indirect"; id = "nixpkgs"; }' '{ type = "indirect"; id = "9x"; }' '{ type = "indirect"; }' "{ type = \"indirect\"; id = \"a\"; ref = \"b\"; rev = \"$O40\"; }" \
  '{ type = "git"; url = "https://h.example/r"; }' '{ type = "git"; url = "https://h.example/r"; ref = "v1"; submodules = true; }' '{ type = "git"; url = "https://h.example/r"; shallow = true; dir = "d"; }' '{ type = "git"; }' '{ type = "git"; url = "https://h.example/r"; ref = "a..b"; }' \
  '{ type = "path"; path = "/x"; }' '{ type = "path"; path = "/x"; lastModified = 5; }' '{ type = "path"; }' \
  '{ type = "tarball"; url = "https://h.example/x.tar"; }' '{ type = "file"; url = "https://h.example/x"; }' '{ type = "tarball"; url = "https://h.example/x"; }' \
  '{ type = "mercurial"; url = "https://h.example/r"; ref = "v1"; }' '{ type = "nope"; }' '{ }' '{ type = "path"; path = 3; }' "{ type = \"github\"; owner = \"o\"; repo = \"r\"; narHash = \"$NAR\"; }"; do
  r nix eval --json --expr "builtins.flakeRefToString ($a)"
done
# The messages of these say more, or name no error of a library.
q() { s "$(printf '%q ' "$@") 2>/dev/null; echo \$?"; }
ft() { r nix eval --impure --json --expr "removeAttrs (builtins.fetchTree $1) [ \"narHash\" \"lastModified\" \"lastModifiedDate\" ]"; }
ft "{ type = \"git\"; url = \"file://$T/g\"; }"
ft "{ type = \"git\"; url = \"file://$T/g\"; rev = \"$REV\"; }"
ft "{ type = \"git\"; url = \"file://$T/g\"; ref = \"other\"; }"
ft "{ type = \"git\"; url = \"file://$T/g\"; ref = \"v1\"; narHash = \"$NAR\"; }"
ft "{ type = \"git\"; url = \"file://$T/g\"; ref = \"v1\"; revCount = 7; }"
ft "{ type = \"git\"; url = \"file://$T/g\"; ref = \"v1\"; lastModified = 7; }"
ft "{ type = \"git\"; url = \"file://$T/g\"; shallow = true; }"
ft "{ type = \"path\"; path = \"$T/g/sub\"; }"
ft "{ type = \"path\"; path = \"$T/g/sub\"; rev = \"$O40\"; revCount = 3; }"
ft "{ type = \"path\"; path = \"sub\"; }"
ft "{ type = \"path\"; path = \"$T/g/sub\"; narHash = \"$NAR\"; }"
ft '{ type = "indirect"; id = "nixpkgs"; }'
ft "\"path:$T/g/sub\""
ft "\"git+file://$T/g?ref=v1\""
ft "{ type = \"file\"; url = \"file://$T/g/a\"; }"
ft "{ type = \"file\"; url = \"file://$T/g/a\"; narHash = \"$NAR\"; }"
r nix eval --json --expr "builtins.fetchTree { type = \"path\"; path = \"$T/g/sub\"; }"
r nix eval --json --expr "builtins.fetchTree { type = \"git\"; url = \"file://$T/g\"; }"
cat > mk.py <<'P'
import io, tarfile, sys
def tar(name, fmt, members, mode="w"):
    with tarfile.open(name, mode, format=fmt) as t:
        for n, kind, body, extra in members:
            i = tarfile.TarInfo(n); i.mtime = extra.pop("mtime", 1700000000); i.mode = extra.pop("mode", 0o644); i.type = kind
            for k, v in extra.items(): setattr(i, k, v)
            i.size = len(body) if kind == tarfile.REGTYPE else 0
            t.addfile(i, io.BytesIO(body))
R, D, S, L, F = tarfile.REGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE
long = "top/" + "/".join("d%02d" % n * 6 for n in range(12)) + "/file"
base = lambda: [("top", D, b"", {"mode": 0o755}), ("top/a", R, b"a\n", {}), ("top/x", R, b"#!x\n", {"mode": 0o755}), ("top/l", S, b"", {"linkname": "a"}), ("top/h", L, b"", {"linkname": "top/a"})]
for n, f in ("ustar", tarfile.USTAR_FORMAT), ("gnu", tarfile.GNU_FORMAT), ("pax", tarfile.PAX_FORMAT):
    tar(n + ".tar", f, base())
    if n != "ustar": tar(n + "-long.tar", f, base() + [(long, R, b"deep\n", {}), ("top/longlink", S, b"", {"linkname": "q" * 150})])
tar("ustar-prefix.tar", tarfile.USTAR_FORMAT, base() + [("top/" + "p" * 90 + "/" + "n" * 80, R, b"p\n", {})])
tar("pax-times.tar", tarfile.PAX_FORMAT, [("top/a", R, b"a\n", {"mtime": 1700000000.5, "pax_headers": {"mtime": "1700000009.25", "comment": "c"}})])
tar("pax-uni.tar", tarfile.PAX_FORMAT, [("top/\u00e4\u00f6", R, b"u\n", {})])
tar("gnu-old.tar", tarfile.GNU_FORMAT, [("top/a", R, b"a\n", {"mtime": 2 ** 34})])
tar("two.tar", tarfile.GNU_FORMAT, [("one/a", R, b"a\n", {}), ("two/b", R, b"b\n", {})])
tar("single.tar", tarfile.GNU_FORMAT, [("a", R, b"a\n", {})])
tar("fifo.tar", tarfile.GNU_FORMAT, base() + [("top/f", F, b"", {})])
tar("dots.tar", tarfile.GNU_FORMAT, [("./top/", D, b"", {"mode": 0o755}), ("./top/./a", R, b"a\n", {}), ("top//b", R, b"b\n", {})])
tar("twice.tar", tarfile.GNU_FORMAT, [("top/a", R, b"old\n", {}), ("top/a", R, b"new\n", {})])
tar("empty.tar", tarfile.GNU_FORMAT, [])
tar("nolink.tar", tarfile.GNU_FORMAT, [("top/h", L, b"", {"linkname": "top/none"})])
for m in "gz", "bz2", "xz": tar("t.tar." + m, tarfile.PAX_FORMAT, base(), "w:" + m)
b = open("gnu.tar", "rb").read()
open("cut.tar", "wb").write(b[:1300]); open("junk.tar", "wb").write(b"no archive\n" * 100)
P
python3 mk.py
fq() { q nix eval --impure --json --expr "(builtins.fetchTree $1).narHash"; }
for f in nolink cut pax-uni; do fq "{ type = \"tarball\"; url = \"file://$T/$f.tar\"; }"; done
fq "{ type = \"git\"; url = \"file://$T/g\"; ref = \"nope\"; }"
fq "{ type = \"git\"; url = \"file://$T/g\"; rev = \"$O40\"; }"
for u in git+file://$T/nope path:$T/nope nixpkgs file:///nope/x; do fq "\"$u\""; done
for u in flake:a/b/c github:o "github:o/r/v1?rev=$O40" 'github:o/r?rev=xyz' 'github:o/r?ref=a..b' 'github:o/r?nope=1' 'git+https://h.example/r?ref=a..b'; do
  q nix eval --json --expr "builtins.parseFlakeRef \"$u\""
done
q nix flake prefetch --json "git+file://$T/g?ref=nope"
q nix flake metadata "path:$T/g/sub"
q nix flake metadata "path:$T/nope"
for f in ustar gnu pax gnu-long pax-long ustar-prefix pax-times gnu-old two single fifo dots twice empty junk; do
  r nix eval --impure --json --expr "let t = builtins.fetchTree { type = \"tarball\"; url = \"file://$T/$f.tar\"; }; in [ t.narHash t.lastModified ]"
  r nix eval --impure --raw --expr "builtins.hashFile \"sha256\" (builtins.toFile \"x\" (builtins.concatStringsSep \" \" (builtins.attrNames (builtins.readDir (fetchTarball \"file://$T/$f.tar\")))))"
done
for f in gz bz2 xz; do r nix eval --impure --json --expr "(builtins.fetchTree \"file://$T/t.tar.$f\").narHash"; done
r nix-prefetch-url --unpack file://$T/gnu-long.tar
r nix-prefetch-url file://$T/gnu.tar
