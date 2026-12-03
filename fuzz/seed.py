#!/usr/bin/env python3
"""Writes the seed corpora of the fuzz targets to fuzz/corpus/<target>/.

    python3 fuzz/seed.py [--nixpkgs DIR] [--langtests DIR]

Seeds come from this repository (its Nix files, lock files, JSON and TOML
files) and from inputs built here in the formats the targets read (NARs,
narinfos, derivations, worker protocol streams). Nix files of a nixpkgs
checkout and of the language test suites of `tests/langtest.py` are added
when their directories are given or found. Nothing is read from the store
or the network.
"""

import argparse
import glob
import hashlib
import os
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "corpus")


def put(target, data):
    if isinstance(data, str):
        data = data.encode()
    d = os.path.join(OUT, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, hashlib.sha1(data).hexdigest()), "wb") as f:
        f.write(data)


def files(*patterns, limit=1 << 20):
    seen = set()
    for p in patterns:
        for f in glob.glob(os.path.join(ROOT, p), recursive=True):
            if "/target/" in f or "/fuzz/corpus/" in f or f in seen or not os.path.isfile(f):
                continue
            if os.path.getsize(f) <= limit:
                seen.add(f)
                yield f


def read(f):
    with open(f, "rb") as h:
        return h.read()


# ---- wire format ----

def u64(n):
    return struct.pack("<Q", n)


def wstr(s):
    if isinstance(s, str):
        s = s.encode()
    return u64(len(s)) + s + b"\0" * (-len(s) % 8)


def nar_node(node):
    kind = node[0]
    out = wstr("(")
    if kind == "file":
        out += wstr("type") + wstr("regular")
        if node[2]:
            out += wstr("executable") + wstr("")
        out += wstr("contents") + wstr(node[1])
    elif kind == "link":
        out += wstr("type") + wstr("symlink") + wstr("target") + wstr(node[1])
    else:
        out += wstr("type") + wstr("directory")
        for name in sorted(node[1]):
            out += wstr("entry") + wstr("(") + wstr("name") + wstr(name) + wstr("node") + nar_node(node[1][name]) + wstr(")")
    return out + wstr(")")


def nar(node):
    return wstr("nix-archive-1") + nar_node(node)


TREE = ("dir", {
    "bin": ("dir", {"hello": ("file", b"#!/bin/sh\necho hi\n", True)}),
    "share": ("dir", {"doc": ("file", b"docs", False), "link": ("link", "../bin/hello")}),
    "empty": ("dir", {}),
})

SP = "/nix/store/"
H = "0123456789abcdfghijklmnpqrsvwxyz"
P1 = SP + H[:32] + "-hello-2.12"
P2 = SP + "z" * 32 + "-glibc-2.39"
DRV = SP + "a" * 32 + "-hello-2.12.drv"


def drv(outputs, inputs_drvs, inputs_srcs, system, builder, args, env):
    def s(x):
        return '"' + x.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'

    def lst(xs):
        return "[" + ",".join(xs) + "]"

    outs = lst("(" + ",".join([s(n), s(p), s(a), s(h)]) + ")" for n, p, a, h in outputs)
    ind = lst("(" + s(d) + "," + lst(s(o) for o in os_) + ")" for d, os_ in inputs_drvs)
    return "Derive(" + ",".join([outs, ind, lst(s(x) for x in inputs_srcs), s(system), s(builder), lst(s(a) for a in args),
                                 lst("(" + s(k) + "," + s(v) + ")" for k, v in sorted(env.items()))]) + ")"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nixpkgs", help="a nixpkgs checkout whose lib/ and pkgs/ files seed the parser")
    ap.add_argument("--langtests", default=os.path.join(os.environ.get("XDG_CACHE_HOME", os.path.expanduser("~/.cache")), "cranix/langtests"))
    a = ap.parse_args()

    # NARs: a tree, single files, a symlink, and the escapes that must fail.
    for n in [TREE, ("file", b"hello", False), ("file", b"", True), ("link", "/etc/passwd"), ("dir", {"a": ("link", "..")}),
              ("dir", {"..": ("file", b"x", False)}), ("dir", {"a/b": ("file", b"x", False)}), ("dir", {"": ("file", b"x", False)}),
              ("dir", {"l": ("link", "/tmp"), "m": ("dir", {"n": ("file", b"y", False)})})]:
        put("nar_unpack", nar(n))
    put("nar_unpack", wstr("nix-archive-1") + wstr("(") + wstr("type") + wstr("regular") + wstr("contents") + u64(1 << 62))

    # narinfo and nix-cache-info.
    ni = f"""StorePath: {P1}
URL: nar/1w1fff338fvdw53sqgamddn1b2xgds473pv6y13gizdbqjv4i5p3.nar.xz
Compression: xz
FileHash: sha256:1w1fff338fvdw53sqgamddn1b2xgds473pv6y13gizdbqjv4i5p3
FileSize: 50088
NarHash: sha256:0xgmsk5ws6fsnhfzyvxh2qbrbnk4wy9ijq7ckm3wsxrsqw8h4pbg
NarSize: 226552
References: {P2[len(SP):]} {P1[len(SP):]}
Deriver: {DRV[len(SP):]}
Sig: cache.nixos.org-1:+yjV4XlHNVZ7tyL1DFdLqUzN/KjZXsn2JzCd7GWyBRm3xr8DkwRk1JfUh7x8DL2nr1q2zYyGk9Gw1YmUq4l3Bw==
CA: fixed:r:sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s
"""
    put("narinfo", ni)
    put("narinfo", "\n".join(ni.splitlines()[:8]) + "\n")
    put("narinfo", "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n")
    put("narinfo", "StoreDir: /gnu/store\nPriority: x\n")

    # Derivations.
    put("derivation", drv([("out", P1, "", "")], [(DRV, ["out", "dev"])], [P2], "x86_64-linux", "/bin/sh", ["-c", "echo $out > $out"],
                          {"out": P1, "name": "hello", "system": "x86_64-linux", "builder": "/bin/sh", "nl": "a\nb\"c\\"}))
    put("derivation", drv([("out", P1, "r:sha256", "1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s")], [], [], "builtin", "builtin:fetchurl", [],
                          {"url": "https://example.org/x.tar.gz", "out": P1}))
    put("derivation", drv([("out", "", "r:sha256", ""), ("dev", "", "text:sha256", "")], [], [], "aarch64-darwin", "/bin/sh", [],
                          {"__json": '{"a":1}'}))

    # Nix expressions: this repository's, the language test suites' and nixpkgs'.
    exprs = list(files("tests/*.nix", "crates/**/*.nix", "**/*.nix", limit=64 << 10))
    for base, pat in [(a.langtests, "**/*.nix"), (a.nixpkgs, "lib/**/*.nix")]:
        if base and os.path.isdir(base):
            exprs += [f for f in glob.glob(os.path.join(base, pat), recursive=True) if os.path.getsize(f) <= 64 << 10][:2000]
    for f in exprs:
        put("expr_parse", read(f))
    for e in ["1 + 2 * 3", "let x = { a = 1; b = x.a; }; in x.b", "builtins.map (x: x * 2) [ 1 2 3 ]",
              "rec { a = b; b = 1; }.a", "''\n  indented ${toString 1}\n''", "with builtins; foldl' (a: b: a + b) 0 (genList (x: x) 100)",
              "{ a ? 1, ... }@args: a", "assert true; if false then 1 else \"s\"", "builtins.fromJSON ''{\"a\": [1, 2.5, null]}''",
              "builtins.toXML { a = [ 1 true null \"s\" ]; }", "builtins.fromTOML ''a = 1\n[b]\nc = \"d\"''",
              "let f = n: if n == 0 then 0 else f (n - 1); in f 50", "builtins.concatStringsSep \",\" [ \"a\" \"b\" ]",
              "builtins.match \"a(b*)c\" \"abbc\"", "builtins.tryEval (throw \"x\")", "(x: x.y or 3) {}", "builtins.sort builtins.lessThan [ 3 1 2 ]",
              "builtins.replaceStrings [ \"a\" ] [ \"b\" ] \"aaa\"", "builtins.toJSON { x = 1.5; y = [ \"\\u00e9\" ]; }"]:
        put("expr_parse", e)
        put("expr_eval", e)
    for f in files("tests/*.nix", "crates/**/*.nix"):
        if b"/" not in read(f):
            put("expr_eval", read(f))

    # Lock files and flake references.
    for f in files("flake.lock", "**/*.lock"):
        if f.endswith("flake.lock") or "flake" in os.path.basename(f):
            put("lockfile", read(f))
    put("lockfile", '{"nodes":{"root":{"inputs":{"a":"a","b":["a","c"]}},"a":{"locked":{"type":"github","owner":"o","repo":"r","rev":"'
        + "0" * 40 + '","narHash":"sha256-' + "A" * 43 + '="},"original":{"type":"github","owner":"o","repo":"r"},"inputs":{"c":"a"}}},"root":"root","version":7}')
    # A node that links to itself before a later input of it fails (#204).
    put("lockfile", '{"nodes":{"root":{"inputs":{"a":"a"}},"a":{"locked":{"type":"github","owner":"o","repo":"r","rev":"'
        + "0" * 40 + '","narHash":"sha256-' + "A" * 43 + '="},"original":{"type":"github","owner":"o","repo":"r"},"inputs":{"@self":"a","bad":{}}}},"root":"root","version":7}')
    for r in ["nixpkgs", "github:NixOS/nixpkgs/nixos-24.05", "github:NixOS/nixpkgs?ref=master&rev=" + "a" * 40, "git+https://example.org/r.git?ref=main#pkg",
              "path:.?lastModified=1", "./sub#x", "tarball+https://example.org/x.tar.gz", "flake:nixpkgs/nixos-unstable", "gitlab:o/r/v1.0?host=gl.example.org",
              "sourcehut:~u/r", "file:///tmp/x", "git+ssh://git@example.org/o/r?dir=sub&shallow=1", "indirect:a?narHash=sha256-" + "A" * 43 + "=",
              "https://example.org/x.zip", "github:o/r/" + "b" * 40 + "#packages.x86_64-linux.default", "{\"version\":2,\"flakes\":[{\"from\":{\"type\":\"indirect\",\"id\":\"n\"},\"to\":{\"type\":\"github\",\"owner\":\"o\",\"repo\":\"r\"},\"exact\":true}]}"]:
        put("flakeref", r)

    # JSON, TOML and XML-able values.
    for f in files("**/*.json", "**/*.toml", limit=128 << 10):
        put("formats", read(f))
    for s in ['{"a":[1,-2.5e3,true,null,"\\u00e9\\n"],"b":{}}', "[]", '"\\ud83d\\ude00"', "1e400", "a = 1\nb.c = [1, 2]\n[[d]]\ne = 1979-05-27T07:32:00Z\n",
              "x = '''\nmulti\n'''\ny = { z = 0x1f }\n"]:
        put("formats", s)

    # OCI registry answers.
    for s in ['{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[{"mediaType":"application/octet-stream","digest":"sha256:'
              + "0" * 64 + '","size":12}]}', '{"token":"t","access_token":"u"}', '{"errors":[{"code":"DENIED","message":"denied"}]}',
              "nar/" + "0" * 52 + ".nar.zst", "0" * 32 + ".narinfo", "nix-cache-info", "realisations/sha256:" + "0" * 64 + "!out.doi"]:
        put("oci_manifest", s)

    # Worker protocol: a client's requests (after the handshake the target
    # adds when the first byte is below 0x80) ...
    p = wstr(P1)
    reqs = [u64(1) + p, u64(26) + p, u64(31) + u64(1) + p + u64(0), u64(19) + u64(0) * 12 + u64(1) + wstr("cores") + wstr("4"),
            u64(8) + wstr("t") + wstr("text") + u64(1) + p, u64(11) + p, u64(14), u64(23), u64(29) + wstr(H[:32]), u64(6) + p,
            u64(39) + p + wstr("") + wstr("sha256:" + "0" * 64) + u64(0) + u64(0) + u64(len(nar(TREE))) + u64(0) + u64(0) + wstr("") + u64(0) + u64(1) + nar(TREE),
            u64(20) + u64(1) + u64(0) + u64(0) + u64(0) + u64(0) * 3, u64(40) + u64(1) + wstr(DRV + "!out"), u64(41) + wstr(DRV)]
    for r in reqs:
        put("daemon_server", b"\0" + r)
        put("daemon_server", b"\0" + u64(19) + u64(0) * 12 + u64(0) + r)
    feats = u64(1) + wstr("delete-dead-specific-referrers")
    put("daemon_server", b"\x80" + u64(0x6E697863) + u64(0x126) + feats + u64(0) + u64(0))
    # ... and a daemon's answers to the requests the first four bytes pick.
    hs = u64(0x6478696F) + u64(0x126) + feats + wstr("2.35.6") + u64(1) + u64(0x616C7473)
    last = u64(0x616C7473)
    info = wstr("") + wstr("sha256:" + "0" * 64) + u64(1) + p + u64(0) + u64(100) + u64(0) + u64(1) + wstr("sig") + wstr("")
    put("daemon_client", bytes([0, 1, 2, 3]) + hs + last + last + u64(1) + last + u64(1) + p + last + u64(1) + info)
    put("daemon_client", bytes([11, 7, 6, 13]) + hs + last + nar(TREE) + last + u64(1) + wstr("/r") + p)
    put("daemon_client", bytes([10, 9, 8, 5]) + hs + u64(0x6F6C6D67) + wstr("log\n") + u64(0x53545254) + u64(1) + u64(3) + u64(105) + wstr("building")
        + u64(1) + u64(0) + wstr("f") + u64(0) + last + u64(2) + wstr(P1 + "!out") + u64(0) + wstr("") + u64(0))
    put("daemon_client", bytes([4, 4, 4, 4]) + hs + u64(0x63787470) + wstr("Error") + u64(0) + wstr("Error") + wstr("bad") + u64(0) + u64(0) + u64(0))
    for t in sorted(os.listdir(OUT)):
        print(f"{t}: {len(os.listdir(os.path.join(OUT, t)))} seeds")


if __name__ == "__main__":
    main()
