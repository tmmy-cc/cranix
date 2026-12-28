#!/usr/bin/env python3
"""Compares `nix-store --query` of cranix with that of the reference Nix.

Nix builds a small closure in a scratch store, and both answer each query
about its outputs, derivations and links. The output, the errors and the
exit status agree. Needs the reference Nix; nothing outside a temporary
directory is changed.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.path.abspath(os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix")))

EXPR = """
let
  drv = name: script: more: derivation ({
    inherit name; system = builtins.currentSystem; builder = "/bin/sh"; args = [ "-c" script ];
  } // more);
  a = drv "a" "echo a > $out" { };
  b = drv "b" "echo ${a} $out > $out" { };
  c = drv "c" "echo ${a} ${b} > $out; echo ${b} > $dev" { outputs = [ "out" "dev" ]; NAME = "v al"; };
in drv "e" "echo ${c} ${a} ${c.dev} ${builtins.toFile "text" "s"} > $out" { }
"""

QUERIES = """--outputs --requisites -R --references --referrers --referrers-closure --deriver
--valid-derivers --hash --size --tree --graph --graphml --resolve --roots""".split()


def main():
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="cranix-store-query-"))
    try:
        sys.exit(compare(tmp))
    finally:
        subprocess.run(["chmod", "-R", "u+w", tmp])
        shutil.rmtree(tmp)


def compare(tmp):
    for d in ("home", "bin"):
        os.mkdir(os.path.join(tmp, d))
    ours = os.path.join(tmp, "bin", "nix-store")
    os.symlink(cranix, ours)
    with open(os.path.join(tmp, "e.nix"), "w") as f:
        f.write(EXPR)
    env = dict(
        os.environ,
        HOME=os.path.join(tmp, "home"),
        NIX_CONF_DIR=tmp,
        NIX_USER_CONF_FILES="",
        NIX_CONFIG="substituters =\nbuilders =\nsandbox = false",
        NIX_REMOTE="",
        # The roots of running programs take long to find, and change.
        _NIX_TEST_NO_LSOF="1",
    )
    store = f"local?store={tmp}/store&state={tmp}/var&log={tmp}/log"

    def run(tool, *args):
        p = subprocess.run([tool, "--store", store, *args], capture_output=True, text=True, env=env, cwd=tmp)
        return p.returncode, p.stdout, p.stderr

    code, out, err = run("nix-build", "e.nix")
    if code != 0:
        sys.exit(f"nix-build failed:\n{err}")
    out = out.strip()
    drv = run("nix-store", "-q", "--deriver", out)[1].strip()
    paths = {p[len(tmp) + 40 :]: p for p in run("nix-store", "-qR", "--include-outputs", drv)[1].split()}
    a, c, cdrv = paths["a"], paths["c"], paths["c.drv"]
    os.symlink("result", os.path.join(tmp, "link"))

    missing = f"{tmp}/store/{'0' * 32}-x"
    targets = [[out], [drv], [a], [c], ["result"], [f"{tmp}/link", a], [cdrv, a], ["/etc/passwd"], [missing], []]
    cases = [["-q", q, *u, *t] for q in QUERIES for t in targets for u in ([], ["-u"])]
    cases += [
        ["-q", out],
        ["-qu", cdrv],
        ["-qR", "--include-outputs", drv],
        ["-q", "-b", "NAME", cdrv],
        ["-q", "--binding", "NOPE", cdrv],
        ["-q", "--binding", "name", out],
        ["-q", "-b"],
        ["-qf", cdrv],
        ["-qf", "--hash", "-u", cdrv],
        ["-q", "--hash", "--size", out],
        ["-q", "--bogus", out],
        ["-q", "--roots", a, "--option", "keep-outputs", "true"],
    ]

    def comparable(case, result):
        code, out, err = result
        if "--roots" in case:
            out = "\n".join(sorted(out.split("\n")))
        # Nix leaves the name of a node empty.
        out = re.sub(r'(key="name">)[^<]*', r"\1", out)
        if code != 0 and ("--graph" in case or "--graphml" in case):
            out = ""
        err = re.sub(r"\x1b\[[0-9;]*m", "", err)
        errors = [line for line in err.split("\n") if line.startswith("error:")]
        return code, out, errors

    failed = 0
    for case in cases:
        want, got = (comparable(case, run(tool, *case)) for tool in ("nix-store", ours))
        if want != got:
            failed += 1
            print(f"FAIL: nix-store {' '.join(case)}\n  want: {want}\n  got:  {got}")
    print(f"passed {len(cases) - failed}, failed {failed}")
    return 1 if failed else 0


if __name__ == "__main__":
    main()
