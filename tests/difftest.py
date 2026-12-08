#!/usr/bin/env python3
"""Differential test: compares `cranix eval --json` with
`nix-instantiate --eval --strict --json` for each expression in exprs.nix.

Expressions are separated by lines consisting of `#---`. An expression
whose first line is `# features: X Y` is evaluated with those
experimental features enabled in both tools.
"""

import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import known  # noqa: E402

cranix = os.environ.get("CRANIX", os.path.join(here, "..", "target", "debug", "cranix"))
# The reference of tests/reference-nix-version: `$NIX_REF` names its bin
# directory, which is otherwise found on `PATH`. A `nix-instantiate` of
# another release compares the wrong behaviour, and silently.
reference = os.environ.get("NIX_REF") or None
if reference and os.path.isdir(reference):
    reference = os.path.join(reference, "nix-instantiate")
if reference is None:
    for d in os.environ.get("PATH", "").split(os.pathsep):
        exe = os.path.join(d, "nix-instantiate")
        if os.access(exe, os.X_OK):
            with open(os.path.join(here, "reference-nix-version")) as f:
                want = f.read().strip()
            p = subprocess.run([exe, "--version"], capture_output=True, text=True)
            if p.returncode == 0 and want in p.stdout:
                reference = exe
                break
if reference is None:
    sys.exit("no nix-instantiate of the reference version on PATH; set NIX_REF to its bin directory")


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, cwd="/tmp")
    return (p.stdout.strip() if p.returncode == 0 else "ERROR") , p


def main():
    with open(os.path.join(here, "exprs.nix")) as f:
        exprs = [e.strip("\n") for e in f.read().split("\n#---\n") if e.strip()]
    passed = failed = 0
    for e in exprs:
        flags = []
        if e.startswith("# features:"):
            flags = ["--extra-experimental-features", e.split("\n", 1)[0].split(":", 1)[1].strip()]
        want, wp = run([reference, *flags, "--eval", "--strict", "--json", "-E", e])
        got, gp = run([cranix, *flags, "eval", "--json", "--expr", e])
        if want == got:
            passed += 1
        if known.report("difftest", e, want == got):
            failed += 1
            print(f"FAIL: {e}")
            print(f"  nix:   {want} {wp.stderr.strip()[:300] if want == 'ERROR' else ''}")
            print(f"  cranix: {got} {gp.stderr.strip()[:300] if got == 'ERROR' else ''}")
    print(f"passed {passed}, failed {failed}")
    sys.exit(1 if failed else 0)


main()
