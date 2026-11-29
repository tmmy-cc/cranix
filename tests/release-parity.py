#!/usr/bin/env python3
"""drvPath parity test: evaluates the jobs of a nixpkgs checkout's
pkgs/top-level/release.nix for one system with cranix and with Nix and
compares the drvPath of every job.

    tests/release-parity.py --nixpkgs DIR [--system SYS] [--chunk N]
        [-k PATTERN] [--report FILE]

The top-level job names come from Nix. They are evaluated in chunks, each
by one `cranix eval --json` and one `nix-instantiate --eval --strict
--json`; a chunk that fails as a whole (an uncatchable error, or running
out of memory) is split until the failing job stands alone. Jobs whose
evaluation throws are compared as errors: both tools must fail on the
same jobs. The report (JSON) lists the counts and every difference; the
exit status is 1 when there are differences.
"""

import argparse
import json
import os
import subprocess
import sys

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix"))

ERROR = "<error>"

# Walks a job: a derivation gives its drvPath, an attribute set (such as
# `haskellPackages.foo`) its jobs, up to a depth of 3.
WALK = """
let
  jobs = import %(release)s { supportedSystems = [ %(system)s ]; };
  walk = depth: v:
    let t = builtins.tryEval v; in
    if !t.success then "%(error)s"
    else if builtins.isAttrs t.value && (t.value.type or null) == "derivation" then
      let d = builtins.tryEval t.value.drvPath; in
      if d.success then builtins.unsafeDiscardStringContext d.value else "%(error)s"
    else if builtins.isAttrs t.value && depth > 0 then
      builtins.mapAttrs (_: walk (depth - 1)) t.value
    else null;
in
"""


def expr(args, body):
    return WALK % {
        "release": json.dumps(os.path.join(args.nixpkgs, "pkgs", "top-level", "release.nix")),
        "system": json.dumps(args.system),
        "error": ERROR,
    } + body


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, cwd="/tmp")
    if p.returncode != 0:
        return None, p.stderr.strip()[-500:]
    return json.loads(p.stdout), None


def nix(e):
    return run(["nix-instantiate", "--eval", "--strict", "--json", "--option", "substituters", "", "-E", e])


def cran(e):
    return run([cranix, "eval", "--json", "--expr", e])


def flatten(prefix, v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            flatten(f"{prefix}.{k}", x, out)
    elif v is not None:
        out[prefix] = v


def evaluate(tool, args, names, out, failed):
    """Evaluates the jobs `names` with `tool` into `out`; a job whose chunk
    cannot be evaluated even alone goes into `failed` with its message."""
    body = "builtins.listToAttrs (map (n: { name = n; value = walk 3 jobs.${n}; }) %s)" % (
        "[ " + " ".join(json.dumps(n) for n in names) + " ]"
    )
    v, err = tool(expr(args, body))
    if v is not None:
        for n, x in v.items():
            flatten(n, x, out)
    elif len(names) == 1:
        failed[names[0]] = err
    else:
        half = len(names) // 2
        evaluate(tool, args, names[:half], out, failed)
        evaluate(tool, args, names[half:], out, failed)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nixpkgs", required=True, help="a nixpkgs checkout")
    ap.add_argument("--system", default="x86_64-linux")
    ap.add_argument("--chunk", type=int, default=100, help="top-level jobs per evaluation")
    ap.add_argument("-k", help="only the top-level jobs whose name contains this")
    ap.add_argument("--report", default="release-parity.json")
    args = ap.parse_args()

    names, err = nix(expr(args, "builtins.attrNames jobs"))
    if names is None:
        sys.exit(f"nix cannot list the jobs: {err}")
    if args.k:
        names = [n for n in names if args.k in n]

    results = {}
    for label, tool in (("nix", nix), ("cranix", cran)):
        out, failed = {}, {}
        for i in range(0, len(names), args.chunk):
            evaluate(tool, args, names[i : i + args.chunk], out, failed)
            print(f"{label}: {min(i + args.chunk, len(names))}/{len(names)} top-level jobs", flush=True)
        results[label] = (out, failed)

    (want, want_failed), (got, got_failed) = results["nix"], results["cranix"]
    differ = {
        job: {"nix": want.get(job), "cranix": got.get(job)}
        for job in sorted(set(want) | set(got))
        if want.get(job) != got.get(job)
    }
    # A top-level job only one tool fails on as a whole is a difference too.
    unevaluated = {
        n: {"nix": want_failed.get(n), "cranix": got_failed.get(n)}
        for n in sorted(set(want_failed) ^ set(got_failed))
    }
    report = {
        "nixpkgs": args.nixpkgs,
        "system": args.system,
        "top_level_jobs": len(names),
        "jobs": len(want),
        "drv_paths": sum(1 for v in want.values() if v != ERROR),
        "equal": sum(1 for j, v in want.items() if got.get(j) == v),
        "differ": differ,
        "unevaluated": unevaluated,
        "unevaluated_by_both": sorted(set(want_failed) & set(got_failed)),
    }
    with open(args.report, "w") as f:
        json.dump(report, f, indent=2)
        f.write("\n")
    print(
        f"jobs {report['jobs']}, drvPaths {report['drv_paths']}, equal {report['equal']}, "
        f"differ {len(differ)}, unevaluated by one tool {len(unevaluated)}"
    )
    for job, d in list(differ.items())[:50]:
        print(f"DIFF {job}: nix {d['nix']} cranix {d['cranix']}")
    sys.exit(1 if differ or unevaluated else 0)


main()
