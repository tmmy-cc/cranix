#!/usr/bin/env python3
"""drvPath parity test: evaluates jobs of a nixpkgs checkout for one
system with cranix and with Nix and compares the drvPath of every job.

    tests/release-parity.py --nixpkgs DIR [--suite release|nixos]
        [--system SYS] [--chunk N] [-k PATTERN] [--report FILE]
        [--summary FILE]

The suite `release` is pkgs/top-level/release.nix. The suite `nixos` is
the toplevel of every configuration in tests/parity/*.nix, the closures
and installer ISOs of nixos/release.nix.

The top-level job names come from Nix; a job that is a set of more than
`--split` attributes (haskellPackages has ~20000) is replaced by its
attributes, so that no evaluation holds all of it. They are evaluated in chunks, each
by one `cranix eval --json` and one `nix-instantiate --eval --strict
--json`; a chunk that fails as a whole (an uncatchable error, or running
out of memory) is split until the failing job stands alone. An evaluation
that uses more than --max-rss MiB is killed and counts as failing; a job
that is too big alone is replaced by its attributes. Jobs whose
evaluation throws are compared as errors: both tools must fail on the
same jobs. The report (JSON) lists the counts and every difference; the
exit status is 1 when a drvPath differs or cranix fails on a job Nix
evaluates. `--summary` appends a Markdown summary (for
$GITHUB_STEP_SUMMARY).
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix"))

ERROR = "<error>"

# Walks a job: a derivation gives its drvPath, an attribute set (such as
# `haskellPackages.foo`) its jobs, up to a depth of 3.
WALK = """
let
  jobs = %(jobs)s;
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


RELEASE = 'import (%(nixpkgs)s + "/pkgs/top-level/release.nix") { supportedSystems = [ %(system)s ]; }'

# The NixOS suite: each configuration file of tests/parity as `config-NAME`
# and a selection of nixos/release.nix.
NIXOS = """
  let
    configs = %(configs)s;
    eval = m: (import (%(nixpkgs)s + "/nixos/lib/eval-config.nix") {
      system = %(system)s; modules = [ m ];
    }).config.system.build.toplevel;
    rel = import (%(nixpkgs)s + "/nixos/release.nix") { supportedSystems = [ %(system)s ]; };
  in
  builtins.listToAttrs (map (n: { name = "config-" + n; value = eval configs.${n}; })
    (builtins.attrNames configs))
  // { inherit (rel) closures iso_minimal iso_graphical netboot sd_image; }
"""


def jobs_expr(args):
    v = {"nixpkgs": json.dumps(os.path.abspath(args.nixpkgs)), "system": json.dumps(args.system)}
    if args.suite == "release":
        return RELEASE % v
    d = os.path.join(here, "parity")
    # Path literals, not strings: each file is imported as a module.
    configs = "{ " + " ".join(
        f"{json.dumps(f[:-4])} = {os.path.join(d, f)};" for f in sorted(os.listdir(d)) if f.endswith(".nix")
    ) + " }"
    return NIXOS % dict(v, configs=configs)


def expr(args, body):
    return WALK % {
        "jobs": jobs_expr(args),
        "error": ERROR,
    } + body


# The memory one evaluation may use, in KiB (--max-rss); 0 is no limit.
max_rss = 0
OOM = "out of memory"


def rss(pid):
    """The resident set size of `pid` in KiB, or 0."""
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
        return 0
    except FileNotFoundError:
        p = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
        return int(p.stdout.strip() or 0)


def run(cmd):
    """Runs an evaluation; one that grows past `max_rss` is killed and
    fails with OOM, so that its jobs are retried in smaller pieces instead
    of the machine running out of memory."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p = subprocess.Popen(cmd, stdout=out, stderr=err, cwd="/tmp")
        killed = False
        while p.poll() is None:
            if max_rss and rss(p.pid) > max_rss:
                p.kill()
                p.wait()
                killed = True
                break
            time.sleep(0.2)
        if killed:
            return None, f"{OOM} (more than {max_rss >> 10} MiB)"
        out.seek(0)
        err.seek(0)
        if p.returncode != 0:
            return None, err.read().decode(errors="replace").strip()[-500:]
        return json.loads(out.read()), None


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


# Jobs too big for --max-rss that cannot be split (a single derivation such
# as the `unstable` aggregate); evaluated at the end, one at a time and
# without the limit.
big = []


def evaluate(tool, args, names, out, failed, splits):
    """Evaluates the jobs `names` with `tool` into `out`; a job whose chunk
    cannot be evaluated even alone goes into `failed` with its message, and
    one too big alone into `splits` with the attributes evaluated instead."""
    # A job is an attribute path; the walk goes 3 levels below the top.
    body = (
        "builtins.listToAttrs (map (p: { name = builtins.concatStringsSep \".\" p; "
        "value = walk (4 - builtins.length p) (builtins.foldl' (v: n: v.${n}) jobs p); }) %s)"
        % ("[ " + " ".join("[ " + " ".join(json.dumps(n) for n in p) + " ]" for p in names) + " ]")
    )
    v, err = tool(expr(args, body))
    if v is not None:
        for n, x in v.items():
            flatten(n, x, out)
    elif len(names) == 1 and err.startswith(OOM) and len(names[0]) < 4:
        # Too big alone: evaluate its attributes instead, if it has any.
        kids, _ = nix(expr(args, attrs_of(names[0])))
        if kids:
            splits[".".join(names[0])] = [names[0] + [k] for k in kids]
            evaluate(tool, args, splits[".".join(names[0])], out, failed, splits)
        else:
            failed[".".join(names[0])] = err
            big.append(names[0])
    elif len(names) == 1 and err.startswith(OOM):
        failed[".".join(names[0])] = err
        big.append(names[0])
    elif len(names) == 1:
        failed[".".join(names[0])] = err
    else:
        half = len(names) // 2
        evaluate(tool, args, names[:half], out, failed, splits)
        evaluate(tool, args, names[half:], out, failed, splits)


def attrs_of(path):
    """An expression for the attribute names of the job `path` if it is a
    set of jobs, else null."""
    return (
        "let t = builtins.tryEval (builtins.foldl' (v: n: v.${n}) jobs %s); in "
        "if t.success && builtins.isAttrs t.value && (t.value.type or null) != \"derivation\" "
        "then builtins.attrNames t.value else null"
    ) % ("[ " + " ".join(json.dumps(n) for n in path) + " ]")


def split_large(args, names):
    """The jobs as attribute paths, a large set of jobs replaced by its
    attributes. Nix lists the large sets, a chunk of jobs at a time; a
    chunk it cannot list is not split."""
    check = (
        "builtins.listToAttrs (map (n: { name = n; value = let t = builtins.tryEval jobs.${n}; in "
        "if t.success && builtins.isAttrs t.value && (t.value.type or null) != \"derivation\" "
        "&& builtins.length (builtins.attrNames t.value) > %d "
        "then builtins.attrNames t.value else null; }) [ %s ])"
    )
    paths = []
    for i in range(0, len(names), args.chunk):
        chunk = names[i : i + args.chunk]
        sizes, _ = nix(expr(args, check % (args.split, " ".join(json.dumps(n) for n in chunk))))
        for n in chunk:
            if sizes and sizes.get(n):
                print(f"splitting {n} into {len(sizes[n])} jobs", flush=True)
                paths += [[n, c] for c in sizes[n]]
            else:
                paths.append([n])
    return paths


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nixpkgs", required=True, help="a nixpkgs checkout")
    ap.add_argument("--suite", choices=("release", "nixos"), default="release")
    ap.add_argument("--system", default="x86_64-linux")
    ap.add_argument("--summary", help="append a Markdown summary to this file")
    ap.add_argument("--chunk", type=int, default=100, help="top-level jobs per evaluation")
    ap.add_argument(
        "--max-rss", type=int, default=2500, help="MiB one evaluation may use before its jobs are split (0: no limit)"
    )
    ap.add_argument("--split", type=int, default=1000, help="split jobs with more attributes")
    ap.add_argument("-k", help="only the top-level jobs whose name contains this")
    ap.add_argument("--report", default="release-parity.json")
    args = ap.parse_args()
    global max_rss
    max_rss = args.max_rss << 10

    names, err = nix(expr(args, "builtins.attrNames jobs"))
    if names is None:
        sys.exit(f"nix cannot list the jobs: {err}")
    if args.k:
        names = [n for n in names if args.k in n]
    names = split_large(args, names)

    results = {}

    def side(label, tool):
        out, failed, splits = {}, {}, {}
        for i in range(0, len(names), args.chunk):
            evaluate(tool, args, names[i : i + args.chunk], out, failed, splits)
            print(f"{label}: {min(i + args.chunk, len(names))}/{len(names)} jobs", flush=True)
        results[label] = (out, failed, splits)

    threads = [threading.Thread(target=side, args=t) for t in (("nix", nix), ("cranix", cran))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    max_rss = 0
    for p in sorted(set(map(tuple, big))):
        print(f"evaluating {'.'.join(p)} alone, without a memory limit", flush=True)
        for label, tool in (("nix", nix), ("cranix", cran)):
            out, failed, splits = results[label]
            failed.pop(".".join(p), None)
            evaluate(tool, args, [list(p)], out, failed, splits)

    # A job one tool split for memory and the other failed on as a whole
    # (an abort in one attribute fails the whole set) is evaluated by the
    # other in the same parts, so that both compare the same jobs.
    tools = {"nix": nix, "cranix": cran}
    changed = True
    while changed:
        changed = False
        for a, b in (("nix", "cranix"), ("cranix", "nix")):
            _, _, a_splits = results[a]
            b_out, b_failed, b_splits = results[b]
            for job in sorted(set(a_splits) & set(b_failed)):
                del b_failed[job]
                evaluate(tools[b], args, a_splits[job], b_out, b_failed, b_splits)
                changed = True

    (want, want_failed, _), (got, got_failed, _) = results["nix"], results["cranix"]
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
        "suite": args.suite,
        "system": args.system,
        "top_level_jobs": len(names),
        "jobs": len(want),
        "drv_paths": sum(1 for v in want.values() if v != ERROR),
        "equal": sum(1 for j, v in want.items() if got.get(j) == v),
        "differ": differ,
        "unevaluated": unevaluated,
        "unevaluated_by_both": {n: want_failed[n] for n in sorted(set(want_failed) & set(got_failed))},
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
    # Fails on a differing drvPath, or a top-level job only cranix cannot
    # evaluate; one only Nix cannot evaluate is reported, not fatal.
    cranix_only_failed = [n for n in unevaluated if unevaluated[n]["cranix"] is not None]
    if args.summary:
        with open(args.summary, "a") as f:
            f.write(summary(report, cranix_only_failed))
    sys.exit(1 if differ or cranix_only_failed else 0)


def summary(r, cranix_failed):
    ok = not r["differ"] and not cranix_failed
    lines = [
        f"### {'✅' if ok else '❌'} {r['suite']} drvPaths, {r['system']}",
        "",
        "| top-level jobs | jobs | drvPaths | equal | differ | unevaluated by cranix only | by Nix only |",
        "|---|---|---|---|---|---|---|",
        f"| {r['top_level_jobs']} | {r['jobs']} | {r['drv_paths']} | {r['equal']} | {len(r['differ'])} "
        f"| {len(cranix_failed)} | {len(r['unevaluated']) - len(cranix_failed)} |",
        "",
    ]
    if r["differ"]:
        lines += ["<details><summary>differing jobs</summary>", "", "| job | Nix | cranix |", "|---|---|---|"]
        for job, d in list(r["differ"].items())[:200]:
            lines.append(f"| `{job}` | `{d['nix']}` | `{d['cranix']}` |")
        lines += ["", "</details>", ""]
    for n in cranix_failed[:50]:
        msg = (r["unevaluated"][n]["cranix"] or "").replace("\n", " ")[-300:]
        lines.append(f"- cranix cannot evaluate `{n}`: {msg}")
    return "\n".join(lines) + "\n\n"


main()
