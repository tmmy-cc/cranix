#!/usr/bin/env python3
"""Compares what Nix and cranix build from the same derivations.

Each of the two evaluates and builds in a store of its own, a directory with
`nix/store` below it, so that the paths are the same. The inputs of a package
come from cache.nixos.org, and the package itself is built from source. Of a
NixOS system everything is built that the cache lacks: its configuration
files, units, environments and the system itself.

Nix then reads both stores and compares the contents and references of all
outputs. A package that differs is built up to eight times more by Nix: if one of those
differs as well, the package is not reproducible, and the difference is none of cranix.

  tests/output-parity.py --cranix BIN --nixpkgs DIR [--packages A,B] \\
      [--system FILE]... [--report FILE] [--summary FILE] [--work DIR]

It needs Linux, a user that can create user namespaces or root, the network,
and the reference Nix on PATH.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

# Builds that are short, in many languages and with many kinds of outputs.
PACKAGES = """
hello ed which tree patch gnused jq zlib xz lua5_4 file patchelf sqlite
gettext tzdata man-pages dejavu_fonts bash-completion shellcheck-minimal
ripgrep direnv nixfmt perlPackages.JSON python3Packages.six
python3Packages.requests ocamlPackages.findlib haskellPackages.split
rubyPackages.rake runit writeText-example
""".split()

REBUILDS = 8
KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cranix", required=True)
    p.add_argument("--nixpkgs", required=True)
    p.add_argument("--packages", default=",".join(PACKAGES))
    p.add_argument("--system", action="append", default=[])
    p.add_argument("--report")
    p.add_argument("--summary")
    p.add_argument("--work")
    a = p.parse_args()
    top = a.work or tempfile.mkdtemp(prefix="output-parity-")
    os.makedirs(top, exist_ok=True)
    names = os.path.join(top, "bin")
    os.makedirs(names, exist_ok=True)
    for n in ["nix-instantiate", "nix-store", "nix"]:
        link = os.path.join(names, n)
        if not os.path.lexists(link):
            os.symlink(os.path.realpath(a.cranix), link)
    env = {
        **os.environ,
        "NIX_CONF_DIR": os.path.join(top, "no-conf"),
        "NIX_USER_CONF_FILES": "",
        "HOME": os.path.join(top, "home"),
        "NIX_PATH": "",
        "NIX_CONFIG": "\n".join(
            [
                "experimental-features = nix-command",
                "substituters = https://cache.nixos.org",
                f"trusted-public-keys = {KEY}",
                "build-users-group =",
                "sandbox = true",
                "sandbox-fallback = false",
                "max-jobs = auto",
                os.environ.get("NIX_CONFIG", ""),
            ]
        ),
    }
    env.pop("NIX_REMOTE", None)
    os.makedirs(env["HOME"], exist_ok=True)
    nix = Tool("nix", os.path.dirname(shutil.which("nix")), os.path.join(top, "nix"), env)
    cranix = Tool("cranix", names, os.path.join(top, "cranix"), env)
    both = [nix, cranix]

    report = {"same": [], "unreproducible": [], "different": [], "failed": []}
    todo = [("package", n) for n in a.packages.split(",") if n]
    todo += [("system", f) for f in a.system]
    for kind, name in todo:
        start = time.time()
        try:
            compare(kind, name, both, a.nixpkgs, report)
        except Failed as e:
            report["failed"].append({"name": name, "error": str(e)})
            print(f"FAILED     {name}: {e}", flush=True)
        print(f"           {name}: {time.time() - start:.0f} s", flush=True)

    # Nix has to find the store of cranix whole.
    for t in both:
        r = subprocess.run(
            [nix.bin("nix-store"), "--store", t.root, "--verify", "--check-contents"],
            env=env,
            capture_output=True,
            text=True,
        )
        if r.returncode or "modified" in r.stderr or "missing" in r.stderr:
            report["failed"].append({"name": f"store of {t.name}", "error": r.stderr[-2000:]})
    counts = {k: len(v) for k, v in report.items()}
    text = ", ".join(f"{n} {k}" for k, n in counts.items())
    print(f"output parity: {text}")
    for k in ["unreproducible", "different", "failed"]:
        for x in report[k]:
            print(f"  {k}: {x['name']} {x.get('path', '')} {x.get('error', '')}")
    if a.report:
        with open(a.report, "w") as f:
            json.dump(report, f, indent=1)
    if a.summary:
        with open(a.summary, "a") as f:
            f.write(f"### Outputs of Nix and cranix\n\n{text}\n")
            for k in ["unreproducible", "different", "failed"]:
                f.writelines(f"\n* {k}: `{x['name']}` {x.get('path', '')}" for x in report[k])
    sys.exit(1 if report["different"] or report["failed"] or not report["same"] else 0)


class Failed(Exception):
    pass


class Tool:
    def __init__(self, name, bindir, root, env):
        self.name, self.bindir, self.root, self.env = name, bindir, root, env

    def bin(self, n):
        return os.path.join(self.bindir, n)

    def run(self, prog, *args, check=True):
        r = subprocess.run(
            [self.bin(prog), "--store", self.root, *args],
            env=self.env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
        )
        if check and r.returncode:
            raise Failed(f"{self.name}: {prog} {' '.join(args)[:200]}: {r.stderr[-1500:]}")
        return r


def changed(a, b):
    """The first files that differ between two outputs."""
    r = subprocess.run(
        ["diff", "-rq", "--no-dereference", a, b], capture_output=True, text=True
    )
    return [line[:300] for line in r.stdout.splitlines()[:20]]


def compare(kind, name, both, nixpkgs, report):
    nix, cranix = both
    if kind == "system":
        expr = f"(import {nixpkgs}/nixos {{ configuration = {os.path.abspath(name)}; }}).system"
    elif name == "writeText-example":
        # The structured attributes, `passAsFile` and references of a build.
        expr = f"""with import {nixpkgs} {{ }}; runCommand "example" {{
          __structuredAttrs = true; outputs = [ "out" "dev" ];
          list = [ 1 2 ]; set.a = "b"; text = writeText "t" "x${{hello}}";
        }} "mkdir $out $dev; cp $text $out/t; echo \\${{list[@]}} \\${{set[a]}} > $dev/x; ln -s $dev $out/dev; ln $out/t $out/hard"
        """
    else:
        expr = f"(import {nixpkgs} {{ config.allowAliases = true; }}).{name}"
    drvs = [t.run("nix-instantiate", "-E", expr).stdout.split()[-1].split("!")[0] for t in both]
    if drvs[0] != drvs[1]:
        report["different"].append({"name": name, "path": " ".join(drvs)})
        print(f"DIFFERENT  {name}: {drvs}", flush=True)
        return
    drv = drvs[0]
    for t in both:
        if kind == "package":
            shown = json.loads(nix.run("nix", "derivation", "show", drv).stdout)
            shown = shown.get("derivations", shown)
            inputs = next(iter(shown.values()))
            inputs = inputs.get("inputs", {}).get("drvs") or inputs["inputDrvs"]
            store = os.path.dirname(drv)
            wanted = [
                f"{i if i.startswith('/') else store + '/' + i}!{','.join(o['outputs'])}"
                for i, o in inputs.items()
            ]
            if wanted:
                t.run("nix-store", "-r", *wanted)
            t.run("nix-store", "-r", drv, "--option", "substitute", "false")
        else:
            t.run("nix-store", "-r", drv)
    # What was built here has no signature of the cache.
    infos = []
    for t in both:
        outs = t.run("nix-store", "-q", "--outputs", drv).stdout.split()
        got = subprocess.run(
            [nix.bin("nix"), "--store", t.root, "path-info", "--json", "--recursive", *outs],
            env=nix.env,
            capture_output=True,
            text=True,
        )
        if got.returncode:
            raise Failed(f"reading the store of {t.name}: {got.stderr[-1500:]}")
        got = json.loads(got.stdout)
        got = got.get("info", got) if isinstance(got, dict) else {x["path"]: x for x in got}
        infos.append(got)
    seen = {x["path"] for x in report["same"] + report["unreproducible"] + report["different"]}
    if set(infos[0]) != set(infos[1]):
        odd = sorted(set(infos[0]) ^ set(infos[1]))
        report["different"].append({"name": name, "path": " ".join(odd)})
    for path in sorted(set(infos[0]) & set(infos[1])):
        a, b = infos[0][path], infos[1][path]
        if path in seen or a.get("signatures") and b.get("signatures"):
            continue
        entry = {"name": name, "path": path}
        fields = ["narHash", "narSize", "references", "ca"]
        if all(a.get(k) == b.get(k) for k in fields):
            report["same"].append(entry)
            continue
        deriver = a.get("deriver") or drv
        deriver = deriver if deriver.startswith("/") else f"{os.path.dirname(drv)}/{deriver}"
        entry["files"] = changed(*[t.root + path for t in both])
        # Some builds vary only now and then.
        differs = any(
            "may not be deterministic"
            in nix.run("nix-store", "-r", deriver, "--check", check=False).stderr
            for _ in range(REBUILDS)
        )
        report["unreproducible" if differs else "different"].append(entry)
        print("\n".join(entry["files"]), flush=True)
        print(f"{'VARIES' if differs else 'DIFFERENT':10} {path}", flush=True)
    print(f"compared   {name}: {len(infos[0])} paths in the closure", flush=True)


main()
