#!/usr/bin/env python3
"""Compares what Nix and cranix build from the same derivations.

Each of the two evaluates and builds in a store of its own, a directory with
`nix/store` below it, so that the paths are the same. The inputs of a package
come from cache.nixos.org. The package itself has one more variable, so that no
cache and no input has it, and is built from source. Of a NixOS system
everything is built that the cache lacks: its configuration files, units,
environments and the system itself, of which the closure is compared.

Nix then reads both stores and compares the contents and references of what was
built. A path whose contents differ is built up to eight times more by Nix. It
counts as unreproducible when the files that differ vary between these builds too.
Such a path does not fail the run, and is listed for a person to look at.

A build that fails is repeated once, as the tests of some packages fail now and
then. The report lists it under `repeated` with the tool and the error.

  tests/output-parity.py --cranix BIN --nixpkgs DIR [--packages A,B] \\
      [--system FILE]... [--report FILE] [--summary FILE] [--work DIR] \\
      [--part I/N]

It needs Linux, a user that can create user namespaces or root, the network,
and the reference Nix on PATH. BIN has to have the shell that the sandbox shows
as /bin/sh, as the package does.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import stat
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

# GHC before 9.12 numbers what it compiles in parallel in the order of the
# threads, so that two builds differ. With one core they are the same.
ONE_CORE = {"nixfmt"}

REBUILDS = 8
# Of one command, in seconds: a build that hangs is a failure.
TIMEOUT = 5400
# With less space than this, in bytes, the stores are collected.
SPACE = 12 << 30
KEY = "cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cranix", required=True)
    p.add_argument("--nixpkgs", required=True)
    p.add_argument("--packages", default=",".join(PACKAGES))
    p.add_argument("--system", action="append", default=[])
    p.add_argument("--report")
    p.add_argument("--summary")
    p.add_argument("--part", default="1/1", help="I/N: every Nth of them, from the Ith on")
    p.add_argument("--work")
    a = p.parse_args()
    top = a.work or tempfile.mkdtemp(prefix="output-parity-")
    if os.path.exists(top) and os.listdir(top):
        sys.exit(f"{top} is not empty: what is there already would not be built")
    os.makedirs(top, exist_ok=True)
    if not shutil.which("nix"):
        sys.exit("the reference Nix is not on PATH")
    said = subprocess.run(["nix", "--version"], capture_output=True, text=True).stdout.strip()
    # Under the name of nix, cranix says so here.
    if not said.startswith("nix (Nix)"):
        sys.exit(f"the nix on PATH is not the reference: {said}")
    print(f"reference: {said}", flush=True)
    names = os.path.join(top, "bin")
    os.makedirs(names, exist_ok=True)
    for n in ["nix-instantiate", "nix-store", "nix"]:
        os.symlink(os.path.realpath(a.cranix), os.path.join(names, n))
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
    for n in ["NIX_REMOTE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"]:
        env.pop(n, None)
    os.makedirs(env["HOME"], exist_ok=True)
    nix = Tool("nix", os.path.dirname(shutil.which("nix")), os.path.join(top, "nix"), env)
    cranix = Tool("cranix", names, os.path.join(top, "cranix"), env)
    both = [nix, cranix]

    report = {"same": [], "unreproducible": [], "different": [], "failed": [], "repeated": []}
    todo = [("package", n) for n in a.packages.split(",") if n]
    todo += [("system", f) for f in a.system]
    part, parts = map(int, a.part.split("/"))
    todo = todo[part - 1 :: parts]
    for kind, name in todo:
        start = time.time()
        print(f"building   {name}", flush=True)
        try:
            compare(kind, name, both, a.nixpkgs, report)
            verify(both)
        except Exception as e:  # The others are compared all the same.
            error = masked(f"{type(e).__name__}: {e}")
            report["failed"].append({"name": name, "error": error})
            print(f"FAILED     {name}: {error}", flush=True)
        print(f"           {name}: {time.time() - start:.0f} s", flush=True)
        if a.report:
            with open(a.report, "w") as f:
                json.dump(report, f, indent=1)
        if shutil.disk_usage(top).free < SPACE:
            for t in both:
                t.run("nix-store", "--gc")
    counts = {k: len(v) for k, v in report.items()}
    text = ", ".join(f"{n} {k}" for k, n in counts.items())
    print(f"output parity: {text}")
    for k in ["unreproducible", "different", "failed", "repeated"]:
        for x in report[k]:
            print(f"  {k}: {x['name']} {x.get('path', '')} {x.get('error', '')}")
    if a.summary:
        with open(a.summary, "a") as f:
            f.write(f"### Outputs of Nix and cranix\n\n{text}\n")
            for k in ["unreproducible", "different", "failed", "repeated"]:
                for x in report[k]:
                    f.write(f"\n* {k}: `{x['name']}` {x.get('tool', '')} {x.get('path', '')}")
                    if k in ["failed", "repeated"]:
                        end = " ".join(x["error"].split())[-300:].replace("`", "'")
                        f.write(f" `{end}`")
    sys.exit(1 if report["different"] or report["failed"] or not (report["same"] or report["unreproducible"]) else 0)


class Failed(Exception):
    pass


class TimedOut(Failed):
    pass


def masked(text):
    """Without addresses, which can contain the token of a private cache."""
    return re.sub(r"[a-z0-9+]+://(?!cache\.nixos\.org)[^ '\"]+", "URL", text)


def verify(both):
    """Nix has to find both stores whole."""
    for t in both:
        r = both[0].run("nix-store", "--verify", "--check-contents", check=False, root=t.root)
        if r.returncode or re.search("modified|missing|disappeared", r.stderr):
            raise Failed(f"the store of {t.name}: {masked(r.stderr)[-1500:]}")


class Tool:
    def __init__(self, name, bindir, root, env):
        self.name, self.bindir, self.root, self.env = name, bindir, root, env

    def bin(self, n):
        return os.path.join(self.bindir, n)

    def run(self, prog, *args, check=True, root=None):
        with subprocess.Popen(
            [self.bin(prog), "--store", root or self.root, *args],
            env=self.env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        ) as p:
            try:
                out, err = p.communicate(timeout=TIMEOUT)
            except subprocess.TimeoutExpired:
                # It ends its builders, which would hold on to their locks.
                os.killpg(p.pid, signal.SIGTERM)
                try:
                    out, err = p.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, signal.SIGKILL)
                    out, err = p.communicate()
                # The start tells what is built, the end what it is busy with.
                said = masked(err)
                errors = [l for l in said.splitlines() if l.startswith(("error", "warning"))]
                raise TimedOut(
                    f"{self.name}: {prog} {' '.join(args)[:200]}: no end after {TIMEOUT} s:"
                    f" {said[:1000]} ... {' '.join(errors)[:1000]} ... {said[-500:]}"
                ) from None
        r = subprocess.CompletedProcess(p.args, p.returncode, out, err)
        if check and r.returncode:
            raise Failed(f"{self.name}: {prog} {' '.join(args)[:200]}: {masked(r.stderr)[-1500:]}")
        return r


def tree(top):
    """What a NAR has of each file below `top`, by its path."""
    out = {}

    def add(path, name):
        mode = os.lstat(path).st_mode
        if stat.S_ISLNK(mode):
            out[name] = ("link", os.readlink(path))
        elif stat.S_ISDIR(mode):
            out[name] = ("directory",)
            for n in os.listdir(path):
                add(os.path.join(path, n), f"{name}/{n}")
        else:
            with open(path, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
            out[name] = ("file", bool(mode & stat.S_IXUSR), digest)

    add(top, ".")
    return out


def changed(a, b):
    """The files that differ between two outputs."""
    a, b = tree(a), tree(b)
    return {n for n in a.keys() | b.keys() if a.get(n) != b.get(n)}


def varies(nix, deriver, path, files, cores):
    """Whether `files` of `path` vary between builds of Nix as well."""
    seen = set()
    for _ in range(REBUILDS):
        r = nix.run("nix-store", "-r", deriver, "--check", "--keep-failed", *cores, check=False)
        other = f"{nix.root}{path}.check"
        # Nix keeps the outputs that differ under this name.
        if "may not be deterministic" in r.stderr and os.path.lexists(other):
            seen |= changed(nix.root + path, other)
            if files and files <= seen:
                return True
    return False


def build(tool, name, report, *args):
    """Builds, a second time if it fails: the tests of some packages fail now
    and then. The report tells."""
    try:
        tool.run("nix-store", "-r", *args)
    except TimedOut:
        raise
    except Failed as e:
        report["repeated"].append({"name": name, "tool": tool.name, "error": str(e)})
        print(f"REPEATING  {name}: {e}", flush=True)
        tool.run("nix-store", "-r", *args)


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
        expr = f"""(import {nixpkgs} {{ config.allowAliases = true; }}).{name}.overrideAttrs (_: {{
          outputParity = "1";
        }})"""
    drvs = [t.run("nix-instantiate", "-E", expr).stdout.split()[-1].split("!")[0] for t in both]
    if drvs[0] != drvs[1]:
        report["different"].append({"name": name, "path": " ".join(drvs)})
        print(f"DIFFERENT  {name}: {drvs}", flush=True)
        return
    drv = drvs[0]
    cores = ["--option", "cores", "1"] if name in ONE_CORE else []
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
            build(t, name, report, drv, "--option", "substitute", "false", *cores)
        else:
            build(t, name, report, drv)
    # What was built here has no signature of the cache.
    infos = []
    for t in both:
        outs = t.run("nix-store", "-q", "--outputs", drv).stdout.split()
        got = subprocess.run(
            [nix.bin("nix"), "--store", t.root, "path-info", "--json", "--recursive", *outs],
            env=nix.env,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
        )
        if got.returncode:
            raise Failed(f"reading the store of {t.name}: {masked(got.stderr)[-1500:]}")
        got = json.loads(got.stdout)
        got = got.get("info", got) if isinstance(got, dict) else {x["path"]: x for x in got}
        infos.append(got)
        if kind == "package":
            old = [o for o in outs if o not in got or got[o].get("signatures")]
            if old or not outs:
                raise Failed(f"{t.name} did not build {old}")
    seen = {x["path"] for x in report["same"] + report["unreproducible"] + report["different"]}
    if set(infos[0]) != set(infos[1]):
        odd = sorted(set(infos[0]) ^ set(infos[1]))
        report["different"].append({"name": name, "path": " ".join(odd)})
    for path in sorted(set(infos[0]) & set(infos[1])):
        a, b = infos[0][path], infos[1][path]
        if path in seen:
            continue
        entry = {"name": name, "path": path}
        fields = ["narHash", "narSize", "references", "ca"]
        # Both copied it from the cache.
        if a.get("signatures") and b.get("signatures"):
            if any(a.get(k) != b.get(k) for k in fields):
                report["different"].append(entry)
                print(f"DIFFERENT  {path}, as recorded", flush=True)
            continue
        if all(a.get(k) == b.get(k) for k in fields):
            report["same"].append(entry)
            continue
        deriver = a.get("deriver") or drv
        deriver = deriver if deriver.startswith("/") else f"{os.path.dirname(drv)}/{deriver}"
        files = changed(*[t.root + path for t in both])
        entry["files"] = sorted(files)[:20]
        same = all(a.get(k) == b.get(k) for k in ["references", "ca"])
        excused = same and varies(nix, deriver, path, files, cores)
        report["unreproducible" if excused else "different"].append(entry)
        print("\n".join(entry["files"]), flush=True)
        print(f"{'VARIES' if excused else 'DIFFERENT':10} {path}", flush=True)
    built = sum(1 for x in infos[1].values() if not x.get("signatures"))
    if not built:
        raise Failed("nothing was built, so nothing was compared")
    print(f"compared   {name}: {built} built, {len(infos[1])} in the closure", flush=True)


main()
