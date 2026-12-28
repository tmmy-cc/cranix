#!/usr/bin/env python3
"""Content-addressed derivations test: compares cranix with Nix on tests/ca.nix.

Checks that drvPaths, `show-derivation` and the output paths and
realisations of a build match `nix build` in a scratch store at the same
location, that changing a CA dependency without changing its output reuses
the realisation of its dependent, that impure derivations rebuild, and that
real Nix gets the same paths, realisations and messages when it builds
through `cranix daemon`.
Needs the reference Nix; nothing outside a temporary directory is changed.
"""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import known  # noqa: E402

cranix = os.environ.get("CRANIX", os.path.join(here, "..", "target", "debug", "cranix"))
features = "ca-derivations dynamic-derivations impure-derivations nix-command"
system = {"arm64": "aarch64", "x86_64": "x86_64"}.get(platform.machine(), platform.machine()) + (
    "-darwin" if sys.platform == "darwin" else "-linux"
)
failures = []


def ok(cmd, env=None, stderr=False):
    """(ok, stdout [, stderr]) of a command that may fail."""
    p = subprocess.run(cmd, capture_output=True, text=True, env=env, errors="replace")
    out = (p.stdout.strip(), p.stderr) if stderr else p.stdout.strip()
    return (p.returncode == 0, out)


def run(cmd, env=None, stderr=False):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if p.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{p.stderr}")
    return (p.stdout.strip(), p.stderr) if stderr else p.stdout.strip()


def progress(stderr):
    """The build and resolution messages, without Nix's trailing `...` and
    cranix's `(n/total)` counter."""
    out = []
    for line in stderr.splitlines():
        if line.startswith("building '") or line.startswith("resolved derivation: "):
            out.append(re.sub(r"(\.\.\.| \(\d+/\d+\))+$", "", line))
    return sorted(out)


def messages_about_a(stderr):
    """The messages about `a`, the one derivation both stores name alike:
    Nix builds `b` and `c` resolved in a chroot store of its own."""
    return [m for m in progress(stderr) if m.endswith("-a.drv'")]


def check(what, want, got):
    if want == got:
        print(f"ok: {what}")
    if known.report("catest", what, want == got):
        failures.append(what)
        print(f"FAIL: {what}\n  nix:   {want}\n  cranix: {got}")


def rmtree(d):
    if os.path.exists(d):
        subprocess.run(["chmod", "-R", "u+w", d])
        shutil.rmtree(d)


def main():
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="cranix-catest-"))
    nix_env = dict(os.environ, NIX_CONFIG=f"extra-experimental-features = {features}")
    ox_env = dict(os.environ, NIX_REMOTE="", XDG_DATA_HOME=os.path.join(tmp, "xdg"))
    ox = [cranix, "--extra-experimental-features", features]
    log = os.path.join(tmp, "b-builds")
    args = ["--argstr", "system", system, "--argstr", "log", log]
    attrs = ["a", "b", "c", "multi", "text", "textFixed", "i"]
    try:
        # Evaluation: Nix writes into a chroot store with /nix/store paths.
        chroot = os.path.join(tmp, "chroot")
        for a in attrs:
            want = run(["nix-instantiate", "--store", chroot, os.path.join(here, "ca.nix"), "-A", a] + args, nix_env)
            got = run(ox + ["instantiate", os.path.join(here, "ca.nix"), "-A", a] + args, ox_env)
            check(f"drvPath of {a}", want, got)
            show = ["derivation", "show", "--store", chroot, want]
            want_json = json.loads(run(["nix"] + show, nix_env))
            got_json = json.loads(run(ox + ["show-derivation", got], ox_env))
            check(f"show-derivation of {a}", want_json, got_json)
        want = run(["nix-instantiate", "--eval", "--store", chroot, "-E", f"(import {here}/ca.nix {{ system = \"{system}\"; log = \"{log}\"; }}).c.outPath"], nix_env)
        got = run(ox + ["eval", "--expr", f"(import {here}/ca.nix {{ system = \"{system}\"; log = \"{log}\"; }}).c.outPath"], ox_env)
        check("placeholder outPath of a deferred derivation", want, got)

        # Building: both stores live at the same location, one after the
        # other. Nix builds its attributes through a chroot store whose paths
        # name `/nix/store`, so each `build` starts from an empty store;
        # cranix builds the same attributes in the order Nix is given them
        # and keeps them in one store, which is the same derivation each
        # time. Registration times differ between the two builds, and so do
        # the output paths Nix resolves inside each of its chroot stores.
        store = os.path.join(tmp, "s")
        nix_store = f"local?store={store}/store&state={store}/nix-var&log={store}/nix-log"
        built = ["c", "b", "multi.out", "multi.dev", "text", "textFixed"]
        built_args = [x for a in built for x in ("-A", a)]
        nix_build = ["nix", "build", "--no-link", "--print-out-paths", "--substituters", "", "--store", nix_store, "-f", os.path.join(here, "ca.nix")] + args
        info = ["realisation", "info", "--json"]
        formats = [[], ["--json-format", "1"], ["--json-format", "2"]]

        def path_info(cmd, env):
            out = []
            for f in formats:
                j = json.loads(run(cmd + ["--json"] + f + sorted(want_paths), env))
                for e in (j["info"] if "info" in j else j).values():
                    e.pop("registrationTime", None)
                out.append(j)
            return out

        # Text-hashed and fixed outputs have paths both tools compute without
        # the other's store: `text` references `a`, so only `text-fixed` is
        # the same in both.
        rmtree(store)
        if os.path.exists(log):
            os.remove(log)
        want_paths = run(nix_build + ["textFixed"], nix_env).split("\n")
        want_info = path_info(["nix", "path-info", "--store", nix_store], nix_env)
        # The raw format reports resolutions the way `nix-build` does.
        rmtree(store)
        if os.path.exists(log):
            os.remove(log)
        _, want_msgs = run(nix_build + ["--log-format", "raw", "--argstr", "salt", "1", "c"], nix_env, stderr=True)
        rmtree(store)
        if os.path.exists(log):
            os.remove(log)
        got_paths = run(ox + ["--store", store, "build", os.path.join(here, "ca.nix"), "--no-link"] + args + built_args, ox_env).split("\n")
        fixed = [p for p in got_paths if p.endswith("-text-fixed")]
        check("output paths", want_paths, fixed)
        got_info = path_info(ox + ["--store", store, "store", "path-info"], ox_env)
        for f, want, got in zip(formats, want_info, got_info):
            check(f"path-info --json {' '.join(f)}".rstrip(), want, got)

        # Early cutoff: a salted `a` builds to the same path, so `b` is not
        # rebuilt and `c` keeps its path.
        b_out = [p for p in got_paths if p.endswith("-b")][0]
        check("self-reference rewritten", b_out, open(os.path.join(b_out, "self")).read().strip())
        c_out = [p for p in got_paths if p.endswith("-c")][0]
        salted, got_msgs = run(ox + ["--store", store, "build", os.path.join(here, "ca.nix"), "-A", "c", "--no-link", "--argstr", "salt", "1"] + args, ox_env, stderr=True)
        check("output of c after changing a", c_out, salted)
        # Nix builds `b` and `c` resolved in a chroot store of its own,
        # which is left empty; cranix builds them in the store of the
        # build, whose paths are those the realisations name.
        check("messages after changing a", messages_about_a(want_msgs), messages_about_a(got_msgs))
        check("builds of b", 1, open(log).read().count("b"))

        # Impure derivations build anew every time.
        impure = [run(ox + ["--store", store, "build", os.path.join(here, "ca.nix"), "-A", "i", "--no-link"] + args, ox_env) for _ in range(2)]
        check("impure rebuilds", True, impure[0] != impure[1])

        # Through the daemon: real Nix builds in a cranix daemon's store at
        # the same location and gets the same paths, realisations and
        # messages. Nix instantiates in a scratch store of its own, whose
        # paths name `/nix/store`, and keeps only the store of its store
        # directory, so it makes the store anew for each call.
        rmtree(store)
        if os.path.exists(log):
            os.remove(log)
        want_paths = run(nix_build + built, nix_env).split("\n")
        _, want_msgs = run(nix_build + ["--log-format", "raw", "--argstr", "salt", "1", "c"], nix_env, stderr=True)
        stored = ["b", "c", "text"]
        want_real = []
        for a in stored:
            want_real += json.loads(run(["nix"] + info + ["--store", nix_store, "-f", os.path.join(here, "ca.nix"), a] + args, nix_env))
        rmtree(store)
        if os.path.exists(log):
            os.remove(log)
        sock = os.path.join(tmp, "daemon.sock")
        daemon = subprocess.Popen(ox + ["--store", store, "daemon", "--socket", sock], env=ox_env, stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if os.path.exists(sock):
                    break
                time.sleep(0.01)
            uri = f"unix://{sock}?store={store}/store"

            def nix_via(*rest):
                # A store directory for the evaluation store Nix keeps
                # beside the store, which it fills itself.
                if not os.path.exists(os.path.join(store, "store")):
                    os.makedirs(os.path.join(store, "store"), exist_ok=True)
                whole = os.path.dirname(store)
                if not os.path.exists(os.path.join(whole, "store")):
                    os.makedirs(os.path.join(whole, "store"), exist_ok=True)
                return run(["nix", "build", "--no-link", "--print-out-paths", "--store", uri, "-f", os.path.join(here, "ca.nix")] + args + list(rest), nix_env, stderr=True)

            got_paths, got_msgs = nix_via(*built)
            check("output paths through the daemon", sorted(want_paths), sorted(got_paths.split("\n")))
            got_real = []
            for a in stored:
                got_real += json.loads(run(["nix"] + info + ["--store", uri, "-f", os.path.join(here, "ca.nix"), a] + args, nix_env))
            check("realisations through the daemon", sorted(want_real, key=json.dumps), sorted(got_real, key=json.dumps))
            _, got_msgs = nix_via("--log-format", "raw", "--argstr", "salt", "1", "c")
            check("messages through the daemon", progress(want_msgs), progress(got_msgs))
            check("builds of b through the daemon", 1, open(log).read().count("b"))
        finally:
            daemon.kill()
            daemon.wait()
    finally:
        rmtree(tmp)
    print(f"failed {len(failures)}")
    sys.exit(1 if failures else 0)


main()
