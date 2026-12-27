#!/usr/bin/env python3
"""Git hashing test: compares cranix with Nix 2.35 on the `git` file
ingestion method (the `git-hashing` experimental feature).

Checks that `hash path --mode git`, `store add --mode git` (with SHA-1 and
SHA-256, and the errors for other algorithms) and the content addresses it
records, the drvPaths and `show-derivation` of the git-hashed derivations
in tests/git-hashing.nix, and the errors for a disabled feature and a
non-SHA-1 or non-SHA-256 hash agree, and that real Nix adding git-hashed
objects through `cranix daemon` gets the same paths.

Nix 2.35.6 cannot build git-hashed derivations itself (it hashes the build
directory's `tmp` instead of the output), so cranix's builds are checked
against the paths `nix store add --mode git` gives the same trees.
Nothing outside a temporary directory is changed.

Set CRANIX to the cranix binary (default: target/release/cranix).
"""

import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix"))
features = "ca-derivations git-hashing nix-command"
system = {"arm64": "aarch64", "x86_64": "x86_64"}.get(platform.machine(), platform.machine()) + (
    "-darwin" if sys.platform == "darwin" else "-linux"
)
failures = []


def run(cmd, env=None, ok=True):
    p = subprocess.run(cmd, capture_output=True, text=True, env=env)
    if ok and p.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{p.stderr}")
    return p.stdout.strip() if ok else p


def check(what, want, got):
    if want == got:
        print(f"ok: {what}")
    else:
        failures.append(what)
        print(f"FAIL: {what}\n  nix:   {want}\n  cranix: {got}")


def error_line(stderr):
    """The first line of the error message, without Nix's `error: `."""
    lines = [l.removeprefix("error: ") for l in stderr.splitlines() if l.strip()]
    return lines[-1:] if lines else None


def rmtree(d):
    if os.path.exists(d):
        subprocess.run(["chmod", "-R", "u+w", d])
        shutil.rmtree(d)


def tree(root):
    os.makedirs(os.path.join(root, "d", "empty"))
    with open(os.path.join(root, "f"), "w") as f:
        f.write("hi\n")
    with open(os.path.join(root, "d", "x"), "w") as f:
        f.write("x\n")
    os.chmod(os.path.join(root, "d", "x"), 0o755)
    os.symlink("f", os.path.join(root, "l"))


def main():
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="cranix-git-hashing-"))
    nix_env = dict(os.environ, NIX_CONFIG=f"extra-experimental-features = {features}")
    plain_env = dict(os.environ, NIX_CONFIG="")
    ox_env = dict(os.environ, NIX_REMOTE="", XDG_DATA_HOME=os.path.join(tmp, "xdg"))
    ox = [cranix, "--extra-experimental-features", features]
    try:
        src = os.path.join(tmp, "src")
        tree(src)
        f = os.path.join(src, "f")

        for args in [["--algo", "sha1"], ["--algo", "sha256"], ["--algo", "sha1", "--base16"]]:
            for p in [src, f]:
                want = run(["nix", "hash", "path", "--mode", "git"] + args + [p], nix_env)
                got = run(ox + ["hash", "path", "--mode", "git"] + args + [p], ox_env)
                check(f"hash path --mode git {' '.join(args)} {os.path.basename(p)}", want, got)
        want = run(["nix", "hash", "path", "--mode", "flat", f], nix_env)
        got = run(ox + ["hash", "path", "--mode", "flat", f], ox_env)
        check("hash path --mode flat", want, got)

        n = run(["nix", "hash", "path", "--mode", "git", src], plain_env, ok=False)
        o = run([cranix, "hash", "path", "--mode", "git", src], ox_env, ok=False)
        check("disabled feature", error_line(n.stderr), error_line(o.stderr))

        store = os.path.join(tmp, "s")
        nix_store = f"local?store={store}/store&state={store}/nix-var&log={store}/nix-log"
        n = run(["nix", "store", "add", "--mode", "git", "--store", nix_store, src], nix_env)
        nix_runs = [os.path.basename(p) for p in n.splitlines()]
        o = run(ox + ["--store", store, "store", "add", "--mode", "git", src], ox_env)
        cranix_runs = [os.path.basename(p) for p in o.splitlines()]
        check("store add --mode git with SHA-256", nix_runs, cranix_runs)

        # Store paths and content addresses of added trees and files, for
        # SHA-1 and SHA-256.
        want, want_ca = [], []
        for algo in ["sha1", "sha256"]:
            for p in [src, f]:
                sp = run(["nix", "store", "add", "--mode", "git", "--hash-algo", algo, "--store", nix_store, p], nix_env)
                want.append((algo, sp))
                info = json.loads(run(["nix", "path-info", "--json", "--store", nix_store, sp], nix_env))
                want_ca.append((algo, info[sp]["ca"], info[sp]["narHash"]))
        rmtree(store)
        got, got_ca = [], []
        for algo in ["sha1", "sha256"]:
            for p in [src, f]:
                sp = run(ox + ["--store", store, "store", "add", "--mode", "git", "--hash-algo", algo, p], ox_env)
                got.append((algo, sp))
                info = json.loads(run(ox + ["--store", store, "store", "path-info", "--json", sp], ox_env))
                entry = info[sp] if isinstance(info, dict) else info[0]
                got_ca.append((algo, entry["ca"], entry["narHash"]))
        check("store add --mode git paths", want, got)
        check("store add --mode git content addresses", want_ca, got_ca)
        rmtree(store)

        # Git file ingestion takes SHA-1 and SHA-256 only.
        for algo in ["md5", "sha512"]:
            n = run(["nix", "store", "add", "--mode", "git", "--hash-algo", algo, "--store", nix_store, src], nix_env, ok=False)
            o = run(ox + ["--store", store, "store", "add", "--mode", "git", "--hash-algo", algo, src], ox_env, ok=False)
            check(f"store add --mode git with {algo}", error_line(n.stderr), error_line(o.stderr))

        tree_hash = run(["nix", "hash", "path", "--mode", "git", "--algo", "sha1", "--base16", src], nix_env)
        expr = os.path.join(here, "git-hashing.nix")
        args = ["--argstr", "system", system, "--argstr", "treeHash", tree_hash]
        attrs = ["fixed", "floating", "blob", "user"]
        chroot = os.path.join(tmp, "chroot")
        for a in attrs:
            want = run(["nix-instantiate", "--store", chroot, expr, "-A", a] + args, nix_env)
            got = run(ox + ["instantiate", expr, "-A", a] + args, ox_env)
            check(f"drvPath of {a}", want, got)
            want_json = json.loads(run(["nix", "derivation", "show", "--store", chroot, want], nix_env))
            got_json = json.loads(run(ox + ["show-derivation", got], ox_env))
            check(f"show-derivation of {a}", want_json, got_json)

        # Building: each output must be where Nix adds the same tree.
        out_tree = os.path.join(tmp, "out")
        tree(out_tree)
        blob = os.path.join(tmp, "blob")
        with open(blob, "w") as fh:
            fh.write("hi\n")
        want = {}
        for algo in ["sha1", "sha256"]:
            for a, p in [("fixed", out_tree), ("floating", out_tree), ("blob", blob)]:
                sp = run(["nix", "store", "add", "--mode", "git", "--hash-algo", algo, "-n", a, "--store", nix_store, p], nix_env)
                ca = json.loads(run(["nix", "path-info", "--json", "--store", nix_store, sp], nix_env))[sp]["ca"]
                want[("git-" + algo, a)] = (sp, ca)
        # Git hashing with SHA-256 is the default.
        for a, p in [("fixed", out_tree), ("blob", blob)]:
            sp = run(ox + ["--store", store, "store", "add", "--mode", "git", "-n", a, p], ox_env)
            ca = json.loads(run(ox + ["--store", store, "store", "path-info", "--json", sp], ox_env))
            ca = (ca[sp] if isinstance(ca, dict) else ca[0])["ca"]
            check(f"store add --mode git defaults to SHA-256 ({a})", want[("git-sha256", a)], (sp, ca))
        rmtree(store)
        got = {}
        for a in ["fixed", "floating", "blob"]:
            p = run(ox + ["--store", store, "build", expr, "-A", a, "--no-link"] + args, ox_env)
            info = json.loads(run(ox + ["--store", store, "store", "path-info", "--json", p], ox_env))
            got[("git-sha1", a)] = (p, (info[p] if isinstance(info, dict) else info[0])["ca"])
        check("built output paths and content addresses", {k: want[k] for k in got}, got)
        user = run(ox + ["--store", store, "build", expr, "-A", "user", "--no-link"] + args, ox_env)
        check("dependent of a git-hashed output", want[("git-sha1", "floating")][0], open(user).read().strip())
        n = run(ox + ["--store", store, "build", expr, "-A", "fixed", "--no-link", "--argstr", "treeHash", "0" * 40] + args[:3], ox_env, ok=False)
        check("fixed-output hash mismatch fails", True, n.returncode != 0 and "hash mismatch" in n.stderr)
        rmtree(store)

        # Real Nix adds git-hashed objects through a cranix daemon.
        sock = os.path.join(tmp, "daemon.sock")
        daemon = subprocess.Popen(ox + ["--store", store, "daemon", "--socket", sock], env=ox_env, stderr=subprocess.DEVNULL)
        try:
            for _ in range(500):
                if os.path.exists(sock):
                    break
                time.sleep(0.01)
            uri = f"unix://{sock}?store={store}/store"
            for algo in ["sha1", "sha256"]:
                for a, p in [("fixed", out_tree), ("blob", blob)]:
                    want_a = want[("git-sha1", a)] if algo == "sha1" else want[("git-sha256", a)]
                    sp = run(["nix", "store", "add", "--mode", "git", "--hash-algo", algo, "-n", a, "--store", uri, p], nix_env)
                    ca = json.loads(run(["nix", "path-info", "--json", "--store", uri, sp], nix_env))[sp]["ca"]
                    check(f"store add --mode git ({algo}) through the daemon ({a})", want_a, (sp, ca))
        finally:
            daemon.kill()
            daemon.wait()
    finally:
        rmtree(tmp)
    print(f"failed {len(failures)}")
    sys.exit(1 if failures else 0)


main()
