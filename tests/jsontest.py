#!/usr/bin/env python3
"""Compares `path-info` and `derivation show|add` with the reference Nix: the
text and JSON output in every format and flag combination, for store paths,
derivation outputs, flakes, files and expressions, in a local store, a
binary cache and a daemon. Nothing is built.

$CRANIX names the cranix binary, $NIX_REF the bin directory of the reference.
"""

import itertools
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import known  # noqa: E402

cranix = os.path.abspath(
    os.environ.get("CRANIX", os.path.join(here, "..", "target", "debug", "cranix"))
)
reference = os.environ.get("NIX_REF") or os.path.dirname(shutil.which("nix") or "")
with open(os.path.join(here, "reference-nix-version")) as f:
    want = f.read().strip()
nix = os.path.join(reference, "nix")
if not os.access(nix, os.X_OK) or want not in subprocess.run(
    [nix, "--version"], capture_output=True, text=True
).stdout:
    sys.exit(f"no nix {want}; set NIX_REF to its bin directory")

PACKAGES = """let
  d = a: derivation ({
    system = "x86_64-linux"; builder = "/bin/sh"; args = [ "-c" "echo x > $out" ];
  } // a);
in rec {
  a = d { name = "a"; src = ./f; };
  b = d { name = "b"; outputs = [ "out" "dev" "man" ]; dep = a; };
  install = b // { meta.outputsToInstall = [ "dev" "man" ]; };
  chosen = b.dev // { outputSpecified = true; };
  ca = d { name = "ca"; __contentAddressed = true; outputHashMode = "recursive"; outputHashAlgo = "sha256"; };
  fixed = d { name = "fixed"; outputHashMode = "recursive"; outputHash = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; };
  flat = d { name = "flat"; outputHash = "sha1-AAAAAAAAAAAAAAAAAAAAAAAAAAA="; };
  structured = d { name = "structured"; __structuredAttrs = true; x.y = [ 1 "\u00e9" ]; dep = b.dev; outputChecks.out.maxSize = 5; };
  file = ./f; text = "${a}"; out = b.dev.outPath; drv = a.drvPath; two = "${a}${b}";
  plain = "/nix/store/x"; int = 1; list = [ a b ]; set = { inherit a b; x = 1; }; fn = { z ? a }: z;
}"""
DRVS = ("a", "b", "ca", "fixed", "flat", "structured")
ABSENT = "/nix/store/00000000000000000000000000000000-x"

root = os.path.realpath(tempfile.mkdtemp(prefix="cranix-jsontest-"))
for d in ("bin", "etc", "home", "flake"):
    os.mkdir(os.path.join(root, d))
# The command names of Nix, such as `path-info`.
mine = os.path.join(root, "bin", "nix")
os.symlink(cranix, mine)
env = {
    "PATH": "/usr/bin:/bin",
    "HOME": os.path.join(root, "home"),
    "NIX_CONF_DIR": os.path.join(root, "etc"),
    "NIX_CONFIG": "experimental-features = nix-command flakes ca-derivations\nsubstituters =\n",
}


def write(name, text):
    with open(os.path.join(root, name), "w") as f:
        f.write(text)


def run(exe, *args, stdin=""):
    try:
        p = subprocess.run(
            [exe, *args], input=stdin, capture_output=True, text=True, env=env, cwd=root, timeout=120
        )
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout of {exe}"
    return p.returncode, p.stdout, p.stderr


def must(exe, *args, stdin=""):
    status, out, err = run(exe, *args, stdin=stdin)
    if status != 0:
        sys.exit(f"{exe} {' '.join(args)}: {err}")
    return out.strip()


def messages(err):
    """The messages on standard error without the traces of errors: what will
    be built, warnings, and the error in the last line."""
    skipped = (
        "warning: ignoring the client-specified", "Try '",
        # What processes that run side by side say of each other.
        "waiting for ", "error \\(ignored\\): SQLite",
    )
    err = re.sub(rf"(?m)^({'|'.join(skipped)}).*\n?", "", err)
    planned = re.findall(r"(?m)^(?:th.*:|  /.*|don't know .*|warning: .*)$", err)
    return planned, [x.strip().removeprefix("error: ") for x in err.splitlines()[-1:]]


results = []


def check(*args, stdin="", stderr=True):
    """Queues a comparison; the commands only read, and run side by side."""

    def compare():
        x, y = run(nix, *args, stdin=stdin), run(mine, *args, stdin=stdin)
        same = x[:2] == y[:2]
        if stderr:
            same = same and messages(x[2]) == messages(y[2])
        return same, x, y

    name = " ".join(args).replace(root, "ROOT")
    results.append((name, pool.submit(compare)))


def report():
    failed = 0
    for name, r in results:
        same, x, y = r.result()
        if known.report("jsontest", name, same):
            failed += 1
            print(f"FAIL: {name}")
            for who, z in (("nix", x), ("cranix", y)):
                print(f"  {who}: status {z[0]}\n    {z[1].strip()[-600:]}\n    {z[2].strip()[-600:]}")
    print(f"passed {len(results) - failed}, failed {failed}")
    return failed


def combinations():
    for n in range(4):
        yield from itertools.combinations(("-s", "-S", "-h", "--sigs"), n)


def main():
    write("f", "hi\n")
    write("flake/f", "hi\n")
    write("x.nix", PACKAGES)
    write(
        "flake/flake.nix",
        "{ outputs = { self }: let p = " + PACKAGES + "; in { lib = p; packages = "
        'builtins.listToAttrs (map (name: { inherit name; value = p // { default = p.b; }; }) '
        '[ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ]); }; }',
    )
    store = os.path.join(root, "store")
    cache = "file://" + os.path.join(root, "cache")
    flake = "path:" + os.path.join(root, "flake")
    local = ("--store", store)
    path = must(nix, "store", "add", *local, "f")
    drvs = {
        a: must(nix, "eval", *local, "--raw", "-f", "x.nix", a + ".drvPath") for a in DRVS
    }
    must(nix, "derivation", "show", *local, flake + "#b")
    write("key", must(nix, "key", "generate-secret", "--key-name", "test-1"))
    must(nix, "store", "sign", *local, "-k", "key", path)
    must(nix, "copy", "--from", store, "--to", cache, path, drvs["b"])
    os.symlink(path, os.path.join(root, "link"))
    # The first evaluation of each tool fills its caches.
    for exe in (nix, mine):
        must(exe, "path-info", *local, "--derivation", flake)

    # Formats and flags.
    for s in (store, cache):
        info = ("path-info", "--store", s)
        for flags in combinations():
            check(*info, *flags, path, drvs["b"])
            check(*info, "-r", *flags, drvs["b"])
        for v in ("1", "2", "3"):
            json = (*info, "--json", "--json-format", v)
            check(*json, path)
            check(*json, path, drvs["b"])
            check(*json, "-r", "-S", drvs["b"])
            check(*json, "--all")
            check(*json, ABSENT)
        check(*info, "--json", path)
        check(*info, "--json", "--json-format", "4", path)
        check(*info, "--json", "--pretty", "--json-format", "2", path)
        check(*info, "--all")
        check(*info, ABSENT)
        check(*info, "--stdin", stdin=f"{path}\n {drvs['b']}\n")
        check(*info, "--stdin")
        check(*info, "./link")
        show = ("derivation", "show", "--store", s)
        check(*show, drvs["b"])
        check(*show, "-r", drvs["b"])
        check(*show, path)

    # What installables stand for.
    info = ("path-info", *local)
    show = ("derivation", "show", *local)
    for a, d in drvs.items():
        check(*show, d)
        check(*show, "-r", d)
        for outs in ("", "^out", "^*", "^bad", "^", "^a b"):
            check(*info, d + outs)
            check(*show, d + outs)
    for spec in (
        "", "#a", "#b", "#b^dev", "#b^*", "#b^bad", "#b^dev,man", "#install", "#chosen", "#ca",
        "#lib.file", "#lib.text", "#lib.out", "#lib.drv", "#lib.two", "#lib.plain", "#lib.int",
        "#lib.list", "#nope",
    ):
        check(*info, flake + spec)
        check(*info, "--derivation", flake + spec)
        check(*show, flake + spec)
    for attr in (
        "a", "b", "b.dev", "b^man", "b^*", "install", "chosen", "file", "text", "out", "drv",
        "two", "plain", "int", "list", "list.1", "set", "fn", "nope", ".",
    ):
        check(*info, "-f", "x.nix", attr)
        check(*show, "-f", "x.nix", attr)
    check(*show, "-f", "x.nix")
    check(*show, "-f", "x.nix", "a", "b", "a")
    check(*show, "--expr", "1")
    check(*show, "--expr", "1", "-f", "x.nix")
    check(*info, "--all", path)

    # Derivations read back, which writes to the store.
    added = os.path.join(root, "added")
    must(nix, "store", "add", "--store", added, "f")
    for a in DRVS:
        text = must(nix, "derivation", "show", *local, drvs[a])
        one = re.sub(r'^\{"derivations":\{"[^"]*":(.*)\},"version":4\}$', r"\1", text)
        for changed in (one, text, one.replace('"version":4', '"version":3'), "{}", "[]", "x"):
            check("derivation", "add", "--store", added, stdin=changed, stderr=False)

    # The same questions through a daemon of either kind.
    pool.submit(lambda: None).result()
    for _, r in results:
        r.result()
    socket = os.path.join(tempfile.mkdtemp(prefix="jt-", dir="/tmp"), "s")
    env["NIX_DAEMON_SOCKET_PATH"] = socket
    daemon = subprocess.Popen(
        [os.path.join(reference, "nix-daemon"), "--store", store],
        env=env, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(100):
            if os.path.exists(socket):
                break
            time.sleep(0.1)
        info = ("path-info", "--store", f"unix://{socket}")
        for flags in ((), ("-r",), ("-sSh",), ("--sigs",), ("--json", "--json-format", "3")):
            check(*info, *flags, path, drvs["b"])
        check(*info, "--all")
        check(*info, ABSENT)
        check("derivation", "show", "--store", f"unix://{socket}", path)
        return report()
    finally:
        daemon.terminate()
        daemon.wait()
        shutil.rmtree(os.path.dirname(socket))


pool = ThreadPoolExecutor(max_workers=min(8, os.cpu_count() or 1))
try:
    failures = main()
finally:
    pool.shutdown(cancel_futures=True)
    subprocess.run(["chmod", "-R", "u+w", root], check=False)
    shutil.rmtree(root, ignore_errors=True)
sys.exit(1 if failures else 0)
