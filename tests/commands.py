#!/usr/bin/env python3
"""Compares the commands of cranix with those of the reference Nix.

Runs each script of tests/commands/ with both, in a new home directory and
on a new store each, and compares what they print. Every line that a script
prints as `--- COMMAND` starts a case. The order of the lines within a case
is free, and hashes, sizes and progress lines are left out.

    commands.py [NAME...]     run these scripts, or all of them
    KEEP=DIR commands.py ...  leave the stores and the outputs in DIR

Needs the reference Nix; nothing outside a temporary directory is changed.
"""

import concurrent.futures
import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.path.abspath(os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix")))
NAMES = """nix nix-build nix-channel nix-collect-garbage nix-copy-closure nix-daemon nix-env
nix-hash nix-instantiate nix-prefetch-url nix-shell nix-store""".split()

# What the scripts run their commands with: `r` a command with its arguments,
# `s` a line of shell code. `T` is the working directory.
PRELUDE = r"""
T=$PWD
r() { echo "--- $*"; "$@" 2>&1; echo "status $?"; }
s() { echo "--- $1"; (eval "$1") 2>&1; echo "status $?"; }
"""

REPLACE = [
    (r"\x1b\[[0-9;]*m", ""),
    # The numbers of cranix for the progress.
    (r"^((?:building|checking outputs of) '.*'(?: on '.*')?) \(\d+/\d+\)$", r"\1..."),
    (r"^cranix debugger, compatible with Nix 2\.35$", "Nix 2.35.6 debugger"),
    (r"^cranix repl, compatible with Nix 2\.35$", "Nix 2.35.6"),
    (r"narHash=sha256-[0-9A-Za-z%/+=]+", "narHash=X"),
    (r"[0-9a-df-np-sv-z]{32}(?=-|\b)", "H"),
    (r"(sha256|sha1|sha512|md5)[:-][0-9A-Za-z+/=]+", r"\1:X"),
    (r"/[^ ']*/(?:cra)?nix-(shell|develop|channels)[-.][-.0-9a-zA-Z]*", "TMP"),
    (r"\b[0-9.]+ [KMG]iB freed", "SIZE freed"),
    # The parsers of JSON and TOML have words of their own.
    (r"error: (\[json\.exception.*|invalid JSON: .*)", "error: bad JSON"),
    (r"while parsing TOML: .*", "while parsing TOML"),
    (r"k1:[A-Za-z0-9+/=]{40,}", "k1:KEY"),
    (r'"registrationTime":\d+', '"registrationTime":N'),
    (r"lastModified=\d+", "lastModified=N"),
    # They are of paths and times that differ.
    (r"(Fingerprint: +|\"fingerprint\":\")[0-9a-f]+H?", r"\1F"),
    (r"\b([0-9a-f]{7}|[0-9a-f]{40}|[0-9a-f]{0,8}H)-dirty", "REV-dirty"),
    (r'"lastModified": ?\d+', '"lastModified":N'),
    (r"\b20\d\d-\d\d-\d\d( \d\d:\d\d:\d\d)?", "DATE"),
    (r"No such file or directory \(os error 2\)", "No such file or directory"),
    (r"'\"([^\"]*)\"'", r"'\1'"),
    (r'"(BASH|LINENO)":\{"type":"var","value":"[^"]*"\}', r'"\1":X'),
    (r"(opening|getting status of|path|opening NAR file) \"([^\"]*)\"", r"\1 '\2'"),
    (r"/builds/nix-\d+-\d+", "/builds/nix-N"),
]
# Lines that only one of them prints, or in words of its own.
SKIP = re.compile(
    r".*CFPropertyListCreateFromXMLData|evaluating (file )?'|Try 'nix|removing stale link|note: hard linking|checking path '|got build log|"
    r"copying \d+ paths|warning: flake '.*' is not locked|warning: you did not specify '--add-root'|"
    r"waiting for|unpacking '|removing stale temporary roots|(deleting|finding) (specified|unused|garbage)|"
    r"(declare -x )?(__CF_USER_TEXT_ENCODING|BASH|LINENO|NIX_ATTRS_\w+|PATH|TOOL|LLVM_PROFILE_FILE|__LLVM_PROFILE_RT_INIT_ONCE|NIX_SSL_CERT_FILE)='?"
)


def run(tool, name, tmp):
    """What the script prints with `tool`, by cases."""
    root = os.path.join(tmp, f"{name}-{tool[:3]}")  # of the same length
    home, nix = os.path.join(root, "home"), os.path.join(root, "nix")
    for d in (home, nix, os.path.join(root, "bin"), os.path.join(root, "work")):
        os.makedirs(d)
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "USER", "LOGNAME", "LLVM_PROFILE_FILE")}
    path = env["PATH"]
    program = cranix if tool == "cranix" else os.path.realpath(shutil.which("nix"))
    for n in NAMES:
        os.symlink(program, os.path.join(root, "bin", n))
    path = os.path.join(root, "bin") + ":" + path
    env.update(
        PATH=path,
        HOME=home,
        XDG_CACHE_HOME=os.path.join(home, ".cache"),
        NIX_CONF_DIR=root,
        NIX_USER_CONF_FILES="",
        NIX_REMOTE="",
        NIX_STORE_DIR=f"{nix}/store",
        NIX_STATE_DIR=f"{nix}/var/nix",
        NIX_LOG_DIR=f"{nix}/var/log/nix",
        NIX_LOCALSTATE_DIR=f"{nix}/var",
        NIX_CONFIG="experimental-features = nix-command flakes\nsubstituters =\nbuilders =\n"
        "flake-registry =\nsandbox = false\nbuild-users-group =\ntrusted-users = *\n",
        # The roots of running programs take long to find, and change.
        _NIX_TEST_NO_LSOF="1",
        TOOL=tool,
        TERM="dumb",
        SHELL="/bin/sh",
        LC_ALL="C",
    )
    script = os.path.join(here, "commands", name + ".sh")
    p = subprocess.run(
        ["bash", "-c", PRELUDE + f'. "{script}"'],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=env,
        cwd=os.path.join(root, "work"),
        timeout=600,
    )
    out = p.stdout.decode(errors="replace")
    for path, name in ((f"{nix}/store", "STORE"), (os.path.join(root, "work"), "WORK"), (home, "HOME"), (root, "ROOT")):
        out = out.replace(path, name)
    cases = [["(start)"]]
    for line in out.splitlines():
        for pattern, by in REPLACE:
            line = re.sub(pattern, by, line)
        if line.startswith("--- "):
            cases.append([line])
        elif line.strip() and not SKIP.match(line):
            cases[-1].append(line.rstrip())
    return [[c[0], *sorted(c[1:])] for c in cases]


def main():
    known = sorted(f[:-3] for f in os.listdir(os.path.join(here, "commands")) if f.endswith(".sh"))
    names = sys.argv[1:] or known
    keep = os.environ.get("KEEP")
    # Short enough for the path of a socket.
    tmp = keep and os.path.abspath(keep) or os.path.realpath(tempfile.mkdtemp(prefix="cxc-", dir="/tmp"))
    try:
        with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("WORKERS", "4"))) as pool:
            both = {n: [pool.submit(run, t, n, tmp) for t in ("nix", "cranix")] for n in names}
            bad = sum(report(n, *(f.result() for f in fs)) for n, fs in both.items())
    finally:
        if not keep:
            subprocess.run(["chmod", "-R", "u+w", tmp])
            shutil.rmtree(tmp)
    sys.exit(1 if bad else 0)


def report(name, want, got):
    """Prints the cases that differ, and returns their number."""
    bad = 0
    if [c[0] for c in want] != [c[0] for c in got]:
        want, got = [sum(want, [])], [sum(got, [])]
    for w, g in zip(want, got):
        if w == g:
            continue
        bad += 1
        print(f"{name}: {w[0][:200]}")
        for line in list(difflib.unified_diff(w[1:], g[1:], "nix", "cranix", lineterm="", n=0))[2:]:
            if not line.startswith("@@"):
                print("   ", line[:400])
    print(f"{name}: {len(want) - bad}/{len(want)} cases agree")
    return bad


if __name__ == "__main__":
    main()
