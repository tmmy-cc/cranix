#!/usr/bin/env python3
"""Compares the commands of cranix with those of the reference Nix.

Runs each script of tests/commands/ with both, in a new home directory and
on a new store each, and compares what they print. Every line that a script
prints as `--- COMMAND` starts a case. The order of the lines within a case
is free, and hashes, sizes and progress lines are left out.

The scripts `terminal*.sh` run on a pseudo terminal. What stays on it is
compared with its colours, and so is each line that shows progress for longer
than a moment, as `(progress) LINE`.

    commands.py [NAME...]     run these scripts, or all of them
    KEEP=DIR commands.py ...  leave the stores and the outputs in DIR

Needs the reference Nix; nothing outside a temporary directory is changed.
"""

import concurrent.futures
import difflib
import fcntl
import json
import os
import pty
import re
import secrets
import select
import shutil
import struct
import subprocess
import sys
import termios
import time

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
    (r"^cranix debugger, compatible with Nix 2\.35$", "Nix 2.35.6 debugger"),
    (r"^cranix repl, compatible with Nix 2\.35$", "Nix 2.35.6"),
    (r"narHash=sha256-[0-9A-Za-z%/+=]+", "narHash=X"),
    (r"[0-9a-df-np-sv-z]{32}(?=-|\b)", "H"),
    # Their order is that of the hashes in their names.
    (r"(?<=build of ).*'.*(?= failed)", lambda m: ", ".join(sorted(re.findall("'[^']*'", m[0])))),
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
    (r'"(BASH|LINENO)":\{"type":"var","value":"[^"]*"\}', r'"\1":X'),
    (r"/builds/nix-\d+-\d+", "/builds/nix-N"),
]
# Lines that only one of them prints, or in words of its own.
SKIP = re.compile(
    r".*CFPropertyListCreateFromXMLData|removing stale (link|temporary roots)|"
    # A file inside of Nix.
    r"evaluating file '«nix-internal»/|"
    # What the fetchers say.
    r"warning: flake '.*' is not locked|unpacking '|"
    r"(declare -x )?(__CF_USER_TEXT_ENCODING|BASH|LINENO|NIX_ATTRS_\w+|PATH|TOOL|LLVM_PROFILE_FILE|__LLVM_PROFILE_RT_INIT_ONCE|NIX_SSL_CERT_FILE)='?"
)


class Terminal:
    """The text that stays on a terminal, and the progress it showed."""

    WIDTH = 110
    LASTING = 0.35

    def __init__(self):
        self.lines, self.cells, self.column, self.style = [], [], 0, ""
        self.changed, self.shown = time.monotonic(), None

    @staticmethod
    def text(cells):
        out, style = "", ""
        for char, s in cells:
            if s != style:
                out += f"<{s or 0}>"
                style = s
            out += char
        return out.rstrip()

    def feed(self, text):
        now = time.monotonic()
        line = self.text(self.cells)
        if line and line != self.shown and now - self.changed > self.LASTING:
            self.lines.append(f"(progress) {line}")
            self.shown = line
        self.changed = now
        for token in re.findall(r"\x1b\[[0-9;?]*[A-Za-z]|[^\x1b]|\x1b", text):
            if token == "\n":
                self.lines.append(self.text(self.cells))
                self.cells, self.column = [], 0
            elif token == "\r":
                self.column = 0
            elif token == "\x1b[K":
                del self.cells[self.column :]
            elif token.startswith("\x1b[") and token.endswith("m"):
                codes = [c for c in token[2:-1].split(";") if c]
                self.style = "" if codes in ([], ["0"]) else ";".join(sorted({*self.style.split(";"), *codes} - {""}))
            elif not token.startswith("\x1b"):
                self.cells[self.column : self.column + 1] = [(token, self.style)]
                self.column += 1


def on_terminal(command, **options):
    """What `command` leaves on a terminal."""
    ours, theirs = pty.openpty()
    fcntl.ioctl(theirs, termios.TIOCSWINSZ, struct.pack("HHHH", 40, Terminal.WIDTH, 0, 0))
    p = subprocess.Popen(command, stdout=theirs, stderr=theirs, **options)
    os.close(theirs)
    screen, rest, end = Terminal(), b"", time.monotonic() + 600
    while time.monotonic() < end:
        if not select.select([ours], [], [], 1)[0]:
            continue
        try:
            data = os.read(ours, 65536)
        except OSError:  # Linux: nothing has it open any more
            break
        if not data:
            break
        # What ends in the middle of a character or a sequence waits.
        whole = re.match(rb"(?s)(.*?)(\x1b\[?[0-9;?]*|[\xc0-\xff][\x80-\xbf]*)?\Z", rest + data)
        rest = whole[2] or b""
        screen.feed(whole[1].decode(errors="replace"))
    p.kill()
    p.wait()
    os.close(ours)
    return "\n".join(screen.lines)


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
    command = ["bash", "-c", PRELUDE + f'. "{script}"']
    options = {"stdin": subprocess.DEVNULL, "env": env, "cwd": os.path.join(root, "work")}
    if name.startswith("terminal"):
        env["TERM"] = "xterm-256color"
        out = on_terminal(command, **options)
    else:
        p = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=600, **options)
        out = p.stdout.decode(errors="replace")
    # A colour may begin in the middle of a path.
    out = re.sub(r"\x1b\[[0-9;]*m", "", out)
    for path, name in ((f"{nix}/store", "STORE"), (os.path.join(root, "work"), "WORK"), (home, "HOME"), (root, "ROOT")):
        out = out.replace(path, name)
    cases = [["(start)"]]
    for line in out.splitlines():
        for pattern, by in REPLACE:
            line = re.sub(pattern, by, line)
        if line.startswith('{"derivations":'):  # in the order of their hashes
            line = json.dumps(json.loads(line), sort_keys=True)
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
    # Without `_`, which marks emphasis where a text in Markdown has the path.
    tmp = os.path.abspath(keep or f"/tmp/cxc-{secrets.token_hex(4)}")
    if not keep:
        os.mkdir(tmp, 0o700)
        tmp = os.path.realpath(tmp)
    try:
        with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("WORKERS", "4"))) as pool:
            bad = 0
            # What shows on a terminal depends on the time that commands take.
            for alone in (False, True):
                these = [n for n in names if n.startswith("terminal") == alone]
                both = {n: [pool.submit(run, t, n, tmp) for t in ("nix", "cranix")] for n in these}
                bad += sum(report(n, *(f.result() for f in fs)) for n, fs in both.items())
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
