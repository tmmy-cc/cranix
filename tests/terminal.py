#!/usr/bin/env python3
"""Checks what cranix shows under its own name: the live tree of builds and
the errors on a terminal, and plain lines everywhere else.

    terminal.py

Builds in a store of its own; `CRANIX` names the program if it is not
target/release/cranix.
"""

import fcntl
import os
import pty
import re
import shutil
import struct
import subprocess
import tempfile
import termios
import threading
import time

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.path.abspath(os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix")))
ROWS, COLUMNS = 30, 100
EXPRESSIONS = """
let
  mk = name: script: attrs: derivation ({
    inherit name; system = builtins.currentSystem; builder = "/bin/sh";
    args = [ "-c" script ]; PATH = "/bin:/usr/bin";
  } // attrs);
in rec {
  low = mk "low-1.0" "echo from low; sleep 1; echo made > $out" { };
  top = mk "top-1.0" "echo from top; echo made > $out" { inherit low; };
  fails = mk "fails-1.0" "echo oops; exit 3" { };
  dependent = mk "dependent-1.0" "echo no > $out" { inherit fails; };
  typo = top.nam;
  tool = mk "tool-1.0" "echo 'Running phase: x\x1b[77Ay'; sleep 0.5; /bin/mkdir -p $out/bin; echo '#!/bin/sh' > $out/bin/tool-1.0; echo 'echo ran the tool' >> $out/bin/tool-1.0; /bin/chmod +x $out/bin/tool-1.0" { };
}
"""


class Screen:
    """The rows of a terminal, without colours, and every frame it showed."""

    def __init__(self):
        self.rows, self.row, self.column, self.frames = [""], 0, 0, []

    def feed(self, text):
        for token in re.findall(r"\x1b\[[0-9;?]*[A-Za-z]|[^\x1b]", text):
            if token[0] == "\x1b" and token[-1] not in "ACJK":
                continue
            count = int(token[2:-1] or 1) if token[0] == "\x1b" else 0
            line = self.rows[self.row]
            if token == "\n":
                self.row, self.column = self.row + 1, 0
                self.rows += [""] * (self.row + 1 - len(self.rows))
            elif token == "\r":
                self.column = 0
            elif not count:
                self.rows[self.row] = line[: self.column].ljust(self.column) + token + line[self.column + 1 :]
                self.column += 1
            elif token[-1] == "A":
                self.row -= count
                assert self.row >= 0, "moved above the first row"
            elif token[-1] == "C":
                self.column += count
            elif token[-1] in "KJ":
                self.rows[self.row] = line[: self.column]
                if token[-1] == "J":
                    del self.rows[self.row + 1 :]
        self.frames.append("\n".join(self.rows))


def on_terminal(env, *args, typed=None):
    """The screen after cranix ran on one, and what was sent to it. The lines
    `typed` are typed with a second before each."""
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
    p = subprocess.Popen([cranix, *args], env=env, stdin=slave if typed else subprocess.DEVNULL, stdout=slave, stderr=slave)
    os.close(slave)
    if typed:
        threading.Thread(target=lambda: [(time.sleep(1.5), os.write(master, f"{t}\r".encode())) for t in typed]).start()
    screen, sent, rest = Screen(), "", b""
    while True:
        try:
            read = os.read(master, 65536)
        except OSError:  # how Linux ends
            read = b""
        if not read:
            break
        rest += read
        # A character or a sequence may come in two parts.
        whole = max(rest.rfind(b"\n"), rest.rfind(b"m"), rest.rfind(b"K"), rest.rfind(b"J")) + 1
        text, rest = rest[:whole].decode(), rest[whole:]
        sent += text
        screen.feed(text)
    sent += rest.decode()
    screen.feed(rest.decode())
    os.close(master)
    p.wait(timeout=60)
    return screen, sent


def check(what, holds, *shown):
    if not holds:
        raise SystemExit("\n".join([f"terminal: {what}", *map(str, shown)]))


def main():
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="cxt-", dir="/tmp"))
    try:
        run(tmp)
    finally:
        subprocess.run(["chmod", "-R", "u+w", tmp])
        shutil.rmtree(tmp)
    print("terminal: ok")


def run(tmp):
    file = os.path.join(tmp, "x.nix")
    with open(file, "w") as f:
        f.write(EXPRESSIONS)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": tmp,
        "TERM": "xterm-256color",
        "NIX_CONF_DIR": tmp,
        "NIX_USER_CONF_FILES": "",
        "NIX_CONFIG": "substituters =\nbuilders =\nsandbox = false\nbuild-users-group =",
    }
    store = os.path.join(tmp, "store")
    args = ["--store", store, "build", file, "--no-link", "-A"]

    screen, sent = on_terminal(env, *args, "top")
    end = "\n".join(screen.rows)
    building = [f for f in screen.frames if "⏵ low-1.0" in f and "from low" in f and "⏸ top-1.0 waiting for 1" in f]
    check("no frame has the running build with its output", building, sent)
    check("the tree does not end with a summary", re.search(r"✔ low.*\n┃ ✔ top.*(\n.*)+Finished at", end), end)
    check("a frame stayed on the terminal", end.count("Dependency Graph") == 1, end)
    check("the cursor stays hidden", sent.rfind("\x1b[?25h") > sent.rfind("\x1b[?25l"), sent)

    screen, sent = on_terminal(env, *args, "dependent")
    end = "\n".join(screen.rows)
    check("the failed build is not marked", "⚠ fails-1.0 failed" in end and "stopped by 1 ⚠" in end, end)
    check("no summary of the failure", "Failed 1 build at" in end, end)
    check("the end of the log is not shown once", end.count("> oops") == 1, end)

    screen, sent = on_terminal(env, *args, "typo")
    end = "\n".join(screen.rows)
    check("the error has no hint", end.startswith("error: attribute 'nam' missing\n  at ") and "\nhint: Did you mean" in end, end)

    screen, sent = on_terminal(env, "--store", store, "shell", "-f", file, "tool", "--command", "tool-1.0")
    end = "\n".join(screen.rows)
    check("the program starts on the tree", re.search(r"Finished at .*\nran the tool\n", end), end)
    check("the program has no cursor", sent.rfind("\x1b[?25h") > sent.rfind("\x1b[?25l"), sent)
    check("a build moves the cursor", "\x1b[77A" not in sent, sent)

    _, sent = on_terminal(env, "--store", store, "repl", "--file", file, typed=[":b tool // { name = \"tool-2.0\"; }", ":b low", ":q"])
    after = sent[sent.rfind("nix-repl> ") :]
    check("the tree is drawn over the prompt", "Dependency Graph" not in after and "nix-repl> " in sent, sent)

    plain = [
        ("off a terminal", lambda: subprocess.run([cranix, *args, "dependent"], env=env, capture_output=True, text=True).stderr),
        ("with NO_COLOR", lambda: on_terminal({**env, "NO_COLOR": "1"}, *args, "dependent")[1]),
        ("on a dumb terminal", lambda: on_terminal({**env, "TERM": "dumb"}, *args, "dependent")[1]),
        ("with --log-format raw", lambda: re.sub(r"\x1b\[[0-9;]*m", "", on_terminal(env, *args, "dependent", "--log-format", "raw")[1])),
    ]
    for how, output in plain:
        out = output()
        check(f"escape sequences {how}", "\x1b" not in out, out)
        check(f"no plain lines {how}", re.search(r"^building '.*-fails-1\.0\.drv' \(1/2\)\r?$", out, re.M), out)


if __name__ == "__main__":
    main()
