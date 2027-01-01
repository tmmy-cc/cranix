#!/usr/bin/env python3
"""Interactive `develop` test: compares `cranix develop` with `nix develop`
in shells driven through a pseudo-terminal.

For each of bash, zsh and fish as the user's shell, it types into the
shell under a pty:

* `develop FLAKE` and, in the interactive bash it opens, reads the prompt
  (the flake's `bash-prompt`, with a `bash-prompt-prefix` given by
  `--option`), the variables of the dev shell, its `shellHook`, the
  user's `~/.bashrc`, the packages on PATH and whether the shell is
  interactive,
* `develop FLAKE --command SHELL -c ...` for bash, zsh and fish,
* `develop FLAKE --command SHELL` interactively for bash, zsh and fish,

and checks that Nix and cranix show the same. The dev shell is a nixpkgs
`mkShell` of the nixpkgs in flake.lock; the shells come from nixpkgs when they
are not on PATH. HOME points at a temporary directory with a `.bashrc`.

Set CRANIX to the cranix binary (default: target/release/cranix),
DEVELOP_SHELLS to a subset of "bash zsh fish", and DEVELOP_LOG to a file
that receives each terminal transcript.
"""

import json
import os
import platform
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

here = os.path.dirname(os.path.abspath(__file__))
cranix = os.path.abspath(os.environ.get("CRANIX", os.path.join(here, "..", "target", "release", "cranix")))
system = {"arm64": "aarch64", "x86_64": "x86_64"}.get(platform.machine(), platform.machine()) + (
    "-darwin" if sys.platform == "darwin" else "-linux"
)
failures = []
PROMPT = "[devtest]$ "

FLAKE = """{
  nixConfig.bash-prompt = "%s";
  inputs.nixpkgs.url = "NIXPKGS";
  outputs = { self, nixpkgs }: let pkgs = nixpkgs.legacyPackages.SYS; in {
    devShells.SYS.default = pkgs.mkShell {
      packages = [ pkgs.hello ];
      FOO = "bar baz";
      shellHook = "export HOOKED=yes";
    };
  };
}
""" % PROMPT


def check(what, want, got):
    if want is not None and want == got:
        print(f"ok: {what}")
    else:
        failures.append(what)
        print(f"FAIL: {what}\n  nix:   {want}\n  cranix: {got}")


def nixpkgs():
    """The nixpkgs of flake.lock, which the dev shell has fetched already."""
    with open(os.path.join(here, "..", "flake.lock")) as f:
        lock = json.load(f)
    node = lock["nodes"][lock["nodes"][lock["root"]]["inputs"]["nixpkgs"]]["locked"]
    return f"github:{node['owner']}/{node['repo']}/{node['rev']}"


def strip_ansi(s):
    s = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", s)
    s = re.sub(r"\x1b\[[0-9;?<=>]*[ -/]*[@-~]", "", s)
    s = re.sub(r"\x1b[()][0-9A-Za-z]|\x1b[=>78DEHMc]", "", s)
    return s.replace("\r", "")


class Pty:
    """A program on a pseudo-terminal, with everything it printed."""

    def __init__(self, argv, env, cwd):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(cwd)
            os.execvpe(argv[0], argv, env)
        self.out = ""

    def read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return False
        try:
            data = os.read(self.fd, 65536)
        except OSError:
            return False
        if not data:
            return False
        self.out += data.decode("utf-8", "replace")
        return True

    def expect(self, pattern, timeout=60):
        """Waits until `pattern` (a regex) appears in the output after the
        current mark; returns the match or None."""
        end = time.time() + timeout
        while time.time() < end:
            m = re.search(pattern, strip_ansi(self.out[self.mark:]))
            if m:
                self.mark = len(self.out)
                return m
            if not self.read(max(0.0, min(0.5, end - time.time()))):
                try:
                    if os.waitpid(self.pid, os.WNOHANG)[0]:
                        break
                except ChildProcessError:
                    break
        return None

    mark = 0

    def send(self, s):
        os.write(self.fd, s.encode())

    def close(self):
        log = os.environ.get("DEVELOP_LOG")
        if log:
            with open(log, "a") as f:
                f.write(strip_ansi(self.out) + "\n=====\n")
        # Closing the terminal hangs up everything still on it.
        os.close(self.fd)
        for kill in (lambda: os.killpg(self.pid, 9), lambda: os.kill(self.pid, 9)):
            try:
                kill()
            except OSError:
                pass
        try:
            os.waitpid(self.pid, 0)
        except ChildProcessError:
            pass


# Markers are typed as `@@""X` so that the echoed command line does not
# match what the command prints (`@@X`).
REPORT = 'echo "@@""{m} FOO=$FOO HOOKED=$HOOKED IN=$IN_NIX_SHELL RC=$BASHRC_LOADED HELLO=$(command -v hello)"'


def marker(p, m, timeout=60):
    r = p.expect(r"@@" + m + r"(?: ([^\n]*))?\n", timeout)
    return (r.group(1) or "").strip() if r else None


def session(tool, outer, shells, flake, env, cwd):
    """Types the develop commands into the user's shell `outer` and returns
    what they showed."""
    argv = {
        "bash": [shells["bash"], "--norc", "--noprofile", "-i"],
        "zsh": [shells["zsh"], "-f", "-i"],
        "fish": [shells["fish"], "--no-config", "-i"],
    }[outer]
    env = dict(env, SHELL=shells[outer])
    p = Pty(argv, env, cwd)
    seen = {}
    try:
        ready = 'echo "@@""READY"\n'
        p.send(ready)
        if marker(p, "READY", 30) is None:
            return {"error": "outer shell did not start: " + strip_ansi(p.out)[-300:]}

        # Interactively, with the flake's prompt and a prefix.
        p.send(f"{tool} develop {flake} --option bash-prompt-prefix '(p)'\n")
        m = p.expect(r"\n?([^\n]*" + re.escape(PROMPT) + r")$", 120)
        # Nix's progress messages share the line; the prompt has no spaces.
        seen["prompt"] = m and m.group(1).split()[-1].rsplit("'", 1)[-1]
        # One line, since what comes with a marker is not read again.
        p.send('[[ $- == *i* ]] && IN_NIX_SHELL="$IN_NIX_SHELL interactive"; ' + REPORT.format(m="I") + "\n")
        seen["interactive"] = marker(p, "I")
        shown = seen["interactive"] or ""
        seen["is-interactive"] = " interactive " in shown or None
        p.send("exit\n")
        p.send(ready)
        marker(p, "READY")

        # --command SHELL -c ...
        for sh in ["bash", "zsh", "fish"]:
            cmd = 'echo "@@""C$X FOO=$FOO HOOKED=$HOOKED IN=$IN_NIX_SHELL"'.replace("$X", sh)
            q = "'" + cmd + "'"
            p.send(f"{tool} develop {flake} --command {shells[sh]} -c {q}\n")
            seen[f"command {sh}"] = marker(p, "C" + sh, 60)

        # --command SHELL, interactively.
        for sh, flags in [("bash", "--norc -i"), ("zsh", "-f -i"), ("fish", "--no-config -i")]:
            p.send(f"{tool} develop {flake} --command {shells[sh]} {flags}\n")
            p.send('echo "@@""S' + sh + ' FOO=$FOO HOOKED=$HOOKED"\n')
            seen[f"interactive {sh}"] = marker(p, "S" + sh, 60)
            p.send("exit\n")
            p.send(ready)
            marker(p, "READY")
        p.send("exit\n")
    finally:
        p.close()
    return seen


def find_shells():
    shells = {}
    for sh, attr in [("bash", "bashInteractive"), ("zsh", "zsh"), ("fish", "fish")]:
        path = shutil.which(sh)
        if path is None:
            out = subprocess.run(["nix", "build", "--no-link", "--print-out-paths", "--inputs-from", os.path.join(here, ".."), f"nixpkgs#{attr}"],
                                 capture_output=True, text=True)
            if out.returncode != 0:
                sys.exit(f"cannot find or build {sh}")
            path = os.path.join(out.stdout.strip().splitlines()[-1], "bin", sh)
        shells[sh] = path
    return shells


def main():
    r = subprocess.run(["nix", "eval", f"{nixpkgs()}#lib.version"], capture_output=True, text=True)
    if r.returncode != 0:
        print(r.stderr)
        if os.environ.get("CI"):
            sys.exit("nix cannot fetch nixpkgs")
        print("skipping: nix cannot fetch nixpkgs")
        return
    shells = find_shells()
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="cranix-develop-"))
    try:
        flake_dir = os.path.join(tmp, "flake")
        os.makedirs(flake_dir)
        with open(os.path.join(flake_dir, "flake.nix"), "w") as f:
            f.write(FLAKE.replace("SYS", system).replace("NIXPKGS", nixpkgs()))
        subprocess.run(["nix", "flake", "lock", f"path:{flake_dir}"], check=True, capture_output=True)
        home = os.path.join(tmp, "home")
        os.makedirs(home)
        with open(os.path.join(home, ".bashrc"), "w") as f:
            f.write("export BASHRC_LOADED=1\n")
        real_home = os.path.expanduser("~")
        env = dict(
            os.environ,
            HOME=home,
            TERM="xterm",
            XDG_CONFIG_HOME=os.environ.get("XDG_CONFIG_HOME", os.path.join(real_home, ".config")),
            XDG_CACHE_HOME=os.environ.get("XDG_CACHE_HOME", os.path.join(real_home, ".cache")),
            XDG_DATA_HOME=os.environ.get("XDG_DATA_HOME", os.path.join(real_home, ".local", "share")),
            fish_greeting="",
        )
        for v in ("BASHRC_LOADED", "IN_NIX_SHELL", "FOO", "HOOKED"):
            env.pop(v, None)
        flake = f"path:{flake_dir}"
        # So that neither has to download within the time of a prompt.
        for tool in ("nix", cranix):
            subprocess.run([tool, "develop", flake, "--command", "true"], check=True, env=env, cwd=tmp)
        for outer in os.environ.get("DEVELOP_SHELLS", "bash zsh fish").split():
            want = session("nix", outer, shells, flake, env, tmp)
            if "error" in want:
                sys.exit(f"{outer}: {want['error']}")
            got = session(cranix, outer, shells, flake, env, tmp)
            for k in want:
                check(f"{outer}: {k}", want[k], got.get(k))
            if "error" in got:
                check(f"{outer}: start", None, got["error"])
    finally:
        subprocess.run(["chmod", "-R", "u+w", tmp])
        shutil.rmtree(tmp)
    print(f"failed {len(failures)}")
    sys.exit(1 if failures else 0)


main()
