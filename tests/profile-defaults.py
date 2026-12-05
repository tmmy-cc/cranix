#!/usr/bin/env python3
"""Profile defaults test: cranix and Nix choose the same default profile
and `nix-env` expression, and agree on `nix-env --set`, `-q --json`,
`--meta`, `-s` and `nix profile diff-closures`.

A Nix daemon serves a scratch store. Each tool runs in its own HOME and
XDG directories under one temporary directory, and what each leaves there
(`~/.nix-profile`, `~/.nix-defexpr`, the profiles directory) is compared
with the HOME paths replaced. Needs the reference Nix; nothing outside the
temporary directory is changed, and substituters are disabled.
"""

import json
import os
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
pkgs = os.path.join(here, "profiles.nix")
failures = []


def check(what, want, got):
    if want == got:
        print(f"ok: {what}")
    if known.report("profile-defaults", what, want == got):
        failures.append(what)
        print(f"FAIL: {what}\n  want: {want}\n  got:  {got}")


def rmtree(d):
    if os.path.exists(d):
        subprocess.run(["chmod", "-R", "u+w", d])
        shutil.rmtree(d)


def plain(s):
    return re.sub(r"\x1b\[[0-9;]*m", "", s)


class Side:
    """One tool in a HOME of its own."""

    def __init__(self, tmp, name, base_env, tool):
        self.root = os.path.join(tmp, name)
        self.tool = tool
        self.env = dict(base_env)
        self.env.update(
            HOME=os.path.join(self.root, "home"),
            XDG_DATA_HOME=os.path.join(self.root, "xdg-data"),
            XDG_STATE_HOME=os.path.join(self.root, "xdg-state"),
            XDG_CACHE_HOME=os.path.join(self.root, "xdg-cache"),
            XDG_CONFIG_HOME=os.path.join(self.root, "xdg-config"),
        )
        os.makedirs(self.env["HOME"])

    def run(self, cmd, extra_env=None):
        env = dict(self.env, **(extra_env or {}))
        p = subprocess.run(self.tool(cmd), capture_output=True, text=True, env=env)
        if p.returncode != 0:
            sys.exit(f"command failed: {' '.join(self.tool(cmd))}\n{p.stderr}")
        return plain(p.stdout).replace(self.root, "ROOT")

    def tree(self):
        """The links and directories in this side's HOME and state."""
        out = []
        for top in ["home", "xdg-state"]:
            for d, dirs, files in os.walk(os.path.join(self.root, top)):
                dirs.sort()
                for n in sorted(dirs + files):
                    p = os.path.join(d, n)
                    rel = os.path.relpath(p, self.root)
                    if os.path.islink(p):
                        out.append(f"{rel} -> {os.readlink(p).replace(self.root, 'ROOT')}")
                    elif os.path.isdir(p):
                        out.append(f"{rel}/")
        return out


def main():
    tmp = os.path.realpath(tempfile.mkdtemp(prefix="cranix-defaults-"))
    env = dict(os.environ)
    for k in ["NIX_PROFILE", "NIX_PATH", "NIX_REMOTE"]:
        env.pop(k, None)
    env["NIX_CONFIG"] = "substituters =\nexperimental-features = nix-command flakes daemon-trust-override\nbuilders =\nbuild-hook ="
    sock = os.path.join(tmp, "sock")
    local = f"local?store={tmp}/store&state={tmp}/var&log={tmp}/log"
    # Nix 2.35 clients open the store directory before the daemon makes it.
    os.makedirs(os.path.join(tmp, "store"))
    daemon = subprocess.Popen(
        ["nix", "daemon", "--force-trusted", "--store", local],
        env=dict(env, HOME=tmp, NIX_DAEMON_SOCKET_PATH=sock),
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(500):
            if os.path.exists(sock):
                break
            time.sleep(0.01)
        uri = f"unix://{sock}?store={tmp}/store"
        tools = {
            "nix-env": (lambda c: ["nix-env", "--store", uri] + c, lambda c: [cranix, "--store", uri, "nix-env"] + c),
            "profile": (lambda c: ["nix", "--store", uri, "profile"] + c, lambda c: [cranix, "--store", uri, "profile"] + c),
        }

        def both(name, kind):
            nix_tool, cranix_tool = tools[kind]
            return Side(tmp, f"nix-{name}", env, nix_tool), Side(tmp, f"cranix-{name}", env, cranix_tool)

        # The default profile and expression: ~/.nix-profile, ~/.nix-defexpr.
        nx, cx = both("default", "nix-env")
        for s in (nx, cx):
            s.run(["-f", pkgs, "-iA", "hello"])
        check("default profile layout", nx.tree(), cx.tree())
        check("default profile contents", nx.run(["-q"]), cx.run(["-q"]))

        # The user environments are the same store paths: manifest.nix has
        # Nix's bytes, also after flags, removals and multiple outputs.
        for s in (nx, cx):
            s.run(["-f", pkgs, "-iA", "cowsay", "hello-alt"])
            s.run(["--set-flag", "priority", "7", "cowsay"])
            s.run(["--set-flag", "active", "false", "hello-alt"])
            s.run(["-e", "cowsay"])
        manifests = [os.path.realpath(os.path.join(s.root, "xdg-state/nix/profiles/profile/manifest.nix")) for s in (nx, cx)]
        check("manifest.nix store path", manifests[0], manifests[1])
        check("manifest.nix bytes", open(manifests[0]).read(), open(manifests[1]).read())

        # use-xdg-base-directories puts the link and defexpr in the state dir.
        nx, cx = both("xdg", "nix-env")
        xdg = {"NIX_CONFIG": env["NIX_CONFIG"] + "\nuse-xdg-base-directories = true"}
        for s in (nx, cx):
            s.run(["-f", pkgs, "-iA", "hello"], xdg)
        check("xdg profile layout", nx.tree(), cx.tree())

        # NIX_PROFILE names the profile of nix-env.
        nx, cx = both("nix-profile-var", "nix-env")
        for s in (nx, cx):
            s.run(["-f", pkgs, "-iA", "hello"], {"NIX_PROFILE": os.path.join(s.root, "home", "elsewhere")})
        check("NIX_PROFILE layout", nx.tree(), cx.tree())

        # An existing ~/.nix-profile link to the per-user profile is followed.
        nx, cx = both("per-user", "nix-env")
        for s in (nx, cx):
            per_user = os.path.join(s.root, "var/nix/profiles/per-user/me")
            os.makedirs(per_user)
            os.symlink(os.path.join(per_user, "profile"), os.path.join(s.root, "home", ".nix-profile"))
            s.run(["-f", pkgs, "-iA", "hello"])
        check("per-user profile layout", nx.tree(), cx.tree())
        check("per-user generations", sorted(os.listdir(os.path.join(nx.root, "var/nix/profiles/per-user/me"))), sorted(os.listdir(os.path.join(cx.root, "var/nix/profiles/per-user/me"))))

        # The default expression is read from ~/.nix-defexpr.
        nx, cx = both("defexpr", "nix-env")
        for s in (nx, cx):
            d = os.path.join(s.root, "home", ".nix-defexpr")
            os.makedirs(os.path.join(d, "sub", "deeper"))
            os.makedirs(os.path.join(d, "dir"))
            shutil.copy(pkgs, os.path.join(d, "pk.nix"))
            shutil.copy(pkgs, os.path.join(d, "sub", "deeper", "inner.nix"))
            with open(os.path.join(d, "dir", "default.nix"), "w") as f:
                f.write(f"import {pkgs} {{ version = 2; }}\n")
            with open(os.path.join(d, "manifest.nix"), "w") as f:
                f.write("throw \"not an expression\"\n")
        # Nix orders packages of the same name with an unstable sort.
        check("defexpr -qaP", sorted(nx.run(["-qaP"]).splitlines()), sorted(cx.run(["-qaP"]).splitlines()))
        check("defexpr -qa --json", json.loads(nx.run(["-qa", "--json"])), json.loads(cx.run(["-qa", "--json"])))
        for s in (nx, cx):
            s.run(["-iA", "dir.hello"])
        check("defexpr install by attribute", nx.run(["-q"]), cx.run(["-q"]))

        # Queries: --json, --meta, --out-path, -s.
        q = [["-qa", "--json"], ["-qa", "--json", "--meta"], ["-qa", "--json", "--out-path"], ["-q", "--json"], ["-q", "--json", "--meta"], ["-qas"], ["-qasP", "--out-path"], ["-qs"]]
        for args in q:
            got = [s.run(["-f", pkgs] + args) for s in (nx, cx)]
            if "--json" in args:
                got = [json.loads(g) for g in got]
            check(f"query {' '.join(args)}", got[0], got[1])

        # --set makes the package itself the profile's generation.
        for s in (nx, cx):
            s.run(["-p", os.path.join(s.root, "set"), "-f", pkgs, "--set", "-A", "cowsay"])
            s.run(["-p", os.path.join(s.root, "set"), "-f", pkgs, "--set", "hello"])
        targets = [[os.readlink(os.path.join(s.root, f"set-{n}-link")) for n in (1, 2)] for s in (nx, cx)]
        check("--set generations", targets[0], targets[1])
        check("--set link", os.readlink(os.path.join(nx.root, "set")), os.readlink(os.path.join(cx.root, "set")))

        # nix profile: the default profile and diff-closures.
        nx, cx = both("profile", "profile")
        for s in (nx, cx):
            s.run(["install", "-f", pkgs, "hello"])
            s.run(["install", "-f", pkgs, "cowsay"])
            s.run(["remove", "hello"])
        check("nix profile default layout", nx.tree(), cx.tree())
        check("diff-closures", nx.run(["diff-closures"]), cx.run(["diff-closures"]))
    except SystemExit as e:
        # cranix's commands run through a Nix daemon.
        if not str(e).startswith(f"command failed: {cranix} ") or not known.known("profile-defaults", "cranix with a Nix daemon"):
            raise
        known.report("profile-defaults", "cranix with a Nix daemon", False)
        print(f"  {str(e).splitlines()[0]}")
    finally:
        daemon.kill()
        daemon.wait()
        rmtree(tmp)
    print(f"failed {len(failures)}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
