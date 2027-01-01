# Temporary: looks for the hang of issue 420.
import subprocess, sys, os, json, time, shutil, glob, threading
cranix, nixpkgs, top, secs = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
os.makedirs(top + "/bin"); os.makedirs(top + "/home")
for n in ["nix-instantiate", "nix-store", "nix"]: os.symlink(os.path.realpath(cranix), f"{top}/bin/{n}")
env = {**os.environ, "NIX_CONF_DIR": top + "/no", "NIX_USER_CONF_FILES": "", "HOME": top + "/home", "NIX_PATH": "", "NIX_CONFIG":
 "experimental-features = nix-command\nsubstituters = https://cache.nixos.org\ntrusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=\nbuild-users-group =\nsandbox = true\nsandbox-fallback = false\nmax-jobs = auto"}
env.pop("NIX_REMOTE", None)
def run(prog, root, *a): return subprocess.run([f"{top}/bin/{prog}", "--store", root, *a], env=env, capture_output=True, text=True, check=True).stdout
base = top + "/base"
expr = f'(import {nixpkgs} {{ config.allowAliases = true; }}).patch.overrideAttrs (_: {{ outputParity = "1"; }})'
drv = run("nix-instantiate", base, "-E", expr).split()[-1].split("!")[0]
s = json.loads(run("nix", base, "derivation", "show", drv)); s = s.get("derivations", s); v = next(iter(s.values()))
inp = v.get("inputs", {}).get("drvs") or v["inputDrvs"]
want = [f"{i if i.startswith('/') else '/nix/store/' + i}!{','.join(o['outputs'])}" for i, o in inp.items()]
print("inputs", want, flush=True)
def rd(p):
    try: return open(p).read().strip()
    except Exception as e: return type(e).__name__
def kids(p):
    r = [p]
    for t in glob.glob(f"/proc/{p}/task/*/children"):
        for c in rd(t).split():
            if c.isdigit(): r += kids(int(c))
    return r
def dump(p):
    b = subprocess.run(["sudo", "gdb", "-p", str(p), "-batch", "-ex", "set pagination off", "-ex", "thread apply all bt 25"], capture_output=True, text=True)
    print("GDB", b.stdout[-30000:], b.stderr[-500:], flush=True)
    print(subprocess.run(["ps", "axfo", "pid,ppid,etimes,stat,wchan:30,args"], capture_output=True, text=True).stdout[-6000:])
    for q in kids(p):
        print("PROC", q, rd(f"/proc/{q}/cmdline").replace("\0", " ")[:200], flush=True)
        for t in sorted(glob.glob(f"/proc/{q}/task/*")): print("  T", t.split("/")[-1], rd(t + "/stat").split(")")[-1][:3], rd(t + "/wchan"), rd(t + "/syscall"))
        for f in glob.glob(f"/proc/{q}/fd/*"):
            try: print("  fd", f.split("/")[-1], os.readlink(f))
            except OSError: pass
        print("  net", [l for l in rd(f"/proc/{q}/net/tcp").splitlines()[1:] if " 01 " in l][:20] if "curl" in rd(f"/proc/{q}/comm") else "")
end = time.time() + secs; lock = threading.Lock(); times = []; hung = []
def work(w):
    n = 0
    while time.time() < end and not hung:
        n += 1; root = f"{top}/s{w}-{n}"
        subprocess.run(["cp", "-a", base, root], check=True)
        t = time.time(); err = open(f"{top}/err{w}", "w+")
        p = subprocess.Popen([f"{top}/bin/nix-store", "--store", root, "-r", *want], env=env, stdin=subprocess.DEVNULL, stdout=err, stderr=err)
        try: p.wait(300)
        except subprocess.TimeoutExpired:
            with lock:
                hung.append(w); print("HANG", w, n, flush=True); dump(p.pid); time.sleep(20); print("AGAIN"); dump(p.pid)
                err.seek(0); print("LOG", err.read()[-3000:], flush=True)
            p.kill()
        with lock: times.append(time.time() - t); print(f"run {w}-{n} rc={p.returncode} {times[-1]:.0f}s", flush=True)
        err.seek(0); w_ = [l[:300] for l in err.read().splitlines() if "warning" in l or "retry" in l]
        if w_: print("WARN", *w_[:20], sep="\n  ", flush=True)
        if p.returncode: err.seek(0); print(err.read()[-800:], flush=True)
        subprocess.run(["chmod", "-R", "u+w", root]); shutil.rmtree(root, ignore_errors=True)
ts = [threading.Thread(target=work, args=(w,)) for w in range(int(sys.argv[5]))]
[t.start() for t in ts]; [t.join() for t in ts]
print("runs", len(times), "max", max(times), "hung", len(hung))
