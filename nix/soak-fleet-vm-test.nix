# The fleet soak: several NixOS machines on cranix share an HTTP binary
# cache and a remote builder for `seconds`. Each round, every client builds
# locally and on the builder, publishes to the cache, substitutes what
# another client published the round before, switches its system the way
# `nixos-rebuild switch` does and collects garbage, all clients at once.
# After every round each machine's daemon is sampled (RSS, open fds, the
# wait for the GC lock and the database lock, the KiB and inodes used on /
# and in /nix/var); after every `period` each machine runs `store verify
# --check-contents` and a report of the period is written, with where
# /nix/var's space went. It fails on a failed or hung operation, a failed
# verify, or RSS or fd growth from the first period to the last.
#
# The check runs it for a few minutes; .github/workflows/soak-fleet.yml for
# days on a self-hosted KVM runner, with one report per day.
{
  pkgs,
  nixosModule,
  seconds ? 300,
  period ? 120,
  clients ? 2,
  opTimeout ? 900,
}:

let
  inherit (pkgs) lib;
  sshKeys = import (pkgs.path + "/nixos/tests/ssh-keys.nix") pkgs;
  clientNames = map (i: "client${toString i}") (lib.range 1 clients);
  script = "sh ${../tests/soak-fleet.sh}";

  common = {
    imports = [ nixosModule ];
    services.cranix.enable = true;
    virtualisation.writableStore = true;
    # These files are in the system closure, so they are registered and
    # rooted by /run/current-system: the garbage collection of the test
    # removes store entries that nothing registers, as Nix's does.
    system.extraDependencies = [ "${../tests/soak-fleet.sh}" ];
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    # Build logs stay in /nix/var/log, as in Nix, a few files a round: over
    # days they outgrow the inodes of the default 1 GiB disk.
    virtualisation.diskSize = 8192;
    environment.systemPackages = [
      pkgs.cranix
      pkgs.sqlite
      pkgs.util-linux
    ];
    services.openssh.enable = true;
    users.users.root.openssh.authorizedKeys.keys = [ sshKeys.snakeOilEd25519PublicKey ];
    programs.ssh.extraConfig = ''
      StrictHostKeyChecking no
      UserKnownHostsFile /dev/null
      IdentityFile /root/.ssh/id_ed25519
    '';
    nix.settings = {
      substituters = lib.mkForce [ "http://cache" ];
      require-sigs = false;
    };
  };

  client = {
    imports = [ common ];
    nix.distributedBuilds = true;
    nix.buildMachines = [
      {
        hostName = "builder";
        protocol = "ssh-ng";
        sshUser = "root";
        sshKey = "/root/.ssh/id_ed25519";
        system = pkgs.stdenv.hostPlatform.system;
        maxJobs = 2;
      }
    ];
    nix.settings.builders-use-substitutes = true;
    # The second system the switch step alternates with.
    specialisation.fleet-alt.configuration.environment.etc."soak-fleet".text = "alt";
    environment.etc."soak-fleet".text = lib.mkDefault "base";
    # The VM boots its kernel directly; a switch must not install GRUB,
    # which fails on the test disk.
    boot.loader.grub.enable = false;
  };
in
pkgs.testers.runNixOSTest {
  name = "cranix-soak-fleet";

  # The run plus boot, the last verify and slack for a slow host.
  globalTimeout = seconds + period + 3600;
  meta.timeout = seconds + period + 3600;

  nodes = {
    cache = {
      imports = [ common ];
      services.nginx = {
        enable = true;
        virtualHosts.cache.root = "/var/cache/fleet";
      };
      networking.firewall.allowedTCPPorts = [ 80 ];
      systemd.tmpfiles.rules = [ "d /var/cache/fleet 0755 root root -" ];
      # Its own store serves nothing; it substitutes from nobody.
      nix.settings.substituters = lib.mkForce [ ];
    };
    builder = common;
  }
  // lib.genAttrs clientNames (_: client);

  testScript =
    { nodes, ... }:
    ''
      import concurrent.futures
      import json
      import time

      seconds = ${toString seconds}
      period = ${toString period}
      op_timeout = ${toString opTimeout}
      clients = [${lib.concatMapStringsSep ", " (n: n) clientNames}]
      toplevels = {${
        lib.concatMapStringsSep ", " (n: ''"${n}": "${nodes.${n}.system.build.toplevel}"'') clientNames
      }}
      fleet = [cache, builder] + clients
      report = driver.out_dir / "fleet"
      report.mkdir(parents=True, exist_ok=True)

      start_all()
      for m in fleet:
          m.wait_for_unit("sockets.target")
          m.wait_for_unit("sshd.service")
          m.succeed("nix --version | grep -q cranix")
          m.succeed("install -D -m 600 ${sshKeys.snakeOilEd25519PrivateKey} /root/.ssh/id_ed25519")
      cache.wait_for_unit("nginx.service")
      # An empty cache answers substituters before the first publish.
      cache.succeed("echo 'StoreDir: /nix/store' > /var/cache/fleet/nix-cache-info")

      def run(m, args):
          return m.succeed(f"${script} {args}", timeout=op_timeout)

      ops = {}

      def record(m, out):
          for line in out.splitlines():
              if line.startswith("op "):
                  _, name, secs = line.split()
                  ops.setdefault((m.name, name), []).append(float(secs))

      def round_on(i, rnd):
          m = clients[i]
          peer = clients[(i + 1) % len(clients)]
          tag = f"{m.name}-r{rnd}"
          base = toplevels[m.name]
          out = run(m, f"build {tag}")
          out += run(m, f"remote {tag}-remote")
          out += run(m, f"publish {tag}")
          if rnd > 0:
              out += run(m, f"substitute {peer.name}-r{rnd - 1}")
          out += run(m, f"switch {base} {base}/specialisation/fleet-alt")
          out += run(m, "gc")
          return m, out

      samples = {m.name: [] for m in fleet}

      def sample(elapsed):
          with (report / "samples.csv").open("a") as f:
              for m in fleet:
                  x = tuple(map(int, m.succeed("${script} sample").split()))
                  samples[m.name].append((elapsed,) + x)
                  f.write(",".join(map(str, (elapsed, m.name) + x)) + "\n")

      periods = []

      def close_period(n, first, elapsed):
          summary = {"period": n, "elapsed": elapsed, "machines": {}}
          for m in fleet:
              s = [x for x in samples[m.name] if x[0] >= first]
              verify_ok, verify_out = m.execute("${script} verify 2>&1", timeout=op_timeout)
              summary["machines"][m.name] = {
                  "rss_kib_end": s[-1][1],
                  "rss_kib_max": max(x[1] for x in s),
                  "fds_end": s[-1][2],
                  "fds_max": max(x[2] for x in s),
                  "gc_lock_wait_ms_max": max(x[3] for x in s),
                  "db_lock_wait_ms_max": max(x[4] for x in s),
                  "root_kib_end": s[-1][5],
                  "root_inodes_end": s[-1][6],
                  "nix_var_kib_end": s[-1][7],
                  "nix_var_inodes_end": s[-1][8],
                  "nix_var_kib_inodes": {
                      d: [int(kib), int(inodes)]
                      for d, kib, inodes in map(str.split, m.succeed("${script} disk").splitlines())
                  },
                  "verify": "ok" if verify_ok == 0 else verify_out[-2000:],
                  "ops": {
                      name: {"count": len(d), "max_s": max(d), "mean_s": round(sum(d) / len(d), 3)}
                      for (host, name), d in ops.items()
                      if host == m.name
                  },
              }
          ops.clear()
          periods.append(summary)
          with (report / "periods.jsonl").open("a") as f:
              f.write(json.dumps(summary) + "\n")
          print(json.dumps(summary, indent=2))
          bad = [h for h, s in summary["machines"].items() if s["verify"] != "ok"]
          assert not bad, f"store verify --check-contents failed on {bad} in period {n}"

      (report / "samples.csv").write_text("elapsed,machine,rss_kib,fds,gc_lock_wait_ms,db_lock_wait_ms,root_kib,root_inodes,nix_var_kib,nix_var_inodes\n")
      t0 = time.monotonic()
      period_start = 0
      rnd = 0
      with concurrent.futures.ThreadPoolExecutor(len(clients)) as pool:
          while time.monotonic() - t0 < seconds:
              for m, out in pool.map(lambda i: round_on(i, rnd), range(len(clients))):
                  record(m, out)
              # The cache and the builder collect too, while nothing runs.
              for m in [cache, builder]:
                  record(m, run(m, "gc"))
              elapsed = int(time.monotonic() - t0)
              sample(elapsed)
              if elapsed - period_start >= period:
                  close_period(len(periods) + 1, period_start, elapsed)
                  period_start = elapsed
              rnd += 1
      if not periods or period_start < int(time.monotonic() - t0):
          close_period(len(periods) + 1, period_start, int(time.monotonic() - t0))

      # Leaks: more than half again and 16 MiB of RSS, or 4 more fds, at the
      # end of the last period than at the end of the first. RSS counts from
      # 96 MiB on, as in tests/soak.sh.
      first, last = periods[0]["machines"], periods[-1]["machines"]
      for h in first:
          a, b = first[h]["rss_kib_end"], last[h]["rss_kib_end"]
          assert b <= max(a * 3 // 2 + 16384, 98304), f"{h}: daemon RSS grew from {a} KiB to {b} KiB"
          a, b = first[h]["fds_end"], last[h]["fds_end"]
          assert b <= a + 4, f"{h}: daemon fds grew from {a} to {b}"
      print(f"soak-fleet: ok, {rnd} rounds, {len(periods)} periods")
    '';
}
