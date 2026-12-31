# Boots NixOS with cranix as its Nix, builds a derivation as an
# unprivileged user through the daemon, checks that the build ran as a
# nixbld user and its output belongs to root, substitutes from a local cache and
# collects garbage without touching what Nix's GC roots keep, and rebuilds
# after the daemon is killed in the middle of a build. A build user's
# sandbox lives in a user namespace that root creates. A second machine
# builds with auto-allocated uids, and gives `uid-range` builds 65536 of
# them and a cgroup of their own.
{
  pkgs,
  nixosModule,
}:

let
  # A path to substitute, served from a file:// cache made on the host.
  payload = pkgs.writeText "cranix-vm-payload" "substituted\n";
  cache = pkgs.mkBinaryCache { rootPaths = [ payload ]; };

  drv = pkgs.writeText "build.nix" ''
    derivation {
      name = "built-through-the-daemon";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo built by $(id -un 2>/dev/null || id -u) > $out" ];
    }
  '';

  # Prints the builder's host uid: its uid in /proc/self/status (1000
  # inside the sandbox) translated through its user namespace's uid_map,
  # so it is right with and without the sandbox.
  # Opens a pseudo-terminal on the way.
  whoami = pkgs.writeText "whoami.nix" ''
    { tag ? "check" }:
    derivation {
      name = "build-user-''${tag}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-ec" ": <> /dev/ptmx; read inside host count < /proc/self/uid_map; while read key uid rest; do if [ $key = Uid: ]; then echo $((host + uid - inside)) > $out; fi; done < /proc/self/status" ];
    }
  '';

  # Prints the supplementary groups of the builder.
  groups = pkgs.writeText "groups.nix" ''
    { tag ? "check" }:
    derivation {
      name = "groups-''${tag}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "while read key rest; do if [ $key = Groups: ]; then echo $rest > $out; fi; done < /proc/self/status" ];
    }
  '';

  # Fails after writing a file into its build directory.
  failing = pkgs.writeText "failing.nix" ''
    derivation {
      name = "keep-failed-check";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo partial > note; exit 1" ];
    }
  '';

  # Leaves a process behind in a session of its own and records the
  # builder's cgroup.
  leftover = pkgs.writeText "leftover.nix" ''
    derivation {
      name = "cgroup-check";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      PATH = "''${builtins.storePath "${pkgs.coreutils}"}/bin:''${builtins.storePath "${pkgs.util-linux}"}/bin";
      args = [ "-c" "setsid sleep 7777 </dev/null >/dev/null 2>&1 & read c < /proc/self/cgroup; echo $c > $out" ];
    }
  '';

  # Slow enough to be killed in the middle of writing its output.
  slow = pkgs.writeText "slow.nix" ''
    derivation {
      name = "killed-mid-build";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      PATH = "''${builtins.storePath "${pkgs.coreutils}"}/bin";
      args = [ "-c" "mkdir $out; for i in $(seq 40); do echo $i > $out/f$i; sleep 0.25; done; echo done > $out/end" ];
    }
  '';

  # Sleeps long enough for the test to look at its user namespace.
  userns = pkgs.writeText "userns.nix" ''
    derivation {
      name = "userns-owner";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      PATH = "''${builtins.storePath "${pkgs.coreutils}"}/bin";
      args = [ "-c" "sleep 20.5; echo done > $out" ];
    }
  '';

  # Records the identity, uid map and cgroup of a `uid-range` build after
  # moving into a cgroup of its own, and leaves a file of another uid of
  # its range in its output.
  uidRange = pkgs.writeText "uid-range.nix" ''
    derivation {
      name = "uid-range-check";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      requiredSystemFeatures = [ "uid-range" ];
      PATH = "''${builtins.storePath "${pkgs.coreutils}"}/bin";
      args = [ "-ec" ": <> /dev/ptmx; mkdir $out; id -u > $out/uid; cat /proc/self/uid_map > $out/uid_map; mkdir /sys/fs/cgroup/child; echo $$ > /sys/fs/cgroup/child/cgroup.procs; cat /proc/self/cgroup > $out/cgroup; touch $out/other; chown 1000:1000 $out/other" ];
    }
  '';

  # A failing `uid-range` build that leaves a file of another uid of its
  # range in its build directory.
  uidRangeFailing = pkgs.writeText "uid-range-failing.nix" ''
    derivation {
      name = "uid-range-keep-failed-check";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      requiredSystemFeatures = [ "uid-range" ];
      PATH = "''${builtins.storePath "${pkgs.coreutils}"}/bin";
      args = [ "-c" "echo partial > note; chown 1000:1000 note; exit 1" ];
    }
  '';

  # Prints the uid owning the user namespace file given as its argument
  # (the NS_GET_OWNER_UID ioctl).
  nsOwner = pkgs.writeScript "ns-owner" ''
    #!${pkgs.python3Minimal}/bin/python3
    import fcntl, os, struct, sys
    buf = bytearray(4)
    fcntl.ioctl(os.open(sys.argv[1], os.O_RDONLY), 0xB704, buf)
    print(struct.unpack("I", buf)[0])
  '';
in
pkgs.testers.runNixOSTest {
  name = "cranix";

  nodes.machine = {
    imports = [ nixosModule ];
    services.cranix.enable = true;
    nix.settings = {
      # The VM has no network.
      substituters = pkgs.lib.mkForce [ ];
      use-cgroups = true;
      extra-experimental-features = [ "cgroups" ];
      # The NixOS module sets `system-features` without it.
      extra-system-features = [ "uid-range" ];
    };
    users.users.alice.isNormalUser = true;
    users.groups.build-devices = {
      gid = 4242;
      members = map (n: "nixbld${toString n}") (pkgs.lib.range 1 4);
    };
    users.groups.other-builders.members = [ "nixbld4" ];
    # Lets `nix-store --verify --check-contents` hash the store on two cores.
    virtualisation.cores = 2;
    virtualisation.writableStore = true;
    virtualisation.additionalPaths = [
      pkgs.coreutils
      pkgs.util-linux
    ];
    # These files are in the system closure, so they are registered and
    # rooted by /run/current-system: the garbage collection of the test
    # removes store entries that nothing registers, as Nix's does.
    system.extraDependencies = [
      drv
      whoami
      failing
      leftover
      slow
      userns
      uidRange
      uidRangeFailing
    ];
  };

  # Builds with auto-allocated uids, which `uid-range` builds need.
  nodes.auto = {
    imports = [ nixosModule ];
    services.cranix.enable = true;
    nix.settings = {
      auto-allocate-uids = true;
      use-cgroups = true;
      extra-experimental-features = [
        "auto-allocate-uids"
        "cgroups"
      ];
      extra-system-features = [ "uid-range" ];
    };
    users.users.alice.isNormalUser = true;
    virtualisation.writableStore = true;
    virtualisation.additionalPaths = [ pkgs.coreutils ];
  };

  testScript = ''
    machine.wait_for_unit("sockets.target")
    machine.succeed("nix --version | grep -q cranix")
    machine.succeed("nix-instantiate --parse -E '{ a = 1; }'")

    with subtest("the daemon builds for an unprivileged user"):
        out = machine.succeed("su - alice -c 'nix-build ${drv} --no-out-link'").strip().splitlines()[-1]
        machine.succeed(f"test -f {out}")
        machine.succeed(f"grep -q built {out}")
        machine.succeed("systemctl is-active nix-daemon.service")

    with subtest("builds run as a nixbld user and outputs belong to root"):
        out = machine.succeed("su - alice -c 'nix-build ${whoami} --no-out-link'").strip().splitlines()[-1]
        uid = machine.succeed(f"cat {out}").strip()
        if uid == "0":
            print(machine.execute("nix show-config 2>&1 | grep -E 'build-users-group|sandbox|auto-allocate'; getent group nixbld; ls -la /nix/var/nix/userpool")[1])
            print(machine.execute("for p in $(pgrep -f nix-daemon); do grep -E 'Name|Uid|CapEff' /proc/$p/status; done")[1])
            print(machine.execute("journalctl -u nix-daemon.service --no-pager | tail -40")[1])
        assert uid != "0", "the build ran as root"
        user = machine.succeed(f"getent passwd {uid} | cut -d: -f1").strip()
        assert user.startswith("nixbld"), f"the build ran as {user}"
        machine.succeed(f"id -nG {user} | grep -qw nixbld")
        owner = machine.succeed(f"stat -c %u:%g:%a {out}").strip()
        assert owner == "0:0:444", f"output is {owner}"
        machine.succeed("test -z \"$(pgrep -u nixbld1,nixbld2,nixbld3,nixbld4 || true)\"")

    with subtest("root builds in a store below a directory of its own"):
        machine.succeed("mkdir -m 700 /root/private")
        out = machine.succeed("nix-build ${whoami} --argstr tag below --no-out-link --store /root/private/root --option substituters 'daemon?trusted=1'").strip().splitlines()[-1]
        # The daemon has not built it.
        machine.fail(f"test -e {out}")
        uid = machine.succeed(f"cat /root/private/root{out}").strip()
        user = machine.succeed(f"getent passwd {uid} | cut -d: -f1").strip()
        assert user.startswith("nixbld"), f"the build ran as {user}"
        owner = machine.succeed(f"stat -c %u:%g:%a /root/private/root{out}").strip()
        assert owner == "0:0:444", owner

    with subtest("builds without the sandbox keep the groups of the build user"):
        out = machine.succeed("nix-build ${groups} --no-out-link --option sandbox false").strip().splitlines()[-1]
        found = machine.succeed(f"cat {out}").split()
        assert found == ["4242"], f"the build ran with the groups {found}"

    with subtest("the store directory belongs to the group of the build users"):
        machine.succeed("nix-build ${groups} --argstr tag group --no-out-link --option sandbox false --option build-users-group other-builders")
        owner = machine.succeed("stat -c %U:%G:%a /nix/store").strip()
        assert owner == "root:other-builders:1775", f"the store is {owner}"
        machine.succeed("nix-build ${groups} --argstr tag back --no-out-link --option sandbox false")
        owner = machine.succeed("stat -c %U:%G:%a /nix/store").strip()
        assert owner == "root:nixbld:1775", f"the store is {owner}"

    with subtest("a kept failed build directory belongs to the daemon's user"):
        failure = machine.fail("nix-build ${failing} --no-out-link --keep-failed 2>&1")
        kept = failure.split('keeping build directory "')[1].split('"')[0]
        owners = machine.succeed(f"find {kept} -printf '%u:%g\\n' | sort -u").split()
        assert owners == ["root:root"], f"{kept} is owned by {owners}"
        machine.succeed(f"grep -q partial {kept}/note")
        machine.succeed(f"rm -rf {kept}")

    with subtest("builds run in a cgroup that is removed with their processes"):
        out = machine.succeed("su - alice -c 'nix-build ${leftover} --no-out-link'").strip().splitlines()[-1]
        cgroup = machine.succeed(f"cat {out}").strip()
        def why():
            # The bracket keeps pgrep from matching the shell running it.
            return machine.execute(
                f"echo build cgroup: {cgroup}; echo leftover:;"
                " ps -eo pid,user,cgroup,args | grep 'sleep 777[7]';"
                " echo daemon cgroup:;"
                " cat /sys/fs/cgroup/system.slice/nix-daemon.service/cgroup.procs;"
                " ls /sys/fs/cgroup/system.slice/nix-daemon.service;"
                " journalctl -u nix-daemon.service --no-pager | tail -n 30"
            )[1]
        assert cgroup.startswith("0::/system.slice/nix-daemon.service/nix-build-uid-"), why()
        assert machine.execute(f"test -e /sys/fs/cgroup{cgroup[3:]}")[0] != 0, why()
        assert machine.execute("pgrep -f 'sleep 777[7]'")[0] != 0, why()

    # Hosts that restrict unprivileged user namespaces only let root create
    # them, so the build's namespace must be root's, mapped to the build user.
    with subtest("root creates the user namespace of a build user's build"):
        machine.execute("su - alice -c 'nix-build ${userns} --no-out-link' > /tmp/userns.log 2>&1 &")
        machine.wait_until_succeeds("pgrep -f 'sleep 20[.]5'", timeout=60)
        pid = machine.succeed("pgrep -nf 'sleep 20[.]5'").strip()
        owner = machine.succeed(f"${nsOwner} /proc/{pid}/ns/user").strip()
        assert owner == "0", f"the build's user namespace belongs to uid {owner}"
        user = machine.succeed(f"ps -o user= -p {pid}").strip()
        assert user.startswith("nixbld"), f"the build ran as {user}"
        machine.succeed(f"grep -q '^Groups:\\s*$' /proc/{pid}/status")
        machine.wait_until_succeeds("grep -q -- '-userns-owner$' /tmp/userns.log", timeout=60)

    with subtest("paths are substituted from a local cache"):
        machine.succeed(
            "su - alice -c 'CRANIX_STORE= cranix --option require-sigs false"
            " copy --from file://${cache} ${payload}'"
        )
        machine.succeed("su - alice -c 'grep -q substituted ~/.local/share/cranix${payload}'")

    with subtest("garbage collection keeps what Nix's GC roots keep"):
        system = machine.succeed("readlink -f /run/current-system").strip()
        machine.succeed("nix-collect-garbage")
        machine.succeed(f"test -x {system}/activate")
        # Deleting old generations keeps the current system too.
        machine.succeed("nix-collect-garbage -d")
        machine.succeed(f"test -x {system}/activate")
        machine.succeed("nix --version")

    with subtest("a build survives the daemon being killed in the middle"):
        machine.execute("su - alice -c 'nix-build ${slow} --no-out-link' > /tmp/killed.log 2>&1 &")
        machine.wait_until_succeeds("pgrep -f 'sleep 0.2[5]'", timeout=60)
        machine.succeed("sleep 2; systemctl kill --kill-whom=main --signal=SIGKILL nix-daemon.service")
        machine.succeed("systemctl restart nix-daemon.service")
        out = machine.succeed("su - alice -c 'nix-build ${slow} --no-out-link'").strip().splitlines()[-1]
        machine.succeed(f"grep -q done {out}/end && test $(ls {out} | wc -l) = 41")
        machine.succeed("nix-store --verify --check-contents")
        machine.succeed("! ls /nix/store | grep -e '^\\.tmp' -e '\\.lock$'")

    auto.wait_for_unit("sockets.target")
    start = int(auto.succeed("nix show-config | sed -n 's/^start-id = //p'").strip())
    count = int(auto.succeed("nix show-config | sed -n 's/^id-count = //p'").strip())

    with subtest("builds run with auto-allocated uids"):
        out = auto.succeed("su - alice -c 'nix-build ${whoami} --no-out-link'").strip().splitlines()[-1]
        uid = int(auto.succeed(f"cat {out}").strip())
        assert start <= uid < start + count, f"the build ran as uid {uid}"
        auto.fail(f"getent passwd {uid}")
        owner = auto.succeed(f"stat -c %u:%g:%a {out}").strip()
        assert owner == "0:0:444", f"output is {owner}"
        auto.succeed("test -f /nix/var/nix/userpool2/slot-0")

    with subtest("uid-range builds get 65536 uids and their own cgroup"):
        out = auto.succeed("su - alice -c 'nix-build ${uidRange} --no-out-link'").strip().splitlines()[-1]
        assert auto.succeed(f"cat {out}/uid").strip() == "0"
        inside, host, ids = auto.succeed(f"cat {out}/uid_map").split()
        assert inside == "0" and ids == "65536", f"uid map {inside} {host} {ids}"
        assert start <= int(host) < start + count, f"the range starts at {host}"
        cgroup = auto.succeed(f"cat {out}/cgroup").strip()
        assert cgroup == "0::/child", f"the build's cgroup is {cgroup}"
        owners = auto.succeed(f"find {out} -printf '%u:%g\\n' | sort -u").split()
        assert owners == ["root:root"], f"{out} is owned by {owners}"
        auto.succeed("! ls /sys/fs/cgroup/system.slice/nix-daemon.service | grep nix-build-")
        failure = auto.fail("nix-build ${uidRangeFailing} --no-out-link --keep-failed 2>&1")
        kept = failure.split('keeping build directory "')[1].split('"')[0]
        owners = auto.succeed(f"find {kept} -printf '%u:%g\\n' | sort -u").split()
        assert owners == ["root:root"], f"{kept} is owned by {owners}"
        auto.succeed(f"grep -q partial {kept}/note")
        auto.succeed(f"rm -rf {kept}")

    with subtest("uid-range builds need auto-allocate-uids"):
        failure = machine.fail("su - alice -c 'nix-build ${uidRange} --no-out-link' 2>&1")
        assert "requires the setting 'auto-allocate-uids'" in failure, failure
  '';
}
