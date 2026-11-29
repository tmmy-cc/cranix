# Boots NixOS with cranix as its Nix, builds a derivation as an
# unprivileged user through the daemon, checks that the build ran as a
# nixbld user and its output belongs to root, substitutes from a local cache and
# collects garbage without touching what Nix's GC roots keep.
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
  whoami = pkgs.writeText "whoami.nix" ''
    derivation {
      name = "build-user-check";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "read inside host count < /proc/self/uid_map; while read key uid rest; do if [ $key = Uid: ]; then echo $((host + uid - inside)) > $out; fi; done < /proc/self/status" ];
    }
  '';
in
pkgs.testers.runNixOSTest {
  name = "cranix";

  nodes.machine = {
    imports = [ nixosModule ];
    services.cranix.enable = true;
    users.users.alice.isNormalUser = true;
    virtualisation.writableStore = true;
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
  '';
}
