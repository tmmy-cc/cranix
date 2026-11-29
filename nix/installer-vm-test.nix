# Installs cranix with cranix-installer from its release bundle on a NixOS
# machine without Nix, builds through the daemon as an unprivileged user,
# and uninstalls it again, checking that nothing is left.
{
  pkgs,
  bundle,
}:

let
  drv = pkgs.writeText "build.nix" ''
    derivation {
      name = "built-after-install";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo built > $out" ];
    }
  '';
in
pkgs.testers.runNixOSTest {
  name = "cranix-installer";

  nodes.machine = {
    # The machine has no Nix: /nix/store holds the system, and nothing
    # else of Nix is there.
    nix.enable = false;
    # A host without NixOS has a writable /nix/store, which the installer
    # gives to the build group.
    boot.nixStoreMountOpts = [
      "nodev"
      "nosuid"
    ];
    users.users.alice.isNormalUser = true;
    virtualisation.writableStore = true;
    environment.systemPackages = [ pkgs.shadow ];
  };

  testScript = ''
    import shlex

    bundle = machine.succeed("ls -d ${bundle}/cranix-*/ | head -1").strip()
    # On NixOS /etc/systemd/system is read-only: the units go to /run.
    opts = "--yes --build-users 4 --systemd-unit-dir /run/systemd/system"
    machine.wait_for_unit("multi-user.target")
    # The shadow tools keep backups (group-, passwd-) and a lock file of
    # their own, which are not the installer's.
    state = "ls -a /etc /nix | grep -v -e '-$' -e '^.pwd.lock$'; getent group; getent passwd"
    before = machine.succeed(state)

    with subtest("dry run"):
        plan = machine.succeed(f"{bundle}install install --dry-run {opts}")
        assert "create build user nixbld4" in plan, plan
        # NixOS always defines the nixbld group, which the installer then
        # reuses; the dry run changes nothing.
        assert machine.succeed(state) == before, "the dry run changed the system"

    with subtest("install"):
        machine.succeed(f"{bundle}install install {opts}")
        machine.succeed("getent group nixbld && getent passwd nixbld4")
        machine.succeed("test -f /nix/var/cranix/receipt.json")
        machine.succeed("grep -q 'build-users-group = nixbld' /etc/nix/nix.conf")
        machine.wait_for_unit("nix-daemon.socket")
        machine.succeed(". /etc/profile.d/cranix.sh && nix --version | grep -q 'compatible with Nix 2.24'")

    with subtest("the daemon builds for an unprivileged user"):
        # Bounded, and on failure the daemon's log, the processes and the
        # client's stderr say why.
        status, output = machine.execute(
            "su - alice -c '. /etc/profile.d/cranix.sh && timeout 600 nix-build ${drv} --no-out-link 2>/tmp/build.err'"
        )
        if status != 0:
            print(machine.execute("cat /tmp/build.err")[1])
            print(machine.execute("journalctl -u nix-daemon.service -u nix-daemon.socket --no-pager | tail -100")[1])
            print(machine.execute("ps -eo pid,ppid,user,stat,wchan:20,args")[1])
            print(machine.execute("ls -la /nix/var/nix/userpool /nix/store | head -20; getent group nixbld")[1])
            raise Exception(f"nix-build failed with status {status}")
        out = output.strip().splitlines()[-1]
        machine.succeed(f"grep -q built {shlex.quote(out)}")

    with subtest("a second install refuses"):
        machine.fail(f"{bundle}install install {opts}")

    with subtest("uninstall leaves nothing"):
        machine.succeed(f"{bundle}install uninstall --yes")
        machine.fail("systemctl is-active nix-daemon.socket")
        machine.fail("test -e /etc/nix || test -e /nix/var || test -e /etc/profile.d/cranix.sh")
        machine.fail("test -e /run/systemd/system/nix-daemon.socket")
        after = machine.succeed(state)
        assert before == after, f"{before}\n---\n{after}"
  '';
}
