# Switches a running NixOS machine from the reference Nix to cranix and back, the
# way `nixos-rebuild switch` does it: a new generation of the system
# profile, then its switch-to-configuration. User and system generations,
# GC roots (direct and indirect), the store database and its schema must
# come through both switches intact, and each tool must then build,
# collect garbage without touching the roots, and roll back.
{
  pkgs,
  nixosModule,
  referenceNix,
}:

let
  drv = pkgs.writeText "build.nix" ''
    { tag }:
    derivation {
      name = "upgrade-''${tag}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo ''${tag} > $out" ];
    }
  '';
in
pkgs.testers.runNixOSTest {
  name = "cranix-upgrade";

  nodes.machine = {
    imports = [ nixosModule ];
    nix.package = pkgs.lib.mkDefault referenceNix;
    # The VM has no network.
    nix.settings.substituters = pkgs.lib.mkForce [ ];
    # What `nixos-rebuild switch` activates after `nix.package` (through
    # services.cranix) is changed to cranix.
    specialisation.cranix.configuration.services.cranix.enable = true;
    users.users.alice.isNormalUser = true;
    # Lets `store verify --check-contents` hash the store on two cores.
    virtualisation.cores = 2;
    virtualisation.writableStore = true;
    # The VM boots its kernel directly; a switch must not install GRUB,
    # which fails on the test disk.
    boot.loader.grub.enable = false;
    environment.systemPackages = [ pkgs.sqlite ];
    # These files are in the system closure, so they are registered and
    # rooted by /run/current-system: the garbage collection of the test
    # removes store entries that nothing registers, as Nix's does.
    system.extraDependencies = [ drv ];
  };

  testScript = ''
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("sockets.target")
    base = machine.succeed("readlink -f /run/current-system").strip()
    cranix_system = machine.succeed(f"readlink -f {base}/specialisation/cranix").strip()
    db = "/nix/var/nix/db"
    system = "/nix/var/nix/profiles/system"
    # Under /nix/var/nix/profiles, which both tools root.
    user = "/nix/var/nix/profiles/per-user/alice/profile"

    def alice(cmd):
        return machine.succeed(f"su - alice -c {shlex.quote(cmd)}")

    def build(tag, link=None):
        out = f"-o {link}" if link else "--no-out-link"
        return alice(f"nix-build ${drv} --argstr tag {tag} {out}").strip().splitlines()[-1]

    def switch(toplevel):
        # nixos-rebuild switch: a generation of the system profile, then
        # activation, both by the Nix the machine runs at the time.
        machine.succeed(f"nix-env -p {system} --set {toplevel}")
        machine.succeed(f"{system}/bin/switch-to-configuration switch")
        machine.wait_for_unit("sockets.target")

    def links(profile):
        return machine.succeed(
            f"for l in {profile}-*-link; do echo $l $(readlink $l); done; readlink {profile}"
        )

    def state():
        # What a switch must leave alone. Valid paths only grow.
        return {
            "system": links(system),
            "user": links(user),
            "roots": machine.succeed("find /nix/var/nix/gcroots -printf '%p %l\\n' | sort"),
            "schema": machine.succeed(f"cat {db}/schema; ls {db} | grep -v -e reserved -e shm -e wal; sqlite3 {db}/db.sqlite .schema"),
            "paths": set(machine.succeed(f"sqlite3 {db}/db.sqlite 'select path from ValidPaths'").split()),
        }

    def same(before, after, what):
        for k in ("user", "schema"):
            assert before[k] == after[k], f"{what}: {k} changed\n{before[k]}\n---\n{after[k]}"
        # A switch adds a system generation and its root; the earlier ones
        # must stay.
        for k, lines in (("system", lambda s: set(s.splitlines()[:-1])), ("roots", lambda s: set(s.splitlines()))):
            lost = lines(before[k]) - lines(after[k])
            assert not lost, f"{what}: {k} lost: {sorted(lost)}"
        lost = before["paths"] - after["paths"]
        assert not lost, f"{what}: valid paths lost: {sorted(lost)[:10]}"

    def works(tool, tag):
        # Builds, keeps every root through GC, deletes garbage, verifies.
        garbage = build(f"garbage-{tag}")
        fresh = build(f"fresh-{tag}", f"/home/alice/result-{tag}")
        machine.succeed("nix-collect-garbage")
        machine.fail(f"test -e {garbage}")
        for p in (fresh, kept, indirect, old_user, new_user, base, cranix_system):
            machine.succeed(f"test -e {p}")
        machine.succeed(f"nix-store -q -R {fresh} | grep -q {fresh}")
        # The build went through the daemon of the Nix switched to.
        exe = machine.succeed("readlink /proc/$(systemctl show -P MainPID nix-daemon.service)/exe")
        assert ("cranix" in exe) == (tool == "cranix"), f"the daemon is {exe}"
        if tool == "cranix":
            machine.succeed("cranix store verify --check-contents --no-trust")
        else:
            machine.succeed("nix-store --verify --check-contents")
        # A user rollback and back again.
        alice(f"nix-env -p {user} --rollback")
        assert machine.succeed(f"readlink -f {user}").strip() == old_user
        alice(f"nix-env -p {user} --switch-generation 2")
        assert machine.succeed(f"readlink -f {user}").strip() == new_user

    with subtest("generations and roots made by Nix"):
        machine.succeed("nix --version | grep -v cranix | grep -qF ${referenceNix.version}")
        machine.succeed(f"nix-env -p {system} --set {base}")
        old_user = build("user-1")
        new_user = build("user-2")
        machine.succeed("mkdir -p /nix/var/nix/profiles/per-user/alice && chown alice /nix/var/nix/profiles/per-user/alice")
        alice(f"nix-env -p {user} --set {old_user} && nix-env -p {user} --set {new_user}")
        kept = build("direct-root")
        machine.succeed(f"ln -s {kept} /nix/var/nix/gcroots/kept")
        indirect = build("indirect-root", "/home/alice/result")
        machine.succeed("find /nix/var/nix/gcroots/auto -lname /home/alice/result | grep -q .")
        machine.succeed(f"test ! -e {db}/ca-schema")
        on_nix = state()

    with subtest("Nix to cranix"):
        switch(cranix_system)
        machine.succeed("nix --version | grep -q cranix")
        after = state()
        same(on_nix, after, "Nix to cranix")
        works("cranix", "cranix")
        on_cranix = state()

    with subtest("cranix back to Nix by a system rollback"):
        machine.succeed(f"nix-env -p {system} --rollback")
        assert machine.succeed(f"readlink -f {system}").strip() == base
        machine.succeed(f"{system}/bin/switch-to-configuration switch")
        machine.wait_for_unit("sockets.target")
        machine.succeed("nix --version | grep -v cranix | grep -qF ${referenceNix.version}")
        back = state()
        same(on_cranix, back, "cranix to Nix")
        # Nix reads what cranix registered.
        machine.succeed("nix-store -q --hash $(readlink /home/alice/result-cranix)")
        works("nix", "nix")
        # And forward again: the generation cranix made is still there.
        switch(cranix_system)
        machine.succeed("nix --version | grep -q cranix")
        machine.succeed("cranix store verify --check-contents --no-trust")
  '';
}
