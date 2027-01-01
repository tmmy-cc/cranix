# Installs cranix with cranix-installer from its release bundle on a NixOS
# machine without Nix, builds through the daemon as an unprivileged user,
# and uninstalls it again, checking that nothing is left. A second machine
# has a multi-user install of the reference Nix, which `cranix-installer upgrade`
# switches to cranix and `uninstall` back, keeping its profiles,
# generations, GC roots and database. Both machines also start from the last
# release of cranix, which `upgrade` moves to this version.
{
  pkgs,
  bundle,
  referenceNix,
}:

let
  inherit (pkgs.stdenv.hostPlatform) system;
  # The bundle of the last release, as its users have it.
  release = "0.4.0";
  releaseBundle =
    pkgs.runCommand "cranix-${release}-bundle"
      {
        src = pkgs.fetchurl {
          url = "https://github.com/tmmy-cc/cranix/releases/download/v${release}/cranix-${release}-${system}.tar.xz";
          sha256 =
            {
              x86_64-linux = "906aef82fbe00531a8433b4d889cecb422a85878b8eada7aad98302f1c646927";
              aarch64-linux = "905a6b5884209eba92fb18a909d75130dcac15178a0e9a82182866c8d8f56542";
            }
            .${system};
        };
      }
      ''
        mkdir $out
        tar -xJf $src -C $out
      '';
  drv = pkgs.writeText "build.nix" ''
    { tag ? "after-install" }:
    derivation {
      name = "built-''${tag}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "echo built > $out" ];
    }
  '';
  # Writes the host uid the builder runs as, read through its user
  # namespace's uid map.
  whoami = pkgs.writeText "whoami.nix" ''
    { tag ? "after-install" }:
    derivation {
      name = "build-user-''${tag}";
      system = builtins.currentSystem;
      builder = "/bin/sh";
      args = [ "-c" "read inside host count < /proc/self/uid_map; while read key uid rest; do if [ $key = Uid: ]; then echo $((host + uid - inside)) > $out; fi; done < /proc/self/status" ];
    }
  '';
  nixClosure = pkgs.closureInfo { rootPaths = [ referenceNix ]; };

  # What Nix's multi-user installer leaves on a Linux host: the store and
  # its database loaded from the closure, the default profile, nix.conf,
  # build users, the daemon's units linked from the profile and the shell
  # hook sourcing the profile's nix-daemon.sh.
  installNix = pkgs.writeShellScript "install-nix" ''
    set -eux
    # Everything in the store is registered, as on a real install: Nix's
    # collector deletes unregistered paths, here the VM's own system,
    # whose registration NixOS without Nix does not load at boot.
    reginfo=$(sed -n 's/.*regInfo=\([^ ]*\).*/\1/p' /proc/cmdline)
    cat ${nixClosure}/registration ''${reginfo:+"$reginfo"} | ${referenceNix}/bin/nix-store --load-db
    ${referenceNix}/bin/nix-env -p /nix/var/nix/profiles/default --set ${referenceNix}
    mkdir -p /etc/nix /nix/var/nix/daemon-socket /nix/var/nix/gcroots
    # And rooted, as NixOS roots it.
    ln -s /run/current-system /nix/var/nix/gcroots/current-system
    printf 'build-users-group = nixbld\nexperimental-features = nix-command\nsubstituters =\n' > /etc/nix/nix.conf
    for i in 1 2 3 4; do useradd -r -g nixbld -G nixbld -d /var/empty -s /run/current-system/sw/bin/nologin nixbld$i; done
    for u in nix-daemon.socket nix-daemon.service; do
      ln -s /nix/var/nix/profiles/default/lib/systemd/system/$u /run/systemd/system/$u
    done
    systemctl daemon-reload
    systemctl start nix-daemon.socket
    mkdir -p /etc/profile.d
    echo '. /nix/var/nix/profiles/default/etc/profile.d/nix-daemon.sh' > /etc/profile.d/nix-daemon.sh
  '';
in
pkgs.testers.runNixOSTest {
  name = "cranix-installer";
  # Without KVM, hashing the store takes several minutes each time.
  globalTimeout = 3 * 3600;

  # Without KVM a boot may take longer than the 5 minutes the test driver
  # gives the console its root shell runs on.
  defaults = { lib, ... }: {
    systemd.settings.Manager.DefaultDeviceTimeoutSec = lib.mkForce 1800;
  };

  nodes.nixhost = {
    nix.enable = false;
    boot.nixStoreMountOpts = [
      "nodev"
      "nosuid"
    ];
    users.users.alice.isNormalUser = true;
    # Lets `store verify --check-contents` hash the store on two cores.
    virtualisation.cores = 2;
    virtualisation.writableStore = true;
    # These files are in the system closure, so they are registered and
    # rooted by /run/current-system: the garbage collection of the test
    # removes store entries that nothing registers, as Nix's does.
    system.extraDependencies = [
      bundle
      releaseBundle
      drv
    ];
    virtualisation.additionalPaths = [ referenceNix ];
    environment.systemPackages = [
      pkgs.shadow
      pkgs.sqlite
    ];
  };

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
    # Lets `store verify --check-contents` hash the store on two cores.
    virtualisation.cores = 2;
    virtualisation.writableStore = true;
    # These files are in the system closure, so they are registered and
    # rooted by /run/current-system: the garbage collection of the test
    # removes store entries that nothing registers, as Nix's does.
    system.extraDependencies = [
      bundle
      releaseBundle
      drv
    ];
    environment.systemPackages = [ pkgs.shadow ];
  };

  testScript = ''
    import shlex

    start_all()

    def check_build_user(m, out):
        """The build that wrote `out` ran as a nixbld user, its output
        belongs to root and no build user process is left."""
        uid = m.succeed(f"cat {out}").strip()
        assert uid != "0", "the build ran as root"
        user = m.succeed(f"getent passwd {uid} | cut -d: -f1").strip()
        assert user.startswith("nixbld"), f"the build ran as {user}"
        m.succeed(f"id -nG {user} | grep -qw nixbld")
        owner = m.succeed(f"stat -c %u:%g:%a {out}").strip()
        assert owner == "0:0:444", f"output is {owner}"
        m.succeed("test -z \"$(pgrep -u nixbld1,nixbld2,nixbld3,nixbld4 || true)\"")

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
        machine.succeed(". /etc/profile.d/cranix.sh && nix --version | grep -q 'compatible with Nix 2.35'")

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

    with subtest("builds run as a nixbld user and outputs belong to root"):
        out = machine.succeed(
            "su - alice -c '. /etc/profile.d/cranix.sh && nix-build ${whoami} --no-out-link'"
        ).strip().splitlines()[-1]
        check_build_user(machine, out)

    with subtest("a second install refuses"):
        machine.fail(f"{bundle}install install {opts}")

    with subtest("uninstall leaves nothing"):
        machine.succeed(f"{bundle}install uninstall --yes")
        machine.fail("systemctl is-active nix-daemon.socket")
        machine.fail("test -e /etc/nix || test -e /nix/var || test -e /etc/profile.d/cranix.sh")
        machine.fail("test -e /run/systemd/system/nix-daemon.socket")
        after = machine.succeed(state)
        assert before == after, f"{before}\n---\n{after}"

    released = machine.succeed("ls -d ${releaseBundle}/cranix-*/ | head -1").strip()

    with subtest("cranix ${release} to this version"):
        machine.succeed(f"{released}install install {opts}")
        machine.wait_for_unit("nix-daemon.socket")
        released_target = machine.succeed("readlink -f /nix/var/nix/profiles/default").strip()
        sh = ". /etc/profile.d/cranix.sh"
        user = lambda cmd: machine.succeed(f"su - alice -c {shlex.quote(sh + ' && ' + cmd)}")
        kept = user("nix-build ${drv} --argstr tag release -o ~/kept").strip().splitlines()[-1]
        user("nix-env -p ~/profile --set $(readlink ~/kept)")
        paths = set(user("nix-store -q --requisites ~/kept /nix/var/nix/profiles/default").split())
        machine.succeed("echo '# mine' >> /etc/nix/nix.conf")
        machine.fail(f"{bundle}install install {opts}")
        machine.succeed(f"{bundle}install upgrade --yes")
        machine.wait_for_unit("nix-daemon.socket")
        user("nix --version | grep -q cranix")
        target = machine.succeed("readlink -f /nix/var/nix/profiles/default").strip()
        assert target == machine.succeed(f"ls -d /nix/store/$(cd {bundle}store && ls -d *-cranix-[0-9]* | head -1)").strip(), target
        user("nix-build ${drv} --argstr tag after-release --no-out-link")
        exe = machine.succeed("readlink /proc/$(systemctl show -P MainPID nix-daemon.service)/exe").strip()
        assert exe.startswith(target), f"{exe} is not of {target}"
        assert target != released_target, target
        # Back to the release and forth again, as docs/install.md has it.
        for args, want in (("--rollback", released_target), ("--switch-generation 2", target)):
            machine.succeed(f"/nix/var/nix/profiles/default/bin/nix-env -p /nix/var/nix/profiles/default {args}")
            machine.succeed("systemctl daemon-reload && systemctl restart nix-daemon.service")
            user("nix-store -q --hash ~/kept")
            exe = machine.succeed("readlink /proc/$(systemctl show -P MainPID nix-daemon.service)/exe").strip()
            assert exe.startswith(want), f"{exe} is not of {want}"
        # An uninstall stops the daemon without that generation as well.
        machine.succeed("rm /nix/var/nix/profiles/default-1-link")
        machine.succeed("grep -q '# mine' /etc/nix/nix.conf")
        for p in paths:
            machine.succeed(f"test -e {p}")
        machine.succeed(f"test $(readlink -f /home/alice/profile) = {kept}")
        machine.succeed(f"{sh} && cranix store verify --check-contents --no-trust")
        machine.succeed(f"{bundle}install uninstall --yes")
        machine.fail("systemctl is-active nix-daemon.socket")
        machine.fail("systemctl is-active nix-daemon.service")
        machine.succeed("rm -r /home/alice/kept /home/alice/profile*")
        after = machine.succeed(state)
        assert before == after, f"{before}\n---\n{after}"

    # The reference Nix to cranix and back on the machine with a Nix install.
    h = nixhost
    h.wait_for_unit("multi-user.target")
    h.succeed("${installNix}")
    env = ". /etc/profile.d/nix-daemon.sh"
    db = "/nix/var/nix/db"

    def alice(cmd):
        return h.succeed(f"su - alice -c {shlex.quote(env + ' && ' + cmd)}")

    def build(tag, link=None):
        out = f"-o {link}" if link else "--no-out-link"
        return alice(f"nix-build ${drv} --argstr tag {tag} {out}").strip().splitlines()[-1]

    profile = "/nix/var/nix/profiles/per-user/alice/profile"

    def nixstate():
        return (
            h.succeed(f"for l in {profile}-*-link /nix/var/nix/profiles/default-*-link; do echo $l $(readlink $l); done"),
            h.succeed("find /nix/var/nix/gcroots -printf '%p %l\\n' | sort"),
            h.succeed(f"cat {db}/schema; sqlite3 {db}/db.sqlite .schema"),
            set(h.succeed(f"sqlite3 {db}/db.sqlite 'select path from ValidPaths'").split()),
        )

    def same(a, b, what):
        assert a[:3] == b[:3], f"{what}: changed\n{a[:3]}\n---\n{b[:3]}"
        assert not (a[3] - b[3]), f"{what}: valid paths lost"

    with subtest("a Nix ${referenceNix.version} multi-user install"):
        alice("nix --version | grep -v cranix | grep -qF ${referenceNix.version}")
        h.succeed("mkdir -p /nix/var/nix/profiles/per-user/alice && chown alice /nix/var/nix/profiles/per-user/alice")
        g1 = build("gen-1")
        g2 = build("gen-2")
        alice(f"nix-env -p {profile} --set {g1} && nix-env -p {profile} --set {g2}")
        kept = kept_nix = build("direct-root")
        h.succeed(f"ln -s {kept} /nix/var/nix/gcroots/kept")
        indirect = build("indirect-root", "/home/alice/result")
        on_nix = nixstate()

    with subtest("cranix-installer upgrade"):
        h.succeed(f"{bundle}install upgrade --yes --build-users 4 --systemd-unit-dir /run/systemd/system")
        h.wait_for_unit("nix-daemon.socket")
        alice("nix --version | grep -q cranix")
        up = nixstate()
        # The default profile has one generation more: cranix.
        # Every generation is kept; the default profile has one more, cranix.
        missing = set(on_nix[0].splitlines()) - set(up[0].splitlines())
        assert not missing, f"upgrade lost generations: {missing}"
        assert "default-2-link" in up[0], up[0]
        same((up[0], *on_nix[1:]), up, "upgrade")
        garbage = build("garbage-cranix")
        fresh = build("fresh-cranix", "/home/alice/result-cranix")
        exe = h.succeed("readlink /proc/$(systemctl show -P MainPID nix-daemon.service)/exe")
        assert "cranix" in exe, exe
        check_build_user(h, alice("nix-build ${whoami} --argstr tag after-upgrade --no-out-link").strip().splitlines()[-1])
        h.succeed(f"{env} && nix-collect-garbage")
        h.fail(f"test -e {garbage}")
        for p in (g1, g2, kept, indirect, fresh):
            h.succeed(f"test -e {p}")
        alice(f"nix-env -p {profile} --rollback")
        assert h.succeed(f"readlink -f {profile}").strip() == g1
        alice(f"nix-env -p {profile} --switch-generation 2")
        h.succeed(f"{env} && cranix store verify --check-contents --no-trust")
        on_cranix = nixstate()

    with subtest("uninstall goes back to Nix"):
        h.succeed(f"{bundle}install uninstall --yes")
        h.wait_for_unit("nix-daemon.socket")
        alice("nix --version | grep -v cranix | grep -qF ${referenceNix.version}")
        back = nixstate()
        assert not (on_cranix[3] - back[3]), "uninstall lost valid paths"
        assert back[1] == on_cranix[1] and back[2] == on_cranix[2], "uninstall changed roots or schema"
        assert h.succeed("readlink -f /nix/var/nix/profiles/default").strip() == "${referenceNix}"
        h.succeed(f"{env} && nix-store -q --hash {fresh}")
        garbage = build("garbage-nix")
        alice("nix-build ${drv} --argstr tag fresh-nix -o /home/alice/result-nix")
        exe = h.succeed("readlink /proc/$(systemctl show -P MainPID nix-daemon.service)/exe")
        assert "cranix" not in exe, exe
        h.succeed(f"{env} && nix-collect-garbage")
        h.fail(f"test -e {garbage}")
        for p in (g1, g2, kept, indirect, fresh):
            h.succeed(f"test -e {p}")
        h.succeed(f"{env} && nix-store --verify --check-contents")

    with subtest("Nix to cranix ${release}, to this version and back to Nix"):
        up = "install upgrade --yes --build-users 4 --systemd-unit-dir /run/systemd/system"
        h.succeed(f"{released}{up}")
        released_target = h.succeed("readlink -f /nix/var/nix/profiles/default").strip()
        on_release = build("on-release", "/home/alice/result-release")
        h.succeed(f"{bundle}{up}")
        build("on-this-version")
        exe = h.succeed("readlink /proc/$(systemctl show -P MainPID nix-daemon.service)/exe").strip()
        target = h.succeed("readlink -f /nix/var/nix/profiles/default").strip()
        assert target != released_target and "cranix" in target, target
        assert exe.startswith(target), f"{exe} is not of {target}"
        h.succeed(f"{env} && nix-collect-garbage")
        h.succeed(f"{bundle}install uninstall --yes")
        h.wait_for_unit("nix-daemon.socket")
        alice("nix --version | grep -v cranix | grep -qF ${referenceNix.version}")
        assert h.succeed("readlink -f /nix/var/nix/profiles/default").strip() == "${referenceNix}"
        h.succeed(f"{env} && nix-collect-garbage && nix-store --verify --check-contents")
        for p in (g1, g2, kept_nix, indirect, fresh, on_release):
            h.succeed(f"test -e {p}")
  '';
}
