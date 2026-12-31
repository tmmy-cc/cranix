# Installs and runs a NixOS system in a VM with cranix as its only Nix.
#
# The installer test of nixpkgs does the installation: nixos-install builds the
# system in the store on an empty disk, twice, the VM boots from the disk, checks
# the store, installs packages as root and as a user, and rebuilds the system.
# After that this file switches to another generation, reboots into it, rolls
# back, and collects garbage. Without network, whatever the store of the
# installer does not have must be built, so the installer has the build inputs of
# one package that is not in its store.
{ pkgs }:

let
  inherit (pkgs) lib;

  # The files that nix/package.nix builds cranix from. The installed system
  # evaluates the package itself and must get the same one.
  source = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../tests
      ./package.nix
    ];
  };

  fromSource = pkgs.hello.overrideAttrs {
    name = "hello-from-source";
    doCheck = false;
    doInstallCheck = false;
  };

  # Without its context, or the package would be in the closure of the test.
  fromSourcePath = builtins.unsafeDiscardStringContext fromSource.outPath;

  installer =
    (import (pkgs.path + "/nixos/tests/installer.nix") {
      inherit pkgs;
      inherit (pkgs.stdenv.hostPlatform) system;
      systemdStage1 = true;
    }).simple;

  simple = installer.passthru.override {
    selectNixPackage = _: pkgs.cranix.nix;

    extraInstallerConfig.system.extraDependencies = [ fromSource.inputDerivation ];

    extraConfig = ''
      nixpkgs.overlays = [ (final: _: { cranix = final.callPackage ./cranix/nix/package.nix { }; }) ];
      nix.package = pkgs.cranix.nix;
      environment.systemPackages = [
        (pkgs.hello.overrideAttrs {
          name = "hello-from-source";
          doCheck = false;
          doInstallCheck = false;
        })
      ];
      environment.etc.generation.text = "first";
    '';

    createPartitions = ''
      installer.succeed(
          "flock /dev/vda parted --script /dev/vda -- mklabel msdos"
          + " mkpart primary linux-swap 1M 1024M"
          + " mkpart primary ext2 1024M -1s",
          "udevadm settle",
          "mkswap /dev/vda1 -L swap",
          "swapon -L swap",
          "mkfs.ext3 -L nixos /dev/vda2",
          "mount LABEL=nixos /mnt",
          "mkdir -p /mnt/etc/nixos",
      )
      installer.copy_from_host("${source}", "/mnt/etc/nixos/cranix")
      installer.fail("nix-store --check-validity ${fromSourcePath}")
    '';
  };

  afterwards = ''


    def boot(generation):
        target.start()
        target.wait_for_unit("multi-user.target")
        t.assertEqual(target.succeed("cat /etc/generation"), generation)
        t.assertEqual(system(), target.succeed("readlink -f /run/booted-system").strip())


    def system():
        return target.succeed("readlink -f /nix/var/nix/profiles/system").strip()


    def verify():
        target.succeed("nix-store --verify --check-contents >&2")


    boot("first")

    with subtest("cranix is the only Nix, and built the system"):
        t.assertIn("cranix", target.succeed("nix --version"))
        nixes = target.succeed(
            "nix-store -qR /run/current-system | grep -E -- '-nix-[0-9.]+$'"
        ).split()
        t.assertEqual(nixes, ["${pkgs.cranix.nix}"])
        for path in ["/run/current-system", "$(type -P hello)"]:
            target.succeed(
                f"nix-store -q --deriver $(readlink -f {path}) | grep '\\.drv$'",
                f"nix --extra-experimental-features nix-command path-info --json $(readlink -f {path})"
                + " | grep '\"ultimate\": *true'",
            )
        target.succeed("test $(readlink -f $(type -P hello)) = ${fromSourcePath}/bin/hello", "hello")

    first = system()

    with subtest("Switch to another generation and boot it"):
        target.succeed(
            "sed -i 's/generation.text = \"first\"/generation.text = \"second\"/' /etc/nixos/configuration.nix",
            "nixos-rebuild switch >&2",
        )
        second = system()
        t.assertNotEqual(first, second)
        t.assertEqual(target.succeed("cat /etc/generation"), "second")
        target.shutdown()
        boot("second")

    with subtest("Roll back and boot the generation before"):
        target.succeed("nixos-rebuild switch --rollback >&2")
        t.assertEqual(system(), first)
        t.assertEqual(target.succeed("cat /etc/generation"), "first")
        target.shutdown()
        boot("first")

    with subtest("Collect garbage and boot what is left"):
        target.succeed("nix-collect-garbage -d >&2")
        target.fail(f"test -e {second}")
        target.succeed(f"test -e {first}")
        verify()
        target.succeed("/run/current-system/bin/switch-to-configuration boot >&2")
        target.shutdown()
        boot("first")
        target.succeed("hello")
        t.assertEqual("", target.succeed("systemctl --failed --no-legend --plain"))

    with subtest("Build with the collected store"):
        target.succeed(
            "nix-build --no-out-link -E 'derivation {"
            + ' name = "after"; builder = "/bin/sh"; args = [ "-c" "echo built > $out" ];'
            + " system = builtins.currentSystem; }' >&2"
        )
        verify()
    target.shutdown()
  '';
in
simple.extend {
  modules = [
    (
      { ... }:
      {
        name = lib.mkForce "nixos-install";
        testScript = lib.mkForce (simple.config.testScript + afterwards);
      }
    )
  ];
}
