# The NixOS tests of nixpkgs and of Nix 2.24 that exercise Nix itself, run
# with cranix as `nix.package`. Each test is imported unchanged; a default
# module on every node sets cranix as the system's Nix.
#
# nixpkgs 26.05 has no remote-builder or GC tests of its own: the
# remote-builder tests come from Nix 2.24's tests/nixos, and GC is covered
# by nix-upgrade (nix-collect-garbage of the old Nix against cranix's
# daemon) and by our own VM test (./vm-test.nix).
#
# They are legacyPackages.x86_64-linux.nixosTests, not checks: several
# test scripts refer to derivations or builtins.toFile paths, which
# `nix flake check --no-build` cannot evaluate before they are built.
{ pkgs }:

let
  inherit (pkgs) lib;
  # Nix's source at the release cranix follows, for its NixOS tests.
  nixSrc = pkgs.fetchFromGitHub {
    owner = "NixOS";
    repo = "nix";
    rev = "2.24.10";
    hash = "sha256-XdeVy1/d6DEIYb3nOA6JIYF4fwMKNxtwJMgT3pHi+ko=";
  };
  cranixNix = pkgs.cranix.nix;
  tests = pkgs.path + "/nixos/tests";

  useCranix = {
    nix.package = lib.mkForce cranixNix;
  };

  # A test module from nixpkgs, or from Nix's tests/nixos, run with cranix.
  run =
    module:
    pkgs.testers.runNixOSTest {
      imports = [ module ];
      defaults = useCranix;
      # Nix's own tests take nixpkgs as a module argument.
      _module.args.nixpkgs = pkgs.path;
    };
in
{
  # The daemon: fetching through a firewall that only allows the daemon's
  # uid, and a daemon running as an unprivileged user.
  nixpkgs-nix-daemon-firewall = run (tests + "/nix-daemon-firewall.nix");
  nixpkgs-nix-daemon-unprivileged = run (tests + "/nix-daemon-unprivileged.nix");

  # Small checks of the store and its database (path-info, nix-store -qR).
  nixpkgs-nix-misc =
    (import (tests + "/nix/misc.nix") { inherit pkgs; }).default.test.passthru.override
      {
        nixPackage = cranixNix;
      };

  # Upgrading the system's Nix to cranix with `nix upgrade-nix` and
  # switch-to-configuration, building through cranix's daemon with the old
  # client, and collecting garbage with the old Nix.
  nixpkgs-nix-upgrade = import (tests + "/nix/upgrade.nix") {
    inherit pkgs;
    inherit (pkgs.stdenv.hostPlatform) system;
    nixVersions = {
      inherit (pkgs.nixVersions) stable;
      latest = cranixNix;
    };
  };

  # Substituters: nix-serve, nix-serve over ssh, harmonia and a file://
  # cache that cranix writes with `nix copy`.
  nixpkgs-nix-serve = run (tests + "/nix-serve.nix");
  nixpkgs-nix-serve-ssh = run (tests + "/nix-serve-ssh.nix");
  nixpkgs-harmonia = run (tests + "/harmonia.nix");
  # Both check nix-build's "this path will be fetched" summary.
  nixpkgs-binary-cache = run {
    imports = [ (tests + "/binary-cache.nix") ];
    _module.args.compression = "zstd";
  };
  nixpkgs-binary-cache-xz = run {
    imports = [ (tests + "/binary-cache.nix") ];
    _module.args.compression = "xz";
  };

  # nixos-rebuild: switch, test and boot into specialisations, switch to a
  # store path, and deploy to another host over ssh with rollback.
  nixpkgs-nixos-rebuild-specialisations = run (tests + "/nixos-rebuild-specialisations.nix");
  nixpkgs-nixos-rebuild-store-path = run (tests + "/nixos-rebuild-store-path.nix");
  # Its deployments send their output to /dev/console, which the test log
  # does not show: to stdout instead, which the driver prints on failure.
  # The deployed configuration imports the test's network settings, whose
  # networking.primaryIPAddress is declared by guest-networking-options.nix
  # (part of nixos-test-base.nix): nixpkgs 26.05's test leaves it out, and
  # the first deployment fails to evaluate with Nix too.
  nixpkgs-nixos-rebuild-target-host =
    let
      nixos = "${pkgs.path}/nixos";
      testInstrumentation = ''(modulesPath + "/testing/test-instrumentation.nix")'';
      guestNetworking = ''(modulesPath + "/virtualisation/guest-networking-options.nix")'';
    in
    run (
      builtins.toFile "nixos-rebuild-target-host.nix" (
        builtins.replaceStrings
          [
            "&>/dev/console"
            "./ssh-keys.nix"
            "./common/"
            "../modules/"
            testInstrumentation
          ]
          [
            "2>&1"
            "${nixos}/tests/ssh-keys.nix"
            "${nixos}/tests/common/"
            "${nixos}/modules/"
            "${testInstrumentation} ${guestNetworking}"
          ]
          (builtins.readFile (tests + "/nixos-rebuild-target-host.nix"))
      )
    );

  # Remote builders, from Nix 2.24: the legacy ssh:// and the ssh-ng://
  # protocols, and nix-copy-closure.
  # Documented gap: fails in PR CI (issue #37, PR #60) and the cause is not
  # yet found; it runs nightly until it passes.
  # Its nix-build sends stderr to the file build-output in the VM; the
  # replacement prints that file to the test log when nix-build fails.
  nix-remote-builds = run (
    builtins.toFile "remote-builds.nix" (
      builtins.replaceStrings
        [ "2> build-output\"," ]
        [ "2> build-output || { cat build-output >&2; exit 1; }\"," ]
        (builtins.readFile (nixSrc + "/tests/nixos/remote-builds.nix"))
    )
  );
  nix-remote-builds-ssh-ng = run (nixSrc + "/tests/nixos/remote-builds-ssh-ng.nix");
  # With nixpkgs 26.05's systemd /root/.ssh exists at boot, which Nix
  # 2.24's test predates: its `mkdir -m 700 /root/.ssh` fails with Nix too.
  nix-copy-closure = run (
    builtins.toFile "nix-copy-closure.nix" (
      builtins.replaceStrings [ "mkdir -m 700 /root/.ssh" ] [ "mkdir -p -m 700 /root/.ssh" ] (
        builtins.readFile (nixSrc + "/tests/nixos/nix-copy-closure.nix")
      )
    )
  );
}
