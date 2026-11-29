# Boots NixOS with cranix as its Nix, builds a derivation as an
# unprivileged user through the daemon, substitutes from a local cache and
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

    with subtest("unsupported commands say so"):
        machine.succeed("nix-store --optimise 2>&1 | grep -q 'not implemented'")
  '';
}
