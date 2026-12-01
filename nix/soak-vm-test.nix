# The soak test (tests/soak.sh) on NixOS with cranix as the system's Nix:
# for `seconds`, concurrent clients build, switch profiles, substitute from
# a file:// cache and collect garbage through the system daemon, which is
# watched for RSS and fd growth, stuck locks, leftover temporary roots and
# build directories, ending with `store verify --check-contents`. CI runs
# it for a few minutes; the nightly workflow for longer.
{
  pkgs,
  nixosModule,
  seconds ? 180,
  clients ? 4,
}:

pkgs.testers.runNixOSTest {
  name = "cranix-soak";

  # The driver's one-hour default would cut a nightly soak short; leave
  # room for the boot, the final verify and the script's own timeout.
  globalTimeout = seconds + 3600;
  meta.timeout = seconds + 3600;

  nodes.machine = {
    imports = [ nixosModule ];
    services.cranix.enable = true;
    nix.settings = {
      substituters = pkgs.lib.mkForce [ "file:///var/cache/soak" ];
      require-sigs = false;
    };
    # The daemon's build directories, counted by the test.
    systemd.services.nix-daemon.environment.TMPDIR = "/var/tmp/soak-build";
    systemd.tmpfiles.rules = [
      "d /var/tmp/soak-build 0755 root root -"
      "d /var/cache/soak 0755 root root -"
    ];
    virtualisation.writableStore = true;
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    environment.systemPackages = [ pkgs.cranix ];
  };

  testScript = ''
    machine.wait_for_unit("sockets.target")
    machine.succeed("nix --version | grep -q cranix")
    status, out = machine.execute(
        "SOAK_SYSTEM=1 SOAK_CACHE=/var/cache/soak SOAK_BUILD_DIR=/var/tmp/soak-build"
        " SOAK_CLIENTS=${toString clients} SOAK_REPORT=/tmp/soak CRANIX=${pkgs.cranix}/bin/cranix"
        " sh ${../tests/soak.sh} ${toString seconds} 2>&1",
        timeout=${toString seconds} + 1800,
    )
    print(out[-6000:])
    machine.copy_from_machine("/tmp/soak", "soak")
    assert status == 0, "the soak test failed"
  '';
}
