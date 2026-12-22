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
    # The daemon's build directories, counted by the test: none of their
    # parents may be world-writable, so not below /var/tmp.
    systemd.services.nix-daemon.environment.NIX_CONFIG = "build-dir = /var/lib/soak-build";
    systemd.tmpfiles.rules = [
      "d /var/lib/soak-build 0755 root root -"
      "d /var/cache/soak 0755 root root -"
    ];
    virtualisation.writableStore = true;
    # The default 1 GiB disk holds /tmp, the build directories, the file
    # cache and the journal; a nightly run filled it in under half an hour.
    # The store overlay goes on the disk too, not into the 2 GiB of RAM.
    virtualisation.diskSize = 8192;
    virtualisation.writableStoreUseTmpfs = false;
    virtualisation.memorySize = 2048;
    virtualisation.cores = 2;
    environment.systemPackages = [ pkgs.cranix ];
  };

  testScript = ''
    machine.wait_for_unit("sockets.target")
    machine.succeed("nix --version | grep -q cranix")
    status, out = machine.execute(
        "SOAK_SYSTEM=1 SOAK_CACHE=/var/cache/soak SOAK_BUILD_DIR=/var/lib/soak-build"
        " SOAK_CLIENTS=${toString clients} SOAK_REPORT=/tmp/soak CRANIX=${pkgs.cranix}/bin/cranix"
        " sh ${../tests/soak.sh} ${toString seconds} 2>&1",
        timeout=${toString seconds} + 1800,
    )
    print(out[-6000:])
    # A failed build keeps no result, so the build log must say why.
    print(machine.execute(
        "df -h; du -xsh /tmp /var/tmp /var/cache /var/log /nix/.rw-store 2>&1;"
        " for f in summary.txt failures.txt trend.txt; do"
        " [ -f /tmp/soak/$f ] && { echo \"== $f\"; tail -c 4000 /tmp/soak/$f; }; done;"
        " [ -f /tmp/soak/verify.txt ] && { echo '== verify.txt'; tail -c 12000 /tmp/soak/verify.txt; };"
        " [ -f /tmp/soak/verify-db.txt ] && { echo '== verify-db.txt'; tail -c 12000 /tmp/soak/verify-db.txt; };"
        " [ -f /tmp/soak/failures.txt ] && { echo '== failures.txt'; tail -c 4000 /tmp/soak/failures.txt; };"
        " echo '== disk.csv'; tail -5 /tmp/soak/disk.csv 2>&1"
    )[1])
    machine.copy_from_machine("/tmp/soak", "soak")
    assert status == 0, "the soak test failed"
  '';
}
