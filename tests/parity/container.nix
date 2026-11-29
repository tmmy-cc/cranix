# A minimal container (systemd-nspawn or LXC): no boot loader, no kernel.
{ modulesPath, ... }:
{
  boot.isContainer = true;
  imports = [ (modulesPath + "/profiles/minimal.nix") ];
  networking.hostName = "container";
  networking.useDHCP = false;
  services.openssh.enable = true;
  services.redis.servers.cache.enable = true;
  system.stateVersion = "26.05";
}
