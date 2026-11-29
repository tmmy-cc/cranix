{ config, lib, ... }:

{
  imports = [ ./options.nix ];

  config = lib.mkIf config.services.cranix.enable {
    # Channels need nix-channel and profiles, which cranix does not have.
    nix.channel.enable = lib.mkDefault false;
    # `use-cgroups` makes a cgroup per build below the daemon's.
    systemd.services.nix-daemon.serviceConfig.Delegate = lib.mkDefault "yes";
  };
}
