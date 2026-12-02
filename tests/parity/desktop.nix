# A typical desktop: GNOME on Wayland, PipeWire, NetworkManager, printing.
{ pkgs, ... }:
{
  boot.loader.systemd-boot.enable = true;
  fileSystems."/" = {
    device = "/dev/disk/by-label/nixos";
    fsType = "ext4";
  };
  fileSystems."/boot" = {
    device = "/dev/disk/by-label/boot";
    fsType = "vfat";
  };
  networking.hostName = "desktop";
  networking.networkmanager.enable = true;
  services.displayManager.gdm.enable = true;
  services.desktopManager.gnome.enable = true;
  services.pipewire = {
    enable = true;
    pulse.enable = true;
  };
  services.printing.enable = true;
  hardware.bluetooth.enable = true;
  users.users.alice = {
    isNormalUser = true;
    extraGroups = [
      "wheel"
      "networkmanager"
    ];
  };
  environment.systemPackages = with pkgs; [
    firefox
    git
    vim
  ];
  programs.zsh.enable = true;
  system.stateVersion = "26.05";
}
