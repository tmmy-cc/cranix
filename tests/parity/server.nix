# A typical server: SSH, nginx with ACME, PostgreSQL, a firewall, fail2ban.
{ pkgs, ... }:
{
  boot.loader.grub = {
    enable = true;
    device = "/dev/sda";
  };
  fileSystems."/" = {
    device = "/dev/sda1";
    fsType = "ext4";
  };
  networking.hostName = "server";
  networking.firewall.allowedTCPPorts = [
    22
    80
    443
  ];
  services.openssh = {
    enable = true;
    settings.PasswordAuthentication = false;
  };
  services.fail2ban.enable = true;
  services.nginx = {
    enable = true;
    recommendedTlsSettings = true;
    virtualHosts."example.org" = {
      enableACME = true;
      forceSSL = true;
      root = "/var/www";
    };
  };
  security.acme = {
    acceptTerms = true;
    defaults.email = "admin@example.org";
  };
  services.postgresql = {
    enable = true;
    ensureDatabases = [ "app" ];
  };
  virtualisation.podman.enable = true;
  environment.systemPackages = with pkgs; [
    htop
    tmux
  ];
  system.stateVersion = "26.05";
}
