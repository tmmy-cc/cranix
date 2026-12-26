# A small NixOS system to describe with `cranix sbom` and to scan with
# `cranix vuln-scan`. It has its own lock file, so the nixos-26.11 input
# can move without touching the flake.lock of cranix itself; the workflow
# .github/workflows/example-sbom.yml updates it every week.
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { nixpkgs, ... }:
    {
      nixosConfigurations.example = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          (
            { pkgs, ... }:
            {
              system.stateVersion = "26.11";
              boot.loader.grub.enable = false;
              fileSystems."/" = {
                device = "/dev/disk/by-label/nixos";
                fsType = "ext4";
              };
              networking.hostName = "example";
              services.openssh.enable = true;
              environment.systemPackages = with pkgs; [
                curl
                git
                jq
              ];
            }
          )
        ];
      };
    };
}
