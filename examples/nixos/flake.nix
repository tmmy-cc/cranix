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
            {
              config,
              modulesPath,
              pkgs,
              ...
            }:
            {
              imports = [ "${modulesPath}/image/repart.nix" ];
              system.stateVersion = "26.11";
              boot.loader.grub.enable = false;
              # `config.system.build.image` is a disk with this system: a
              # unified kernel image, which the firmware starts, and the
              # root with the store.
              image.repart = {
                enable = true;
                name = "example";
                partitions = {
                  esp = {
                    contents."/EFI/BOOT/BOOTX64.EFI".source =
                      "${config.system.build.uki}/${config.system.boot.loader.ukiFile}";
                    repartConfig = {
                      Type = "esp";
                      Format = "vfat";
                      SizeMinBytes = "200M";
                    };
                  };
                  root = {
                    storePaths = [ config.system.build.toplevel ];
                    repartConfig = {
                      Type = "root";
                      Format = "ext4";
                      Label = "nixos";
                      Minimize = "guess";
                    };
                  };
                };
              };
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
