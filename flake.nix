{
  description = "cranix, a reimplementation of Nix in Rust";

  inputs = {
    # 26.05 is the last release with all four systems.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    # Only for the checks: the home-manager modules of the home-manager
    # VM test, as source so that evaluating them builds nothing.
    home-manager = {
      url = "github:nix-community/home-manager/release-26.05";
      flake = false;
    };
    # Only for tests/darwin-switch.sh: the nix-darwin it switches a
    # configuration with on a macOS runner, pinned by flake.lock.
    nix-darwin = {
      url = "github:nix-darwin/nix-darwin/nix-darwin-26.05";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
      ...
    }:
    let
      inherit (nixpkgs) lib;

      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];

      forAllSystems =
        f:
        lib.genAttrs systems (
          system:
          f (
            import nixpkgs {
              inherit system;
              overlays = [ self.overlays.default ];
            }
          )
        );

    in
    {
      overlays.default = final: _prev: {
        cranix = final.callPackage ./nix/package.nix { };
      };

      packages = forAllSystems (pkgs: {
        inherit (pkgs) cranix;
        # For `nix.package`: cranix under the Nix version it speaks.
        default = pkgs.cranix.nix;
        # cranix made some percent faster with the profile of a few
        # evaluations, for which it is built twice.
        cranix-profiled = pkgs.cranix.override { profiled = true; };
        # The closure, its registration and an install script, as a
        # directory and a .tar.xz, for machines without Nix.
        installer-bundle = pkgs.callPackage ./nix/installer-bundle.nix { };
      });

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = lib.getExe pkgs.cranix;
          meta.description = pkgs.cranix.meta.description;
        };
        # `nix run .#installer -- upgrade` switches a Nix install to cranix.
        installer = {
          type = "app";
          program = "${pkgs.cranix}/bin/cranix-installer";
          meta.description = "Install, upgrade to or uninstall cranix as the system's Nix";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ pkgs.cranix ];
          packages = with pkgs; [
            clippy
            rustfmt
            rust-analyzer
            unzip
            zip
            python3
            git
            mandoc
            nix
            cargo-llvm-cov
            zstd
            # For the direnv branch of tests/dropin.sh.
            direnv
            nix-direnv
          ];
          NIX_DIRENV_RC = "${pkgs.nix-direnv}/share/nix-direnv/direnvrc";
          # cargo-llvm-cov needs the LLVM tools of the LLVM rustc was built with.
          LLVM_COV = "${pkgs.rustc.llvm}/bin/llvm-cov";
          LLVM_PROFDATA = "${pkgs.rustc.llvm}/bin/llvm-profdata";
        };
      });

      nixosModules.default = ./nix/nixos-module.nix;
      # The self-hosted KVM runner of the fleet soak; see docs/nixos.md.
      nixosModules.soak-runner = ./nix/soak-runner.nix;
      darwinModules.default = ./nix/darwin-module.nix;

      checks = forAllSystems (
        pkgs:
        import ./nix/checks.nix {
          inherit pkgs self home-manager;
          # The Nix the differential tests compare against, at the version
          # tests/reference-nix-version names.
          referenceNix =
            let
              nix = pkgs.nixVersions.nix_2_35;
              want = lib.fileContents ./tests/reference-nix-version;
            in
            assert lib.assertMsg (nix.version == want) "reference Nix is ${nix.version}, not ${want}";
            nix;
        }
      );

      # The NixOS tests of nixpkgs and Nix that exercise Nix, with cranix
      # as nix.package; all but nix-upgrade are also checks.
      legacyPackages.x86_64-linux.nixosTests = import ./nix/nixpkgs-tests.nix {
        pkgs = import nixpkgs {
          system = "x86_64-linux";
          overlays = [ self.overlays.default ];
        };
      };

      formatter = forAllSystems (pkgs: pkgs.nixfmt);
    };
}
