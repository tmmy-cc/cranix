# The flake's checks: the package, the unit tests, the offline differential
# tests against Nix, the modules and, on Linux, the NixOS VM tests.
{
  pkgs,
  self,
  referenceNix,
  # The home-manager source, for its VM test.
  home-manager,
}:

let
  inherit (pkgs) lib cranix;

  # Nix's language tests, at the revision tests/langtest.py pins.
  nixLangTests = pkgs.fetchFromGitHub {
    owner = "NixOS";
    repo = "nix";
    rev = lib.fileContents ../tests/reference-nix-version;
    hash = "sha256-9Rv764+TAhZ0mNbjkReNOBHraHHNuMgqILvPi4HHS2c=";
  };

  offline =
    name: script:
    pkgs.runCommand "cranix-${name}"
      {
        nativeBuildInputs = [
          pkgs.python3
          referenceNix
          pkgs.git
        ];
        src = cranix.src;
        CRANIX = lib.getExe cranix;
      }
      ''
        export HOME=$TMPDIR/home XDG_CACHE_HOME=$TMPDIR/cache NIX_CONF_DIR=$TMPDIR/etc
        export NIX_REMOTE="local?root=$TMPDIR/nix"
        mkdir -p $HOME $NIX_CONF_DIR
        cp -r $src src && chmod -R u+w src && cd src
        ${script}
        touch $out
      '';

  evalNixos = import (pkgs.path + "/nixos/lib/eval-config.nix");
in
{
  inherit cranix;
  default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;

  # The version strings have one source (NIX_VERSION in
  # crates/cranix-core/src/version.rs); these are the copies that the
  # source cannot reach: the name of the package, and the reference Nix
  # the differential tests compare against.
  nix-version = pkgs.runCommand "cranix-nix-version" { } ''
    test "${cranix.nixVersion}" = "${lib.fileContents ../tests/reference-nix-version}"
    touch $out
  '';

  unit-tests = cranix.overrideAttrs (old: {
    pname = "cranix-unit-tests";
    doCheck = true;
    # The integration tests (crates/*/tests) run builders that use host
    # tools such as /bin/mkdir and /bin/date, which Nix's Linux sandbox
    # lacks; on Linux they run through cargo test and tests/sandbox-linux.sh.
    cargoTestFlags = [
      "--workspace"
    ]
    ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [
      "--lib"
      "--bins"
    ];
    # The macOS sandbox cannot be entered from inside Nix's own, so the
    # sandbox tests run outside Nix there (cargo test).
    checkFlags = map (t: "--skip=${t}") (
      lib.optionals pkgs.stdenv.hostPlatform.isDarwin [
        "outputs_that_are_not_wanted_are_not_built_in_a_sandbox"
        "sandbox_isolates_builds"
        "no_chroot_needs_relaxed_mode"
        "build_nix_in_sandbox"
        "daemon_builds_use_its_sandbox_setting"
        "max_silent_time_kills_the_build"
        "timeout_kills_the_build"
      ]
    );
    nativeCheckInputs = [
      referenceNix
      pkgs.curl
      pkgs.git
      pkgs.gnutar
      pkgs.gzip
      pkgs.unzip
      pkgs.xz
    ];
    # The tests keep their stores in $TMPDIR, which is /build in Nix's Linux
    # sandbox and so inside cranix's default sandbox-build-dir.
    preCheck =
      lib.optionalString pkgs.stdenv.hostPlatform.isLinux ''
        export TMPDIR=/tmp
      ''
      + ''
        export HOME=$TMPDIR/home XDG_CACHE_HOME=$TMPDIR/cache
        mkdir -p $HOME
      '';
    # Only the test run matters; keep no second copy of the package.
    postInstall = "";
    installPhase = "touch $out";
  });

  difftest = offline "difftest" "python3 tests/difftest.py";

  langtest = offline "langtest" ''
    mkdir -p $TMPDIR/suites
    ln -s ${nixLangTests} $TMPDIR/suites/nix-${nixLangTests.rev}
    python3 tests/langtest.py --dir $TMPDIR/suites --suite nix
  '';

  # The compat names: what works and what fails clearly.
  compat =
    pkgs.runCommand "cranix-compat"
      { nativeBuildInputs = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ]; }
      ''
        export HOME=$TMPDIR CRANIX_STORE=$TMPDIR/store
        nix --version | grep cranix
        test "$(cx --version)" = "$(cranix --version)"
        nix show-config --no-net --option experimental-features nix-command > /dev/null
        nix-instantiate --parse -E '{ a = 1; }'
        ! nix-instantiate --parse -E '{ a = ; }' 2> /dev/null
        test "$(nix-instantiate --eval --strict -E '1 + 2')" = 3
        test "$(nix-instantiate --eval --strict -E builtins.nixVersion)" = '"${cranix.nixVersion}"'
        nix-env -p $TMPDIR/p --list-generations
        nix-collect-garbage --dry-run
        nix-collect-garbage -d
        nix-store --optimise
        test "$(nix --version)" = "nix (cranix, compatible with Nix ${lib.versions.majorMinor cranix.nixVersion}) ${cranix.nixVersion}"
        cat > shell.nix <<'NIX'
        derivation { name = "shell"; system = builtins.currentSystem; builder = "/bin/sh"; GREETING = "hello from shell.nix"; }
        NIX
        # Without it, nix-shell builds the bash of nixpkgs.
        export NIX_BUILD_SHELL=bash
        test "$(nix-shell --run 'echo "$GREETING"')" = 'hello from shell.nix'
        nix-channel --add https://example.invalid/nixpkgs-unstable
        test "$(nix-channel --list)" = 'nixpkgs https://example.invalid/nixpkgs-unstable'
        nix-channel --remove nixpkgs
        test -z "$(nix-channel --list)"
        ! nix-env -p $TMPDIR/profile --set $TMPDIR
        echo 1 > one
        echo 2 > two
        one=$(nix-store --add one)
        nix-env -p $TMPDIR/profile --set $one
        nix-env -p $TMPDIR/profile --set $(nix-store --add two)
        test "$(readlink $TMPDIR/profile)" = profile-2-link
        test "$(readlink $TMPDIR/profile-1-link)" = $one
        touch $out
      '';

  # cranix-installer in a fake root, with the release bundle's closure and
  # registration: install, a second install refused, uninstall leaving the
  # root as it was.
  installer =
    let
      bundle = self.packages.${pkgs.stdenv.hostPlatform.system}.installer-bundle;
    in
    pkgs.runCommand "cranix-installer-fake-root" { } ''
      root=$TMPDIR/root
      mkdir -p $root/etc
      dir=$(echo ${bundle}/cranix-*/)
      opts="--root $root --package ${cranix} --closure $dir --cranix ${cranix}/bin/cranix"
      ${cranix}/bin/cranix-installer install --dry-run $opts > plan
      grep -q 'create build user .*nixbld32' plan
      ${cranix}/bin/cranix-installer install $opts
      ${cranix}/bin/cranix --store "local?root=$root" store path-info ${cranix} > /dev/null
      test "$(readlink $root/nix/var/nix/profiles/default-1-link)" = ${cranix}
      ! ${cranix}/bin/cranix-installer install $opts 2> /dev/null
      ${cranix}/bin/cranix-installer uninstall --root $root
      rm $root/cranix-installer-commands.log
      test "$(cd $root && find . | sort | tr '\n' ' ')" = ". ./etc "
      touch $out
    '';
}
// lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
  installer-vm = import ./installer-vm-test.nix {
    inherit pkgs;
    inherit referenceNix;
    bundle = self.packages.${pkgs.stdenv.hostPlatform.system}.installer-bundle;
  };

  # A real home-manager configuration switched with cranix as Nix.
  nixos-home-manager = import ./home-manager-vm-test.nix {
    inherit pkgs home-manager;
    nixosModule = self.nixosModules.default;
  };

  # The soak test, for a few minutes.
  nixos-soak = import ./soak-vm-test.nix {
    inherit pkgs;
    nixosModule = self.nixosModules.default;
  };

  # The fleet soak, for a few minutes.
  nixos-soak-fleet = import ./soak-fleet-vm-test.nix {
    inherit pkgs;
    nixosModule = self.nixosModules.default;
  };

  # Nix 2.35 to cranix and back with `nixos-rebuild switch`.
  nixos-upgrade = import ./upgrade-vm-test.nix {
    inherit pkgs referenceNix;
    nixosModule = self.nixosModules.default;
  };

  nixos-vm = import ./vm-test.nix {
    inherit pkgs;
    nixosModule = self.nixosModules.default;
  };

  # nix.conf as NixOS writes it passes cranix's own check.
  nixos-config =
    (evalNixos {
      inherit (pkgs.stdenv.hostPlatform) system;
      modules = [
        self.nixosModules.default
        {
          services.cranix.enable = true;
          services.cranix.settings.upload-required = false;
          fileSystems."/" = {
            device = "/dev/null";
            fsType = "ext4";
          };
          boot.loader.grub.enable = false;
          system.stateVersion = lib.trivial.release;
        }
      ];
    }).config.environment.etc."nix/nix.conf".source;
}
// lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
  # The fleet soak runner's unit evaluates, with the labels the workflow
  # asks for and a daemon that builds VM tests.
  soak-runner =
    let
      config =
        (evalNixos {
          system = "x86_64-linux";
          modules = [
            self.nixosModules.default
            self.nixosModules.soak-runner
            {
              services.cranix.enable = true;
              cranix.soakRunner.enable = true;
              cranix.soakRunner.tokenFile = "/run/secrets/runner-token";
              networking.hostName = "soak";
              fileSystems."/" = {
                device = "/dev/null";
                fsType = "ext4";
              };
              boot.loader.grub.enable = false;
              system.stateVersion = lib.trivial.release;
            }
          ];
        }).config;
      runner = config.services.github-runners.cranix-soak;
      unit = config.systemd.services.github-runner-cranix-soak;
    in
    assert lib.elem "kvm" runner.extraLabels;
    assert lib.all (f: lib.elem f config.nix.settings.system-features) [
      "kvm"
      "nixos-test"
    ];
    assert lib.elem "kvm" config.users.users.github-runner.extraGroups;
    assert lib.all (a: a.assertion) config.assertions;
    pkgs.writeText "cranix-soak-runner" unit.serviceConfig.ExecStart;
}
