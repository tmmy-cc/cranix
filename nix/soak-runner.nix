# A NixOS machine as the self-hosted runner of the fleet soak
# (.github/workflows/soak-fleet.yml): a repository runner labelled
# self-hosted, linux, x64, kvm whose Nix builds NixOS VM tests with KVM.
# The registration token stays a secret of the machine, out of the store.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.cranix.soakRunner;
in
{
  options.cranix.soakRunner = {
    enable = lib.mkEnableOption "the self-hosted KVM runner of the cranix fleet soak";

    url = lib.mkOption {
      type = lib.types.str;
      default = "https://github.com/tmmy-cc/cranix";
      description = "The repository the runner registers with.";
    };

    tokenFile = lib.mkOption {
      type = lib.types.path;
      example = "/run/secrets/cranix-runner-token";
      description = ''
        A file holding a runner registration token, or a fine-grained
        personal access token with the Administration (write) permission
        on the repository. It is read at registration and stays out of
        the store.
      '';
    };

    name = lib.mkOption {
      type = lib.types.str;
      default = "${config.networking.hostName}-kvm";
      defaultText = lib.literalExpression ''"''${config.networking.hostName}-kvm"'';
      description = "The name of the runner on GitHub.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = pkgs.stdenv.hostPlatform.system == "x86_64-linux";
        message = "the fleet soak runs on x86_64-linux runners only";
      }
    ];

    # The soak builds NixOS VM tests, which need these features and KVM.
    nix.settings = {
      system-features = [
        "nixos-test"
        "kvm"
        "benchmark"
        "big-parallel"
      ];
      experimental-features = [
        "nix-command"
        "flakes"
      ];
      trusted-users = [ "github-runner" ];
    };

    # A fixed user, so that it can be trusted by the daemon and use /dev/kvm.
    users.users.github-runner = {
      isSystemUser = true;
      group = "github-runner";
      extraGroups = [ "kvm" ];
    };
    users.groups.github-runner = { };

    services.github-runners.cranix-soak = {
      enable = true;
      inherit (cfg) url tokenFile name;
      user = "github-runner";
      group = "github-runner";
      replace = true;
      # The runner labels itself self-hosted, Linux and X64; labels are
      # matched without regard to case.
      extraLabels = [ "kvm" ];
      extraPackages = [
        config.nix.package
        pkgs.git
      ];
    };
  };
}
