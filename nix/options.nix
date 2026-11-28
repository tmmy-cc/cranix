# Options shared by the NixOS and nix-darwin modules.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.cranix;

  renderValue =
    v:
    if lib.isBool v then
      lib.boolToString v
    else if lib.isList v then
      lib.concatMapStringsSep " " toString v
    else
      toString v;
in
{
  options.services.cranix = {
    enable = lib.mkEnableOption "cranix as the system's Nix (nix.package and the daemon)";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = ''
        The cranix package. `nix.package` is set to its `nix` attribute,
        which carries the Nix version cranix speaks, as the Nix modules
        choose nix.conf syntax by that version.
      '';
    };

    settings = lib.mkOption {
      type =
        with lib.types;
        attrsOf (oneOf [
          bool
          int
          str
          (listOf str)
        ]);
      default = { };
      example = {
        upload-to = "s3://example-cache?region=eu-central-1";
        upload-required = false;
      };
      description = ''
        Settings only cranix knows, such as `upload-to`, written to
        /etc/nix/cranix.conf and included from nix.conf with `!include`,
        so Nix itself never reads them when the system switches back.
        Settings Nix also knows belong in `nix.settings`.
      '';
    };

    configFile = lib.mkOption {
      type = lib.types.package;
      internal = true;
      readOnly = true;
      default = pkgs.writeText "cranix.conf" (
        lib.concatStrings (lib.mapAttrsToList (n: v: "${n} = ${renderValue v}\n") cfg.settings)
      );
    };
  };

  config = lib.mkIf cfg.enable {
    nix.package = cfg.package.nix;
    nix.extraOptions = "!include cranix.conf";
    environment.etc."nix/cranix.conf".source = cfg.configFile;

    assertions = [
      {
        assertion =
          config.nix.gc.automatic
          -> !lib.any (w: w == "-d" || lib.hasPrefix "--delete-old" w) (
            lib.splitString " " config.nix.gc.options
          );
        message = "services.cranix: nix.gc.options cannot delete old generations; cranix's nix-collect-garbage has no -d or --delete-older-than.";
      }
      {
        assertion = !config.nix.optimise.automatic;
        message = "services.cranix: nix.optimise.automatic must be off; cranix has no 'nix-store --optimise'.";
      }
    ];
  };
}
