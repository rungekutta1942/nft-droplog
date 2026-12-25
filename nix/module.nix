{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.nft-droplog;
  toml = pkgs.formats.toml { };
  unchecked = toml.generate "nft-droplog.toml" cfg.settings;

  # A mistake in the settings fails the build, not the service.
  configFile = pkgs.runCommand "nft-droplog.toml" { } ''
    ${lib.getExe cfg.package} check -config ${unchecked}
    cp ${unchecked} $out
  '';
in
{
  options.services.nft-droplog = {
    enable = lib.mkEnableOption "recording of packets that nftables logs to NFLOG";
    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalMD "the package of this repository";
      description = "The nft-droplog package.";
    };
    settings = lib.mkOption {
      inherit (toml) type;
      default = { };
      example.groups = [ 100 ];
      description = "The configuration file; see example.toml.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.etc."nft-droplog.toml".source = configFile;
    environment.systemPackages = [ cfg.package ];
    systemd.packages = [ cfg.package ];
    systemd.services.nft-droplog = {
      wantedBy = [ "multi-user.target" ];
      restartTriggers = [ configFile ];
    };
  };
}
