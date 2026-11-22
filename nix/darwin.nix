# nix-darwin: the daemon as root, which macOS needs for the tun device and for sessions
# as other local users. For access only, the home-manager agent is enough.
self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.starmole;
  toml = pkgs.formats.toml { };
  starmole = lib.getExe cfg.package;
in
{
  options.services.starmole = {
    enable = lib.mkEnableOption "the starmole daemon, as root";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "starmole.packages.\${system}.default";
      description = "The starmole package.";
    };

    settings = lib.mkOption {
      type = lib.types.nullOr toml.type;
      default = null;
      description = ''
        /etc/starmole/config.toml, generated and read-only. Set `network.id` and
        `network.issuer` yourself; `starmole join` accepts a config that already names its
        network. Leave null to manage config.toml by hand.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    environment.etc."starmole/config.toml" = lib.mkIf (cfg.settings != null) {
      source = toml.generate "starmole-config.toml" cfg.settings;
    };

    launchd.daemons.starmole.serviceConfig = {
      ProgramArguments = [
        "/bin/sh"
        "-c"
        "${starmole} init && exec ${starmole} daemon"
      ];
      RunAtLoad = true;
      KeepAlive = true;
      StandardErrorPath = "/var/log/starmole.log";
    };
  };
}
