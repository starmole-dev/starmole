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
  cfg = config.services.meshknit;
  toml = pkgs.formats.toml { };
  knit = lib.getExe cfg.package;
in
{
  options.services.meshknit = {
    enable = lib.mkEnableOption "the meshknit daemon, as root";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "meshknit.packages.\${system}.default";
      description = "The meshknit package.";
    };

    settings = lib.mkOption {
      type = lib.types.nullOr toml.type;
      default = null;
      description = ''
        /etc/meshknit/config.toml, generated and read-only. Set `network.id` and
        `network.issuer` yourself; `knit join` accepts a config that already names its
        network. Leave null to manage config.toml by hand.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    environment.etc."meshknit/config.toml" = lib.mkIf (cfg.settings != null) {
      source = toml.generate "meshknit-config.toml" cfg.settings;
    };

    launchd.daemons.meshknit.serviceConfig = {
      ProgramArguments = [
        "/bin/sh"
        "-c"
        "${knit} init && exec ${knit} daemon"
      ];
      RunAtLoad = true;
      KeepAlive = true;
      StandardErrorPath = "/var/log/meshknit.log";
    };
  };
}
