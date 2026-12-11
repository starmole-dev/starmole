# home-manager: a daemon running as you, a systemd user service on Linux and a launchd
# agent on macOS. Enough for shells, commands, forwards and SOCKS; the tun device needs
# CAP_NET_ADMIN (see `executable`) on Linux and root on macOS.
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
in
{
  options.services.starmole = {
    enable = lib.mkEnableOption "the starmole daemon, running as you";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "starmole.packages.\${system}.default";
      description = "The starmole package.";
    };

    executable = lib.mkOption {
      type = lib.types.str;
      default = lib.getExe cfg.package;
      defaultText = lib.literalExpression "lib.getExe config.services.starmole.package";
      example = "/run/wrappers/bin/starmole";
      description = ''
        The starmole the daemon runs. On NixOS, point it at the wrapper from
        `programs.starmole.tunWrapper` to allow the tun device.
      '';
    };

    settings = lib.mkOption {
      type = lib.types.nullOr toml.type;
      default = null;
      description = ''
        config.toml, generated and read-only. Set `network.id` and `network.issuer`
        yourself; `starmole join` accepts a config that already names its network. Commands
        that edit the file, like `starmole peer add`, then fail. Leave null to manage
        config.toml by hand.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    home.packages = [ cfg.package ];

    xdg.configFile."starmole/config.toml" = lib.mkIf (cfg.settings != null) {
      source = toml.generate "starmole-config.toml" cfg.settings;
    };

    systemd.user.services.starmole = lib.mkIf pkgs.stdenv.hostPlatform.isLinux {
      Unit = {
        Description = "starmole daemon";
        Wants = [ "network-online.target" ];
        After = [ "network-online.target" ];
      };
      Service = {
        ExecStartPre = "${cfg.executable} init";
        ExecStart = "${cfg.executable} daemon";
        Restart = "on-failure";
        RestartSec = 2;
        # Stopping the daemon stops only the daemon, leaving what sessions started running.
        KillMode = "process";
      };
      Install.WantedBy = [ "default.target" ];
    };

    launchd.agents.starmole = lib.mkIf pkgs.stdenv.hostPlatform.isDarwin {
      enable = true;
      config = {
        ProgramArguments = [
          "/bin/sh"
          "-c"
          "${cfg.executable} init && exec ${cfg.executable} daemon"
        ];
        RunAtLoad = true;
        KeepAlive = true;
        StandardErrorPath = "${config.home.homeDirectory}/Library/Logs/starmole.log";
      };
    };
  };
}
