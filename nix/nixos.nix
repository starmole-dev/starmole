# NixOS: the system daemon, and a capability wrapper for users who run their own.
self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.meshknit;
  prog = config.programs.meshknit;
  toml = pkgs.formats.toml { };
  configFile = toml.generate "meshknit-config.toml" cfg.settings;
  knit = lib.getExe cfg.package;
  # A root daemon keeps its identity where root's `knit` looks for it. The service user's
  # lives in its state directory.
  configDir = if cfg.runAsRoot then "/etc/meshknit" else "/var/lib/meshknit";
  # Where other users' `knit` looks; systemd creates /run/meshknit for it.
  socket = "/var/run/meshknit/daemon.sock";
  args = "--config-dir ${configDir} --socket ${socket}";
in
{
  options = {
    services.meshknit = {
      enable = lib.mkEnableOption "the meshknit system daemon";

      package = lib.mkOption {
        type = lib.types.package;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        defaultText = lib.literalExpression "meshknit.packages.\${system}.default";
        description = "The meshknit package.";
      };

      tun = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Allow the tun device (`[tun] enable = true`) and subnet routes, by giving the
          daemon CAP_NET_ADMIN. Shells, commands, forwards and SOCKS need nothing extra.
        '';
      };

      runAsRoot = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Run the daemon as root, with its config in /etc/meshknit, so sessions can run as
          the local users in each rule's `as`. Otherwise it runs as the `meshknit` user,
          with its config in /var/lib/meshknit, and sessions run as that user.
        '';
      };

      settings = lib.mkOption {
        type = lib.types.nullOr toml.type;
        default = null;
        example = lib.literalExpression ''
          {
            network = { id = "<network id>"; issuer = "<issuer node id>"; port = 4433; };
            allow = [ { from = [ "tag:admin" ]; caps = [ "shell" "exec" ]; as = [ "alice" ]; } ];
            daemon.operators = [ "alice" ];
          }
        '';
        description = ''
          config.toml, generated and read-only. Set `network.id` and `network.issuer`
          yourself; `knit join` accepts a config that already names its network. Commands
          that edit the file, like `knit peer add`, then fail. Leave null to manage
          config.toml by hand.
        '';
      };

      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Open `settings.network.port` (UDP) for peers that dial this node by address.";
      };
    };

    programs.meshknit = {
      enable = lib.mkEnableOption "the knit command for every user";

      package = lib.mkOption {
        type = lib.types.package;
        default = cfg.package;
        defaultText = lib.literalExpression "config.services.meshknit.package";
        description = "The meshknit package.";
      };

      tunWrapper = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Install /run/wrappers/bin/knit with CAP_NET_ADMIN, so daemons users run themselves
          (for example from home-manager) can bring up the tun device.
        '';
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf prog.enable {
      environment.systemPackages = [ prog.package ];
      security.wrappers = lib.mkIf prog.tunWrapper {
        knit = {
          source = lib.getExe prog.package;
          owner = "root";
          group = "root";
          capabilities = "cap_net_admin+ep";
        };
      };
    })

    (lib.mkIf cfg.enable {
      assertions = [
        {
          assertion = !cfg.openFirewall || (cfg.settings.network.port or null) != null;
          message = "services.meshknit.openFirewall needs settings.network.port; the port is random otherwise.";
        }
      ];

      environment.systemPackages = [ cfg.package ];
      networking.firewall.allowedUDPPorts = lib.mkIf cfg.openFirewall [ cfg.settings.network.port ];

      users = lib.mkIf (!cfg.runAsRoot) {
        users.meshknit = {
          isSystemUser = true;
          group = "meshknit";
          home = "/var/lib/meshknit";
        };
        groups.meshknit = { };
      };

      systemd.services.meshknit = {
        description = "meshknit daemon";
        wants = [ "network-online.target" ];
        after = [ "network-online.target" ];
        wantedBy = [ "multi-user.target" ];
        # Sessions get the daemon's PATH, as with sshd; give them the system's programs.
        path = [
          "/run/wrappers"
          "/run/current-system/sw"
        ];
        preStart = ''
          mkdir -p -m 0700 ${configDir}
        ''
        + lib.optionalString (cfg.settings != null) ''
          ln -sfn ${configFile} ${configDir}/config.toml
        ''
        + ''
          ${knit} ${args} init
        '';
        serviceConfig = {
          ExecStart = "${knit} ${args} daemon";
          Restart = "on-failure";
          RestartSec = 2;
          RuntimeDirectory = "meshknit";
          RuntimeDirectoryMode = "0755";
        }
        // lib.optionalAttrs (!cfg.runAsRoot) {
          User = "meshknit";
          Group = "meshknit";
          StateDirectory = "meshknit";
          StateDirectoryMode = "0700";
          AmbientCapabilities = lib.optionals cfg.tun [ "CAP_NET_ADMIN" ];
          CapabilityBoundingSet = lib.optionals cfg.tun [ "CAP_NET_ADMIN" ];
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectControlGroups = true;
          RestrictNamespaces = true;
          LockPersonality = true;
          RestrictAddressFamilies = [
            "AF_UNIX"
            "AF_INET"
            "AF_INET6"
            "AF_NETLINK"
          ];
        };
      };
    })
  ];
}
