# NixOS: the system daemon, and a capability wrapper for users who run their own.
self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.starmole;
  prog = config.programs.starmole;
  toml = pkgs.formats.toml { };
  configFile = toml.generate "starmole-config.toml" cfg.settings;
  starmole = lib.getExe cfg.package;
  # A root daemon keeps its identity where root's `starmole` looks for it. The service user's
  # lives in its state directory.
  configDir = if cfg.runAsRoot then "/etc/starmole" else "/var/lib/starmole";
  # Where other users' `starmole` looks; systemd creates /run/starmole for it.
  socket = "/var/run/starmole/daemon.sock";
  args = "--config-dir ${configDir} --socket ${socket}";
in
{
  options = {
    services.starmole = {
      enable = lib.mkEnableOption "the starmole system daemon";

      package = lib.mkOption {
        type = lib.types.package;
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        defaultText = lib.literalExpression "starmole.packages.\${system}.default";
        description = "The starmole package.";
      };

      tun = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Allow the tun device (`[tun] enable = true`) and subnet routes, by giving the
          daemon CAP_NET_ADMIN, and CAP_NET_RAW for opening the firewall. Shells, commands,
          forwards and SOCKS need nothing extra.
        '';
      };

      runAsRoot = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Run the daemon as root, with its config in /etc/starmole, so sessions can run as
          the local users in each rule's `as`. Otherwise it runs as the `starmole` user,
          with its config in /var/lib/starmole, and sessions run as that user.
          As root it gets no systemd sandboxing: sessions would inherit it, and couldn't run
          containers, load modules or reach devices the way they can over ssh.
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
          yourself; `starmole join` accepts a config that already names its network. Commands
          that edit the file, like `starmole peer add`, then fail. Leave null to manage
          config.toml by hand.
        '';
      };

      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Open `settings.network.port` (UDP) for peers that dial this node by address.";
      };
    };

    programs.starmole = {
      enable = lib.mkEnableOption "the starmole command for every user";

      package = lib.mkOption {
        type = lib.types.package;
        default = cfg.package;
        defaultText = lib.literalExpression "config.services.starmole.package";
        description = "The starmole package.";
      };

      tunWrapper = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Install /run/wrappers/bin/starmole with CAP_NET_ADMIN and CAP_NET_RAW, so daemons users run themselves
          (for example from home-manager) can bring up the tun device. Whoever can run it controls the
          host's network: it's limited to `tunWrapperGroup`.
        '';
      };

      tunWrapperGroup = lib.mkOption {
        type = lib.types.str;
        default = "wheel";
        description = "The group allowed to run the capability wrapper.";
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf prog.enable {
      environment.systemPackages = [ prog.package ];
      security.wrappers = lib.mkIf prog.tunWrapper {
        starmole = {
          source = lib.getExe prog.package;
          owner = "root";
          group = prog.tunWrapperGroup;
          permissions = "u+rx,g+x";
          capabilities = "cap_net_admin,cap_net_raw+ep";
        };
      };
    })

    (lib.mkIf cfg.enable {
      assertions = [
        {
          assertion = !cfg.openFirewall || (cfg.settings.network.port or null) != null;
          message = "services.starmole.openFirewall needs settings.network.port; the port is random otherwise.";
        }
      ];

      environment.systemPackages = [ cfg.package ];
      networking.firewall.allowedUDPPorts = lib.mkIf cfg.openFirewall [ cfg.settings.network.port ];

      users = lib.mkIf (!cfg.runAsRoot) {
        users.starmole = {
          isSystemUser = true;
          group = "starmole";
          home = "/var/lib/starmole";
        };
        groups.starmole = { };
      };

      systemd.services.starmole = {
        description = "starmole daemon";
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
          ${starmole} ${args} init
        '';
        serviceConfig = {
          ExecStart = "${starmole} ${args} daemon";
          Restart = "on-failure";
          RestartSec = 2;
          # As for sshd: stopping the daemon stops only the daemon. Sessions end when
          # their connection does; what they left running (tmux, a server) stays.
          KillMode = "process";
          RuntimeDirectory = "starmole";
          RuntimeDirectoryMode = "0755";
        }
        // lib.optionalAttrs (!cfg.runAsRoot) {
          User = "starmole";
          Group = "starmole";
          StateDirectory = "starmole";
          StateDirectoryMode = "0700";
          AmbientCapabilities = lib.optionals cfg.tun [
            "CAP_NET_ADMIN"
            "CAP_NET_RAW"
          ];
          CapabilityBoundingSet = lib.optionals cfg.tun [
            "CAP_NET_ADMIN"
            "CAP_NET_RAW"
          ];
          # ProtectClock limits devices to the clock's; the tun device is opened too.
          DeviceAllow = lib.optionals cfg.tun [ "/dev/net/tun rw" ];
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          ProtectKernelTunables = true;
          ProtectKernelModules = true;
          ProtectKernelLogs = true;
          ProtectClock = true;
          ProtectHostname = true;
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
