# Two VMs on one LAN: `a` runs the daemon as root, `b` as the starmole service user with
# CAP_NET_ADMIN and a generated config. Checks that both bring up the tun device, that b's
# socket is open to an operator and lets another user open only their services, that the tun
# carries traffic, and that restarting the daemon leaves what a session started running.
{ self, pkgs }:

let
  # Throwaway keys, only for this test.
  keys = {
    a = "0b12bcbd8abf9c5b524682ebda13020853cc0ae814e8776016794616532ae4cb";
    b = "f743d725c4b9159bd213f14ccbf10553ad87ff210fe3052ab0504f88d7209ca9";
  };
  ids = {
    a = "ca23852b9b28d0b45e47570c916a6b975f54edf7866c85082c6e37af58ca89e3";
    b = "3c5456842cd066bf65614d902022a02fd94fd499692785d48602ef91f85934b9";
  };
  network = "7ca5019ecf81bf9a8421f25c42ecf5c9e82364a412ccfc3046325f90dcd9e8f2";

  settings = me: peer: n: {
    network = {
      id = network;
      relays = [ ];
      address_lookup = false;
      port = 4433;
    };
    tun = {
      enable = true;
      ipv4 = "100.64.0.${toString n}";
    };
    peer = [
      {
        name = peer;
        node = ids.${peer};
        caps = [
          "tun"
          "exec"
          "service:*"
        ];
        as = [ "alice" ];
        ipv4 = "100.64.0.${toString (3 - n)}";
        addrs = [ "192.168.1.${toString (3 - n)}:4433" ];
      }
      # Without a certificate a machine only knows itself like this, for its own services.
      {
        name = me;
        node = ids.${me};
        caps = [ "service:*" ];
      }
    ];
    daemon.operators = [ "alice" ];
    daemon.open.monitor = [ "motd" ];
    services.motd.connect = "/run/motd.sock";
    services.other.connect = "/run/motd.sock";
  };

  node = me: peer: n: extra: {
    imports = [ self.nixosModules.default ];
    networking.interfaces.eth1.ipv4.addresses = [
      {
        address = "192.168.1.${toString n}";
        prefixLength = 24;
      }
    ];
    users.users.alice.isNormalUser = true;
    users.users.monitor.isNormalUser = true;
    users.users.mallory.isNormalUser = true;
    systemd.sockets.motd = {
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = "/run/motd.sock";
        Accept = true;
      };
    };
    systemd.services."motd@".serviceConfig = {
      ExecStart = "${pkgs.coreutils}/bin/echo hello from ${me}";
      StandardOutput = "socket";
    };
    services.starmole = {
      enable = true;
      tun = true;
      openFirewall = true;
      settings = settings me peer n;
    }
    // extra;
    # Fixed identities, so each side's config can name the other.
    environment.etc."starmole-test.key".text = keys.${me};
  };
in
pkgs.testers.runNixOSTest {
  name = "starmole";
  nodes = {
    a = node "a" "b" 1 { runAsRoot = true; };
    b = node "b" "a" 2 { };
  };
  testScript = ''
    def use_identity(machine, dir, owner):
        machine.wait_for_unit("starmole.service")
        machine.succeed(
            "systemctl stop starmole",
            f"install -m 600 -o {owner} /etc/starmole-test.key {dir}/identity.key",
            "systemctl start starmole",
        )
        machine.wait_for_unit("starmole.service")

    start_all()
    use_identity(a, "/etc/starmole", "root")
    use_identity(b, "/var/lib/starmole", "starmole")

    with subtest("b runs unprivileged"):
        b.succeed("test \"$(systemctl show -p User --value starmole)\" = starmole")
        b.succeed("test \"$(stat -c %U /var/lib/starmole/identity.key)\" = starmole")

    with subtest("both bring up the tun"):
        a.wait_until_succeeds("ip link show starmole0")
        b.wait_until_succeeds("ip link show starmole0")

    with subtest("operators reach the system daemon's socket"):
        b.succeed("su alice -c 'starmole status'")
        b.succeed("su alice -c 'starmole reload'")

    with subtest("a user in [daemon.open] opens their services and nothing else"):
        def refused(user, command, why):
            out = b.fail(f"su {user} -c '{command}' 2>&1 </dev/null")
            assert why in out, out

        b.wait_until_succeeds("starmole ping -c 1 a", timeout=60)
        listed = b.succeed("su monitor -c 'starmole services a --json'")
        assert '"motd"' in listed and '"other"' in listed, listed
        for machine in ["a", "b"]:
            opened = b.succeed(f"su monitor -c 'starmole open --stdio {machine}/motd' </dev/null")
            assert f"hello from {machine}" in opened, opened
            refused("monitor", f"starmole open --stdio {machine}/other", "[daemon.open]")
        refused("monitor", "starmole exec a -- true", "operators may do that")
        refused("monitor", "starmole reload", "operators may do that")
        refused("monitor", "starmole log", "operators may do that")
        refused("mallory", "starmole services a", "[daemon.open]")
        b.succeed("su alice -c 'starmole open --stdio a/other' </dev/null")

    with subtest("the tun carries traffic"):
        b.wait_until_succeeds("ping -c 1 -W 1 100.64.0.1", timeout=60)
        a.succeed("ping -c 3 100.64.0.2")

    with subtest("restarting the daemon leaves what a session started running"):
        b.succeed("starmole exec a -- 'setsid sleep 1000 </dev/null >/dev/null 2>&1 &'")
        pid = a.wait_until_succeeds("pgrep -x -u alice sleep").strip()
        a.succeed("systemctl restart starmole")
        a.wait_for_unit("starmole.service")
        a.succeed(f"kill -0 {pid}")
  '';
}
