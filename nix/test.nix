# Two VMs on one LAN: `a` runs the daemon as root, `b` as the meshknit service user with
# CAP_NET_ADMIN and a generated config. Checks that both bring up the tun device, that b's
# socket is open to an operator, and that the tun carries traffic.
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

  settings = peer: n: {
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
        caps = [ "tun" ];
        ipv4 = "100.64.0.${toString (3 - n)}";
        addrs = [ "192.168.1.${toString (3 - n)}:4433" ];
      }
    ];
    daemon.operators = [ "alice" ];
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
    services.meshknit = {
      enable = true;
      tun = true;
      openFirewall = true;
      settings = settings peer n;
    }
    // extra;
    # Fixed identities, so each side's config can name the other.
    environment.etc."meshknit-test.key".text = keys.${me};
  };
in
pkgs.testers.runNixOSTest {
  name = "meshknit";
  nodes = {
    a = node "a" "b" 1 { runAsRoot = true; };
    b = node "b" "a" 2 { };
  };
  testScript = ''
    def use_identity(machine, dir, owner):
        machine.wait_for_unit("meshknit.service")
        machine.succeed(
            "systemctl stop meshknit",
            f"install -m 600 -o {owner} /etc/meshknit-test.key {dir}/identity.key",
            "systemctl start meshknit",
        )
        machine.wait_for_unit("meshknit.service")

    start_all()
    use_identity(a, "/etc/meshknit", "root")
    use_identity(b, "/var/lib/meshknit", "meshknit")

    with subtest("b runs unprivileged"):
        b.succeed("test \"$(systemctl show -p User --value meshknit)\" = meshknit")
        b.succeed("test \"$(stat -c %U /var/lib/meshknit/identity.key)\" = meshknit")

    with subtest("both bring up the tun"):
        a.wait_until_succeeds("ip link show knit0")
        b.wait_until_succeeds("ip link show knit0")

    with subtest("operators reach the system daemon's socket"):
        b.succeed("su alice -c 'knit status'")
        b.succeed("su alice -c 'knit reload'")

    with subtest("the tun carries traffic"):
        b.wait_until_succeeds("ping -c 1 -W 1 100.64.0.1", timeout=60)
        a.succeed("ping -c 3 100.64.0.2")
  '';
}
