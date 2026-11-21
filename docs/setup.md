# Setting up a network

This walks through a small network: a Linux machine at home that holds the network key, a
Linux workstation behind a NAT you don't control, and a Mac. Neither side needs open
ports. The same steps work for any number of machines.

## 1. Install

Build `knit` from the repository (Rust 1.91 or later) and put it on your `PATH`:

```bash
cargo build --release -p meshknit-cli
install -m 755 target/release/knit ~/.local/bin/knit
```

For Linux machines without Rust, `scripts/release.sh` builds tarballs with static x86_64
and aarch64 binaries; copy one over (`scp`, or through whatever jump host you use today;
you won't need it afterwards). On a Mac with Nix, `scripts/build-macos.sh` builds one that
only links system libraries. On NixOS, use the module in [Nix](nix.md) instead.

## 2. Give each machine a key

On every machine:

```bash
knit init
```

This writes `~/.config/meshknit/identity.key` and prints the node id, the public half. The key never
leaves the machine; it is the machine's address and identity. `knit id` prints it again.

## 3. Create the network

On the machine that will hold the network key, home here:

```bash
knit net init
```

That writes `~/.config/meshknit/network.key` and prints the network id. The network key signs
certificates, and whoever has it can let anything into the network, so keep it on one
machine you trust and back it up somewhere offline. If it's lost, you start a new network.

Only one machine's config directory may hold `network.key`: any daemon that finds it there
becomes an issuer, and two would sign competing revocation lists. If you copied it around
while experimenting, move the other copies out of `~/.config/meshknit`.

Add the network id to `~/.config/meshknit/config.toml` on home:

```toml
[network]
id = "9a41c7f2b0e6d3a8c5f1b7e4d2a9c6f3b8e5d1a7c4f2b9e6d3a8c5f1b7e4d2a9"
```

## 4. Run the daemon

The daemon owns the connections; the CLI talks to it over a Unix socket. Run it in the
foreground to try things (`knit daemon`), or as a service.

On Linux, as a systemd user service:

```bash
cp contrib/systemd/meshknit.service ~/.config/systemd/user/
systemctl --user enable --now meshknit
loginctl enable-linger "$USER"     # keep it running while you're logged out
journalctl --user -u meshknit -f          # logs
```

On macOS, as a launchd agent:

```bash
sed "s|HOME|$HOME|g" contrib/launchd/dev.meshknit.plist > ~/Library/LaunchAgents/dev.meshknit.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.meshknit.plist
tail -f ~/Library/Logs/meshknit.log
```

On a machine you mostly reach remotely, linger matters: without it, systemd stops your user
services when your last session ends, and the machine drops off the network until you log
in again. `loginctl show-user "$USER" -p Linger` tells you whether it's on.

You can also run it as root, which lets sessions run as other local users and brings the
tun device to macOS; see [Running the daemon as root](#running-the-daemon-as-root).

`knit status` shows whether it's up.

## 5. Certify the first machine

Home needs a certificate of its own before others will talk to it. Since it holds the
network key, it can sign one directly:

```bash
knit net sign --name home --tags admin --ipv4 100.64.0.1 | knit cert install -
knit reload
```

`--name` is how other machines refer to it, `--tags` are what access rules match on, and
`--ipv4` is its address on the tun device, if you'll use IPv4 there. This certificate lasts
30 days and the daemon renews it on its own.

## 6. Invite the other machines

On home:

```console
$ knit invite --name workstation --tags server --ipv4 100.64.0.2
invite for workstation, valid 1h 0m; on the new node run:
  knit join knit1:4ba8edda0c...
```

On the workstation, with its daemon running and nothing in its config yet:

```console
$ knit join knit1:4ba8edda0c...
joined network 9a41c7f2b0... as workstation
```

The invite holds home's node id and relay, so the workstation finds home without any
address. It works once, within the hour (`--expires` changes that), and the name and tags
stay with home: editing the token can't get you more. `knit join` writes the certificate,
sets `[network] id` and `issuer` in `config.toml` (keeping whatever else is in there), and
reloads the daemon.

Do the same for the Mac with `--name mac` and whatever tags fit.

Joined machines renew their certificates with home at two thirds of their lifetime. Home
only has to be reachable now and then: with the default 30 days, it can be gone for a week
and nobody notices.

## 7. Decide who may do what

A valid certificate makes a machine a member: it can connect, and it learns about the
others. What it may do on each machine is up to that machine's `[[allow]]` rules. Nothing
is allowed by default.

On the workstation, to let admins open shells and forward ports:

```toml
[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward"]

# What forwards and SOCKS may reach on this side. Nothing, unless listed.
[expose]
forward = ["127.0.0.1:80", "192.168.1.0/24"]
```

Then `knit reload`. From home:

```bash
knit shell workstation
knit exec workstation 'df -h /'
knit forward workstation 8080:localhost:80
knit socks workstation                       # SOCKS5 on localhost:1080
```

Selectors are `tag:`, `group:`, `user:`, `name:` and `node:`. Caps are `shell`, `exec`
(commands without a terminal, also granted by `shell`), `forward` (forwards and SOCKS) and
`tun`. See [config.md](config.md) for all of it.

## 8. The tun device (optional)

With the tun device up, each machine gets an IPv6 address in the network's own range and,
if its certificate has one, an IPv4 address. Normal programs reach peers by those addresses:
`ssh`, `curl`, `iperf3`, anything.

Let members use it, in `config.toml` on each machine:

```toml
[tun]
enable = true

[[allow]]
from = ["tag:admin", "tag:server"]
caps = ["tun"]
```

A daemon running as root can create the device. One running as you on Linux needs
`CAP_NET_ADMIN` on the binary:

```bash
sudo setcap cap_net_admin+ep ~/.local/bin/knit
systemctl --user restart meshknit
```

`setcap` has to be run again whenever you replace the binary. `knit status` shows the device,
its addresses, routes and per-peer links; `knit id` prints this machine's overlay address.

Machines only know each other's IPv4 addresses from their certificates, so for IPv4 between
two machines, both need `--ipv4` in their certificates (or `ipv4` in `[tun]` plus a
`[[peer]]` entry on the other side). IPv6 works without it.

To reach a LAN behind a machine, list it in that machine's `[expose] routes` and turn on
`accept_routes` in `[tun]` on the others. The exposing machine has to forward and usually
masquerade for that subnet.

### macOS

The device on macOS is a `utunN` that the system names. Creating it needs root, so it stays
off under the launchd agent above, which runs as you. Run the daemon as root to get it (see
[below](#running-the-daemon-as-root)). I haven't tried tun on a Mac yet.

## Programs that run ssh

Some programs start ssh themselves and talk to the remote side over its stdin and stdout:
rsync, git, greed. Link `knit` as `knit-ssh` and point them at it:

```bash
ln -s ~/.local/bin/knit ~/.local/bin/knit-ssh

rsync -av -e knit-ssh ./notes/ workstation:notes/
GIT_SSH=knit-ssh git clone workstation:src/repo.git
GREED_SSH=knit-ssh greed ssh workstation
```

`knit-ssh` reads ssh's command line, runs the command through `knit exec`, or opens a shell when
there is none. Options that only tune ssh's connection (`-p`, `-i`, `-o ConnectTimeout=...`,
`-T`) are ignored; `-A` and `-o ForwardAgent=yes` forward your agent. A user, as in
`deploy@workstation` or `-l deploy`, is passed on: a daemon running as root starts the
session as that user if a rule allows it, and one running as a normal user refuses anyone
but itself. Port forwarding options (`-L`, `-R`, `-D`) are refused: forwards come from
`config.toml` or `knit forward`, as below.

## Always-on forwards

`knit forward` lasts until you stop it. For forwards that should always be there, such as the
ports a login flow calls back on, add a `[[peer]]` entry for the target machine on the
machine that wants the ports, with an empty `caps` so it grants nothing:

```toml
[[peer]]
name = "workstation"
node = "51f8a2c9e3d7b1f5a8c2e6d4b9f3a7c1e5d8b2f6a4c9e3d7b1f5a8c2e6d4b9f3"
caps = []
forward = [
  "8250:127.0.0.1:8250",   # vault login callback
  "8000:127.0.0.1:8000",
  "12222:127.0.0.1:22",    # ssh to the workstation: ssh -p 12222 localhost
]
socks = "1080"             # like ssh -D 1080
```

`knit id` on the target prints its node id. The target has to allow `forward` for this
machine and expose the destinations; for a SOCKS proxy that reaches anything the target
can, that's `forward = ["0.0.0.0/0", "::/0"]` in its `[expose]`.

If an ssh session already holds those ports (`LocalForward` lines), `knit status` lists the
forwards as not listening. Close the session, or drop the lines from your ssh config, and
run `knit reload`.

## Running the daemon as root

A daemon running as you can only start sessions as you, and on Linux it needs `setcap` again
after every upgrade. Running it as root, it starts sessions as whichever local users you
allow, and the tun device works on macOS too. Sessions never run as root unless a rule
lists `root`.

Its config directory is `/etc/meshknit`. To move a machine over, keeping its node id:

```bash
systemctl --user disable --now meshknit
sudo mkdir -p /etc/meshknit
sudo cp -a ~/.config/meshknit/. /etc/meshknit/
sudo chown -R root:root /etc/meshknit
mv ~/.config/meshknit ~/.config/meshknit.moved      # so nothing uses the old copy by mistake
sudo install -m 755 ~/.local/bin/knit /usr/local/bin/knit
sudo cp contrib/systemd/meshknit-root.service /etc/systemd/system/meshknit.service
sudo systemctl enable --now meshknit
journalctl -u meshknit -f                    # logs
```

On a Mac, unload the agent (`launchctl bootout gui/$(id -u)/dev.meshknit`) and load
`contrib/launchd/dev.meshknit-root.plist` instead; its comment says how. Logs go to
`/var/log/meshknit.log`.

Then say who sessions run as, and let yourself use the daemon without `sudo`, in
`/etc/meshknit/config.toml`:

```toml
[daemon]
operators = ["john"]

[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward", "tun"]
as = ["john"]
```

and `sudo knit reload`. Now `knit shell workstation` opens a shell as john there. With
`as = ["john", "deploy"]`, `knit shell deploy@workstation` gets you deploy instead, and
`knit-ssh` passes on `deploy@workstation` and `-l deploy` the same way. A rule without `as`
grants no sessions on a root daemon.

The CLI finds the root daemon at `/var/run/meshknit/daemon.sock` when you don't run one of your
own. Everyone on the machine can run `knit status` and `knit ping`; everything else is for root and
the operators. Commands that read the config directory themselves (`knit cert install`,
`knit net sign`) need `sudo` there.

On NixOS, use the module with `runAsRoot = true` (see [Nix](nix.md)).

Sessions get the daemon's `PATH`, as with sshd. They also get `XDG_RUNTIME_DIR` when the
user has a `/run/user` directory, so `systemctl --user` works. Interactive shells are login
shells and set up the rest themselves.

## Firewalls

Neither side needs inbound ports. If a host firewall drops traffic on the tun device,
allow it there. With ufw on the workstation:

```bash
sudo ufw allow in on knit0
```

## Removing a machine

On home:

```bash
knit revoke workstation
```

Home signs a new revocation list and sends it to a few members right away, and each one
passes it on as soon as it has it. A member that was offline catches up when it next
syncs.
Each member drops the workstation and closes its connections as soon as it has the list.
The workstation can't renew either.

To move a name to a new machine, invite it with `--replace`. The old machine is revoked as
the new one joins.

## Sharing the work of inviting

If one machine shouldn't be the only one that can invite, give another one an issuer
certificate. On home:

```bash
knit net sign-issuer 51f8a2c9e3... --tags 'server-*' --max-ttl 7d
```

Install the printed `knitissuer1:` text on that machine with `knit cert install` and `knit reload`.
It can then `knit invite` and renew machines, but only with tags matching `server-*` and
certificates of at most 7 days. It can't revoke; `knit revoke` stays with the network key.

## Moving from `[[peer]]` entries

Older configs list each peer with its node id and caps. Those keep working next to
certificates, and a peer gets whatever either grants. Once every machine has a certificate
and your `[[allow]]` rules cover what the `[[peer]]` entries granted, delete the entries and
`knit reload`.

## Using an SSH certificate authority

If you already hand out short-lived SSH certificates (Vault's SSH secrets engine, step-ca,
Teleport, or plain `ssh-keygen -s`), knit can use them. A machine's knit key is an ed25519
key like any SSH key, so your CA can sign it, and machines that trust the CA accept the
certificate the way sshd does with `TrustedUserCAKeys`. Logins, roles and lifetimes stay
in the system you already have; knit only checks the result.

On the machine that wants in, print its key in SSH form and have your CA sign it:

```bash
knit id --ssh > ~/.ssh/knit.pub
ssh-keygen -s ca_key -I alice@example.com -n dev -V +10h ~/.ssh/knit.pub   # or your CA's way
knit cert install - < ~/.ssh/knit-cert.pub
```

```console
ssh cert   alice@example.com
principals dev
signed by  SHA256:uNrLQaXuJEc/L69m1W+451+D0wcF/tc+vLyDQEx1Z0c
expires    in 9h 59m
```

On the machines it should reach, trust the CA and say what each principal may do:

```toml
[network]
id = "<network id>"
ssh_ca = ["ssh-ed25519 AAAA… vault"]   # the CA's public key, as for TrustedUserCAKeys

[[allow]]
from = ["principal:dev"]
caps = ["shell", "exec", "forward"]
as = ["john"]
```

The certificate's key id shows up as the machine's name in `knit status` and `knit log`.
When it expires, peers drop it; nothing renews it, so getting back in means a fresh
certificate from your CA, with whatever login that takes. `knit revoke` works on these
machines too.

### Signing in with a credential helper

Doing the three steps above every morning gets old. Put the signing in a command and `knit
login` does all of it:

```toml
[credential]
helper = "vault login -method=oidc -no-print >&2 && vault write -field=signed_key ssh/sign/knit public_key=-"
```

```console
$ knit login
Complete the login via your OIDC provider. Launching browser to: …
ssh cert   vault-oidc-alice
principals alice
signed by  SHA256:uNrLQaXuJEc/L69m1W+451+D0wcF/tc+vLyDQEx1Z0c
expires    in 9h 59m
installed /etc/meshknit/ssh.cert
```

The helper gets the machine's key on stdin (what `knit id --ssh` prints), and
`KNIT_NODE_ID` and `KNIT_NETWORK` in its environment. Whatever it prints on stdout gets
installed, so it can be any script that ends up with a certificate: your CA's CLI, an
`ssh-keygen -s` on a box you trust, a curl to an internal service. What it prints on stderr
goes to your terminal, which is where a browser sign-in or a prompt ends up.

It runs as you, so it uses your tokens and your browser. With the daemon running as root,
`knit login`, `knit cert install` and `knit id --ssh` work without sudo for root and
`[daemon] operators`: the daemon installs the certificate. You can put the helper in your
own `~/.config/meshknit/config.toml` or in the daemon's.

The helper is the first of a few places I want things to plug in; [extending knit](extending.md)
has the rest.

A few things to know:

- Only user certificates for the machine's own key count. Certificates with critical
  options such as `force-command` or `source-address` are refused, since knit can't
  enforce them the way sshd would.
- An SSH certificate doesn't name a knit network. Every machine that trusts the CA accepts
  it, so use principals that mean something for knit (a separate Vault role works well),
  rather than ones your jump host also accepts.
- A machine with both a knit certificate and an SSH one uses the knit one.

## Using your own relay and lookup servers

By default machines publish their addresses to n0's public DNS service and use n0's
relays. Both are open source and self-hostable (`iroh-relay` and `iroh-dns-server`):

```toml
[network]
relays = ["https://relay.example.com"]
address_lookup = { pkarr = "https://dns.example.com/pkarr", dns = "dns.example.com" }
```

All machines in a network need the same settings to find each other.

## When something doesn't work

- `knit status` on both machines: is the peer connected, and over which path?
- `knit ping workstation` shows the round trip and whether it's direct or relayed.
- `knit netcheck` reports the NAT type, public addresses and relay latency.
- A pair of machines that stays on `relay` usually has a hard NAT on one side and no port
  mapping on the other. It still works, only slower; turning on UPnP, PCP or NAT-PMP on
  either router usually gets it direct.
- `knit log` on the machine being connected to lists denials next to the sessions that
  worked, by peer name: `knit log --peer laptop --since 1h`.
- The daemon logs say why a connection was refused: unknown peer, no certificate, a cert
  for another network, or no rule granting the cap.
- `knit cert show` prints this machine's certificate and whether it's valid.
