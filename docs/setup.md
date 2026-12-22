# Setting up a network

This walks through a small network: a Linux machine at home that holds the network key, a
Linux server called vega behind a NAT you don't control, and a Mac. Neither side needs open
ports. The same steps work for any number of machines.

## 1. Install

Download a release from [GitHub](https://github.com/starmole-dev/starmole/releases) and copy
the binaries somewhere on your `PATH`. The Linux builds are static, for x86_64 and aarch64,
and the macOS one is signed and runs on Apple silicon and Intel:

```bash
curl -LO https://github.com/starmole-dev/starmole/releases/latest/download/starmole-x86_64-linux.tar.gz
curl -LO https://github.com/starmole-dev/starmole/releases/latest/download/SHA256SUMS
sha256sum --ignore-missing -c SHA256SUMS
tar xzf starmole-x86_64-linux.tar.gz
cp -P starmole-x86_64-linux/bin/* ~/.local/bin/
```

Swap in `aarch64-linux` or `macos` for other machines (on a Mac, check with
`shasum -a 256 --ignore-missing -c SHA256SUMS`). Each tarball also holds `starmole-ssh` and
the systemd and launchd files used further down.

The checksums only catch a broken download. To check a tarball was built by starmole's release
workflow from its source, with the GitHub CLI:

```bash
gh attestation verify starmole-x86_64-linux.tar.gz --repo starmole-dev/starmole
```

To build it yourself instead, with Rust 1.91 or later:

```bash
cargo build --release -p starmole-cli
install -m 755 target/release/starmole ~/.local/bin/starmole
```

On NixOS, use the module in [Nix](nix.md).

## 2. Give each machine a key

On every machine:

```bash
starmole init
```

This writes `~/.config/starmole/identity.key` and prints the node id, the public half. The key never
leaves the machine; it is the machine's address and identity. `starmole id` prints it again.

## 3. Create the network

On the machine that will hold the network key, home here:

```bash
starmole net init
```

It asks for a passphrase, writes `~/.config/starmole/network.key` and prints the network id.
The network key signs certificates, and whoever has it can let anything into the network for
good: there is no way to change the key of a network. So give it a passphrase, keep it on
one machine you trust and back it up somewhere offline. If it's lost, you start a new
network.

The passphrase is asked for by the commands that sign with the key (`net sign`,
`net sign-issuer`, `revoke`, `unrevoke`, `net auth`, `net rules` and `invite --replace`).
Inviting, renewing and everything day to day never need it, because the daemon never reads
`network.key`. Pressing Enter at the prompt leaves the key without one, as does
`net init --no-passphrase`; scripts can give it in `STARMOLE_NETWORK_KEY_PASSPHRASE`.

The key doesn't have to stay on the machine. `--network-key /media/stick/network.key`, or
`STARMOLE_NETWORK_KEY`, makes every command use the key there, `net init` included, so it
can live on a stick you only plug in to sign.

The last five of those commands hand what they sign to the daemon on the same machine, which
spreads it. Keep the key in one place: two would sign competing revocation lists. If you
copied it around while experimenting, delete the other copies.

On a machine where the daemon runs as you, a peer you allow `shell` or `exec` runs as you
too. It can read everything in `~/.config/starmole`: the machine's own key, its issuer
certificate and the network key file. Either give nobody a session on home, or run its
daemon as root with sessions as another user (see
[Running the daemon as root](#running-the-daemon-as-root)), and use the passphrase either way.

Add the network id to `~/.config/starmole/config.toml` on home:

```toml
[network]
id = "9a41c7f2b0e6d3a8c5f1b7e4d2a9c6f3b8e5d1a7c4f2b9e6d3a8c5f1b7e4d2a9"
```

## 4. Run the daemon

The daemon owns the connections; the CLI talks to it over a Unix socket. Run it in the
foreground to try things (`starmole daemon`), or as a service.

On Linux, as a systemd user service:

```bash
cp contrib/systemd/starmole.service ~/.config/systemd/user/
systemctl --user enable --now starmole
loginctl enable-linger "$USER"     # keep it running while you're logged out
journalctl --user -u starmole -f          # logs
```

On macOS, as a launchd agent:

```bash
sed "s|HOME|$HOME|g" contrib/launchd/dev.starmole.plist > ~/Library/LaunchAgents/dev.starmole.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/dev.starmole.plist
tail -f ~/Library/Logs/starmole.log
```

On a machine you mostly reach remotely, linger matters: without it, systemd stops your user
services when your last session ends, and the machine drops off the network until you log
in again. `loginctl show-user "$USER" -p Linger` tells you whether it's on.

You can also run it as root, which lets sessions run as other local users and brings the
tun device to macOS; see [Running the daemon as root](#running-the-daemon-as-root).

`starmole status` shows whether it's up.

## 5. Certify the first machine

Home needs a certificate of its own before others will talk to it, and an issuer certificate
to invite them with. Since it holds the network key, it can sign both directly:

```bash
starmole net sign --name home --tags admin --ipv4 100.64.0.1 | starmole cert install -
starmole net sign-issuer --any | starmole cert install -
starmole reload
```

`--name` is how other machines refer to it, `--tags` are what access rules match on, and
`--ipv4` is its address on the tun device, if you'll use IPv4 there. This certificate lasts
30 days and the daemon renews it on its own.

The issuer certificate lets home's daemon invite machines and renew their certificates
without the network key. `--any` puts no limits on what it signs and makes it last ten
years. If home is ever lost, `starmole revoke home` from wherever you restore the key ends
both.

## 6. Invite the other machines

On home:

```console
$ starmole invite --name vega --tags server --ipv4 100.64.0.2
invite for vega, valid 1h 0m; on the new node run:
  starmole join starmole1:4ba8edda0c...
```

On vega, with its daemon running and nothing in its config yet:

```console
$ starmole join starmole1:4ba8edda0c...
joined network 9a41c7f2b0... as vega
```

The invite holds home's node id and relay, so vega finds home without any
address. It works once, within the hour (`--expires` changes that), and the name and tags
stay with home: editing the token can't get you more. `starmole join` writes the certificate,
sets `[network] id` and `issuer` in `config.toml` (keeping whatever else is in there), and
reloads the daemon.

Do the same for the Mac with `--name mac` and whatever tags fit.

Leave `--name` out and the machine names itself after its host name when it joins. A Mac
called `Alice's MacBook Pro` joins as `alice-s-macbook-pro`, and `vega.example.com` as
`vega`. When another machine already has the name, or an open invite is for it, the new one
gets a number:

```console
$ starmole invite --tags server
invite for a machine that takes its host name, valid 1h 0m; on the new node run:
  starmole join starmole1:4ba8edda0c...

$ starmole join starmole1:4ba8edda0c...      # on a second machine called vega
joined network 9a41c7f2b0... as vega-2
```

Replacing a machine (`--replace`) needs the name it has.

Joined machines renew their certificates with home at two thirds of their lifetime. Home
only has to be reachable now and then: with the default 30 days, it can be gone for a week
and nobody notices.

## 7. Decide who may do what

A valid certificate makes a machine a member: it can connect, and it learns about the
others. What it may do on each machine is up to that machine's `[[allow]]` rules. Nothing
is allowed by default.

On vega, to let admins open shells and forward ports:

```toml
[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward"]

# What forwards and SOCKS may reach on this side. Nothing, unless listed.
[expose]
forward = ["127.0.0.1:80", "192.168.1.0/24"]
```

Then `starmole reload`. The rule can also come from the command line, which edits
`config.toml` for you (keeping your comments) and reloads the daemon:

```bash
starmole allow add --from tag:admin --caps shell,exec,forward
starmole allow list        # numbered
starmole allow remove 1
```

From home:

```bash
starmole shell vega
starmole exec vega 'df -h /'
starmole forward vega 8080:localhost:80
starmole socks vega  # SOCKS5 on localhost:1080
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
`CAP_NET_ADMIN`, and `CAP_NET_RAW` as well to open the firewall when its rules match ipsets.
The easiest way to get them is a system service that runs the daemon as you, with the
capabilities from systemd. It keeps using your `~/.config/starmole`:

```bash
sudo install -m 755 ~/.local/bin/starmole /usr/local/bin/starmole
sudo cp contrib/systemd/starmole@.service /etc/systemd/system/
systemctl --user disable --now starmole
sudo systemctl enable --now starmole@$USER
```

On NixOS, where `/etc/systemd/system` is read-only, use the module instead (see
[Nix](nix.md)).

To stay with the user service, put the capabilities on the binary instead. That has to be
done again whenever you replace the binary. Anyone who can run that binary can change the
host's network with it, so keep it where only you can:

```bash
chmod 700 ~/.local/bin/starmole
sudo setcap cap_net_admin,cap_net_raw+ep ~/.local/bin/starmole
systemctl --user restart starmole
```

Either way, the programs the daemon starts, like your shells, don't get them. `starmole
status` shows the device, its addresses, routes and per-peer links; `starmole id` prints this
machine's overlay address.

A `looped` count in that status is normal with IPv4. Each machine tells its peers every
IPv4 address it has, tun address included, as a place to reach it directly. A peer that tries
that one sends starmole's own packets into its tun device, which hands them back instead of
tunneling the tunnel. The attempt fails and the connection keeps its real path. IPv6 doesn't
do this, since the overlay addresses aren't offered.

Machines only know each other's IPv4 addresses from their certificates, so for IPv4 between
two machines, both need `--ipv4` in their certificates (or `ipv4` in `[tun]` plus a
`[[peer]]` entry on the other side). IPv6 works without it.
Give each machine its own address: one that two machines claim, or that is this machine's own,
isn't routed to anyone until only one holds it, and the daemon logs `ipv4 claimed twice`. To
change one, see [Giving a machine a new address](#giving-a-machine-a-new-address).

The `tun` capability is every port on the machine. What a peer can reach on it is up to the
machine's firewall, as for any other network it's on.

### Reaching a network behind a machine

Say vega sits on an office network, `10.20.0.0/16`, and your laptop should reach it through
vega, as with a subnet router elsewhere. It takes five things, and missing any one of them
looks the same from the laptop: nothing answers.

1. Vega offers the subnet, in its `config.toml`:

   ```toml
   [expose]
   routes = ["10.20.0.0/16"]
   ```

2. Vega's certificate covers it. Other machines only route a subnet to a machine whose
   certificate lets it advertise that subnet, so a machine can't take over traffic by
   claiming a network. Give it with `--route` when inviting:

   ```bash
   starmole invite --name vega --tags server --ipv4 100.64.0.2 --route 10.20.0.0/16
   ```

   For a machine that's in the network already, invite it again with `--route` added, as in
   [Giving a machine a new address](#giving-a-machine-a-new-address).

3. Vega forwards packets and masquerades them. starmole doesn't change either, so on Linux:

   ```bash
   sudo sysctl -w net.ipv4.ip_forward=1
   sudo iptables -t nat -A POSTROUTING -s 100.64.0.0/24 -d 10.20.0.0/16 -j MASQUERADE
   ```

   Put the sysctl in `/etc/sysctl.d` and the rule in your firewall config to keep them after
   a reboot. `100.64.0.0/24` stands for the IPv4 addresses you give machines with `--ipv4`.
   Without the masquerade, hosts on the office network send their replies to their own
   router, which doesn't know those addresses, unless you give it a route to them via vega.
   Where the firewall drops forwarded packets, as Docker and firewalld set it up to, allow
   them from `starmole0` to the subnet and back too.

4. Each machine lets the other use `tun`. A tun connection needs it on both sides: each
   machine turns away one from a machine its rules don't give `tun`, and the subnet is
   announced over that connection. Vega's rules give the laptop `tun`, and the laptop's give
   vega `tun`.

5. The laptop takes routes, and has an IPv4 address (`--ipv4`) to send from:

   ```toml
   [tun]
   enable = true
   accept_routes = true
   ```

Then `starmole status` on the laptop shows a `link vega` line and `10.20.0.0/16 -> vega`.
When it doesn't:

- No `link vega`: one of the two doesn't give the other `tun`. `starmole access` on each
  shows what the other may do, and the one saying no logs `tun denied`.
- A link but no route: the laptop's log has a `route refused for now` line that says why,
  like the subnet being outside vega's certificate.
- The route but no answers: vega doesn't forward or masquerade. `starmole doctor` on vega
  warns when forwarding is off, or when its certificate doesn't cover what it exposes.

When two machines expose the same subnet, the first to advertise it keeps it while it's
connected, and the other takes over when it goes.

`accept_routes = true` leaves out routes that would take over traffic that has nothing to do
with the peer: a default route, anything in the network's own address range, and anything
overlapping a network the machine is already on, like your own LAN when the other side uses
the same `192.168.1.0/24`. To take one of those, name it:
`accept_routes = ["0.0.0.0/0"]` sends everything through a machine that exposes it. With a
list, only subnets inside it are taken.

starmole doesn't change DNS. Names on the office network resolve on the laptop only if its
resolver already knows them, or if you send that domain to the office's DNS server yourself,
with `resolvectl` on Linux or a file in `/etc/resolver` on macOS.

### macOS

The device on macOS is a `utunN` that the system names. Creating it needs root, so it stays
off under the launchd agent above, which runs as you. Run the daemon as root to get it (see
[below](#running-the-daemon-as-root)).

## Programs that run ssh

Some programs start ssh themselves and talk to the remote side over its stdin and stdout:
rsync, git, greed. Point them at `starmole-ssh`, which comes in the release tarball. If you
built `starmole` yourself, link it under that name first:

```bash
ln -s ~/.local/bin/starmole ~/.local/bin/starmole-ssh

rsync -av -e starmole-ssh ./notes/ vega:notes/
GIT_SSH=starmole-ssh git clone vega:src/repo.git
GREED_SSH=starmole-ssh greed ssh vega
```

`starmole-ssh` reads ssh's command line, runs the command through `starmole exec`, or opens a
shell when there is none. Options that only tune ssh's connection (`-p`, `-i`,
`-o ConnectTimeout=...`, `-T`) are ignored; `-A` and `-o ForwardAgent=yes` forward your
agent. `starmole-ssh -G host` runs `ssh -G host`, so a program asking what your ssh config
says about a host gets the real answer. Greed does that to decide whether to forward your
agent, so `ForwardAgent yes` in `~/.ssh/config` works with `GREED_SSH=starmole-ssh`. A user,
as in `deploy@vega` or `-l deploy`, is passed on: a daemon running as root starts the session
as that user if a rule allows it, and one running as a normal user refuses anyone but itself.
Port forwarding options (`-L`, `-R`, `-D`) are refused: forwards come from `config.toml` or
`starmole forward`, as below.

## Always-on forwards

`starmole forward` lasts until you stop it. For forwards that should always be there, such as the
ports a login flow calls back on, add a `[[peer]]` entry for the target machine on the
machine that wants the ports, with an empty `caps` so it grants nothing:

```toml
[[peer]]
name = "vega"
node = "51f8a2c9e3d7b1f5a8c2e6d4b9f3a7c1e5d8b2f6a4c9e3d7b1f5a8c2e6d4b9f3"
caps = []
forward = [
  "8250:127.0.0.1:8250",   # vault login callback
  "8000:127.0.0.1:8000",
  "12222:127.0.0.1:22",    # ssh to vega: ssh -p 12222 localhost
]
socks = "1080"             # like ssh -D 1080
```

`starmole id` on the target prints its node id. The target has to allow `forward` for this
machine and expose the destinations; for a SOCKS proxy that reaches anything the target
can, that's `forward = ["0.0.0.0/0", "::/0"]` in its `[expose]`. Those leave out the target
itself, by `127.0.0.1` and `::1` and by its addresses on its other networks, and the
addresses where cloud metadata services answer. List them on their own, like
`"127.0.0.1:8250"` or `"192.168.1.5"`, to reach them. The same goes for `[expose] routes`
on the tun device.

If an ssh session already holds those ports (`LocalForward` lines), `starmole status` lists the
forwards as not listening. Close the session, or drop the lines from your ssh config, and
run `starmole reload`.

## Offering services

A service is something on a machine that others reach by name instead of by port. On vega,
to offer the Grafana that listens on its loopback to my own machines:

```toml
[services.grafana]
connect = "127.0.0.1:3000"

[[allow]]
from = ["tag:admin"]
caps = ["service:grafana"]
```

From the laptop:

```console
$ starmole services vega
grafana
$ starmole open vega/grafana --port 3000
grafana on vega at 127.0.0.1:3000 (Ctrl-C to stop)
```

The difference from a forward is that vega decides what's reachable and under
which name, per service, and nothing else behind it is. A machine without the cap is told
there's no such service, the same as for one that doesn't exist.

`--stdio` connects stdin and stdout to the service instead of listening on a port, once,
like `ssh -W`. That's for programs that run starmole themselves, and for ssh's ProxyCommand.
It ends when the service closes the stream or the far machine goes away, such as when its
daemon restarts, even if stdin is still open.
With sshd offered as a service called `ssh`, plain `ssh`, `scp` and agent forwarding work
over starmole without the tun device:

```sshconfig
Host vega.mole
  ProxyCommand starmole open --stdio vega/ssh
```

Programs deciding whether to go through starmole can ask with `starmole services
vega --json`, which prints `{"peer":"vega","services":["grafana","ssh"]}` and
exits non-zero, with the reason on stderr, when the peer is unknown or can't be reached.

Both open a stream through the daemon, which goes out as this machine, so they're for root,
the daemon's own user and `[daemon] operators`, like `starmole shell`.

A service can also learn who's connecting. With `identity = true`, the program behind it
gets one line of JSON before anything else:

```json
{"v":1,"node":"8ef4e52d...","name":"laptop","tags":["admin"],"user":null,"groups":[],"principals":[],"ipv4":null}
```

New fields may appear in later versions, so ignore the ones you don't know. `v` goes up only
for a change a program has to notice, and it's how to tell.

A machine let in by a `[[peer]]` entry rather than a certificate only gets its `node`. Once the
network requires sign-in, machines that haven't signed in get no `user`, `groups` or
`principals`, the same as this machine's own rules see them.
That's how a program can tell people apart without passwords of its own. Only point it at
a program that expects the line and listens on loopback or a Unix socket, so nothing else
can connect to it and send a line of its own.

### One service from several machines

When several machines offer the same service, like the API servers of a Kubernetes cluster,
I keep it open on one local port and let starmole pick the machine. Each of them offers it
as above, and on the laptop:

```toml
[open.kubernetes]
listen = "6443"
from = ["tag:control-plane"]
```

kubectl then talks to `https://127.0.0.1:6443`. If the API server's certificate doesn't list
127.0.0.1, set `tls-server-name` in the kubeconfig to a name it does list.

Each new connection goes to the machine that answered last, and when that one doesn't
answer within 5 seconds, or no longer offers the service, to the next. Connections already
open end with their machine, so a `kubectl logs -f` has to be started again. `starmole
status` shows which machine is in use:

```console
$ starmole status
...
forwards
  127.0.0.1:6443 -> cp1 (tag:control-plane) service:kubernetes
```

`from` takes the same selectors as `[[allow]]`, and has to be there: picking any machine
that says it offers `kubernetes` would let any member of the network answer for the
cluster. For the same reason it can't be `member`. Use a tag only those machines get, or
list them with `name:`. kubectl still checks the API server's certificate too, so a machine
answering in their place couldn't read the traffic.

## Running the daemon as root

A daemon running as you can only start sessions as you. Running it as root, it starts
sessions as whichever local users you allow, and the tun device works on macOS too.
Sessions never run as root unless a rule lists `root`.

Its config directory is `/etc/starmole`. To move a machine over, keeping its node id:

```bash
systemctl --user disable --now starmole
sudo mkdir -p /etc/starmole
sudo cp -a ~/.config/starmole/. /etc/starmole/
sudo chown -R root:root /etc/starmole
mv ~/.config/starmole ~/.config/starmole.moved      # so nothing uses the old copy by mistake
sudo install -m 755 ~/.local/bin/starmole /usr/local/bin/starmole
sudo cp contrib/systemd/starmole-root.service /etc/systemd/system/starmole.service
sudo systemctl enable --now starmole
journalctl -u starmole -f                    # logs
```

On a Mac, unload the agent (`launchctl bootout gui/$(id -u)/dev.starmole`) and load
`contrib/launchd/dev.starmole-root.plist` instead; its comment says how. Logs go to
`/var/log/starmole.log`.

Then say who sessions run as, and let yourself use the daemon without `sudo`, in
`/etc/starmole/config.toml`:

```toml
[daemon]
operators = ["alice"]

[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward", "tun"]
as = ["alice"]
```

and `sudo starmole reload`. Now `starmole shell vega` opens a shell as alice there. With
`as = ["alice", "deploy"]`, `starmole shell deploy@vega` gets you deploy instead, and
`starmole-ssh` passes on `deploy@vega` and `-l deploy` the same way. A rule without `as`
grants no sessions on a root daemon.

The CLI finds the root daemon at `/var/run/starmole/daemon.sock` when you don't run one of your
own. Everyone on the machine can run `starmole status` and `starmole ping`; everything else is for
root and the operators. Commands that work on the config directory, like `starmole allow`,
`starmole cert install` and `starmole net sign`, use `/etc/starmole` when you have no directory
of your own, and need `sudo` to read or change it. Rules there need `--as`: a root daemon never
picks a user for a session on its own.

On NixOS, use the module with `runAsRoot = true` (see [Nix](nix.md)).

Sessions get the daemon's `PATH`, as with sshd. They also get `XDG_RUNTIME_DIR` when the
user has a `/run/user` directory, so `systemctl --user` works. Interactive shells are login
shells and set up the rest themselves.

### Keeping the key sealed

With systemd 254 or later the key can be encrypted at rest, with the TPM when the machine
has one, so a copy of the disk doesn't carry it:

```bash
sudo systemd-creds encrypt --name=starmole.identity /etc/starmole/identity.key \
  /etc/credstore.encrypted/starmole.identity
sudo rm /etc/starmole/identity.key
```

Then add `LoadCredentialEncrypted=starmole.identity` to the daemon's unit, with `systemctl
edit starmole`. The daemon reads its key from that credential whenever the unit passes one,
and from `identity.key` otherwise. Commands that need the node id ask the daemon for it.
Don't run `starmole init` again afterwards: it would make a new `identity.key` that the
daemon ignores.

## Firewalls

You don't open any ports. A daemon running as root, or with the capabilities from the tun
section above, lets its own UDP port through the host firewall, so peers behind strict NATs
can reach it directly (see [How it works](how-it-works.md#getting-through-nat)). Without
that, those peers use the relay.

If a host firewall drops traffic on the tun device, allow it there. With ufw on vega:

```bash
sudo ufw allow in on starmole0
```

## Changing a machine's tags

On the machine that invited it:

```bash
starmole retag vega --tags server,prod
```

The tags replace the ones it had, and `--tags ''` clears them. Vega gets a new
certificate with them right away, and so does every other machine, so rules that match
`tag:prod` apply to it within seconds. Its renewals keep the new tags. A delegated issuer
can only give tags its issuer certificate allows.

This is how a machine that joined with a placeholder tag, like `pending`, gets its role
once someone has looked at it.

A laptop that signed in at an auth service gets its new tags there, so run `starmole retag` on
the auth service. It stays signed in, and its next sign-in keeps the new tags, plus any the
verifier gives it. Run it on another machine and the command says where to go instead. When
the auth service is also the machine that invited the laptop, its user has to sign in again.

This is for machines you trust to use the certificate they're given. One you no longer trust may
still have an older certificate with the old tags, so revoke it instead.

## Giving a machine a new address

To change a machine's IPv4 address on the tun device, invite it again with the new one. First
see what its certificate says now, on vega:

```bash
starmole cert show
```

The new certificate replaces all of it, so repeat the tags, user, groups and routes you want
to keep. On the machine that invited it:

```bash
starmole invite --tags server --ipv4 100.64.0.7
```

And on vega, with the token that printed:

```console
$ starmole join starmole1:7c19e0b3d2...
joined network 9a41c7f2b0... as vega
```

There's no `--name` in that invite. A machine is its key, and vega joins with the key it
already has, so home sees which machine it is and lets it keep its name. The name, the
IPv6 address and every rule that matches them stay as they were. With `--name vega` home
refuses, since it can't tell whether you mean the same machine or a new one. Don't add
`--replace` to get past that: it's for giving the name to a different machine, and it
revokes the key of the one that has it.

Vega's daemon installs the certificate and brings the tun device up again with the new
address, which interrupts connections through it for a moment. The other machines learn the
new certificate within seconds and change their routes. Home notes the new address too, so
renewals keep it. Signing a certificate by hand with `starmole net sign` doesn't change what
home has on record, so the next renewal would bring the old address back.

If `[tun] ipv4` is set in vega's `config.toml`, that's the address vega uses, whatever its
certificate says. Remove it first.

The same steps change a machine's user, groups or routes. For tags alone, `starmole retag`
is quicker.

Home won't give out an address another machine has. An invite with a name is refused right
away. One without a name is refused when a machine joins with it, unless it's the machine
that has the address, and the invite can still be used after that. The address is free again
once the machine that had it moves, is revoked, or its certificate runs out. Certificates
signed with `starmole net sign` aren't checked.

## Removing a machine

On home:

```bash
starmole revoke vega
```

The command signs a new revocation list with the network key and hands it to home's daemon,
which sends it to a few members right away. Each one passes it on as soon as it has it, and
a member that was offline catches up when it next syncs. Each member drops vega and closes
its connections as soon as it has the list. Vega can't renew either.

Where a command takes a machine, the short id from `starmole status` works too, so
`starmole revoke 3f9c01a7e2` picks the old home out when the new one has its name.

Vega's key stays revoked for good, so a certificate somebody kept for it never works again.
If you revoked the wrong machine, `starmole unrevoke <node id>` takes it back.

That includes machines with a `[[peer]]` entry for vega: they turn it away too, and won't
connect to it either. `starmole status` there warns about the entry until you remove it. A
machine without a certificate of its own doesn't get the list, so there you have to remove the
entry yourself.

Sessions vega had open on other machines end with its connections. The same happens without
a revocation when a machine loses the right to something: a rule is removed, its tags
change, or its sign-in runs out. Its open shells, commands and forwards for that end within
half a minute.

Revoking a machine that issued certificates, like home, is different: every machine it
invited is turned away too, everywhere, until another issuer invites it again. `starmole
revoke` says how many that is and asks first; `--yes` skips the question. If home is lost,
restore the network key somewhere else, sign that machine an issuer certificate as in step
5, revoke home, and invite the others again from there.

To move a name to a new machine, invite it with `--replace`. On home that revokes the
machine that had the name right away, before the new one joins. On an issuer without the
network key it can't, so it prints the `starmole revoke` to run on home.

Even before that revoke, the old key counts for nothing on machines that have the new
certificate: of two certificates for the same name from the same issuer, the one issued
later wins, tags and all. The revoke still helps, since it also reaches machines that
haven't seen the new certificate yet.

The old key stays revoked until its certificate would have ended, and then drops off the
revocation list, so reinstalling machines over and over doesn't make the list grow. A plain
`starmole revoke` is for good, for a key that may have leaked. `--replace` also leaves
`[[peer]]` entries for the old key alone.

A reinstalled machine invited again by the same issuer without `--replace` takes the name
over too, since its certificate is newer. Invited by another issuer, it ends up next to its
old self under the same name. `starmole invite` mentions it when another machine holds the
name, and once the new one has joined `starmole status` lists both with when each was last seen, plus the
`starmole revoke` for the one that's gone. A name two machines hold stops working in
commands and in `name:` rules until one is revoked.

## Sharing the work of inviting

If one machine shouldn't be the only one that can invite, give another one an issuer
certificate. On home:

```bash
starmole net sign-issuer 51f8a2c9e3... --names 'server-*' --tags 'server-*' --max-ttl 7d
```

Install the printed `starmoleissuer1:` text on that machine with `starmole cert install` and
`starmole reload`. It can then `starmole invite` and renew machines, but only with names and
tags matching `server-*` and certificates of at most 7 days. `--names` is required: rules
can match names, so an issuer that could hand out any name could hand out `home`. Use `'*'`
if you trust it with any name, or `--any` for no limits at all. It can't revoke; `starmole
revoke` stays with the network key. It does check the network's revocation list, and won't
renew a machine that's on it.

[Running many machines](fleet.md) shows how to give each environment an issuer of its own,
and how provisioning tools invite through one.

If two machines end up with the same name from different issuers, commands like `starmole
shell vega` refuse it and list both node ids, and `name:vega` rules match neither until one
is gone. Use the right id, and revoke the other if it shouldn't be there.

## Moving from `[[peer]]` entries

Older configs list each peer with its node id and caps. Those keep working next to
certificates, and a peer gets whatever either grants. Once every machine has a certificate
and your `[[allow]]` rules cover what the `[[peer]]` entries granted, delete the entries and
`starmole reload`.

## Using an SSH certificate authority

If you already hand out short-lived SSH certificates (Vault's SSH secrets engine, step-ca,
Teleport, or plain `ssh-keygen -s`), starmole can use them. A machine's starmole key is an ed25519
key like any SSH key, so your CA can sign it, and machines that trust the CA accept the
certificate the way sshd does with `TrustedUserCAKeys`. Logins, roles and lifetimes stay
in the system you already have; starmole only checks the result.

On the machine that wants in, print its key in SSH form and have your CA sign it:

```bash
starmole id --ssh > ~/.ssh/starmole.pub
ssh-keygen -s ca_key -I alice@example.com -n dev -V +10h ~/.ssh/starmole.pub   # or your CA's way
starmole cert install - < ~/.ssh/starmole-cert.pub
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
as = ["alice"]
```

The certificate's key id shows up as the machine's name in `starmole status` and `starmole log`.
When it expires, peers drop it; nothing renews it, so getting back in means a fresh
certificate from your CA, with whatever login that takes. `starmole revoke` works on these
machines too.

### Signing in with a credential helper

Doing the three steps above every morning gets old. Put the signing in a command and `starmole
login` does all of it:

```toml
[credential]
helper = "vault login -method=oidc -no-print >&2 && vault write -field=signed_key ssh/sign/starmole public_key=-"
```

```console
$ starmole login
Complete the login via your OIDC provider. Launching browser to: …
ssh cert   vault-oidc-alice
principals alice
signed by  SHA256:uNrLQaXuJEc/L69m1W+451+D0wcF/tc+vLyDQEx1Z0c
expires    in 9h 59m
installed /etc/starmole/ssh.cert
```

The helper gets the machine's key on stdin (what `starmole id --ssh` prints), and
`STARMOLE_NODE_ID` and `STARMOLE_NETWORK` in its environment. Whatever it prints on stdout gets
installed, so it can be any script that ends up with a certificate: your CA's CLI, an
`ssh-keygen -s` on a box you trust, a curl to an internal service. What it prints on stderr
goes to your terminal, which is where a browser sign-in or a prompt ends up.

It runs as you, so it uses your tokens and your browser. With the daemon running as root,
`starmole login`, `starmole cert install` and `starmole id --ssh` work without sudo for root and
`[daemon] operators`: the daemon installs the certificate. You can put the helper in your
own `~/.config/starmole/config.toml` or in the daemon's.

The helper is the first of a few places I want things to plug in; [extending starmole](extending.md)
has the rest.

A few things to know:

- Only user certificates for the machine's own key count. Certificates with critical
  options such as `force-command` or `source-address` are refused, since starmole can't
  enforce them the way sshd would.
- An SSH certificate doesn't name a starmole network. Every machine that trusts the CA accepts
  it, so use principals that mean something for starmole (a separate Vault role works well),
  rather than ones your jump host also accepts.
- A machine with both a starmole certificate and an SSH one uses the starmole one.

## Signing in at an auth service

Trusting a CA on every machine works for a few machines. Past that, it's easier to have one
machine check SSH certificates and hand out short starmole certificates in return: an auth
service. The other machines only need to trust the network key, as before, and the rules
match users and groups instead of principals.

On home, which holds the network key, make vega an auth service that may hand
out users and the groups `alice` and `eng`, for up to 12 hours:

```bash
starmole net auth add vega --kinds ssh --names '*' --users --groups alice,eng --max-ttl 12h
```

On vega, point it at the CA:

```toml
[exchange.verifiers]
ssh = "starmole-verify-ssh --ca /etc/starmole/user_ca.pub"
```

`starmole-verify-ssh` comes with starmole. It accepts an SSH certificate for the key signing
in, from one of the CAs in the file, and turns its principals into groups, the first one
also the user. The starmole certificate lasts no longer than the SSH one.

On the laptop, keep the same `[credential] helper` as above and run `starmole login`. It
finds the auth service in the network policy, sends the SSH certificate from the helper as
the proof, and installs the certificate it gets back:

```console
$ starmole login
Complete the login via your OIDC provider. Launching browser to: …
cert      3f0c9a1d7e2b4c58a6e1f0b2d9c4a7e3
network   9a41c7f2b0e6d3a8c5f1b7e4d2a9c6f3b8e5d1a7c4f2b9e6d3a8c5f1b7e4d2a9
node      c07e4b1d9a2f6e8b3d5c1a7f4e9b2d6c8a3f5e1b7d9c2a4f6e8b1d3c5a7f9e2b
name      laptop
groups    alice, eng
user      alice
signed by issuer 51f8a2c9e3 (8d2e4f6a1c3b5d7e9f0a2c4e6b8d0f1a)
expires   in 9h 59m
installed /home/alice/.config/starmole/cert
```

The laptop keeps its name, and its tags if the auth service may hand them out (`--tags` on
`net auth add`); the user and groups come from the sign-in. The name has to match `--names`,
or the sign-in is refused; `'*'` lets every machine sign in under the name it already has.

A machine signing in without a name of its own gets its host name and the user's: alice
signing in on a laptop called vega makes it `vega.alice`, so two people's `mac` don't clash.
The part of the user before any `@` is used. When another machine has the name it gets a
number (`vega.alice-2`), and when `--names` doesn't allow it, or the machine sent no host
name, it's named by its short id instead.
A certificate from a sign-in isn't renewed, so run `starmole login` again before it runs out. Once
it has, the auth service no longer goes by what it said: the machine is named as a new one, and
loses the tags, IPv4 address and routes it had.

Running `net auth add` again for the same machine, to change its limits or extend it, revokes
its old issuer certificate. Certificates signed under that one stop working, and people sign
in again.

### Servers that sign in by themselves

A server can prove itself with a key of its own, like a fleet machine whose identity key signs
an SSH certificate for its starmole key. Nobody is there to run `starmole login`, so let the
daemon do it:

```toml
[credential]
helper = "/usr/local/bin/sign-node-key"
renew = true
```

The daemon then runs the helper and signs in when it has no certificate, and again before the
one it got runs out. A verifier that asks a question fails the sign-in, since nobody is there
to answer.

A person's laptop with the same setting gets nothing it couldn't before: each renewal still
needs a proof the verifier takes. Keep machines apart from people with a separate auth service
for machines, whose issuer certificate can't name users or groups, only the tags and names of
the fleet:

```console
$ starmole net auth add coordinator --kinds machine --names 'node-*' --tags 'k8s-*' --max-ttl 1d
```

A certificate from it has tags and no user, so rules for people never match it. Short
certificates also mean a machine taken out of the fleet's records is off the network once its
certificate runs out, without revoking it.

### Signing in on first boot

A machine finds the auth service in the network policy, and it gets the policy from other
members. One that has never been in the network has neither, so tell it where to go. This is
all an image needs to join without an invite:

```toml
[network]
id = "9a41c7f2b0e6d3a8c5f1b7e4d2a9c6f3b8e5d1a7c4f2b9e6d3a8c5f1b7e4d2a9"

[credential]
helper = "/usr/local/bin/sign-node-key"
renew = true

[credential.service]
node = "51f8a2c9e3b7d4061f5a8c2e9b3d7046a1f8c5e2b9d6037a4f1c8e5b2d907c64"
kinds = ["machine"]
```

Add `addrs = ["10.0.0.2:4433"]` if the machine can't look up addresses. After signing in it
learns the policy and the other members from the auth service, and from then on goes by the
policy, also if that names another auth service.

A wrong `node` can't get the machine a certificate that counts, since it still has to come
from the network key. It does get sent the proof though. An SSH certificate for the machine's
own key is no use to anyone else, but a token that anybody could use is, so take care with
those.

### Signing in at your identity provider

`starmole-oidc` also comes with starmole. It signs people in at an OpenID Connect provider
(Keycloak, Zitadel, Authentik, Entra ID, Google and so on) with the device flow: `starmole
login` shows a link and a code, you sign in there in any browser, and the auth service gets
the ID token. The token stays on the auth service.

At the provider, register a client for starmole with the device flow allowed and a claim
that lists groups. In Keycloak that's a client with "OAuth 2.0 Device Authorization Grant"
turned on and a "Group Membership" mapper with "Full group path" off. Then, on home:

```bash
starmole net auth add vega --kinds oidc --names '*' --users --groups 'eng,oncall' --max-ttl 12h
```

And on vega:

```toml
[exchange.verifiers]
oidc = "starmole-oidc --issuer https://sso.example.com/realms/eng --client-id starmole --require-group eng"
```

On the laptop:

```console
$ starmole login
Sign in at https://sso.example.com/realms/eng/device?user_code=WDJB-MJHT and check the code is WDJB-MJHT
cert      7d1e...
groups    eng
user      alice
...
```

The user is the `preferred_username` claim and the groups come from `groups`.
`--user-claim email` or `--groups-claim roles` pick others. A groups claim that's an object,
the way Zitadel lists project roles, counts its keys as the groups.

Make sure people can't change the user claim themselves: some providers let them edit their
username. With `email`, only addresses the provider has verified (`email_verified`) get in.

`--require-group` turns away anyone outside those groups before a certificate is signed.
Leave it out and everyone who can sign in at the provider gets one, with whatever groups
they have. A provider that wants a client secret gets it from `--client-secret-file`.

Only sign in with a code you started yourself. Someone who gets you to enter their code
gets a certificate with your user and groups for their machine. That's how the device
flow works everywhere, and `--require-group` limits how much it's worth.

An auth service can check other kinds of proof with other programs. How to write one is in
[Extending starmole](extending.md#the-exchange).

### Requiring sign-in

Once people can sign in, you can make it the only way their user and groups count. On home:

```bash
starmole net auth require --from 2026-12-01
```

Until then nothing changes, except that machines log `policy.would_refuse` (at most once a
minute per machine) whenever something allowed now would be refused after the date, so
`starmole log` shows who still hasn't signed in. `starmole status` on those machines tells
their users:

```text
sign-in required from 2026-12-01 00:00: run `starmole login` before then
```

From the date, `user:`, `group:` and `principal:` rules only match certificates from an
auth service. Names, tags, `node:` rules and `[[peer]]` entries keep working as before, so
servers that rules match by tag don't notice. Leave out `--from` to require it right away,
and `starmole net auth require --off` stops requiring it.

A machine that should keep to its own rules whatever the network says sets
`[policy] follow = false`.

## Rules for many machines

With a handful of machines, `starmole allow add` on each is fine. With more, you can write a
rule once on the machine holding the network key and let it spread:

```bash
starmole net rules add --on tag:server --from tag:admin --caps shell,exec,forward
starmole net rules list
starmole net rules remove 1
```

`--on` says which machines it's for, matched against their certificates (`member` for
all), and the rest is the same as in `[[allow]]`. The rule is signed into the network policy
and reaches every member within seconds, but a machine only takes it when its
`config.toml` says so:

```toml
[policy]
signed_rules = true
```

It then adds the signed rules that are on it after its own. With that line, whoever holds
the network key can grant access on that machine without touching it, so leave it out where
only the machine's own config should decide. A signed rule can't run sessions as root or any
other account with uid 0 on the machine. Users who can become root some other way, through
`sudo` or the `docker` group, are as good as root, so keep them out of signed rules.

A rule can also end by itself, for access someone needs for an afternoon:

```bash
starmole net rules add --on name:db --from user:alice --caps shell --for 2h
starmole net rules add --on tag:server --from group:oncall --caps shell --until 2026-12-24
```

When it ends, machines stop granting what it gave and close the sessions it allowed, within
a second or so, without anything new being signed. `starmole net rules list` shows when each
ends, and the next change to the policy drops the ones that have. Machines running a
starmole from before rules could end ignore a policy with such a rule and keep the last one
they understood, so upgrade them before relying on it.

## Using your own relay and lookup servers

By default machines publish their addresses to n0's public DNS service and use n0's
relays. Both are open source and self-hostable (`iroh-relay` and `iroh-dns-server`):

```toml
[network]
relays = ["https://relay.example.com"]
address_lookup = { pkarr = "https://dns.example.com/pkarr", dns = "dns.example.com" }
```

All machines in a network need the same settings to find each other.

## Upgrading

Download the latest release as in [Install](#1-install), copy the binaries over the old ones,
restart the daemon, and check that it's back. With the user service and `~/.local/bin`:

```bash
cp -P starmole-x86_64-linux/bin/* ~/.local/bin/
systemctl --user restart starmole
starmole check
```

The `starmole` command and the daemon it talks to have to come from the same release. Until
the daemon restarts, a new command says so:

```console
$ starmole status
Error: the daemon speaks IPC 1 (starmole 0.4.0) and this client IPC 2 (starmole 0.5.0); they
come from different builds: restart the daemon after upgrading, or use the starmole that came
with it
```

Programs built on starmole, like the console, check the same way. A daemon or command from
before this check shows up as one from an older starmole.

If you use tun this way, run `setcap` again before the restart. If the daemon runs from
`/usr/local/bin` (for tun, or as root), replace it there and restart its unit, `starmole@$USER`
or `starmole`:

```bash
sudo install -m 755 starmole-x86_64-linux/bin/starmole /usr/local/bin/starmole
sudo systemctl restart starmole@$USER
```

On a Mac running as root, it's `sudo launchctl kickstart -k system/dev.starmole`.

`starmole check` waits until the daemon answers and reaches another member, and says which:

```console
$ starmole check
reached home: direct 192.168.1.120:39099 (6.1ms)
```

After a minute (`--timeout` changes that) it gives up, prints why and exits non-zero, so a
script can put the old binary back:

```bash
cp /usr/local/bin/starmole /usr/local/bin/starmole.prev
install -m 755 starmole.new /usr/local/bin/starmole
systemctl restart starmole
if ! starmole check; then
  install -m 755 /usr/local/bin/starmole.prev /usr/local/bin/starmole
  systemctl restart starmole
fi
```

When you upgrade a machine you're reaching over starmole, run that script with
`sudo systemd-run --unit starmole-upgrade ./upgrade.sh`. Restarting the daemon ends your
session, and the script with it unless it runs as its own unit. What you started to outlive
the session, like tmux, keeps running: stopping the daemon stops only the daemon, as with
sshd.

A machine shows its certificate before others let it in. Releases from before December 2026
only did that for machines they didn't know yet, so until every machine is upgraded, an older
one can be turned away by a newer one for a few minutes, until the newer one syncs with it.
Older and newer machines also don't sync with each other (`certsync/6` replaced `certsync/5`),
so upgrade every machine before relying on new members or revocations reaching them.

Since December 2026 the daemon doesn't sign with `network.key`. On the machine that holds it,
the daemon logs `not issuing certificates` after the upgrade until you give it an issuer
certificate:

```bash
starmole net sign-issuer --any | starmole cert install -
```

It then renews the certificates you signed with `starmole net sign` too, so nothing needs
signing again. Do this before the other machines' certificates come up for renewal.

Since starmole 0.3.0, machines only talk to each other with a post-quantum key exchange
(X25519MLKEM768), so traffic someone records today can't be decrypted later with a quantum
computer. Older releases don't offer it, and a machine on 0.3.0 refuses them: the newer one
logs `refused a connection without post-quantum key exchange`, and the older one can't connect.
Upgrade every machine to 0.3.0 together, or at least before you need them to reach each other.

After upgrading to 0.3.1, restart the daemon before using `starmole` on that machine: the two only
talk to each other when they're from the same side of this release. Machines on 0.3.0 and 0.3.1
reach each other, but a revocation or a new machine can take minutes to get around until all of
them are on 0.3.1.

Upgrade one machine first and check it still reaches the others before doing the rest.

## Checking on things

`starmole status` puts a `warning:` line above the peers for anything that will stop the
machine working if nobody acts: a certificate that's running out because renewing fails, an
issuer certificate in its last 30 days, a machine holding the network key that can't issue,
or two machines with the same name.

`starmole doctor` prints the same and nothing else, and exits non-zero when there is
something, so a timer or your monitoring can run it:

```console
$ starmole doctor
this machine's certificate runs out in 4d 2h and getting a new one failed: connecting to
the issuer: timed out
```

`starmole access` shows what every machine this one knows may do here, after all the rules
that apply: your `[[allow]]` rules, signed rules if the machine takes them, and `[[peer]]`
entries. Run it after changing rules to see that they say what you meant.

```console
$ starmole access
laptop  3fa9c1d2e8  shell as alice, forward, tun  (tags admin; user alice)
nas     b07e55a1c4  service:backup  (tags server)
```

## When something doesn't work

When a machine turns yours away, `starmole shell`, `exec`, `forward` and `socks` say why and
what to do, for example:

```text
vega turned this machine away: this machine's key is revoked. `starmole cert show`
shows this machine's certificate.
```

When your own machine can tell what's wrong, such as having no certificate at all, it
says so. Otherwise it asks the machine that said no, which answers with its reason: an
expired or revoked certificate, one for another network, or one it has no reason to
trust.

- `starmole status` on both machines: is the peer connected, and over which path?
- `starmole ping vega` shows the round trip and whether it's direct or relayed. When it's
  relayed, it also says why, as far as the two machines can tell: UDP is blocked, or a NAT gets
  in the way and which router could help. Connections start on the relay, so give it a few
  seconds.
- `starmole shell` and `exec` give up when the other machine is connected but says nothing for
  15 seconds. Your own daemon's log then has a `no answer on a new stream` line with the path
  and its packet loss. It also logs connections that were `slow to connect`.
- `starmole netcheck` reports the NAT type, public addresses and relay latency. `varies v4  only
  the address` means the network has several public addresses, which starmole handles itself.
- A pair of machines that stays on `relay` usually has a hard NAT on one side and no port
  mapping on the other. It still works, only slower; turning on UPnP, PCP or NAT-PMP on
  either router usually gets it direct. The other usual cause is a host firewall dropping
  what the router forwards, when the daemon can't open it: the daemon log says "firewall
  opened" or why not.
- `starmole log` on the machine being connected to lists denials next to the sessions that
  worked, by peer name: `starmole log --peer laptop --since 1h`.
  Add `--follow` to watch them come in while you try again from the laptop.
- The daemon logs say why a connection was refused: unknown peer, no certificate, a cert
  for another network, or no rule granting the cap.
- `starmole cert show` prints this machine's certificate and whether it's valid.
- Can't reach a network behind another machine: [Reaching a network behind a
  machine](#reaching-a-network-behind-a-machine) lists what each side needs and what to look
  for.
- Certificates allow five minutes of difference between clocks. A machine whose clock is
  further behind than that when it joins is told so: it keeps the certificate, which
  starts counting within seconds of the clock being set right, by NTP or by hand.
