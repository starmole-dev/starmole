# How it works

## Machines are keys

Every machine has an ed25519 key pair (`identity.key`). The public key is its node id, and
that's the only address anything uses: you dial a node id, never an IP. Connections are
QUIC with TLS bound to those keys, so when a connection is up, each side knows exactly
which key is on the other end. Nothing else, such as passwords or certificates in the TLS
sense, is involved in that part.

## Getting through NAT

Connections go through [iroh](https://iroh.computer):

- Each daemon keeps an outbound connection to a relay server, and publishes its relay and
  current addresses under its node id to a DNS service (n0's by default, over pkarr).
- To reach a node id, a daemon looks it up and connects through the relay first. That always
  works, since both sides only made outbound connections.
- Meanwhile the two sides try each other's addresses (hole punching). When a direct path
  works, traffic moves to it; the relay stays as a fallback.
- The daemon also asks the router for a port mapping over UPnP, PCP or NAT-PMP, which makes
  direct paths possible behind NATs that would otherwise block them.

The relay only ever sees encrypted QUIC packets. `knit status` and `knit ping` show whether a
connection is direct or relayed. `knit status` also lists members it isn't connected to,
and when each was last connected.

## Protocols

Each feature is a separate QUIC protocol (ALPN) on the same connection machinery:
`meshknit/shell/1`, `meshknit/exec/1`, `meshknit/fwd/1`, `meshknit/tun/1`, plus
`meshknit/echo/0` for `knit ping`. Shells, commands and forwards use streams. The tun
device sends IP packets as QUIC datagrams, so a lost packet is just lost, as it would be
on a normal link, and TCP inside the tunnel handles it.

The CLI doesn't make connections itself. It asks the daemon over a Unix socket, and the
daemon hands it a stream to the peer.

## Who may connect

Before any protocol code runs, the daemon checks that the peer is a member: it has a valid
certificate for this network, or it's listed in a `[[peer]]` entry. Unknown peers are
dropped right after the handshake.

### Certificates

The network is named by the public half of its network key. A member certificate says
"in network N, node K is called `workstation`, has tags `server`, may use 100.64.0.2", is
valid for a time window, and is signed by the network key. Any machine can check that
against the network id in its config, without asking anyone.

Certificates are small, binary, and text when you need to paste them (`knitcert1:...`). The
network key can also sign an issuer certificate for another machine, with limits on the
tags, groups, addresses and lifetimes it may hand out. A member certificate from that
issuer travels with the issuer's certificate, and verifiers check both.

### Learning each other's certificates

When two machines meet, they swap certificates over `meshknit/cert/1`. The side that's asked only
answers after the asker's certificate checks out, so a stranger learns nothing.

Members also keep each other up to date over `meshknit/certsync/1`: every few minutes each
daemon swaps everything it knows (all certificates and the revocation list) with a few
other members. So a machine knows the names and addresses of members it has never talked
to, and keeps knowing them across restarts, since it saves what it learned to
`~/.config/meshknit/peers`. A machine that knows no other members yet, such as a fresh one
or one that lost that file, syncs with its issuer (`[network] issuer`) first. Every member
does the same, so the issuer soon knows everyone and passes them on.

### Access rules

Membership only means "may connect". What a member may do on a machine comes from that
machine's `[[allow]]` rules, matched against the claims in the member's certificate. Each
request is checked: a shell needs `shell`, a forward needs `forward` and a target that
`[expose]` allows, a tun connection needs `tun`.

A daemon running as a normal user runs shells and commands as itself. One running as root
runs them as a local user from the `as` list of the rule that granted them, and refuses
when there is none. Root is one of those users only when a rule lists it. It switches
user in the child process before the shell starts, the way sshd does, starting in the
user's home directory, or `/` if they can't enter it. The socket it opens for agent
forwarding belongs to that user.

## Joining

An invite token holds the network id, the issuer's node id and relay, a random secret and
an expiry. The issuer keeps the secret's hash together with the name and tags it promised.
`knit join` connects to the issuer over `meshknit/enroll/1` and sends the secret; the issuer checks
it, signs a certificate for the key that connected, and forgets the secret. The private key
of the new machine never moves, and the token can't be edited to ask for more.

Renewal uses the same protocol: a machine with a valid certificate asks its issuer for a
new one at two thirds of the lifetime, and gets the claims on record for its name. An
expired certificate can't be renewed; that machine needs a new invite.

## Revocation

The issuer holding the network key keeps a signed revocation list: node keys that are no
longer members, each until its last certificate would have expired anyway. A new list has
a higher serial number and replaces older ones. It spreads through the same sync as the
certificates, and is pushed as soon as it changes. A machine that gets it drops the revoked
certificates, removes their tun routes and closes their connections.

## The tun device

Every member gets an IPv6 address in a /48 derived from the network id, with the rest
derived from its node id, so nobody hands out addresses and collisions are vanishingly
unlikely. A machine routes the
whole /48 to its device. Packets to an address go to the peer it belongs to, and packets
from a peer are only accepted if their source address belongs to that peer.

Routes come from `[[peer]]` entries and from members' certificates, and change as members
join, leave or are revoked. Subnets a machine exposes are announced to peers when the tun
connection comes up.

## Files

Everything lives in `~/.config/meshknit` (or `$XDG_CONFIG_HOME/meshknit`, or `--config-dir`),
or `/etc/meshknit` for a daemon running as root:

| File | What |
|---|---|
| `identity.key` | This machine's private key. |
| `config.toml` | Settings and access rules. See [config.md](config.md). |
| `cert` | This machine's certificate chain. |
| `peers` | Certificates and the revocation list learned from other members. |
| `network.key` | The network key, on the machine that ran `knit net init`. |
| `issuer.cert` | An issuer certificate, on a machine the network key delegated to. |
| `issuer` | Open invites, issued names and the revocation list, on issuers. |

The daemon's socket is `$XDG_RUNTIME_DIR/meshknit/daemon.sock`, or
`~/.local/state/meshknit/daemon.sock` where `XDG_RUNTIME_DIR` isn't set, as on macOS. Only
its user can open it. A daemon running as root listens on `/var/run/meshknit/daemon.sock`,
which every local user can open; it asks the kernel who is on the other end of each connection
and lets only root and the `[daemon] operators` do more than look.
