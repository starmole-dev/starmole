starmole connects your machines to each other directly, wherever they are, by public key. Shells,
commands, port forwards, a SOCKS proxy and an optional tun device, between machines behind
NAT, without opening ports or running a VPN server. I built it to reach my machines
at home from anywhere, and the other way around.

```console
$ starmole status
node    3b6f0d2e8c41a7e95d0c2f6b8e1a4d7c9f3b5e2a8d6c1f4e7b9a2d5c8e1f3a6b
network 9a41c7f2b0e6d3a8c5f1b7e4d2a9c6f3b8e5d1a7c4f2b9e6d3a8c5f1b7e4d2a9
vega  51f8a2c9e3  direct 192.168.1.31:41641 (6.8ms)
mac   c07e4b1d9a  relay https://euc1-1.relay.n0.iroh.link./ (31.2ms)
nas   9d2e7a4f1b  last seen 2h 5m ago

$ starmole shell vega
alice@vega:~$

$ starmole exec vega uptime
 09:41:02 up 12 days,  3:14,  2 users,  load average: 0.31, 0.40, 0.38

$ rsync -av -e "starmole exec" ./notes/ vega:notes/
```

Each machine has a key, and that key is its address. Connections are QUIC over
[iroh](https://iroh.computer): they start through a relay and switch to a direct path once
hole punching works. Who may connect, and to what, is decided by certificates that your
network's key signs, so adding a machine doesn't mean editing every other machine's config.

## What it does

- `starmole shell` and `starmole exec`: an interactive shell or a single command on another
  machine, with ssh agent forwarding (`-A`). `starmole exec` works anywhere ssh's exec mode does:
  rsync, git, scp. Run the daemon as root and sessions run as the local users you allow
  (`starmole shell deploy@nas`).
- `starmole-ssh`: `starmole` linked under that name takes ssh's command line, for programs that
  run ssh themselves: `GREED_SSH=starmole-ssh`, `rsync -e starmole-ssh`, `GIT_SSH=starmole-ssh`.
- `starmole forward` and `starmole socks`: local port forwards and a SOCKS5 proxy through a peer,
  one-off or always on.
- Services: a machine offers things by name (`[services.grafana]`), and others open them with
  `starmole open vega/grafana`. The program behind a service can be told who's
  connecting.
- `starmole up`: a tun device with an IPv6 address per machine (and IPv4 if you want), so normal
  programs can reach peers. Peers can expose subnets behind them.
- Invites: `starmole invite` on one machine, `starmole join` on the new one. Certificates renew
  themselves, and `starmole revoke` cuts a machine off everywhere within seconds.
- Access rules by tag, group, user or name: `[[allow]] from = ["tag:admin"] caps = ["shell"]`.
- Your SSH certificate authority works too: Vault, step-ca or `ssh-keygen -s` can sign a
  machine's starmole key, and machines that list the CA accept it, with rules by principal.
  `starmole login` runs your signing command and installs the result.
- Auth services, when you outgrow that: machines sign in at one (`starmole login`) and get a
  short certificate with their user and groups. You can require it from a date, and machines
  keep their keys and names.
- `starmole log` lists who connected and what they did: shells and commands with the user and exit
  code, forwards and denials. The daemon's own log (journald) gets the same events.
- `starmole access` shows what every machine may do on this one, and `starmole doctor` says
  what will stop this one working if nobody acts, like a certificate that can't be renewed.

## Install

[Releases](https://github.com/starmole-dev/starmole/releases) have static Linux binaries
(x86_64 and aarch64) and a macOS binary for Apple silicon and Intel, each with the
`starmole-ssh` link, the systemd and launchd units and `SHA256SUMS` to check them against:

```bash
curl -L https://github.com/starmole-dev/starmole/releases/latest/download/starmole-x86_64-linux.tar.gz | tar xz
cp -P starmole-x86_64-linux/bin/* ~/.local/bin/
```

Or build it from this repository with Rust 1.91 or later:

```bash
cargo build --release -p starmole-cli
install -m 755 target/release/starmole ~/.local/bin/starmole
```

With Nix, the repository is a flake with modules for NixOS, home-manager and nix-darwin; see
[docs/nix.md](docs/nix.md).

Linux and macOS work. Most of starmole runs as your user. The tun device needs `CAP_NET_ADMIN`
on Linux and root on macOS, and sessions as other local users need the daemon to run as root.

## Try it

On the first machine, which will hold the network key:

```bash
starmole init                                   # this machine's key
starmole net init                               # the network's key; asks for a passphrase
```

Put the network id in `~/.config/starmole/config.toml`:

```toml
[network]
id = "9a41c7f2b0..."
```

Start the daemon (or use the [systemd](contrib/systemd/starmole.service) or
[launchd](contrib/launchd/dev.starmole.plist) files), give this machine a certificate, and
invite another:

```bash
starmole daemon &
starmole net sign --name home --tags admin | starmole cert install -
starmole net sign-issuer --any | starmole cert install -     # lets it invite
starmole reload
starmole invite --name vega --tags server
```

On the other machine, after `starmole init` and starting its daemon:

```bash
starmole join starmole1:4ba8edda...
```

Then let admins in on vega by adding to its `config.toml` and running `starmole reload`:

```toml
[[allow]]
from = ["tag:admin"]
caps = ["shell", "exec", "forward"]
```

`starmole shell vega` from home now works. [docs/setup.md](docs/setup.md) walks through a
full setup, including the tun device, macOS and taking over from `[[peer]]` entries.

## Docs

Also on the website, at [starmole.com/docs](https://starmole.com/docs/).

- [Setting up a network](docs/setup.md): install, invites, access rules, tun, macOS.
- [How it works](docs/how-it-works.md): keys, NAT traversal, certificates, revocation, and how a
  small network grows into one with sign-in.
- [Running many machines](docs/fleet.md): issuers limited to some tags, inviting from automation,
  and services several machines offer.
- [Configuration](docs/config.md): every `config.toml` setting.
- [Nix](docs/nix.md): the flake, static builds, and NixOS, home-manager and nix-darwin modules.
- [Extending starmole](docs/extending.md): where other programs plug in, like credential helpers for
  `starmole login`.
- [Building on starmole](docs/library.md): programs that are nodes themselves, with protocols of
  their own.

## Status

Early, and used daily by me on a few machines. The wire protocols may still change between
versions, so update all machines together.

## License

Apache-2.0. See [LICENSE](LICENSE).
