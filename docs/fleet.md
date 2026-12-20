# Running many machines

With a few machines I invite each one by hand and write rules on each. With a fleet that
comes and goes, a program does the inviting, and the rules have to follow the machines
without anyone editing them. This guide puts the pieces together: tags, issuers that may
only hand out some of them, inviting from automation, and services that several machines
offer. The example is two Kubernetes clusters, `prod` and `staging`, but nothing here is
specific to Kubernetes.

## Tags are roles

A tag is a word in a machine's certificate, like `prod-cp` for a control plane in prod.
Rules match on tags (`tag:prod-cp`), and so does `[open]` when it picks a machine. The
machine can't change its own tags: they're signed by whoever issued its certificate. So the
question "which machines are prod's control planes?" is answered where certificates are
issued, and nowhere else.

I give each environment its own prefix, so one issuer can be limited to it:

| Tag | Machines |
|---|---|
| `prod-cp` | prod's control planes |
| `prod-worker` | prod's workers |
| `staging-cp`, `staging-worker` | the same in staging |

## An issuer for each environment

Home holds the network key. I don't want the provisioning machines to hold it, so each gets
an issuer certificate that only covers its environment. On home, for the machine that
provisions prod (`starmole id` on it prints its node id):

```bash
starmole net sign-issuer 7c2e9f... --names 'prod-*' --tags 'prod-*' --max-ttl 7d
```

On that machine, install the printed `starmoleissuer1:` text and reload:

```bash
starmole cert install - <<<'starmoleissuer1:...'
starmole reload
```

It can now invite and renew machines named `prod-*` with tags starting with `prod-`, for at
most 7 days at a time. A trailing `*` matches by prefix, and `--tags` takes a list, like
`--tags 'prod-*,monitoring'`. Everything outside the limits is refused, on the issuer and
again on every machine that checks a certificate, so a compromised staging issuer can't make
a machine `prod-cp` or name it `home`. The issuer can't revoke; that stays with the network
key.

Do the same for staging with `staging-*`. One issuer for both is fine too, with
`--names 'prod-*,staging-*' --tags 'prod-*,staging-*'`, if the same machine provisions both.

## Inviting from automation

On the prod issuer, the provisioning program asks for an invite per machine:

```console
$ starmole invite --name prod-cp-3 --tags prod-cp --ttl 7d --expires 15m
invite for prod-cp-3, valid 15m; on the new node run:
  starmole join starmole1:4ba8edda0c...
```

The token alone goes to stdout and the rest to stderr, so a program can take it with
`token=$(starmole invite ...)`. It hands the token to the new machine, through cloud-init or
whatever it uses, and the new machine runs `starmole join "$token"` once its daemon is up.

The token works once, until it expires, and only for the name and tags it was made for:
editing it gets nothing more. Keep it as secret as you'd keep a password for the same 15
minutes. The machine renews its certificate with the issuer at two thirds of its lifetime,
so the issuer only has to be reachable now and then.

### One invite for many machines

When nothing can mint a token per machine, like an install image or a network-boot server
that hands the same kernel command line to everything, one invite can let several machines
in:

```console
$ starmole invite --uses 50 --prefix pending --tags pending --ttl 1d --renew-until 7d \
    --expires 7d
invite for up to 50 machines named pending-<node id>, valid 7d 0h; on the new node run:
  starmole join starmole1:4ba8edda0c...
```

Each machine that joins gets a name of its own from its node id, like `pending-3f9a12bc04`.
Without `--prefix` it's the node id alone. These invites never let the machine pick a name:
whoever has a copy of the token could otherwise take a free name that your rules mean for
something else. For the same reason they can't have `--name`, `--ipv4` or `--replace`.

Anyone with a copy can add machines until the uses run out or it expires, so give those
machines nothing. A tag that no `[[allow]]` rule or signed rule matches gets nothing, since
nothing is allowed by default. Then look at what turned up, and invite the ones you want
again, by name, with their real tags.

`--renew-until 7d` makes the ones you don't want go away by themselves. Each machine keeps
renewing its one-day certificate as usual, but never past seven days after it joined, so a
machine nobody invites again drops out of the network within a week, with nothing to clean
up. Inviting it again without `--renew-until` lifts the limit. It works on any invite, for
any machine that should only be around for a while.

`starmole status --json` lists every member a machine knows, connected or not, each with
`name`, `node`, `tags`, `last_seen`, and `issued` and `expires` (Unix time) from its
certificate. A machine that joined shows up on its issuer right away:

```bash
starmole status --json | jq '.peers[] | select(.tags | index("pending"))'
```

`--prefix` works on a single-use invite too. On an issuer with limits, the names it makes
have to fit `--names`: `--names 'pending-*'` for the example above. A prefix outside them
is refused when the invite is made.

To change a machine's role later, say from worker to control plane:

```bash
starmole retag prod-node-7 --tags prod-cp
```

That runs on the issuer that invited it. The list replaces the tags it had, and every machine
sees the new certificate within seconds.

When a machine goes away for good, run `starmole revoke prod-cp-3` on home. A machine
that's switched off is off the network anyway once its certificate runs out, after at most 7
days here, but one that's still running keeps renewing until it's revoked.

### Machines that sign in by themselves

When machines already have an identity of their own, like a key the fleet's records know
about, they can sign in at an auth service instead of taking an invite. Nobody has to pass a
token around. On home:

```bash
starmole net auth add coordinator --kinds machine --names 'prod-*' --tags 'prod-*' --max-ttl 1d
```

The coordinator runs a verifier that checks the machine's proof and says which name and tags
it gets. [Servers that sign in by themselves](setup.md#servers-that-sign-in-by-themselves)
has the machine's side, and [Extending starmole](extending.md#the-exchange) how to write the
verifier.

## Rules that follow the tags

A rule on `tag:prod-cp` covers every prod control plane, including ones added next week. I
write it once on home and let it spread, rather than in each machine's config:

```bash
starmole net rules add --on tag:prod-cp --from group:ops --caps service:kubernetes-prod
starmole net rules add --on tag:staging-cp --from group:eng --caps service:kubernetes-staging
```

Machines only take signed rules when their own config says so, which the provisioning step
writes on each control plane:

```toml
[policy]
signed_rules = true
```

## Offering the service

Each control plane offers its API server as a service, in the config the provisioning step
writes. For prod:

```toml
[services.kubernetes-prod]
connect = "127.0.0.1:6443"
```

With the signed rule above, members of `ops` may open it, and nobody else learns it exists.
More on services in [Offering services](setup.md#offering-services).

## Using it

On a laptop, each cluster gets a local port, answered by whichever of its control planes is
up:

```toml
[open.kubernetes-prod]
listen = "6443"
from = ["tag:prod-cp"]

[open.kubernetes-staging]
listen = "6444"
from = ["tag:staging-cp"]
```

`from` is what keeps this safe. The laptop only asks machines whose certificate says
`prod-cp`, and only the prod issuer or home can put that there. A staging machine that also
offers `kubernetes-prod` is never asked. [One service from several
machines](setup.md#one-service-from-several-machines) says how machines are picked and what
happens when one goes away.

kubeconfig points each cluster at its port:

```yaml
clusters:
  - name: prod
    cluster:
      server: https://127.0.0.1:6443
      tls-server-name: kubernetes.default.svc
      certificate-authority-data: ...
```

`tls-server-name` is needed when the API server's certificate doesn't list 127.0.0.1. kubectl
still checks that certificate, so even a machine that answered in a control plane's place
couldn't read the traffic.

## What each step trusts

- Home, with the network key, decides what each issuer and auth service may hand out.
- Each issuer decides which of its machines get which of its tags.
- Each machine decides what a tag may do on it, through its own rules or the signed ones it
  takes.
- The laptop decides which tags may answer for a service.
