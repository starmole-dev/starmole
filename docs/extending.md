# Extending starmole

starmole itself stays small: a daemon, a config file and keys. Everything a bigger setup needs,
like signing in through your identity provider, company-wide policy or a view of who
connects where, goes on top as separate programs. I want to keep using the small version
myself, and nothing here should make it bigger.

Extensions are programs starmole runs, or programs that talk to the daemon's socket. There's no
plugin runtime and nothing gets loaded into the daemon. The idea is the same as git's
credential helpers or kubectl's exec plugins: a command, a few environment variables, text
in and text out.

A program can also be a node itself, built on the `starmole` crate, serving protocols of its
own with the same certificates and rules as everything else. See
[Building on starmole](library.md).

## The rule

An extension can tell starmole who a peer is, or say no. It can never let a peer do more than
this machine's `[[allow]]` rules give it.

That keeps the answer to "what can get into my machine?" the same with or without
extensions: a peer whose identity checks out against something this machine trusts, doing
what this machine's rules allow. An identity provider, a policy engine or a hosted service
can only narrow that.

There's one place where something other than the machine has a say, and it's the one
starmole already has: whoever signs certificates decides who is in which group. Machines decide
what a group may do. The network key bounds the signer, since an issuer certificate lists
the tags and groups it may hand out and for how long, and machines refuse anything outside
that.

## The seams

Six places where something can plug in. The first two exist today.

### 1. Getting this node's credential

`[credential] helper` is a command that gets this node a credential, usually by signing its
key somewhere you already sign SSH keys: Vault, step-ca, your own `ssh-keygen` CA.
`starmole login` runs it and installs what it prints. See [setup](setup.md#signing-in-with-a-credential-helper).

The command gets:

| | |
|---|---|
| stdin | this node's key as an OpenSSH public key line, the same as `starmole id --ssh` |
| `STARMOLE_NODE_ID` | this node's id |
| `STARMOLE_NETWORK` | the network id, if one is set |

It prints anything `starmole cert install` takes: an SSH certificate, or a certificate from
the network key. Its stderr goes to your terminal, so it can ask you to sign in. A non-zero
exit means it didn't work.

The helper runs as you, with your browser and your tokens. The daemon never runs it and
never holds what it signs in with.

### 2. Offering something by name

A program on a machine becomes a service with a few lines under `[services.<name>]`, and
members with a `service:<name>` cap open it with `starmole open machine/name`. With
`identity = true` the program gets a line of JSON saying who's connecting before their
data, so it can treat people differently without any login of its own. See
[setup](setup.md#offering-services).

A program can also be a whole node and serve protocols of its own; see
[Building on starmole](library.md).

### 3. Trading proof for a certificate (planned)

A machine joins with a bare certificate, or none, and can't do anything: no rule matches it.
To get access it goes to an issuer on the network, shows it something (a sign-in at your
identity provider, an SSH certificate, a passkey, someone's approval) and gets a short-lived
certificate back with the groups that proof is worth. From then on every machine checks
that certificate like any other, offline.

The issuer runs a verifier for each kind of proof. That keeps OIDC, passkeys and whatever
else comes along on the issuers, which are few, while the other machines keep checking one
kind of certificate. The issuer only has to be up when someone signs in. See
[the exchange](#the-exchange) below.

Machines that should work without an issuer can still trust an SSH CA directly with
`[network] ssh_ca`.

### 4. Saying no (planned)

An authorizer is asked after the local rules have said yes, with the peer's identity and what
it wants to do: a shell as which user, a forward to where. It answers yes or no. This is
where OPA, Cedar or a script that checks an on-call schedule would go. It can't widen
anything, so a broken or compromised authorizer can only lock people out.

### 5. Watching what happens (planned)

The connection log as a stream over the socket: the same JSON lines `starmole log` reads,
as they happen. A traffic view, a forwarder to your SIEM or alerts on odd connections all
read from it.

### 6. Policy for many machines (planned)

Revocation lists already spread through the network signed by the network key, without a
server. Rules and time-limited grants could spread the same way. You keep policy in a
repository, sign it with the network key, and every machine picks it up within seconds and
checks the signature before using it. A machine's own `config.toml` still decides whether it
takes signed policy at all.

## The exchange

How seam 3 would work. Nothing here is built yet.

### On the issuer

A machine holding the network key or an issuer certificate serves `starmole/exchange/1` when
it has verifiers configured:

```toml
[exchange]
ttl = "10h"

[exchange.verifiers]
oidc = "starmole-verify-oidc --issuer https://sso.example.com/realms/eng --audience starmole"
ssh = "builtin"
```

`starmole-verify-oidc` and `oidc-device-login` below are made-up names for programs that would
sit next to starmole.

Anyone may connect, the way anyone may redeem an invite; the proof is what counts. A
request carries the network id, the kind of proof and the proof itself. The asker's node id
comes from the connection, so the certificate can only ever be for the key that asked.

The issuer runs the verifier for that kind with the proof on stdin and `STARMOLE_PEER` (the
asker's node id) in its environment. The verifier prints what the proof is worth, as JSON:

```json
{ "name": "alice-laptop", "user": "alice", "groups": ["eng", "oncall"], "ttl": 36000 }
```

or exits non-zero to refuse. The issuer then signs a member certificate for the asker with
those claims, cut down to what its own issuer certificate allows and to `[exchange] ttl`.
Every exchange shows up in `starmole log` as `exchange.issued` or `exchange.refused`, with the
kind and who it was for.

A verifier is a program like the credential helper, so checking Keycloak tokens, GitHub
sign-ins or approvals in a chat channel are separate programs, not part of starmole.

### On the machine signing in

`starmole login` gets the proof from a command and sends it to `[network] issuer`:

```toml
[credential]
exchange = { kind = "oidc", proof = "oidc-device-login --client starmole" }
```

It installs the certificate it gets back, the same as one from `starmole cert install`.

### What I still need to decide

- Proof that isn't bound to the key. An SSH certificate names the key it's for. An OIDC
  token usually doesn't, so a stolen token would get the thief a certificate for their own
  key until it expires. Short token lifetimes and a starmole-only audience help; putting the node
  id in the token's `nonce`, where the identity provider allows it, fixes it.
- Renewal. Certificates from an exchange shouldn't renew themselves the way invited ones do,
  or ten hours of access would never end. They'd be marked as exchanged, and running out
  means signing in again.
- Tighter limits. An issuer certificate says whether its holder may name users at all, not
  which ones. For an exchange that a third party runs, it should be able to say "users ending
  in @example.com" or "only group contractors".
- One-time access. A certificate that lasts fifteen minutes gets close. Real one-time access
  would need the machine being reached to remember what it has already let in, and that's
  for later.

### A hosted exchange

This is also how a hosted service could hand out access without being able to get in on its
own. You sign it an issuer certificate with your network key that only allows, say,
`group:contractors` for at most an hour, and your machines' rules give that group very
little. The service can't hand out anything beyond that, because every machine checks the
issuer certificate. Within those limits it could sign in as anyone it likes, and that's the
part you'd have to trust it with.
