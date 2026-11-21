# Extending knit

knit itself stays small: a daemon, a config file and keys. Everything a bigger setup needs,
like signing in through your identity provider, company-wide policy or a view of who
connects where, goes on top as separate programs. I want to keep using the small version
myself, and nothing here should make it bigger.

Extensions are programs knit runs, or programs that talk to the daemon's socket. There's no
plugin runtime and nothing gets loaded into the daemon. The idea is the same as git's
credential helpers or kubectl's exec plugins: a command, a few environment variables, text
in and text out.

## The rule

An extension can tell knit who a peer is, or say no. It can never let a peer do more than
this machine's `[[allow]]` rules give it.

That keeps the answer to "what can get into my machine?" the same with or without
extensions: a peer whose identity checks out against something this machine trusts, doing
what this machine's rules allow. An identity provider, a policy engine or a hosted service
can only narrow that.

## The seams

Five places where something can plug in. Only the first exists today.

### 1. Getting this node's credential

`[credential] helper` is a command that gets this node a credential, usually by signing its
key somewhere you already sign SSH keys: Vault, step-ca, your own `ssh-keygen` CA. `knit
login` runs it and installs what it prints. See [setup](setup.md#signing-in-with-a-credential-helper).

The command gets:

| | |
|---|---|
| stdin | this node's key as an OpenSSH public key line, the same as `knit id --ssh` |
| `KNIT_NODE_ID` | this node's id |
| `KNIT_NETWORK` | the network id, if one is set |

It prints anything `knit cert install` takes: an SSH certificate, or a certificate from
the network key. Its stderr goes to your terminal, so it can ask you to sign in. A non-zero
exit means it didn't work.

The helper runs as you, with your browser and your tokens. The daemon never runs it and
never holds what it signs in with.

### 2. Checking a peer's credential (planned)

Today a node accepts certificates from its network key and SSH certificates from CAs in
`[network] ssh_ca`. A verifier would add other kinds, such as OIDC tokens, X.509 or SPIFFE,
by turning a credential the daemon doesn't know into an identity: a name, groups and
principals that `[[allow]]` rules match like any other. It would be a command or a
long-running program on the socket, configured per machine, so the machine decides which
verifiers it trusts.

### 3. Saying no (planned)

An authorizer is asked after the local rules have said yes, with the peer's identity and what
it wants to do: a shell as which user, a forward to where. It answers yes or no. This is
where OPA, Cedar or a script that checks an on-call schedule would go. It can't widen
anything, so a broken or compromised authorizer can only lock people out.

### 4. Watching what happens (planned)

The connection log as a stream over the socket: the same JSON lines `knit log` reads,
as they happen. A traffic view, a forwarder to your SIEM or alerts on odd connections all
read from it.

### 5. Policy for many machines (planned)

Revocation lists already spread through the network signed by the network key, without a
server. Rules and time-limited grants could spread the same way. You keep policy in a
repository, sign it with the network key, and every machine picks it up within seconds and
checks the signature before using it. A machine's own `config.toml` still decides whether it
takes signed policy at all.
