# Security policy

This policy covers the **agent protocol**: the host agent in this repository, the wire contracts in `proto/`
that it speaks, and the way it enrols, connects and updates itself. Items marked **owner to confirm** are
recommendations that the project owner has not yet confirmed; they are not commitments until the marker is
removed.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

1. Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
   **Report a vulnerability**. (TODO(owner): enable "Private vulnerability reporting" in the repository
   settings; this is the primary channel.)
2. If that is not possible, write to `SECURITY_CONTACT_PLACEHOLDER` (TODO(owner): replace this placeholder with
   a security mailbox or form that belongs to the project; the address is intentionally not written here until
   the owner has chosen it).

Please include the affected version, the platform, and the steps or a proof of concept that reproduce it.
Do not include real hostnames, credentials or customer data.

## Response targets (recommendation, owner to confirm)

These numbers are a recommendation, not a promise, until the owner confirms them (TODO(owner): confirm or
change):

- acknowledgement of a report within 3 working days;
- an initial assessment (reproduced or not, severity, affected versions) within 10 working days;
- a fix or a mitigation plan within 90 days of the report, with coordinated disclosure on or after the day the
  fix is released.

## Supported versions (recommendation, owner to confirm)

Recommendation: only the latest released version of the agent receives security fixes, and an update is the
fix. (TODO(owner): state the support policy you commit to; until then no older version is promised a fix.)

## Scope

In scope:

- the host agent (`agent/`): enrolment, the gRPC connection and its identity proof, certificate handling,
  self-update, the terminal, remote-desktop and container-exec features it exposes on command;
- the protocol contracts (`proto/`);
- the build and release workflows (`.github/`) and what they publish.

Out of scope here: the server and web interface (they are not part of this repository), findings that need
physical access or an already compromised host, and denial of service by a party that already controls the
server the agent is enrolled with.

## Threat model in plain language

**What an agent is.** The agent runs on a monitored host, normally as the system administrator account (root,
or LocalSystem on Windows). On command from the server it can open a shell, a remote-desktop session or a shell
in a container, read files, and replace its own binary. Whoever controls the server an agent is enrolled with
therefore controls the host. This is how the product works, not a defect, and it is why the points below are
about who may speak to the agent and what the agent checks before it obeys.

**Enrolment.** A new host joins with a one-time code that an administrator generates. The code is short-lived
and its attempts are limited, but anyone who holds a valid code can enrol a host until it expires: treat it
like a password. A command-line argument is visible to every local user, so the agent reads the code from an
environment variable, standard input or a private file (the `--otp` argument still works, is deprecated and
warns). Enrolment
returns a client certificate and a secret that the agent keeps in its data directory. On Linux and macOS the
agent creates those files readable by the account that runs it only. On Windows the installer restricts the
directory to SYSTEM and Administrators on a best-effort basis (the step can fail without stopping the
installation), so check the permissions of the data directory after installing. Re-enrolling an existing
host needs a fresh code issued by an administrator.

**Transport and TLS.** The agent connects with TLS (rustls) and trusts the bundled public root certificates,
plus exactly one private trust anchor: the custom CA when the operator configures one (and it can be read),
otherwise the CA chain it received at enrolment. There is no certificate pinning. The agent refuses a plain
`http://` server address: `join` and `reconnect` refuse it (except for the loopback host names, for
development), and `run` refuses it **unless the operator has opted in explicitly** with
`--allow-insecure-transport` at enrolment (stored as `allow_insecure_transport = true` in the agent's
configuration file, at the top level of the file, before the first `[section]` header), in which case the
agent logs a warning at every start. `join` and `reconnect` always write the key, `true` or `false`. A
configuration file written before the key existed has no key: for one release only, such an agent keeps
running with a warning at every start (and refuses once that grace ends, so set the key or move to `https://`
before then); an explicit `allow_insecure_transport = false` is refused straight away. Never use that option
on a real network: the identity proof, the commands and the terminal traffic would then cross the network in
clear. The agent never retries an `https://` address as `http://`. This setting covers the connection to the
server only: the address from which the agent downloads an update is sent by the server and may currently be
`http://` whatever this setting says (see "Updates").

**Who is talking to the server.** The server identifies an agent by a keyed proof (HMAC with the secret above)
inside its first message, with a timestamp window and a one-time nonce, not by the TLS client certificate. A
certificate-based second factor on the server side is optional and off by default. A server record that was
enrolled by a very old agent may have no secret yet; whether a server admits such a record is a policy of
the server's operator, and operators are advised to re-enrol those agents and to refuse such records.

**The internal certificate authority.** Client certificates are issued by a certificate authority that the
server's operator runs. The agent adds that authority as a trust anchor for its connection, next to the public
roots. Protect the authority's private key like the database it is stored in; encrypting it at rest and
limiting where the agent trusts it are planned improvements.

**Updates.** The server tells the agent where to download a new binary and which checksum to expect. Today
this protects against a damaged download, not against a malicious sender, because the address and the checksum
come from the same place. The download address comes from the server, not from the agent's configuration, and
the agent currently accepts an `http://` address for it: the `allow_insecure_transport` setting does not apply
to downloads, and a signed-update key (below) is what turns on the requirement for `https://`, so until a key
is set a download can be plain `http://`. The agent contains verification code for **signed** updates (an Ed25519 signature
over the version, platform, binary hash and an expiry, checked against a public key compiled into the agent),
but the key is empty in current builds, so the agent accepts **unsigned** updates and no release has been
signed. The planned design (owner to confirm): a signed bundle per release carrying a key identifier, the
version, platform, hash and an expiry; a small set of public keys compiled into the agent so a key can be
rotated; the private key kept offline and never in CI; a transition release that accepts both forms, followed
by a release that accepts signed updates only. Until that has shipped, do not describe any release as signed.

**Known limitations.** These are understood and scheduled, and are listed so that nobody has to rediscover
them:

- the agent obeys an authenticated server fully (see "What an agent is");
- updates are unsigned until the signing rollout above is finished;
- the agent's trust set includes the public roots and the internal authority, and is not pinned;
- the client certificate is not yet a required factor for admission;
- the one-time enrolment code is not bound to the requester, so a leaked unexpired code can be used by whoever
  holds it.

## Release integrity

Releases are currently **UNSIGNED**. Each release carries `SHA256SUMS`, an informational `manifest.json` (version,
platform, size and SHA-256 of each binary; nothing reads or verifies it), a CycloneDX SBOM and the third-party
notices. `SHA256SUMS` detects a corrupted download; it does not prove who built the file, because it is published
next to the files it covers. Build provenance is not attested yet either.

When signing is switched on, this section will list the public key and its key identifier, how to verify a
signature by hand, and how a key rotation is announced (TODO(owner): publish these when the first signed
release exists). Until then, do not describe a release as signed.
