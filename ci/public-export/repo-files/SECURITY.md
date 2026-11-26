# Security policy

STUB. The owner completes the marked items before the repository is made public.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

1. Use GitHub's private vulnerability reporting: the **Security** tab of this repository, then
   **Report a vulnerability**. (TODO(owner): enable "Private vulnerability reporting" in the repository
   settings; this is the primary channel.)
2. If that is not possible, use the fallback contact: TODO(owner): security contact address or form. The
   address is intentionally not written here until the owner has chosen a mailbox that belongs to the project.

Please include the affected version, the platform, and the steps or a proof of concept that reproduce it.
Do not include real hostnames, credentials or customer data.

TODO(owner): response targets (for example acknowledgement within a number of working days and a fix
or mitigation plan within a number of days). They are commitments and are therefore left to the owner.

## Supported versions

TODO(owner): state which released versions receive security fixes (for example the latest release only).

## Scope

In scope: the host agent in this repository (`agent/`), its update and enrolment code, the protocol contracts
(`proto/`) and the build and release workflows (`.github/`).

Out of scope here: the server and web interface (they are not part of this repository), and findings that need
physical access or an already compromised host.

## Release integrity

Releases are currently **UNSIGNED**. Each release carries `SHA256SUMS`, an informational `manifest.json` (version,
platform, size and SHA-256 of each binary; nothing reads or verifies it), a CycloneDX SBOM and the third-party
notices. `SHA256SUMS` detects a corrupted download; it does not prove who built the file, because it is published
next to the files it covers. Build provenance is not attested yet either.

The agent can verify updates, and the mechanism is already in the code: one detached `<binary>.sig` file per
binary (a base64 Ed25519 signature) that the update service hands to the agent, which checks it against a public
key compiled into the agent (`SIGNING_PUBKEY_HEX` in `agent/src/upgrade.rs`; it is empty in the current builds, so
the agent accepts unsigned updates). The signed message covers the version, the platform, the SHA-256 of the
binary and an expiry, so an old or foreign binary cannot be replayed. No release has been signed and no public key
is published.

TODO(owner): when signing is switched on, state here where the public key and its key identifier are listed, how
to verify a `.sig` file by hand, and how a key rotation is announced. Until then, do not describe a release as
signed.
