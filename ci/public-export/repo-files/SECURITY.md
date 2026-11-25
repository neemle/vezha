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

Release assets come with `SHA256SUMS` and a `manifest.json`. TODO(owner): once the update signing key is
published, state here where the public key and its key identifier are listed, how to verify
`manifest.json.sig`, and how a key rotation is announced.
