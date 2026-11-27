<!-- Pull request template of the public client repository (placed at .github/PULL_REQUEST_TEMPLATE.md by the export). -->
## What and why

<!-- What does this change, and why? Link the issue it follows from. Keep the change focused. -->

## How it was tested

<!-- The commands you ran and what they showed. Tests must not need a network, a Docker daemon or a secret. -->

## Checklist

- [ ] Every commit has a `Signed-off-by:` line (`git commit -s`): I certify the Developer Certificate of Origin (`DCO`, `CONTRIBUTING.md`).
- [ ] `bash scripts/ci/fmt-gate.sh agent`, `bash scripts/ci/clippy-gate.sh agent` and `bash scripts/ci/agent-tests.sh` pass locally (no new finding, no fewer tests).
- [ ] No secret, key, token, real host name or customer value is in the diff, the tests or the commit messages.
- [ ] No new dependency, or I explain below why it is needed and what its licence is.

## Wire contract (`proto/`) consumer impact

Servers and installed agents of different ages talk to each other, so a change under `proto/` is judged by what it does to a peer that has not been updated. Tick exactly one:

- [ ] **NONE**: nothing under `proto/` changes.
- [ ] **ADDITIVE**: a new optional field, message, enum value or RPC only. Existing field numbers, names, types and meanings are untouched; an old peer ignores it, and the new side does not require it from an old peer.
- [ ] **BREAKING**: anything else (renumbering, retyping, removing, changing a meaning). A breaking change is not made in place: it needs a new package version next to the old one. Explain the migration below.

<!-- If ADDITIVE or BREAKING: which peers are affected, in which order must they be updated, and what happens to an agent that is one release behind. -->

## Security-relevant areas

- [ ] This change touches self-update or signature checking, enrolment, the transport, or the CI workflows. (A code owner reviews these; say what you did to keep them fail-closed.)
